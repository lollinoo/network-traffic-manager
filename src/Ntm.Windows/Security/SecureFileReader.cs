using Microsoft.Win32.SafeHandles;
using Ntm.Windows.Interop;

namespace Ntm.Windows.Security;

public enum SecureFileMode
{
    // Service: file under the trusted root, no reparse points, owner/ACL of file and parent checked from the open handle.
    Protected,

    // CLI validate-policy and console only: size cap only. Content read this way is never applied.
    Unprotected,
}

public enum SecureFileError
{
    None,
    Missing,
    Unreadable,
    Busy,
    Empty,
    TooLarge,
    Redirected,
    InsecureAcl,
}

public sealed record SecureFileReadResult(SecureFileError Error, byte[]? Content);

// Tamper-resistant read of the fixed policy file (SPEC 13.1, T22). Failures are codes, never exceptions.
public static class SecureFileReader
{
    private const int ErrorSharingViolation = 32;
    private const int ErrorLockViolation = 33;
    private const string ExtendedPrefix = @"\\?\";
    private const string ExtendedUncPrefix = @"\\?\UNC\";

    public static SecureFileReadResult Read(string fullPath, SecureFileMode mode, string trustedRoot, int maxBytes = 256 * 1024)
    {
        ArgumentNullException.ThrowIfNull(fullPath);
        ArgumentNullException.ThrowIfNull(trustedRoot);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxBytes);

        try
        {
            return ReadCore(fullPath, mode, trustedRoot, maxBytes);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return Fail(SecureFileError.Missing);
        }
        catch (IOException ex) when ((ex.HResult & 0xFFFF) is ErrorSharingViolation or ErrorLockViolation)
        {
            return Fail(SecureFileError.Busy);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return Fail(SecureFileError.Unreadable);
        }
    }

    private static SecureFileReadResult ReadCore(string fullPath, SecureFileMode mode, string trustedRoot, int maxBytes)
    {
        var isProtected = mode == SecureFileMode.Protected;
        if (isProtected)
        {
            var precheck = CheckPathAndReparse(fullPath, trustedRoot);
            if (precheck != SecureFileError.None)
            {
                return Fail(precheck);
            }
        }

        // One handle for everything: a concurrent writer is refused, so the checked file is the file that is read.
        using var stream = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.Read, 1, FileOptions.None);
        var handle = stream.SafeFileHandle;

        if (isProtected)
        {
            if (!FinalPathEquals(handle, fullPath))
            {
                return Fail(SecureFileError.Redirected);
            }

            if (HasInsecureAcl(stream, fullPath))
            {
                return Fail(SecureFileError.InsecureAcl);
            }
        }

        var length = RandomAccess.GetLength(handle);
        if (length == 0)
        {
            return Fail(SecureFileError.Empty);
        }

        if (length > maxBytes)
        {
            return Fail(SecureFileError.TooLarge);
        }

        var buffer = new byte[(int)length];
        var read = 0;
        while (read < buffer.Length)
        {
            var n = RandomAccess.Read(handle, buffer.AsSpan(read), read);
            if (n == 0)
            {
                return Fail(SecureFileError.Unreadable);
            }

            read += n;
        }

        return new SecureFileReadResult(SecureFileError.None, buffer);
    }

    // Fully qualified, normalized, under trustedRoot, and no reparse point on the file or any directory down from the root.
    private static SecureFileError CheckPathAndReparse(string fullPath, string trustedRoot)
    {
        if (!IsNormalizedFullPath(fullPath) || !IsNormalizedFullPath(trustedRoot))
        {
            return SecureFileError.Unreadable;
        }

        var root = Path.TrimEndingDirectorySeparator(trustedRoot);
        var prefix = root.EndsWith(Path.DirectorySeparatorChar) ? root : root + Path.DirectorySeparatorChar;
        if (!fullPath.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) || fullPath.Length == prefix.Length)
        {
            return SecureFileError.Redirected;
        }

        for (var current = fullPath; ; current = Path.GetDirectoryName(current)!)
        {
            if (File.GetAttributes(current).HasFlag(FileAttributes.ReparsePoint))
            {
                return SecureFileError.Redirected;
            }

            if (string.Equals(Path.TrimEndingDirectorySeparator(current), root, StringComparison.OrdinalIgnoreCase))
            {
                return SecureFileError.None;
            }
        }
    }

    private static bool IsNormalizedFullPath(string path) =>
        Path.IsPathFullyQualified(path) && string.Equals(Path.GetFullPath(path), path, StringComparison.Ordinal);

    private static unsafe bool FinalPathEquals(SafeFileHandle handle, string fullPath)
    {
        var buffer = new char[512];
        while (true)
        {
            uint n;
            fixed (char* p = buffer)
            {
                n = Kernel32.GetFinalPathNameByHandle(handle, p, (uint)buffer.Length, Kernel32.FinalPathNormalizedDos);
            }

            if (n == 0)
            {
                throw new IOException("GetFinalPathNameByHandle failed.");
            }

            if (n < buffer.Length)
            {
                return string.Equals(StripExtendedPrefix(new string(buffer, 0, (int)n)), fullPath, StringComparison.OrdinalIgnoreCase);
            }

            buffer = new char[n];
        }
    }

    private static string StripExtendedPrefix(string path)
    {
        if (path.StartsWith(ExtendedUncPrefix, StringComparison.OrdinalIgnoreCase))
        {
            return @"\\" + path[ExtendedUncPrefix.Length..];
        }

        return path.StartsWith(ExtendedPrefix, StringComparison.Ordinal) ? path[ExtendedPrefix.Length..] : path;
    }

    // Owner and ACL of the file (from the open handle) and of its parent directory must only grant write to policy writers.
    private static bool HasInsecureAcl(FileStream stream, string fullPath)
    {
        var writers = AclInspector.PolicyWriters;
        if (AclInspector.FindViolation(stream.GetAccessControl(), writers) is not null)
        {
            return true;
        }

        var parent = new DirectoryInfo(Path.GetDirectoryName(fullPath)!);
        return AclInspector.FindViolation(parent.GetAccessControl(), writers) is not null;
    }

    private static SecureFileReadResult Fail(SecureFileError error) => new(error, null);
}
