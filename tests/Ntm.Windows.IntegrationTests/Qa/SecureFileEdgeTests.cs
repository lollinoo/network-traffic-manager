using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Extensions.Time.Testing;
using Ntm.Core.Policy;
using Ntm.Windows.IntegrationTests.TestSupport;
using Ntm.Windows.Policy;
using Ntm.Windows.Security;

namespace Ntm.Windows.IntegrationTests.Qa;

// Shared helpers for the secure-file edge tests. Everything happens in a throw-away temp directory.
internal static class SecureFileKit
{
    public const string PolicyName = "policy.json";

    public static string WritePolicy(string directory, string name = PolicyName, string content = "{}")
    {
        var path = Path.Combine(directory, name);
        File.WriteAllText(path, content);
        return path;
    }

    // Junctions need no privilege, so a failure here is a real test failure.
    public static void CreateJunction(string link, string target)
    {
        Assert.True(RunMkLink("/J", link, target), $"mklink /J failed for {link}");
        Assert.True(Directory.Exists(link));
    }

    public static void CreateHardLink(string link, string existing) =>
        Assert.True(RunMkLink("/H", link, existing), $"mklink /H failed for {link}");

    // Symbolic links need SeCreateSymbolicLink or developer mode: skip when the machine does not grant it.
    public static void CreateFileSymlinkOrSkip(string link, string target)
    {
        try
        {
            File.CreateSymbolicLink(link, target);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Assert.Skip("symbolic link privilege is not available on this machine");
        }
    }

    public static void AddAllowWrite(string path, WellKnownSidType sidType)
    {
        var sid = new SecurityIdentifier(sidType, null);
        var rule = new FileSystemAccessRule(sid, FileSystemRights.Write, AccessControlType.Allow);
        if (Directory.Exists(path))
        {
            var info = new DirectoryInfo(path);
            var security = info.GetAccessControl();
            security.AddAccessRule(rule);
            info.SetAccessControl(security);
        }
        else
        {
            var info = new FileInfo(path);
            var security = info.GetAccessControl();
            security.AddAccessRule(rule);
            info.SetAccessControl(security);
        }
    }

    // PolicyWriters plus the current user: lets a temp object created by the current user be "trusted" so the ACE check is what differs.
    public static IReadOnlySet<SecurityIdentifier> WritersWithCurrentUser()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var set = new HashSet<SecurityIdentifier>(AclInspector.PolicyWriters) { identity.User! };
        return set;
    }

    public static string? ShortPathOf(string path)
    {
        using var process = Process.Start(new ProcessStartInfo("cmd.exe", $"/c for %I in (\"{path}\") do @echo %~sI")
        {
            CreateNoWindow = true,
            UseShellExecute = false,
            RedirectStandardOutput = true,
        });
        Assert.NotNull(process);
        var output = process.StandardOutput.ReadToEnd().Trim();
        process.WaitForExit();
        return output.Contains('~', StringComparison.Ordinal) && !string.Equals(output, path, StringComparison.OrdinalIgnoreCase) ? output : null;
    }

    private static bool RunMkLink(string flag, string link, string target)
    {
        using var process = Process.Start(new ProcessStartInfo("cmd.exe", $"/c mklink {flag} \"{link}\" \"{target}\"")
        {
            CreateNoWindow = true,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        });
        Assert.NotNull(process);
        process.StandardOutput.ReadToEnd();
        process.StandardError.ReadToEnd();
        process.WaitForExit();
        return process.ExitCode == 0;
    }
}

// SPEC 13.1 / T22: SecureFileReader edge cases (tampering, aliases, locks, caps, hostile paths).
[Trait("Category", "Integration")]
public sealed class SecureFileReaderEdgeTests
{
    private static readonly SecureFileError[] PathRejections = [SecureFileError.Redirected, SecureFileError.Unreadable];

    // --- reparse points (junction / symlink) ---------------------------------------------------------------------

    [Fact]
    public void Read_ProtectedJunctionAncestorBelowRoot_ReturnsRedirected()
    {
        using var dir = new TempDirectory();
        var real = Directory.CreateDirectory(dir.Combine("real")).FullName;
        SecureFileKit.WritePolicy(real);
        var link = dir.Combine("linked");
        SecureFileKit.CreateJunction(link, real);

        var result = SecureFileReader.Read(Path.Combine(link, SecureFileKit.PolicyName), SecureFileMode.Protected, dir.FullPath);

        Assert.Equal(SecureFileError.Redirected, result.Error);
        Assert.Null(result.Content);
    }

    [Fact]
    public void Read_ProtectedTrustedRootItselfIsJunction_ReturnsRedirected()
    {
        using var dir = new TempDirectory();
        var real = Directory.CreateDirectory(dir.Combine("real")).FullName;
        SecureFileKit.WritePolicy(real);
        var rootLink = dir.Combine("rootlink");
        SecureFileKit.CreateJunction(rootLink, real);

        var result = SecureFileReader.Read(Path.Combine(rootLink, SecureFileKit.PolicyName), SecureFileMode.Protected, rootLink);

        Assert.Equal(SecureFileError.Redirected, result.Error);
    }

    [Fact]
    public void Read_ProtectedPolicyPathIsJunctionToDirectory_ReturnsRedirected()
    {
        using var dir = new TempDirectory();
        var other = Directory.CreateDirectory(dir.Combine("other")).FullName;
        var link = dir.Combine(SecureFileKit.PolicyName);
        SecureFileKit.CreateJunction(link, other);

        var result = SecureFileReader.Read(link, SecureFileMode.Protected, dir.FullPath);

        Assert.Equal(SecureFileError.Redirected, result.Error);
    }

    [Fact]
    public void Read_ProtectedDanglingFileSymlink_ReturnsRedirectedNotMissing()
    {
        using var dir = new TempDirectory();
        var link = dir.Combine(SecureFileKit.PolicyName);
        SecureFileKit.CreateFileSymlinkOrSkip(link, dir.Combine("does-not-exist.json"));

        var result = SecureFileReader.Read(link, SecureFileMode.Protected, dir.FullPath);

        Assert.Equal(SecureFileError.Redirected, result.Error);
    }

    [Fact]
    public void Read_ProtectedFileSymlinkToOutsideRoot_ReturnsRedirected()
    {
        using var dir = new TempDirectory();
        using var outside = new TempDirectory();
        var target = SecureFileKit.WritePolicy(outside.FullPath, "evil.json");
        var link = dir.Combine(SecureFileKit.PolicyName);
        SecureFileKit.CreateFileSymlinkOrSkip(link, target);

        var result = SecureFileReader.Read(link, SecureFileMode.Protected, dir.FullPath);

        Assert.Equal(SecureFileError.Redirected, result.Error);
        Assert.Null(result.Content);
    }

    // --- hard link -----------------------------------------------------------------------------------------------

    [Fact]
    public void Read_ProtectedHardLink_NeverReturnsContent()
    {
        // A hard link is not a reparse point: the shared security descriptor is what protects the data, so the
        // user-owned temp file must still be refused by the ACL check.
        using var dir = new TempDirectory();
        var target = SecureFileKit.WritePolicy(dir.FullPath, "target.json");
        var link = dir.Combine(SecureFileKit.PolicyName);
        SecureFileKit.CreateHardLink(link, target);

        var result = SecureFileReader.Read(link, SecureFileMode.Protected, dir.FullPath);

        Assert.Equal(SecureFileError.InsecureAcl, result.Error);
        Assert.Null(result.Content);
    }

    // --- path aliases --------------------------------------------------------------------------------------------

    [Theory]
    [InlineData("policy.json.")]
    [InlineData("policy.json ")]
    [InlineData("policy.json. ")]
    [InlineData("policy.json..")]
    public void Read_ProtectedTrailingDotOrSpaceAlias_IsRejectedBeforeTheAclCheck(string aliasName)
    {
        using var dir = new TempDirectory();
        SecureFileKit.WritePolicy(dir.FullPath);

        var result = SecureFileReader.Read(dir.FullPath + Path.DirectorySeparatorChar + aliasName, SecureFileMode.Protected, dir.FullPath);

        Assert.Contains(result.Error, PathRejections);
        Assert.Null(result.Content);
    }

    [Fact]
    public void Read_ProtectedTrailingDotDirectoryAlias_IsRejectedBeforeTheAclCheck()
    {
        using var dir = new TempDirectory();
        var sub = Directory.CreateDirectory(dir.Combine("sub")).FullName;
        SecureFileKit.WritePolicy(sub);

        var result = SecureFileReader.Read(sub + "." + Path.DirectorySeparatorChar + SecureFileKit.PolicyName, SecureFileMode.Protected, dir.FullPath);

        Assert.Contains(result.Error, PathRejections);
    }

    [Fact]
    public void Read_ProtectedShortNameAlias_IsRejectedBeforeTheAclCheck()
    {
        using var dir = new TempDirectory();
        var longDir = Directory.CreateDirectory(dir.Combine("ntm-long-directory-name-for-short-alias")).FullName;
        SecureFileKit.WritePolicy(longDir);
        var shortDir = SecureFileKit.ShortPathOf(longDir);
        if (shortDir is null)
        {
            Assert.Skip("8.3 short names are disabled on this volume");
        }

        var shortPath = Path.Combine(shortDir, SecureFileKit.PolicyName);
        var viaShortRoot = SecureFileReader.Read(shortPath, SecureFileMode.Protected, shortDir);
        var viaLongRoot = SecureFileReader.Read(shortPath, SecureFileMode.Protected, longDir);

        Assert.Contains(viaShortRoot.Error, PathRejections);
        Assert.Contains(viaLongRoot.Error, PathRejections);
        Assert.Null(viaShortRoot.Content);
        Assert.Null(viaLongRoot.Content);
    }

    [Fact]
    public void Read_ProtectedDifferentCasePath_IsNotFalselyRedirected()
    {
        // NTFS is case-insensitive: a case-only difference reaches the ACL check (and fails it for a temp file).
        using var dir = new TempDirectory();
        SecureFileKit.WritePolicy(dir.FullPath);
        var upper = Path.Combine(dir.FullPath.ToUpperInvariant(), SecureFileKit.PolicyName.ToUpperInvariant());

        var result = SecureFileReader.Read(upper, SecureFileMode.Protected, dir.FullPath);

        Assert.Equal(SecureFileError.InsecureAcl, result.Error);
    }

    [Fact]
    public void Read_ProtectedTrustedRootWithTrailingSeparator_ReachesTheAclCheck()
    {
        using var dir = new TempDirectory();
        var path = SecureFileKit.WritePolicy(dir.FullPath);

        var result = SecureFileReader.Read(path, SecureFileMode.Protected, dir.FullPath + Path.DirectorySeparatorChar);

        Assert.Equal(SecureFileError.InsecureAcl, result.Error);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Read_ProtectedPathEqualsTheRoot_ReturnsRedirected(bool trailingSeparator)
    {
        using var dir = new TempDirectory();
        var path = trailingSeparator ? dir.FullPath + Path.DirectorySeparatorChar : dir.FullPath;

        var result = SecureFileReader.Read(path, SecureFileMode.Protected, dir.FullPath);

        Assert.Equal(SecureFileError.Redirected, result.Error);
    }

    [Fact]
    public void Read_ProtectedExtendedPrefixPath_IsNeverReadAsTheTrustedFile()
    {
        using var dir = new TempDirectory();
        var path = SecureFileKit.WritePolicy(dir.FullPath);

        var result = SecureFileReader.Read(@"\\?\" + path, SecureFileMode.Protected, dir.FullPath);

        Assert.Contains(result.Error, PathRejections);
        Assert.Null(result.Content);
    }

    [Fact]
    public void Read_ProtectedAlternateDataStream_IsNeverReturned()
    {
        using var dir = new TempDirectory();
        var path = SecureFileKit.WritePolicy(dir.FullPath);
        File.WriteAllText(path + ":hidden", "{\"evil\":true}");

        var result = SecureFileReader.Read(path + ":hidden", SecureFileMode.Protected, dir.FullPath);

        Assert.NotEqual(SecureFileError.None, result.Error);
        Assert.Null(result.Content);
    }

    [Theory]
    [InlineData("NUL")]
    [InlineData("CON")]
    [InlineData("COM1")]
    [InlineData("AUX.json")]
    public void Read_ProtectedReservedDeviceName_NeverThrowsNorSucceeds(string name)
    {
        using var dir = new TempDirectory();

        var result = SecureFileReader.Read(Path.Combine(dir.FullPath, name), SecureFileMode.Protected, dir.FullPath);

        Assert.NotEqual(SecureFileError.None, result.Error);
        Assert.Null(result.Content);
    }

    [Fact]
    public void Read_ProtectedMissingFileInExistingRoot_ReturnsMissing()
    {
        using var dir = new TempDirectory();

        var result = SecureFileReader.Read(dir.Combine(SecureFileKit.PolicyName), SecureFileMode.Protected, dir.FullPath);

        Assert.Equal(SecureFileError.Missing, result.Error);
    }

    [Fact]
    public void Read_ProtectedMissingRootDirectory_ReturnsMissing()
    {
        using var dir = new TempDirectory();
        var root = dir.Combine("no-such-root");

        var result = SecureFileReader.Read(Path.Combine(root, SecureFileKit.PolicyName), SecureFileMode.Protected, root);

        Assert.Equal(SecureFileError.Missing, result.Error);
    }

    // --- hostile input -------------------------------------------------------------------------------------------

    [Theory]
    [InlineData(SecureFileMode.Protected)]
    [InlineData(SecureFileMode.Unprotected)]
    public void Read_EmptyPath_ReturnsUnreadable(SecureFileMode mode)
    {
        using var dir = new TempDirectory();

        var result = SecureFileReader.Read(string.Empty, mode, dir.FullPath);

        Assert.Equal(SecureFileError.Unreadable, result.Error);
    }

    [Theory]
    [InlineData("pol*icy.json")]
    [InlineData("pol?icy.json")]
    [InlineData("pol|icy.json")]
    [InlineData("pol<icy.json")]
    [InlineData("pol\0icy.json")]
    public void Read_IllegalCharactersInName_ReturnsAFailureCodeWithoutThrowing(string name)
    {
        using var dir = new TempDirectory();
        SecureFileError[] acceptable = [SecureFileError.Missing, SecureFileError.Unreadable];

        var unprotected = SecureFileReader.Read(Path.Combine(dir.FullPath, name), SecureFileMode.Unprotected, dir.FullPath);
        var protectedRead = SecureFileReader.Read(Path.Combine(dir.FullPath, name), SecureFileMode.Protected, dir.FullPath);

        Assert.Contains(unprotected.Error, acceptable);
        Assert.Contains(protectedRead.Error, new[] { SecureFileError.Missing, SecureFileError.Unreadable, SecureFileError.Redirected });
        Assert.Null(unprotected.Content);
        Assert.Null(protectedRead.Content);
    }

    [Fact]
    public void Read_DirectoryPassedAsFile_ReturnsUnreadable()
    {
        using var dir = new TempDirectory();
        var sub = Directory.CreateDirectory(dir.Combine(SecureFileKit.PolicyName)).FullName;

        var result = SecureFileReader.Read(sub, SecureFileMode.Unprotected, dir.FullPath);

        Assert.Equal(SecureFileError.Unreadable, result.Error);
        Assert.Null(result.Content);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(int.MinValue)]
    public void Read_NonPositiveMaxBytes_Throws(int maxBytes)
    {
        using var dir = new TempDirectory();

        Assert.Throws<ArgumentOutOfRangeException>(() => SecureFileReader.Read(dir.Combine("p.json"), SecureFileMode.Unprotected, dir.FullPath, maxBytes));
    }

    [Fact]
    public void Read_NullPathOrRoot_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => SecureFileReader.Read(null!, SecureFileMode.Unprotected, "C:\\"));
        Assert.Throws<ArgumentNullException>(() => SecureFileReader.Read("C:\\x", SecureFileMode.Unprotected, null!));
    }

    // --- size cap boundaries -------------------------------------------------------------------------------------

    [Fact]
    public void Read_FileOneByteOverCap_ReturnsTooLargeWithoutContent()
    {
        using var dir = new TempDirectory();
        var path = dir.Combine(SecureFileKit.PolicyName);
        File.WriteAllBytes(path, new byte[256 * 1024 + 1]);

        var result = SecureFileReader.Read(path, SecureFileMode.Unprotected, dir.FullPath);

        Assert.Equal(SecureFileError.TooLarge, result.Error);
        Assert.Null(result.Content);
    }

    [Fact]
    public void Read_MaxBytesOne_AcceptsOneByteAndRefusesTwo()
    {
        using var dir = new TempDirectory();
        var one = dir.Combine("one.json");
        var two = dir.Combine("two.json");
        File.WriteAllBytes(one, [(byte)'{']);
        File.WriteAllBytes(two, [(byte)'{', (byte)'}']);

        var ok = SecureFileReader.Read(one, SecureFileMode.Unprotected, dir.FullPath, maxBytes: 1);
        var tooLarge = SecureFileReader.Read(two, SecureFileMode.Unprotected, dir.FullPath, maxBytes: 1);

        Assert.Equal(SecureFileError.None, ok.Error);
        Assert.Equal(new[] { (byte)'{' }, ok.Content);
        Assert.Equal(SecureFileError.TooLarge, tooLarge.Error);
    }

    [Fact]
    public void Read_FileLargerThanInt32_ReturnsTooLargeWithoutAllocating()
    {
        using var dir = new TempDirectory();
        var path = dir.Combine(SecureFileKit.PolicyName);
        try
        {
            using var stream = new FileStream(path, FileMode.Create, FileAccess.Write);
            stream.SetLength((long)int.MaxValue + 1);
        }
        catch (IOException)
        {
            Assert.Skip("not enough disk space for a 2 GiB sparse test file");
        }

        var result = SecureFileReader.Read(path, SecureFileMode.Unprotected, dir.FullPath);

        Assert.Equal(SecureFileError.TooLarge, result.Error);
        Assert.Null(result.Content);
    }

    [Fact]
    public void Read_ReadOnlyAttributeFile_ReturnsContent()
    {
        using var dir = new TempDirectory();
        var path = SecureFileKit.WritePolicy(dir.FullPath);
        File.SetAttributes(path, FileAttributes.ReadOnly);
        try
        {
            var result = SecureFileReader.Read(path, SecureFileMode.Unprotected, dir.FullPath);

            Assert.Equal(SecureFileError.None, result.Error);
            Assert.Equal("{}"u8.ToArray(), result.Content);
        }
        finally
        {
            File.SetAttributes(path, FileAttributes.Normal);
        }
    }

    // --- locks and concurrent modification -----------------------------------------------------------------------

    [Fact]
    public void Read_ByteRangeLockedByAnotherHandle_ReturnsBusy()
    {
        using var dir = new TempDirectory();
        var path = SecureFileKit.WritePolicy(dir.FullPath, content: "{\"a\":1}");
        using var holder = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        holder.Lock(0, holder.Length);

        var result = SecureFileReader.Read(path, SecureFileMode.Unprotected, dir.FullPath);

        Assert.Equal(SecureFileError.Busy, result.Error);
        Assert.Null(result.Content);
    }

    [Fact]
    public void Read_OtherReaderWithShareRead_StillReturnsContent()
    {
        using var dir = new TempDirectory();
        var path = SecureFileKit.WritePolicy(dir.FullPath);
        using var otherReader = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);

        var result = SecureFileReader.Read(path, SecureFileMode.Unprotected, dir.FullPath);

        Assert.Equal(SecureFileError.None, result.Error);
    }

    [Fact]
    public void Read_FileDeletedWhileAnotherHandleStaysOpen_ReturnsMissingOrUnreadable()
    {
        using var dir = new TempDirectory();
        var path = SecureFileKit.WritePolicy(dir.FullPath);
        using var holder = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        File.Delete(path);

        var result = SecureFileReader.Read(path, SecureFileMode.Unprotected, dir.FullPath);

        Assert.Contains(result.Error, new[] { SecureFileError.Missing, SecureFileError.Unreadable });
        Assert.Null(result.Content);
    }

    [Fact]
    public async Task Read_WriterRewritingTheFileInALoop_NeverReturnsTornContent()
    {
        using var dir = new TempDirectory();
        var path = dir.Combine(SecureFileKit.PolicyName);
        var a = new string('A', 4096);
        var b = new string('B', 8192);
        File.WriteAllText(path, a);
        using var stop = new CancellationTokenSource();
        var writer = Task.Run(
            () =>
            {
                var flip = false;
                while (!stop.IsCancellationRequested)
                {
                    try
                    {
                        File.WriteAllText(path, flip ? a : b);
                    }
                    catch (IOException)
                    {
                        // reader holds the file: try again
                    }
                    catch (UnauthorizedAccessException)
                    {
                        // transient access denial while the reader holds the file
                    }

                    flip = !flip;
                    Thread.Sleep(1);
                }
            },
            CancellationToken.None);

        var sawContent = false;
        try
        {
            for (var i = 0; i < 400; i++)
            {
                var result = SecureFileReader.Read(path, SecureFileMode.Unprotected, dir.FullPath);
                if (result.Error == SecureFileError.None)
                {
                    sawContent = true;
                    AssertUniform(result.Content!, [4096, 8192]);
                }
                else
                {
                    Assert.Equal(SecureFileError.Busy, result.Error);
                    Assert.Null(result.Content);
                }
            }
        }
        finally
        {
            await stop.CancelAsync();
            await writer;
        }

        Assert.True(sawContent, "the reader never observed a complete file");
    }

    [Fact]
    public async Task Read_FileReplacedByMoveInALoop_NeverReturnsMixedContent()
    {
        using var dir = new TempDirectory();
        var path = dir.Combine(SecureFileKit.PolicyName);
        var a = new string('A', 2048);
        var b = new string('B', 6000);
        File.WriteAllText(path, a);
        using var stop = new CancellationTokenSource();
        var writer = Task.Run(
            () =>
            {
                var flip = false;
                while (!stop.IsCancellationRequested)
                {
                    var staging = dir.Combine("staging.tmp");
                    try
                    {
                        File.WriteAllText(staging, flip ? a : b);
                        File.Move(staging, path, overwrite: true);
                    }
                    catch (IOException)
                    {
                        // reader holds the destination: the replacement is refused, retry
                    }
                    catch (UnauthorizedAccessException)
                    {
                        // an open handle without FileShare.Delete makes the replace fail with access denied
                    }

                    flip = !flip;
                    Thread.Sleep(1);
                }
            },
            CancellationToken.None);

        SecureFileError[] acceptableFailures = [SecureFileError.Busy, SecureFileError.Missing, SecureFileError.Unreadable];
        try
        {
            for (var i = 0; i < 400; i++)
            {
                var result = SecureFileReader.Read(path, SecureFileMode.Unprotected, dir.FullPath);
                if (result.Error == SecureFileError.None)
                {
                    AssertUniform(result.Content!, [2048, 6000]);
                }
                else
                {
                    Assert.Contains(result.Error, acceptableFailures);
                    Assert.Null(result.Content);
                }
            }
        }
        finally
        {
            await stop.CancelAsync();
            await writer;
        }
    }

    // --- positive control against a real, OS-protected file (read-only) ----------------------------------------------

    [Fact]
    public void Read_ProtectedOsOwnedHostsFile_WhenTheAclIsStrictReturnsContent()
    {
        var etc = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "drivers", "etc");
        var hosts = Path.Combine(etc, "hosts");
        if (!File.Exists(hosts))
        {
            Assert.Skip("hosts file not present");
        }

        var result = SecureFileReader.Read(hosts, SecureFileMode.Protected, etc);

        if (result.Error is SecureFileError.InsecureAcl or SecureFileError.Unreadable or SecureFileError.Empty or SecureFileError.Busy)
        {
            Assert.Skip($"hosts file is not protected on this machine ({result.Error})");
        }

        Assert.Equal(SecureFileError.None, result.Error);
        Assert.Equal(File.ReadAllBytes(hosts), result.Content);
    }

    private static void AssertUniform(byte[] content, int[] allowedLengths)
    {
        Assert.Contains(content.Length, allowedLengths);
        Assert.All(content, value => Assert.Equal(content[0], value));
    }
}

// SPEC 9.2 / 13.1: pure ACL evaluation edge cases and real-ACL directory verification.
[Trait("Category", "Integration")]
public sealed class AclInspectorEdgeTests
{
    private const string Header = "O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)";

    private static FileSecurity File(string sddl)
    {
        var sd = new FileSecurity();
        sd.SetSecurityDescriptorSddlForm(sddl);
        return sd;
    }

    private static DirectorySecurity Dir(string sddl)
    {
        var sd = new DirectorySecurity();
        sd.SetSecurityDescriptorSddlForm(sddl);
        return sd;
    }

    [Theory]
    [InlineData("WD")]
    [InlineData("AU")]
    [InlineData("IU")]
    [InlineData("NU")]
    [InlineData("BG")]
    [InlineData("AN")]
    [InlineData("AC")]
    [InlineData("S-1-5-21-111-222-333-1001")]
    public void FindViolation_WriteGrantedToUntrustedPrincipal_ReturnsReason(string principal)
    {
        Assert.NotNull(AclInspector.FindViolation(File(Header + $"(A;;FW;;;{principal})"), AclInspector.PolicyWriters));
    }

    [Theory]
    [InlineData("FR")]
    [InlineData("FRFX")]
    [InlineData("GR")]
    [InlineData("GX")]
    [InlineData("0x20000")]
    [InlineData("0x100000")]
    [InlineData("0x80")]
    [InlineData("0x8")]
    public void FindViolation_ReadOnlyRightsForEveryone_ReturnsNull(string rights)
    {
        Assert.Null(AclInspector.FindViolation(File(Header + $"(A;;{rights};;;WD)"), AclInspector.PolicyWriters));
    }

    [Fact]
    public void FindViolation_NullDacl_IsReportedBecauseItGrantsEveryoneFullAccess()
    {
        // D:NO_ACCESS_CONTROL is a NULL DACL: every principal gets full access to the object.
        var sd = File("O:SYG:SYD:NO_ACCESS_CONTROL");

        Assert.NotNull(AclInspector.FindViolation(sd, AclInspector.PolicyWriters));
    }

    [Fact]
    public void FindViolation_EmptyDacl_ReturnsNull()
    {
        // An empty DACL denies everyone but the owner; it is not a tampering risk.
        Assert.Null(AclInspector.FindViolation(File("O:SYG:SYD:P"), AclInspector.PolicyWriters));
    }

    [Fact]
    public void FindViolation_DenyAceDoesNotMaskALaterAllow_ReturnsReason()
    {
        var sd = File(Header + "(D;;FW;;;WD)(A;;FW;;;WD)");

        Assert.NotNull(AclInspector.FindViolation(sd, AclInspector.PolicyWriters));
    }

    [Fact]
    public void FindViolation_EveryoneOwner_ReportsTheOwner()
    {
        var reason = AclInspector.FindViolation(File("O:WDG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)"), AclInspector.PolicyWriters);

        Assert.NotNull(reason);
        Assert.Contains("S-1-1-0", reason, StringComparison.Ordinal);
    }

    [Fact]
    public void FindViolation_UntrustedPrincipalWithWrite_NamesThePrincipal()
    {
        var reason = AclInspector.FindViolation(File(Header + "(A;;FW;;;WD)"), AclInspector.PolicyWriters);

        Assert.NotNull(reason);
        Assert.Contains("S-1-1-0", reason, StringComparison.Ordinal);
    }

    [Fact]
    public void FindViolation_EmptyTrustedSet_RejectsEvenAnAdministratorOwnedObject()
    {
        Assert.NotNull(AclInspector.FindViolation(File(Header), new HashSet<SecurityIdentifier>()));
    }

    [Fact]
    public void FindViolation_ChildOnlyInheritableWriteOnDirectory_ReturnsNull()
    {
        // CI|IO: applies to subdirectories only, never to the directory itself.
        var sd = Dir(Header + "(A;CIIO;FW;;;WD)");

        Assert.Null(AclInspector.FindViolation(sd, AclInspector.PolicyWriters));
    }

    [Fact]
    public void FindViolation_NullArguments_Throw()
    {
        Assert.Throws<ArgumentNullException>(() => AclInspector.FindViolation(null!, AclInspector.PolicyWriters));
        Assert.Throws<ArgumentNullException>(() => AclInspector.FindViolation(File(Header), null!));
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void ServiceSid_BlankName_Throws(string name)
    {
        Assert.Throws<ArgumentException>(() => AclInspector.ServiceSid(name));
    }

    [Fact]
    public void ServiceSid_NullName_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => AclInspector.ServiceSid(null!));
    }

    [Fact]
    public void FindViolation_RealTempFileWithEveryoneWriteAce_IsFlaggedAgainstATrustedCurrentUser()
    {
        using var dir = new TempDirectory();
        var path = SecureFileKit.WritePolicy(dir.FullPath);
        var trusted = SecureFileKit.WritersWithCurrentUser();
        var baseline = AclInspector.FindViolation(new FileInfo(path).GetAccessControl(), trusted);
        if (baseline is not null)
        {
            Assert.Skip($"temp directory ACL is not a clean baseline: {baseline}");
        }

        SecureFileKit.AddAllowWrite(path, WellKnownSidType.WorldSid);

        var reason = AclInspector.FindViolation(new FileInfo(path).GetAccessControl(), trusted);
        Assert.NotNull(reason);
        Assert.Contains("S-1-1-0", reason, StringComparison.Ordinal);
    }

    [Fact]
    public void FindViolation_RealTempFileWithUsersWriteAce_IsFlaggedAgainstATrustedCurrentUser()
    {
        using var dir = new TempDirectory();
        var path = SecureFileKit.WritePolicy(dir.FullPath);
        var trusted = SecureFileKit.WritersWithCurrentUser();
        if (AclInspector.FindViolation(new FileInfo(path).GetAccessControl(), trusted) is { } baseline)
        {
            Assert.Skip($"temp directory ACL is not a clean baseline: {baseline}");
        }

        SecureFileKit.AddAllowWrite(path, WellKnownSidType.BuiltinUsersSid);

        var reason = AclInspector.FindViolation(new FileInfo(path).GetAccessControl(), trusted);
        Assert.NotNull(reason);
        Assert.Contains("S-1-5-32-545", reason, StringComparison.Ordinal);
    }
}

// SecureDirectory.Verify: hostile inputs and real-ACL directory checks (temp directory only, never touches machine config).
[Trait("Category", "Integration")]
public sealed class SecureDirectoryEdgeTests
{
    [Fact]
    public void Verify_NullTrustedWriters_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => SecureDirectory.Verify(Path.GetTempPath(), null!));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void Verify_BlankDirectory_ReturnsReasonWithoutThrowing(string? directory)
    {
        Assert.NotNull(SecureDirectory.Verify(directory!, AclInspector.StateWriters));
    }

    [Fact]
    public void Verify_PathContainingNulCharacter_ReturnsReasonWithoutThrowing()
    {
        Assert.NotNull(SecureDirectory.Verify("C:\\ntm\0evil", AclInspector.StateWriters));
    }

    [Fact]
    public void Verify_PathIsAFile_ReturnsReason()
    {
        using var dir = new TempDirectory();
        var file = SecureFileKit.WritePolicy(dir.FullPath);

        Assert.NotNull(SecureDirectory.Verify(file, AclInspector.StateWriters));
    }

    [Fact]
    public void Verify_DanglingJunction_ReturnsReason()
    {
        using var dir = new TempDirectory();
        var target = Directory.CreateDirectory(dir.Combine("target")).FullName;
        var link = dir.Combine("link");
        SecureFileKit.CreateJunction(link, target);
        Directory.Delete(target);

        Assert.NotNull(SecureDirectory.Verify(link, AclInspector.StateWriters));

        Directory.Delete(link);
    }

    [Fact]
    public void Verify_TrailingDotAlias_GivesTheSameVerdictAsTheNormalizedPath()
    {
        using var dir = new TempDirectory();
        var trusted = SecureFileKit.WritersWithCurrentUser();

        Assert.Equal(SecureDirectory.Verify(dir.FullPath, trusted), SecureDirectory.Verify(dir.FullPath + ".", trusted));
    }

    [Fact]
    public void Verify_RealTempDirectoryWithEveryoneWriteAce_ReturnsReasonNamingEveryone()
    {
        using var dir = new TempDirectory();
        var trusted = SecureFileKit.WritersWithCurrentUser();
        if (SecureDirectory.Verify(dir.FullPath, trusted) is { } baseline)
        {
            Assert.Skip($"temp directory ACL is not a clean baseline: {baseline}");
        }

        SecureFileKit.AddAllowWrite(dir.FullPath, WellKnownSidType.WorldSid);

        var reason = SecureDirectory.Verify(dir.FullPath, trusted);
        Assert.NotNull(reason);
        Assert.Contains("S-1-1-0", reason, StringComparison.Ordinal);
    }

    [Fact]
    public void Verify_RealTempDirectoryWithUsersWriteAce_ReturnsReasonNamingUsers()
    {
        using var dir = new TempDirectory();
        var trusted = SecureFileKit.WritersWithCurrentUser();
        if (SecureDirectory.Verify(dir.FullPath, trusted) is { } baseline)
        {
            Assert.Skip($"temp directory ACL is not a clean baseline: {baseline}");
        }

        SecureFileKit.AddAllowWrite(dir.FullPath, WellKnownSidType.BuiltinUsersSid);

        var reason = SecureDirectory.Verify(dir.FullPath, trusted);
        Assert.NotNull(reason);
        Assert.Contains("S-1-5-32-545", reason, StringComparison.Ordinal);
    }
}

// FilePolicySource: the SecureFileError -> PolicySourceStatus mapping for tampering and failure paths (SPEC 13.1).
[Trait("Category", "Integration")]
public sealed class FilePolicySourceEdgeTests
{
    private static readonly PolicySourceStatus[] NeverOk = [PolicySourceStatus.ReadError, PolicySourceStatus.Untrusted, PolicySourceStatus.NotFound];

    private static FilePolicySource Source(string path, SecureFileMode mode, string root, TimeProvider? time = null) =>
        new(path, mode, root, time ?? TimeProvider.System);

    [Fact]
    public async Task ReadAsync_ProtectedJunctionAncestor_UntrustedWithEmptyContent()
    {
        using var dir = new TempDirectory();
        var real = Directory.CreateDirectory(dir.Combine("real")).FullName;
        SecureFileKit.WritePolicy(real);
        var link = dir.Combine("linked");
        SecureFileKit.CreateJunction(link, real);

        var data = await Source(Path.Combine(link, SecureFileKit.PolicyName), SecureFileMode.Protected, dir.FullPath).ReadAsync(TestContext.Current.CancellationToken);

        Assert.Equal(PolicySourceStatus.Untrusted, data.Status);
        Assert.True(data.Content.IsEmpty);
        Assert.Equal(SignatureStatus.NotPresent, data.Signature);
    }

    [Fact]
    public async Task ReadAsync_ProtectedHardLink_UntrustedWithEmptyContent()
    {
        using var dir = new TempDirectory();
        var target = SecureFileKit.WritePolicy(dir.FullPath, "target.json");
        var link = dir.Combine(SecureFileKit.PolicyName);
        SecureFileKit.CreateHardLink(link, target);

        var data = await Source(link, SecureFileMode.Protected, dir.FullPath).ReadAsync(TestContext.Current.CancellationToken);

        Assert.Equal(PolicySourceStatus.Untrusted, data.Status);
        Assert.True(data.Content.IsEmpty);
    }

    [Theory]
    [InlineData(WellKnownSidType.WorldSid)]
    [InlineData(WellKnownSidType.BuiltinUsersSid)]
    public async Task ReadAsync_ProtectedFileWithEveryoneOrUsersWriteAce_UntrustedWithEmptyContent(WellKnownSidType writer)
    {
        using var dir = new TempDirectory();
        var path = SecureFileKit.WritePolicy(dir.FullPath);
        SecureFileKit.AddAllowWrite(path, writer);

        var data = await Source(path, SecureFileMode.Protected, dir.FullPath).ReadAsync(TestContext.Current.CancellationToken);

        Assert.Equal(PolicySourceStatus.Untrusted, data.Status);
        Assert.True(data.Content.IsEmpty);
    }

    [Fact]
    public async Task ReadAsync_ProtectedDanglingFileSymlink_Untrusted()
    {
        using var dir = new TempDirectory();
        var link = dir.Combine(SecureFileKit.PolicyName);
        SecureFileKit.CreateFileSymlinkOrSkip(link, dir.Combine("gone.json"));

        var data = await Source(link, SecureFileMode.Protected, dir.FullPath).ReadAsync(TestContext.Current.CancellationToken);

        Assert.Equal(PolicySourceStatus.Untrusted, data.Status);
    }

    [Fact]
    public async Task ReadAsync_ProtectedPathOutsideRoot_Untrusted()
    {
        using var dir = new TempDirectory();
        using var other = new TempDirectory();
        var path = SecureFileKit.WritePolicy(other.FullPath);

        var data = await Source(path, SecureFileMode.Protected, dir.FullPath).ReadAsync(TestContext.Current.CancellationToken);

        Assert.Equal(PolicySourceStatus.Untrusted, data.Status);
        Assert.True(data.Content.IsEmpty);
    }

    [Fact]
    public async Task ReadAsync_ProtectedMissingFile_NotFound()
    {
        using var dir = new TempDirectory();

        var data = await Source(dir.Combine(SecureFileKit.PolicyName), SecureFileMode.Protected, dir.FullPath).ReadAsync(TestContext.Current.CancellationToken);

        Assert.Equal(PolicySourceStatus.NotFound, data.Status);
        Assert.True(data.Content.IsEmpty);
    }

    [Fact]
    public async Task ReadAsync_ProtectedMissingRootDirectory_NotFound()
    {
        using var dir = new TempDirectory();
        var root = dir.Combine("missing-root");

        var data = await Source(Path.Combine(root, SecureFileKit.PolicyName), SecureFileMode.Protected, root).ReadAsync(TestContext.Current.CancellationToken);

        Assert.Equal(PolicySourceStatus.NotFound, data.Status);
    }

    [Theory]
    [InlineData("policy.json.")]
    [InlineData("policy.json ")]
    public async Task ReadAsync_ProtectedTrailingDotOrSpaceAlias_NeverOk(string aliasName)
    {
        using var dir = new TempDirectory();
        SecureFileKit.WritePolicy(dir.FullPath);

        var data = await Source(dir.FullPath + Path.DirectorySeparatorChar + aliasName, SecureFileMode.Protected, dir.FullPath).ReadAsync(TestContext.Current.CancellationToken);

        Assert.Contains(data.Status, NeverOk);
        Assert.True(data.Content.IsEmpty);
    }

    [Fact]
    public async Task ReadAsync_ProtectedAlternateDataStream_NeverOk()
    {
        using var dir = new TempDirectory();
        var path = SecureFileKit.WritePolicy(dir.FullPath);
        File.WriteAllText(path + ":hidden", "{\"evil\":true}");

        var data = await Source(path + ":hidden", SecureFileMode.Protected, dir.FullPath).ReadAsync(TestContext.Current.CancellationToken);

        Assert.Contains(data.Status, NeverOk);
        Assert.True(data.Content.IsEmpty);
    }

    [Fact]
    public async Task ReadAsync_ProtectedExclusivelyLocked_ReadErrorAfterTheSingleRetry()
    {
        using var dir = new TempDirectory();
        var path = SecureFileKit.WritePolicy(dir.FullPath);
        var time = new FakeTimeProvider();
        using var locked = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None);

        var pending = Source(path, SecureFileMode.Protected, dir.FullPath, time).ReadAsync(TestContext.Current.CancellationToken);
        time.Advance(TimeSpan.FromMilliseconds(500));
        var data = await pending;

        Assert.Equal(PolicySourceStatus.ReadError, data.Status);
        Assert.True(data.Content.IsEmpty);
    }

    [Fact]
    public async Task ReadAsync_ByteRangeLocked_ReadErrorAfterTheSingleRetry()
    {
        using var dir = new TempDirectory();
        var path = SecureFileKit.WritePolicy(dir.FullPath, content: "{\"a\":1}");
        var time = new FakeTimeProvider();
        using var holder = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        holder.Lock(0, holder.Length);

        var pending = Source(path, SecureFileMode.Unprotected, dir.FullPath, time).ReadAsync(TestContext.Current.CancellationToken);
        Assert.False(pending.IsCompleted);
        time.Advance(TimeSpan.FromMilliseconds(500));
        var data = await pending;

        Assert.Equal(PolicySourceStatus.ReadError, data.Status);
    }

    [Fact]
    public async Task ReadAsync_ByteRangeUnlockedDuringTheRetryDelay_Ok()
    {
        using var dir = new TempDirectory();
        var path = SecureFileKit.WritePolicy(dir.FullPath, content: "{\"a\":1}");
        var time = new FakeTimeProvider();
        var holder = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        holder.Lock(0, holder.Length);

        var pending = Source(path, SecureFileMode.Unprotected, dir.FullPath, time).ReadAsync(TestContext.Current.CancellationToken);
        Assert.False(pending.IsCompleted);
        await holder.DisposeAsync();
        time.Advance(TimeSpan.FromMilliseconds(500));
        var data = await pending;

        Assert.Equal(PolicySourceStatus.Ok, data.Status);
        Assert.Equal("{\"a\":1}"u8.ToArray(), data.Content.ToArray());
    }

    [Fact]
    public async Task ReadAsync_DanglingFileSymlinkUnprotected_NotFound()
    {
        using var dir = new TempDirectory();
        var link = dir.Combine(SecureFileKit.PolicyName);
        SecureFileKit.CreateFileSymlinkOrSkip(link, dir.Combine("gone.json"));

        var data = await Source(link, SecureFileMode.Unprotected, dir.FullPath).ReadAsync(TestContext.Current.CancellationToken);

        Assert.Equal(PolicySourceStatus.NotFound, data.Status);
    }

    [Fact]
    public async Task ReadAsync_DirectoryAsPolicyPath_ReadError()
    {
        using var dir = new TempDirectory();
        var sub = Directory.CreateDirectory(dir.Combine(SecureFileKit.PolicyName)).FullName;

        var data = await Source(sub, SecureFileMode.Unprotected, dir.FullPath).ReadAsync(TestContext.Current.CancellationToken);

        Assert.Equal(PolicySourceStatus.ReadError, data.Status);
        Assert.True(data.Content.IsEmpty);
    }

    [Fact]
    public async Task ReadAsync_AlreadyCancelledToken_Throws()
    {
        using var dir = new TempDirectory();
        var path = SecureFileKit.WritePolicy(dir.FullPath);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Source(path, SecureFileMode.Unprotected, dir.FullPath).ReadAsync(cts.Token));
    }

    [Fact]
    public async Task ReadAsync_UnprotectedBomAndBinaryBytes_ReturnedVerbatim()
    {
        using var dir = new TempDirectory();
        var path = dir.Combine(SecureFileKit.PolicyName);
        byte[] bytes = [0xEF, 0xBB, 0xBF, 0x00, 0xFF, 0xFE, (byte)'{'];
        await File.WriteAllBytesAsync(path, bytes, TestContext.Current.CancellationToken);

        var data = await Source(path, SecureFileMode.Unprotected, dir.FullPath).ReadAsync(TestContext.Current.CancellationToken);

        Assert.Equal(PolicySourceStatus.Ok, data.Status);
        Assert.Equal(bytes, data.Content.ToArray());
    }
}

// Needs elevation: builds a real admin-owned, write-protected directory so the Protected success path and ACL flips
// can be proven. Operates only inside a throw-away temp directory.
[Trait("Category", "Lab")]
public sealed class ProtectedLocationLabTests
{
    private const string ProtectedSddl = "O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)";

    [Fact(Explicit = true)]
    public void Read_AdminOwnedProtectedDirectory_ReturnsContentUntilUsersGetWrite()
    {
        using var identity = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
        {
            Assert.Skip("requires an elevated administrator session");
        }

        var root = Path.Combine(Path.GetTempPath(), "ntm-lab-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            var security = new DirectorySecurity();
            security.SetSecurityDescriptorSddlForm(ProtectedSddl);
            new DirectoryInfo(root).SetAccessControl(security);
            var file = SecureFileKit.WritePolicy(root);
            var fileSecurity = new FileSecurity();
            fileSecurity.SetSecurityDescriptorSddlForm("O:BAG:SYD:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;BU)");
            new FileInfo(file).SetAccessControl(fileSecurity);

            var clean = SecureFileReader.Read(file, SecureFileMode.Protected, root);
            SecureFileKit.AddAllowWrite(file, WellKnownSidType.BuiltinUsersSid);
            var tampered = SecureFileReader.Read(file, SecureFileMode.Protected, root);

            Assert.Equal(SecureFileError.None, clean.Error);
            Assert.Equal("{}"u8.ToArray(), clean.Content);
            Assert.Equal(SecureFileError.InsecureAcl, tampered.Error);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }
}
