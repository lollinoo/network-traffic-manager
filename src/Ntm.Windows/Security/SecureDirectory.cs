using System.Security.Principal;

namespace Ntm.Windows.Security;

public static class SecureDirectory
{
    // Returns null when the directory is safe to trust, otherwise a short reason. Never throws.
    public static string? Verify(string directory, IReadOnlySet<SecurityIdentifier> trustedWriters)
    {
        ArgumentNullException.ThrowIfNull(trustedWriters);
        if (string.IsNullOrWhiteSpace(directory))
        {
            return "directory path is empty";
        }

        try
        {
            var full = Path.GetFullPath(directory);
            if (!Directory.Exists(full))
            {
                return "directory does not exist";
            }

            for (var current = new DirectoryInfo(full); current is not null; current = current.Parent)
            {
                if ((current.Attributes & FileAttributes.ReparsePoint) != 0)
                {
                    return $"reparse point at {current.FullName}";
                }
            }

            return AclInspector.FindViolation(new DirectoryInfo(full).GetAccessControl(), trustedWriters);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException or InvalidOperationException)
        {
            return $"directory cannot be verified ({ex.GetType().Name})";
        }
    }
}
