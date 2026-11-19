using Ntm.Windows.Security;

namespace Ntm.Service.Hosting;

internal sealed record DirectoryCheck(string? Reason)
{
    public static DirectoryCheck Ok { get; } = new((string?)null);

    public bool IsOk => Reason is null;

    public static DirectoryCheck Insecure(string reason) => new(reason);
}

// T22: state\ and logs\ must not be redirected or writable by unprivileged users.
// SecureDirectory.Verify also reports a missing directory.
internal static class DataDirectoryGuard
{
    public static DirectoryCheck Check(string directory)
    {
        var reason = SecureDirectory.Verify(directory, AclInspector.StateWriters);
        return reason is null ? DirectoryCheck.Ok : DirectoryCheck.Insecure(reason);
    }
}
