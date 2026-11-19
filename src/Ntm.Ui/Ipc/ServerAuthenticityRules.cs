using System.IO;
using Ntm.Contracts;

namespace Ntm.Ui.Ipc;

// What the client could observe about the pipe server and the installed service; null = the query did not answer.
internal sealed record ServerFacts(
    uint? ServerSessionId,
    uint? ServerProcessId,
    bool ServiceInstalled,
    bool ServiceRunning,
    uint? ServiceProcessId,
    string? ServiceBinaryPathName,
    string? ServiceStartName,
    string? PipeOwnerSid);

internal sealed record ExpectedServer(
    string InstallDirectory,
    IReadOnlySet<string> AllowedStartNames,
    IReadOnlySet<string> AllowedOwnerSids)
{
    // InstallDirectory ends with a backslash so that "...\NetworkTrafficManagerEvil\" is not a match.
    public static ExpectedServer Production() => new(
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "CompanyX", "NetworkTrafficManager") + Path.DirectorySeparatorChar,
        new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "LocalSystem", @"NT SERVICE\" + IpcProtocol.ServiceName },
        new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "S-1-5-18", ServiceSid.For(IpcProtocol.ServiceName) });
}

internal static class ServerAuthenticityRules
{
    // Pure and fail-closed: only a complete, matching set of facts is Authentic.
    public static AuthenticityVerdict Evaluate(ServerFacts facts, ExpectedServer expected)
    {
        ArgumentNullException.ThrowIfNull(facts);
        ArgumentNullException.ThrowIfNull(expected);

        if (!facts.ServiceInstalled)
        {
            return AuthenticityVerdict.NotInstalled;
        }

        if (!facts.ServiceRunning)
        {
            return AuthenticityVerdict.NotRunning;
        }

        if (facts.ServerSessionId is not { } session
            || facts.ServerProcessId is not { } serverPid
            || facts.ServiceProcessId is not { } servicePid
            || facts.ServiceBinaryPathName is not { } binaryPath
            || facts.ServiceStartName is not { } startName
            || facts.PipeOwnerSid is not { } ownerSid)
        {
            return AuthenticityVerdict.QueryFailed;
        }

        if (session != 0)
        {
            return AuthenticityVerdict.WrongSession;
        }

        if (serverPid == 0 || serverPid != servicePid)
        {
            return AuthenticityVerdict.WrongProcess;
        }

        if (!IsTrustedBinaryPath(binaryPath, expected.InstallDirectory))
        {
            return AuthenticityVerdict.UntrustedBinaryPath;
        }

        if (!ContainsIgnoreCase(expected.AllowedStartNames, startName))
        {
            return AuthenticityVerdict.UntrustedAccount;
        }

        return ContainsIgnoreCase(expected.AllowedOwnerSids, ownerSid)
            ? AuthenticityVerdict.Authentic
            : AuthenticityVerdict.UntrustedOwner;
    }

    private static bool ContainsIgnoreCase(IReadOnlySet<string> allowed, string value)
    {
        return allowed.Any(a => string.Equals(a, value, StringComparison.OrdinalIgnoreCase));
    }

    // The ImagePath must be quoted (no unquoted-path hijack); the quoted part must be an already-normalized
    // absolute file path (no "..", forward slashes, trailing dots) strictly inside the install directory.
    private static bool IsTrustedBinaryPath(string binaryPath, string installDirectory)
    {
        if (binaryPath.Length < 3 || binaryPath[0] != '"')
        {
            return false;
        }

        var close = binaryPath.IndexOf('"', 1);
        if (close < 2 || (close + 1 < binaryPath.Length && !char.IsWhiteSpace(binaryPath[close + 1])))
        {
            return false;
        }

        var exe = binaryPath[1..close];
        return Path.IsPathFullyQualified(exe)
            && string.Equals(Path.GetFullPath(exe), exe, StringComparison.Ordinal)
            && exe.Length > installDirectory.Length
            && exe.StartsWith(installDirectory, StringComparison.OrdinalIgnoreCase);
    }
}
