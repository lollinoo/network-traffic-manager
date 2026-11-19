using System.Security.Principal;
using Ntm.Contracts;

namespace Ntm.Service.Ipc;

public sealed class PipeServerOptions
{
    // PipeName and IoTimeout are for tests only (InternalsVisibleTo).
    public string PipeName { get; internal init; } = IpcProtocol.PipeName;

    public TimeSpan IoTimeout { get; internal init; } = IpcProtocol.Timeout;

    public int MaxConcurrentSessions { get; init; } = 8;

    public int MaxSessionsPerSid { get; init; } = 2;

    public IReadOnlyList<SecurityIdentifier> PolicyAdminSids { get; init; } =
        [new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null)];
}
