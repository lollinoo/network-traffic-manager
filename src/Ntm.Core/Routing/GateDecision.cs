using Ntm.Core.Codes;

namespace Ntm.Core.Routing;

public enum GateBlocker
{
    NoPolicy, PolicyInvalid, KillSwitch, AuthorizationExpired, DiagnosticsOnlyMode, ModeCapped, VpnStateUnknown,
    VpnNotConnected, NetworkNotIdentified, ConflictLatched, JournalUnhealthy, ExceptionRejected
}

public sealed record GateDecision(bool IsOpen, IReadOnlyList<GateBlocker> Blockers, NtmStatusCode Code);
