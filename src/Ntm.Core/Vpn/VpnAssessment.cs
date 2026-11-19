namespace Ntm.Core.Vpn;

// Unknown = default (fail-safe).
public enum VpnState { Unknown, Connected, Disconnected }

public enum Confidence { Low, Medium, High }

public enum VpnEvidence
{
    IdentApproved, IdentDesc, IdentNone, LinkUp, LinkDown, IfAbsent, TransitionApipa,
    RouteProtectedViaVpn, RouteProtectedNotViaVpn, RouteDefaultViaVpn, RouteHalfPairViaVpn, RouteTie, NoTunnelRoutes,
    DnsInTunnelPrefix, NrptInTunnelPrefix, SvcRunning, SvcStopped, SvcNotInstalled, SvcUnavailable,
    EvtConnected, EvtDisconnected, EvtSuspended, EvtRouteChange, EvtNone,
    UnlistedTunnelOrStaleRoutes, MultipleCandidates, ServiceMismatch, EventStateMismatch, SuspendedSuspected, RouteConflictPrefix,
    SnapshotIncomplete, PolicyNoVpnIdentity, PartialPositive, Fallthrough, HintTunnelLikeAdapter,
}

public sealed record VpnAssessment(
    VpnState State, Confidence Confidence, IReadOnlyList<VpnEvidence> Evidence, IReadOnlyList<Guid> CandidateInterfaceIds)
{
    public bool IsKnown => State != VpnState.Unknown;

    public static VpnAssessment Unknown(params VpnEvidence[] evidence) => new(VpnState.Unknown, Confidence.Low, evidence, []);
}
