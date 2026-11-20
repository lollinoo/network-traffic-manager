using System.Net;
using Ntm.Core.Execution;
using Ntm.Core.Identity;
using Ntm.Core.Net;
using Ntm.Core.Policy;
using Ntm.Core.Vpn;

namespace Ntm.Core.Routing;

public readonly record struct RouteKey(Guid InterfaceId, Cidr Destination, IPAddress NextHop);

public enum PlannedAction { Add, Keep, Remove, SkipPreexisting, Inactive, Reject }

public enum PlanRejectReason
{
    Ipv6NotSupported, CatchAll, ReservedRange, OverlapsProtected, InterfaceNotApproved, InterfaceDown,
    NextHopNotOnLink, ConflictingRouteSamePrefix, VpnRouteCoversException, CoversVpnDnsOrGateway
}

public sealed record PlannedRouteOp(string ExceptionId, PlannedAction Action, RouteKey Key, ulong InterfaceLuid, uint Metric,
    PlanRejectReason? Reject);

public sealed record PlanningContext(VpnAssessment Vpn, AdminOverrides Admin, LedgerState Ledger, long NetworkGeneration, DateTimeOffset NowUtc);

public sealed record RoutePlan(Guid PlanId, string PolicyId, long PolicyRevision, string SnapshotFingerprint, DateTimeOffset CreatedUtc,
    ModeDecision Mode, NetworkIdentityResult Identity, GateDecision Gate, IReadOnlyList<PlannedRouteOp> Operations)
{
    public bool IsApplicable => Gate.IsOpen;

    public bool HasChanges => Operations.Any(o => o.Action is PlannedAction.Add or PlannedAction.Remove);
}
