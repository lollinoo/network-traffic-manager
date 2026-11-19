using System.Net;
using System.Net.Sockets;
using Ntm.Core.Codes;
using Ntm.Core.Identity;
using Ntm.Core.Inventory;
using Ntm.Core.Net;
using Ntm.Core.Policy;
using Ntm.Core.Ports;

namespace Ntm.Core.Routing;

public sealed class RoutePlanner : IRoutePlanner
{
    public const uint AgentRouteMetric = 0;

    public static readonly TimeSpan AuthorizationLifetime = TimeSpan.FromSeconds(30);

    // Always runs, whatever the mode (FR-15): DiagnosticsOnly still shows what would change, with the gate closed.
    public RoutePlan Preview(NetworkSnapshot snapshot, ValidatedPolicy policy, PlanningContext context)
    {
        var mode = ModeResolver.Resolve(new PolicyValidationResult(policy, []), context.Admin, context.NowUtc);
        var identity = NetworkIdentityEvaluator.Evaluate(snapshot, policy);
        var gate = G0Gate.Evaluate(mode, context.Vpn, identity, context.Ledger);

        var vpnEndpoints = VpnEndpoints(snapshot, policy, context);
        List<PlannedRouteOp> operations =
            [.. policy.Network.RouteExceptions.Select(e => PlanException(e, snapshot, policy, identity, context, vpnEndpoints))];

        // Owned routes that no exception wants any more (Add/Keep) go away.
        var wanted = operations.Where(o => o.Action is PlannedAction.Add or PlannedAction.Keep).Select(o => o.Key).ToHashSet();
        operations.AddRange(context.Ledger.Owned.Where(o => !wanted.Contains(o.Key)).Select(o => new PlannedRouteOp(
            o.ExceptionId, PlannedAction.Remove, o.Key, snapshot.InterfaceById(o.Key.InterfaceId)?.Luid ?? o.InterfaceLuidAtApply,
            o.Metric, null)));

        if (operations.Any(o => o.Action == PlannedAction.Reject))
        {
            gate = new GateDecision(false, [.. gate.Blockers, GateBlocker.ExceptionRejected], NtmStatusCode.RouteConflict);
        }

        return new RoutePlan(Guid.NewGuid(), policy.PolicyId, policy.Revision, SnapshotFingerprint.Compute(snapshot), context.NowUtc,
            mode, identity, gate, operations);
    }

    // Re-runs Preview on the caller's trusted inputs; a caller-supplied plan is never accepted.
    public AuthorizationResult Authorize(NetworkSnapshot snapshot, ValidatedPolicy policy, PlanningContext context)
    {
        var plan = Preview(snapshot, policy, context);
        if (!plan.Gate.IsOpen || !plan.HasChanges || plan.Mode.EffectiveMode != PolicyMode.ApprovedRoutes
            || plan.Operations.Any(o => o.Action == PlannedAction.Add
                && RouteSafety.CheckDestination(o.Key.Destination, policy.Network.ProtectedPrefixes) is not null))
        {
            return new AuthorizationResult(plan, null);
        }

        List<PlannedRouteOp> operations =
            [.. plan.Operations.Where(o => o.Action == PlannedAction.Remove), .. plan.Operations.Where(o => o.Action == PlannedAction.Add)];
        List<ProbeTarget> probes = [.. policy.Health.Targets.Where(t => t.Context == ExecutionContextKind.Service)];
        var authorized = new AuthorizedRoutePlan(plan, operations, probes, TimeSpan.FromSeconds(policy.Health.ProbeTimeoutSeconds),
            context.NetworkGeneration, context.NowUtc + AuthorizationLifetime);
        return new AuthorizationResult(plan, authorized);
    }

    // FR-17: DNS servers and gateways of every VPN interface plus every NRPT server. The NRPT owner cannot be told from the policy
    // alone, so all of them count (fail closed).
    private static IPAddress[] VpnEndpoints(NetworkSnapshot snapshot, ValidatedPolicy policy, PlanningContext context) =>
    [
        .. snapshot.Interfaces
            .Where(i => context.Vpn.CandidateInterfaceIds.Contains(i.Id) || NetworkIdentityEvaluator.IsVpnInterface(i, policy.Vpn))
            .SelectMany(i => i.DnsServers.Concat(i.Gateways)),
        .. (snapshot.NrptRules ?? []).SelectMany(r => r.Servers),
    ];

    private static PlannedRouteOp PlanException(RouteException exception, NetworkSnapshot snapshot, ValidatedPolicy policy,
        NetworkIdentityResult identity, PlanningContext context, IPAddress[] vpnEndpoints)
    {
        var iface = snapshot.InterfaceById(exception.InterfaceId);
        var key = new RouteKey(exception.InterfaceId, exception.Destination, exception.NextHop);

        PlannedRouteOp Op(PlannedAction action, PlanRejectReason? reject = null) =>
            new(exception.Id, action, key, iface?.Luid ?? 0, AgentRouteMetric, reject);

        if (!exception.IsActiveAt(context.NowUtc))
        {
            return Op(PlannedAction.Inactive);
        }

        if (RouteSafety.CheckDestination(exception.Destination, policy.Network.ProtectedPrefixes) is { } unsafeReason)
        {
            return Op(PlannedAction.Reject, unsafeReason);
        }

        // Mobility (T08): the approved interface is not here (or not the confirmed corporate network), so nothing to do.
        if (iface is not { OperStatus: OperStatus.Up } || !identity.IsConfirmed(iface.Id))
        {
            return Op(PlannedAction.Inactive);
        }

        if (!iface.Addresses.Any(a => a.Address.AddressFamily == AddressFamily.InterNetwork
            && Cidr.FromAddress(a.Address, a.PrefixLength).Contains(exception.NextHop)))
        {
            return Op(PlannedAction.Reject, PlanRejectReason.NextHopNotOnLink);
        }

        // Refused whether or not the route is already applied: the closed gate then rolls the owned route back.
        if (vpnEndpoints.Any(exception.Destination.Contains))
        {
            return Op(PlannedAction.Reject, PlanRejectReason.CoversVpnDnsOrGateway);
        }

        // An owned key is Keep whether or not it is live, never Add: if the VPN removed the route, the reconciler decides (latch,
        // Blocked) and re-adding it here would fight the VPN (SPEC 4.1, 7.3, T05).
        var owned = context.Ledger.Owned.Select(o => o.Key).ToHashSet();
        if (owned.Contains(key))
        {
            return Op(PlannedAction.Keep);
        }

        // Other owned routes go away in this same batch (Remove, then Add), so they are no conflict: a changed next hop or interface
        // must not make the agent's own old route a ROUTE_CONFLICT.
        var samePrefix = snapshot.Routes
            .Where(r => r.Destination == exception.Destination
                && !(snapshot.InterfaceByLuid(r.InterfaceLuid) is { } via && owned.Contains(new RouteKey(via.Id, r.Destination, r.NextHop))))
            .ToList();
        if (samePrefix.Any(r => r.InterfaceLuid == iface.Luid && r.NextHop.Equals(exception.NextHop)))
        {
            // A preexisting equivalent route is recorded and never owned (T06).
            return Op(PlannedAction.SkipPreexisting);
        }

        if (samePrefix.Count > 0)
        {
            return Op(PlannedAction.Reject, PlanRejectReason.ConflictingRouteSamePrefix);
        }

        // Y tunnels this range explicitly. A default route or the /1 pair is the expected override and does not count.
        if (snapshot.Routes.Any(r => r.Destination.PrefixLength >= 2 && r.Destination.PrefixLength < exception.Destination.PrefixLength
            && r.Destination.Contains(exception.Destination)
            && snapshot.InterfaceByLuid(r.InterfaceLuid) is { } via && context.Vpn.CandidateInterfaceIds.Contains(via.Id)))
        {
            return Op(PlannedAction.Reject, PlanRejectReason.VpnRouteCoversException);
        }

        return Op(PlannedAction.Add);
    }
}
