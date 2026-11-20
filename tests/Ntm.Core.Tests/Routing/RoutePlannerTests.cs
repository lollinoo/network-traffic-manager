using System.Net;
using Ntm.Core.Codes;
using Ntm.Core.Execution;
using Ntm.Core.Inventory;
using Ntm.Core.Net;
using Ntm.Core.Policy;
using Ntm.Core.Routing;
using Ntm.Core.Tests.TestKit;
using Ntm.Core.Vpn;

namespace Ntm.Core.Tests.Routing;

public class RoutePlannerTests
{
    internal const string OldExceptionId = "route-old";

    internal static readonly DateTimeOffset Now = PolicyFactory.DefaultNowUtc;
    internal static readonly ulong EthernetLuid = SnapshotBuilder.LuidOf(1);
    internal static readonly VpnAssessment ConnectedVpn =
        new(VpnState.Connected, Confidence.High, [VpnEvidence.IdentApproved], [PolicyFactory.VpnAdapterId]);

    // Approved, confirmed Ethernet (interface 1) plus the Ivanti tunnel (interface 2) with the usual 0.0.0.0/1 + 128.0.0.0/1
    // override, which must never block an exception. The builder's current interface is the tunnel; pass luid: EthernetLuid
    // to put a route on Ethernet.
    internal static SnapshotBuilder Network() => new SnapshotBuilder()
        .Interface("Ethernet", PolicyFactory.ApprovedInterfaceId).Address("203.0.113.10/24").Gateway("203.0.113.1")
            .DnsSuffix(PolicyFactory.DnsSuffix).Category(NetworkCategory.DomainAuthenticated)
        .Interface("Tunnel", PolicyFactory.VpnAdapterId).IfType(131).Address("198.51.100.5/24")
            .Route("0.0.0.0/1", "198.51.100.1").Route("128.0.0.0/1", "198.51.100.1");

    internal static PlanningContext Context(VpnAssessment? vpn = null, LedgerState? ledger = null) =>
        new(vpn ?? ConnectedVpn, new AdminOverrides(false, PolicyMode.ApprovedRoutes), ledger ?? LedgerState.Empty, 7, Now);

    internal static OwnedRoute Owned(string exceptionId, string destination, string nextHop) =>
        new(Guid.NewGuid(), Guid.NewGuid(), exceptionId,
            new RouteKey(PolicyFactory.ApprovedInterfaceId, Cidr.Parse(destination), IPAddress.Parse(nextHop)),
            EthernetLuid, RoutePlanner.AgentRouteMetric, Now.AddMinutes(-5), PolicyFactory.DefaultPolicyId, 1, true);

    internal static LedgerState Ledger(params OwnedRoute[] owned) => new(owned, [], null, owned.Length * 2, true);

    private static RouteException ExceptionFor(string destination = "192.0.2.0/24", string nextHop = "203.0.113.1",
        DateTimeOffset? validUntilUtc = null) =>
        new(PolicyFactory.RouteExceptionId, Cidr.Parse(destination), RouteScope.ActiveStore, PolicyFactory.ApprovedInterfaceId,
            IPAddress.Parse(nextHop), Now.AddHours(-1), validUntilUtc ?? Now.AddDays(30), PolicyFactory.ApprovalReference);

    private static ValidatedPolicy PolicyWith(RouteException exception) => PolicyFactory.Active(routeExceptions: [exception]);

    private static RoutePlan Preview(NetworkSnapshot snapshot, ValidatedPolicy policy, PlanningContext context) =>
        new RoutePlanner().Preview(snapshot, policy, context);

    private static PlannedRouteOp OpFor(RoutePlan plan, string exceptionId = PolicyFactory.RouteExceptionId) =>
        Assert.Single(plan.Operations, o => o.ExceptionId == exceptionId);

    private static void AssertRejectedWithRouteConflict(RoutePlan plan, PlanRejectReason reason)
    {
        Assert.Equal(PlannedAction.Reject, OpFor(plan).Action);
        Assert.Equal(reason, OpFor(plan).Reject);
        Assert.False(plan.Gate.IsOpen);
        Assert.Contains(GateBlocker.ExceptionRejected, plan.Gate.Blockers);
        Assert.Equal(NtmStatusCode.RouteConflict, plan.Gate.Code);
    }

    [Fact]
    public void Preview_ConfirmedNetworkAndConnectedVpn_AddsRouteAndOpensGate()
    {
        var snapshot = Network().Build();
        var policy = PolicyFactory.Active();

        var plan = Preview(snapshot, policy, Context());

        var op = OpFor(plan);
        Assert.Equal(PlannedAction.Add, op.Action);
        Assert.Equal(new RouteKey(PolicyFactory.ApprovedInterfaceId, PolicyFactory.RouteDestination, PolicyFactory.NextHop), op.Key);
        Assert.Equal(EthernetLuid, op.InterfaceLuid);
        Assert.Equal(RoutePlanner.AgentRouteMetric, op.Metric);
        Assert.Null(op.Reject);
        Assert.True(plan.Gate.IsOpen);
        Assert.True(plan.HasChanges);
        Assert.Equal(policy.PolicyId, plan.PolicyId);
        Assert.Equal(policy.Revision, plan.PolicyRevision);
        Assert.Equal(Now, plan.CreatedUtc);
        Assert.Equal(SnapshotFingerprint.Compute(snapshot), plan.SnapshotFingerprint);
    }

    [Fact]
    public void Preview_DiagnosticsOnlyPolicy_ListsAddButGateClosed()
    {
        var policy = PolicyFactory.Active() with { Mode = PolicyMode.DiagnosticsOnly };

        var plan = Preview(Network().Build(), policy, Context());

        Assert.Equal(PlannedAction.Add, OpFor(plan).Action);
        Assert.Equal(PolicyMode.DiagnosticsOnly, plan.Mode.EffectiveMode);
        Assert.False(plan.Gate.IsOpen);
        Assert.False(plan.IsApplicable);
        Assert.Contains(GateBlocker.DiagnosticsOnlyMode, plan.Gate.Blockers);
    }

    [Fact]
    public void Preview_EquivalentPreexistingRoute_SkipsPreexistingAndNeverOwnsIt()
    {
        var snapshot = Network().Route("192.0.2.0/24", "203.0.113.1", luid: EthernetLuid).Build();

        var plan = Preview(snapshot, PolicyFactory.Active(), Context());

        Assert.Equal(PlannedAction.SkipPreexisting, OpFor(plan).Action);
        Assert.DoesNotContain(plan.Operations, o => o.Action is PlannedAction.Add or PlannedAction.Remove);
        Assert.False(plan.HasChanges);
    }

    [Fact]
    public void Preview_SamePrefixDifferentNextHop_RejectsWithRouteConflict()
    {
        var snapshot = Network().Route("192.0.2.0/24", "203.0.113.99", luid: EthernetLuid).Build();

        var plan = Preview(snapshot, PolicyFactory.Active(), Context());

        AssertRejectedWithRouteConflict(plan, PlanRejectReason.ConflictingRouteSamePrefix);
    }

    [Fact]
    public void Preview_SamePrefixOnOtherInterface_RejectsWithRouteConflict()
    {
        var snapshot = Network().Route("192.0.2.0/24", "203.0.113.1").Build();

        var plan = Preview(snapshot, PolicyFactory.Active(), Context());

        AssertRejectedWithRouteConflict(plan, PlanRejectReason.ConflictingRouteSamePrefix);
    }

    [Fact]
    public void Preview_VpnRouteCoversException_Rejects()
    {
        var snapshot = Network().Route("192.0.0.0/16", "198.51.100.1").Build();

        var plan = Preview(snapshot, PolicyFactory.Active(), Context());

        AssertRejectedWithRouteConflict(plan, PlanRejectReason.VpnRouteCoversException);
    }

    [Fact]
    public void Preview_NextHopNotOnLink_Rejects()
    {
        var policy = PolicyWith(ExceptionFor(nextHop: "203.0.114.1"));

        var plan = Preview(Network().Build(), policy, Context());

        AssertRejectedWithRouteConflict(plan, PlanRejectReason.NextHopNotOnLink);
    }

    [Fact]
    public void Preview_InterfaceMissing_Inactive()
    {
        var snapshot = new SnapshotBuilder().Interface("Tunnel", PolicyFactory.VpnAdapterId).IfType(131).Build();

        var plan = Preview(snapshot, PolicyFactory.Active(), Context());

        Assert.Equal(PlannedAction.Inactive, OpFor(plan).Action);
        Assert.False(plan.HasChanges);
    }

    [Fact]
    public void Preview_InterfaceDown_Inactive()
    {
        var snapshot = Network().Build();
        snapshot = snapshot with
        {
            Interfaces = [.. snapshot.Interfaces.Select(i => i.Luid == EthernetLuid ? i with { OperStatus = OperStatus.Down } : i)],
        };

        var plan = Preview(snapshot, PolicyFactory.Active(), Context());

        Assert.Equal(PlannedAction.Inactive, OpFor(plan).Action);
        Assert.False(plan.HasChanges);
    }

    [Theory]
    [InlineData("0.0.0.0/0", PlanRejectReason.CatchAll)]
    [InlineData("198.51.100.128/25", PlanRejectReason.OverlapsProtected)]
    [InlineData("2001:db8::/32", PlanRejectReason.Ipv6NotSupported)]
    public void Preview_UnsafeDestination_RejectsWithSafetyReason(string destination, PlanRejectReason reason)
    {
        var policy = PolicyWith(ExceptionFor(destination));

        var plan = Preview(Network().Build(), policy, Context());

        AssertRejectedWithRouteConflict(plan, reason);
    }

    [Fact]
    public void Preview_OwnedRouteNoLongerDesired_Removes()
    {
        var owned = Owned(OldExceptionId, "10.99.0.0/16", "203.0.113.1");
        var snapshot = Network().Route("10.99.0.0/16", "203.0.113.1", luid: EthernetLuid).Build();

        var plan = Preview(snapshot, PolicyFactory.Active(), Context(ledger: Ledger(owned)));

        var remove = OpFor(plan, OldExceptionId);
        Assert.Equal(PlannedAction.Remove, remove.Action);
        Assert.Equal(owned.Key, remove.Key);
        Assert.Equal(EthernetLuid, remove.InterfaceLuid);
        Assert.Equal(owned.Metric, remove.Metric);
        Assert.Equal(PlannedAction.Add, OpFor(plan).Action);
        Assert.True(plan.HasChanges);
    }

    [Fact]
    public void Preview_OwnedAndPresent_Keeps()
    {
        var owned = Owned(PolicyFactory.RouteExceptionId, "192.0.2.0/24", "203.0.113.1");
        var snapshot = Network().Route("192.0.2.0/24", "203.0.113.1", luid: EthernetLuid).Build();

        var plan = Preview(snapshot, PolicyFactory.Active(), Context(ledger: Ledger(owned)));

        Assert.Equal(PlannedAction.Keep, OpFor(plan).Action);
        Assert.DoesNotContain(plan.Operations, o => o.Action is PlannedAction.Add or PlannedAction.Remove);
        Assert.False(plan.HasChanges);
    }

    // T05 / SPEC 7.3: an owned route that is not live (Ivanti removed it) is never planned as Add. The reconciler classifies it.
    [Fact]
    public void Preview_OwnedRouteMissingFromSnapshot_KeepsAndNeverPlansAdd()
    {
        var owned = Owned(PolicyFactory.RouteExceptionId, "192.0.2.0/24", "203.0.113.1");

        var plan = Preview(Network().Build(), PolicyFactory.Active(), Context(ledger: Ledger(owned)));

        Assert.Equal(PlannedAction.Keep, OpFor(plan).Action);
        Assert.Equal(owned.Key, OpFor(plan).Key);
        Assert.DoesNotContain(plan.Operations, o => o.Action is PlannedAction.Add or PlannedAction.Remove);
        Assert.False(plan.HasChanges);
        Assert.True(plan.Gate.IsOpen);
    }

    [Fact]
    public void Preview_OwnedRouteReplacedByForeignRouteOnSamePrefix_KeepsInsteadOfConflict()
    {
        var owned = Owned(PolicyFactory.RouteExceptionId, "192.0.2.0/24", "203.0.113.1");
        var snapshot = Network().Route("192.0.2.0/24", "203.0.113.99", luid: EthernetLuid).Build();

        var plan = Preview(snapshot, PolicyFactory.Active(), Context(ledger: Ledger(owned)));

        Assert.Equal(PlannedAction.Keep, OpFor(plan).Action);
        Assert.DoesNotContain(plan.Operations, o => o.Action is PlannedAction.Add or PlannedAction.Remove or PlannedAction.Reject);
        Assert.True(plan.Gate.IsOpen);
    }

    [Fact]
    public void Preview_OwnedRouteWithChangedNextHop_RemovesOldAndAddsNewWithoutConflict()
    {
        var owned = Owned(PolicyFactory.RouteExceptionId, "192.0.2.0/24", "203.0.113.1");
        var snapshot = Network().Route("192.0.2.0/24", "203.0.113.1", luid: EthernetLuid).Build();
        var policy = PolicyWith(ExceptionFor(nextHop: "203.0.113.2"));

        var plan = Preview(snapshot, policy, Context(ledger: Ledger(owned)));

        var remove = Assert.Single(plan.Operations, o => o.Action == PlannedAction.Remove);
        var add = Assert.Single(plan.Operations, o => o.Action == PlannedAction.Add);
        Assert.Equal(owned.Key, remove.Key);
        Assert.Equal(IPAddress.Parse("203.0.113.2"), add.Key.NextHop);
        Assert.DoesNotContain(plan.Operations, o => o.Action == PlannedAction.Reject);
        Assert.True(plan.Gate.IsOpen);
        Assert.Equal(NtmStatusCode.Ok, plan.Gate.Code);
    }

    [Fact]
    public void Preview_ForeignRouteOnSamePrefixBesideOwnedOldNextHop_StillConflicts()
    {
        var owned = Owned(PolicyFactory.RouteExceptionId, "192.0.2.0/24", "203.0.113.1");
        var snapshot = Network()
            .Route("192.0.2.0/24", "203.0.113.1", luid: EthernetLuid)
            .Route("192.0.2.0/24", "203.0.113.99", luid: EthernetLuid).Build();
        var policy = PolicyWith(ExceptionFor(nextHop: "203.0.113.2"));

        var plan = Preview(snapshot, policy, Context(ledger: Ledger(owned)));

        Assert.Contains(plan.Operations, o => o is { Action: PlannedAction.Reject, Reject: PlanRejectReason.ConflictingRouteSamePrefix });
        Assert.False(plan.Gate.IsOpen);
    }

    // FR-17 / SPEC 12: an exception must not move Y's resolvers or gateways out of the tunnel, even if the full-tunnel /1 pair hides it.
    [Theory]
    [InlineData("10.0.0.0/8")]
    [InlineData("10.200.0.0/16")]
    [InlineData("10.200.0.53/32")]
    public void Preview_ExceptionContainsVpnDnsServer_RejectsAsCoveringVpnDns(string destination)
    {
        var snapshot = Network().Dns("10.200.0.53").Build();

        var plan = Preview(snapshot, PolicyWith(ExceptionFor(destination)), Context());

        AssertRejectedWithRouteConflict(plan, PlanRejectReason.CoversVpnDnsOrGateway);
    }

    [Fact]
    public void Preview_ExceptionContainsVpnGateway_RejectsAsCoveringVpnGateway()
    {
        var snapshot = Network().Gateway("10.200.0.1").Build();

        var plan = Preview(snapshot, PolicyWith(ExceptionFor("10.0.0.0/8")), Context());

        AssertRejectedWithRouteConflict(plan, PlanRejectReason.CoversVpnDnsOrGateway);
    }

    [Fact]
    public void Preview_ExceptionContainsNrptServer_RejectsAsCoveringVpnDns()
    {
        var snapshot = Network().Nrpt([".corp.example.invalid"], ["10.200.0.53"]).Build();

        var plan = Preview(snapshot, PolicyWith(ExceptionFor("10.0.0.0/8")), Context());

        AssertRejectedWithRouteConflict(plan, PlanRejectReason.CoversVpnDnsOrGateway);
    }

    [Fact]
    public void Preview_VpnTunnelKnownOnlyByIfType_StillProtectsItsDns()
    {
        var policy = PolicyFactory.Active(routeExceptions: [ExceptionFor("10.0.0.0/8")]);
        policy = policy with { Vpn = policy.Vpn with { AdapterIds = [] } };
        var vpn = new VpnAssessment(VpnState.Connected, Confidence.High, [VpnEvidence.IdentDesc], []);

        var plan = Preview(Network().Dns("10.200.0.53").Build(), policy, Context(vpn));

        AssertRejectedWithRouteConflict(plan, PlanRejectReason.CoversVpnDnsOrGateway);
    }

    [Fact]
    public void Preview_VpnCandidateFromAssessmentWithoutTunnelMarkers_StillProtectsItsDns()
    {
        var snapshot = Network().IfType(6).Dns("10.200.0.53").Build();
        var policy = PolicyFactory.Active(routeExceptions: [ExceptionFor("10.0.0.0/8")]);
        policy = policy with { Vpn = policy.Vpn with { AdapterIds = [] } };

        var plan = Preview(snapshot, policy, Context());

        AssertRejectedWithRouteConflict(plan, PlanRejectReason.CoversVpnDnsOrGateway);
    }

    [Fact]
    public void Preview_OwnedRouteThatNowContainsVpnDns_RejectsSoTheGateClosesAndItIsRolledBack()
    {
        var owned = Owned(PolicyFactory.RouteExceptionId, "10.0.0.0/8", "203.0.113.1");
        var snapshot = Network().Dns("10.200.0.53").Route("10.0.0.0/8", "203.0.113.1", luid: EthernetLuid).Build();

        var plan = Preview(snapshot, PolicyWith(ExceptionFor("10.0.0.0/8")), Context(ledger: Ledger(owned)));

        Assert.Contains(plan.Operations, o => o is { Action: PlannedAction.Reject, Reject: PlanRejectReason.CoversVpnDnsOrGateway });
        Assert.Contains(plan.Operations, o => o.Action == PlannedAction.Remove && o.Key == owned.Key);
        Assert.False(plan.Gate.IsOpen);
        Assert.Equal(NtmStatusCode.RouteConflict, plan.Gate.Code);
    }

    [Theory]
    [InlineData("172.16.0.0/16", "10.200.0.53")]
    [InlineData("10.0.0.0/8", "fd00::53")]
    public void Preview_VpnDnsOutsideTheExceptionOrIpv6_Adds(string destination, string dnsServer)
    {
        var snapshot = Network().Dns(dnsServer).Build();

        var plan = Preview(snapshot, PolicyWith(ExceptionFor(destination)), Context());

        Assert.Equal(PlannedAction.Add, OpFor(plan).Action);
        Assert.True(plan.Gate.IsOpen);
    }

    [Fact]
    public void Preview_ExceptionContainsDnsOfNonVpnInterface_Adds()
    {
        var snapshot = Network().Interface("Other").Dns("10.1.1.1").Build();

        var plan = Preview(snapshot, PolicyWith(ExceptionFor("10.0.0.0/8")), Context());

        Assert.Equal(PlannedAction.Add, OpFor(plan).Action);
        Assert.True(plan.Gate.IsOpen);
    }

    [Fact]
    public void Preview_ExpiredException_InactiveAndOwnedRemoved()
    {
        var owned = Owned(PolicyFactory.RouteExceptionId, "192.0.2.0/24", "203.0.113.1");
        var snapshot = Network().Route("192.0.2.0/24", "203.0.113.1", luid: EthernetLuid).Build();
        var policy = PolicyWith(ExceptionFor(validUntilUtc: Now.AddMinutes(-1)));

        var plan = Preview(snapshot, policy, Context(ledger: Ledger(owned)));

        Assert.Single(plan.Operations, o => o.Action == PlannedAction.Inactive);
        var remove = Assert.Single(plan.Operations, o => o.Action == PlannedAction.Remove);
        Assert.Equal(owned.Key, remove.Key);
        Assert.True(plan.HasChanges);
    }
}
