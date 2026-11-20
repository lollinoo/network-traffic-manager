using System.Net;
using System.Reflection;
using System.Text.Json;
using Ntm.Core.Codes;
using Ntm.Core.Execution;
using Ntm.Core.Inventory;
using Ntm.Core.Net;
using Ntm.Core.Policy;
using Ntm.Core.Routing;
using Ntm.Core.Tests.Routing;
using Ntm.Core.Tests.TestKit;
using Ntm.Core.Vpn;

namespace Ntm.Core.Tests.Qa;

// QA hardening of RoutePlanner.Preview/Authorize and RouteSafety: no default/catch-all route, no IPv6 (ADR-008), protected overlap
// (T07), preexisting routes never owned (T06), validity windows, closed gate in DiagnosticsOnly (FR-15), TOCTOU on Authorize and the
// unforgeable AuthorizedRoutePlan (SPEC 10.4).
public class RoutePlannerSafetyTests
{
    private const BindingFlags PublicInstance = BindingFlags.Public | BindingFlags.Instance;

    private static readonly DateTimeOffset Now = RoutePlannerTests.Now;

    // Independent oracle for the sweep: reserved IPv4 ranges as [first, last] intervals (0/8, 127/8, 169.254/16, 224/4, 240/4).
    private static readonly (uint First, uint Last)[] Reserved =
    [
        (0x00000000, 0x00FFFFFF), (0x7F000000, 0x7FFFFFFF), (0xA9FE0000, 0xA9FEFFFF), (0xE0000000, 0xEFFFFFFF), (0xF0000000, 0xFFFFFFFF),
    ];

    private static readonly string[] SweepAddresses =
    [
        "0.0.0.0", "0.255.255.255", "1.0.0.0", "9.255.255.255", "10.0.0.0", "126.255.255.255", "127.0.0.1", "128.0.0.0",
        "169.253.255.255", "169.254.0.0", "169.254.255.255", "169.255.0.0", "192.0.2.0", "198.51.100.0", "198.51.100.200", "203.0.113.0",
        "203.0.113.255", "223.255.255.255", "224.0.0.0", "239.255.255.255", "240.0.0.0", "255.255.255.255",
    ];

    public static TheoryData<int, string> CatchAllCases
    {
        get
        {
            var data = new TheoryData<int, string>();
            foreach (var length in Enumerable.Range(0, 8))
            {
                foreach (var address in SweepAddresses)
                {
                    data.Add(length, Cidr.FromAddress(IPAddress.Parse(address), length).ToString());
                }
            }

            return data;
        }
    }

    private static RouteException Exc(string destination, string nextHop = "203.0.113.1", string id = PolicyFactory.RouteExceptionId,
        Guid? interfaceId = null, DateTimeOffset? from = null, DateTimeOffset? until = null) =>
        new(id, Cidr.Parse(destination), RouteScope.ActiveStore, interfaceId ?? PolicyFactory.ApprovedInterfaceId,
            IPAddress.Parse(nextHop), from ?? Now.AddHours(-1), until ?? Now.AddDays(30), PolicyFactory.ApprovalReference);

    private static ValidatedPolicy PolicyOf(params RouteException[] exceptions) => PolicyFactory.Active(routeExceptions: exceptions);

    private static RoutePlan Preview(NetworkSnapshot snapshot, ValidatedPolicy policy, PlanningContext context) =>
        new RoutePlanner().Preview(snapshot, policy, context);

    private static AuthorizationResult Authorize(NetworkSnapshot snapshot, ValidatedPolicy policy, PlanningContext context) =>
        new RoutePlanner().Authorize(snapshot, policy, context);

    private static PlannedRouteOp Single(RoutePlan plan, string id = PolicyFactory.RouteExceptionId) =>
        Assert.Single(plan.Operations, o => o.ExceptionId == id);

    private static (uint First, uint Last) Interval(Cidr prefix)
    {
        var bytes = prefix.Network.GetAddressBytes();
        var first = ((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) | ((uint)bytes[2] << 8) | bytes[3];
        var size = prefix.PrefixLength == 0 ? uint.MaxValue : (1u << (32 - prefix.PrefixLength)) - 1;
        return (first, first + size);
    }

    private static bool IntervalsOverlap((uint First, uint Last) a, (uint First, uint Last) b) => a.First <= b.Last && b.First <= a.Last;

    private static PlanRejectReason? Oracle(Cidr destination, IEnumerable<Cidr> protectedPrefixes)
    {
        var range = Interval(destination);
        if (destination.PrefixLength < 8)
        {
            return PlanRejectReason.CatchAll;
        }

        if (Reserved.Any(r => IntervalsOverlap(r, range)))
        {
            return PlanRejectReason.ReservedRange;
        }

        return protectedPrefixes.Any(p => IntervalsOverlap(Interval(p), range)) ? PlanRejectReason.OverlapsProtected : null;
    }

    // ---- No catch-all, no matter the path ---------------------------------------------------------------------------------

    [Fact]
    public void CheckDestination_AllLengthsAndBoundaryAddresses_AgreesWithIndependentOracle()
    {
        ProtectedPrefix[] protectedPrefixes = [new(PolicyFactory.ProtectedY, PrefixOwner.Y), new(PolicyFactory.ProtectedX, PrefixOwner.X)];
        var protectedCidrs = protectedPrefixes.Select(p => p.Prefix).ToArray();

        foreach (var address in SweepAddresses)
        {
            for (var length = 0; length <= 32; length++)
            {
                var destination = Cidr.FromAddress(IPAddress.Parse(address), length);
                Assert.True(
                    Oracle(destination, protectedCidrs) == RouteSafety.CheckDestination(destination, protectedPrefixes),
                    $"{destination}: expected {Oracle(destination, protectedCidrs)}, got {RouteSafety.CheckDestination(destination, protectedPrefixes)}");
            }
        }
    }

    [Fact]
    public void Preview_AllLengthsAndBoundaryAddresses_AddsOnlyWhatTheOracleAllows()
    {
        var snapshot = RoutePlannerTests.Network().Build();
        var protectedCidrs = new[] { PolicyFactory.ProtectedY, PolicyFactory.ProtectedX };

        foreach (var address in SweepAddresses)
        {
            for (var length = 0; length <= 32; length++)
            {
                var destination = Cidr.FromAddress(IPAddress.Parse(address), length);
                var op = Single(Preview(snapshot, PolicyOf(Exc(destination.ToString())), RoutePlannerTests.Context()));

                var expected = Oracle(destination, protectedCidrs);
                Assert.True(expected is null == (op.Action == PlannedAction.Add), $"{destination}: {op.Action}/{op.Reject}");
                Assert.Equal(expected, op.Reject);
                Assert.False(op.Action == PlannedAction.Add && (op.Key.Destination.PrefixLength < 8 || !op.Key.Destination.IsIpv4));
            }
        }
    }

    [Theory]
    [MemberData(nameof(CatchAllCases))]
    public void PreviewAndAuthorize_PrefixShorterThanEight_RejectedAsCatchAllAndNeverAuthorized(int length, string destination)
    {
        Assert.Equal(length, Cidr.Parse(destination).PrefixLength);
        var policy = PolicyOf(Exc(destination));

        var result = Authorize(RoutePlannerTests.Network().Build(), policy, RoutePlannerTests.Context());

        var op = Single(result.Plan);
        Assert.Equal(PlannedAction.Reject, op.Action);
        Assert.Equal(PlanRejectReason.CatchAll, op.Reject);
        Assert.False(result.Plan.Gate.IsOpen);
        Assert.Contains(GateBlocker.ExceptionRejected, result.Plan.Gate.Blockers);
        Assert.Null(result.Authorized);
    }

    [Theory]
    [InlineData("0.0.0.0/8", PlanRejectReason.ReservedRange)]
    [InlineData("0.0.0.0/32", PlanRejectReason.ReservedRange)]
    [InlineData("127.0.0.0/8", PlanRejectReason.ReservedRange)]
    [InlineData("169.254.0.0/16", PlanRejectReason.ReservedRange)]
    [InlineData("224.0.0.0/8", PlanRejectReason.ReservedRange)]
    [InlineData("239.255.255.255/32", PlanRejectReason.ReservedRange)]
    [InlineData("240.0.0.0/8", PlanRejectReason.ReservedRange)]
    [InlineData("255.255.255.255/32", PlanRejectReason.ReservedRange)]
    [InlineData("0.0.0.0/7", PlanRejectReason.CatchAll)]
    [InlineData("254.0.0.0/7", PlanRejectReason.CatchAll)]
    [InlineData("1.0.0.0/8", null)]
    [InlineData("10.0.0.0/8", null)]
    [InlineData("126.0.0.0/8", null)]
    [InlineData("128.0.0.0/8", null)]
    [InlineData("223.255.255.255/32", null)]
    public void Preview_BoundaryDestination_RejectedOrPlannedAsExpected(string destination, PlanRejectReason? reason)
    {
        var plan = Preview(RoutePlannerTests.Network().Build(), PolicyOf(Exc(destination)), RoutePlannerTests.Context());

        var op = Single(plan);
        Assert.Equal(reason, op.Reject);
        Assert.Equal(reason is null ? PlannedAction.Add : PlannedAction.Reject, op.Action);
        Assert.Equal(reason is null, plan.Gate.IsOpen);
    }

    [Fact]
    public void Authorize_BoundaryEightPrefix_AuthorizedAsAddOnly()
    {
        var result = Authorize(RoutePlannerTests.Network().Build(), PolicyOf(Exc("10.0.0.0/8")), RoutePlannerTests.Context());

        var authorized = Assert.IsType<AuthorizedRoutePlan>(result.Authorized);
        var op = Assert.Single(authorized.Operations);
        Assert.Equal(PlannedAction.Add, op.Action);
        Assert.Equal(Cidr.Parse("10.0.0.0/8"), op.Key.Destination);
    }

    [Fact]
    public void Authorize_OneCatchAllAmongSafeExceptions_RefusesTheWholePlan()
    {
        var policy = PolicyOf(Exc("192.0.2.0/24", id: "ok-1"), Exc("0.0.0.0/0", id: "bad"), Exc("10.1.0.0/16", id: "ok-2"));

        var result = Authorize(RoutePlannerTests.Network().Build(), policy, RoutePlannerTests.Context());

        Assert.Null(result.Authorized);
        Assert.Equal(PlannedAction.Add, Single(result.Plan, "ok-1").Action);
        Assert.Equal(PlannedAction.Reject, Single(result.Plan, "bad").Action);
        Assert.Equal(NtmStatusCode.RouteConflict, result.Plan.Gate.Code);
    }

    [Fact]
    public void Authorize_AllSafeExceptions_NoAuthorizedOpIsCatchAllOrIpv6()
    {
        var policy = PolicyOf(Exc("192.0.2.0/24", id: "a"), Exc("10.0.0.0/8", id: "b"), Exc("172.16.5.0/24", id: "c"), Exc("100.64.0.1/32", id: "d"));

        var authorized = Assert.IsType<AuthorizedRoutePlan>(Authorize(RoutePlannerTests.Network().Build(), policy, RoutePlannerTests.Context()).Authorized);

        Assert.Equal(4, authorized.Operations.Count);
        Assert.All(authorized.Operations, o =>
        {
            Assert.Equal(PlannedAction.Add, o.Action);
            Assert.True(o.Key.Destination.IsIpv4);
            Assert.True(o.Key.Destination.PrefixLength >= RouteSafety.MinIpv4PrefixLength);
            Assert.False(o.Key.Destination.IsDefault);
        });
    }

    // ---- IPv6 is never planned (ADR-008) ----------------------------------------------------------------------------------

    [Theory]
    [InlineData("::/0")]
    [InlineData("::/128")]
    [InlineData("::1/128")]
    [InlineData("2000::/3")]
    [InlineData("2001:db8::/32")]
    [InlineData("2001:db8::1/128")]
    [InlineData("fe80::/10")]
    [InlineData("fc00::/7")]
    [InlineData("ff00::/8")]
    public void PreviewAndAuthorize_Ipv6Destination_RejectedAndNeverAuthorized(string destination)
    {
        var result = Authorize(RoutePlannerTests.Network().Build(), PolicyOf(Exc(destination)), RoutePlannerTests.Context());

        var op = Single(result.Plan);
        Assert.Equal(PlannedAction.Reject, op.Action);
        Assert.Equal(PlanRejectReason.Ipv6NotSupported, op.Reject);
        Assert.Null(result.Authorized);
    }

    [Fact]
    public void Preview_Ipv6DestinationOnMissingInterface_StillRejectedNotSilentlyInactive()
    {
        var snapshot = new SnapshotBuilder().Interface("Tunnel", PolicyFactory.VpnAdapterId).IfType(131).Build();

        var op = Single(Preview(snapshot, PolicyOf(Exc("2001:db8::/32")), RoutePlannerTests.Context()));

        Assert.Equal(PlannedAction.Reject, op.Action);
        Assert.Equal(PlanRejectReason.Ipv6NotSupported, op.Reject);
    }

    [Fact]
    public void Preview_Ipv6DestinationOutsideValidityWindow_InactiveNeverAdd()
    {
        var policy = PolicyOf(Exc("2001:db8::/32", until: Now.AddMinutes(-1)));

        var plan = Preview(RoutePlannerTests.Network().Build(), policy, RoutePlannerTests.Context());

        Assert.Equal(PlannedAction.Inactive, Single(plan).Action);
        Assert.False(plan.HasChanges);
    }

    [Theory]
    [InlineData("fe80::1")]
    [InlineData("2001:db8::1")]
    [InlineData("::ffff:203.0.113.1")]
    [InlineData("::")]
    public void Preview_Ipv4DestinationWithIpv6NextHop_RejectedNotOnLink(string nextHop)
    {
        var plan = Preview(RoutePlannerTests.Network().Build(), PolicyOf(Exc("192.0.2.0/24", nextHop)), RoutePlannerTests.Context());

        var op = Single(plan);
        Assert.Equal(PlannedAction.Reject, op.Action);
        Assert.Equal(PlanRejectReason.NextHopNotOnLink, op.Reject);
    }

    [Fact]
    public void CheckDestination_Ipv6ProtectedPrefix_NeverCountsAsOverlapForIpv4()
    {
        ProtectedPrefix[] protectedPrefixes = [new(Cidr.Parse("::/0"), PrefixOwner.Y), new(Cidr.Parse("2001:db8::/32"), PrefixOwner.X)];

        Assert.Null(RouteSafety.CheckDestination(Cidr.Parse("192.0.2.0/24"), protectedPrefixes));
    }

    // ---- Protected-prefix overlap in both directions (T07) ----------------------------------------------------------------

    [Theory]
    [InlineData("198.51.100.0/24")]
    [InlineData("198.51.100.128/25")]
    [InlineData("198.51.100.77/32")]
    [InlineData("203.0.113.0/25")]
    [InlineData("203.0.113.254/32")]
    public void Preview_ExceptionInsideOrEqualToProtected_Rejected(string destination)
    {
        var plan = Preview(RoutePlannerTests.Network().Build(), PolicyOf(Exc(destination)), RoutePlannerTests.Context());

        Assert.Equal(PlanRejectReason.OverlapsProtected, Single(plan).Reject);
        Assert.False(plan.Gate.IsOpen);
    }

    [Theory]
    [InlineData("198.51.0.0/16")]
    [InlineData("198.0.0.0/8")]
    [InlineData("203.0.0.0/8")]
    [InlineData("203.0.112.0/23")]
    public void Preview_ProtectedInsideException_Rejected(string destination)
    {
        var plan = Preview(RoutePlannerTests.Network().Build(), PolicyOf(Exc(destination)), RoutePlannerTests.Context());

        Assert.Equal(PlanRejectReason.OverlapsProtected, Single(plan).Reject);
        Assert.False(plan.Gate.IsOpen);
    }

    [Theory]
    [InlineData("198.51.99.0/24")]
    [InlineData("198.51.101.0/24")]
    [InlineData("203.0.112.0/24")]
    [InlineData("203.0.114.0/24")]
    public void Preview_AdjacentToProtectedWithoutOverlap_Planned(string destination)
    {
        var plan = Preview(RoutePlannerTests.Network().Build(), PolicyOf(Exc(destination)), RoutePlannerTests.Context());

        Assert.Equal(PlannedAction.Add, Single(plan).Action);
    }

    [Fact]
    public void CheckDestination_HostRouteProtectedInsideException_Rejected()
    {
        ProtectedPrefix[] protectedPrefixes = [new(Cidr.Parse("192.0.2.77/32"), PrefixOwner.Y)];

        Assert.Equal(PlanRejectReason.OverlapsProtected, RouteSafety.CheckDestination(Cidr.Parse("192.0.2.0/24"), protectedPrefixes));
        Assert.Null(RouteSafety.CheckDestination(Cidr.Parse("192.0.2.78/32"), protectedPrefixes));
    }

    [Fact]
    public void CheckDestination_NullProtectedList_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => RouteSafety.CheckDestination(Cidr.Parse("192.0.2.0/24"), null!));
    }

    [Fact]
    public void Authorize_OverlapRejectedAmongSafeExceptions_NoPartialAuthorization()
    {
        var policy = PolicyOf(Exc("192.0.2.0/24", id: "ok"), Exc("198.51.0.0/16", id: "overlap"));

        var result = Authorize(RoutePlannerTests.Network().Build(), policy, RoutePlannerTests.Context());

        Assert.Null(result.Authorized);
        Assert.Equal(PlanRejectReason.OverlapsProtected, Single(result.Plan, "overlap").Reject);
    }

    // ---- Preexisting routes are recorded, never owned (T06) ---------------------------------------------------------------

    [Fact]
    public void Preview_EquivalentRoutePreexisting_SkipsAndEmitsNoRemoveForIt()
    {
        var snapshot = RoutePlannerTests.Network().Route("192.0.2.0/24", "203.0.113.1", luid: RoutePlannerTests.EthernetLuid).Build();

        var plan = Preview(snapshot, PolicyOf(Exc("192.0.2.0/24")), RoutePlannerTests.Context());

        Assert.Equal(PlannedAction.SkipPreexisting, Single(plan).Action);
        Assert.DoesNotContain(plan.Operations, o => o.Action == PlannedAction.Remove);
        Assert.True(plan.Gate.IsOpen);
    }

    [Fact]
    public void Authorize_OnlyPreexistingEquivalentRoute_NothingToAuthorize()
    {
        var snapshot = RoutePlannerTests.Network().Route("192.0.2.0/24", "203.0.113.1", luid: RoutePlannerTests.EthernetLuid).Build();

        var result = Authorize(snapshot, PolicyOf(Exc("192.0.2.0/24")), RoutePlannerTests.Context());

        Assert.Null(result.Authorized);
        Assert.False(result.Plan.HasChanges);
    }

    [Fact]
    public void Preview_EquivalentRouteAlsoPresentOnOtherInterface_StillSkipsPreexisting()
    {
        var snapshot = RoutePlannerTests.Network()
            .Route("192.0.2.0/24", "203.0.113.1")
            .Route("192.0.2.0/24", "203.0.113.1", luid: RoutePlannerTests.EthernetLuid).Build();

        var plan = Preview(snapshot, PolicyOf(Exc("192.0.2.0/24")), RoutePlannerTests.Context());

        Assert.Equal(PlannedAction.SkipPreexisting, Single(plan).Action);
    }

    [Theory]
    [InlineData("203.0.113.99")]
    [InlineData("203.0.113.2")]
    [InlineData("0.0.0.0")]
    public void Preview_SamePrefixDifferentNextHop_RejectedAndNothingRemoved(string existingNextHop)
    {
        var snapshot = RoutePlannerTests.Network().Route("192.0.2.0/24", existingNextHop, luid: RoutePlannerTests.EthernetLuid).Build();

        var plan = Preview(snapshot, PolicyOf(Exc("192.0.2.0/24")), RoutePlannerTests.Context());

        Assert.Equal(PlanRejectReason.ConflictingRouteSamePrefix, Single(plan).Reject);
        Assert.DoesNotContain(plan.Operations, o => o.Action is PlannedAction.Add or PlannedAction.Remove);
        Assert.False(plan.Gate.IsOpen);
    }

    [Fact]
    public void Authorize_SamePrefixOnDifferentInterface_RejectedAndNotAuthorized()
    {
        var snapshot = RoutePlannerTests.Network().Route("192.0.2.0/24", "203.0.113.1").Build();

        var result = Authorize(snapshot, PolicyOf(Exc("192.0.2.0/24")), RoutePlannerTests.Context());

        Assert.Equal(PlanRejectReason.ConflictingRouteSamePrefix, Single(result.Plan).Reject);
        Assert.Null(result.Authorized);
    }

    [Fact]
    public void Preview_PreexistingRouteNotInLedger_NeverRemoved()
    {
        var snapshot = RoutePlannerTests.Network()
            .Route("10.99.0.0/16", "203.0.113.1", luid: RoutePlannerTests.EthernetLuid)
            .Route("192.0.2.0/24", "203.0.113.1", luid: RoutePlannerTests.EthernetLuid).Build();

        var plan = Preview(snapshot, PolicyOf(Exc("192.0.2.0/24")), RoutePlannerTests.Context());

        Assert.DoesNotContain(plan.Operations, o => o.Action == PlannedAction.Remove);
        Assert.Single(plan.Operations);
    }

    [Fact]
    public void Preview_OwnedRouteMissingFromSnapshot_KeptNeverReAddedNorRemoved()
    {
        var owned = RoutePlannerTests.Owned(PolicyFactory.RouteExceptionId, "192.0.2.0/24", "203.0.113.1");

        var plan = Preview(RoutePlannerTests.Network().Build(), PolicyOf(Exc("192.0.2.0/24")),
            RoutePlannerTests.Context(ledger: RoutePlannerTests.Ledger(owned)));

        Assert.Equal(PlannedAction.Keep, Single(plan).Action);
        Assert.DoesNotContain(plan.Operations, o => o.Action is PlannedAction.Add or PlannedAction.Remove);
    }

    [Fact]
    public void Authorize_OwnedRouteMissingFromSnapshot_NeverAuthorizesAReAdd()
    {
        var owned = RoutePlannerTests.Owned(PolicyFactory.RouteExceptionId, "192.0.2.0/24", "203.0.113.1");

        var result = Authorize(RoutePlannerTests.Network().Build(), PolicyOf(Exc("192.0.2.0/24")),
            RoutePlannerTests.Context(ledger: RoutePlannerTests.Ledger(owned)));

        Assert.Null(result.Authorized);
        Assert.DoesNotContain(result.Plan.Operations, o => o.Action == PlannedAction.Add);
    }

    // FR-17: the full-tunnel /1 pair hides the Y resolver from the explicit-route check, so the resolver address itself is compared.
    [Fact]
    public void Authorize_ExceptionCoversVpnResolverUnderFullTunnel_RefusedAndNeverAuthorized()
    {
        var snapshot = RoutePlannerTests.Network().Dns("10.200.0.53").Build();

        var result = Authorize(snapshot, PolicyOf(Exc("10.0.0.0/8")), RoutePlannerTests.Context());

        Assert.Null(result.Authorized);
        Assert.Equal(PlanRejectReason.CoversVpnDnsOrGateway, Single(result.Plan).Reject);
        Assert.Equal(NtmStatusCode.RouteConflict, result.Plan.Gate.Code);
    }

    // ---- VPN (Y) interface is never a route target ------------------------------------------------------------------------

    [Fact]
    public void Preview_ExceptionOnVpnInterface_NeverAdded()
    {
        var plan = Preview(RoutePlannerTests.Network().Build(),
            PolicyOf(Exc("192.0.2.0/24", "198.51.100.1", interfaceId: PolicyFactory.VpnAdapterId)), RoutePlannerTests.Context());

        Assert.NotEqual(PlannedAction.Add, Single(plan).Action);
        Assert.False(plan.HasChanges);
    }

    [Fact]
    public void Authorize_VpnAdapterEvenIfListedAsApproved_NeverAuthorizedForThatInterface()
    {
        var policy = PolicyOf(Exc("192.0.2.0/24", "198.51.100.1", interfaceId: PolicyFactory.VpnAdapterId));
        policy = policy with
        {
            Network = policy.Network with { ApprovedInterfaceIds = [PolicyFactory.ApprovedInterfaceId, PolicyFactory.VpnAdapterId] },
        };

        var result = Authorize(RoutePlannerTests.Network().Build(), policy, RoutePlannerTests.Context());

        Assert.Equal(PlannedAction.Inactive, Single(result.Plan).Action);
        Assert.Null(result.Authorized);
        Assert.DoesNotContain(result.Plan.Identity.Checks, c => c.Confirmed && c.InterfaceId == PolicyFactory.VpnAdapterId);
    }

    // ---- Validity window --------------------------------------------------------------------------------------------------

    [Fact]
    public void Preview_NotYetValid_InactiveAndNotAuthorized()
    {
        var policy = PolicyOf(Exc("192.0.2.0/24", from: Now.AddTicks(1)));

        var result = Authorize(RoutePlannerTests.Network().Build(), policy, RoutePlannerTests.Context());

        Assert.Equal(PlannedAction.Inactive, Single(result.Plan).Action);
        Assert.Null(result.Authorized);
    }

    [Fact]
    public void Preview_ValidFromIsInclusive_AddsAtExactInstant()
    {
        var plan = Preview(RoutePlannerTests.Network().Build(), PolicyOf(Exc("192.0.2.0/24", from: Now)), RoutePlannerTests.Context());

        Assert.Equal(PlannedAction.Add, Single(plan).Action);
    }

    [Fact]
    public void Preview_ValidUntilIsExclusive_InactiveAtExactInstant()
    {
        var policy = PolicyOf(Exc("192.0.2.0/24", until: Now));

        var plan = Preview(RoutePlannerTests.Network().Build(), policy, RoutePlannerTests.Context());

        Assert.Equal(PlannedAction.Inactive, Single(plan).Action);
    }

    [Fact]
    public void Preview_OneTickBeforeValidUntil_StillAdds()
    {
        var plan = Preview(RoutePlannerTests.Network().Build(), PolicyOf(Exc("192.0.2.0/24", until: Now.AddTicks(1))),
            RoutePlannerTests.Context());

        Assert.Equal(PlannedAction.Add, Single(plan).Action);
    }

    [Fact]
    public void Preview_ValidUntilInNonUtcOffsetEqualToNow_InactiveByInstantComparison()
    {
        var until = Now.ToOffset(TimeSpan.FromHours(5));

        var plan = Preview(RoutePlannerTests.Network().Build(), PolicyOf(Exc("192.0.2.0/24", until: until)), RoutePlannerTests.Context());

        Assert.Equal(PlannedAction.Inactive, Single(plan).Action);
    }

    [Fact]
    public void Preview_UnsafeExceptionOutsideWindow_InactiveNeverAdd()
    {
        var policy = PolicyOf(Exc("0.0.0.0/0", id: "past", until: Now.AddSeconds(-1)), Exc("128.0.0.0/1", id: "future", from: Now.AddSeconds(1)));

        var plan = Preview(RoutePlannerTests.Network().Build(), policy, RoutePlannerTests.Context());

        Assert.All(plan.Operations, o => Assert.Equal(PlannedAction.Inactive, o.Action));
        Assert.True(plan.Gate.IsOpen);
        Assert.False(plan.HasChanges);
    }

    [Fact]
    public void Preview_OwnedRouteWhoseExceptionNotYetValid_Removed()
    {
        var owned = RoutePlannerTests.Owned(PolicyFactory.RouteExceptionId, "192.0.2.0/24", "203.0.113.1");
        var snapshot = RoutePlannerTests.Network().Route("192.0.2.0/24", "203.0.113.1", luid: RoutePlannerTests.EthernetLuid).Build();

        var plan = Preview(snapshot, PolicyOf(Exc("192.0.2.0/24", from: Now.AddHours(1))), RoutePlannerTests.Context(ledger: RoutePlannerTests.Ledger(owned)));

        Assert.Contains(plan.Operations, o => o.Action == PlannedAction.Remove && o.Key == owned.Key);
        Assert.DoesNotContain(plan.Operations, o => o.Action == PlannedAction.Add);
    }

    // ---- DiagnosticsOnly (FR-15): preview allowed, nothing executable -----------------------------------------------------

    [Theory]
    [InlineData("policy-mode")]
    [InlineData("admin-cap")]
    [InlineData("admin-default")]
    [InlineData("policy-kill-switch")]
    [InlineData("admin-kill-switch")]
    public void Authorize_DiagnosticsOnlyInAnyForm_NeverYieldsAuthorizedPlan(string cause)
    {
        var policy = PolicyFactory.Active(killSwitch: cause == "policy-kill-switch");
        var context = RoutePlannerTests.Context();
        switch (cause)
        {
            case "policy-mode": policy = policy with { Mode = PolicyMode.DiagnosticsOnly }; break;
            case "admin-cap": context = context with { Admin = new AdminOverrides(false, PolicyMode.DiagnosticsOnly) }; break;
            case "admin-default": context = context with { Admin = AdminOverrides.Default }; break;
            case "admin-kill-switch": context = context with { Admin = new AdminOverrides(true, PolicyMode.ApprovedRoutes) }; break;
        }

        var result = Authorize(RoutePlannerTests.Network().Build(), policy, context);

        Assert.Null(result.Authorized);
        Assert.Equal(PolicyMode.DiagnosticsOnly, result.Plan.Mode.EffectiveMode);
        Assert.False(result.Plan.Gate.IsOpen);
        Assert.False(result.Plan.IsApplicable);
        Assert.NotEmpty(result.Plan.Gate.Blockers);
    }

    [Fact]
    public void Preview_DiagnosticsOnly_NeverHasAuthorizedOperationsEvenWithOwnedRoutesToRemove()
    {
        var owned = RoutePlannerTests.Owned(RoutePlannerTests.OldExceptionId, "10.99.0.0/16", "203.0.113.1");
        var snapshot = RoutePlannerTests.Network().Route("10.99.0.0/16", "203.0.113.1", luid: RoutePlannerTests.EthernetLuid).Build();
        var policy = PolicyFactory.Active() with { Mode = PolicyMode.DiagnosticsOnly };

        var result = Authorize(snapshot, policy, RoutePlannerTests.Context(ledger: RoutePlannerTests.Ledger(owned)));

        Assert.Null(result.Authorized);
        Assert.False(result.Plan.IsApplicable);
    }

    // ---- Authorize re-checks the gate at "now" (TOCTOU) -------------------------------------------------------------------

    [Fact]
    public void Authorize_BaselineGateOpen_ProducesAuthorizedPlan()
    {
        var result = Authorize(RoutePlannerTests.Network().Build(), PolicyOf(Exc("192.0.2.0/24")), RoutePlannerTests.Context());

        Assert.NotNull(result.Authorized);
        Assert.True(result.Plan.Gate.IsOpen);
    }

    [Theory]
    [InlineData("vpn-disconnected", GateBlocker.VpnNotConnected)]
    [InlineData("vpn-unknown", GateBlocker.VpnStateUnknown)]
    [InlineData("admin-kill-switch", GateBlocker.KillSwitch)]
    [InlineData("admin-cap", GateBlocker.ModeCapped)]
    [InlineData("ledger-latched", GateBlocker.ConflictLatched)]
    [InlineData("journal-unhealthy", GateBlocker.JournalUnhealthy)]
    [InlineData("authorization-expired", GateBlocker.AuthorizationExpired)]
    [InlineData("network-unconfirmed", GateBlocker.NetworkNotIdentified)]
    [InlineData("interface-gone", GateBlocker.NetworkNotIdentified)]
    [InlineData("interface-down", GateBlocker.NetworkNotIdentified)]
    [InlineData("conflicting-route-appeared", GateBlocker.ExceptionRejected)]
    [InlineData("vpn-covers-route-appeared", GateBlocker.ExceptionRejected)]
    public void Authorize_ConditionChangedSincePreview_Refuses(string change, GateBlocker expected)
    {
        var policy = PolicyOf(Exc("192.0.2.0/24"));
        var context = RoutePlannerTests.Context();
        var snapshot = RoutePlannerTests.Network().Build();
        switch (change)
        {
            case "vpn-disconnected":
                context = context with { Vpn = new VpnAssessment(VpnState.Disconnected, Confidence.High, [VpnEvidence.LinkDown], [PolicyFactory.VpnAdapterId]) };
                break;
            case "vpn-unknown": context = context with { Vpn = VpnAssessment.Unknown(VpnEvidence.Fallthrough) }; break;
            case "admin-kill-switch": context = context with { Admin = new AdminOverrides(true, PolicyMode.ApprovedRoutes) }; break;
            case "admin-cap": context = context with { Admin = new AdminOverrides(false, PolicyMode.DiagnosticsOnly) }; break;
            case "ledger-latched":
                context = context with { Ledger = LedgerState.Empty with { Latch = new ConflictLatch(Now, NtmStatusCode.RouteConflict, null, 0) } };
                break;
            case "journal-unhealthy": context = context with { Ledger = LedgerState.Empty with { Healthy = false } }; break;
            case "authorization-expired":
                policy = PolicyFactory.Active(authorizationValidUntilUtc: Now, routeExceptions: [Exc("192.0.2.0/24")]);
                break;
            case "network-unconfirmed":
                snapshot = new SnapshotBuilder()
                    .Interface("Ethernet", PolicyFactory.ApprovedInterfaceId).Address("203.0.113.10/24").Gateway("203.0.113.1")
                        .DnsSuffix("other.example.invalid").Category(NetworkCategory.DomainAuthenticated)
                    .Interface("Tunnel", PolicyFactory.VpnAdapterId).IfType(131).Address("198.51.100.5/24").Build();
                break;
            case "interface-gone":
                snapshot = new SnapshotBuilder().Interface("Tunnel", PolicyFactory.VpnAdapterId).IfType(131).Address("198.51.100.5/24").Build();
                break;
            case "interface-down":
                snapshot = snapshot with
                {
                    Interfaces = [.. snapshot.Interfaces.Select(i => i.Luid == RoutePlannerTests.EthernetLuid ? i with { OperStatus = OperStatus.Down } : i)],
                };
                break;
            case "conflicting-route-appeared":
                snapshot = RoutePlannerTests.Network().Route("192.0.2.0/24", "203.0.113.50", luid: RoutePlannerTests.EthernetLuid).Build();
                break;
            case "vpn-covers-route-appeared":
                snapshot = RoutePlannerTests.Network().Route("192.0.0.0/16", "198.51.100.1").Build();
                break;
        }

        var result = Authorize(snapshot, policy, context);

        Assert.Null(result.Authorized);
        Assert.False(result.Plan.Gate.IsOpen);
        Assert.Contains(expected, result.Plan.Gate.Blockers);
    }

    [Fact]
    public void Authorize_NowMovesPastAuthorizationEnd_SecondCallRefusedAndNoStalePlanReused()
    {
        var authorizationEnd = Now.AddMinutes(10);
        var policy = PolicyFactory.Active(authorizationValidUntilUtc: authorizationEnd, routeExceptions: [Exc("192.0.2.0/24")]);
        var snapshot = RoutePlannerTests.Network().Build();
        var planner = new RoutePlanner();

        var first = planner.Authorize(snapshot, policy, RoutePlannerTests.Context());
        var second = planner.Authorize(snapshot, policy, RoutePlannerTests.Context() with { NowUtc = authorizationEnd });

        Assert.NotNull(first.Authorized);
        Assert.Null(second.Authorized);
        Assert.Contains(GateBlocker.AuthorizationExpired, second.Plan.Gate.Blockers);
        Assert.NotEqual(first.Plan.PlanId, second.Plan.PlanId);
    }

    [Fact]
    public void Authorize_OneTickBeforeAuthorizationEnd_StillAuthorized()
    {
        var policy = PolicyFactory.Active(authorizationValidUntilUtc: Now.AddTicks(1), routeExceptions: [Exc("192.0.2.0/24")]);

        var result = Authorize(RoutePlannerTests.Network().Build(), policy, RoutePlannerTests.Context());

        Assert.NotNull(result.Authorized);
    }

    [Fact]
    public void Authorize_RepeatedCalls_FreshPlanIdAndExpiryPerNow()
    {
        var snapshot = RoutePlannerTests.Network().Build();
        var policy = PolicyOf(Exc("192.0.2.0/24"));
        var planner = new RoutePlanner();

        var a = planner.Authorize(snapshot, policy, RoutePlannerTests.Context());
        var b = planner.Authorize(snapshot, policy, RoutePlannerTests.Context() with { NowUtc = Now.AddSeconds(20) });

        Assert.NotEqual(a.Authorized!.PlanId, b.Authorized!.PlanId);
        Assert.Equal(Now + RoutePlanner.AuthorizationLifetime, a.Authorized.ExpiresUtc);
        Assert.Equal(Now.AddSeconds(20) + RoutePlanner.AuthorizationLifetime, b.Authorized.ExpiresUtc);
    }

    [Fact]
    public void Authorize_Signature_AcceptsOnlyTrustedInputsNeverACallerSuppliedPlan()
    {
        var method = typeof(RoutePlanner).GetMethod(nameof(RoutePlanner.Authorize));

        Assert.NotNull(method);
        var parameterTypes = method.GetParameters().Select(p => p.ParameterType).ToArray();
        Assert.Equal([typeof(NetworkSnapshot), typeof(ValidatedPolicy), typeof(PlanningContext)], parameterTypes);
        Assert.Equal(typeof(AuthorizationResult), method.ReturnType);
    }

    // ---- AuthorizedRoutePlan cannot be forged (SPEC 10.4) -----------------------------------------------------------------

    [Fact]
    public void AuthorizedRoutePlan_PublicSurface_HasNoConstructorNoSettersNoFactories()
    {
        var type = typeof(AuthorizedRoutePlan);

        Assert.Empty(type.GetConstructors(PublicInstance));
        Assert.All(type.GetProperties(PublicInstance), p => Assert.False(p.SetMethod?.IsPublic ?? false, p.Name));
        Assert.DoesNotContain(type.GetFields(PublicInstance | BindingFlags.Static), f => !f.IsInitOnly || f.FieldType == type);
        Assert.DoesNotContain(type.GetMethods(BindingFlags.Public | BindingFlags.Static | BindingFlags.DeclaredOnly), m => m.ReturnType == type);
        Assert.True(type.IsSealed);
    }

    [Fact]
    public void AuthorizedRoutePlan_OnlyPublicSourceInAssembly_IsAuthorizationResultAndNothingConstructsIt()
    {
        var producers = typeof(RoutePlanner).Assembly.GetExportedTypes()
            .SelectMany(t => t.GetMembers(BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly)
                .Where(m => m is MethodInfo { IsSpecialName: false } method && ProducesPlan(method.ReturnType)
                    || m is PropertyInfo property && ProducesPlan(property.PropertyType))
                .Select(m => $"{t.Name}.{m.Name}"))
            .Order(StringComparer.Ordinal)
            .ToArray();

        Assert.Equal(["AuthorizationResult.Authorized"], producers);
    }

    private static bool ProducesPlan(Type type) =>
        type == typeof(AuthorizedRoutePlan) || type.IsGenericType && type.GetGenericArguments().Contains(typeof(AuthorizedRoutePlan));

    [Fact]
    public void AuthorizedRoutePlan_ActivatorWithPublicOnlyBinding_Throws()
    {
        Assert.Throws<MissingMethodException>(() => Activator.CreateInstance(typeof(AuthorizedRoutePlan), nonPublic: false));
    }

    public static TheoryData<string> ForgedPlanJson =>
    [
        "{}",
        """{"planId":"11111111-1111-1111-1111-111111111111","policyId":"x","policyRevision":1,"networkGeneration":1,"expiresUtc":"2099-01-01T00:00:00Z","operations":[],"verificationProbes":[],"probeTimeout":"00:00:05"}""",
        """{"PlanId":"11111111-1111-1111-1111-111111111111","PolicyId":"x","PolicyRevision":1,"NetworkGeneration":1,"ExpiresUtc":"2099-01-01T00:00:00Z","Operations":[],"VerificationProbes":[],"ProbeTimeout":"00:00:05"}""",
        "null",
        "[]",
    ];

    [Theory]
    [MemberData(nameof(ForgedPlanJson))]
    public void AuthorizedRoutePlan_JsonDeserialization_ThrowsOrYieldsNothing(string json)
    {
        foreach (var options in new[]
        {
            new JsonSerializerOptions(),
            new JsonSerializerOptions { PropertyNameCaseInsensitive = true, IncludeFields = true, PropertyNamingPolicy = JsonNamingPolicy.CamelCase },
            new JsonSerializerOptions { PreferredObjectCreationHandling = System.Text.Json.Serialization.JsonObjectCreationHandling.Populate },
        })
        {
            AuthorizedRoutePlan? plan = null;
            var failed = false;
            try
            {
                plan = JsonSerializer.Deserialize<AuthorizedRoutePlan>(json, options);
            }
            catch (Exception exception) when (exception is NotSupportedException or JsonException or InvalidOperationException)
            {
                failed = true;
            }

            Assert.True(failed || plan is null, "a forged AuthorizedRoutePlan was materialised from JSON");
        }
    }

    [Fact]
    public void AuthorizationResult_JsonRoundTripOfRealAuthorization_NeverRevivesAnAuthorizedPlan()
    {
        var real = Authorize(RoutePlannerTests.Network().Build(), PolicyOf(Exc("192.0.2.0/24")), RoutePlannerTests.Context());
        Assert.NotNull(real.Authorized);
        var json = """{"Plan":null,"Authorized":{"PlanId":"11111111-1111-1111-1111-111111111111","PolicyId":"x","PolicyRevision":1,"NetworkGeneration":1,"ExpiresUtc":"2099-01-01T00:00:00Z","Operations":[],"VerificationProbes":[],"ProbeTimeout":"00:00:05"}}""";

        AuthorizationResult? revived = null;
        var failed = false;
        try
        {
            revived = JsonSerializer.Deserialize<AuthorizationResult>(json);
        }
        catch (Exception exception) when (exception is NotSupportedException or JsonException or InvalidOperationException)
        {
            failed = true;
        }

        Assert.True(failed || revived?.Authorized is null, "a forged AuthorizedRoutePlan was materialised through AuthorizationResult");
    }
}
