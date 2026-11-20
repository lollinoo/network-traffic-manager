using System.Net;
using Ntm.Core.Inventory;
using Ntm.Core.Net;
using Ntm.Core.Routing;
using Ntm.Core.Tests.TestKit;

namespace Ntm.Core.Tests.Routing;

public class RouteSelectorTests
{
    private static readonly IPAddress Dest = IPAddress.Parse("10.1.2.3");
    private static readonly IPAddress ExternalDest = IPAddress.Parse("8.8.8.8");

    [Fact]
    public void LongestPrefixBeatsLowerMetricDefault()
    {
        var snapshot = new SnapshotBuilder()
            .Interface("Ethernet").Ipv4(metric: 10).Route("0.0.0.0/0", "203.0.113.1", metric: 0)
            .Interface("Tunnel").Ipv4(metric: 20).Route("10.0.0.0/8", "198.51.100.1", metric: 500)
            .Build();

        var selection = RouteSelector.Select(snapshot, Dest);

        Assert.Equal(RouteSelectionOutcome.Selected, selection.Outcome);
        Assert.Equal(Cidr.Parse("10.0.0.0/8"), selection.Route!.Destination);
        Assert.Equal("Tunnel", selection.Interface!.FriendlyName);
        Assert.Equal(520, selection.EffectiveMetric);
        Assert.Empty(selection.Tied);
    }

    [Fact]
    public void LongestPrefix_AmongNestedPrefixes_Wins()
    {
        var snapshot = new SnapshotBuilder()
            .Interface("A").Route("10.0.0.0/8", metric: 0).Route("10.1.0.0/16", metric: 900).Route("10.1.2.0/24", metric: 5000)
            .Route("10.1.3.0/24", metric: 0)
            .Build();

        var selection = RouteSelector.Select(snapshot, Dest);

        Assert.Equal(Cidr.Parse("10.1.2.0/24"), selection.Route!.Destination);
    }

    [Fact]
    public void EqualPrefix_LowestEffectiveMetricWins()
    {
        // Route metric alone would pick Wifi (0 < 10); route + interface metric picks Ethernet (30 < 50).
        var snapshot = new SnapshotBuilder()
            .Interface("Wifi").Ipv4(metric: 50).Route("0.0.0.0/0", "192.0.2.1", metric: 0)
            .Interface("Ethernet").Ipv4(metric: 20).Route("0.0.0.0/0", "203.0.113.1", metric: 10)
            .Build();

        var selection = RouteSelector.Select(snapshot, ExternalDest);

        Assert.Equal(RouteSelectionOutcome.Selected, selection.Outcome);
        Assert.Equal("Ethernet", selection.Interface!.FriendlyName);
        Assert.Equal(IPAddress.Parse("203.0.113.1"), selection.Route!.NextHop);
        Assert.Equal(30, selection.EffectiveMetric);
    }

    [Fact]
    public void EqualEffectiveMetric_Ambiguous()
    {
        var snapshot = new SnapshotBuilder()
            .Interface("A").Ipv4(metric: 20).Route("0.0.0.0/0", "192.0.2.1", metric: 5)
            .Interface("B").Ipv4(metric: 5).Route("0.0.0.0/0", "203.0.113.1", metric: 20)
            .Interface("C").Ipv4(metric: 5).Route("0.0.0.0/0", "198.51.100.1", metric: 21)
            .Build();

        var selection = RouteSelector.Select(snapshot, ExternalDest);

        Assert.Equal(RouteSelectionOutcome.Ambiguous, selection.Outcome);
        Assert.Null(selection.Route);
        Assert.Null(selection.Interface);
        Assert.Equal(25, selection.EffectiveMetric);
        Assert.Equal(2, selection.Tied.Count);
        Assert.Equal(
            new[] { IPAddress.Parse("192.0.2.1"), IPAddress.Parse("203.0.113.1") },
            selection.Tied.Select(r => r.NextHop).ToArray());
    }

    [Fact]
    public void EqualMetricOnShorterPrefix_IsNotATie()
    {
        var snapshot = new SnapshotBuilder()
            .Interface("A").Route("10.0.0.0/8", "192.0.2.1", metric: 10)
            .Interface("B").Route("10.1.0.0/16", "203.0.113.1", metric: 10)
            .Interface("C").Route("10.0.0.0/8", "198.51.100.1", metric: 10)
            .Build();

        var selection = RouteSelector.Select(snapshot, Dest);

        Assert.Equal(RouteSelectionOutcome.Selected, selection.Outcome);
        Assert.Equal("B", selection.Interface!.FriendlyName);
    }

    [Fact]
    public void InterfaceDown_Skipped()
    {
        var snapshot = new SnapshotBuilder()
            .Interface("Down").Status(OperStatus.Down).Ipv4(metric: 1).Route("0.0.0.0/0", "192.0.2.1", metric: 0)
            .Interface("Up").Ipv4(metric: 40).Route("0.0.0.0/0", "203.0.113.1", metric: 0)
            .Build();

        var selection = RouteSelector.Select(snapshot, ExternalDest);

        Assert.Equal(RouteSelectionOutcome.Selected, selection.Outcome);
        Assert.Equal("Up", selection.Interface!.FriendlyName);
    }

    [Fact]
    public void MoreSpecificRouteOnDownInterface_FallsBackToShorterPrefix()
    {
        var snapshot = new SnapshotBuilder()
            .Interface("Tunnel").Status(OperStatus.Down).Route("10.1.0.0/16")
            .Interface("Ethernet").Route("0.0.0.0/0", "203.0.113.1")
            .Build();

        var selection = RouteSelector.Select(snapshot, Dest);

        Assert.Equal("Ethernet", selection.Interface!.FriendlyName);
    }

    [Theory]
    [InlineData(OperStatus.Unknown)]
    [InlineData(OperStatus.Testing)]
    [InlineData(OperStatus.Dormant)]
    [InlineData(OperStatus.NotPresent)]
    [InlineData(OperStatus.LowerLayerDown)]
    public void InterfaceNotUp_NoRoute(OperStatus status)
    {
        var snapshot = new SnapshotBuilder()
            .Interface("A").Status(status).Route("0.0.0.0/0", "203.0.113.1")
            .Build();

        Assert.Equal(RouteSelectionOutcome.NoRoute, RouteSelector.Select(snapshot, ExternalDest).Outcome);
    }

    [Fact]
    public void FamilyNotConnectedOrOff_Skipped()
    {
        var snapshot = new SnapshotBuilder()
            .Interface("Disconnected").Ipv4(metric: 1, connected: false).Route("0.0.0.0/0", "192.0.2.1")
            .Interface("FamilyOff").Edit(i => i with { Ipv4 = null }).Route("0.0.0.0/0", "198.51.100.1")
            .Interface("Good").Ipv4(metric: 90).Route("0.0.0.0/0", "203.0.113.1")
            .Build();

        var selection = RouteSelector.Select(snapshot, ExternalDest);

        Assert.Equal("Good", selection.Interface!.FriendlyName);
    }

    [Fact]
    public void RouteWithoutInterface_Skipped()
    {
        var snapshot = new SnapshotBuilder()
            .Interface("Ethernet").Ipv4(metric: 90).Route("0.0.0.0/0", "203.0.113.1")
            .Route("0.0.0.0/0", "192.0.2.1", metric: 0, luid: 0xDEAD)
            .Build();

        var selection = RouteSelector.Select(snapshot, ExternalDest);

        Assert.Equal(RouteSelectionOutcome.Selected, selection.Outcome);
        Assert.Equal("Ethernet", selection.Interface!.FriendlyName);
    }

    [Fact]
    public void DisableDefaultRoutes_SkipsSlash0()
    {
        var snapshot = new SnapshotBuilder()
            .Interface("NoDefault").Ipv4(metric: 1, disableDefaultRoutes: true).Route("0.0.0.0/0", "192.0.2.1")
            .Interface("Ethernet").Ipv4(metric: 90).Route("0.0.0.0/0", "203.0.113.1")
            .Build();

        var selection = RouteSelector.Select(snapshot, ExternalDest);

        Assert.Equal("Ethernet", selection.Interface!.FriendlyName);
    }

    [Fact]
    public void DisableDefaultRoutes_OnlyDefaultOnInterface_NoRoute()
    {
        var snapshot = new SnapshotBuilder()
            .Interface("NoDefault").Ipv4(disableDefaultRoutes: true).Route("0.0.0.0/0", "192.0.2.1")
            .Build();

        Assert.Equal(RouteSelectionOutcome.NoRoute, RouteSelector.Select(snapshot, ExternalDest).Outcome);
    }

    [Fact]
    public void DisableDefaultRoutes_StillAllowsSpecificRoutes()
    {
        var snapshot = new SnapshotBuilder()
            .Interface("NoDefault").Ipv4(disableDefaultRoutes: true).Route("10.0.0.0/8").Route("0.0.0.0/1").Route("128.0.0.0/1")
            .Build();

        Assert.Equal(RouteSelectionOutcome.Selected, RouteSelector.Select(snapshot, Dest).Outcome);
        Assert.Equal(Cidr.Parse("128.0.0.0/1"), RouteSelector.Select(snapshot, IPAddress.Parse("200.1.1.1")).Route!.Destination);
    }

    [Fact]
    public void NoMatch_NoRoute()
    {
        var snapshot = new SnapshotBuilder()
            .Interface("A").Route("10.0.0.0/8").Route("192.0.2.0/24")
            .Build();

        var selection = RouteSelector.Select(snapshot, ExternalDest);

        Assert.Equal(RouteSelectionOutcome.NoRoute, selection.Outcome);
        Assert.Null(selection.Route);
        Assert.Null(selection.Interface);
        Assert.Equal(0, selection.EffectiveMetric);
        Assert.Empty(selection.Tied);
    }

    [Fact]
    public void EmptySnapshot_NoRoute()
    {
        var snapshot = new SnapshotBuilder().Build();

        Assert.Equal(RouteSelectionOutcome.NoRoute, RouteSelector.Select(snapshot, ExternalDest).Outcome);
    }

    [Fact]
    public void Ipv6_Selected()
    {
        var snapshot = new SnapshotBuilder()
            .Interface("Ethernet").Ipv4(metric: 5).Ipv6(metric: 40)
            .Route("0.0.0.0/0", "203.0.113.1")
            .Route("::/0", "fe80::1", metric: 10)
            .Route("2001:db8::/32", metric: 256)
            .Interface("Tunnel").Ipv6(metric: 1)
            .Route("2001:db8:1::/48", metric: 3)
            .Build();

        var specific = RouteSelector.Select(snapshot, IPAddress.Parse("2001:db8:1::99"));
        var network = RouteSelector.Select(snapshot, IPAddress.Parse("2001:db8:2::1"));
        var fallback = RouteSelector.Select(snapshot, IPAddress.Parse("2606:4700::1"));

        Assert.Equal(Cidr.Parse("2001:db8:1::/48"), specific.Route!.Destination);
        Assert.Equal("Tunnel", specific.Interface!.FriendlyName);
        Assert.Equal(4, specific.EffectiveMetric);
        Assert.Equal(Cidr.Parse("2001:db8::/32"), network.Route!.Destination);
        Assert.Equal(296, network.EffectiveMetric);
        Assert.Equal(Cidr.Parse("::/0"), fallback.Route!.Destination);
        Assert.Equal(50, fallback.EffectiveMetric);
    }

    [Fact]
    public void FamilyMismatch_IgnoresOtherFamilyRoutes()
    {
        var snapshot = new SnapshotBuilder()
            .Interface("Ethernet").Ipv6()
            .Route("0.0.0.0/0", "203.0.113.1")
            .Route("::/0", "fe80::1")
            .Build();

        Assert.Equal("0.0.0.0/0", RouteSelector.Select(snapshot, ExternalDest).Route!.Destination.ToString());
        Assert.Equal("::/0", RouteSelector.Select(snapshot, IPAddress.Parse("2606:4700::1")).Route!.Destination.ToString());
    }

    [Fact]
    public void Ipv6Destination_UsesIpv6InterfaceMetric_AndIpv6StateRequired()
    {
        var snapshot = new SnapshotBuilder()
            .Interface("V4Only").Ipv4(metric: 1).Route("::/0", "fe80::1")
            .Interface("Dual").Ipv4(metric: 1).Ipv6(metric: 77).Route("::/0", "fe80::2", metric: 3)
            .Build();

        var selection = RouteSelector.Select(snapshot, IPAddress.Parse("2606:4700::1"));

        Assert.Equal("Dual", selection.Interface!.FriendlyName);
        Assert.Equal(80, selection.EffectiveMetric);
    }

    [Fact]
    public void Ipv6_Ambiguous()
    {
        var snapshot = new SnapshotBuilder()
            .Interface("A").Ipv6(metric: 10).Route("::/0", "fe80::1", metric: 5)
            .Interface("B").Ipv6(metric: 5).Route("::/0", "fe80::2", metric: 10)
            .Build();

        var selection = RouteSelector.Select(snapshot, IPAddress.Parse("2606:4700::1"));

        Assert.Equal(RouteSelectionOutcome.Ambiguous, selection.Outcome);
        Assert.Equal(2, selection.Tied.Count);
    }

    [Fact]
    public void EffectiveMetric_SumsRouteAndInterfaceMetricWithoutOverflow()
    {
        var snapshot = new SnapshotBuilder()
            .Interface("A").Ipv4(metric: uint.MaxValue).Route("0.0.0.0/0", metric: uint.MaxValue)
            .Build();

        var metric = RouteSelector.EffectiveMetric(snapshot, snapshot.Routes[0]);

        Assert.Equal(2L * uint.MaxValue, metric);
    }

    [Fact]
    public void EffectiveMetric_UnusableInterface_Null()
    {
        var snapshot = new SnapshotBuilder()
            .Interface("Down").Status(OperStatus.Down).Route("0.0.0.0/0")
            .Interface("Off").Edit(i => i with { Ipv4 = null }).Route("0.0.0.0/0")
            .Interface("Disconnected").Ipv4(connected: false).Route("0.0.0.0/0")
            .Route("0.0.0.0/0", luid: 0xDEAD)
            .Build();

        Assert.All(snapshot.Routes, r => Assert.Null(RouteSelector.EffectiveMetric(snapshot, r)));
    }

    [Fact]
    public void EffectiveMetric_UsesFamilyOfTheRoute()
    {
        var snapshot = new SnapshotBuilder()
            .Interface("Dual").Ipv4(metric: 10).Ipv6(metric: 100).Route("0.0.0.0/0", metric: 1).Route("::/0", metric: 2)
            .Build();

        Assert.Equal(11, RouteSelector.EffectiveMetric(snapshot, snapshot.Routes[0]));
        Assert.Equal(102, RouteSelector.EffectiveMetric(snapshot, snapshot.Routes[1]));
    }

    [Fact]
    public void Select_NullArguments_Throw()
    {
        var snapshot = new SnapshotBuilder().Build();

        Assert.Throws<ArgumentNullException>(() => RouteSelector.Select(null!, Dest));
        Assert.Throws<ArgumentNullException>(() => RouteSelector.Select(snapshot, null!));
    }
}
