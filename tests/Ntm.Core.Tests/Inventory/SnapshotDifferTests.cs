using System.Net;
using Ntm.Core.Inventory;
using Ntm.Core.Net;
using Ntm.Core.Tests.TestKit;

namespace Ntm.Core.Tests.Inventory;

public class SnapshotDifferTests
{
    private static readonly Guid EthernetId = SnapshotBuilder.IdOf(1);
    private static readonly Guid TunnelId = SnapshotBuilder.IdOf(2);

    private static readonly IReadOnlySet<Guid> TunnelOnly = new HashSet<Guid> { TunnelId };

    // Interface 1: the physical, domain-joined ethernet adapter that owns the IPv4 default route.
    private static SnapshotBuilder Physical() => new SnapshotBuilder()
        .Interface("Ethernet").Address("203.0.113.10/24").Gateway("203.0.113.1").Dns("203.0.113.2")
        .Route("0.0.0.0/0", "203.0.113.1").Route("203.0.113.0/24");

    // Interface 2: the VPN tunnel with the usual /1 pair, a lower interface metric and a multicast route.
    private static SnapshotBuilder WithTunnel(SnapshotBuilder builder) => builder
        .Interface("Tunnel").IfType(131).Ipv4(metric: 1).Address("198.51.100.5/32")
        .Route("0.0.0.0/1", "198.51.100.1").Route("128.0.0.0/1", "198.51.100.1").Route("224.0.0.0/4");

    [Fact]
    public void Compare_IdenticalSnapshots_NoSignificantChanges()
    {
        var snapshot = Physical().Nrpt([".corp.example"], ["203.0.113.2"]).DnsSearchSuffixes("corp.example").Build();

        var diff = SnapshotDiffer.Compare(snapshot, snapshot);

        Assert.False(diff.HasSignificantChanges);
        Assert.Empty(diff.Changes);
        Assert.Empty(diff.Findings);
        Assert.All(Enum.GetValues<DiffArea>(), area => Assert.Equal(0, diff.CountsByArea[area]));
    }

    [Fact]
    public void Compare_VpnConnect_DefaultOwnerMovesToTunnelTaggedExpectedVpnChange()
    {
        var before = Physical().Build();
        var after = WithTunnel(Physical()).Build();

        var diff = SnapshotDiffer.Compare(before, after, TunnelOnly);

        var owner = Assert.Single(diff.Changes, c => c.Area == DiffArea.DefaultRoute);
        Assert.Equal("default:ipv4", owner.Key);
        Assert.Equal(ChangeKind.Modified, owner.Kind);
        Assert.Equal(DiffTag.ExpectedVpnChange, owner.Tag);
        Assert.Equal(new FieldChange("owner", EthernetId.ToString(), TunnelId.ToString()), Assert.Single(owner.Fields));
        Assert.Equal([DiffFinding.DefaultOwnerChangedV4], diff.Findings);
        Assert.True(diff.HasSignificantChanges);

        var tunnel = Assert.Single(diff.Changes, c => c.Area == DiffArea.Interface);
        Assert.Equal(ChangeKind.Added, tunnel.Kind);
        Assert.Equal($"if:{TunnelId}", tunnel.Key);
        Assert.Equal(DiffTag.ExpectedVpnChange, tunnel.Tag);
        Assert.Contains(new FieldChange("operStatus", null, "Up"), tunnel.Fields);

        var routes = diff.Changes.Where(c => c.Area == DiffArea.Route).ToList();
        Assert.Equal(3, routes.Count);
        Assert.Equal(DiffTag.Noise, Assert.Single(routes, c => c.Key.StartsWith("route:224.0.0.0/4:", StringComparison.Ordinal)).Tag);
        Assert.All(routes.Where(c => c.Tag != DiffTag.Noise), c => Assert.Equal(DiffTag.ExpectedVpnChange, c.Tag));
    }

    [Fact]
    public void Compare_VpnConnectWithoutKnownVpnInterface_DefaultOwnerChangeIsPhysicalNotExpected()
    {
        var diff = SnapshotDiffer.Compare(Physical().Build(), WithTunnel(Physical()).Build());

        var owner = Assert.Single(diff.Changes, c => c.Area == DiffArea.DefaultRoute);
        Assert.Equal(DiffTag.PhysicalChanged, owner.Tag);
        Assert.DoesNotContain(diff.Changes, c => c.Tag == DiffTag.ExpectedVpnChange);
    }

    [Fact]
    public void Compare_RouteMetricChange_Modified()
    {
        var before = Physical().Build();
        var after = new SnapshotBuilder()
            .Interface("Ethernet").Address("203.0.113.10/24").Gateway("203.0.113.1").Dns("203.0.113.2")
            .Route("0.0.0.0/0", "203.0.113.1", metric: 10).Route("203.0.113.0/24")
            .Build();

        var diff = SnapshotDiffer.Compare(before, after);

        var change = Assert.Single(diff.Changes);
        Assert.Equal(DiffArea.Route, change.Area);
        Assert.Equal(ChangeKind.Modified, change.Kind);
        Assert.Equal($"route:0.0.0.0/0:203.0.113.1:{EthernetId}", change.Key);
        Assert.Equal(DiffTag.PhysicalChanged, change.Tag);
        Assert.Equal([new FieldChange("metric", "0", "10"), new FieldChange("effectiveMetric", "25", "35")], change.Fields);
        Assert.Empty(diff.Findings);
    }

    [Fact]
    public void Compare_RouteAgeOnlyChange_NoChanges()
    {
        var before = Physical().Build();
        var after = before with { Routes = [.. before.Routes.Select(r => r with { AgeSeconds = r.AgeSeconds + 600 })] };

        var diff = SnapshotDiffer.Compare(before, after);

        Assert.Empty(diff.Changes);
    }

    [Fact]
    public void Compare_InterfaceMetricChange_RouteEffectiveMetricModifiedAndInterfaceModified()
    {
        var before = Physical().Build();
        var after = Physical().Ipv4(metric: 40).Build();

        var diff = SnapshotDiffer.Compare(before, after);

        var iface = Assert.Single(diff.Changes, c => c.Area == DiffArea.Interface);
        Assert.Equal(ChangeKind.Modified, iface.Kind);
        Assert.Equal(new FieldChange("ipv4Metric", "25", "40"), Assert.Single(iface.Fields));
        Assert.All(diff.Changes.Where(c => c.Area == DiffArea.Route), c =>
            Assert.Single(c.Fields, f => f is { Field: "effectiveMetric", Before: "25", After: "40" }));
    }

    [Fact]
    public void Compare_IfIndexChange_NotAChange()
    {
        // IfIndex (and the IPv6 scope id derived from it) is not stable across reboots, so it must not be part of any key.
        var before = Physical().Address("fe80::1%5/64").Gateway("fe80::fe%5").Build();
        var after = Physical().Address("fe80::1%9/64").Gateway("fe80::fe%9").Edit(i => i with { IfIndex = 99 }).Build();

        var diff = SnapshotDiffer.Compare(before, after);

        Assert.Empty(diff.Changes);
        Assert.False(diff.HasSignificantChanges);
    }

    [Fact]
    public void Compare_SameLuidDifferentGuid_RemovedPlusAddedAndIdentityAmbiguous()
    {
        var oldId = Guid.Parse("11111111-1111-1111-1111-111111111111");
        var newId = Guid.Parse("22222222-2222-2222-2222-222222222222");
        var luid = SnapshotBuilder.LuidOf(1);
        var before = new SnapshotBuilder().Interface("Ethernet", oldId, luid).Route("10.0.0.0/8", "203.0.113.1").Build();
        var after = new SnapshotBuilder().Interface("Ethernet", newId, luid).Route("10.0.0.0/8", "203.0.113.1").Build();

        var diff = SnapshotDiffer.Compare(before, after);

        Assert.Contains(DiffFinding.IdentityAmbiguous, diff.Findings);
        Assert.Equal(
            [
                (DiffArea.Interface, ChangeKind.Removed, $"if:{oldId}"),
                (DiffArea.Interface, ChangeKind.Added, $"if:{newId}"),
                (DiffArea.Route, ChangeKind.Removed, $"route:10.0.0.0/8:203.0.113.1:{oldId}"),
                (DiffArea.Route, ChangeKind.Added, $"route:10.0.0.0/8:203.0.113.1:{newId}"),
            ],
            diff.Changes.Select(c => (c.Area, c.Kind, c.Key)).ToList());
    }

    [Fact]
    public void Compare_Ipv6DefaultStaysPhysical_Ipv6PathOutsideTunnelFinding()
    {
        // T17: the tunnel takes the IPv4 default but the IPv6 default keeps leaving through the physical adapter.
        var before = Physical().Ipv6().Route("::/0", "fe80::fe").Build();
        var after = WithTunnel(Physical().Ipv6().Route("::/0", "fe80::fe")).Build();

        var diff = SnapshotDiffer.Compare(before, after, TunnelOnly);

        Assert.Equal([DiffFinding.DefaultOwnerChangedV4, DiffFinding.Ipv6PathOutsideTunnel], diff.Findings);
        Assert.DoesNotContain(diff.Changes, c => c.Key == "default:ipv6");
    }

    [Fact]
    public void Compare_Ipv6DefaultAlsoMovesToTunnel_NoIpv6PathOutsideTunnelFinding()
    {
        var before = Physical().Ipv6().Route("::/0", "fe80::fe").Build();
        var after = WithTunnel(Physical().Ipv6().Route("::/0", "fe80::fe")).Ipv6(metric: 1).Route("::/1").Route("8000::/1").Build();

        var diff = SnapshotDiffer.Compare(before, after, TunnelOnly);

        Assert.Equal([DiffFinding.DefaultOwnerChangedV4, DiffFinding.DefaultOwnerChangedV6], diff.Findings);
        Assert.Equal(DiffTag.ExpectedVpnChange, Assert.Single(diff.Changes, c => c.Key == "default:ipv6").Tag);
    }

    [Fact]
    public void Compare_Ipv6DefaultStaysPhysicalWithoutKnownVpnInterface_NoIpv6PathOutsideTunnelFinding()
    {
        var before = Physical().Ipv6().Route("::/0", "fe80::fe").Build();
        var after = WithTunnel(Physical().Ipv6().Route("::/0", "fe80::fe")).Build();

        var diff = SnapshotDiffer.Compare(before, after);

        Assert.DoesNotContain(DiffFinding.Ipv6PathOutsideTunnel, diff.Findings);
    }

    [Fact]
    public void Compare_PhysicalInterfaceGoesDown_InterfaceModifiedAndDefaultRouteRemoved()
    {
        var before = Physical().Build();
        var after = Physical().Status(OperStatus.Down).Build();

        var diff = SnapshotDiffer.Compare(before, after);

        var iface = Assert.Single(diff.Changes, c => c.Area == DiffArea.Interface);
        Assert.Equal(new FieldChange("operStatus", "Up", "Down"), Assert.Single(iface.Fields));
        Assert.Equal(DiffTag.PhysicalChanged, iface.Tag);

        var owner = Assert.Single(diff.Changes, c => c.Area == DiffArea.DefaultRoute);
        Assert.Equal(ChangeKind.Removed, owner.Kind);
        Assert.Equal(new FieldChange("owner", EthernetId.ToString(), null), Assert.Single(owner.Fields));

        Assert.All(diff.Changes.Where(c => c.Area == DiffArea.Route), c =>
            Assert.Equal(new FieldChange("effectiveMetric", "25", null), Assert.Single(c.Fields)));
        Assert.Equal([DiffFinding.DefaultOwnerChangedV4], diff.Findings);
    }

    [Fact]
    public void Compare_MulticastAndLoopbackAdditions_TaggedNoise()
    {
        var before = Physical().Build();
        var luid = SnapshotBuilder.LuidOf(1);
        // Protocol 2 (Local) /32 self route, then a route carrying the loopback flag.
        var selfRoute = new RouteEntry(Cidr.Parse("203.0.113.10/32"), IPAddress.Any, luid, 256, 2, 0, 5, false, false, false);
        var loopbackRoute = new RouteEntry(Cidr.Parse("10.9.9.9/32"), IPAddress.Any, luid, 256, 3, 0, 5, true, false, false);
        var after = Physical()
            .Route("224.0.0.0/4").Route("ff00::/8").Route("255.255.255.255/32").Route("fe80::/64").Route("127.0.0.0/8")
            .Route(selfRoute).Route(loopbackRoute)
            .Interface("Loopback Pseudo-Interface 1").IfType(24).Address("127.0.0.1/8")
            .Build();

        var diff = SnapshotDiffer.Compare(before, after);

        Assert.Equal(9, diff.Changes.Count);
        Assert.All(diff.Changes, c => Assert.Equal(DiffTag.Noise, c.Tag));
        Assert.False(diff.HasSignificantChanges);
    }

    // An NDIS filter module (QoS Packet Scheduler, WFP, Npcap, ...) bound to the adapter: no IP, follows its parent's state.
    private static SnapshotBuilder WithFilter(SnapshotBuilder builder, OperStatus status = OperStatus.Up) => builder
        .Interface("Ethernet-QoS Packet Scheduler-0000").Edit(i => i with { Ipv4 = null }).Filter().Status(status);

    [Fact]
    public void Compare_FilterInterfaceGoesDown_TaggedNoise()
    {
        var before = WithFilter(Physical()).Build();
        var after = WithFilter(Physical(), OperStatus.Down).Build();

        var diff = SnapshotDiffer.Compare(before, after);

        var change = Assert.Single(diff.Changes);
        Assert.Equal(DiffArea.Interface, change.Area);
        Assert.Equal(new FieldChange("operStatus", "Up", "Down"), Assert.Single(change.Fields));
        Assert.Equal(DiffTag.Noise, change.Tag);
        Assert.False(diff.HasSignificantChanges);
    }

    [Fact]
    public void Compare_FilterInterfaceAdded_TaggedNoise()
    {
        var diff = SnapshotDiffer.Compare(Physical().Build(), WithFilter(Physical()).Build());

        var added = Assert.Single(diff.Changes);
        Assert.Equal(ChangeKind.Added, added.Kind);
        Assert.Equal(DiffTag.Noise, added.Tag);
    }

    [Fact]
    public void Compare_NewOrdinaryRoute_NotNoise()
    {
        var after = Physical().Route("10.50.0.0/16", "203.0.113.1").Build();

        var diff = SnapshotDiffer.Compare(Physical().Build(), after);

        var added = Assert.Single(diff.Changes);
        Assert.Equal(ChangeKind.Added, added.Kind);
        Assert.Equal(DiffTag.PhysicalChanged, added.Tag);
        Assert.True(diff.HasSignificantChanges);
    }

    [Fact]
    public void Compare_RouteOnUnknownInterface_KeyUsesLuidAndIsUnattributed()
    {
        var after = Physical().Route("10.50.0.0/16", "203.0.113.1", luid: 777).Build();

        var diff = SnapshotDiffer.Compare(Physical().Build(), after);

        var added = Assert.Single(diff.Changes);
        Assert.Equal("route:10.50.0.0/16:203.0.113.1:luid:777", added.Key);
        Assert.Equal(DiffTag.Unattributed, added.Tag);
    }

    [Fact]
    public void Compare_DnsServerOrderChange_Modified()
    {
        var before = new SnapshotBuilder().Interface("Ethernet").Gateway("203.0.113.1").Dns("203.0.113.2", "203.0.113.3").Build();
        var after = new SnapshotBuilder().Interface("Ethernet").Gateway("203.0.113.1").Dns("203.0.113.3", "203.0.113.2").Build();

        var diff = SnapshotDiffer.Compare(before, after);

        var change = Assert.Single(diff.Changes);
        Assert.Equal(DiffArea.Dns, change.Area);
        Assert.Equal(ChangeKind.Modified, change.Kind);
        Assert.Equal($"dns:{EthernetId}", change.Key);
        Assert.Equal(new FieldChange("servers", "203.0.113.2,203.0.113.3", "203.0.113.3,203.0.113.2"), Assert.Single(change.Fields));
        Assert.Equal(DiffTag.PhysicalChanged, change.Tag);
    }

    [Fact]
    public void Compare_DnsSuffixAndSearchListChanges_ReportedUnderDns()
    {
        var before = Physical().DnsSuffix("corp.example").Build();
        var after = Physical().DnsSuffix("vpn.example").DnsSearchSuffixes("vpn.example", "corp.example").Build();

        var diff = SnapshotDiffer.Compare(before, after);

        Assert.Equal(2, diff.Changes.Count);
        Assert.All(diff.Changes, c => Assert.Equal(DiffArea.Dns, c.Area));
        var global = Assert.Single(diff.Changes, c => c.Key == "dns:global");
        Assert.Equal(ChangeKind.Added, global.Kind);
        Assert.Equal(new FieldChange("searchSuffixes", null, "vpn.example,corp.example"), Assert.Single(global.Fields));
        var perInterface = Assert.Single(diff.Changes, c => c.Key == $"dns:{EthernetId}");
        Assert.Equal(new FieldChange("suffix", "corp.example", "vpn.example"), Assert.Single(perInterface.Fields));
    }

    [Fact]
    public void Compare_NrptRuleAdded_Added()
    {
        var before = Physical().Build();
        var after = Physical().Nrpt([".z.example", ".corp.example"], ["10.0.0.53"]).Build();

        var diff = SnapshotDiffer.Compare(before, after);

        var change = Assert.Single(diff.Changes);
        Assert.Equal(DiffArea.Nrpt, change.Area);
        Assert.Equal(ChangeKind.Added, change.Kind);
        Assert.Equal("nrpt:GroupPolicy:.corp.example,.z.example", change.Key);
        Assert.Equal(DiffTag.Unattributed, change.Tag);
        Assert.Equal(new FieldChange("servers", null, "10.0.0.53"), Assert.Single(change.Fields));
        Assert.True(diff.HasSignificantChanges);
    }

    [Fact]
    public void Compare_NrptRuleServersChanged_Modified()
    {
        var before = Physical().Nrpt([".corp.example"], ["10.0.0.53"]).Build();
        var after = Physical().Nrpt([".corp.example"], ["10.0.0.54"]).Build();

        var diff = SnapshotDiffer.Compare(before, after);

        var change = Assert.Single(diff.Changes);
        Assert.Equal(ChangeKind.Modified, change.Kind);
        Assert.Equal(new FieldChange("servers", "10.0.0.53", "10.0.0.54"), Assert.Single(change.Fields));
    }

    [Fact]
    public void Compare_NrptNotCapturedInOneSnapshot_NoNrptChanges()
    {
        var before = Physical().Build() with { NrptRules = null };
        var after = Physical().Nrpt([".corp.example"], ["10.0.0.53"]).Build();

        Assert.Empty(SnapshotDiffer.Compare(before, after).Changes);
        Assert.Empty(SnapshotDiffer.Compare(after, before).Changes);
    }

    [Fact]
    public void Compare_DifferentContext_ContextMismatchFinding()
    {
        // T21: a Service snapshot and a User snapshot are not comparable evidence, so the finding must be explicit.
        var service = Physical().Context(ExecutionContextKind.Service).Build();
        var user = Physical().Context(ExecutionContextKind.User).Build();

        var diff = SnapshotDiffer.Compare(service, user);

        Assert.Equal([DiffFinding.ContextMismatch], diff.Findings);
        Assert.Empty(diff.Changes);
    }

    [Fact]
    public void Compare_InsertionOrderDiffers_SameOrderedOutput()
    {
        var before = Physical().Build();
        var forward = Physical().Route("10.1.0.0/16", "203.0.113.1").Route("10.2.0.0/16", "203.0.113.1").Route("10.3.0.0/16", "203.0.113.1").Build();
        var reverse = Physical().Route("10.3.0.0/16", "203.0.113.1").Route("10.2.0.0/16", "203.0.113.1").Route("10.1.0.0/16", "203.0.113.1").Build();

        var first = SnapshotDiffer.Compare(before, forward);
        var second = SnapshotDiffer.Compare(before, reverse);

        Assert.Equal(first.Changes.Select(c => c.Key), second.Changes.Select(c => c.Key));
        Assert.Equal(first.Changes.Select(c => c.Key).Order(StringComparer.Ordinal), first.Changes.Select(c => c.Key));
        Assert.Equal(3, first.CountsByArea[DiffArea.Route]);
    }
}
