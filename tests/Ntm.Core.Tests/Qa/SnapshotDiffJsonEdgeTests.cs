using System.Diagnostics;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Ntm.Core.Inventory;
using Ntm.Core.Net;
using Ntm.Core.Serialization;
using Ntm.Core.Tests.TestKit;

namespace Ntm.Core.Tests.Qa;

// QA edge cases for SnapshotDiffer (FR-03), SnapshotFingerprint and CoreJson. Complements the module tests; no duplicates of them.
public class SnapshotDiffJsonEdgeTests
{
    private static readonly Guid EthernetId = SnapshotBuilder.IdOf(1);
    private static readonly Guid TunnelId = SnapshotBuilder.IdOf(2);
    private static readonly IReadOnlySet<Guid> TunnelOnly = new HashSet<Guid> { TunnelId };

    // ---------------------------------------------------------------- helpers

    private static SnapshotBuilder Physical() => new SnapshotBuilder()
        .Interface("Ethernet").Address("203.0.113.10/24").Gateway("203.0.113.1").Dns("203.0.113.2")
        .Route("0.0.0.0/0", "203.0.113.1").Route("203.0.113.0/24");

    private static SnapshotBuilder WithTunnel(SnapshotBuilder builder) => builder
        .Interface("Tunnel").IfType(131).Ipv4(metric: 1).Address("198.51.100.5/32")
        .Route("0.0.0.0/1", "198.51.100.1").Route("128.0.0.0/1", "198.51.100.1").Route("224.0.0.0/4");

    private static string RouteKey(string prefix, string nextHop, Guid owner) => $"route:{prefix}:{nextHop}:{owner}";

    private static List<string> Describe(SnapshotDiff diff, DiffArea area) =>
        [.. diff.Changes.Where(c => c.Area == area).Select(c => $"{c.Kind}:{c.Key}")];

    // Every element once, in an order that differs from the input.
    private static List<T> Scramble<T>(IReadOnlyList<T> items) =>
        [.. items.Where((_, i) => i % 2 == 0).Reverse(), .. items.Where((_, i) => i % 2 == 1)];

    private static RouteEntry Hop(string prefix, string nextHop, ulong luid, uint metric = 0) =>
        new(Cidr.Parse(prefix), IPAddress.Parse(nextHop), luid, metric, 3, 0, 100, false, false, false);

    private static IEnumerable<(DiffArea, ChangeKind, string, DiffTag, string?, string?, string?)> Flatten(IEnumerable<DiffEntry> changes) =>
        changes.SelectMany(c => c.Fields.Count == 0
            ? [(c.Area, c.Kind, c.Key, c.Tag, (string?)null, (string?)null, (string?)null)]
            : c.Fields.Select(f => (c.Area, c.Kind, c.Key, c.Tag, (string?)f.Field, f.Before, f.After)));

    private const int LargeV4 = 5000;
    private const int LargeV6 = 2000;
    private const int LargeAdded = 300;

    private static RouteEntry LargeRoute(bool v6, int index, uint metric)
    {
        var bytes = new byte[v6 ? 16 : 4];
        if (v6)
        {
            bytes[0] = 0x20;
            bytes[1] = 0x01;
            bytes[2] = 0x0d;
            bytes[3] = 0xb8;
            bytes[4] = (byte)(index >> 8);
            bytes[5] = (byte)index;
        }
        else
        {
            bytes[0] = 10;
            bytes[1] = (byte)(index >> 8);
            bytes[2] = (byte)index;
        }

        var destination = Cidr.FromAddress(new IPAddress(bytes), v6 ? 48 : 24);
        var nextHop = v6 ? IPAddress.Parse("fe80::fe") : IPAddress.Parse("203.0.113.1");
        return new RouteEntry(destination, nextHop, SnapshotBuilder.LuidOf(1), metric, 3, 0, 100, false, false, false);
    }

    private static NetworkSnapshot LargeSnapshot(IEnumerable<RouteEntry> routes)
    {
        var builder = new SnapshotBuilder()
            .Interface("Ethernet").Address("203.0.113.10/24").Gateway("203.0.113.1").Ipv6()
            .Interface("Tunnel").IfType(131).Address("198.51.100.5/32");
        foreach (var route in routes)
        {
            builder.Route(route);
        }

        return builder.Build();
    }

    private static IEnumerable<RouteEntry> LargeBeforeRoutes() =>
        Enumerable.Range(0, LargeV4).Select(i => LargeRoute(false, i, (uint)(i % 5)))
            .Concat(Enumerable.Range(1, LargeV6).Select(i => LargeRoute(true, i, 0)));

    private static IEnumerable<RouteEntry> LargeAfterRoutes() =>
        Enumerable.Range(0, LargeV4).Where(i => i % 7 != 0).Select(i => LargeRoute(false, i, i % 10 == 3 ? 99u : (uint)(i % 5)))
            .Concat(Enumerable.Range(1, LargeV6).Select(i => LargeRoute(true, i, 0)))
            .Concat(Enumerable.Range(LargeV4, LargeAdded).Select(i => LargeRoute(false, i, 0)));

    // ---------------------------------------------------------------- SnapshotDiffer: boundaries

    [Fact]
    public void Compare_EmptyVsEmpty_NoChangesNoFindingsAllAreasCounted()
    {
        var empty = new SnapshotBuilder().Build();

        var diff = SnapshotDiffer.Compare(empty, empty);

        Assert.Empty(diff.Changes);
        Assert.Empty(diff.Findings);
        Assert.False(diff.HasSignificantChanges);
        Assert.Equal(Enum.GetValues<DiffArea>().Length, diff.CountsByArea.Count);
        Assert.All(diff.CountsByArea.Values, count => Assert.Equal(0, count));
    }

    [Fact]
    public void Compare_NullSnapshots_ThrowArgumentNullException()
    {
        var snapshot = Physical().Build();

        Assert.Throws<ArgumentNullException>(() => SnapshotDiffer.Compare(null!, snapshot));
        Assert.Throws<ArgumentNullException>(() => SnapshotDiffer.Compare(snapshot, null!));
    }

    [Fact]
    public void Compare_EmptyToPopulated_EverythingAdded()
    {
        var populated = Physical().Nrpt([".corp.example"], ["203.0.113.2"]).DnsSearchSuffixes("corp.example").Build();

        var diff = SnapshotDiffer.Compare(new SnapshotBuilder().Build(), populated);

        Assert.All(diff.Changes, c => Assert.Equal(ChangeKind.Added, c.Kind));
        Assert.Equal(
            new Dictionary<DiffArea, int>
            {
                [DiffArea.Interface] = 1, [DiffArea.Address] = 1, [DiffArea.Route] = 2,
                [DiffArea.Dns] = 2, [DiffArea.Nrpt] = 1, [DiffArea.DefaultRoute] = 1,
            },
            diff.CountsByArea.ToDictionary(p => p.Key, p => p.Value));
        Assert.Equal([DiffFinding.DefaultOwnerChangedV4], diff.Findings);
    }

    [Fact]
    public void Compare_PopulatedToEmpty_EverythingRemoved()
    {
        var populated = Physical().Nrpt([".corp.example"], ["203.0.113.2"]).DnsSearchSuffixes("corp.example").Build();

        var diff = SnapshotDiffer.Compare(populated, new SnapshotBuilder().Build());

        Assert.Equal(8, diff.Changes.Count);
        Assert.All(diff.Changes, c => Assert.Equal(ChangeKind.Removed, c.Kind));
        Assert.Equal([DiffFinding.DefaultOwnerChangedV4], diff.Findings);
    }

    [Fact]
    public void Compare_CountsByArea_ContainsEveryAreaAndMatchesChangesAndIsOrderedByAreaThenOrdinalKey()
    {
        var before = Physical().Build();
        var after = WithTunnel(Physical().Ipv6().Address("2001:db8::10/64").Route("::/0", "fe80::fe"))
            .Nrpt([".corp.example"], ["10.0.0.53"]).DnsSearchSuffixes("corp.example").Build();

        var diff = SnapshotDiffer.Compare(before, after, TunnelOnly);

        Assert.Equal(Enum.GetValues<DiffArea>().Order(), diff.CountsByArea.Keys.Order());
        Assert.All(Enum.GetValues<DiffArea>(), area =>
        {
            Assert.True(diff.Changes.Any(c => c.Area == area), $"no change in area {area}");
            Assert.Equal(diff.Changes.Count(c => c.Area == area), diff.CountsByArea[area]);
        });
        Assert.Equal(
            diff.Changes.OrderBy(c => c.Area).ThenBy(c => c.Key, StringComparer.Ordinal).Select(c => (c.Area, c.Key)),
            diff.Changes.Select(c => (c.Area, c.Key)));
    }

    // ---------------------------------------------------------------- SnapshotDiffer: identity keys

    [Fact]
    public void Compare_IfIndexScopeIdsAndIpv6NextHopScopeChange_NotADifference()
    {
        // IfIndex and the IPv6 scope id (an IfIndex in disguise) must be in no key and no value, for routes and DNS too.
        SnapshotBuilder Build(int scope) => Physical().Ipv6().Address($"fe80::1%{scope}/64").Gateway($"fe80::fe%{scope}")
            .Dns($"fe80::53%{scope}").Route("2001:db8::/32", $"fe80::fe%{scope}").Route("::/0", $"fe80::fe%{scope}");

        var before = Build(5).Build();
        var after = Build(9).Edit(i => i with { IfIndex = 4242 }).Build();

        var diff = SnapshotDiffer.Compare(before, after);

        Assert.Empty(diff.Changes);
        Assert.Empty(diff.Findings);
    }

    [Fact]
    public void Compare_LuidChangedUnderSameGuid_RoutesFollowTheGuidAndNothingIsReported()
    {
        // The GUID is the identity: a re-enumerated LUID alone must not turn every route into Removed + Added.
        var before = Physical().Build();
        var newLuid = SnapshotBuilder.LuidOf(1) + 0x1000000;
        var after = new SnapshotBuilder().Interface("Ethernet", EthernetId, newLuid)
            .Address("203.0.113.10/24").Gateway("203.0.113.1").Dns("203.0.113.2")
            .Route("0.0.0.0/0", "203.0.113.1").Route("203.0.113.0/24").Build();

        var diff = SnapshotDiffer.Compare(before, after);

        Assert.Empty(diff.Changes);
    }

    [Fact]
    public void Compare_RouteMovesToAnotherInterface_RemovedFromOldOwnerAddedToNew()
    {
        var before = WithTunnel(Physical()).Build();
        var after = WithTunnel(Physical().Route("10.8.0.0/16", "203.0.113.1")).Build();
        before = before with { Routes = [.. before.Routes, Hop("10.8.0.0/16", "203.0.113.1", SnapshotBuilder.LuidOf(2))] };

        var diff = SnapshotDiffer.Compare(before, after);

        Assert.Equal(
            [
                $"Added:{RouteKey("10.8.0.0/16", "203.0.113.1", EthernetId)}",
                $"Removed:{RouteKey("10.8.0.0/16", "203.0.113.1", TunnelId)}",
            ],
            Describe(diff, DiffArea.Route));
        Assert.Equal(2, diff.Changes.Count);
    }

    [Fact]
    public void Compare_SamePrefixAndNextHopOnTwoInterfaces_TrackedIndependently()
    {
        var both = Physical().Route("10.8.0.0/16", "192.0.2.1").Interface("Tunnel").IfType(131).Route("10.8.0.0/16", "192.0.2.1").Build();
        var onlyEthernet = Physical().Route("10.8.0.0/16", "192.0.2.1").Interface("Tunnel").IfType(131).Build();

        var diff = SnapshotDiffer.Compare(both, onlyEthernet);

        var removed = Assert.Single(diff.Changes);
        Assert.Equal(ChangeKind.Removed, removed.Kind);
        Assert.Equal(RouteKey("10.8.0.0/16", "192.0.2.1", TunnelId), removed.Key);
    }

    [Theory]
    [InlineData("10.8.0.0/16", "203.0.113.1", "10.8.0.0/16", "203.0.113.99")]
    [InlineData("10.8.0.0/16", "203.0.113.1", "10.8.0.0/17", "203.0.113.1")]
    [InlineData("2001:db8::/32", "fe80::1", "2001:db8::/32", "fe80::2")]
    [InlineData("2001:db8::/32", "fe80::1", "2001:db8::/33", "fe80::1")]
    public void Compare_NextHopOrPrefixLengthChange_IsRemovedPlusAddedNotModified(
        string oldPrefix, string oldHop, string newPrefix, string newHop)
    {
        var before = Physical().Ipv6().Route(oldPrefix, oldHop).Build();
        var after = Physical().Ipv6().Route(newPrefix, newHop).Build();

        var diff = SnapshotDiffer.Compare(before, after);

        Assert.DoesNotContain(diff.Changes, c => c.Kind == ChangeKind.Modified && c.Area == DiffArea.Route);
        Assert.Equal(
            [$"Added:{RouteKey(newPrefix, newHop, EthernetId)}", $"Removed:{RouteKey(oldPrefix, oldHop, EthernetId)}"],
            Describe(diff, DiffArea.Route).Order(StringComparer.Ordinal).ToList());
    }

    [Fact]
    public void Compare_Ipv4AndIpv6DefaultRoutesWithOnLinkNextHop_HaveDistinctKeys()
    {
        var before = Physical().Build();
        var after = Physical().Ipv6().Route("::/0").Build();

        var diff = SnapshotDiffer.Compare(before, after);

        Assert.Equal([$"Added:{RouteKey("::/0", "::", EthernetId)}"], Describe(diff, DiffArea.Route));
        Assert.Equal([DiffFinding.DefaultOwnerChangedV6], diff.Findings);
    }

    [Fact]
    public void Compare_EcmpRoutesWithSamePrefixAndDifferentNextHops_BothTracked()
    {
        var both = Physical().Route("10.9.0.0/16", "203.0.113.1").Route("10.9.0.0/16", "203.0.113.5").Build();
        var one = Physical().Route("10.9.0.0/16", "203.0.113.1").Build();

        Assert.Empty(SnapshotDiffer.Compare(both, both).Changes);
        var diff = SnapshotDiffer.Compare(both, one);
        Assert.Equal([$"Removed:{RouteKey("10.9.0.0/16", "203.0.113.5", EthernetId)}"], Describe(diff, DiffArea.Route));
    }

    [Fact]
    public void Compare_RouteOnInterfaceThatAppearsLater_KeyMovesFromLuidToGuid()
    {
        var before = Physical().Route("10.50.0.0/16", "203.0.113.1", luid: 777).Build();
        var after = Physical().Route("10.50.0.0/16", "203.0.113.1", luid: 777).Interface("Late", luid: 777).Build();

        var diff = SnapshotDiffer.Compare(before, after);

        Assert.Equal(
            [
                $"Added:{RouteKey("10.50.0.0/16", "203.0.113.1", SnapshotBuilder.IdOf(2))}",
                "Removed:route:10.50.0.0/16:203.0.113.1:luid:777",
            ],
            Describe(diff, DiffArea.Route).Order(StringComparer.Ordinal).ToList());
    }

    // ---------------------------------------------------------------- SnapshotDiffer: attribute changes

    [Theory]
    [InlineData("metric")]
    [InlineData("protocol")]
    [InlineData("origin")]
    [InlineData("immortal")]
    [InlineData("publish")]
    public void Compare_RouteAttributeChange_ModifiedWithExactlyThatField(string attribute)
    {
        var route = new RouteEntry(Cidr.Parse("10.50.0.0/16"), IPAddress.Parse("203.0.113.1"), SnapshotBuilder.LuidOf(1), 5, 3, 0, 100, false, false, false);
        var (changed, expected) = attribute switch
        {
            "metric" => (route with { Metric = 6 }, new[] { new FieldChange("metric", "5", "6"), new FieldChange("effectiveMetric", "30", "31") }),
            "protocol" => (route with { Protocol = 2 }, new[] { new FieldChange("protocol", "3", "2") }),
            "origin" => (route with { Origin = 1 }, new[] { new FieldChange("origin", "0", "1") }),
            "immortal" => (route with { Immortal = true }, new[] { new FieldChange("immortal", "False", "True") }),
            "publish" => (route with { Publish = true }, new[] { new FieldChange("publish", "False", "True") }),
            _ => throw new ArgumentOutOfRangeException(nameof(attribute)),
        };

        var diff = SnapshotDiffer.Compare(Physical().Route(route).Build(), Physical().Route(changed).Build());

        var change = Assert.Single(diff.Changes);
        Assert.Equal(ChangeKind.Modified, change.Kind);
        Assert.Equal(DiffArea.Route, change.Area);
        Assert.Equal(RouteKey("10.50.0.0/16", "203.0.113.1", EthernetId), change.Key);
        Assert.Equal(DiffTag.PhysicalChanged, change.Tag);
        Assert.Equal(expected, change.Fields);
        Assert.True(diff.HasSignificantChanges);
    }

    [Fact]
    public void Compare_RouteMetricChangeOnVpnInterface_TaggedExpectedVpnChange()
    {
        var before = WithTunnel(Physical()).Route(Hop("10.7.0.0/16", "198.51.100.1", SnapshotBuilder.LuidOf(2), 1)).Build();
        var after = WithTunnel(Physical()).Route(Hop("10.7.0.0/16", "198.51.100.1", SnapshotBuilder.LuidOf(2), 2)).Build();

        var diff = SnapshotDiffer.Compare(before, after, TunnelOnly);

        var change = Assert.Single(diff.Changes);
        Assert.Equal(DiffTag.ExpectedVpnChange, change.Tag);
        Assert.Equal([new FieldChange("metric", "1", "2"), new FieldChange("effectiveMetric", "2", "3")], change.Fields);
    }

    [Fact]
    public void Compare_VpnInterfaceIdsOfUnrelatedGuid_NoVpnAttributionAndNoIpv6Finding()
    {
        var unrelated = new HashSet<Guid> { Guid.Parse("99999999-9999-9999-9999-999999999999") };
        var before = Physical().Ipv6().Route("::/0", "fe80::fe").Build();
        var after = WithTunnel(Physical().Ipv6().Route("::/0", "fe80::fe")).Build();

        var diff = SnapshotDiffer.Compare(before, after, unrelated);

        Assert.DoesNotContain(diff.Changes, c => c.Tag == DiffTag.ExpectedVpnChange);
        Assert.DoesNotContain(DiffFinding.Ipv6PathOutsideTunnel, diff.Findings);
    }

    [Fact]
    public void Compare_TunnelOwnsIpv4AndNoIpv6DefaultExists_NoIpv6PathOutsideTunnelFinding()
    {
        var diff = SnapshotDiffer.Compare(Physical().Build(), WithTunnel(Physical()).Build(), TunnelOnly);

        Assert.Equal([DiffFinding.DefaultOwnerChangedV4], diff.Findings);
    }

    [Fact]
    public void Compare_DnsAndRouteChangesOnTunnel_ExpectedVpnChangeOnlyWhenTunnelIsKnown()
    {
        var before = WithTunnel(Physical()).Build();
        var after = WithTunnel(Physical()).Dns("198.51.100.53").Route("10.7.0.0/16", "198.51.100.1").Build();

        var known = SnapshotDiffer.Compare(before, after, TunnelOnly);
        var unknown = SnapshotDiffer.Compare(before, after);

        Assert.Equal(2, known.Changes.Count);
        Assert.All(known.Changes, c => Assert.Equal(DiffTag.ExpectedVpnChange, c.Tag));
        Assert.All(unknown.Changes, c => Assert.Equal(DiffTag.Unattributed, c.Tag));
    }

    [Fact]
    public void Compare_DefaultOwnerGoesFromAmbiguousToSelected_OwnerFieldReportsAmbiguousBefore()
    {
        SnapshotBuilder Build() => Physical().Interface("Second").Gateway("198.18.0.1").Address("198.18.0.5/24").Route("0.0.0.0/0", "198.18.0.1");

        var before = Build().Build();
        var after = Build().Ipv4(metric: 5).Build();

        var diff = SnapshotDiffer.Compare(before, after);

        var owner = Assert.Single(diff.Changes, c => c.Area == DiffArea.DefaultRoute);
        Assert.Equal(ChangeKind.Modified, owner.Kind);
        Assert.Equal(new FieldChange("owner", "ambiguous", SnapshotBuilder.IdOf(2).ToString()), Assert.Single(owner.Fields));
        Assert.Equal(DiffTag.PhysicalChanged, owner.Tag);
        Assert.Equal([DiffFinding.DefaultOwnerChangedV4], diff.Findings);
    }

    // ---------------------------------------------------------------- SnapshotDiffer: IPv6 (T17), DNS, NRPT

    [Fact]
    public void Compare_Ipv6EnabledWithAddressAndRoutes_AllReportedAndDefaultOwnerV6Finding()
    {
        var before = Physical().Build();
        var after = Physical().Ipv6().Address("2001:db8::10/64").Route("2001:db8::/32", "fe80::fe").Route("::/0", "fe80::fe").Build();

        var diff = SnapshotDiffer.Compare(before, after);

        var iface = Assert.Single(diff.Changes, c => c.Area == DiffArea.Interface);
        Assert.Equal(ChangeKind.Modified, iface.Kind);
        Assert.Equal([new FieldChange("ipv6Metric", null, "25"), new FieldChange("ipv6Enabled", "False", "True")], iface.Fields);

        var address = Assert.Single(diff.Changes, c => c.Area == DiffArea.Address);
        Assert.Equal(ChangeKind.Added, address.Kind);
        Assert.Equal($"addr:{EthernetId}:2001:db8::10/64", address.Key);
        Assert.Empty(address.Fields);

        Assert.Equal(
            [
                $"Added:{RouteKey("2001:db8::/32", "fe80::fe", EthernetId)}",
                $"Added:{RouteKey("::/0", "fe80::fe", EthernetId)}",
            ],
            Describe(diff, DiffArea.Route));
        Assert.Equal("default:ipv6", Assert.Single(diff.Changes, c => c.Area == DiffArea.DefaultRoute).Key);
        Assert.Equal([DiffFinding.DefaultOwnerChangedV6], diff.Findings);
    }

    [Fact]
    public void Compare_Ipv6DefaultRouteRemoved_DefaultOwnerV6RemovedWithFinding()
    {
        var before = Physical().Ipv6().Route("::/0", "fe80::fe").Build();
        var after = Physical().Ipv6().Build();

        var diff = SnapshotDiffer.Compare(before, after);

        var owner = Assert.Single(diff.Changes, c => c.Area == DiffArea.DefaultRoute);
        Assert.Equal("default:ipv6", owner.Key);
        Assert.Equal(ChangeKind.Removed, owner.Kind);
        Assert.Equal(new FieldChange("owner", EthernetId.ToString(), null), Assert.Single(owner.Fields));
        Assert.Equal([DiffFinding.DefaultOwnerChangedV6], diff.Findings);
    }

    [Fact]
    public void Compare_NetworkCategoryChange_ReportedOnInterface()
    {
        var none = Physical().Build();
        var domain = Physical().Category(NetworkCategory.DomainAuthenticated).Build();
        var pub = Physical().Category(NetworkCategory.Public).Build();

        var first = Assert.Single(SnapshotDiffer.Compare(none, domain).Changes);
        var second = Assert.Single(SnapshotDiffer.Compare(domain, pub).Changes);

        Assert.Equal(new FieldChange("category", null, "DomainAuthenticated"), Assert.Single(first.Fields));
        Assert.Equal(new FieldChange("category", "DomainAuthenticated", "Public"), Assert.Single(second.Fields));
    }

    [Fact]
    public void Compare_AllDnsServersRemoved_RemovedWithPreviousServersOnly()
    {
        var before = Physical().Build();
        var after = new SnapshotBuilder().Interface("Ethernet").Address("203.0.113.10/24").Gateway("203.0.113.1")
            .Route("0.0.0.0/0", "203.0.113.1").Route("203.0.113.0/24").Build();

        var diff = SnapshotDiffer.Compare(before, after);

        var change = Assert.Single(diff.Changes);
        Assert.Equal(DiffArea.Dns, change.Area);
        Assert.Equal(ChangeKind.Removed, change.Kind);
        Assert.Equal(new FieldChange("servers", "203.0.113.2", null), Assert.Single(change.Fields));
    }

    [Fact]
    public void Compare_DualStackDnsServerOrderSwap_ModifiedKeepingOrderInValue()
    {
        var before = Physical().Dns("2001:db8::53").Build();
        var after = new SnapshotBuilder().Interface("Ethernet").Address("203.0.113.10/24").Gateway("203.0.113.1")
            .Dns("2001:db8::53", "203.0.113.2").Route("0.0.0.0/0", "203.0.113.1").Route("203.0.113.0/24").Build();

        var diff = SnapshotDiffer.Compare(before, after);

        var change = Assert.Single(diff.Changes);
        Assert.Equal(new FieldChange("servers", "203.0.113.2,2001:db8::53", "2001:db8::53,203.0.113.2"), Assert.Single(change.Fields));
    }

    [Fact]
    public void Compare_NrptSameNamespacesDifferentSource_AreDistinctRules()
    {
        var before = Physical().Nrpt([".corp.example"], ["10.0.0.53"]).Build();
        var after = Physical().Nrpt([".corp.example"], ["10.0.0.53"]).Nrpt([".corp.example"], ["10.0.0.53"], NrptSource.Local).Build();

        var diff = SnapshotDiffer.Compare(before, after);

        var added = Assert.Single(diff.Changes);
        Assert.Equal(ChangeKind.Added, added.Kind);
        Assert.Equal("nrpt:Local:.corp.example", added.Key);
    }

    [Fact]
    public void Compare_NrptNamespaceOrderInsideRule_NotADifference()
    {
        var before = Physical().Nrpt([".a.example", ".b.example"], ["10.0.0.53"]).Build();
        var after = Physical().Nrpt([".b.example", ".a.example"], ["10.0.0.53"]).Build();

        Assert.Empty(SnapshotDiffer.Compare(before, after).Changes);
    }

    [Fact]
    public void Compare_NrptServerOrderChange_Modified()
    {
        var before = Physical().Nrpt([".corp.example"], ["10.0.0.53", "10.0.0.54"]).Build();
        var after = Physical().Nrpt([".corp.example"], ["10.0.0.54", "10.0.0.53"]).Build();

        var change = Assert.Single(SnapshotDiffer.Compare(before, after).Changes);

        Assert.Equal(DiffArea.Nrpt, change.Area);
        Assert.Equal(new FieldChange("servers", "10.0.0.53,10.0.0.54", "10.0.0.54,10.0.0.53"), Assert.Single(change.Fields));
    }

    [Fact]
    public void Compare_NrptRuleRemoved_RemovedWithPreviousServers()
    {
        var before = Physical().Nrpt([".corp.example"], ["10.0.0.53"]).Build();
        var after = Physical().Build();

        var change = Assert.Single(SnapshotDiffer.Compare(before, after).Changes);

        Assert.Equal(ChangeKind.Removed, change.Kind);
        Assert.Equal(new FieldChange("servers", "10.0.0.53", null), Assert.Single(change.Fields));
    }

    [Fact]
    public void Compare_NrptNotCapturedOnEitherSide_OtherChangesStillReportedAndNrptCountIsZero()
    {
        var before = Physical().Build() with { NrptRules = null };
        var after = Physical().Route("10.1.0.0/16", "203.0.113.1").Build() with { NrptRules = null };

        var diff = SnapshotDiffer.Compare(before, after);

        Assert.Single(diff.Changes);
        Assert.Equal(0, diff.CountsByArea[DiffArea.Nrpt]);
    }

    // ---------------------------------------------------------------- SnapshotDiffer: context (T21) and findings

    [Fact]
    public void Compare_ServiceVersusUserWithRealChange_ReportsChangeAndMismatchInBothDirections()
    {
        var service = Physical().Context(ExecutionContextKind.Service).Build();
        var user = Physical().Route("10.1.0.0/16", "203.0.113.1").Context(ExecutionContextKind.User).Build();

        var forward = SnapshotDiffer.Compare(service, user);
        var backward = SnapshotDiffer.Compare(user, service);

        Assert.Equal([DiffFinding.ContextMismatch], forward.Findings);
        Assert.Equal([DiffFinding.ContextMismatch], backward.Findings);
        Assert.Equal(ChangeKind.Added, Assert.Single(forward.Changes).Kind);
        Assert.Equal(ChangeKind.Removed, Assert.Single(backward.Changes).Kind);
    }

    [Fact]
    public void Compare_UserContextOnBothSides_NoContextMismatch()
    {
        var user = Physical().Context(ExecutionContextKind.User).Build();

        Assert.Empty(SnapshotDiffer.Compare(user, user).Findings);
    }

    [Fact]
    public void Compare_AllFindingsAtOnce_ListedInDeclarationOrder()
    {
        var before = Physical().Ipv6().Route("::/0", "fe80::fe").Context(ExecutionContextKind.Service).Build();
        var after = WithTunnel(Physical().Ipv6().Route("::/0", "fe80::fe")).Context(ExecutionContextKind.User).Build();

        var diff = SnapshotDiffer.Compare(before, after, TunnelOnly);

        Assert.Equal(
            [DiffFinding.DefaultOwnerChangedV4, DiffFinding.Ipv6PathOutsideTunnel, DiffFinding.ContextMismatch], diff.Findings);
    }

    // ---------------------------------------------------------------- SnapshotDiffer: malformed input, scale, determinism

    [Fact]
    public void Compare_DuplicateInterfaceGuidAndDuplicateRoutes_DoesNotThrowAndFirstRowWins()
    {
        var guid = Guid.Parse("33333333-3333-3333-3333-333333333333");
        var duplicated = new SnapshotBuilder()
            .Interface("A", guid, SnapshotBuilder.LuidOf(1)).Address("10.0.0.1/24")
            .Route("10.1.0.0/16", "10.0.0.254").Route("10.1.0.0/16", "10.0.0.254")
            .Interface("B", guid, SnapshotBuilder.LuidOf(2)).Address("10.0.0.2/24").Build();

        var self = SnapshotDiffer.Compare(duplicated, duplicated);
        var against = SnapshotDiffer.Compare(Physical().Build(), duplicated);

        Assert.Empty(self.Changes);
        Assert.Equal(guid, Guid.Parse(Assert.Single(against.Changes, c => c is { Area: DiffArea.Interface, Kind: ChangeKind.Added }).Key[3..]));
        Assert.Single(against.Changes, c => c is { Area: DiffArea.Route, Kind: ChangeKind.Added });
    }

    [Fact]
    public void Compare_LargeSnapshots_CorrectCountsFastAndOrdinallySorted()
    {
        var before = LargeSnapshot(LargeBeforeRoutes());
        var after = LargeSnapshot(LargeAfterRoutes());

        var watch = Stopwatch.StartNew();
        var diff = SnapshotDiffer.Compare(before, after, TunnelOnly);
        watch.Stop();

        var removed = Enumerable.Range(0, LargeV4).Count(i => i % 7 == 0);
        var modified = Enumerable.Range(0, LargeV4).Count(i => i % 7 != 0 && i % 10 == 3);
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(10), $"Compare took {watch.Elapsed}");
        Assert.Equal(removed, diff.Changes.Count(c => c is { Area: DiffArea.Route, Kind: ChangeKind.Removed }));
        Assert.Equal(modified, diff.Changes.Count(c => c is { Area: DiffArea.Route, Kind: ChangeKind.Modified }));
        Assert.Equal(LargeAdded, diff.Changes.Count(c => c is { Area: DiffArea.Route, Kind: ChangeKind.Added }));
        Assert.Equal(removed + modified + LargeAdded, diff.CountsByArea[DiffArea.Route]);
        Assert.Equal(diff.Changes.Count, diff.CountsByArea.Values.Sum());
        var routeKeys = diff.Changes.Where(c => c.Area == DiffArea.Route).Select(c => c.Key).ToList();
        Assert.Equal(routeKeys.Order(StringComparer.Ordinal), routeKeys);
    }

    [Fact]
    public void Compare_LargeSnapshotsWithScrambledRouteOrder_IdenticalSerializedDiff()
    {
        var before = LargeSnapshot(LargeBeforeRoutes());
        var after = LargeSnapshot(LargeAfterRoutes());
        var scrambledBefore = before with { Routes = Scramble(before.Routes), Interfaces = [.. before.Interfaces.Reverse()] };
        var scrambledAfter = after with { Routes = Scramble(after.Routes), Interfaces = [.. after.Interfaces.Reverse()] };

        var first = CoreJson.SerializeDiff(SnapshotDiffer.Compare(before, after, TunnelOnly), indented: false);
        var again = CoreJson.SerializeDiff(SnapshotDiffer.Compare(before, after, TunnelOnly), indented: false);
        var scrambled = CoreJson.SerializeDiff(SnapshotDiffer.Compare(scrambledBefore, scrambledAfter, TunnelOnly), indented: false);

        Assert.Equal(first, again);
        Assert.Equal(first, scrambled);
    }

    // ---------------------------------------------------------------- SnapshotFingerprint

    private static NetworkSnapshot FingerprintBase() => new SnapshotBuilder()
        .Interface("Ethernet").Address("203.0.113.10/24").Gateway("203.0.113.1").Dns("203.0.113.2", "203.0.113.3")
            .DnsSuffix("corp.example").Category(NetworkCategory.DomainAuthenticated).Ipv6(30)
            .Route("0.0.0.0/0", "203.0.113.1", metric: 10).Route("203.0.113.0/24", metric: 281)
        .Interface("Tunnel").IfType(131, 5).Address("198.51.100.5/24").Route("198.51.100.0/24", metric: 5)
        .DnsSearchSuffixes("corp.example").Nrpt([".corp.example"], ["203.0.113.2"])
        .VendorService("PulseSecureService", VendorServiceState.Running)
        .VendorEvent(100, new DateTimeOffset(2026, 1, 15, 7, 59, 0, TimeSpan.Zero))
        .Build();

    private static NetworkSnapshot Iface(NetworkSnapshot s, Func<NetworkInterfaceInfo, NetworkInterfaceInfo> change) =>
        s with { Interfaces = [change(s.Interfaces[0]), .. s.Interfaces.Skip(1)] };

    private static NetworkSnapshot Rt(NetworkSnapshot s, int index, Func<RouteEntry, RouteEntry> change) =>
        s with { Routes = [.. s.Routes.Select((r, i) => i == index ? change(r) : r)] };

    [Fact]
    public void Compute_EverySemanticChange_ChangesTheHashAndNoTwoChangesCollide()
    {
        var mutations = new Dictionary<string, Func<NetworkSnapshot, NetworkSnapshot>>
        {
            ["context"] = s => s with { Context = ExecutionContextKind.User },
            ["complete"] = s => s with { Complete = false },
            ["captureErrors"] = s => s with { CaptureErrors = ["ADAPTERS_FAILED"] },
            ["schemaVersion"] = s => s with { SchemaVersion = 2 },
            ["operStatus"] = s => Iface(s, i => i with { OperStatus = OperStatus.Down }),
            ["ipv4Metric"] = s => Iface(s, i => i with { Ipv4 = i.Ipv4! with { Metric = 26 } }),
            ["ipv4DisableDefaultRoutes"] = s => Iface(s, i => i with { Ipv4 = i.Ipv4! with { DisableDefaultRoutes = true } }),
            ["ipv6Off"] = s => Iface(s, i => i with { Ipv6 = null }),
            ["ifType"] = s => Iface(s, i => i with { IfType = 71 }),
            ["tunnelType"] = s => Iface(s, i => i with { TunnelType = 3 }),
            ["category"] = s => Iface(s, i => i with { Category = NetworkCategory.Public }),
            ["categoryNull"] = s => Iface(s, i => i with { Category = null }),
            ["dnsOrder"] = s => Iface(s, i => i with { DnsServers = [.. i.DnsServers.Reverse()] }),
            ["dnsRemoved"] = s => Iface(s, i => i with { DnsServers = [i.DnsServers[0]] }),
            ["dnsReplaced"] = s => Iface(s, i => i with { DnsServers = [IPAddress.Parse("203.0.113.2"), IPAddress.Parse("203.0.113.4")] }),
            ["dnsSuffix"] = s => Iface(s, i => i with { DnsSuffix = "vpn.example" }),
            ["gateway"] = s => Iface(s, i => i with { Gateways = [IPAddress.Parse("203.0.113.254")] }),
            ["addressPrefix"] = s => Iface(s, i => i with { Addresses = [i.Addresses[0] with { PrefixLength = 25 }] }),
            ["addressV6Added"] = s => Iface(s, i => i with { Addresses = [.. i.Addresses, new InterfaceAddress(IPAddress.Parse("2001:db8::10"), 64)] }),
            ["interfaceId"] = s => Iface(s, i => i with { Id = Guid.Parse("44444444-4444-4444-4444-444444444444") }),
            ["routeMetric"] = s => Rt(s, 0, r => r with { Metric = 11 }),
            ["routeProtocol"] = s => Rt(s, 0, r => r with { Protocol = 2 }),
            ["routeOrigin"] = s => Rt(s, 0, r => r with { Origin = 1 }),
            ["routeImmortal"] = s => Rt(s, 0, r => r with { Immortal = true }),
            ["routePublish"] = s => Rt(s, 0, r => r with { Publish = true }),
            ["routeLoopback"] = s => Rt(s, 0, r => r with { Loopback = true }),
            ["routeNextHop"] = s => Rt(s, 1, r => r with { NextHop = IPAddress.Parse("203.0.113.9") }),
            ["routeDestination"] = s => Rt(s, 1, r => r with { Destination = Cidr.Parse("203.0.113.0/25") }),
            ["routeInterfaceLuid"] = s => Rt(s, 0, r => r with { InterfaceLuid = SnapshotBuilder.LuidOf(2) }),
            ["routeRemoved"] = s => s with { Routes = [.. s.Routes.Skip(1)] },
            ["routeV6Added"] = s => s with { Routes = [.. s.Routes, Hop("2001:db8::/32", "fe80::1", SnapshotBuilder.LuidOf(1))] },
            ["searchSuffix"] = s => s with { DnsSearchSuffixes = [.. s.DnsSearchSuffixes, "extra.example"] },
            ["nrptServers"] = s => s with { NrptRules = [s.NrptRules![0] with { Servers = [IPAddress.Parse("203.0.113.9")] }] },
            ["nrptSource"] = s => s with { NrptRules = [s.NrptRules![0] with { Source = NrptSource.Local }] },
            ["nrptNamespaces"] = s => s with { NrptRules = [s.NrptRules![0] with { Namespaces = [".other.example"] }] },
            ["nrptRemoved"] = s => s with { NrptRules = [] },
            ["nrptNull"] = s => s with { NrptRules = null },
            ["vendorState"] = s => s with { VendorServices = [s.VendorServices![0] with { State = VendorServiceState.Stopped }] },
            ["vendorServicesNull"] = s => s with { VendorServices = null },
            ["vendorEventId"] = s => s with { VendorEvents = [s.VendorEvents![0] with { Id = 101 }] },
            ["vendorEventTime"] = s => s with { VendorEvents = [s.VendorEvents![0] with { Utc = s.VendorEvents[0].Utc.AddMinutes(1) }] },
        };
        var baseSnapshot = FingerprintBase();
        var hashes = mutations.ToDictionary(m => m.Key, m => SnapshotFingerprint.Compute(m.Value(baseSnapshot)));
        hashes["<base>"] = SnapshotFingerprint.Compute(baseSnapshot);

        var collisions = hashes.GroupBy(h => h.Value).Where(g => g.Count() > 1).Select(g => string.Join(" == ", g.Select(h => h.Key))).ToList();

        Assert.Empty(collisions);
    }

    [Fact]
    public void Compute_RoutesWithTiesAcrossFamiliesAnyRotation_SameHash()
    {
        var luid1 = SnapshotBuilder.LuidOf(1);
        var luid2 = SnapshotBuilder.LuidOf(2);
        var snapshot = Physical().Ipv6().Interface("Second").Build() with
        {
            Routes =
            [
                Hop("10.0.0.0/8", "192.0.2.1", luid1), Hop("10.0.0.0/8", "192.0.2.10", luid1), Hop("10.0.0.0/8", "192.0.2.1", luid2),
                Hop("10.0.0.0/9", "192.0.2.1", luid1), Hop("2001:db8::/32", "fe80::1", luid1), Hop("2001:db8::/32", "fe80::2", luid1),
                Hop("2001:db8::/32", "fe80::1", luid2), Hop("::/0", "fe80::1", luid1), Hop("0.0.0.0/0", "192.0.2.1", luid1),
            ],
        };
        var expected = SnapshotFingerprint.Compute(snapshot);

        for (var k = 1; k < snapshot.Routes.Count; k++)
        {
            var rotated = snapshot with { Routes = [.. snapshot.Routes.Skip(k), .. snapshot.Routes.Take(k)] };
            Assert.Equal(expected, SnapshotFingerprint.Compute(rotated));
        }

        Assert.Equal(expected, SnapshotFingerprint.Compute(snapshot with { Routes = [.. snapshot.Routes.Reverse()] }));
        Assert.Equal(expected, SnapshotFingerprint.Compute(snapshot with { Routes = Scramble(snapshot.Routes) }));
    }

    [Fact]
    public void Compute_AllVolatileFieldsAndOrderChangedTogether_SameHash()
    {
        var snapshot = FingerprintBase();
        var other = snapshot with
        {
            CapturedUtc = snapshot.CapturedUtc.AddDays(3).ToOffset(TimeSpan.FromHours(5)),
            Interfaces = [.. snapshot.Interfaces.Reverse()],
            Routes = Scramble([.. snapshot.Routes.Select(r => r with { AgeSeconds = r.AgeSeconds + 1234 })]),
        };

        Assert.Equal(SnapshotFingerprint.Compute(snapshot), SnapshotFingerprint.Compute(other));
    }

    [Fact]
    public void Compute_LargeScrambledSnapshot_SameHashAndOneMetricChangeDiffers()
    {
        var snapshot = LargeSnapshot(LargeBeforeRoutes());
        var scrambled = snapshot with { Routes = Scramble(snapshot.Routes) };
        var changed = Rt(snapshot, 4321, r => r with { Metric = r.Metric + 1 });

        var hash = SnapshotFingerprint.Compute(snapshot);

        Assert.Equal(hash, SnapshotFingerprint.Compute(scrambled));
        Assert.Equal(hash, SnapshotFingerprint.Compute(LargeSnapshot(LargeBeforeRoutes())));
        Assert.NotEqual(hash, SnapshotFingerprint.Compute(changed));
    }

    [Fact]
    public void Compute_EmptySnapshot_StableAndDistinctFromPopulated()
    {
        var empty = new SnapshotBuilder().Build();

        Assert.Equal(SnapshotFingerprint.Compute(empty), SnapshotFingerprint.Compute(new SnapshotBuilder().Build()));
        Assert.NotEqual(SnapshotFingerprint.Compute(empty), SnapshotFingerprint.Compute(FingerprintBase()));
        Assert.NotEqual(SnapshotFingerprint.Compute(empty), SnapshotFingerprint.Compute(empty with { NrptRules = null }));
    }

    [Fact]
    public void Compute_NullSnapshot_ThrowsArgumentNullException()
    {
        Assert.Throws<ArgumentNullException>(() => SnapshotFingerprint.Compute(null!));
    }

    [Fact]
    public void Compute_SnapshotWithIpv6ScopeIdsAfterJsonRoundTrip_SameHash()
    {
        var snapshot = Physical().Ipv6().Address("fe80::1%12/64").Gateway("fe80::fe%12").Dns("fe80::53%12")
            .Route("::/0", "fe80::fe%12").Build();

        var restored = CoreJson.DeserializeSnapshot(Encoding.UTF8.GetBytes(CoreJson.SerializeSnapshot(snapshot, indented: false)));

        Assert.Equal(SnapshotFingerprint.Compute(snapshot), SnapshotFingerprint.Compute(restored));
    }

    // ---------------------------------------------------------------- CoreJson: round trip

    private static NetworkSnapshot ExtremeSnapshot() => new SnapshotBuilder()
        .Interface("Ethernet è \U0001F600 \"quoted\" back\\slash\nnewline <&>", Guid.Parse("ffffffff-ffff-ffff-ffff-ffffffffffff"), ulong.MaxValue)
        .Edit(i => i with
        {
            IfIndex = uint.MaxValue, IfType = uint.MaxValue, TunnelType = uint.MaxValue,
            Ipv4 = new IpFamilyState(false, uint.MaxValue, true), Ipv6 = new IpFamilyState(true, 0, false),
            Category = NetworkCategory.DomainAuthenticated,
        })
        .Address("255.255.255.255/32").Address("::ffff:10.0.0.1/128").Address("fe80::1%12/64").Address("2001:db8:85a3::8a2e:370:7334/128")
        .Gateway("::", "0.0.0.0").Dns("0.0.0.0", "2001:db8::", "fe80::53%12")
        .Route(new RouteEntry(Cidr.Parse("0.0.0.0/0"), IPAddress.Parse("255.255.255.255"), ulong.MaxValue, uint.MaxValue, uint.MaxValue, uint.MaxValue, uint.MaxValue, true, true, true))
        .Route("::/0", "fe80::1%12")
        .Route("255.255.255.255/32")
        .Interface("")
        .Edit(i => i with { Description = string.Empty, DnsSuffix = string.Empty })
        .Build() with
    {
        CapturedUtc = new DateTimeOffset(2026, 2, 28, 23, 59, 59, TimeSpan.FromHours(-7)).AddTicks(1234567),
        Complete = false,
        CaptureErrors = ["ADAPTERS_FAILED", "ünï"],
        DnsSearchSuffixes = [],
        NrptRules = [new NrptRule([], [], NrptSource.Local), new NrptRule([".a.example", "."], [IPAddress.Parse("::1")], NrptSource.GroupPolicy)],
        VendorServices = [],
        VendorEvents = [new VendorEvent(int.MinValue, new DateTimeOffset(2026, 3, 1, 0, 0, 0, TimeSpan.FromHours(14)))],
    };

    [Fact]
    public void SerializeSnapshot_ExtremeValuesRoundTrip_LosslessAndStableInBothFormats()
    {
        var original = ExtremeSnapshot();

        foreach (var indented in new[] { true, false })
        {
            var json = CoreJson.SerializeSnapshot(original, indented);
            var restored = CoreJson.DeserializeSnapshot(Encoding.UTF8.GetBytes(json));

            Assert.Equal(json, CoreJson.SerializeSnapshot(restored, indented));
            Assert.Equal(CoreJson.SerializeSnapshot(original, indented: !indented), CoreJson.SerializeSnapshot(restored, indented: !indented));
        }
    }

    [Fact]
    public void DeserializeSnapshot_ExtremeValues_PreservedExactly()
    {
        var original = ExtremeSnapshot();

        var restored = CoreJson.DeserializeSnapshot(Encoding.UTF8.GetBytes(CoreJson.SerializeSnapshot(original)));

        var iface = restored.Interfaces[0];
        Assert.Equal(original.Interfaces[0].FriendlyName, iface.FriendlyName);
        Assert.Equal(ulong.MaxValue, iface.Luid);
        Assert.Equal(uint.MaxValue, iface.IfIndex);
        Assert.Equal(new IpFamilyState(false, uint.MaxValue, true), iface.Ipv4);
        Assert.Equal(12, iface.Addresses[2].Address.ScopeId);
        Assert.Equal(IPAddress.Parse("::ffff:10.0.0.1"), iface.Addresses[1].Address);
        Assert.Equal(original.CapturedUtc, restored.CapturedUtc);
        Assert.Equal(original.CapturedUtc.Offset, restored.CapturedUtc.Offset);
        Assert.Equal(original.CapturedUtc.Ticks, restored.CapturedUtc.Ticks);
        Assert.Equal(new RouteEntry(Cidr.Parse("0.0.0.0/0"), IPAddress.Broadcast, ulong.MaxValue, uint.MaxValue, uint.MaxValue, uint.MaxValue, uint.MaxValue, true, true, true), restored.Routes[0]);
        Assert.Equal(int.MinValue, restored.VendorEvents![0].Id);
        Assert.Equal(TimeSpan.FromHours(14), restored.VendorEvents[0].Utc.Offset);
        Assert.Empty(restored.NrptRules![0].Namespaces);
        Assert.Equal(original.CaptureErrors, restored.CaptureErrors);
        Assert.Empty(restored.VendorServices!);
    }

    [Theory]
    [InlineData("0.0.0.0")]
    [InlineData("255.255.255.255")]
    [InlineData("::")]
    [InlineData("::1")]
    [InlineData("fe80::1%12")]
    [InlineData("2001:db8::")]
    [InlineData("::ffff:10.0.0.1")]
    [InlineData("2001:db8:85a3::8a2e:370:7334")]
    public void DeserializeSnapshot_CanonicalIpAddressText_RoundTripsExactly(string text)
    {
        var snapshot = Physical().Dns(text).Build();

        var json = CoreJson.SerializeSnapshot(snapshot, indented: false);
        var restored = CoreJson.DeserializeSnapshot(Encoding.UTF8.GetBytes(json));

        Assert.Contains($"\"{text}\"", json, StringComparison.Ordinal);
        Assert.Equal(text, restored.Interfaces[0].DnsServers[^1].ToString());
        Assert.Equal(json, CoreJson.SerializeSnapshot(restored, indented: false));
    }

    [Theory]
    [InlineData("010.0.0.1")]
    [InlineData("1.2.3")]
    [InlineData("0x7f.0.0.1")]
    [InlineData("1.2.3.4 ")]
    [InlineData(" 1.2.3.4")]
    [InlineData("::FFFF:1.2.3.4")]
    [InlineData("2001:DB8::1")]
    [InlineData("2001:0db8:0:0:0:0:0:1")]
    [InlineData("[::1]")]
    [InlineData("::1/128")]
    public void DeserializeSnapshot_NonCanonicalIpAddressText_ThrowsJsonException(string text)
    {
        var root = SampleJson();
        root["interfaces"]![0]!["dnsServers"]![0] = text;

        Assert.ThrowsAny<JsonException>(() => CoreJson.DeserializeSnapshot(Utf8(root)));
    }

    [Theory]
    [InlineData("10.0.0.0/08")]
    [InlineData("2001:DB8::/32")]
    [InlineData("::ffff:10.0.0.0/104")]
    [InlineData("fe80::%5/64")]
    [InlineData(" 10.0.0.0/8")]
    [InlineData("10.0.0.0/8 ")]
    [InlineData("10.0.0.0/-1")]
    [InlineData("::/129")]
    [InlineData("/8")]
    public void DeserializeSnapshot_NonCanonicalCidrText_ThrowsJsonException(string text)
    {
        var root = SampleJson();
        root["routes"]![0]!["destination"] = text;

        Assert.ThrowsAny<JsonException>(() => CoreJson.DeserializeSnapshot(Utf8(root)));
    }

    [Fact]
    public void DeserializeSnapshot_LargeSnapshot_RoundTripsWithEqualFingerprintAndRouteCount()
    {
        var original = LargeSnapshot(LargeBeforeRoutes());

        var restored = CoreJson.DeserializeSnapshot(Encoding.UTF8.GetBytes(CoreJson.SerializeSnapshot(original, indented: false)));

        Assert.Equal(LargeV4 + LargeV6, restored.Routes.Count);
        Assert.Equal(SnapshotFingerprint.Compute(original), SnapshotFingerprint.Compute(restored));
        Assert.Empty(SnapshotDiffer.Compare(original, restored).Changes);
    }

    // ---------------------------------------------------------------- CoreJson: hostile input

    private static NetworkSnapshot SampleSnapshot() => new SnapshotBuilder()
        .Interface("Ethernet").Address("203.0.113.10/24").Gateway("203.0.113.1").Dns("203.0.113.2").DnsSuffix("corp.example")
            .Category(NetworkCategory.DomainAuthenticated).Ipv6(30)
            .Route("0.0.0.0/0", "203.0.113.1", metric: 10).Route("2001:db8::/32")
        .Interface("Tunnel").IfType(131, 5).Address("198.51.100.5/24").Route("198.51.100.0/24")
        .DnsSearchSuffixes("corp.example").Nrpt([".corp.example"], ["203.0.113.2"])
        .VendorService("PulseSecureService", VendorServiceState.Running)
        .VendorEvent(100, new DateTimeOffset(2026, 1, 15, 7, 59, 0, TimeSpan.Zero))
        .Build();

    private static JsonNode SampleJson() => JsonNode.Parse(CoreJson.SerializeSnapshot(SampleSnapshot()))!;

    private static byte[] Utf8(JsonNode node) => Encoding.UTF8.GetBytes(node.ToJsonString());

    private static List<string> AcceptedCases(List<(string Name, Action<JsonNode> Mutate)> cases)
    {
        var accepted = new List<string>();
        foreach (var (name, mutate) in cases)
        {
            var root = SampleJson();
            mutate(root);
            try
            {
                CoreJson.DeserializeSnapshot(Utf8(root));
                accepted.Add(name);
            }
            catch (JsonException)
            {
                // rejected, as required
            }
        }

        return accepted;
    }

    private static void AssertNoneAccepted(List<string> accepted) =>
        Assert.True(accepted.Count == 0, "Accepted although invalid: " + string.Join("; ", accepted));

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("null")]
    [InlineData("[]")]
    [InlineData("{}")]
    [InlineData("42")]
    [InlineData("\"snapshot\"")]
    [InlineData("{")]
    [InlineData("{\"schemaVersion\":1")]
    [InlineData("{\"schemaVersion\":1,}")]
    [InlineData("// comment\n{}")]
    [InlineData("{/* c */}")]
    public void DeserializeSnapshot_MalformedDocument_ThrowsJsonException(string json)
    {
        Assert.ThrowsAny<JsonException>(() => CoreJson.DeserializeSnapshot(Encoding.UTF8.GetBytes(json)));
    }

    [Theory]
    [InlineData(" {}")]
    [InlineData("\n{}")]
    [InlineData("x")]
    [InlineData("{}")]
    [InlineData("\0")]
    public void DeserializeSnapshot_TrailingContentAfterValidDocument_ThrowsJsonException(string trailing)
    {
        var json = CoreJson.SerializeSnapshot(SampleSnapshot(), indented: false) + trailing;

        Assert.ThrowsAny<JsonException>(() => CoreJson.DeserializeSnapshot(Encoding.UTF8.GetBytes(json)));
    }

    [Fact]
    public void DeserializeSnapshot_TruncatedAtAnyPoint_ThrowsJsonException()
    {
        var bytes = Encoding.UTF8.GetBytes(CoreJson.SerializeSnapshot(SampleSnapshot(), indented: false));

        var accepted = new List<int>();
        for (var length = 0; length < bytes.Length; length += 11)
        {
            try
            {
                CoreJson.DeserializeSnapshot(bytes.AsSpan(0, length));
                accepted.Add(length);
            }
            catch (JsonException)
            {
                // rejected, as required
            }
        }

        Assert.Empty(accepted);
    }

    [Fact]
    public void DeserializeSnapshot_Utf8ByteOrderMark_ThrowsJsonException()
    {
        var bytes = Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(CoreJson.SerializeSnapshot(SampleSnapshot(), indented: false))).ToArray();

        Assert.ThrowsAny<JsonException>(() => CoreJson.DeserializeSnapshot(bytes));
    }

    [Fact]
    public void DeserializeSnapshot_InvalidUtf8InString_ThrowsJsonException()
    {
        var json = CoreJson.SerializeSnapshot(SampleSnapshot(), indented: false);
        var bytes = Encoding.UTF8.GetBytes(json.Replace("\"Ethernet\"", "\"Eth@rnet\"", StringComparison.Ordinal));
        bytes[Array.IndexOf(bytes, (byte)'@')] = 0xFF;

        Assert.ThrowsAny<JsonException>(() => CoreJson.DeserializeSnapshot(bytes));
    }

    [Fact]
    public void DeserializeSnapshot_ExtremelyDeepNesting_ThrowsJsonExceptionInsteadOfOverflowingTheStack()
    {
        var arrays = Encoding.UTF8.GetBytes("{\"dnsSearchSuffixes\":" + new string('[', 100_000));
        var objects = Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat("{\"a\":", 20_000)));

        Assert.ThrowsAny<JsonException>(() => CoreJson.DeserializeSnapshot(arrays));
        Assert.ThrowsAny<JsonException>(() => CoreJson.DeserializeSnapshot(objects));
    }

    [Fact]
    public void DeserializeSnapshot_PascalCasePropertyNames_ThrowsJsonException()
    {
        var json = CoreJson.SerializeSnapshot(SampleSnapshot(), indented: false).Replace("\"schemaVersion\"", "\"SchemaVersion\"", StringComparison.Ordinal);

        Assert.ThrowsAny<JsonException>(() => CoreJson.DeserializeSnapshot(Encoding.UTF8.GetBytes(json)));
    }

    [Fact]
    public void DeserializeSnapshot_WrongTypeOrOutOfRangeValues_AllThrowJsonException()
    {
        var cases = new List<(string, Action<JsonNode>)>
        {
            ("schemaVersion string", r => r["schemaVersion"] = "1"),
            ("schemaVersion fraction", r => r["schemaVersion"] = 1.5),
            ("schemaVersion overflow", r => r["schemaVersion"] = 3_000_000_000L),
            ("complete string", r => r["complete"] = "true"),
            ("capturedUtc text", r => r["capturedUtc"] = "yesterday"),
            ("capturedUtc number", r => r["capturedUtc"] = 5),
            ("interface id text", r => r["interfaces"]![0]!["id"] = "not-a-guid"),
            ("interface id number", r => r["interfaces"]![0]!["id"] = 5),
            ("interface luid negative", r => r["interfaces"]![0]!["luid"] = -1),
            ("interface luid fraction", r => r["interfaces"]![0]!["luid"] = 1.5),
            ("interface ifIndex text", r => r["interfaces"]![0]!["ifIndex"] = "x"),
            ("interface friendlyName null", r => r["interfaces"]![0]!["friendlyName"] = null),
            ("interface friendlyName number", r => r["interfaces"]![0]!["friendlyName"] = 7),
            ("ipv4 metric overflow", r => r["interfaces"]![0]!["ipv4"]!["metric"] = 4_294_967_296L),
            ("ipv4 connected text", r => r["interfaces"]![0]!["ipv4"]!["connected"] = "yes"),
            ("address prefixLength text", r => r["interfaces"]![0]!["addresses"]![0]!["prefixLength"] = "24"),
            ("route metric negative", r => r["routes"]![0]!["metric"] = -1),
            ("route metric overflow", r => r["routes"]![0]!["metric"] = 4_294_967_296L),
            ("route nextHop null", r => r["routes"]![0]!["nextHop"] = null),
            ("route destination null", r => r["routes"]![0]!["destination"] = null),
            ("route immortal text", r => r["routes"]![0]!["immortal"] = "false"),
            ("nrpt source unknown", r => r["nrptRules"]![0]!["source"] = "Bogus"),
            ("context unknown", r => r["context"] = "Bogus"),
            ("context null", r => r["context"] = null),
            ("vendor event id text", r => r["vendorEvents"]![0]!["id"] = "x"),
            ("vendor event time text", r => r["vendorEvents"]![0]!["utc"] = "later"),
            ("routes object", r => r["routes"] = JsonNode.Parse("{}")),
            ("interfaces number", r => r["interfaces"] = 1),
        };

        AssertNoneAccepted(AcceptedCases(cases));
    }

    [Fact]
    public void DeserializeSnapshot_UndefinedNumericEnumValues_ThrowJsonException()
    {
        var cases = new List<(string, Action<JsonNode>)>
        {
            ("context 99", r => r["context"] = 99),
            ("context -1", r => r["context"] = -1),
            ("operStatus 99", r => r["interfaces"]![0]!["operStatus"] = 99),
            ("category 99", r => r["interfaces"]![0]!["category"] = 99),
            ("nrpt source 99", r => r["nrptRules"]![0]!["source"] = 99),
            ("vendor state 99", r => r["vendorServices"]![0]!["state"] = 99),
            ("defined value as number", r => r["context"] = 1),
            ("context \"99\"", r => r["context"] = "99"),
            ("context numeric string for a defined value", r => r["context"] = "1"),
            ("operStatus combined names", r => r["interfaces"]![0]!["operStatus"] = "Up, Down"),
            ("operStatus combined names to an undefined value", r => r["interfaces"]![0]!["operStatus"] = "NotPresent, Testing"),
            ("operStatus other casing", r => r["interfaces"]![0]!["operStatus"] = "up"),
        };

        AssertNoneAccepted(AcceptedCases(cases));
    }

    [Fact]
    public void DeserializeSnapshot_NullListElements_ThrowJsonException()
    {
        // A null inside a list would otherwise surface later as a NullReferenceException in the differ or the fingerprint.
        var cases = new List<(string, Action<JsonNode>)>
        {
            ("interfaces", r => r["interfaces"] = JsonNode.Parse("[null]")),
            ("routes", r => r["routes"] = JsonNode.Parse("[null]")),
            ("gateways", r => r["interfaces"]![0]!["gateways"] = JsonNode.Parse("[null]")),
            ("dnsServers", r => r["interfaces"]![0]!["dnsServers"] = JsonNode.Parse("[null]")),
            ("addresses", r => r["interfaces"]![0]!["addresses"] = JsonNode.Parse("[null]")),
            ("address ip", r => r["interfaces"]![0]!["addresses"]![0]!["address"] = null),
            ("dnsSearchSuffixes", r => r["dnsSearchSuffixes"] = JsonNode.Parse("[null]")),
            ("captureErrors", r => r["captureErrors"] = JsonNode.Parse("[null]")),
            ("nrptRules", r => r["nrptRules"] = JsonNode.Parse("[null]")),
            ("nrpt namespaces", r => r["nrptRules"]![0]!["namespaces"] = JsonNode.Parse("[null]")),
            ("nrpt servers", r => r["nrptRules"]![0]!["servers"] = JsonNode.Parse("[null]")),
            ("vendorServices", r => r["vendorServices"] = JsonNode.Parse("[null]")),
            ("vendorEvents", r => r["vendorEvents"] = JsonNode.Parse("[null]")),
            ("second element", r => r["routes"]!.AsArray().Add(null)),
        };

        AssertNoneAccepted(AcceptedCases(cases));
    }

    // ---------------------------------------------------------------- CoreJson: diff serialization

    private static List<(DiffArea, ChangeKind, string, DiffTag, string?, string?, string?)> FlattenJson(JsonNode root) =>
    [
        .. root["changes"]!.AsArray().SelectMany(c =>
        {
            var area = Enum.Parse<DiffArea>((string)c!["area"]!);
            var kind = Enum.Parse<ChangeKind>((string)c["kind"]!);
            var key = (string)c["key"]!;
            var tag = Enum.Parse<DiffTag>((string)c["tag"]!);
            var fields = c["fields"]!.AsArray();
            return fields.Count == 0
                ? [(area, kind, key, tag, (string?)null, (string?)null, (string?)null)]
                : fields.Select(f => (area, kind, key, tag, (string?)f!["field"], (string?)f["before"], (string?)f["after"]));
        }),
    ];

    private static SnapshotDiff BusyDiff()
    {
        var before = Physical().Ipv6().Route("::/0", "fe80::fe").Nrpt([".corp.example"], ["10.0.0.53"]).Build();
        var after = WithTunnel(Physical().Ipv6().Route("::/0", "fe80::fe").DnsSuffix("vpn.example"))
            .Nrpt([".corp.example"], ["10.0.0.54"]).DnsSearchSuffixes("vpn.example").Context(ExecutionContextKind.User).Build();
        return SnapshotDiffer.Compare(before, after, TunnelOnly);
    }

    [Fact]
    public void SerializeDiff_BusyDiff_EveryEntryFieldCountAndFindingSurvivesLosslessly()
    {
        var diff = BusyDiff();

        var root = JsonNode.Parse(CoreJson.SerializeDiff(diff))!;

        Assert.Equal(Flatten(diff.Changes), FlattenJson(root));
        Assert.Equal(diff.Findings.Select(f => f.ToString()), root["findings"]!.AsArray().Select(f => (string?)f));
        Assert.Equal(
            diff.CountsByArea.OrderBy(p => p.Key).Select(p => (p.Key.ToString(), p.Value)),
            root["countsByArea"]!.AsObject().Select(p => (p.Key, (int)p.Value!)).OrderBy(p => Enum.Parse<DiffArea>(p.Key)));
        Assert.Equal(diff.Changes.Count, root["changes"]!.AsArray().Count);
    }

    [Fact]
    public void SerializeDiff_IndentedAndCompact_DescribeTheSameDocumentAndAreStable()
    {
        var diff = BusyDiff();

        var indented = CoreJson.SerializeDiff(diff);
        var compact = CoreJson.SerializeDiff(diff, indented: false);

        Assert.True(JsonNode.DeepEquals(JsonNode.Parse(indented), JsonNode.Parse(compact)));
        Assert.Equal(indented, CoreJson.SerializeDiff(BusyDiff()));
        Assert.Equal(compact, CoreJson.SerializeDiff(BusyDiff(), indented: false));
    }

    [Fact]
    public void SerializeDiff_EmptyDiff_HasEmptyListsAndAllAreaCounts()
    {
        var snapshot = Physical().Build();

        var root = JsonNode.Parse(CoreJson.SerializeDiff(SnapshotDiffer.Compare(snapshot, snapshot)))!;

        Assert.Empty(root["changes"]!.AsArray());
        Assert.Empty(root["findings"]!.AsArray());
        Assert.Equal(Enum.GetNames<DiffArea>().Order(), root["countsByArea"]!.AsObject().Select(p => p.Key).Order());
        Assert.All(root["countsByArea"]!.AsObject(), p => Assert.Equal(0, (int)p.Value!));
    }

    [Fact]
    public void SerializeDiff_HostileTextInValues_RoundTripsThroughJsonExactly()
    {
        var hostile = $"corp\"quote\\back\nline\ttab{(char)0x2028} {char.ConvertFromUtf32(0x1F600)} {(char)0xE9} <&>'";
        var before = Physical().DnsSuffix("plain.example").Build();
        var after = Physical().DnsSuffix(hostile).Build();

        var diff = SnapshotDiffer.Compare(before, after);
        var root = JsonNode.Parse(CoreJson.SerializeDiff(diff, indented: false))!;

        var change = Assert.Single(diff.Changes);
        Assert.Equal(new FieldChange("suffix", "plain.example", hostile), Assert.Single(change.Fields));
        Assert.Equal(hostile, (string?)root["changes"]![0]!["fields"]![0]!["after"]);
        Assert.Equal(Flatten(diff.Changes), FlattenJson(root));
    }
}
