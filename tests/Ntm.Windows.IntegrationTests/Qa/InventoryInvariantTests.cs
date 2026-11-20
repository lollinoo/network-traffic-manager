using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using Ntm.Core.Inventory;
using Ntm.Core.Net;
using Ntm.Windows.Inventory;

namespace Ntm.Windows.IntegrationTests.Qa;

// QA cycle 2 (M3): live inventory invariants on THIS machine (strictly read-only) and SnapshotMapper edge cases with synthetic rows.
public class InventoryInvariantTests
{
    private static readonly string[] KnownFailureCodePrefixes =
    [
        "ADAPTERS_FAILED", "IFTABLE_FAILED", "ROUTES_FAILED",
    ];

    private static readonly IReadOnlyDictionary<ulong, IpFamilyState> NoRows = new Dictionary<ulong, IpFamilyState>();

    private static Task<NetworkSnapshot> CaptureAsync(CaptureOptions? options = null) =>
        new IpHelperNetworkInventory(TimeProvider.System).CaptureAsync(
            options ?? CaptureOptions.RoutesAndInterfacesOnly(ExecutionContextKind.Service), TestContext.Current.CancellationToken);

    private static AdapterRecord Adapter(
        Guid? id = null, ulong luid = 1, uint ifIndex = 1, int oper = 1, bool v4 = true, bool v6 = true,
        uint v4Metric = 25, uint v6Metric = 35, IReadOnlyList<InterfaceAddress>? addresses = null,
        IReadOnlyList<IPAddress>? gateways = null, IReadOnlyList<IPAddress>? dns = null, IReadOnlyList<string>? suffixes = null) =>
        new(id ?? Guid.NewGuid(), luid, ifIndex, "Ethernet", "Adapter", 6, 0, oper, v4, v6, v4Metric, v6Metric,
            addresses ?? [], gateways ?? [], dns ?? [], string.Empty, suffixes ?? []);

    private static RouteRecord Route(
        string? destination, int prefix, string? nextHop = null, ulong luid = 1, uint metric = 10) =>
        new(luid, destination is null ? null : IPAddress.Parse(destination), prefix,
            nextHop is null ? null : IPAddress.Parse(nextHop), metric, 3, 3, 100, false, false, false);

    private static NetworkSnapshot SnapshotOf(params AdapterRecord[] adapters) =>
        new(NetworkSnapshot.CurrentSchemaVersion, DateTimeOffset.UnixEpoch, ExecutionContextKind.Service, true, [],
            SnapshotMapper.MapInterfaces(adapters, NoRows, NoRows, null), [], [], null, null, null);

    // -------------------------------------------------------------------------------------------------------------------
    // Live, read-only.
    // -------------------------------------------------------------------------------------------------------------------

    [Fact]
    [Trait("Category", "Integration")]
    public void AdapterReaderRead_Live_SucceedsAndEveryRecordHasANonEmptyGuidAndLuid()
    {
        var result = AdapterReader.Read();

        Assert.Equal(0, result.Status);
        Assert.NotEmpty(result.Adapters);
        Assert.All(result.Adapters, a =>
        {
            Assert.NotEqual(Guid.Empty, a.Id);
            Assert.NotEqual(0UL, a.Luid);
        });
        Assert.Equal(result.Adapters.Count, result.Adapters.Select(a => a.Id).Distinct().Count());
        Assert.Equal(result.Adapters.Count, result.Adapters.Select(a => a.Luid).Distinct().Count());
    }

    [Fact]
    [Trait("Category", "Integration")]
    public void AdapterReaderRead_Live_GuidMapsToTheSameAdapterNameFriendlyNameAndIfIndexAsDotNet()
    {
        var adapters = AdapterReader.Read().Adapters;
        var checkedAtLeastOne = false;

        foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
        {
            var record = adapters.FirstOrDefault(a => a.Id == Guid.Parse(ni.Id));
            Assert.NotNull(record);
            Assert.Equal(ni.Name, record.FriendlyName);
            Assert.Equal(ni.Description, record.Description);

            // IfIndex must agree with the OS for the same GUID: the identity is the GUID, the index only a lookup value.
            if (ni.Supports(NetworkInterfaceComponent.IPv4))
            {
                Assert.Equal((uint)ni.GetIPProperties().GetIPv4Properties().Index, record.IfIndex);
                checkedAtLeastOne = true;
            }
            else if (ni.Supports(NetworkInterfaceComponent.IPv6))
            {
                Assert.Equal((uint)ni.GetIPProperties().GetIPv6Properties().Index, record.IfIndex);
                checkedAtLeastOne = true;
            }
        }

        Assert.True(checkedAtLeastOne);
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task CaptureAsync_Live_LuidToGuidMappingIsABijectionAndRoutesResolveThroughTheLuid()
    {
        var snapshot = await CaptureAsync();

        var byLuid = snapshot.Interfaces.ToDictionary(i => i.Luid, i => i.Id);
        var byId = snapshot.Interfaces.ToDictionary(i => i.Id, i => i.Luid);

        Assert.Equal(byLuid.Count, byId.Count);
        Assert.All(byLuid, kv => Assert.Equal(kv.Key, byId[kv.Value]));
        Assert.All(snapshot.Routes, r => Assert.Equal(r.InterfaceLuid, snapshot.InterfaceByLuid(r.InterfaceLuid)!.Luid));
        Assert.All(snapshot.Interfaces, i => Assert.Same(i, snapshot.InterfaceById(i.Id)));
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task CaptureAsync_Live_RouteInterfaceLuidIsNeverAnIfIndexOfADifferentInterface()
    {
        var snapshot = await CaptureAsync();
        var luids = snapshot.Interfaces.Select(i => i.Luid).ToHashSet();

        // An IfIndex is a small number; a LUID carries the IfType in its upper bits. A route whose "luid" equals some other
        // interface's IfIndex would be the identity confusion this guards against.
        var ifIndexes = snapshot.Interfaces.Select(i => (ulong)i.IfIndex).ToHashSet();
        Assert.All(snapshot.Routes, r =>
        {
            Assert.Contains(r.InterfaceLuid, luids);
            Assert.DoesNotContain(r.InterfaceLuid, ifIndexes.Except(luids));
        });
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task CaptureAsync_Live_HasIpv4AndIpv6Routes()
    {
        var snapshot = await CaptureAsync();

        Assert.Contains(snapshot.Routes, r => r.Destination.IsIpv4);
        if (!snapshot.Interfaces.Any(i => i.Ipv6 is not null))
        {
            Assert.Skip("IPv6 is not enabled on any adapter of this machine.");
        }

        Assert.Contains(snapshot.Routes, r => !r.Destination.IsIpv4);
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task CaptureAsync_Live_RoutesAreCanonicalAndNextHopsAreNeverNull()
    {
        var snapshot = await CaptureAsync();

        Assert.DoesNotContain("ROUTE_NONCANONICAL", snapshot.CaptureErrors);
        Assert.All(snapshot.Routes, r =>
        {
            Assert.NotNull(r.NextHop);
            Assert.True(Cidr.TryParse(r.Destination.ToString(), out var parsed, out _) && parsed.Equals(r.Destination));
        });
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task CaptureAsync_Live_DnsServersAreRealAddressesOfAKnownFamily()
    {
        var snapshot = await CaptureAsync();

        foreach (var dns in snapshot.Interfaces.SelectMany(i => i.DnsServers))
        {
            Assert.Contains(dns.AddressFamily, new[] { AddressFamily.InterNetwork, AddressFamily.InterNetworkV6 });
            Assert.NotEqual(IPAddress.Any, dns);
            Assert.NotEqual(IPAddress.IPv6Any, dns);
            Assert.NotEqual(IPAddress.Broadcast, dns);
            Assert.True(IPAddress.TryParse(dns.ToString(), out var reparsed) && reparsed.Equals(dns));
        }
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task CaptureAsync_Live_AddressesAndGatewaysAreWellFormed()
    {
        var snapshot = await CaptureAsync();

        Assert.All(snapshot.Interfaces, i =>
        {
            Assert.All(i.Addresses, a =>
            {
                Assert.InRange(a.PrefixLength, 0, a.Address.AddressFamily == AddressFamily.InterNetwork ? 32 : 128);
                Assert.False(a.Address.IsIPv4MappedToIPv6);
            });
            Assert.All(i.Gateways, g => Assert.NotEqual(IPAddress.Any, g));
            Assert.NotNull(i.FriendlyName);
            Assert.NotNull(i.DnsSuffix);
        });
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task CaptureAsync_Live_InterfaceWithAnIpv4UnicastAddressHasTheIpv4FamilyOn()
    {
        var snapshot = await CaptureAsync();

        Assert.All(snapshot.Interfaces, i =>
        {
            if (i.Addresses.Any(a => a.Address.AddressFamily == AddressFamily.InterNetwork))
            {
                Assert.NotNull(i.Ipv4);
            }
        });
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task CaptureAsync_Live_SnapshotComparedWithItselfHasNoChangesAndAStableFingerprint()
    {
        var snapshot = await CaptureAsync();

        var diff = SnapshotDiffer.Compare(snapshot, snapshot);

        Assert.Empty(diff.Changes);
        Assert.Empty(diff.Findings);
        Assert.Equal(SnapshotFingerprint.Compute(snapshot), SnapshotFingerprint.Compute(snapshot));
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task CaptureAsync_Live_ConsecutiveCapturesDifferByNoiseOnly()
    {
        var first = await CaptureAsync();
        var second = await CaptureAsync();

        var diff = SnapshotDiffer.Compare(first, second);

        if (diff.HasSignificantChanges)
        {
            Assert.Skip("The network changed between the two captures.");
        }

        Assert.Equal(SnapshotFingerprint.Compute(first), SnapshotFingerprint.Compute(second));
        Assert.Equal(first.Interfaces.Select(i => i.Id).Order(), second.Interfaces.Select(i => i.Id).Order());
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task CaptureAsync_EveryOptionalPartAndHostileServiceNames_NeverThrowsAndReportsFailuresAsCodes()
    {
        var longName = new string('x', 300);
        var options = new CaptureOptions(
            ExecutionContextKind.User,
            ["", " ", "no-such-service-ntm-qa", longName, "a\\b", "Ünïcødé", "con", "*"],
            true);

        var snapshot = await CaptureAsync(options);

        Assert.NotNull(snapshot.CaptureErrors);
        Assert.All(snapshot.CaptureErrors, e =>
        {
            Assert.False(string.IsNullOrWhiteSpace(e));
            Assert.Matches("^[A-Z0-9_]+(:[A-Z0-9_.]+)*$", e);
        });
        if (snapshot.VendorServices is not null)
        {
            Assert.Equal(options.VendorServiceNames.Count, snapshot.VendorServices.Count);
            Assert.Contains(snapshot.VendorServices, s => s.Name == "no-such-service-ntm-qa" && s.State == VendorServiceState.NotInstalled);
        }
        else
        {
            Assert.Contains("VENDOR_SERVICES_UNAVAILABLE", snapshot.CaptureErrors);
        }

        if (snapshot.VendorEvents is null)
        {
            Assert.Contains("VENDOR_EVENTS_UNAVAILABLE", snapshot.CaptureErrors);
        }
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task CaptureAsync_Live_CompleteIsFalseExactlyWhenACoreReaderFailed()
    {
        var snapshot = await CaptureAsync();

        var coreFailure = snapshot.CaptureErrors.Any(e =>
            KnownFailureCodePrefixes.Any(p => e.StartsWith(p, StringComparison.Ordinal)));

        Assert.Equal(!coreFailure, snapshot.Complete);
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task CaptureAsync_ManyConcurrentCaptures_AllSucceedWithTheSameInterfaceSet()
    {
        var inventory = new IpHelperNetworkInventory(TimeProvider.System);
        var options = CaptureOptions.RoutesAndInterfacesOnly(ExecutionContextKind.Service);

        var snapshots = await Task.WhenAll(Enumerable.Range(0, 6).Select(_ =>
            inventory.CaptureAsync(options, TestContext.Current.CancellationToken)));

        Assert.All(snapshots, s => Assert.NotEmpty(s.Interfaces));
        var reference = snapshots[0].Interfaces.Select(i => i.Id).Order().ToArray();
        if (snapshots.Any(s => !s.Interfaces.Select(i => i.Id).Order().SequenceEqual(reference)))
        {
            Assert.Skip("The adapter set changed during the concurrent captures.");
        }
    }

    [Fact]
    public async Task CaptureAsync_NullOptions_ThrowsArgumentNull()
    {
        var inventory = new IpHelperNetworkInventory(TimeProvider.System);

        await Assert.ThrowsAsync<ArgumentNullException>(() => inventory.CaptureAsync(null!, TestContext.Current.CancellationToken));
    }

    [Fact]
    public void Constructor_NullTimeProvider_ThrowsArgumentNull()
    {
        Assert.Throws<ArgumentNullException>(() => new IpHelperNetworkInventory(null!));
    }

    [Fact]
    [Trait("Category", "Integration")]
    public void RouteTableReaderRead_Live_ReturnsRecordsWithValidPrefixLengths()
    {
        var result = RouteTableReader.Read();

        Assert.Equal(0, result.Status);
        Assert.NotEmpty(result.Routes);
        Assert.All(result.Routes, r =>
        {
            Assert.NotNull(r.Destination);
            Assert.InRange(r.PrefixLength, 0, r.Destination.AddressFamily == AddressFamily.InterNetwork ? 32 : 128);
            Assert.NotEqual(0UL, r.InterfaceLuid);
        });
    }

    // -------------------------------------------------------------------------------------------------------------------
    // SnapshotMapper, synthetic rows.
    // -------------------------------------------------------------------------------------------------------------------

    [Theory]
    [InlineData(1, OperStatus.Up)]
    [InlineData(2, OperStatus.Down)]
    [InlineData(3, OperStatus.Testing)]
    [InlineData(4, OperStatus.Unknown)]
    [InlineData(5, OperStatus.Dormant)]
    [InlineData(6, OperStatus.NotPresent)]
    [InlineData(7, OperStatus.LowerLayerDown)]
    [InlineData(0, OperStatus.Unknown)]
    [InlineData(8, OperStatus.Unknown)]
    [InlineData(-1, OperStatus.Unknown)]
    [InlineData(int.MaxValue, OperStatus.Unknown)]
    [InlineData(int.MinValue, OperStatus.Unknown)]
    public void MapOperStatus_RawValue_MapsDocumentedValuesAndFallsBackToUnknown(int raw, OperStatus expected)
    {
        Assert.Equal(expected, SnapshotMapper.MapOperStatus(raw));
    }

    [Fact]
    public void MapInterfaces_NullArguments_Throw()
    {
        Assert.Throws<ArgumentNullException>(() => SnapshotMapper.MapInterfaces(null!, NoRows, NoRows, null));
        Assert.Throws<ArgumentNullException>(() => SnapshotMapper.MapInterfaces([], null!, NoRows, null));
        Assert.Throws<ArgumentNullException>(() => SnapshotMapper.MapInterfaces([], NoRows, null!, null));
        Assert.Throws<ArgumentNullException>(() => SnapshotMapper.MapSearchSuffixes(null!));
        Assert.Throws<ArgumentNullException>(() => SnapshotMapper.MapRoutes(null!));
    }

    [Fact]
    public void MapInterfaces_NoAdapters_ReturnsEmpty()
    {
        Assert.Empty(SnapshotMapper.MapInterfaces([], NoRows, NoRows, null));
        Assert.Empty(SnapshotMapper.MapRoutes([]).Routes);
        Assert.Empty(SnapshotMapper.MapSearchSuffixes([]));
    }

    [Fact]
    public void MapInterfaces_AdapterWithNoGatewaysAndNoDns_KeepsEmptyListsNotNull()
    {
        var mapped = SnapshotMapper.MapInterfaces([Adapter()], NoRows, NoRows, null);

        var info = Assert.Single(mapped);
        Assert.Empty(info.Gateways);
        Assert.Empty(info.DnsServers);
        Assert.Empty(info.Addresses);
        Assert.Null(info.Category);
    }

    [Fact]
    public void MapInterfaces_DisconnectedInterfaceWithoutTableRow_FallsBackToAdapterMetricAndNotConnected()
    {
        var adapter = Adapter(oper: 2, v4Metric: 40, v6Metric: 50);

        var info = Assert.Single(SnapshotMapper.MapInterfaces([adapter], NoRows, NoRows, null));

        Assert.Equal(OperStatus.Down, info.OperStatus);
        Assert.Equal(new IpFamilyState(false, 40, false), info.Ipv4);
        Assert.Equal(new IpFamilyState(false, 50, false), info.Ipv6);
    }

    [Fact]
    public void MapInterfaces_FamilyDisabled_IsNullEvenWhenARowExists()
    {
        var adapter = Adapter(luid: 7, v4: false, v6: true);
        var rows = new Dictionary<ulong, IpFamilyState> { [7] = new(true, 5, false) };

        var info = Assert.Single(SnapshotMapper.MapInterfaces([adapter], rows, rows, null));

        Assert.Null(info.Ipv4);
        Assert.Equal(new IpFamilyState(true, 5, false), info.Ipv6);
    }

    [Fact]
    public void MapInterfaces_TableRowWinsOverAdapterMetric_PerFamily()
    {
        var adapter = Adapter(luid: 9, v4Metric: 25, v6Metric: 35);
        var v4Rows = new Dictionary<ulong, IpFamilyState> { [9] = new(true, 1, true) };

        var info = Assert.Single(SnapshotMapper.MapInterfaces([adapter], v4Rows, NoRows, null));

        Assert.Equal(new IpFamilyState(true, 1, true), info.Ipv4);
        Assert.Equal(new IpFamilyState(false, 35, false), info.Ipv6);
    }

    [Fact]
    public void MapInterfaces_RowsAreKeyedByLuidNotIfIndex()
    {
        // Adapter LUID 100 has IfIndex 5; a row keyed 5 (an IfIndex) must NOT be picked up.
        var adapter = Adapter(luid: 100, ifIndex: 5, v4Metric: 77);
        var rows = new Dictionary<ulong, IpFamilyState> { [5] = new(true, 1, false) };

        var info = Assert.Single(SnapshotMapper.MapInterfaces([adapter], rows, NoRows, null));

        Assert.Equal(new IpFamilyState(false, 77, false), info.Ipv4);
    }

    [Fact]
    public void MapInterfaces_SameIfIndexOnTwoAdapters_BothKeptWithDistinctIdentity()
    {
        var a = Adapter(id: Guid.NewGuid(), luid: 1, ifIndex: 12);
        var b = Adapter(id: Guid.NewGuid(), luid: 2, ifIndex: 12);

        var mapped = SnapshotMapper.MapInterfaces([a, b], NoRows, NoRows, null);

        Assert.Equal(2, mapped.Count);
        Assert.Equal([a.Id, b.Id], mapped.Select(m => m.Id));
        Assert.Equal([1UL, 2UL], mapped.Select(m => m.Luid));
    }

    [Fact]
    public void MapInterfaces_ApipaAddress_IsPreservedUnchanged()
    {
        var apipa = new InterfaceAddress(IPAddress.Parse("169.254.12.34"), 16);
        var linkLocal = new InterfaceAddress(IPAddress.Parse("fe80::1"), 64);

        var info = Assert.Single(SnapshotMapper.MapInterfaces(
            [Adapter(addresses: [apipa, linkLocal])], NoRows, NoRows, null));

        Assert.Equal([apipa, linkLocal], info.Addresses);
        Assert.Empty(info.Gateways);
    }

    [Fact]
    public void MapInterfaces_CategoryLookupIsByGuid_AndMissingGuidIsNull()
    {
        var known = Adapter(id: Guid.NewGuid(), luid: 1);
        var unknown = Adapter(id: Guid.NewGuid(), luid: 2);
        var categories = new Dictionary<Guid, NetworkCategory> { [known.Id] = NetworkCategory.DomainAuthenticated };

        var mapped = SnapshotMapper.MapInterfaces([known, unknown], NoRows, NoRows, categories);

        Assert.Equal(NetworkCategory.DomainAuthenticated, mapped[0].Category);
        Assert.Null(mapped[1].Category);
    }

    [Fact]
    public void MapInterfaces_CategoriesUnavailable_AllNull()
    {
        var mapped = SnapshotMapper.MapInterfaces([Adapter(luid: 1), Adapter(luid: 2)], NoRows, NoRows, null);

        Assert.All(mapped, m => Assert.Null(m.Category));
    }

    [Fact]
    public void MapInterfaces_FilterLuids_MarksOnlyTheListedLuidNotAnIfIndex()
    {
        // LUID 20 is a filter; LUID 30 has IfIndex 20, which must not be confused with it.
        var filter = Adapter(luid: 20, ifIndex: 4, v4: false, v6: false);
        var parent = Adapter(luid: 30, ifIndex: 20);

        var mapped = SnapshotMapper.MapInterfaces([filter, parent], NoRows, NoRows, null, new HashSet<ulong> { 20 });

        Assert.Equal([true, false], mapped.Select(m => m.FilterInterface));
    }

    [Fact]
    public void MapInterfaces_FilterLuidsNotCaptured_NoInterfaceIsAFilter()
    {
        var mapped = SnapshotMapper.MapInterfaces([Adapter(luid: 1), Adapter(luid: 2)], NoRows, NoRows, null, null);

        Assert.All(mapped, m => Assert.False(m.FilterInterface));
    }

    [Fact]
    public void MapInterfaces_UnspecifiedGateways_AreDropped()
    {
        // A WireGuard full tunnel reports its on-link default route as gateway 0.0.0.0: that is "no gateway", not an address.
        var real = IPAddress.Parse("192.168.1.1");
        var adapter = Adapter(gateways: [IPAddress.Any, real, IPAddress.IPv6Any]);

        var info = Assert.Single(SnapshotMapper.MapInterfaces([adapter], NoRows, NoRows, null));

        Assert.Equal([real], info.Gateways);
    }

    [Fact]
    public void MapInterfaces_OnlyUnspecifiedGateway_LeavesNoGateway()
    {
        var info = Assert.Single(SnapshotMapper.MapInterfaces([Adapter(gateways: [IPAddress.Any])], NoRows, NoRows, null));

        Assert.Empty(info.Gateways);
    }

    [Fact]
    public void MapInterfaces_PreservesFieldsVerbatim()
    {
        var gateway = IPAddress.Parse("192.168.1.1");
        var dns = IPAddress.Parse("fec0:0:0:ffff::1");
        var adapter = Adapter(luid: 3, ifIndex: 9, gateways: [gateway], dns: [dns]);

        var info = Assert.Single(SnapshotMapper.MapInterfaces([adapter], NoRows, NoRows, null));

        Assert.Equal(adapter.Id, info.Id);
        Assert.Equal(3UL, info.Luid);
        Assert.Equal(9U, info.IfIndex);
        Assert.Equal([gateway], info.Gateways);
        Assert.Equal([dns], info.DnsServers);
    }

    [Fact]
    public void MapSearchSuffixes_DuplicatesAcrossAdaptersAndCase_KeepsFirstOccurrenceInOrder()
    {
        var a = Adapter(luid: 1, suffixes: ["Corp.Example.com", "lab.local"]);
        var b = Adapter(luid: 2, suffixes: ["CORP.EXAMPLE.COM", "other.net", "LAB.LOCAL"]);

        var suffixes = SnapshotMapper.MapSearchSuffixes([a, b]);

        Assert.Equal(["Corp.Example.com", "lab.local", "other.net"], suffixes);
    }

    [Fact]
    public void MapRoutes_NullNextHop_BecomesTheFamilyOnLinkAddress()
    {
        var (routes, nonCanonical) = SnapshotMapper.MapRoutes(
            [Route("10.0.0.0", 24), Route("fd00::", 64)]);

        Assert.False(nonCanonical);
        Assert.Equal(IPAddress.Any, routes[0].NextHop);
        Assert.Equal(IPAddress.IPv6Any, routes[1].NextHop);
    }

    [Fact]
    public void MapRoutes_HostBitsSet_IsMaskedAndFlaggedNonCanonical()
    {
        var (routes, nonCanonical) = SnapshotMapper.MapRoutes([Route("10.1.2.3", 24, "10.1.2.1")]);

        Assert.True(nonCanonical);
        var route = Assert.Single(routes);
        Assert.Equal("10.1.2.0/24", route.Destination.ToString());
    }

    [Fact]
    public void MapRoutes_PrefixZeroWithNonZeroAddress_IsMaskedToTheDefaultRouteAndFlagged()
    {
        var (routes, nonCanonical) = SnapshotMapper.MapRoutes([Route("10.1.2.3", 0, "10.1.2.1")]);

        Assert.True(nonCanonical);
        Assert.Equal("0.0.0.0/0", Assert.Single(routes).Destination.ToString());
    }

    [Theory]
    [InlineData("10.0.0.0", -1)]
    [InlineData("10.0.0.0", 33)]
    [InlineData("10.0.0.0", int.MaxValue)]
    [InlineData("10.0.0.0", int.MinValue)]
    [InlineData("fd00::", 129)]
    [InlineData("fd00::", -1)]
    [InlineData("::ffff:10.0.0.1", 120)]
    public void MapRoutes_ImpossiblePrefixOrMappedDestination_IsDroppedAndFlagged(string destination, int prefix)
    {
        var (routes, nonCanonical) = SnapshotMapper.MapRoutes([Route(destination, prefix)]);

        Assert.Empty(routes);
        Assert.True(nonCanonical);
    }

    [Fact]
    public void MapRoutes_NullDestination_IsDroppedAndFlaggedWithoutThrowing()
    {
        var (routes, nonCanonical) = SnapshotMapper.MapRoutes([Route(null, 24)]);

        Assert.Empty(routes);
        Assert.True(nonCanonical);
    }

    [Theory]
    [InlineData("0.0.0.0", 0)]
    [InlineData("255.255.255.255", 32)]
    [InlineData("127.0.0.1", 32)]
    [InlineData("169.254.0.0", 16)]
    [InlineData("::", 0)]
    [InlineData("::1", 128)]
    [InlineData("fe80::", 64)]
    public void MapRoutes_BoundaryPrefixes_AreKeptCanonical(string destination, int prefix)
    {
        var (routes, nonCanonical) = SnapshotMapper.MapRoutes([Route(destination, prefix)]);

        Assert.False(nonCanonical);
        var route = Assert.Single(routes);
        Assert.Equal(prefix, route.Destination.PrefixLength);
        Assert.Equal(IPAddress.Parse(destination), route.Destination.Network);
    }

    [Fact]
    public void MapRoutes_DuplicatePrefixesOnDifferentInterfaces_AreAllKeptInOrder()
    {
        var (routes, nonCanonical) = SnapshotMapper.MapRoutes(
        [
            Route("0.0.0.0", 0, "192.168.1.1", luid: 1, metric: 25),
            Route("0.0.0.0", 0, "10.8.0.1", luid: 2, metric: 1),
            Route("0.0.0.0", 0, "192.168.1.1", luid: 1, metric: 25),
        ]);

        Assert.False(nonCanonical);
        Assert.Equal(3, routes.Count);
        Assert.Equal([1UL, 2UL, 1UL], routes.Select(r => r.InterfaceLuid));
        Assert.Equal([25U, 1U, 25U], routes.Select(r => r.Metric));
    }

    [Fact]
    public void MapRoutes_OneBadRowAmongGoodOnes_KeepsTheGoodOnesAndFlags()
    {
        var (routes, nonCanonical) = SnapshotMapper.MapRoutes(
            [Route("10.0.0.0", 8), Route("10.0.0.0", 99), Route("172.16.0.0", 12)]);

        Assert.True(nonCanonical);
        Assert.Equal(["10.0.0.0/8", "172.16.0.0/12"], routes.Select(r => r.Destination.ToString()));
    }

    [Fact]
    public void MapRoutes_ScalarFields_AreCopiedVerbatim()
    {
        var record = new RouteRecord(42, IPAddress.Parse("10.0.0.0"), 8, IPAddress.Parse("10.0.0.1"), 7, 3, 4, 99, true, true, true);

        var route = Assert.Single(SnapshotMapper.MapRoutes([record]).Routes);

        Assert.Equal(42UL, route.InterfaceLuid);
        Assert.Equal(7U, route.Metric);
        Assert.Equal(3U, route.Protocol);
        Assert.Equal(4U, route.Origin);
        Assert.Equal(99U, route.AgeSeconds);
        Assert.True(route.Loopback && route.Immortal && route.Publish);
        Assert.Equal(IPAddress.Parse("10.0.0.1"), route.NextHop);
    }

    [Fact]
    public void MapRoutes_Ipv6Destination_NeverMatchesTheIpv4WithTheSameBytes()
    {
        var (routes, _) = SnapshotMapper.MapRoutes([Route("10.0.0.0", 8), Route("::a00:0", 104)]);

        Assert.Equal(2, routes.Count);
        Assert.True(routes[0].Destination.IsIpv4);
        Assert.False(routes[1].Destination.IsIpv4);
        Assert.NotEqual(routes[0].Destination, routes[1].Destination);
    }

    [Fact]
    public void SnapshotDiffer_OnlyIfIndexChanged_ReportsNoChange()
    {
        // The interface identity is the GUID: renumbering IfIndex (and the IPv6 scope id derived from it) is not a change.
        var id = Guid.NewGuid();
        var before = SnapshotOf(Adapter(id: id, luid: 1, ifIndex: 5, addresses: [new(IPAddress.Parse("10.0.0.2"), 24)]));
        var after = SnapshotOf(Adapter(id: id, luid: 1, ifIndex: 17, addresses: [new(IPAddress.Parse("10.0.0.2"), 24)]));

        var diff = SnapshotDiffer.Compare(before, after);

        Assert.Empty(diff.Changes);
    }

    [Fact]
    public void SnapshotDiffer_SameIfIndexDifferentGuid_IsAnInterfaceChange()
    {
        var before = SnapshotOf(Adapter(id: Guid.NewGuid(), luid: 1, ifIndex: 5));
        var after = SnapshotOf(Adapter(id: Guid.NewGuid(), luid: 1, ifIndex: 5));

        var diff = SnapshotDiffer.Compare(before, after);

        Assert.Contains(diff.Changes, c => c.Area == DiffArea.Interface && c.Kind == ChangeKind.Added);
        Assert.Contains(diff.Changes, c => c.Area == DiffArea.Interface && c.Kind == ChangeKind.Removed);
    }
}
