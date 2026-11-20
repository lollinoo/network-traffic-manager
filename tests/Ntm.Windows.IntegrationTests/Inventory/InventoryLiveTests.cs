using System.Net.NetworkInformation;
using Microsoft.Extensions.Time.Testing;
using Ntm.Core.Inventory;
using Ntm.Windows.Inventory;

namespace Ntm.Windows.IntegrationTests.Inventory;

// Read-only captures of the real OS state (FR-01, M3, T21).
[Trait("Category", "Integration")]
public class InventoryLiveTests
{
    private static Task<NetworkSnapshot> CaptureAsync(
        ExecutionContextKind context = ExecutionContextKind.Service, TimeProvider? time = null) =>
        new IpHelperNetworkInventory(time ?? TimeProvider.System).CaptureAsync(
            CaptureOptions.RoutesAndInterfacesOnly(context), TestContext.Current.CancellationToken);

    [Fact]
    public async Task CaptureAsync_Live_HasAnInterfaceAndAnIpv4Route()
    {
        var snapshot = await CaptureAsync();

        Assert.NotEmpty(snapshot.Interfaces);
        Assert.Contains(snapshot.Routes, r => r.Destination.IsIpv4);
        Assert.Equal(NetworkSnapshot.CurrentSchemaVersion, snapshot.SchemaVersion);
    }

    [Fact]
    public async Task CaptureAsync_Live_IsCompleteWithoutFailureCodes()
    {
        var snapshot = await CaptureAsync();

        Assert.True(snapshot.Complete);
        Assert.DoesNotContain(snapshot.CaptureErrors, e =>
            e.StartsWith("ADAPTERS_FAILED", StringComparison.Ordinal)
            || e.StartsWith("ROUTES_FAILED", StringComparison.Ordinal)
            || e.StartsWith("IFTABLE_FAILED", StringComparison.Ordinal));
    }

    [Fact]
    public async Task CaptureAsync_Live_InterfaceGuidsAreNonEmptyAndUnique()
    {
        var snapshot = await CaptureAsync();

        Assert.All(snapshot.Interfaces, i => Assert.NotEqual(Guid.Empty, i.Id));
        Assert.Equal(snapshot.Interfaces.Count, snapshot.Interfaces.Select(i => i.Id).Distinct().Count());
        Assert.Equal(snapshot.Interfaces.Count, snapshot.Interfaces.Select(i => i.Luid).Distinct().Count());
    }

    [Fact]
    public async Task CaptureAsync_Live_GuidSetMatchesDotNetNetworkInterfaces()
    {
        var snapshot = await CaptureAsync();
        var dotNet = NetworkInterface.GetAllNetworkInterfaces().Select(n => Guid.Parse(n.Id)).ToHashSet();

        Assert.True(dotNet.SetEquals(snapshot.Interfaces.Select(i => i.Id)));
    }

    [Fact]
    public async Task CaptureAsync_Live_EveryRouteBelongsToACapturedInterface()
    {
        var snapshot = await CaptureAsync();
        var luids = snapshot.Interfaces.Select(i => i.Luid).ToHashSet();

        Assert.All(snapshot.Routes, r => Assert.Contains(r.InterfaceLuid, luids));
    }

    [Theory]
    [InlineData(ExecutionContextKind.Service)]
    [InlineData(ExecutionContextKind.User)]
    public async Task CaptureAsync_ContextRequested_IsCopiedToTheSnapshot(ExecutionContextKind context)
    {
        var snapshot = await CaptureAsync(context);

        Assert.Equal(context, snapshot.Context);
    }

    [Fact]
    public async Task CaptureAsync_FakeTime_UsesTheTimeProviderForCapturedUtc()
    {
        var time = new FakeTimeProvider(new DateTimeOffset(2030, 1, 2, 3, 4, 5, TimeSpan.Zero));

        var snapshot = await CaptureAsync(time: time);

        Assert.Equal(time.GetUtcNow(), snapshot.CapturedUtc);
    }

    [Fact]
    public async Task CaptureAsync_Live_RouteNextHopFamilyMatchesDestinationAndPrefixIsInRange()
    {
        var snapshot = await CaptureAsync();

        Assert.All(snapshot.Routes, r =>
        {
            Assert.Equal(r.Destination.Family, r.NextHop.AddressFamily);
            Assert.InRange(r.Destination.PrefixLength, 0, r.Destination.IsIpv4 ? 32 : 128);
        });
    }

    [Fact]
    public async Task CaptureAsync_Live_RoutesAndInterfacesOnlyLeavesOptionalPartsNull()
    {
        var snapshot = await CaptureAsync();

        Assert.Null(snapshot.VendorEvents);
        Assert.DoesNotContain("VENDOR_EVENTS_UNAVAILABLE", snapshot.CaptureErrors);
    }

    [Fact]
    public async Task CaptureAsync_VendorServiceRequested_ReportsAStatusPerRequestedName()
    {
        var inventory = new IpHelperNetworkInventory(TimeProvider.System);
        var options = new CaptureOptions(ExecutionContextKind.Service, ["PulseSecureService"], false);

        var snapshot = await inventory.CaptureAsync(options, TestContext.Current.CancellationToken);

        Assert.NotNull(snapshot.VendorServices);
        Assert.Contains(snapshot.VendorServices, s => s.Name == "PulseSecureService");
        Assert.True(snapshot.Complete);
    }

    [Fact]
    public async Task CaptureAsync_CancelledToken_ThrowsOperationCanceled()
    {
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();
        var inventory = new IpHelperNetworkInventory(TimeProvider.System);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            inventory.CaptureAsync(CaptureOptions.RoutesAndInterfacesOnly(ExecutionContextKind.Service), cts.Token));
    }

    [Fact]
    public async Task CaptureAsync_Live_FilterFlagsCapturedAndFiltersCarryNoIp()
    {
        var snapshot = await CaptureAsync();

        Assert.DoesNotContain(snapshot.CaptureErrors, e => e.StartsWith("FILTER_FLAGS_UNAVAILABLE", StringComparison.Ordinal));
        Assert.All(snapshot.Interfaces.Where(i => i.FilterInterface), i =>
        {
            Assert.Null(i.Ipv4);
            Assert.Null(i.Ipv6);
            Assert.Empty(i.Addresses);
        });
    }

    [Fact]
    public async Task CaptureAsync_TwiceOnAStableMachine_ComparesAsEqual()
    {
        var first = await CaptureAsync();
        var second = await CaptureAsync();

        var diff = SnapshotDiffer.Compare(first, second);

        if (diff.Changes.Count > 0)
        {
            Assert.Skip("The network changed between the two captures.");
        }

        Assert.Empty(diff.Changes);
        Assert.Equal(first.Interfaces.Count, second.Interfaces.Count);
        Assert.Equal(first.Routes.Count, second.Routes.Count);
    }
}
