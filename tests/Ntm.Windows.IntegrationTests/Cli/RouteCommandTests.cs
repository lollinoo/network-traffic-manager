using System.Net;
using System.Text.Json;
using Ntm.Cli;
using Ntm.Cli.Commands;
using Ntm.Core.Inventory;
using Ntm.Core.Net;
using Ntm.Core.Ports;
using Ntm.Windows.Inventory;

namespace Ntm.Windows.IntegrationTests.Cli;

public sealed class RouteCommandTests
{
    private const ulong EthernetLuid = 1;
    private const ulong TunnelLuid = 2;
    private static readonly Guid EthernetId = new("00000001-0000-0000-0000-000000000000");
    private static readonly IPAddress Gateway = IPAddress.Parse("10.0.0.1");

    [Fact]
    public async Task RunAsync_SelectedAndNativeAgree_PrintsReportAndReturnsOk()
    {
        var fixture = new Fixture(Snapshot(), new BestRouteResult(true, EthernetLuid, Gateway, IPAddress.Parse("10.0.0.5"), 0));

        var exit = await fixture.RunAsync("1.1.1.1");

        Assert.Equal(ExitCodes.Ok, exit);
        Assert.Equal(string.Empty, fixture.Stderr.ToString());
        using var json = JsonDocument.Parse(fixture.Stdout.ToString());
        var root = json.RootElement;
        Assert.Equal("1.1.1.1", root.GetProperty("destination").GetString());
        Assert.True(root.GetProperty("found").GetBoolean());
        Assert.Equal("Ethernet", root.GetProperty("interfaceName").GetString());
        Assert.Equal(EthernetId, root.GetProperty("interfaceId").GetGuid());
        Assert.Equal("10.0.0.1", root.GetProperty("nextHop").GetString());
        Assert.Equal("0.0.0.0/0", root.GetProperty("prefix").GetString());
        Assert.Equal(25, root.GetProperty("effectiveMetric").GetInt64());
        Assert.Equal(EthernetLuid, root.GetProperty("nativeInterfaceLuid").GetUInt64());
        Assert.Equal("10.0.0.1", root.GetProperty("nativeNextHop").GetString());
        Assert.True(root.GetProperty("agreement").GetBoolean());
        Assert.Equal("Selected", root.GetProperty("selection").GetString());
    }

    [Fact]
    public async Task RunAsync_Request_CapturesUserContextRoutesAndInterfacesOnly()
    {
        var fixture = new Fixture(Snapshot(), new BestRouteResult(true, EthernetLuid, Gateway, null, 0));

        await fixture.RunAsync("1.1.1.1");

        var options = Assert.Single(fixture.Inventory.Requests);
        Assert.Equal(CaptureOptions.RoutesAndInterfacesOnly(ExecutionContextKind.User), options);
        Assert.Equal([IPAddress.Parse("1.1.1.1")], fixture.Query.Destinations);
    }

    [Fact]
    public async Task RunAsync_OnLinkRouteAndNativeZeroNextHop_Agree()
    {
        var snapshot = Snapshot() with
        {
            Routes = [new RouteEntry(Cidr.Parse("10.0.0.0/24"), IPAddress.Any, EthernetLuid, 256, 3, 0, 0, false, false, true)],
        };
        var fixture = new Fixture(snapshot, new BestRouteResult(true, EthernetLuid, IPAddress.Any, null, 0));

        var exit = await fixture.RunAsync("10.0.0.9");

        Assert.Equal(ExitCodes.Ok, exit);
        using var json = JsonDocument.Parse(fixture.Stdout.ToString());
        Assert.True(json.RootElement.GetProperty("agreement").GetBoolean());
    }

    [Fact]
    public async Task RunAsync_NativeNotFound_ReturnsNegativeWithReport()
    {
        var fixture = new Fixture(Snapshot(), new BestRouteResult(false, 0, null, null, 1231));

        var exit = await fixture.RunAsync("1.1.1.1");

        Assert.Equal(ExitCodes.Negative, exit);
        using var json = JsonDocument.Parse(fixture.Stdout.ToString());
        Assert.False(json.RootElement.GetProperty("found").GetBoolean());
        Assert.False(json.RootElement.GetProperty("agreement").GetBoolean());
        Assert.Equal(JsonValueKind.Null, json.RootElement.GetProperty("nativeInterfaceLuid").ValueKind);
    }

    [Fact]
    public async Task RunAsync_NativeDisagreesOnInterface_ReturnsOkWithAgreementFalse()
    {
        var fixture = new Fixture(Snapshot(), new BestRouteResult(true, TunnelLuid, Gateway, null, 0));

        var exit = await fixture.RunAsync("1.1.1.1");

        Assert.Equal(ExitCodes.Ok, exit);
        using var json = JsonDocument.Parse(fixture.Stdout.ToString());
        Assert.False(json.RootElement.GetProperty("agreement").GetBoolean());
        Assert.Equal(TunnelLuid, json.RootElement.GetProperty("nativeInterfaceLuid").GetUInt64());
        Assert.Equal("Ethernet", json.RootElement.GetProperty("interfaceName").GetString());
    }

    [Fact]
    public async Task RunAsync_NativeDisagreesOnNextHop_ReturnsOkWithAgreementFalse()
    {
        var fixture = new Fixture(Snapshot(), new BestRouteResult(true, EthernetLuid, IPAddress.Parse("10.0.0.254"), null, 0));

        var exit = await fixture.RunAsync("1.1.1.1");

        Assert.Equal(ExitCodes.Ok, exit);
        using var json = JsonDocument.Parse(fixture.Stdout.ToString());
        Assert.False(json.RootElement.GetProperty("agreement").GetBoolean());
    }

    [Fact]
    public async Task RunAsync_CoreHasNoRoute_ReturnsOkWithAgreementFalseAndNoComputedFields()
    {
        var fixture = new Fixture(Snapshot() with { Routes = [] }, new BestRouteResult(true, EthernetLuid, Gateway, null, 0));

        var exit = await fixture.RunAsync("1.1.1.1");

        Assert.Equal(ExitCodes.Ok, exit);
        using var json = JsonDocument.Parse(fixture.Stdout.ToString());
        var root = json.RootElement;
        Assert.False(root.GetProperty("agreement").GetBoolean());
        Assert.Equal("NoRoute", root.GetProperty("selection").GetString());
        Assert.Equal(JsonValueKind.Null, root.GetProperty("interfaceName").ValueKind);
        Assert.Equal(JsonValueKind.Null, root.GetProperty("prefix").ValueKind);
        Assert.Equal(JsonValueKind.Null, root.GetProperty("effectiveMetric").ValueKind);
    }

    [Theory]
    [InlineData("not-an-ip")]
    [InlineData("")]
    [InlineData("1")]
    [InlineData("1.1")]
    [InlineData("999.1.1.1")]
    [InlineData("1.1.1.1/32")]
    public async Task RunAsync_NotAnIpAddress_ReturnsUsageErrorWithoutQuerying(string text)
    {
        var fixture = new Fixture(Snapshot(), new BestRouteResult(true, EthernetLuid, Gateway, null, 0));

        var exit = await fixture.RunAsync(text);

        Assert.Equal(ExitCodes.Usage, exit);
        Assert.Equal(string.Empty, fixture.Stdout.ToString());
        using var error = JsonDocument.Parse(fixture.Stderr.ToString());
        Assert.False(error.RootElement.GetProperty("ok").GetBoolean());
        Assert.Equal(CliArgs.UsageErrorCode, error.RootElement.GetProperty("code").GetString());
        Assert.Empty(fixture.Inventory.Requests);
        Assert.Empty(fixture.Query.Destinations);
    }

    [Fact]
    public async Task RunAsync_NativeRejectsDestination_ReturnsUsageError()
    {
        var fixture = new Fixture(Snapshot(), null);

        var exit = await fixture.RunAsync("1.1.1.1");

        Assert.Equal(ExitCodes.Usage, exit);
        Assert.Equal(string.Empty, fixture.Stdout.ToString());
        using var error = JsonDocument.Parse(fixture.Stderr.ToString());
        Assert.Equal(CliArgs.UsageErrorCode, error.RootElement.GetProperty("code").GetString());
    }

    [Fact]
    public async Task RunAsync_Ipv6Destination_ReportsComputedAndNativeRoute()
    {
        var gateway6 = IPAddress.Parse("fe80::1");
        var iface = Snapshot().Interfaces[0] with { Ipv6 = new IpFamilyState(true, 10, false) };
        var snapshot = Snapshot() with
        {
            Interfaces = [iface],
            Routes = [new RouteEntry(Cidr.Parse("::/0"), gateway6, EthernetLuid, 0, 3, 0, 0, false, false, true)],
        };
        var fixture = new Fixture(snapshot, new BestRouteResult(true, EthernetLuid, gateway6, null, 0));

        var exit = await fixture.RunAsync("2606:4700:4700::1111");

        Assert.Equal(ExitCodes.Ok, exit);
        using var json = JsonDocument.Parse(fixture.Stdout.ToString());
        Assert.Equal("::/0", json.RootElement.GetProperty("prefix").GetString());
        Assert.Equal(10, json.RootElement.GetProperty("effectiveMetric").GetInt64());
        Assert.True(json.RootElement.GetProperty("agreement").GetBoolean());
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task RunAsync_LiveWindowsRouteTable_ReportsRouteFor1111()
    {
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        var command = new RouteCommand(new IpHelperNetworkInventory(TimeProvider.System), new NativeBestRouteQuery(), stdout, stderr);

        var exit = await command.RunAsync("1.1.1.1", TestContext.Current.CancellationToken);

        if (exit == ExitCodes.Negative)
        {
            Assert.Skip("This machine has no route to 1.1.1.1 (no default route).");
        }

        Assert.Equal(ExitCodes.Ok, exit);
        using var json = JsonDocument.Parse(stdout.ToString());
        var root = json.RootElement;
        Assert.True(root.GetProperty("found").GetBoolean());
        Assert.NotEqual(0UL, root.GetProperty("nativeInterfaceLuid").GetUInt64());
        Assert.False(string.IsNullOrEmpty(root.GetProperty("nativeNextHop").GetString()));
    }

    private static NetworkSnapshot Snapshot() => new(
        NetworkSnapshot.CurrentSchemaVersion, new DateTimeOffset(2026, 1, 15, 8, 0, 0, TimeSpan.Zero), ExecutionContextKind.User, true, [],
        [
            new NetworkInterfaceInfo(
                EthernetId, EthernetLuid, 11, "Ethernet", "Test adapter", 6, 0, OperStatus.Up,
                new IpFamilyState(true, 25, false), null, [], [], [], string.Empty, null),
        ],
        [new RouteEntry(Cidr.Parse("0.0.0.0/0"), Gateway, EthernetLuid, 0, 3, 0, 0, false, false, true)],
        [], null, null, null);

    private sealed class Fixture(NetworkSnapshot snapshot, BestRouteResult? native)
    {
        public ScriptedInventory Inventory { get; } = new(snapshot);

        public ScriptedQuery Query { get; } = new(native);

        public StringWriter Stdout { get; } = new();

        public StringWriter Stderr { get; } = new();

        public Task<int> RunAsync(string destination) =>
            new RouteCommand(Inventory, Query, Stdout, Stderr).RunAsync(destination, TestContext.Current.CancellationToken);
    }

    private sealed class ScriptedInventory(NetworkSnapshot snapshot) : INetworkInventory
    {
        public List<CaptureOptions> Requests { get; } = [];

        public Task<NetworkSnapshot> CaptureAsync(CaptureOptions options, CancellationToken ct)
        {
            Requests.Add(options);
            return Task.FromResult(snapshot);
        }
    }

    // A null result stands for the native API rejecting the destination (ERROR_INVALID_PARAMETER, ArgumentException).
    private sealed class ScriptedQuery(BestRouteResult? result) : IBestRouteQuery
    {
        public List<IPAddress> Destinations { get; } = [];

        public BestRouteResult Query(IPAddress destination)
        {
            Destinations.Add(destination);
            return result ?? throw new ArgumentException("rejected", nameof(destination));
        }
    }
}
