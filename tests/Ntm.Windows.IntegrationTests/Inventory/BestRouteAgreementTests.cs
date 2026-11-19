using System.Net;
using Ntm.Core.Inventory;
using Ntm.Core.Routing;
using Ntm.Windows.Inventory;

namespace Ntm.Windows.IntegrationTests.Inventory;

// FR-04: the Core RouteSelector (computed) must agree with GetBestRoute2 (native truth) on the live route table.
[Trait("Category", "Integration")]
public class BestRouteAgreementTests
{
    [Fact]
    public void Query_Loopback_FindsRoute()
    {
        var result = new NativeBestRouteQuery().Query(IPAddress.Loopback);

        Assert.True(result.Found, $"GetBestRoute2 failed with {result.NativeCode}");
        Assert.NotEqual(0UL, result.InterfaceLuid);
        Assert.Equal(0, result.NativeCode);
    }

    [Fact]
    public void Query_NullDestination_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => new NativeBestRouteQuery().Query(null!));
    }

    [Fact]
    public async Task Select_LiveDestinations_AgreesWithGetBestRoute2()
    {
        var snapshot = await new IpHelperNetworkInventory(TimeProvider.System).CaptureAsync(
            CaptureOptions.RoutesAndInterfacesOnly(ExecutionContextKind.User), TestContext.Current.CancellationToken);
        var query = new NativeBestRouteQuery();

        var compared = 0;
        var disagreements = new List<string>();
        foreach (var destination in Destinations(snapshot))
        {
            var selection = RouteSelector.Select(snapshot, destination);
            if (selection.Outcome == RouteSelectionOutcome.Ambiguous)
            {
                continue;
            }

            var native = query.Query(destination);
            compared++;
            if (!native.Found)
            {
                if (selection.Outcome != RouteSelectionOutcome.NoRoute)
                {
                    disagreements.Add($"{destination}: native failed ({native.NativeCode}) but Core selected LUID {selection.Interface!.Luid}");
                }

                continue;
            }

            if (selection.Outcome != RouteSelectionOutcome.Selected)
            {
                disagreements.Add($"{destination}: native LUID {native.InterfaceLuid} but Core found no route");
            }
            else if (selection.Interface!.Luid != native.InterfaceLuid || !selection.Route!.NextHop.Equals(native.NextHop))
            {
                disagreements.Add(
                    $"{destination}: Core LUID {selection.Interface!.Luid} next hop {selection.Route!.NextHop}, native LUID {native.InterfaceLuid} next hop {native.NextHop}");
            }
        }

        if (compared == 0)
        {
            Assert.Skip("Every live destination was ambiguous.");
        }

        Assert.True(disagreements.Count == 0, string.Join(Environment.NewLine, disagreements));
    }

    // 127.0.0.1, each IPv4 default route gateway, the first host of each on-link unicast IPv4 prefix, and 1.1.1.1 when a default
    // route exists. Multicast and broadcast prefixes are skipped: the agent never routes them and GetBestRoute2 reports no interface.
    private static HashSet<IPAddress> Destinations(NetworkSnapshot snapshot)
    {
        var seen = new HashSet<IPAddress> { IPAddress.Loopback };
        var hasDefault = false;
        foreach (var route in snapshot.Routes.Where(r => r.Destination.IsIpv4))
        {
            if (route.Destination.IsDefault)
            {
                hasDefault = true;
                if (!route.NextHop.Equals(IPAddress.Any))
                {
                    seen.Add(route.NextHop);
                }
            }
            else if (route.NextHop.Equals(IPAddress.Any) && route.Destination.PrefixLength is > 0 and < 31
                && route.Destination.Network.GetAddressBytes()[0] < 224
                && FirstHost(route.Destination.Network) is { } host)
            {
                seen.Add(host);
            }
        }

        if (hasDefault)
        {
            seen.Add(IPAddress.Parse("1.1.1.1"));
        }

        return seen;
    }

    private static IPAddress? FirstHost(IPAddress network)
    {
        var bytes = network.GetAddressBytes();
        bytes[3]++;
        return bytes[3] == 0 ? null : new IPAddress(bytes);
    }
}
