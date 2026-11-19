using System.Net;
using System.Net.Sockets;
using Ntm.Core.Inventory;
using Ntm.Core.Ports;
using Ntm.Core.Routing;

namespace Ntm.Cli.Commands;

// ntm route <ip>: the route Core computes (RouteSelector) next to the one Windows picks (GetBestRoute2), FR-04. A disagreement is
// reported in the agreement field, not as a failure. Exit 0 iff the native lookup found a route.
internal sealed class RouteCommand(INetworkInventory inventory, IBestRouteQuery bestRoute, TextWriter stdout, TextWriter stderr)
{
    public async Task<int> RunAsync(string destinationText, CancellationToken ct)
    {
        if (!TryParseDestination(destinationText, out var destination))
        {
            return CliOutput.WriteError(
                stderr, CliArgs.UsageErrorCode, "route expects an IPv4 or IPv6 address, for example 1.1.1.1.", ExitCodes.Usage);
        }

        var snapshot = await inventory
            .CaptureAsync(CaptureOptions.RoutesAndInterfacesOnly(ExecutionContextKind.User), ct)
            .ConfigureAwait(false);
        var selection = RouteSelector.Select(snapshot, destination);

        BestRouteResult native;
        try
        {
            native = bestRoute.Query(destination);
        }
        catch (ArgumentException)
        {
            // GetBestRoute2 answered ERROR_INVALID_PARAMETER: the address cannot be a destination.
            return CliOutput.WriteError(stderr, CliArgs.UsageErrorCode, "Windows rejected the destination address.", ExitCodes.Usage);
        }

        var iface = selection.Interface;
        var agreement = native.Found && selection is { Route: { } route, Interface: { } selected }
            && selected.Luid == native.InterfaceLuid && SameNextHop(route.NextHop, native.NextHop);

        var report = new RouteReport(
            destination, native.Found, iface?.FriendlyName, iface?.Id, selection.Route?.NextHop, selection.Route?.Destination,
            selection.Outcome == RouteSelectionOutcome.Selected ? selection.EffectiveMetric : null,
            native.Found ? native.InterfaceLuid : null, native.Found ? native.NextHop : null, agreement, selection.Outcome);
        CliOutput.WriteJson(stdout, report, CliJsonContext.Default.RouteReport);

        return native.Found ? ExitCodes.Ok : ExitCodes.Negative;
    }

    // IPAddress.TryParse also takes "1" and "1.1" as short IPv4 forms; the CLI wants a full address.
    private static bool TryParseDestination(string text, out IPAddress destination)
    {
        if (IPAddress.TryParse(text, out var parsed)
            && (parsed.AddressFamily == AddressFamily.InterNetworkV6 || text.Count(c => c == '.') == 3))
        {
            destination = parsed;
            return true;
        }

        destination = IPAddress.None;
        return false;
    }

    // On-link is an all-zero (or absent) next hop on both sides.
    private static bool SameNextHop(IPAddress coreNextHop, IPAddress? nativeNextHop) =>
        IsOnLink(coreNextHop) ? IsOnLink(nativeNextHop) : coreNextHop.Equals(nativeNextHop);

    private static bool IsOnLink(IPAddress? nextHop) =>
        nextHop is null || nextHop.Equals(IPAddress.Any) || nextHop.Equals(IPAddress.IPv6Any);
}
