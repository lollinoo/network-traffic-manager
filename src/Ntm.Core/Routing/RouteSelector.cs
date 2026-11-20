using System.Net;
using Ntm.Core.Inventory;

namespace Ntm.Core.Routing;

public enum RouteSelectionOutcome { Selected, Ambiguous, NoRoute }

// Selected: Route and Interface are the winner, Tied is empty. Ambiguous: Route and Interface are null (no guessing), Tied holds
// every route at the best prefix and metric. NoRoute: all null, EffectiveMetric 0.
public sealed record RouteSelection(
    RouteSelectionOutcome Outcome, RouteEntry? Route, NetworkInterfaceInfo? Interface,
    long EffectiveMetric, IReadOnlyList<RouteEntry> Tied);

// FR-04: longest prefix first, then lowest effective metric (route metric + interface metric of the route's family).
public static class RouteSelector
{
    public static RouteSelection Select(NetworkSnapshot snapshot, IPAddress destination)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        ArgumentNullException.ThrowIfNull(destination);

        // A prefix contains the destination only within one family. Multicast and broadcast prefixes never contain a unicast
        // destination, so they need no separate exclusion.
        var candidates = new List<(RouteEntry Route, NetworkInterfaceInfo Interface, long Metric)>();
        foreach (var route in snapshot.Routes)
        {
            if (!route.Destination.Contains(destination))
            {
                continue;
            }

            var state = UsableFamilyState(snapshot, route, out var iface);
            if (state is null || (route.Destination.IsDefault && state.DisableDefaultRoutes))
            {
                continue;
            }

            candidates.Add((route, iface!, (long)route.Metric + state.Metric));
        }

        if (candidates.Count == 0)
        {
            return new RouteSelection(RouteSelectionOutcome.NoRoute, null, null, 0, []);
        }

        var longest = candidates.Max(c => c.Route.Destination.PrefixLength);
        var atLongest = candidates.Where(c => c.Route.Destination.PrefixLength == longest).ToList();
        var lowest = atLongest.Min(c => c.Metric);
        var best = atLongest.Where(c => c.Metric == lowest).ToList();

        return best.Count == 1
            ? new RouteSelection(RouteSelectionOutcome.Selected, best[0].Route, best[0].Interface, lowest, [])
            : new RouteSelection(RouteSelectionOutcome.Ambiguous, null, null, lowest, [.. best.Select(c => c.Route)]);
    }

    // Route metric + interface metric of the route's family; null when the interface is unusable (missing, not Up, family off
    // or not connected).
    public static long? EffectiveMetric(NetworkSnapshot snapshot, RouteEntry route)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        ArgumentNullException.ThrowIfNull(route);

        var state = UsableFamilyState(snapshot, route, out _);
        return state is null ? null : (long)route.Metric + state.Metric;
    }

    private static IpFamilyState? UsableFamilyState(NetworkSnapshot snapshot, RouteEntry route, out NetworkInterfaceInfo? iface)
    {
        iface = snapshot.InterfaceByLuid(route.InterfaceLuid);
        if (iface is not { OperStatus: OperStatus.Up })
        {
            return null;
        }

        var state = route.Destination.IsIpv4 ? iface.Ipv4 : iface.Ipv6;
        return state is { Connected: true } ? state : null;
    }
}
