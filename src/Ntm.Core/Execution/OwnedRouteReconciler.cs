using System.Net;
using System.Net.Sockets;
using Ntm.Core.Inventory;
using Ntm.Core.Net;

namespace Ntm.Core.Execution;

// Pure classification of agent-owned routes against a live snapshot (T05, T08, T09).
public static class OwnedRouteReconciler
{
    // Slack for the route age the OS reports against the time elapsed since the apply.
    public static readonly TimeSpan AgeTolerance = TimeSpan.FromSeconds(5);

    // One finding per owned route, in input order.
    public static IReadOnlyList<ReconcileFinding> Classify(IReadOnlyList<OwnedRoute> owned, NetworkSnapshot live, DateTimeOffset bootUtc)
    {
        ArgumentNullException.ThrowIfNull(owned);
        ArgumentNullException.ThrowIfNull(live);
        return [.. owned.Select(route => new ReconcileFinding(route, ClassifyOne(route, live, bootUtc)))];
    }

    private static OwnedRouteStatus ClassifyOne(OwnedRoute route, NetworkSnapshot live, DateTimeOffset bootUtc)
    {
        // The interface GUID is the identity; the LUID is re-resolved from it (a LUID can be reused by another adapter).
        var iface = live.InterfaceById(route.Key.InterfaceId);
        var current = iface is null ? null : live.Routes.FirstOrDefault(r =>
            r.InterfaceLuid == iface.Luid && r.Destination == route.Key.Destination && r.NextHop.Equals(route.Key.NextHop));

        // ActiveStore routes do not survive a reboot, but only an ABSENT route can be called gone after one: BootUtc comes from the
        // wall clock, and after a backward clock step it can lie past the apply while the route is still ours to delete.
        if (current is null && route.AppliedUtc < bootUtc)
        {
            return OwnedRouteStatus.GoneAfterReboot;
        }

        if (iface is null || iface.OperStatus != OperStatus.Up || !CoversNextHop(iface, route.Key.NextHop))
        {
            return OwnedRouteStatus.RemovedWithInterface;
        }

        if (current is null)
        {
            return OwnedRouteStatus.RemovedExternal;
        }

        // A route younger than the time since our apply was deleted and recreated by someone else.
        var expectedAge = (live.CapturedUtc - route.AppliedUtc - AgeTolerance).TotalSeconds;
        return current.AgeSeconds < expectedAge || current.Metric != route.Metric
            ? OwnedRouteStatus.ReplacedOrModified
            : OwnedRouteStatus.Present;
    }

    // An on-link route (next hop 0.0.0.0) has no gateway to cover.
    private static bool CoversNextHop(NetworkInterfaceInfo iface, IPAddress nextHop) =>
        nextHop.Equals(IPAddress.Any)
        || iface.Addresses.Any(a => a.Address.AddressFamily == AddressFamily.InterNetwork
            && Cidr.FromAddress(a.Address, a.PrefixLength).Contains(nextHop));
}
