using System.Net;
using System.Net.Sockets;
using Ntm.Core.Inventory;
using Ntm.Core.Net;
using Ntm.Core.Ports;
using Ntm.Core.Routing;

namespace Ntm.Core.Vpn;

// FR-02 (SPEC 7.2): evidence-based Ivanti VPN assessment. Pure: no clock, no I/O. Every fact is a set or an aggregate over the
// snapshot, so the order of its interfaces, routes and events never changes the result. Unknown is always Low and Connected is
// never Low. Hysteresis (two equal assessments) belongs to the service.
public sealed class VpnAssessor(VpnIdentity identity) : IVpnDetector
{
    // IfType 131 = IF_TYPE_TUNNEL.
    private const uint TunnelIfType = 131;

    private static readonly IPAddress HighHalf = IPAddress.Parse("128.0.0.0");

    public VpnAssessment Assess(NetworkSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);

        // 1. Nothing can be said without a complete snapshot and an IT-defined identity.
        if (!snapshot.Complete)
        {
            return VpnAssessment.Unknown(VpnEvidence.SnapshotIncomplete);
        }

        if (!identity.IsConfigured)
        {
            return snapshot.Interfaces.Any(i => i.OperStatus == OperStatus.Up && IsTunnelLike(i))
                ? VpnAssessment.Unknown(VpnEvidence.PolicyNoVpnIdentity, VpnEvidence.HintTunnelLikeAdapter)
                : VpnAssessment.Unknown(VpnEvidence.PolicyNoVpnIdentity);
        }

        // 2. Candidates: strong = approved adapter id, weak = exact (case-insensitive) expected description.
        var strong = snapshot.Interfaces.Where(i => identity.AdapterIds.Contains(i.Id)).ToList();
        var weak = snapshot.Interfaces
            .Where(i => !identity.AdapterIds.Contains(i.Id)
                && identity.ExpectedDescriptions.Contains(i.Description, StringComparer.OrdinalIgnoreCase))
            .ToList();
        List<NetworkInterfaceInfo> candidates = [.. strong, .. weak];
        HashSet<Guid> candidateIds = [.. candidates.Select(c => c.Id)];
        var linkUp = candidates.Where(IsUp).ToList();
        var anyUp = linkUp.Count > 0;

        // 3. Evidence. F1: the best route to each tunnel prefix is via a candidate (hit), via another interface (miss) or tied
        // between a candidate and another interface (tie).
        var f1Selections = identity.TunnelPrefixes.Select(p => RouteSelector.Select(snapshot, p.Network)).ToList();
        var f1 = f1Selections.Select(s => ClassifyF1(snapshot, s, candidateIds)).ToList();
        var f1Hits = f1.Count(f => f == F1Result.Hit);
        var f1AllHit = f1.Count > 0 && f1Hits == f1.Count;
        var f1Miss = f1.Contains(F1Result.Miss);
        var f1Tie = f1.Contains(F1Result.Tie);

        // A candidate owns a best route to some tunnel prefix, even a /1 or default one that is no F1 hit: it still carries that traffic.
        var f1Carried = f1Selections.Any(s => OwnerIds(snapshot, s).Any(candidateIds.Contains));

        // F2: a candidate owns the IPv4 default route, or both halves of the /1 pair.
        var low = RouteSelector.Select(snapshot, IPAddress.Any);
        var high = RouteSelector.Select(snapshot, HighHalf);
        var f2 = ViaCandidate(low, candidateIds) && ViaCandidate(high, candidateIds);

        // F3: a DNS server of the up candidate, or an NRPT server, lies inside a tunnel prefix.
        var dnsInTunnel = linkUp.Any(c => c.DnsServers.Any(InTunnelPrefix));
        var nrptInTunnel = snapshot.NrptRules?.Any(r => r.Servers.Any(InTunnelPrefix)) == true;
        var f3 = dnsInTunnel || nrptInTunnel;

        // otherTunnel: an up tunnel adapter outside the policy that owns the default route or the route to a tunnel prefix.
        HashSet<Guid> routeOwners = [.. f1Selections.Append(low).Append(high).SelectMany(s => OwnerIds(snapshot, s))];
        var otherTunnel = snapshot.Interfaces
            .Any(i => !candidateIds.Contains(i.Id) && IsUp(i) && IsTunnelLike(i) && routeOwners.Contains(i.Id));

        var serviceName = identity.ExpectedServiceNames.Count > 0 ? identity.ExpectedServiceNames[0] : VpnIdentity.DefaultServiceName;
        var service = snapshot.VendorServices?
            .FirstOrDefault(s => string.Equals(s.Name, serviceName, StringComparison.OrdinalIgnoreCase))?.State
            ?? VendorServiceState.Unavailable;

        // Newest Ivanti connection event (100..110 and 300..308); the ID breaks a timestamp tie.
        var lastEvent = snapshot.VendorEvents?
            .Where(e => e.Id is (>= 100 and <= 110) or (>= 300 and <= 308))
            .OrderByDescending(e => e.Utc).ThenByDescending(e => e.Id)
            .FirstOrDefault();
        var lastEventId = lastEvent?.Id;

        List<VpnEvidence> facts = [];
        AddIf(facts, strong.Count > 0, VpnEvidence.IdentApproved);
        AddIf(facts, weak.Count > 0, VpnEvidence.IdentDesc);
        AddIf(facts, candidates.Count == 0, VpnEvidence.IdentNone);
        AddIf(facts, candidates.Count == 0, VpnEvidence.IfAbsent);
        AddIf(facts, anyUp, VpnEvidence.LinkUp);
        AddIf(facts, candidates.Count > 0 && !anyUp, VpnEvidence.LinkDown);
        AddIf(facts, f1Hits > 0, VpnEvidence.RouteProtectedViaVpn);
        AddIf(facts, f1Miss, VpnEvidence.RouteProtectedNotViaVpn);
        var defaultRoute = f2 && low.Route!.Destination.IsDefault && high.Route!.Destination.IsDefault;
        AddIf(facts, defaultRoute, VpnEvidence.RouteDefaultViaVpn);
        AddIf(facts, f2 && !defaultRoute, VpnEvidence.RouteHalfPairViaVpn);
        AddIf(facts, f1Hits == 0 && !f2, VpnEvidence.NoTunnelRoutes);
        AddIf(facts, dnsInTunnel, VpnEvidence.DnsInTunnelPrefix);
        AddIf(facts, nrptInTunnel, VpnEvidence.NrptInTunnelPrefix);
        facts.Add(service switch
        {
            VendorServiceState.Running => VpnEvidence.SvcRunning,
            VendorServiceState.Stopped => VpnEvidence.SvcStopped,
            VendorServiceState.NotInstalled => VpnEvidence.SvcNotInstalled,
            _ => VpnEvidence.SvcUnavailable,
        });

        // Other event IDs (105, 303, 305...) say nothing about the state and add no evidence.
        VpnEvidence? eventFact = lastEventId switch
        {
            null => VpnEvidence.EvtNone,
            300 or 301 => VpnEvidence.EvtConnected,
            109 => VpnEvidence.EvtSuspended,
            304 => VpnEvidence.EvtRouteChange,
            101 or 103 or 106 or 302 or 308 => VpnEvidence.EvtDisconnected,
            _ => null,
        };
        if (eventFact is { } fact)
        {
            facts.Add(fact);
        }


        // 4. Conflicts: any one makes the state Unknown, with every applicable code.
        List<VpnEvidence> conflicts = [];
        AddIf(conflicts, linkUp.Count > 1, VpnEvidence.MultipleCandidates);
        AddIf(conflicts, anyUp && f1Miss, VpnEvidence.RouteConflictPrefix);
        AddIf(conflicts, f1Tie, VpnEvidence.RouteTie);
        AddIf(conflicts, candidates.Any(IsApipaOnly), VpnEvidence.TransitionApipa);
        AddIf(conflicts, !anyUp && (f1Carried || f2 || otherTunnel), VpnEvidence.UnlistedTunnelOrStaleRoutes);
        AddIf(conflicts, anyUp && service is VendorServiceState.Stopped or VendorServiceState.NotInstalled, VpnEvidence.ServiceMismatch);
        AddIf(conflicts, lastEventId == 109, VpnEvidence.SuspendedSuspected);
        AddIf(conflicts, anyUp ? DisconnectedAfterRoutes(snapshot, linkUp, lastEvent) : lastEventId is 300 or 301, VpnEvidence.EventStateMismatch);
        if (conflicts.Count > 0)
        {
            return Result(VpnState.Unknown, Confidence.Low, conflicts);
        }

        // 5. Connected.
        if (anyUp)
        {
            var strongUp = strong.Any(IsUp);
            var corroborated = f3 || service == VendorServiceState.Running;
            if (strongUp && f1AllHit && (corroborated || lastEventId is 300 or 301))
            {
                return Result(VpnState.Connected, Confidence.High, []);
            }

            if (strongUp
                    ? f1AllHit || (f2 && (identity.TunnelPrefixes.Count == 0 || f3))
                    : f1AllHit && corroborated)
            {
                return Result(VpnState.Connected, Confidence.Medium, []);
            }

            return Result(VpnState.Unknown, Confidence.Low, [VpnEvidence.PartialPositive]);
        }

        // 6. Disconnected: no candidate is up and nothing else carries the tunnel traffic.
        if (!otherTunnel && !f1Carried && !f2)
        {
            var corroboratedDown = (strong.Count > 0 || service == VendorServiceState.Running)
                && lastEventId is null or 101 or 103 or 106 or 302 or 308;
            return Result(VpnState.Disconnected, corroboratedDown ? Confidence.High : Confidence.Medium, []);
        }

        return Result(VpnState.Unknown, Confidence.Low, [VpnEvidence.Fallthrough]);

        VpnAssessment Result(VpnState state, Confidence confidence, List<VpnEvidence> headline) =>
            new(state, confidence, [.. headline, .. facts], [.. candidateIds.Order()]);
    }

    private static void AddIf(List<VpnEvidence> evidence, bool condition, VpnEvidence code)
    {
        if (condition)
        {
            evidence.Add(code);
        }
    }

    private enum F1Result { None, Hit, Miss, Tie }

    private static bool ViaCandidate(RouteSelection selection, HashSet<Guid> candidateIds) =>
        selection.Interface is { } owner && candidateIds.Contains(owner.Id);

    // The best route(s) to a tunnel prefix: the winner, or every tied route.
    private static IReadOnlyList<RouteEntry> BestRoutes(RouteSelection selection) =>
        selection.Route is { } best ? [best] : selection.Tied;

    private static IEnumerable<Guid> OwnerIds(NetworkSnapshot snapshot, RouteSelection selection) =>
        BestRoutes(selection).Select(r => snapshot.InterfaceByLuid(r.InterfaceLuid)?.Id).OfType<Guid>();

    // Hit: every best route is on a candidate. Miss: none is. Tie: mixed, no guessing. A default or /1 route that reaches the prefix
    // only because it covers everything proves nothing about the prefix, so it is not a hit (F2 and F3 cover the full tunnel).
    private static F1Result ClassifyF1(NetworkSnapshot snapshot, RouteSelection selection, HashSet<Guid> candidateIds)
    {
        var routes = BestRoutes(selection);
        if (routes.Count == 0)
        {
            return F1Result.None;
        }

        var viaCandidate = routes.Count(r => snapshot.InterfaceByLuid(r.InterfaceLuid) is { } owner && candidateIds.Contains(owner.Id));
        if (viaCandidate == 0)
        {
            return F1Result.Miss;
        }

        if (viaCandidate < routes.Count)
        {
            return F1Result.Tie;
        }

        return routes[0].Destination.PrefixLength > 1 ? F1Result.Hit : F1Result.None;
    }

    // Up = OperStatus Up with an IPv4 address that is neither APIPA nor loopback.
    private static bool IsUp(NetworkInterfaceInfo i) => i.OperStatus == OperStatus.Up && i.Addresses.Any(a => IsUsableIpv4(a.Address));

    private static bool IsUsableIpv4(IPAddress address) =>
        address.AddressFamily == AddressFamily.InterNetwork && !IpRules.IsApipa(address) && !IPAddress.IsLoopback(address);

    // The link is Up but the adapter has only an APIPA IPv4 address: the connection is still being established or has failed.
    private static bool IsApipaOnly(NetworkInterfaceInfo i) =>
        i.OperStatus == OperStatus.Up && i.Addresses.Any(a => IpRules.IsApipa(a.Address)) && !i.Addresses.Any(a => IsUsableIpv4(a.Address));

    private static bool IsTunnelLike(NetworkInterfaceInfo i) => i.IfType == TunnelIfType || i.TunnelType != 0;

    // Case 1 of EventStateMismatch: a disconnect-type event is newer than the freshest route of the up candidate (a candidate
    // without routes has none to be newer than).
    private static bool DisconnectedAfterRoutes(NetworkSnapshot snapshot, List<NetworkInterfaceInfo> linkUp, VendorEvent? lastEvent)
    {
        if (lastEvent is not { Id: 101 or 103 or 106 or 302 or 304 or 308 })
        {
            return false;
        }

        // Route add time in UTC ticks, clamped at the earliest representable time: a hostile capture time or age never throws.
        var luids = linkUp.Select(c => c.Luid).ToHashSet();
        var freshestRoute = snapshot.Routes
            .Where(r => luids.Contains(r.InterfaceLuid))
            .Select(r => Math.Max(0, snapshot.CapturedUtc.UtcTicks - (long)r.AgeSeconds * TimeSpan.TicksPerSecond))
            .DefaultIfEmpty(0)
            .Max();
        return lastEvent.Utc.UtcTicks > freshestRoute;
    }

    private bool InTunnelPrefix(IPAddress server) => identity.TunnelPrefixes.Any(p => p.Contains(server));
}
