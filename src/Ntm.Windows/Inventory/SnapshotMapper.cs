using System.Net;
using System.Net.Sockets;
using Ntm.Core.Inventory;
using Ntm.Core.Net;

namespace Ntm.Windows.Inventory;

// The only place that builds Core NetworkInterfaceInfo and RouteEntry from the raw readers' records. Pure: no native calls.
internal static class SnapshotMapper
{
    // IF_OPER_STATUS: Up 1, Down 2, Testing 3, Unknown 4, Dormant 5, NotPresent 6, LowerLayerDown 7. The Core enum has other values.
    internal static OperStatus MapOperStatus(int raw) => raw switch
    {
        1 => OperStatus.Up,
        2 => OperStatus.Down,
        3 => OperStatus.Testing,
        5 => OperStatus.Dormant,
        6 => OperStatus.NotPresent,
        7 => OperStatus.LowerLayerDown,
        _ => OperStatus.Unknown,
    };

    // A family the adapter does not have is null. Interface-table values win; without a row the adapter metric is used and the
    // family counts as not connected. filterLuids are the LUIDs GetIfTable2 flags as filter modules; null means not captured,
    // so no interface is marked (the diff then reports filters like any other interface).
    internal static IReadOnlyList<NetworkInterfaceInfo> MapInterfaces(
        IReadOnlyList<AdapterRecord> adapters,
        IReadOnlyDictionary<ulong, IpFamilyState> ipv4Rows,
        IReadOnlyDictionary<ulong, IpFamilyState> ipv6Rows,
        IReadOnlyDictionary<Guid, NetworkCategory>? categories,
        IReadOnlySet<ulong>? filterLuids = null)
    {
        ArgumentNullException.ThrowIfNull(adapters);
        ArgumentNullException.ThrowIfNull(ipv4Rows);
        ArgumentNullException.ThrowIfNull(ipv6Rows);

        return
        [
            .. adapters.Select(a => new NetworkInterfaceInfo(
                a.Id, a.Luid, a.IfIndex, a.FriendlyName, a.Description, a.IfType, a.TunnelType, MapOperStatus(a.OperStatus),
                FamilyState(a.Ipv4Enabled, ipv4Rows, a.Luid, a.Ipv4Metric),
                FamilyState(a.Ipv6Enabled, ipv6Rows, a.Luid, a.Ipv6Metric),
                a.Addresses, [.. a.Gateways.Where(IsSpecified)], a.DnsServers, a.DnsSuffix,
                categories is not null && categories.TryGetValue(a.Id, out var category) ? category : null,
                filterLuids?.Contains(a.Luid) ?? false)),
        ];
    }

    // The DNS suffix search list is the same on every adapter in practice: keep the first occurrence of each suffix.
    internal static IReadOnlyList<string> MapSearchSuffixes(IReadOnlyList<AdapterRecord> adapters)
    {
        ArgumentNullException.ThrowIfNull(adapters);
        return [.. adapters.SelectMany(a => a.DnsSearchSuffixes).Distinct(StringComparer.OrdinalIgnoreCase)];
    }

    // A row whose prefix has host bits set is kept (masked) and flagged; a row that cannot be a CIDR at all is dropped and flagged.
    internal static (IReadOnlyList<RouteEntry> Routes, bool NonCanonical) MapRoutes(IReadOnlyList<RouteRecord> records)
    {
        ArgumentNullException.ThrowIfNull(records);

        var routes = new List<RouteEntry>(records.Count);
        var nonCanonical = false;
        foreach (var r in records)
        {
            if (!TryBuildDestination(r, out var destination, out var canonical))
            {
                nonCanonical = true;
                continue;
            }

            nonCanonical |= !canonical;
            var onLink = destination.IsIpv4 ? IPAddress.Any : IPAddress.IPv6Any;
            routes.Add(new RouteEntry(
                destination, r.NextHop ?? onLink, r.InterfaceLuid, r.Metric, r.Protocol, r.Origin, r.Age,
                r.Loopback, r.Immortal, r.Publish));
        }

        return (routes, nonCanonical);
    }

    // 0.0.0.0 / :: is how an on-link default route (a WireGuard full tunnel, for example) shows up in the gateway list: no gateway.
    private static bool IsSpecified(IPAddress gateway) => !gateway.Equals(IPAddress.Any) && !gateway.Equals(IPAddress.IPv6Any);

    private static IpFamilyState? FamilyState(bool enabled, IReadOnlyDictionary<ulong, IpFamilyState> rows, ulong luid, uint adapterMetric) =>
        !enabled ? null : rows.TryGetValue(luid, out var row) ? row : new IpFamilyState(false, adapterMetric, false);

    private static bool TryBuildDestination(RouteRecord record, out Cidr destination, out bool canonical)
    {
        destination = default;
        canonical = false;
        var address = record.Destination;
        if (address is null
            || address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)
            || address.IsIPv4MappedToIPv6
            || record.PrefixLength < 0
            || record.PrefixLength > (address.AddressFamily == AddressFamily.InterNetwork ? 32 : 128))
        {
            return false;
        }

        destination = Cidr.FromAddress(address, record.PrefixLength);
        canonical = destination.Network.GetAddressBytes().AsSpan().SequenceEqual(address.GetAddressBytes());
        return true;
    }
}
