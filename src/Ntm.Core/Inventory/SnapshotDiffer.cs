using System.Globalization;
using System.Net;
using Ntm.Core.Net;
using Ntm.Core.Routing;

namespace Ntm.Core.Inventory;

// FR-03: deterministic keyed comparison of two snapshots.
//
// Every area is reduced to rows keyed by a stable identity (interface GUID, never IfIndex or IPv6 scope id). A key present on
// one side is Added/Removed, a key on both sides is Modified when one of its named values differs. Changes are ordered by
// area then ordinal key, so the same inputs always give the same output.
public static class SnapshotDiffer
{
    private const string DefaultV4Key = "default:ipv4";
    private const string DefaultV6Key = "default:ipv6";
    private const uint SoftwareLoopbackIfType = 24;
    private const uint LocalProtocol = 2;

    // Loopback, multicast, limited broadcast and IPv6 link-local routes appear and vanish with every adapter event.
    private static readonly Cidr[] NoisePrefixes =
    [
        Cidr.Parse("127.0.0.0/8"), Cidr.Parse("::1/128"), Cidr.Parse("224.0.0.0/4"), Cidr.Parse("ff00::/8"),
        Cidr.Parse("255.255.255.255/32"), Cidr.Parse("fe80::/64"),
    ];

    // One comparable row: the interface it belongs to (drives the tag), whether it is background noise, and its named values.
    // Every row of an area lists the same fields in the same order.
    private sealed record Row(NetworkInterfaceInfo? Interface, bool Noise, IReadOnlyList<(string Field, string? Value)> Values);

    public static SnapshotDiff Compare(NetworkSnapshot before, NetworkSnapshot after, IReadOnlySet<Guid>? vpnInterfaceIds = null)
    {
        ArgumentNullException.ThrowIfNull(before);
        ArgumentNullException.ThrowIfNull(after);
        IReadOnlySet<Guid> vpn = vpnInterfaceIds ?? new HashSet<Guid>();

        var changes = new List<DiffEntry>();
        foreach (var area in Enum.GetValues<DiffArea>())
        {
            // A null NRPT list means "not captured"; it must not read as "every rule was removed".
            if (area == DiffArea.Nrpt && (before.NrptRules is null || after.NrptRules is null))
            {
                continue;
            }

            changes.AddRange(Entries(area, Index(before, area), Index(after, area), vpn));
        }

        var ordered = changes.OrderBy(c => c.Area).ThenBy(c => c.Key, StringComparer.Ordinal).ToList();
        var counts = Enum.GetValues<DiffArea>().ToDictionary(area => area, area => ordered.Count(c => c.Area == area));

        var findings = new List<DiffFinding>();
        AddIf(findings, DiffFinding.DefaultOwnerChangedV4, ordered.Any(c => c.Key == DefaultV4Key));
        AddIf(findings, DiffFinding.DefaultOwnerChangedV6, ordered.Any(c => c.Key == DefaultV6Key));
        AddIf(findings, DiffFinding.Ipv6PathOutsideTunnel, Ipv6OutsideTunnel(after, vpn));
        AddIf(findings, DiffFinding.IdentityAmbiguous, IdentityAmbiguous(before, after));
        AddIf(findings, DiffFinding.ContextMismatch, before.Context != after.Context);

        return new SnapshotDiff(ordered, counts, findings);
    }

    private static void AddIf(List<DiffFinding> findings, DiffFinding finding, bool condition)
    {
        if (condition)
        {
            findings.Add(finding);
        }
    }

    // The tunnel owns the IPv4 default but IPv6 still leaves through another interface.
    private static bool Ipv6OutsideTunnel(NetworkSnapshot snapshot, IReadOnlySet<Guid> vpn) =>
        RouteSelector.Select(snapshot, IPAddress.Any).Interface is { } v4 && vpn.Contains(v4.Id)
        && RouteSelector.Select(snapshot, IPAddress.IPv6Any).Interface is { } v6 && !vpn.Contains(v6.Id);

    // The same LUID under another GUID (or the reverse): the two identity handles disagree about which adapter this is.
    private static bool IdentityAmbiguous(NetworkSnapshot before, NetworkSnapshot after) =>
        before.Interfaces.Any(b => after.Interfaces.Any(a => (a.Luid == b.Luid) != (a.Id == b.Id)));

    private static IEnumerable<DiffEntry> Entries(
        DiffArea area, Dictionary<string, Row> before, Dictionary<string, Row> after, IReadOnlySet<Guid> vpn)
    {
        foreach (var key in before.Keys.Union(after.Keys))
        {
            var old = before.GetValueOrDefault(key);
            var current = after.GetValueOrDefault(key);

            ChangeKind kind;
            List<FieldChange> fields;
            if (old is null)
            {
                kind = ChangeKind.Added;
                fields = [.. current!.Values.Where(v => !string.IsNullOrEmpty(v.Value)).Select(v => new FieldChange(v.Field, null, v.Value))];
            }
            else if (current is null)
            {
                kind = ChangeKind.Removed;
                fields = [.. old.Values.Where(v => !string.IsNullOrEmpty(v.Value)).Select(v => new FieldChange(v.Field, v.Value, null))];
            }
            else
            {
                kind = ChangeKind.Modified;
                fields = [.. old.Values.Zip(current.Values, (b, a) => new FieldChange(b.Field, b.Value, a.Value)).Where(f => f.Before != f.After)];
                if (fields.Count == 0)
                {
                    continue;
                }
            }

            yield return new DiffEntry(area, kind, key, Tag(old, current, vpn), fields);
        }
    }

    // Noise wins over attribution: a multicast route on the tunnel is still noise.
    private static DiffTag Tag(Row? old, Row? current, IReadOnlySet<Guid> vpn)
    {
        if (old is { Noise: true } || current is { Noise: true })
        {
            return DiffTag.Noise;
        }

        var interfaces = new[] { old?.Interface, current?.Interface }.OfType<NetworkInterfaceInfo>().ToList();
        return interfaces.Any(i => vpn.Contains(i.Id)) ? DiffTag.ExpectedVpnChange
            : interfaces.Any(i => i.Gateways.Count > 0) ? DiffTag.PhysicalChanged
            : DiffTag.Unattributed;
    }

    private static Dictionary<string, Row> Index(NetworkSnapshot snapshot, DiffArea area)
    {
        var index = new Dictionary<string, Row>(StringComparer.Ordinal);
        foreach (var (key, row) in Rows(snapshot, area))
        {
            // Windows keeps these keys unique; a malformed snapshot file must not throw, so the first row wins.
            index.TryAdd(key, row);
        }

        return index;
    }

    private static IEnumerable<(string Key, Row Row)> Rows(NetworkSnapshot snapshot, DiffArea area) => area switch
    {
        DiffArea.Interface => snapshot.Interfaces.Select(InterfaceRow),
        DiffArea.Address => snapshot.Interfaces.SelectMany(AddressRows),
        DiffArea.Route => snapshot.Routes.Select(r => RouteRow(snapshot, r)),
        DiffArea.Dns => DnsRows(snapshot),
        DiffArea.Nrpt => snapshot.NrptRules?.Select(NrptRow) ?? [],
        DiffArea.DefaultRoute => DefaultRouteRows(snapshot),
        _ => throw new ArgumentOutOfRangeException(nameof(area), area, null),
    };

    private static (string, Row) InterfaceRow(NetworkInterfaceInfo i) => ($"if:{i.Id}", new Row(i, IsNoiseInterface(i),
    [
        ("operStatus", i.OperStatus.ToString()),
        ("ifType", Num(i.IfType)),
        ("ipv4Metric", i.Ipv4 is { } v4 ? Num(v4.Metric) : null),
        ("ipv6Metric", i.Ipv6 is { } v6 ? Num(v6.Metric) : null),
        ("ipv4Enabled", (i.Ipv4 is not null).ToString()),
        ("ipv6Enabled", (i.Ipv6 is not null).ToString()),
        ("gateways", Join(i.Gateways)),
        ("category", i.Category?.ToString()),
    ]));

    // An address has no value beyond its key: a changed prefix length is a different key, so it is Removed plus Added.
    private static IEnumerable<(string, Row)> AddressRows(NetworkInterfaceInfo i) => i.Addresses.Select(a =>
        ($"addr:{i.Id}:{Ip(a.Address)}/{Num(a.PrefixLength)}", new Row(i, IsNoiseInterface(i) || IPAddress.IsLoopback(a.Address), [])));

    private static (string, Row) RouteRow(NetworkSnapshot snapshot, RouteEntry r)
    {
        var iface = snapshot.InterfaceByLuid(r.InterfaceLuid);
        var owner = iface is null ? $"luid:{r.InterfaceLuid}" : iface.Id.ToString();
        var noise = r.Loopback || NoisePrefixes.Any(p => p.Contains(r.Destination)) || IsLocalSelfRoute(r) || (iface is not null && IsNoiseInterface(iface));

        // The age is excluded on purpose: it grows with every capture.
        return ($"route:{r.Destination}:{Ip(r.NextHop)}:{owner}", new Row(iface, noise,
        [
            ("metric", Num(r.Metric)),
            ("effectiveMetric", RouteSelector.EffectiveMetric(snapshot, r) is { } effective ? Num(effective) : null),
            ("protocol", Num(r.Protocol)),
            ("origin", Num(r.Origin)),
            ("immortal", r.Immortal.ToString()),
            ("publish", r.Publish.ToString()),
        ]));
    }

    private static IEnumerable<(string, Row)> DnsRows(NetworkSnapshot snapshot)
    {
        foreach (var i in snapshot.Interfaces.Where(i => i.DnsServers.Count > 0 || i.DnsSuffix.Length > 0))
        {
            yield return ($"dns:{i.Id}", new Row(i, IsNoiseInterface(i), [("servers", Join(i.DnsServers)), ("suffix", i.DnsSuffix)]));
        }

        if (snapshot.DnsSearchSuffixes.Count > 0)
        {
            yield return ("dns:global", new Row(null, false, [("searchSuffixes", string.Join(',', snapshot.DnsSearchSuffixes))]));
        }
    }

    private static (string, Row) NrptRow(NrptRule rule) =>
        ($"nrpt:{rule.Source}:{string.Join(',', rule.Namespaces.Order(StringComparer.Ordinal))}",
            new Row(null, false, [("servers", Join(rule.Servers))]));

    // The default owner is whoever RouteSelector picks for 0.0.0.0 / :: (this also sees a 0/1 + 128/1 pair). No owner, no row.
    private static IEnumerable<(string, Row)> DefaultRouteRows(NetworkSnapshot snapshot)
    {
        foreach (var (key, destination) in new[] { (DefaultV4Key, IPAddress.Any), (DefaultV6Key, IPAddress.IPv6Any) })
        {
            var selection = RouteSelector.Select(snapshot, destination);
            if (selection.Outcome != RouteSelectionOutcome.NoRoute)
            {
                yield return (key, new Row(selection.Interface, false, [("owner", selection.Interface?.Id.ToString() ?? "ambiguous")]));
            }
        }
    }

    // Loopback, or an NDIS filter module: a filter carries no IP and only mirrors the state of the adapter it is bound to,
    // which the diff already reports.
    private static bool IsNoiseInterface(NetworkInterfaceInfo i) => i.IfType == SoftwareLoopbackIfType || i.FilterInterface;

    // The host route the stack adds for each of its own addresses.
    private static bool IsLocalSelfRoute(RouteEntry r) =>
        r.Protocol == LocalProtocol && r.Destination.PrefixLength == (r.Destination.IsIpv4 ? 32 : 128);

    private static string Num(IFormattable value) => value.ToString(null, CultureInfo.InvariantCulture);

    // Text form without the IPv6 scope id, which is the IfIndex in disguise.
    private static string Ip(IPAddress address)
    {
        var text = address.ToString();
        var scope = text.IndexOf('%', StringComparison.Ordinal);
        return scope < 0 ? text : text[..scope];
    }

    private static string Join(IEnumerable<IPAddress> addresses) => string.Join(',', addresses.Select(Ip));
}
