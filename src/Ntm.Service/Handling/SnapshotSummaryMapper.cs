using System.Text;
using System.Text.RegularExpressions;
using Ntm.Contracts.Dto;
using Ntm.Core.Inventory;
using Ntm.Core.Privacy;

namespace Ntm.Service.Handling;

// The single outbound mapping from a NetworkSnapshot (and the before/after-VPN diff, FR-03) to the IPC SnapshotSummaryDto.
// Every address, prefix and name goes through the Core Sanitizer and every collection is bounded (FR-13, T23); a cut sets Truncated.
internal static partial class SnapshotSummaryMapper
{
    internal const int MaxInterfaces = 64;
    internal const int MaxValuesPerList = 16;
    internal const int MaxDiffEntries = 256;
    private const int MaxTextLength = 128;
    private const int MaxSummaryLength = 256;

    private const uint EthernetIfType = 6;
    private const uint SoftwareLoopbackIfType = 24;
    private const uint WirelessIfType = 71;
    private const uint TunnelIfType = 131;

    // Null when nothing was captured yet (the handler answers NOT_READY). vpnDiff compares the last VPN-disconnected and
    // VPN-connected snapshots; baselineUtc is when the disconnected one was taken (falls back to the snapshot time).
    // vpnInterfaceIds are the VPN candidate interfaces of the current assessment.
    public static SnapshotSummaryDto? ToDto(
        NetworkSnapshot? snapshot, SnapshotDiff? vpnDiff, DateTimeOffset? baselineUtc = null, IReadOnlySet<Guid>? vpnInterfaceIds = null)
    {
        if (snapshot is null)
        {
            return null;
        }

        // NDIS filter modules (QoS, WFP, Npcap, ...) carry no IP and repeat their adapter's state: listing them only crowds the
        // dashboard and the cap.
        var listed = snapshot.Interfaces.Where(i => !i.FilterInterface).ToList();
        var truncated = listed.Count > MaxInterfaces;
        var interfaces = new List<InterfaceSummaryDto>();
        foreach (var info in listed.Take(MaxInterfaces))
        {
            interfaces.Add(Interface(snapshot, info, vpnInterfaceIds, ref truncated));
        }

        var diff = vpnDiff is null ? null : Diff(snapshot, vpnDiff, baselineUtc ?? snapshot.CapturedUtc);
        return new SnapshotSummaryDto
        {
            CapturedUtc = snapshot.CapturedUtc,
            Interfaces = interfaces,
            Ipv4RouteCount = snapshot.Routes.Count(r => r.Destination.IsIpv4),
            Ipv6RouteCount = snapshot.Routes.Count(r => !r.Destination.IsIpv4),
            DiffSinceBaseline = diff,
            Truncated = truncated || diff is { Truncated: true },
        };
    }

    private static InterfaceSummaryDto Interface(
        NetworkSnapshot snapshot, NetworkInterfaceInfo info, IReadOnlySet<Guid>? vpnInterfaceIds, ref bool truncated) => new()
    {
        DisplayName = Name(info.FriendlyName),
        Kind = Kind(info),
        IsUp = info.OperStatus == OperStatus.Up,
        IsVpnCandidate = vpnInterfaceIds?.Contains(info.Id) ?? false,
        HasDefaultRoute = snapshot.Routes.Any(r => r.InterfaceLuid == info.Luid && r.Destination.IsDefault),
        Ipv4Metric = info.Ipv4 is { } v4 ? (int)Math.Min(v4.Metric, int.MaxValue) : null,
        Addresses = Masked(info.Addresses.Select(a => Sanitizer.Address(a.Address)), ref truncated),
        Gateways = Masked(info.Gateways.Select(Sanitizer.Address), ref truncated),
        DnsServers = Masked(info.DnsServers.Select(Sanitizer.Address), ref truncated),
    };

    private static List<string> Masked(IEnumerable<string> values, ref bool truncated)
    {
        var list = values.Take(MaxValuesPerList + 1).ToList();
        if (list.Count > MaxValuesPerList)
        {
            list.RemoveAt(MaxValuesPerList);
            truncated = true;
        }

        return list;
    }

    private static InterfaceKind Kind(NetworkInterfaceInfo info) => info switch
    {
        { IfType: TunnelIfType } or { TunnelType: not 0 } => InterfaceKind.Tunnel,
        { IfType: EthernetIfType } => InterfaceKind.Ethernet,
        { IfType: WirelessIfType } => InterfaceKind.Wireless,
        { IfType: SoftwareLoopbackIfType } => InterfaceKind.Loopback,
        _ => InterfaceKind.Other,
    };

    private static string Name(string text)
    {
        var name = Sanitizer.Text(text);
        return name.Length <= MaxTextLength ? name : name[..MaxTextLength];
    }

    // Noise (loopback, multicast, self routes) is dropped: it says nothing about the VPN.
    private static SnapshotDiffDto Diff(NetworkSnapshot snapshot, SnapshotDiff diff, DateTimeOffset baselineUtc)
    {
        var significant = diff.Changes.Where(c => c.Tag != DiffTag.Noise).Take(MaxDiffEntries + 1).ToList();
        var truncated = significant.Count > MaxDiffEntries;
        return new SnapshotDiffDto
        {
            BaselineUtc = baselineUtc,
            Entries = [.. significant.Take(MaxDiffEntries).Select(c => Entry(snapshot, c))],
            Truncated = truncated,
        };
    }

    private static DiffEntryDto Entry(NetworkSnapshot snapshot, DiffEntry change) => new()
    {
        Change = change.Kind switch
        {
            ChangeKind.Added => DiffChange.Added,
            ChangeKind.Removed => DiffChange.Removed,
            ChangeKind.Modified => DiffChange.Changed,
            _ => throw new ArgumentOutOfRangeException(nameof(change), change.Kind, "Undefined change kind."),
        },
        Subject = change.Area switch
        {
            DiffArea.Interface => DiffSubject.Interface,
            DiffArea.Address => DiffSubject.Address,
            DiffArea.Route or DiffArea.DefaultRoute => DiffSubject.Route,
            DiffArea.Dns or DiffArea.Nrpt => DiffSubject.DnsServer,
            _ => throw new ArgumentOutOfRangeException(nameof(change), change.Area, "Undefined diff area."),
        },
        // Noise was dropped by Diff, so it cannot reach this point.
        Attribution = change.Tag switch
        {
            DiffTag.ExpectedVpnChange => DiffAttribution.ExpectedVpnChange,
            DiffTag.PhysicalChanged => DiffAttribution.PhysicalChanged,
            DiffTag.Unattributed => DiffAttribution.Unattributed,
            _ => throw new ArgumentOutOfRangeException(nameof(change), change.Tag, "Noise or undefined diff tag."),
        },
        Summary = Summary(snapshot, change),
    };

    // "Route Added 10.20.x.x/24 ..." : area, kind, the key with GUIDs replaced by the interface name and addresses masked, and the
    // names (never the values) of the fields that changed. NRPT keys hold namespaces (hostnames), so they are left out.
    private static string Summary(NetworkSnapshot snapshot, DiffEntry change)
    {
        var text = $"{change.Area} {change.Kind}";
        if (change.Area != DiffArea.Nrpt)
        {
            text += $" {Key(snapshot, change.Key[(change.Key.IndexOf(':', StringComparison.Ordinal) + 1)..])}";
        }

        if (change.Fields.Count > 0)
        {
            text += $" ({string.Join(", ", change.Fields.Select(f => f.Field))})";
        }

        text = Sanitizer.Text(text);
        return text.Length <= MaxSummaryLength ? text : text[..MaxSummaryLength];
    }

    // The interface GUID becomes its friendly name; everything around it is masked first, so a hex run never straddles a GUID.
    private static string Key(NetworkSnapshot snapshot, string key)
    {
        var result = new StringBuilder();
        var last = 0;
        foreach (var guid in GuidText().EnumerateMatches(key))
        {
            result.Append(MaskSegment(key[last..guid.Index], afterGuid: last > 0, beforeGuid: true));
            result.Append(snapshot.InterfaceById(Guid.Parse(key.AsSpan(guid.Index, guid.Length))) is { } known ? Name(known.FriendlyName) : "interface");
            last = guid.Index + guid.Length;
        }

        return result.Append(MaskSegment(key[last..], afterGuid: last > 0, beforeGuid: false)).ToString();
    }

    // A ':' right next to a GUID separates the key fields. It is kept out of the mask: an IPv6 run would otherwise swallow it
    // (":fe80::1" is one run, and in ":::1" the separator cannot be told from "::1" by pattern alone).
    private static string MaskSegment(string segment, bool afterGuid, bool beforeGuid)
    {
        var head = afterGuid && segment.StartsWith(':') ? ":" : string.Empty;
        var tail = beforeGuid && segment.Length > head.Length && segment.EndsWith(':') ? ":" : string.Empty;
        return head + MaskAddresses(segment[head.Length..^tail.Length]) + tail;
    }

    // IPv4 (optionally with /len) keeps its first two octets; any IPv6 run is replaced whole.
    private static string MaskAddresses(string text) =>
        Ipv6Run().Replace(Ipv4Run().Replace(text, m => Sanitizer.Host(m.Value)), "[ipv6]");

    [GeneratedRegex("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex GuidText();

    [GeneratedRegex(@"\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,3})?", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex Ipv4Run();

    [GeneratedRegex(@"(?:[0-9a-fA-F]{0,4}:){2,}[0-9a-fA-F]{0,4}(?:/\d{1,3})?", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex Ipv6Run();
}
