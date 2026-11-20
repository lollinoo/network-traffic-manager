using System.Globalization;
using System.Net;
using Ntm.Core.Inventory;
using Ntm.Core.Net;

namespace Ntm.Core.Tests.TestKit;

// Fluent, deterministic NetworkSnapshot builder for tests.
//
// Interface(name) starts a new interface (Up, IPv4 connected with metric 25, IPv6 off, no addresses, no category, ethernet);
// the interface-level methods (Address, Gateway, Dns, Ipv4, Category, ...) and Route(...) apply to the most recently added
// interface. Defaults: Service context, complete, CapturedUtc = DefaultCapturedUtc, no DNS suffixes, NRPT readable and empty,
// vendor services/events not captured (null). Anything not covered: Edit(i => i with { ... }) or Build() with { ... }.
//
//   var snapshot = new SnapshotBuilder()
//       .Interface("Ethernet").Address("203.0.113.10/24").Gateway("203.0.113.1").Dns("203.0.113.2")
//           .Category(NetworkCategory.DomainAuthenticated).Route("0.0.0.0/0", "203.0.113.1")
//       .Interface("Tunnel").IfType(131).Address("198.51.100.5/24").Route("198.51.100.0/24")
//       .Build();
public sealed class SnapshotBuilder
{
    // Raw MIB values written by Route(): PROTO_IP_NETMGMT and NlroManual.
    private const uint NetMgmtProtocol = 3;
    private const uint ManualOrigin = 0;
    private const uint EthernetIfType = 6;

    public static readonly DateTimeOffset DefaultCapturedUtc = new(2026, 1, 15, 8, 0, 0, TimeSpan.Zero);

    private readonly List<NetworkInterfaceInfo> _interfaces = [];
    private readonly List<RouteEntry> _routes = [];
    private readonly List<string> _searchSuffixes = [];
    private readonly List<NrptRule> _nrptRules = [];
    private List<VendorServiceStatus>? _vendorServices;
    private List<VendorEvent>? _vendorEvents;
    private string[] _captureErrors = [];
    private DateTimeOffset _capturedUtc = DefaultCapturedUtc;
    private ExecutionContextKind _context = ExecutionContextKind.Service;
    private bool _complete = true;

    // Deterministic identity of the n-th interface (1-based): 0000000n-0000-0000-0000-000000000000.
    public static Guid IdOf(int index) => new(index, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    // Deterministic LUID of the n-th interface (1-based): ethernet type in the top 16 bits, index in bits 24..47.
    public static ulong LuidOf(int index) => ((ulong)EthernetIfType << 48) | ((ulong)index << 24);

    private NetworkInterfaceInfo Current => _interfaces.Count > 0
        ? _interfaces[^1]
        : throw new InvalidOperationException("Call Interface(...) before using interface-level methods.");

    public SnapshotBuilder Context(ExecutionContextKind context)
    {
        _context = context;
        return this;
    }

    public SnapshotBuilder CapturedAt(DateTimeOffset capturedUtc)
    {
        _capturedUtc = capturedUtc;
        return this;
    }

    // Marks the snapshot as partial (Complete = false) with the given fixed capture error codes.
    public SnapshotBuilder Incomplete(params string[] captureErrors)
    {
        _complete = false;
        _captureErrors = captureErrors;
        return this;
    }

    public SnapshotBuilder Interface(string friendlyName, Guid? id = null, ulong? luid = null)
    {
        var index = _interfaces.Count + 1;
        _interfaces.Add(new NetworkInterfaceInfo(
            id ?? IdOf(index), luid ?? LuidOf(index), (uint)index, friendlyName, friendlyName, EthernetIfType, 0,
            OperStatus.Up, new IpFamilyState(true, 25, false), null, [], [], [], string.Empty, null));
        return this;
    }

    public SnapshotBuilder Edit(Func<NetworkInterfaceInfo, NetworkInterfaceInfo> change)
    {
        _interfaces[^1] = change(Current);
        return this;
    }

    public SnapshotBuilder Description(string description) => Edit(i => i with { Description = description });

    public SnapshotBuilder IfType(uint ifType, uint tunnelType = 0) => Edit(i => i with { IfType = ifType, TunnelType = tunnelType });

    public SnapshotBuilder Status(OperStatus status) => Edit(i => i with { OperStatus = status });

    // Marks the current interface as an NDIS filter module (MIB_IF_ROW2 FilterInterface).
    public SnapshotBuilder Filter() => Edit(i => i with { FilterInterface = true });

    // "10.20.0.5/24": host bits are allowed because this is an interface address, not a prefix.
    public SnapshotBuilder Address(string addressWithPrefix)
    {
        var parts = addressWithPrefix.Split('/');
        var address = new InterfaceAddress(IPAddress.Parse(parts[0]), int.Parse(parts[1], CultureInfo.InvariantCulture));
        return Edit(i => i with { Addresses = [.. i.Addresses, address] });
    }

    public SnapshotBuilder Gateway(params string[] gateways) =>
        Edit(i => i with { Gateways = [.. i.Gateways, .. gateways.Select(IPAddress.Parse)] });

    public SnapshotBuilder Dns(params string[] servers) =>
        Edit(i => i with { DnsServers = [.. i.DnsServers, .. servers.Select(IPAddress.Parse)] });

    public SnapshotBuilder DnsSuffix(string suffix) => Edit(i => i with { DnsSuffix = suffix });

    public SnapshotBuilder Ipv4(uint metric = 25, bool connected = true, bool disableDefaultRoutes = false) =>
        Edit(i => i with { Ipv4 = new IpFamilyState(connected, metric, disableDefaultRoutes) });

    public SnapshotBuilder Ipv6(uint metric = 25, bool connected = true, bool disableDefaultRoutes = false) =>
        Edit(i => i with { Ipv6 = new IpFamilyState(connected, metric, disableDefaultRoutes) });

    public SnapshotBuilder Category(NetworkCategory? category) => Edit(i => i with { Category = category });

    // Adds a route on the current interface (or on the given LUID, e.g. an orphan route). Next hop defaults to on-link
    // (0.0.0.0 / ::).
    public SnapshotBuilder Route(string destination, string? nextHop = null, uint metric = 0, uint ageSeconds = 3600, ulong? luid = null)
    {
        var prefix = Cidr.Parse(destination);
        var hop = nextHop is not null ? IPAddress.Parse(nextHop) : prefix.IsIpv4 ? IPAddress.Any : IPAddress.IPv6Any;
        return Route(new RouteEntry(prefix, hop, luid ?? Current.Luid, metric, NetMgmtProtocol, ManualOrigin, ageSeconds, false, false, false));
    }

    public SnapshotBuilder Route(RouteEntry route)
    {
        _routes.Add(route);
        return this;
    }

    public SnapshotBuilder DnsSearchSuffixes(params string[] suffixes)
    {
        _searchSuffixes.AddRange(suffixes);
        return this;
    }

    public SnapshotBuilder Nrpt(string[] namespaces, string[] servers, NrptSource source = NrptSource.GroupPolicy)
    {
        _nrptRules.Add(new NrptRule(namespaces, [.. servers.Select(IPAddress.Parse)], source));
        return this;
    }

    // The first call marks vendor services as captured (non-null).
    public SnapshotBuilder VendorService(string name, VendorServiceState state)
    {
        (_vendorServices ??= []).Add(new VendorServiceStatus(name, state));
        return this;
    }

    // The first call marks vendor events as captured (non-null).
    public SnapshotBuilder VendorEvent(int id, DateTimeOffset utc)
    {
        (_vendorEvents ??= []).Add(new VendorEvent(id, utc));
        return this;
    }

    public NetworkSnapshot Build() => new(
        NetworkSnapshot.CurrentSchemaVersion, _capturedUtc, _context, _complete, [.. _captureErrors],
        _interfaces.ToArray(), _routes.ToArray(), _searchSuffixes.ToArray(), _nrptRules.ToArray(),
        _vendorServices?.ToArray(), _vendorEvents?.ToArray());
}
