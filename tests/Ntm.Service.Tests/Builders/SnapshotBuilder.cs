using System.Net;
using Ntm.Core.Inventory;
using Ntm.Core.Net;

namespace Ntm.Service.Tests.Builders;

// Deterministic NetworkSnapshot builder for service scenarios. new SnapshotBuilder().Build() is the healthy corporate
// picture that PolicyJsonBuilder.Active(...) is written for: a physical adapter on domain network X (default route, gateway,
// DNS, suffix) and the Ivanti tunnel adapter up with the protected Y prefix routed through it, a Running vendor service and no
// vendor events. VpnAssessor reads it as Connected/High and the G0 identity check confirms the physical adapter.
//
// Documentation ranges only: X 203.0.113.0/24 (physical), Y 198.51.100.0/24 (tunnel). Every method mutates and returns the
// builder; Edit* methods cover anything else. Build() copies, so one builder can produce several snapshots.
public sealed class SnapshotBuilder
{
    public const string PhysicalName = "Ethernet";
    public const string VpnName = "Ivanti Secure Access";
    public const string VpnDescription = "Ivanti Secure Access Virtual Adapter";
    public const string VpnServiceName = "PulseSecureService";
    public const string PhysicalAddress = "203.0.113.10";
    public const string PhysicalGateway = "203.0.113.1";
    public const string PhysicalDns = "203.0.113.2";
    public const string VpnAddress = "198.51.100.5";
    public const string VpnDns = "198.51.100.53";
    public const string DnsSuffix = "corp.example.invalid";
    public const string PhysicalPrefix = "203.0.113.0/24";
    public const string TunnelPrefix = "198.51.100.0/24";

    // Raw MIB values for the routes written by Route(): PROTO_IP_NETMGMT and NlroManual.
    private const uint NetMgmtProtocol = 3;
    private const uint ManualOrigin = 0;
    private const uint DefaultRouteAgeSeconds = 3600;

    // Same instant as the default policy "now" of PolicyJsonBuilder.Active.
    public static readonly DateTimeOffset DefaultNowUtc = new(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);

    public static readonly Guid PhysicalId = new("a1b2c3d4-0000-4000-8000-000000000001");
    public static readonly Guid VpnId = new("a1b2c3d4-0000-4000-8000-000000000002");

    // IF_TYPE_ETHERNET_CSMACD (6) and IF_TYPE_TUNNEL (131) in the top 16 bits, the index in bits 24..47.
    public const ulong PhysicalLuid = (6UL << 48) | (1UL << 24);
    public const ulong VpnLuid = (131UL << 48) | (2UL << 24);

    private readonly List<NetworkInterfaceInfo> _interfaces;
    private readonly List<RouteEntry> _routes;
    private readonly List<string> _searchSuffixes = [DnsSuffix];
    private readonly List<NrptRule> _nrptRules = [];
    private List<VendorServiceStatus>? _vendorServices = [new(VpnServiceName, VendorServiceState.Running)];
    private List<VendorEvent>? _vendorEvents = [];
    private string[] _captureErrors = [];
    private DateTimeOffset _capturedUtc = DefaultNowUtc;
    private ExecutionContextKind _context = ExecutionContextKind.Service;
    private bool _complete = true;

    public SnapshotBuilder()
    {
        _interfaces =
        [
            new NetworkInterfaceInfo(PhysicalId, PhysicalLuid, 1, PhysicalName, "Intel(R) Ethernet Connection", 6, 0, OperStatus.Up,
                new IpFamilyState(true, 25, false), null,
                [new InterfaceAddress(IPAddress.Parse(PhysicalAddress), 24)], [IPAddress.Parse(PhysicalGateway)],
                [IPAddress.Parse(PhysicalDns)], DnsSuffix, NetworkCategory.DomainAuthenticated),
            new NetworkInterfaceInfo(VpnId, VpnLuid, 2, VpnName, VpnDescription, 131, 0, OperStatus.Up,
                new IpFamilyState(true, 1, false), null,
                [new InterfaceAddress(IPAddress.Parse(VpnAddress), 24)], [], [IPAddress.Parse(VpnDns)], string.Empty, null),
        ];
        _routes =
        [
            Entry(PhysicalLuid, "0.0.0.0/0", PhysicalGateway, 0),
            Entry(PhysicalLuid, PhysicalPrefix, null, 0),
            Entry(VpnLuid, TunnelPrefix, null, 0),
        ];
    }

    public SnapshotBuilder AtUtc(DateTimeOffset capturedUtc)
    {
        _capturedUtc = capturedUtc;
        return this;
    }

    public SnapshotBuilder Context(ExecutionContextKind context)
    {
        _context = context;
        return this;
    }

    // Marks the snapshot as partial (Complete = false) with fixed capture error codes.
    public SnapshotBuilder Incomplete(params string[] captureErrors)
    {
        _complete = false;
        _captureErrors = captureErrors;
        return this;
    }

    public SnapshotBuilder EditPhysical(Func<NetworkInterfaceInfo, NetworkInterfaceInfo> change) => Edit(PhysicalId, change);

    // No-op when the VPN adapter was removed.
    public SnapshotBuilder EditVpn(Func<NetworkInterfaceInfo, NetworkInterfaceInfo> change) => Edit(VpnId, change);

    // The tunnel is down: adapter Down and its routes gone (VpnAssessor: Disconnected).
    public SnapshotBuilder VpnDown()
    {
        EditVpn(i => i with { OperStatus = OperStatus.Down });
        _routes.RemoveAll(r => r.InterfaceLuid == VpnLuid);
        return this;
    }

    // The tunnel adapter does not exist at all (VpnAssessor: Disconnected).
    public SnapshotBuilder WithoutVpn()
    {
        _interfaces.RemoveAll(i => i.Id == VpnId);
        _routes.RemoveAll(r => r.InterfaceLuid == VpnLuid);
        return this;
    }

    // Adds a route on the physical adapter (or on the given LUID). Next hop defaults to on-link (0.0.0.0).
    public SnapshotBuilder Route(string destination, string? nextHop = null, uint metric = 0, ulong? luid = null)
        => Route(Entry(luid ?? PhysicalLuid, destination, nextHop, metric));

    public SnapshotBuilder Route(RouteEntry route)
    {
        _routes.Add(route);
        return this;
    }

    // Removes every route to the destination (optionally only on one LUID), e.g. a route that Ivanti withdrew.
    public SnapshotBuilder WithoutRoute(string destination, ulong? luid = null)
    {
        var prefix = Cidr.Parse(destination);
        _routes.RemoveAll(r => r.Destination == prefix && (luid is null || r.InterfaceLuid == luid));
        return this;
    }

    public SnapshotBuilder Nrpt(string[] namespaces, string[] servers, NrptSource source = NrptSource.GroupPolicy)
    {
        _nrptRules.Add(new NrptRule(namespaces, [.. servers.Select(IPAddress.Parse)], source));
        return this;
    }

    // Replaces the state of the default vendor service (the policy lists none, so PulseSecureService is the one assessed).
    public SnapshotBuilder VendorService(VendorServiceState state, string name = VpnServiceName)
    {
        _vendorServices = [new VendorServiceStatus(name, state)];
        return this;
    }

    public SnapshotBuilder VendorEvent(int id, DateTimeOffset utc)
    {
        (_vendorEvents ??= []).Add(new VendorEvent(id, utc));
        return this;
    }

    // Vendor service and event data not captured (null), as when the capture options did not ask for them.
    public SnapshotBuilder WithoutVendorData()
    {
        _vendorServices = null;
        _vendorEvents = null;
        return this;
    }

    public NetworkSnapshot Build() => new(
        NetworkSnapshot.CurrentSchemaVersion, _capturedUtc, _context, _complete, [.. _captureErrors],
        _interfaces.ToArray(), _routes.ToArray(), _searchSuffixes.ToArray(), _nrptRules.ToArray(),
        _vendorServices?.ToArray(), _vendorEvents?.ToArray());

    private SnapshotBuilder Edit(Guid id, Func<NetworkInterfaceInfo, NetworkInterfaceInfo> change)
    {
        var index = _interfaces.FindIndex(i => i.Id == id);
        if (index >= 0)
        {
            _interfaces[index] = change(_interfaces[index]);
        }

        return this;
    }

    private static RouteEntry Entry(ulong luid, string destination, string? nextHop, uint metric) => new(
        Cidr.Parse(destination), nextHop is null ? IPAddress.Any : IPAddress.Parse(nextHop), luid, metric, NetMgmtProtocol,
        ManualOrigin, DefaultRouteAgeSeconds, false, false, false);
}
