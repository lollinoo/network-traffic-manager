using System.Net;
using System.Text.Json.Serialization;
using Ntm.Core.Net;

namespace Ntm.Core.Inventory;

public enum ExecutionContextKind { Service, User }

// Windows maps IF_OPER_STATUS.
public enum OperStatus { Unknown, Up, Down, Testing, Dormant, NotPresent, LowerLayerDown }

// Equals NLM_NETWORK_CATEGORY 0, 1, 2.
public enum NetworkCategory { Public, Private, DomainAuthenticated }

public enum NrptSource { GroupPolicy, Local }

public enum VendorServiceState { NotInstalled, Stopped, Running, Unavailable }

public sealed record InterfaceAddress(IPAddress Address, int PrefixLength);

// A null IpFamilyState on the interface means the family is off.
public sealed record IpFamilyState(bool Connected, uint Metric, bool DisableDefaultRoutes);

// FilterInterface is MIB_IF_ROW2 InterfaceAndOperStatusFlags.FilterInterface: an NDIS filter module (QoS Packet Scheduler,
// WFP, Npcap, ...) bound to another adapter. Optional and written only when true, so snapshot files written before it existed
// still read (as false) and snapshots without filters keep their JSON and fingerprint.
public sealed record NetworkInterfaceInfo(
    Guid Id, ulong Luid, uint IfIndex, string FriendlyName, string Description, uint IfType, uint TunnelType,
    OperStatus OperStatus, IpFamilyState? Ipv4, IpFamilyState? Ipv6,
    IReadOnlyList<InterfaceAddress> Addresses, IReadOnlyList<IPAddress> Gateways,
    IReadOnlyList<IPAddress> DnsServers, string DnsSuffix, NetworkCategory? Category,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool FilterInterface = false);

// Protocol and Origin are raw MIB values.
public sealed record RouteEntry(
    Cidr Destination, IPAddress NextHop, ulong InterfaceLuid, uint Metric,
    uint Protocol, uint Origin, uint AgeSeconds, bool Loopback, bool Immortal, bool Publish);

public sealed record NrptRule(IReadOnlyList<string> Namespaces, IReadOnlyList<IPAddress> Servers, NrptSource Source);

public sealed record VendorServiceStatus(string Name, VendorServiceState State);

// Event IDs only, never message text.
public sealed record VendorEvent(int Id, DateTimeOffset Utc);

public sealed record NetworkSnapshot(
    int SchemaVersion, DateTimeOffset CapturedUtc, ExecutionContextKind Context, bool Complete,
    IReadOnlyList<string> CaptureErrors,
    IReadOnlyList<NetworkInterfaceInfo> Interfaces, IReadOnlyList<RouteEntry> Routes,
    IReadOnlyList<string> DnsSearchSuffixes, IReadOnlyList<NrptRule>? NrptRules,
    IReadOnlyList<VendorServiceStatus>? VendorServices, IReadOnlyList<VendorEvent>? VendorEvents)
{
    public const int CurrentSchemaVersion = 1;

    public NetworkInterfaceInfo? InterfaceByLuid(ulong luid) => Interfaces.FirstOrDefault(i => i.Luid == luid);

    public NetworkInterfaceInfo? InterfaceById(Guid id) => Interfaces.FirstOrDefault(i => i.Id == id);
}

public sealed record CaptureOptions(ExecutionContextKind Context, IReadOnlyList<string> VendorServiceNames, bool IncludeVendorEvents)
{
    public static CaptureOptions RoutesAndInterfacesOnly(ExecutionContextKind context) => new(context, [], false);
}

public sealed record BestRouteResult(bool Found, ulong InterfaceLuid, IPAddress? NextHop, IPAddress? SourceAddress, int NativeCode);
