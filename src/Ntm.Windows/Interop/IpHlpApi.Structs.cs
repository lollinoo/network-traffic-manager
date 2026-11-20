using System.Runtime.InteropServices;

namespace Ntm.Windows.Interop;

// Blittable x64 layouts verified against the Windows SDK 10.0.26100 headers (netioapi.h, iptypes.h, nldef.h) and a read-only probe.
// BOOLEAN -> byte, enums -> int, NET_LUID -> ulong, fixed arrays -> [InlineArray].
[StructLayout(LayoutKind.Sequential)]
internal struct MIB_IPFORWARD_ROW2
{
    public ulong InterfaceLuid;
    public uint InterfaceIndex;
    public IP_ADDRESS_PREFIX DestinationPrefix;
    public SOCKADDR_INET NextHop;
    public byte SitePrefixLength;
    public uint ValidLifetime;
    public uint PreferredLifetime;
    public uint Metric;
    public int Protocol;
    public byte Loopback;
    public byte AutoconfigureAddress;
    public byte Publish;
    public byte Immortal;
    public uint Age;
    public int Origin;
}

// Header only: the rows start at IpHlpApi.TableRowsOffset (8), never at sizeof(header).
[StructLayout(LayoutKind.Sequential)]
internal struct MIB_IPFORWARD_TABLE2
{
    public uint NumEntries;
}

[StructLayout(LayoutKind.Sequential)]
internal struct MIB_IPINTERFACE_ROW
{
    public ushort Family;
    public ulong InterfaceLuid;
    public uint InterfaceIndex;
    public uint MaxReassemblySize;
    public ulong InterfaceIdentifier;
    public uint MinRouterAdvertisementInterval;
    public uint MaxRouterAdvertisementInterval;
    public byte AdvertisingEnabled;
    public byte ForwardingEnabled;
    public byte WeakHostSend;
    public byte WeakHostReceive;
    public byte UseAutomaticMetric;
    public byte UseNeighborUnreachabilityDetection;
    public byte ManagedAddressConfigurationSupported;
    public byte OtherStatefulConfigurationSupported;
    public byte AdvertiseDefaultRoute;
    public int RouterDiscoveryBehavior;
    public uint DadTransmits;
    public uint BaseReachableTime;
    public uint RetransmitTime;
    public uint PathMtuDiscoveryTimeout;
    public int LinkLocalAddressBehavior;
    public uint LinkLocalAddressTimeout;
    public UInts16 ZoneIndices;
    public uint SitePrefixLength;
    public uint Metric;
    public uint NlMtu;
    public byte Connected;
    public byte SupportsWakeUpPatterns;
    public byte SupportsNeighborDiscovery;
    public byte SupportsRouterDiscovery;
    public uint ReachableTime;
    public byte TransmitOffload;
    public byte ReceiveOffload;
    public byte DisableDefaultRoutes;
}

// Header only, same shape as MIB_IPFORWARD_TABLE2: rows start at IpHlpApi.TableRowsOffset.
[StructLayout(LayoutKind.Sequential)]
internal struct MIB_IPINTERFACE_TABLE
{
    public uint NumEntries;
}

// The inventory reads only identity, Type and InterfaceAndOperStatusFlags; the rest is declared to keep the 1352-byte stride.
[StructLayout(LayoutKind.Sequential)]
internal struct MIB_IF_ROW2
{
    public ulong InterfaceLuid;
    public uint InterfaceIndex;
    public Guid InterfaceGuid;
    public WChars257 Alias;
    public WChars257 Description;
    public uint PhysicalAddressLength;
    public Bytes32 PhysicalAddress;
    public Bytes32 PermanentPhysicalAddress;
    public uint Mtu;
    public uint Type;
    public int TunnelType;
    public int MediaType;
    public int PhysicalMediumType;
    public int AccessType;
    public int DirectionType;

    // BOOLEAN bit field: HardwareInterface, FilterInterface, ConnectorPresent, NotAuthenticated, NotMediaConnected, Paused,
    // LowPower, EndPointInterface (bit 0 to 7).
    public byte InterfaceAndOperStatusFlags;
    public int OperStatus;
    public int AdminStatus;
    public int MediaConnectState;
    public Guid NetworkGuid;
    public int ConnectionType;
    public ulong TransmitLinkSpeed;
    public ulong ReceiveLinkSpeed;

    // InOctets ... OutQLen: eighteen ULONG64 statistics, never read.
    public UInt64s18 Counters;
}

// Header only, same shape as MIB_IPFORWARD_TABLE2: rows start at IpHlpApi.TableRowsOffset.
[StructLayout(LayoutKind.Sequential)]
internal struct MIB_IF_TABLE2
{
    public uint NumEntries;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct IP_ADAPTER_UNICAST_ADDRESS
{
    public uint Length;
    public uint Flags;
    public IP_ADAPTER_UNICAST_ADDRESS* Next;
    public SOCKET_ADDRESS Address;
    public int PrefixOrigin;
    public int SuffixOrigin;
    public int DadState;
    public uint ValidLifetime;
    public uint PreferredLifetime;
    public uint LeaseLifetime;
    public byte OnLinkPrefixLength;
}

// Shared layout of IP_ADAPTER_DNS_SERVER_ADDRESS_XP, IP_ADAPTER_GATEWAY_ADDRESS_LH and IP_ADAPTER_WINS_SERVER_ADDRESS_LH.
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct IP_ADAPTER_SOCKADDR_NODE
{
    public uint Length;
    public uint Reserved;
    public IP_ADAPTER_SOCKADDR_NODE* Next;
    public SOCKET_ADDRESS Address;
}

// IP_ADAPTER_DNS_SUFFIX: Next pointer followed by WCHAR String[256]; the string starts right after the header (see IpHlpApi.SuffixString).
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct IP_ADAPTER_DNS_SUFFIX
{
    public IP_ADAPTER_DNS_SUFFIX* Next;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct IP_ADAPTER_ADDRESSES
{
    public uint Length;
    public uint IfIndex;
    public IP_ADAPTER_ADDRESSES* Next;
    public byte* AdapterName;
    public IP_ADAPTER_UNICAST_ADDRESS* FirstUnicastAddress;
    public void* FirstAnycastAddress;
    public void* FirstMulticastAddress;
    public IP_ADAPTER_SOCKADDR_NODE* FirstDnsServerAddress;
    public char* DnsSuffix;
    public char* Description;
    public char* FriendlyName;
    public Bytes8 PhysicalAddress;
    public uint PhysicalAddressLength;
    public uint Flags;
    public uint Mtu;
    public uint IfType;
    public int OperStatus;
    public uint Ipv6IfIndex;
    public UInts16 ZoneIndices;
    public void* FirstPrefix;
    public ulong TransmitLinkSpeed;
    public ulong ReceiveLinkSpeed;
    public IP_ADAPTER_SOCKADDR_NODE* FirstWinsServerAddress;
    public IP_ADAPTER_SOCKADDR_NODE* FirstGatewayAddress;
    public uint Ipv4Metric;
    public uint Ipv6Metric;
    public ulong Luid;
    public SOCKET_ADDRESS Dhcpv4Server;
    public uint CompartmentId;
    public Guid NetworkGuid;
    public int ConnectionType;
    public int TunnelType;
    public SOCKET_ADDRESS Dhcpv6Server;
    public Bytes130 Dhcpv6ClientDuid;
    public uint Dhcpv6ClientDuidLength;
    public uint Dhcpv6Iaid;
    public IP_ADAPTER_DNS_SUFFIX* FirstDnsSuffix;
}

internal static unsafe partial class IpHlpApi
{
    // MIB_*_TABLE2 / MIB_IPINTERFACE_TABLE: DWORD NumEntries, then the rows at the next 8-byte boundary (NET_LUID alignment).
    internal const int TableRowsOffset = 8;

    // IP_ADAPTER_ADDRESSES.Flags bits used by the inventory.
    internal const uint FlagDhcpv4Enabled = 0x4;
    internal const uint FlagIpv4Enabled = 0x80;
    internal const uint FlagIpv6Enabled = 0x100;

    internal static MIB_IPFORWARD_ROW2* Rows(MIB_IPFORWARD_TABLE2* table) => (MIB_IPFORWARD_ROW2*)((byte*)table + TableRowsOffset);

    internal static MIB_IPINTERFACE_ROW* Rows(MIB_IPINTERFACE_TABLE* table) => (MIB_IPINTERFACE_ROW*)((byte*)table + TableRowsOffset);

    // MIB_IF_ROW2.InterfaceAndOperStatusFlags bit used by the inventory.
    internal const byte IfFlagFilterInterface = 0x2;

    internal static MIB_IF_ROW2* Rows(MIB_IF_TABLE2* table) => (MIB_IF_ROW2*)((byte*)table + TableRowsOffset);

    // The suffix text of an IP_ADAPTER_DNS_SUFFIX node (null-terminated UTF-16 placed right after the Next pointer).
    internal static string SuffixString(IP_ADAPTER_DNS_SUFFIX* node) => new((char*)(node + 1));
}
