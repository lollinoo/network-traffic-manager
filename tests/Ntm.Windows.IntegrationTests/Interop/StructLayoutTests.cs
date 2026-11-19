using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Ntm.Windows.Interop;

namespace Ntm.Windows.IntegrationTests.Interop;

public class StructLayoutTests
{
    [Theory]
    [InlineData(typeof(SOCKADDR_INET), 28)]
    [InlineData(typeof(SOCKET_ADDRESS), 16)]
    [InlineData(typeof(IP_ADDRESS_PREFIX), 32)]
    [InlineData(typeof(MIB_IPFORWARD_ROW2), 104)]
    [InlineData(typeof(MIB_IPINTERFACE_ROW), 168)]
    [InlineData(typeof(IP_ADAPTER_UNICAST_ADDRESS), 64)]
    [InlineData(typeof(IP_ADAPTER_SOCKADDR_NODE), 32)]
    [InlineData(typeof(IP_ADAPTER_ADDRESSES), 448)]
    [InlineData(typeof(Bytes8), 8)]
    [InlineData(typeof(Bytes16), 16)]
    [InlineData(typeof(UInts16), 64)]
    [InlineData(typeof(Bytes130), 130)]
    public void SizeOf_NativeStruct_MatchesWindowsSdk(Type type, int expected)
    {
        Assert.Equal(expected, SizeOf(type));
    }

    [Theory]
    [InlineData(nameof(MIB_IPFORWARD_ROW2.InterfaceLuid), 0)]
    [InlineData(nameof(MIB_IPFORWARD_ROW2.InterfaceIndex), 8)]
    [InlineData(nameof(MIB_IPFORWARD_ROW2.DestinationPrefix), 12)]
    [InlineData(nameof(MIB_IPFORWARD_ROW2.NextHop), 44)]
    [InlineData(nameof(MIB_IPFORWARD_ROW2.SitePrefixLength), 72)]
    [InlineData(nameof(MIB_IPFORWARD_ROW2.Metric), 84)]
    [InlineData(nameof(MIB_IPFORWARD_ROW2.Protocol), 88)]
    [InlineData(nameof(MIB_IPFORWARD_ROW2.Age), 96)]
    [InlineData(nameof(MIB_IPFORWARD_ROW2.Origin), 100)]
    public void OffsetOf_MibIpForwardRow2_MatchesWindowsSdk(string field, int expected)
    {
        Assert.Equal(expected, (int)Marshal.OffsetOf<MIB_IPFORWARD_ROW2>(field));
    }

    [Theory]
    [InlineData(nameof(MIB_IPINTERFACE_ROW.InterfaceLuid), 8)]
    [InlineData(nameof(MIB_IPINTERFACE_ROW.ZoneIndices), 80)]
    [InlineData(nameof(MIB_IPINTERFACE_ROW.Metric), 148)]
    [InlineData(nameof(MIB_IPINTERFACE_ROW.Connected), 156)]
    [InlineData(nameof(MIB_IPINTERFACE_ROW.DisableDefaultRoutes), 166)]
    public void OffsetOf_MibIpInterfaceRow_MatchesWindowsSdk(string field, int expected)
    {
        Assert.Equal(expected, (int)Marshal.OffsetOf<MIB_IPINTERFACE_ROW>(field));
    }

    [Theory]
    [InlineData(nameof(IP_ADAPTER_ADDRESSES.FirstUnicastAddress), 24)]
    [InlineData(nameof(IP_ADAPTER_ADDRESSES.FirstDnsServerAddress), 48)]
    [InlineData(nameof(IP_ADAPTER_ADDRESSES.FriendlyName), 72)]
    [InlineData(nameof(IP_ADAPTER_ADDRESSES.IfType), 100)]
    [InlineData(nameof(IP_ADAPTER_ADDRESSES.FirstGatewayAddress), 208)]
    [InlineData(nameof(IP_ADAPTER_ADDRESSES.Ipv4Metric), 216)]
    [InlineData(nameof(IP_ADAPTER_ADDRESSES.Luid), 224)]
    [InlineData(nameof(IP_ADAPTER_ADDRESSES.TunnelType), 272)]
    [InlineData(nameof(IP_ADAPTER_ADDRESSES.FirstDnsSuffix), 440)]
    public void OffsetOf_IpAdapterAddresses_MatchesWindowsSdk(string field, int expected)
    {
        Assert.Equal(expected, (int)Marshal.OffsetOf<IP_ADAPTER_ADDRESSES>(field));
    }

    [Theory]
    [InlineData(nameof(IP_ADAPTER_UNICAST_ADDRESS.Address), 16)]
    [InlineData(nameof(IP_ADAPTER_UNICAST_ADDRESS.PrefixOrigin), 32)]
    [InlineData(nameof(IP_ADAPTER_UNICAST_ADDRESS.OnLinkPrefixLength), 56)]
    public void OffsetOf_IpAdapterUnicastAddress_MatchesWindowsSdk(string field, int expected)
    {
        Assert.Equal(expected, (int)Marshal.OffsetOf<IP_ADAPTER_UNICAST_ADDRESS>(field));
    }

    [Theory]
    [InlineData(nameof(SOCKADDR_INET.si_family), 0)]
    [InlineData(nameof(SOCKADDR_INET.Ipv4Address), 4)]
    [InlineData(nameof(SOCKADDR_INET.Ipv6FlowInfo), 4)]
    [InlineData(nameof(SOCKADDR_INET.Ipv6Address), 8)]
    [InlineData(nameof(SOCKADDR_INET.Ipv6ScopeId), 24)]
    public void OffsetOf_SockAddrInet_MatchesWindowsSdk(string field, int expected)
    {
        Assert.Equal(expected, (int)Marshal.OffsetOf<SOCKADDR_INET>(field));
    }

    [Fact]
    public void RowsOffset_TableHeaders_IsEight()
    {
        Assert.Equal(8, IpHlpApi.TableRowsOffset);
        Assert.Equal(4, Unsafe.SizeOf<MIB_IPFORWARD_TABLE2>());
        Assert.Equal(4, Unsafe.SizeOf<MIB_IPINTERFACE_TABLE>());
    }

    [Fact]
    public void Describe_KnownAndUnknownCodes_ReturnsStableText()
    {
        Assert.Equal("ERROR_NOT_FOUND (1168)", Win32Error.Describe(Win32Error.NotFound));
        Assert.Equal("ERROR_OBJECT_ALREADY_EXISTS (5010)", Win32Error.Describe(Win32Error.ObjectAlreadyExists));
        Assert.Equal("WIN32_ERROR_4242 (4242)", Win32Error.Describe(4242));
    }

    [Fact]
    public void Constants_Win32Error_MatchWindowsValues()
    {
        Assert.Equal(
            [0, 2, 5, 6, 8, 50, 87, 111, 232, 1168, 1228, 1231, 5010],
            new[]
            {
                Win32Error.Success, Win32Error.FileNotFound, Win32Error.AccessDenied, Win32Error.InvalidHandle,
                Win32Error.NotEnoughMemory, Win32Error.NotSupported, Win32Error.InvalidParameter,
                Win32Error.BufferOverflow, Win32Error.NoData, Win32Error.NotFound, Win32Error.AddressNotAssociated,
                Win32Error.NetworkUnreachable, Win32Error.ObjectAlreadyExists,
            });
    }

    [Fact]
    public void IsSupportedProcess_On64BitTestHost_IsTrue()
    {
        Assert.True(InteropGuard.IsSupportedProcess);
    }

    [Theory]
    [InlineData(447u, false)]
    [InlineData(448u, true)]
    [InlineData(1000u, true)]
    public void IsAdapterNodeLengthValid_Boundary_Guards448(uint length, bool expected)
    {
        Assert.Equal(expected, InteropGuard.IsAdapterNodeLengthValid(length));
    }

    [Fact]
    [Trait("Category", "Integration")]
    public void GetAdaptersAddresses_RealOs_NodesPassTheLengthGuard()
    {
        // read-only live call: every node the OS returns must satisfy the 448-byte layout we compile against
        Assert.True(InteropGuard.IsSupportedProcess);
        Assert.Equal(0, InteropGuard.CountShortAdapterNodes());
    }

    private static int SizeOf(Type type)
    {
        return (int)typeof(Unsafe).GetMethod(nameof(Unsafe.SizeOf))!.MakeGenericMethod(type).Invoke(null, null)!;
    }
}
