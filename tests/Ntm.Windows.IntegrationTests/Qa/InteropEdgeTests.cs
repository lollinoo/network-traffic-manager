using System.Globalization;
using System.Net;
using System.Reflection;
using System.Runtime.InteropServices;
using Ntm.Core.Net;
using Ntm.Windows.Interop;
using Ntm.Windows.Inventory;

namespace Ntm.Windows.IntegrationTests.Qa;

// QA cycle 2 (M3 interop): hostile / boundary inputs for SockAddr, the hand-written IpHlpApi layouts, InlineArrays,
// Win32Error and InteropGuard. Pure unless marked Integration (read-only lookups only; nothing is ever written).
public class InteropEdgeTests
{
    private static byte[] RawBytes(in SOCKADDR_INET value) =>
        MemoryMarshal.AsBytes(new ReadOnlySpan<SOCKADDR_INET>(in value)).ToArray();

    private static byte[] RawIPv4(byte a, byte b, byte c, byte d, int length = 16)
    {
        var data = new byte[length];
        data[0] = 2;
        data[4] = a;
        data[5] = b;
        data[6] = c;
        data[7] = d;
        return data;
    }

    private static byte[] RawIPv6(IPAddress address, uint scope, int length = 28)
    {
        var data = new byte[length];
        data[0] = 23;
        address.GetAddressBytes().AsSpan(0, Math.Min(16, Math.Max(0, length - 8))).CopyTo(data.AsSpan(8));
        if (length >= 28)
        {
            BitConverter.TryWriteBytes(data.AsSpan(24, 4), scope);
        }

        return data;
    }

    // Builds a SOCKET_ADDRESS (pointer + declared length) over a pinned buffer without needing an unsafe context.
    private static IPAddress? ViaSocketAddress(byte[]? sockaddr, int declaredLength)
    {
        var handle = sockaddr is null ? default : GCHandle.Alloc(sockaddr, GCHandleType.Pinned);
        try
        {
            var raw = new byte[16];
            BitConverter.TryWriteBytes(raw.AsSpan(0, 8), sockaddr is null ? 0L : handle.AddrOfPinnedObject().ToInt64());
            BitConverter.TryWriteBytes(raw.AsSpan(8, 4), declaredLength);
            var value = MemoryMarshal.Read<SOCKET_ADDRESS>(raw);
            return SockAddr.ToIPAddress(in value);
        }
        finally
        {
            if (sockaddr is not null)
            {
                handle.Free();
            }
        }
    }

    // ---------------------------------------------------------------- SockAddr: families and hostile buffers

    [Theory]
    [InlineData(1)]
    [InlineData(3)]
    [InlineData(10)]
    [InlineData(22)]
    [InlineData(24)]
    [InlineData(0x0200)] // AF_INET byte-swapped
    [InlineData(0x1700)] // AF_INET6 byte-swapped
    [InlineData(0xFFFF)]
    public void ToIPAddress_GarbageFamily_ReturnsNullEvenWithPlausibleAddressBytes(int family)
    {
        var data = new byte[28];
        Array.Fill(data, (byte)0xAA);
        BitConverter.TryWriteBytes(data.AsSpan(0, 2), (ushort)family);

        Assert.Null(SockAddr.ToIPAddress(data));
    }

    [Fact]
    public void ToIPAddress_UnspecifiedFamilyWithGarbageBody_ReturnsNull()
    {
        var data = new byte[28];
        Array.Fill(data, (byte)0xFF);
        data[0] = 0;
        data[1] = 0;

        Assert.Null(SockAddr.ToIPAddress(data));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(7)]
    [InlineData(24)]
    public void IsZero_GarbageFamily_TreatedAsOnLink(int family)
    {
        var value = default(SOCKADDR_INET);
        value.si_family = (ushort)family;
        value.Ipv4Address = 0xDEADBEEF;

        // an unreadable next hop must not surface as a bogus gateway: IsZero is true and ToIPAddress is null
        Assert.True(SockAddr.IsZero(value));
        Assert.Null(SockAddr.ToIPAddress(value));
    }

    [Fact]
    public void IsZero_UnspecifiedFamilyWithNonZeroBytes_IsTrue()
    {
        var value = default(SOCKADDR_INET);
        value.Ipv4Address = 0x01020304;

        Assert.True(SockAddr.IsZero(value));
    }

    [Fact]
    public void IsZero_Ipv4FamilyIgnoresIpv6Area()
    {
        var value = SockAddr.FromIPv4(IPAddress.Any);
        value.Ipv6ScopeId = 0xFFFFFFFF;

        Assert.True(SockAddr.IsZero(value));
        Assert.Equal(IPAddress.Any, SockAddr.ToIPAddress(value));
    }

    [Fact]
    public void IsZero_Ipv6WithOnlyScopeOrFlowInfo_IsStillZeroAddress()
    {
        var scoped = SockAddr.FromIPv6(new IPAddress(new byte[16], 7));
        var flow = SockAddr.FromIPv6(IPAddress.IPv6Any);
        flow.Ipv6FlowInfo = 0xFFFFFFFF;

        Assert.True(SockAddr.IsZero(scoped));
        Assert.True(SockAddr.IsZero(flow));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(7)]
    [InlineData(15)]
    public void IsZero_Ipv6AnySingleNonZeroByte_IsFalse(int index)
    {
        var bytes = new byte[16];
        bytes[index] = 1;

        Assert.False(SockAddr.IsZero(SockAddr.FromIPv6(new IPAddress(bytes))));
    }

    [Fact]
    public void IsZero_Ipv4MappedZero_IsNotAnOnLinkMarker()
    {
        // ::ffff:0.0.0.0 has bytes 10 and 11 set, so it is a real (if useless) address, not on-link
        Assert.False(SockAddr.IsZero(SockAddr.FromIPv6(IPAddress.Parse("::ffff:0.0.0.0"))));
    }

    // ---------------------------------------------------------------- SockAddr: IPv6 scope, mapped, round trips

    [Theory]
    [InlineData(0u)]
    [InlineData(1u)]
    [InlineData(0x7FFFFFFFu)]
    [InlineData(0x80000000u)]
    [InlineData(uint.MaxValue)]
    public void FromIPv6_ScopeIdBoundaries_RoundTripWithoutSignOrTruncationLoss(uint scope)
    {
        var address = new IPAddress(IPAddress.Parse("fe80::abcd").GetAddressBytes(), scope);

        var value = SockAddr.FromIPv6(address);
        var back = SockAddr.ToIPAddress(value);

        Assert.Equal(scope, value.Ipv6ScopeId);
        Assert.NotNull(back);
        Assert.Equal((long)scope, back!.ScopeId);
        Assert.Equal(address, back);
    }

    [Fact]
    public void FromIPAddress_Ipv4MappedIpv6_StaysIpv6AndRoundTripsAsMapped()
    {
        var mapped = IPAddress.Parse("::ffff:10.1.2.3");

        var value = SockAddr.FromIPAddress(mapped);
        var back = SockAddr.ToIPAddress(value);

        Assert.Equal(SockAddr.AfInet6, value.si_family);
        Assert.NotNull(back);
        Assert.True(back!.IsIPv4MappedToIPv6);
        Assert.Equal(mapped, back);
    }

    [Fact]
    public void FromIPv4_Ipv4MappedIpv6_Throws()
    {
        Assert.ThrowsAny<ArgumentException>(() => SockAddr.FromIPv4(IPAddress.Parse("::ffff:10.1.2.3")));
    }

    [Fact]
    public void FromIPv6_Ipv4MappedIpv6_WritesTenZerosThenFfff()
    {
        var raw = RawBytes(SockAddr.FromIPv6(IPAddress.Parse("::ffff:1.2.3.4")));

        Assert.Equal(new byte[10], raw[8..18]);
        Assert.Equal<byte>([0xFF, 0xFF, 1, 2, 3, 4], raw[18..24]);
    }

    [Fact]
    public void FromIPv4_NullAddress_ThrowsArgumentNull()
    {
        Assert.Throws<ArgumentNullException>(() => SockAddr.FromIPv4(null!));
        Assert.Throws<ArgumentNullException>(() => SockAddr.FromIPv6(null!));
        Assert.Throws<ArgumentNullException>(() => SockAddr.FromIPAddress(null!));
    }

    [Theory]
    [InlineData("0.0.0.0")]
    [InlineData("127.0.0.1")]
    [InlineData("255.255.255.255")]
    [InlineData("::")]
    [InlineData("::1")]
    [InlineData("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")]
    [InlineData("2001:db8:0:0:1:0:0:1")]
    [InlineData("fe80::1%3")]
    public void FromIPAddress_ToIPAddress_RoundTripsEveryRepresentativeAddress(string text)
    {
        var address = IPAddress.Parse(text);

        Assert.Equal(address, SockAddr.ToIPAddress(SockAddr.FromIPAddress(address)));
    }

    // ---------------------------------------------------------------- SockAddr: byte-exact layout

    [Fact]
    public void FromIPv4_RawBytes_AreFamilyThenNetworkOrderAddressThenZeros()
    {
        var raw = RawBytes(SockAddr.FromIPv4(IPAddress.Parse("1.2.3.4")));

        Assert.Equal(28, raw.Length);
        Assert.Equal<byte>([2, 0, 0, 0, 1, 2, 3, 4], raw[..8]);
        Assert.Equal(new byte[20], raw[8..]);
    }

    [Fact]
    public void FromIPv6_RawBytes_FollowSockaddrIn6()
    {
        var address = new IPAddress(IPAddress.Parse("2001:db8::1").GetAddressBytes(), 0x01020304);

        var raw = RawBytes(SockAddr.FromIPv6(address));

        Assert.Equal<byte>([23, 0], raw[..2]);
        Assert.Equal<byte>([0, 0], raw[2..4]); // port
        Assert.Equal<byte>([0, 0, 0, 0], raw[4..8]); // flow info
        Assert.Equal(address.GetAddressBytes(), raw[8..24]);
        Assert.Equal<byte>([4, 3, 2, 1], raw[24..28]); // scope id, little endian
    }

    [Fact]
    public void ToIPAddress_StructReadFromRawSockaddrIn6_MatchesSpanReader()
    {
        var raw = RawIPv6(IPAddress.Parse("fe80::1:2:3:4"), 9);
        var value = MemoryMarshal.Read<SOCKADDR_INET>(raw);

        Assert.Equal(SockAddr.ToIPAddress(raw), SockAddr.ToIPAddress(value));
        Assert.Equal(9u, value.Ipv6ScopeId);
    }

    [Fact]
    public void ToIPAddress_PortAndFlowInfoAreIgnored()
    {
        var raw = RawIPv6(IPAddress.Parse("2001:db8::5"), 0);
        raw[2] = 0x12;
        raw[3] = 0x34;
        raw[4] = 0xFF;
        raw[5] = 0xFF;

        Assert.Equal(IPAddress.Parse("2001:db8::5"), SockAddr.ToIPAddress(raw));
    }

    // ---------------------------------------------------------------- SockAddr: truncation boundaries

    [Theory]
    [InlineData(24, 0)]
    [InlineData(25, 0)]
    [InlineData(27, 0)]
    public void ToIPAddress_Ipv6BetweenAddressEndAndFullLength_HasNoScopeAndNoOverread(int length, long expectedScope)
    {
        var raw = RawIPv6(IPAddress.Parse("fe80::77"), 0, length);
        Array.Fill(raw, (byte)0xFF, 24, length - 24);

        var address = SockAddr.ToIPAddress(raw);

        Assert.NotNull(address);
        Assert.Equal(expectedScope, address!.ScopeId);
    }

    [Fact]
    public void ToIPAddress_Ipv6Length23_ReturnsNull()
    {
        Assert.Null(SockAddr.ToIPAddress(RawIPv6(IPAddress.Parse("fe80::1"), 0, 23)));
    }

    [Fact]
    public void ToIPAddress_Ipv4ExactlyEightBytes_Reads()
    {
        Assert.Equal(IPAddress.Parse("9.8.7.6"), SockAddr.ToIPAddress(RawIPv4(9, 8, 7, 6, 8)));
    }

    [Fact]
    public void ToIPAddress_Ipv4SevenBytes_ReturnsNull()
    {
        Assert.Null(SockAddr.ToIPAddress(RawIPv4(9, 8, 7, 6, 8).AsSpan(0, 7)));
    }

    [Fact]
    public void ToIPAddress_OversizedBuffer_ReadsOnlyTheSockaddrPrefix()
    {
        var raw = RawIPv4(172, 16, 0, 9, 4096);
        Array.Fill(raw, (byte)0xEE, 16, raw.Length - 16);

        Assert.Equal(IPAddress.Parse("172.16.0.9"), SockAddr.ToIPAddress(raw));
    }

    [Fact]
    public void ToIPAddress_EmptySpan_ReturnsNull()
    {
        Assert.Null(SockAddr.ToIPAddress(ReadOnlySpan<byte>.Empty));
    }

    // ---------------------------------------------------------------- SockAddr: SOCKET_ADDRESS pointer + declared length

    [Fact]
    public void ToIPAddress_SocketAddressNullPointer_ReturnsNullEvenWithLength()
    {
        Assert.Null(ViaSocketAddress(null, 28));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(int.MinValue)]
    public void ToIPAddress_SocketAddressNonPositiveLength_ReturnsNull(int declared)
    {
        Assert.Null(ViaSocketAddress(RawIPv4(1, 2, 3, 4), declared));
    }

    [Fact]
    public void ToIPAddress_SocketAddressV4Length16_ReadsAddress()
    {
        Assert.Equal(IPAddress.Parse("1.2.3.4"), ViaSocketAddress(RawIPv4(1, 2, 3, 4), 16));
    }

    [Fact]
    public void ToIPAddress_SocketAddressDeclaredShorterThanFamilyNeeds_ReturnsNull()
    {
        // the buffer holds a full sockaddr, but the declared length (4) is the contract: never read past it
        Assert.Null(ViaSocketAddress(RawIPv4(1, 2, 3, 4), 4));
        Assert.Null(ViaSocketAddress(RawIPv6(IPAddress.Parse("fe80::1"), 5), 8));
        Assert.Null(ViaSocketAddress(RawIPv6(IPAddress.Parse("fe80::1"), 5), 23));
    }

    [Fact]
    public void ToIPAddress_SocketAddressV6DeclaredLength24Versus28_ScopeOnlyWhenDeclared()
    {
        var raw = RawIPv6(IPAddress.Parse("fe80::1"), 5);

        Assert.Equal(0, ViaSocketAddress(raw, 24)!.ScopeId);
        Assert.Equal(5, ViaSocketAddress(raw, 28)!.ScopeId);
    }

    // ---------------------------------------------------------------- struct layouts beyond the existing SDK-size checks

    [Fact]
    public void SizeOf_DnsSuffixAndTableHeaders_MatchSdk()
    {
        Assert.Equal(8, Marshal.SizeOf<IP_ADAPTER_DNS_SUFFIX>());
        Assert.Equal(4, Marshal.SizeOf<MIB_IPFORWARD_TABLE2>());
        Assert.Equal(4, Marshal.SizeOf<MIB_IPINTERFACE_TABLE>());
        Assert.Equal(104, Marshal.SizeOf<MIB_IPFORWARD_ROW2>());
        Assert.Equal(168, Marshal.SizeOf<MIB_IPINTERFACE_ROW>());
        Assert.Equal(448, Marshal.SizeOf<IP_ADAPTER_ADDRESSES>());
        Assert.Equal(28, Marshal.SizeOf<SOCKADDR_INET>());
    }

    [Theory]
    [InlineData(nameof(MIB_IPFORWARD_ROW2.SitePrefixLength), 72)]
    [InlineData(nameof(MIB_IPFORWARD_ROW2.ValidLifetime), 76)]
    [InlineData(nameof(MIB_IPFORWARD_ROW2.PreferredLifetime), 80)]
    [InlineData(nameof(MIB_IPFORWARD_ROW2.Loopback), 92)]
    [InlineData(nameof(MIB_IPFORWARD_ROW2.AutoconfigureAddress), 93)]
    [InlineData(nameof(MIB_IPFORWARD_ROW2.Publish), 94)]
    [InlineData(nameof(MIB_IPFORWARD_ROW2.Immortal), 95)]
    public void OffsetOf_MibIpForwardRow2Tail_MatchesWindowsSdk(string field, int expected)
    {
        Assert.Equal(expected, (int)Marshal.OffsetOf<MIB_IPFORWARD_ROW2>(field));
    }

    [Theory]
    [InlineData(nameof(IP_ADDRESS_PREFIX.Prefix), 0)]
    [InlineData(nameof(IP_ADDRESS_PREFIX.PrefixLength), 28)]
    public void OffsetOf_IpAddressPrefix_MatchesWindowsSdk(string field, int expected)
    {
        Assert.Equal(expected, (int)Marshal.OffsetOf<IP_ADDRESS_PREFIX>(field));
    }

    [Theory]
    [InlineData(nameof(IP_ADAPTER_ADDRESSES.IfIndex), 4)]
    [InlineData(nameof(IP_ADAPTER_ADDRESSES.Next), 8)]
    [InlineData(nameof(IP_ADAPTER_ADDRESSES.AdapterName), 16)]
    [InlineData(nameof(IP_ADAPTER_ADDRESSES.DnsSuffix), 56)]
    [InlineData(nameof(IP_ADAPTER_ADDRESSES.Description), 64)]
    [InlineData(nameof(IP_ADAPTER_ADDRESSES.PhysicalAddress), 80)]
    [InlineData(nameof(IP_ADAPTER_ADDRESSES.PhysicalAddressLength), 88)]
    [InlineData(nameof(IP_ADAPTER_ADDRESSES.Flags), 92)]
    [InlineData(nameof(IP_ADAPTER_ADDRESSES.Mtu), 96)]
    [InlineData(nameof(IP_ADAPTER_ADDRESSES.OperStatus), 104)]
    [InlineData(nameof(IP_ADAPTER_ADDRESSES.Ipv6IfIndex), 108)]
    [InlineData(nameof(IP_ADAPTER_ADDRESSES.ZoneIndices), 112)]
    [InlineData(nameof(IP_ADAPTER_ADDRESSES.FirstPrefix), 176)]
    [InlineData(nameof(IP_ADAPTER_ADDRESSES.TransmitLinkSpeed), 184)]
    [InlineData(nameof(IP_ADAPTER_ADDRESSES.ReceiveLinkSpeed), 192)]
    [InlineData(nameof(IP_ADAPTER_ADDRESSES.FirstWinsServerAddress), 200)]
    [InlineData(nameof(IP_ADAPTER_ADDRESSES.Ipv6Metric), 220)]
    [InlineData(nameof(IP_ADAPTER_ADDRESSES.Dhcpv4Server), 232)]
    [InlineData(nameof(IP_ADAPTER_ADDRESSES.CompartmentId), 248)]
    [InlineData(nameof(IP_ADAPTER_ADDRESSES.NetworkGuid), 252)]
    [InlineData(nameof(IP_ADAPTER_ADDRESSES.ConnectionType), 268)]
    [InlineData(nameof(IP_ADAPTER_ADDRESSES.Dhcpv6Server), 280)]
    [InlineData(nameof(IP_ADAPTER_ADDRESSES.Dhcpv6ClientDuid), 296)]
    [InlineData(nameof(IP_ADAPTER_ADDRESSES.Dhcpv6ClientDuidLength), 428)]
    [InlineData(nameof(IP_ADAPTER_ADDRESSES.Dhcpv6Iaid), 432)]
    public void OffsetOf_IpAdapterAddressesRemainder_MatchesWindowsSdk(string field, int expected)
    {
        Assert.Equal(expected, (int)Marshal.OffsetOf<IP_ADAPTER_ADDRESSES>(field));
    }

    [Theory]
    [InlineData(nameof(MIB_IPINTERFACE_ROW.Family), 0)]
    [InlineData(nameof(MIB_IPINTERFACE_ROW.InterfaceIndex), 16)]
    [InlineData(nameof(MIB_IPINTERFACE_ROW.InterfaceIdentifier), 24)]
    [InlineData(nameof(MIB_IPINTERFACE_ROW.AdvertisingEnabled), 40)]
    [InlineData(nameof(MIB_IPINTERFACE_ROW.AdvertiseDefaultRoute), 48)]
    [InlineData(nameof(MIB_IPINTERFACE_ROW.RouterDiscoveryBehavior), 52)]
    [InlineData(nameof(MIB_IPINTERFACE_ROW.LinkLocalAddressTimeout), 76)]
    [InlineData(nameof(MIB_IPINTERFACE_ROW.SitePrefixLength), 144)]
    [InlineData(nameof(MIB_IPINTERFACE_ROW.NlMtu), 152)]
    [InlineData(nameof(MIB_IPINTERFACE_ROW.ReachableTime), 160)]
    [InlineData(nameof(MIB_IPINTERFACE_ROW.TransmitOffload), 164)]
    public void OffsetOf_MibIpInterfaceRowRemainder_MatchesWindowsSdk(string field, int expected)
    {
        Assert.Equal(expected, (int)Marshal.OffsetOf<MIB_IPINTERFACE_ROW>(field));
    }

    [Theory]
    [InlineData(nameof(IP_ADAPTER_UNICAST_ADDRESS.Flags), 4)]
    [InlineData(nameof(IP_ADAPTER_UNICAST_ADDRESS.Next), 8)]
    [InlineData(nameof(IP_ADAPTER_UNICAST_ADDRESS.DadState), 40)]
    [InlineData(nameof(IP_ADAPTER_UNICAST_ADDRESS.ValidLifetime), 44)]
    [InlineData(nameof(IP_ADAPTER_UNICAST_ADDRESS.PreferredLifetime), 48)]
    [InlineData(nameof(IP_ADAPTER_UNICAST_ADDRESS.LeaseLifetime), 52)]
    public void OffsetOf_IpAdapterUnicastAddressRemainder_MatchesWindowsSdk(string field, int expected)
    {
        Assert.Equal(expected, (int)Marshal.OffsetOf<IP_ADAPTER_UNICAST_ADDRESS>(field));
    }

    [Theory]
    [InlineData(nameof(IP_ADAPTER_SOCKADDR_NODE.Next), 8)]
    [InlineData(nameof(IP_ADAPTER_SOCKADDR_NODE.Address), 16)]
    public void OffsetOf_IpAdapterSockaddrNode_MatchesWindowsSdk(string field, int expected)
    {
        Assert.Equal(expected, (int)Marshal.OffsetOf<IP_ADAPTER_SOCKADDR_NODE>(field));
    }

    [Fact]
    public void OffsetOf_SocketAddressLength_IsEight()
    {
        Assert.Equal(8, (int)Marshal.OffsetOf<SOCKET_ADDRESS>(nameof(SOCKET_ADDRESS.iSockaddrLength)));
    }

    // ---------------------------------------------------------------- raw-byte decoding of the native rows

    [Theory]
    [InlineData((byte)0)]
    [InlineData((byte)8)]
    [InlineData((byte)32)]
    [InlineData((byte)128)]
    [InlineData((byte)129)]
    [InlineData((byte)255)]
    public void Decode_ForwardRowPrefixLength_IsUnsignedByteAtOffset40(byte prefixLength)
    {
        var buffer = new byte[104];
        buffer[40] = prefixLength;

        var row = MemoryMarshal.Read<MIB_IPFORWARD_ROW2>(buffer);

        // a value above 127 must not turn negative or wrap: the byte is read as is and range-checked by the mapper
        Assert.Equal(prefixLength, row.DestinationPrefix.PrefixLength);
    }

    [Theory]
    [InlineData(0UL)]
    [InlineData(1UL)]
    [InlineData(0x0006_0000_0000_0000UL)]
    [InlineData(ulong.MaxValue)]
    public void Decode_ForwardRowLuid_IsFullUnsigned64BitAtOffset0(ulong luid)
    {
        var buffer = new byte[104];
        BitConverter.TryWriteBytes(buffer.AsSpan(0, 8), luid);

        Assert.Equal(luid, MemoryMarshal.Read<MIB_IPFORWARD_ROW2>(buffer).InterfaceLuid);
    }

    [Fact]
    public void Decode_ForwardRow_EveryFieldLandsAtItsSdkOffset()
    {
        var buffer = new byte[104];
        BitConverter.TryWriteBytes(buffer.AsSpan(0, 8), 0x1122334455667788UL);
        BitConverter.TryWriteBytes(buffer.AsSpan(8, 4), 11u); // InterfaceIndex
        RawIPv4(10, 1, 0, 0, 28).CopyTo(buffer, 12); // DestinationPrefix.Prefix
        buffer[40] = 16; // DestinationPrefix.PrefixLength
        RawIPv4(10, 9, 0, 1, 28).CopyTo(buffer, 44); // NextHop
        buffer[72] = 5; // SitePrefixLength
        BitConverter.TryWriteBytes(buffer.AsSpan(76, 4), 0xFFFFFFFFu); // ValidLifetime
        BitConverter.TryWriteBytes(buffer.AsSpan(80, 4), 0xFFFFFFFEu); // PreferredLifetime
        BitConverter.TryWriteBytes(buffer.AsSpan(84, 4), 77u); // Metric
        BitConverter.TryWriteBytes(buffer.AsSpan(88, 4), 3); // Protocol
        buffer[92] = 1; // Loopback
        buffer[93] = 0; // AutoconfigureAddress
        buffer[94] = 1; // Publish
        buffer[95] = 1; // Immortal
        BitConverter.TryWriteBytes(buffer.AsSpan(96, 4), 4000u); // Age
        BitConverter.TryWriteBytes(buffer.AsSpan(100, 4), 2); // Origin

        var row = MemoryMarshal.Read<MIB_IPFORWARD_ROW2>(buffer);

        Assert.Equal(0x1122334455667788UL, row.InterfaceLuid);
        Assert.Equal(11u, row.InterfaceIndex);
        Assert.Equal(IPAddress.Parse("10.1.0.0"), SockAddr.ToIPAddress(row.DestinationPrefix.Prefix));
        Assert.Equal(16, row.DestinationPrefix.PrefixLength);
        Assert.Equal(IPAddress.Parse("10.9.0.1"), SockAddr.ToIPAddress(row.NextHop));
        Assert.Equal(5, row.SitePrefixLength);
        Assert.Equal(0xFFFFFFFFu, row.ValidLifetime);
        Assert.Equal(0xFFFFFFFEu, row.PreferredLifetime);
        Assert.Equal(77u, row.Metric);
        Assert.Equal(3, row.Protocol);
        Assert.Equal(1, row.Loopback);
        Assert.Equal(0, row.AutoconfigureAddress);
        Assert.Equal(1, row.Publish);
        Assert.Equal(1, row.Immortal);
        Assert.Equal(4000u, row.Age);
        Assert.Equal(2, row.Origin);
    }

    [Fact]
    public void Decode_InterfaceRow_FieldsAndZoneIndicesLandAtSdkOffsets()
    {
        var buffer = new byte[168];
        BitConverter.TryWriteBytes(buffer.AsSpan(0, 2), (ushort)23); // Family
        BitConverter.TryWriteBytes(buffer.AsSpan(8, 8), 0x0006_0000_0000_0000UL); // InterfaceLuid
        BitConverter.TryWriteBytes(buffer.AsSpan(16, 4), 9u); // InterfaceIndex
        BitConverter.TryWriteBytes(buffer.AsSpan(80, 4), 101u); // ZoneIndices[0]
        BitConverter.TryWriteBytes(buffer.AsSpan(140, 4), 115u); // ZoneIndices[15]
        BitConverter.TryWriteBytes(buffer.AsSpan(148, 4), 35u); // Metric
        buffer[156] = 1; // Connected
        buffer[166] = 1; // DisableDefaultRoutes

        var row = MemoryMarshal.Read<MIB_IPINTERFACE_ROW>(buffer);
        ReadOnlySpan<uint> zones = row.ZoneIndices;

        Assert.Equal(23, row.Family);
        Assert.Equal(0x0006_0000_0000_0000UL, row.InterfaceLuid);
        Assert.Equal(9u, row.InterfaceIndex);
        Assert.Equal(16, zones.Length);
        Assert.Equal(101u, zones[0]);
        Assert.Equal(115u, zones[15]);
        Assert.Equal(35u, row.Metric);
        Assert.Equal(1, row.Connected);
        Assert.Equal(1, row.DisableDefaultRoutes);
    }

    [Fact]
    public void Decode_AdapterNode_FieldsLandAtSdkOffsetsAndLengthPassesGuard()
    {
        var guid = Guid.Parse("11111111-2222-3333-4444-555555555555");
        var buffer = new byte[448];
        BitConverter.TryWriteBytes(buffer.AsSpan(0, 4), 448u); // Length
        BitConverter.TryWriteBytes(buffer.AsSpan(4, 4), 12u); // IfIndex
        buffer[80] = 0xAA; // PhysicalAddress[0]
        buffer[87] = 0xBB; // PhysicalAddress[7]
        BitConverter.TryWriteBytes(buffer.AsSpan(88, 4), 6u); // PhysicalAddressLength
        BitConverter.TryWriteBytes(buffer.AsSpan(92, 4), 0x184u); // Flags
        BitConverter.TryWriteBytes(buffer.AsSpan(100, 4), 71u); // IfType
        BitConverter.TryWriteBytes(buffer.AsSpan(104, 4), 1); // OperStatus
        BitConverter.TryWriteBytes(buffer.AsSpan(108, 4), 12u); // Ipv6IfIndex
        BitConverter.TryWriteBytes(buffer.AsSpan(216, 4), 25u); // Ipv4Metric
        BitConverter.TryWriteBytes(buffer.AsSpan(220, 4), 35u); // Ipv6Metric
        BitConverter.TryWriteBytes(buffer.AsSpan(224, 8), ulong.MaxValue); // Luid
        BitConverter.TryWriteBytes(buffer.AsSpan(248, 4), 1u); // CompartmentId
        guid.TryWriteBytes(buffer.AsSpan(252, 16)); // NetworkGuid
        BitConverter.TryWriteBytes(buffer.AsSpan(268, 4), 1); // ConnectionType
        BitConverter.TryWriteBytes(buffer.AsSpan(272, 4), 11); // TunnelType
        buffer[296] = 0xCC; // Dhcpv6ClientDuid[0]
        buffer[425] = 0xDD; // Dhcpv6ClientDuid[129]
        BitConverter.TryWriteBytes(buffer.AsSpan(428, 4), 14u); // Dhcpv6ClientDuidLength
        BitConverter.TryWriteBytes(buffer.AsSpan(432, 4), 0xCAFEu); // Dhcpv6Iaid

        var node = MemoryMarshal.Read<IP_ADAPTER_ADDRESSES>(buffer);
        ReadOnlySpan<byte> mac = node.PhysicalAddress;
        ReadOnlySpan<byte> duid = node.Dhcpv6ClientDuid;

        Assert.Equal(448u, node.Length);
        Assert.True(InteropGuard.IsAdapterNodeLengthValid(node.Length));
        Assert.Equal(12u, node.IfIndex);
        Assert.Equal(0xAA, mac[0]);
        Assert.Equal(0xBB, mac[7]);
        Assert.Equal(6u, node.PhysicalAddressLength);
        Assert.Equal(IpHlpApi.FlagIpv4Enabled | IpHlpApi.FlagIpv6Enabled | IpHlpApi.FlagDhcpv4Enabled, node.Flags);
        Assert.Equal(71u, node.IfType);
        Assert.Equal(1, node.OperStatus);
        Assert.Equal(12u, node.Ipv6IfIndex);
        Assert.Equal(25u, node.Ipv4Metric);
        Assert.Equal(35u, node.Ipv6Metric);
        Assert.Equal(ulong.MaxValue, node.Luid);
        Assert.Equal(1u, node.CompartmentId);
        Assert.Equal(guid, node.NetworkGuid);
        Assert.Equal(1, node.ConnectionType);
        Assert.Equal(11, node.TunnelType);
        Assert.Equal(130, duid.Length);
        Assert.Equal(0xCC, duid[0]);
        Assert.Equal(0xDD, duid[129]);
        Assert.Equal(14u, node.Dhcpv6ClientDuidLength);
        Assert.Equal(0xCAFEu, node.Dhcpv6Iaid);
    }

    [Fact]
    public void FlagConstants_AdapterFlags_AreDistinctSingleBits()
    {
        uint[] flags = [IpHlpApi.FlagDhcpv4Enabled, IpHlpApi.FlagIpv4Enabled, IpHlpApi.FlagIpv6Enabled];

        Assert.All(flags, f => Assert.Equal(1u, uint.PopCount(f)));
        Assert.Equal(3, flags.Distinct().Count());
    }

    // ---------------------------------------------------------------- InlineArrays

    [Fact]
    public void InlineArrays_Lengths_MatchNativeFixedArrays()
    {
        Bytes8 b8 = default;
        Bytes16 b16 = default;
        UInts16 u16 = default;
        Bytes130 b130 = default;

        Assert.Equal(8, ((ReadOnlySpan<byte>)b8).Length);
        Assert.Equal(16, ((ReadOnlySpan<byte>)b16).Length);
        Assert.Equal(16, ((ReadOnlySpan<uint>)u16).Length);
        Assert.Equal(130, ((ReadOnlySpan<byte>)b130).Length);
    }

    [Fact]
    public void InlineArrays_DefaultValue_IsAllZero()
    {
        Bytes130 b130 = default;
        UInts16 u16 = default;

        Assert.True(((ReadOnlySpan<byte>)b130).IndexOfAnyExcept((byte)0) < 0);
        Assert.True(((ReadOnlySpan<uint>)u16).IndexOfAnyExcept(0u) < 0);
    }

    [Fact]
    public void InlineArrays_WriteThroughSpan_IsVisibleThroughIndexerAndRawBytes()
    {
        Bytes16 value = default;
        Span<byte> span = value;
        span[0] = 0x11;
        span[15] = 0x99;

        Assert.Equal(0x11, value[0]);
        Assert.Equal(0x99, value[15]);
        Assert.Throws<IndexOutOfRangeException>(() =>
        {
            Bytes16 local = default;
            var outOfRange = int.Parse("16", CultureInfo.InvariantCulture);
            return local[outOfRange];
        });
    }

    [Fact]
    public void InlineArrays_Ipv6Address_HoldsAllSixteenBytesWithoutNeighbourBleed()
    {
        var address = new IPAddress([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16], 0);

        var value = SockAddr.FromIPv6(address);
        ReadOnlySpan<byte> stored = value.Ipv6Address;

        Assert.Equal(address.GetAddressBytes(), stored.ToArray());
        Assert.Equal(0u, value.Ipv6ScopeId);
        Assert.Equal(0u, value.Ipv6FlowInfo);
    }

    // ---------------------------------------------------------------- Win32Error

    [Theory]
    [InlineData(5, "ERROR_ACCESS_DENIED (5)")]
    [InlineData(87, "ERROR_INVALID_PARAMETER (87)")]
    [InlineData(1168, "ERROR_NOT_FOUND (1168)")]
    [InlineData(5010, "ERROR_OBJECT_ALREADY_EXISTS (5010)")]
    [InlineData(0, "ERROR_SUCCESS (0)")]
    [InlineData(111, "ERROR_BUFFER_OVERFLOW (111)")]
    [InlineData(232, "ERROR_NO_DATA (232)")]
    [InlineData(50, "ERROR_NOT_SUPPORTED (50)")]
    public void Describe_KnownCodes_UseTheWin32SymbolicName(int code, string expected)
    {
        Assert.Equal(expected, Win32Error.Describe(code));
    }

    [Theory]
    [InlineData(1, "WIN32_ERROR_1 (1)")]
    [InlineData(86, "WIN32_ERROR_86 (86)")]
    [InlineData(88, "WIN32_ERROR_88 (88)")]
    [InlineData(1169, "WIN32_ERROR_1169 (1169)")]
    [InlineData(5011, "WIN32_ERROR_5011 (5011)")]
    [InlineData(-1, "WIN32_ERROR_-1 (-1)")]
    [InlineData(int.MaxValue, "WIN32_ERROR_2147483647 (2147483647)")]
    [InlineData(int.MinValue, "WIN32_ERROR_-2147483648 (-2147483648)")]
    public void Describe_UnknownOrNeighbouringCodes_FallBackToNumericForm(int code, string expected)
    {
        Assert.Equal(expected, Win32Error.Describe(code));
    }

    [Fact]
    public void Describe_NativeStatusAboveIntMax_CastToIntStaysReadable()
    {
        // the native imports return uint; callers cast to int, so 0x80070005 (E_ACCESSDENIED as HRESULT) is negative here
        var code = unchecked((int)0x80070005u);

        Assert.Equal("WIN32_ERROR_-2147024891 (-2147024891)", Win32Error.Describe(code));
    }

    [Theory]
    [InlineData("sv-SE")]
    [InlineData("fa-IR")]
    [InlineData("ar-SA")]
    [InlineData("it-IT")]
    public void Describe_NegativeCodeUnderForeignCulture_IsCultureInvariant(string cultureName)
    {
        var previous = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo(cultureName);

            Assert.Equal("WIN32_ERROR_-5 (-5)", Win32Error.Describe(-5));
            Assert.Equal("ERROR_NOT_FOUND (1168)", Win32Error.Describe(1168));
            Assert.Equal("WIN32_ERROR_1234567 (1234567)", Win32Error.Describe(1234567));
        }
        finally
        {
            CultureInfo.CurrentCulture = previous;
        }
    }

    [Fact]
    public void Describe_EveryDeclaredConstant_HasAUniqueSymbolicNameNotTheFallback()
    {
        var constants = typeof(Win32Error)
            .GetFields(BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic)
            .Where(f => f.IsLiteral && f.FieldType == typeof(int))
            .Select(f => (Name: f.Name, Code: (int)f.GetRawConstantValue()!))
            .ToList();

        Assert.True(constants.Count >= 13, "the documented constant set shrank");
        Assert.Equal(constants.Count, constants.Select(c => c.Code).Distinct().Count());

        var described = constants.Select(c => Win32Error.Describe(c.Code)).ToList();
        Assert.All(described, text => Assert.StartsWith("ERROR_", text, StringComparison.Ordinal));
        Assert.Equal(described.Count, described.Distinct().Count());
        Assert.All(constants, c => Assert.EndsWith($"({c.Code})", Win32Error.Describe(c.Code), StringComparison.Ordinal));
    }

    // ---------------------------------------------------------------- InteropGuard

    [Theory]
    [InlineData(0u, false)]
    [InlineData(1u, false)]
    [InlineData(280u, false)]
    [InlineData(440u, false)]
    [InlineData(447u, false)]
    [InlineData(448u, true)]
    [InlineData(449u, true)]
    [InlineData(uint.MaxValue, true)]
    public void IsAdapterNodeLengthValid_ExtremeLengths_OnlyAtOrAboveCompiledSize(uint length, bool expected)
    {
        Assert.Equal(expected, InteropGuard.IsAdapterNodeLengthValid(length));
    }

    [Fact]
    public void IsAdapterNodeLengthValid_UsesTheCompiledStructSize()
    {
        var size = (uint)Marshal.SizeOf<IP_ADAPTER_ADDRESSES>();

        Assert.False(InteropGuard.IsAdapterNodeLengthValid(size - 1));
        Assert.True(InteropGuard.IsAdapterNodeLengthValid(size));
    }

    [Fact]
    public void IsSupportedProcess_MatchesRuntimePointerWidth()
    {
        Assert.Equal(IntPtr.Size == 8, InteropGuard.IsSupportedProcess);
    }

    // ---------------------------------------------------------------- SnapshotMapper.MapRoutes: prefix and address edge cases

    private static RouteRecord Record(IPAddress? destination, int prefix, IPAddress? nextHop = null, ulong luid = 0x0006_0000_0000_0001UL) =>
        new(luid, destination, prefix, nextHop, 25, 3, 0, 120, false, false, false);

    [Theory]
    [InlineData("0.0.0.0", 0)]
    [InlineData("10.1.2.3", 32)]
    [InlineData("::", 0)]
    [InlineData("2001:db8::1", 128)]
    public void MapRoutes_BoundaryPrefixLengths_AreKeptAndCanonical(string address, int prefix)
    {
        var (routes, nonCanonical) = SnapshotMapper.MapRoutes([Record(IPAddress.Parse(address), prefix)]);

        var route = Assert.Single(routes);
        Assert.False(nonCanonical);
        Assert.Equal(prefix, route.Destination.PrefixLength);
        Assert.Equal(IPAddress.Parse(address), route.Destination.Network);
    }

    [Theory]
    [InlineData("10.0.0.0", 33)]
    [InlineData("10.0.0.0", 128)]
    [InlineData("10.0.0.0", 255)]
    [InlineData("10.0.0.0", -1)]
    [InlineData("2001:db8::", 129)]
    [InlineData("2001:db8::", 255)]
    [InlineData("2001:db8::", -1)]
    [InlineData("::", int.MaxValue)]
    [InlineData("::", int.MinValue)]
    public void MapRoutes_PrefixBeyondFamilyRange_DroppedAndFlaggedNonCanonical(string address, int prefix)
    {
        var (routes, nonCanonical) = SnapshotMapper.MapRoutes([Record(IPAddress.Parse(address), prefix)]);

        Assert.Empty(routes);
        Assert.True(nonCanonical);
    }

    [Fact]
    public void MapRoutes_NullDestination_DroppedAndFlagged()
    {
        var (routes, nonCanonical) = SnapshotMapper.MapRoutes([Record(null, 24)]);

        Assert.Empty(routes);
        Assert.True(nonCanonical);
    }

    [Fact]
    public void MapRoutes_Ipv4MappedIpv6Destination_DroppedAndFlagged()
    {
        var (routes, nonCanonical) = SnapshotMapper.MapRoutes([Record(IPAddress.Parse("::ffff:10.0.0.0"), 104)]);

        Assert.Empty(routes);
        Assert.True(nonCanonical);
    }

    [Fact]
    public void MapRoutes_HostBitsSet_KeptMaskedAndFlagged()
    {
        var (routes, nonCanonical) = SnapshotMapper.MapRoutes([Record(IPAddress.Parse("10.1.2.3"), 16)]);

        var route = Assert.Single(routes);
        Assert.True(nonCanonical);
        Assert.Equal(Cidr.Parse("10.1.0.0/16"), route.Destination);
    }

    [Fact]
    public void MapRoutes_ScopedIpv6Destination_ScopeIgnoredAndStillCanonical()
    {
        var destination = new IPAddress(IPAddress.Parse("fe80::").GetAddressBytes(), 7);

        var (routes, nonCanonical) = SnapshotMapper.MapRoutes([Record(destination, 64)]);

        var route = Assert.Single(routes);
        Assert.False(nonCanonical);
        Assert.Equal(Cidr.Parse("fe80::/64"), route.Destination);
    }

    [Fact]
    public void MapRoutes_LuidZero_IsPassedThroughNotDropped()
    {
        var (routes, _) = SnapshotMapper.MapRoutes([Record(IPAddress.Parse("10.0.0.0"), 8, luid: 0)]);

        Assert.Equal(0UL, Assert.Single(routes).InterfaceLuid);
    }

    [Fact]
    public void MapRoutes_NullNextHop_BecomesFamilyAppropriateOnLinkAddress()
    {
        var (routes, _) = SnapshotMapper.MapRoutes(
        [
            Record(IPAddress.Parse("10.0.0.0"), 8),
            Record(IPAddress.Parse("2001:db8::"), 32),
        ]);

        Assert.Equal(IPAddress.Any, routes[0].NextHop);
        Assert.Equal(IPAddress.IPv6Any, routes[1].NextHop);
    }

    [Fact]
    public void MapRoutes_BadRecordsBetweenGoodOnes_DoNotStopTheScan()
    {
        var (routes, nonCanonical) = SnapshotMapper.MapRoutes(
        [
            Record(IPAddress.Parse("10.0.0.0"), 8),
            Record(IPAddress.Parse("10.0.0.0"), 99),
            Record(null, 0),
            Record(IPAddress.Parse("192.168.0.0"), 16),
        ]);

        Assert.Equal(2, routes.Count);
        Assert.True(nonCanonical);
        Assert.Equal(Cidr.Parse("192.168.0.0/16"), routes[1].Destination);
    }

    [Fact]
    public void MapRoutes_EmptyInput_ReturnsEmptyAndCanonical()
    {
        var (routes, nonCanonical) = SnapshotMapper.MapRoutes([]);

        Assert.Empty(routes);
        Assert.False(nonCanonical);
    }

    [Fact]
    public void MapRoutes_NullInput_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => SnapshotMapper.MapRoutes(null!));
    }

    [Fact]
    public void MapRoutes_RawMibValues_ArePassedThroughUnchanged()
    {
        var record = new RouteRecord(9, IPAddress.Parse("10.0.0.0"), 8, IPAddress.Parse("10.0.0.1"), uint.MaxValue, 99, 77, uint.MaxValue, true, true, true);

        var route = Assert.Single(SnapshotMapper.MapRoutes([record]).Routes);

        Assert.Equal(uint.MaxValue, route.Metric);
        Assert.Equal(99u, route.Protocol);
        Assert.Equal(77u, route.Origin);
        Assert.Equal(uint.MaxValue, route.AgeSeconds);
        Assert.True(route.Loopback);
        Assert.True(route.Immortal);
        Assert.True(route.Publish);
    }

    // ---------------------------------------------------------------- read-only live lookups (pure lookup, no packets, no changes)

    [Theory]
    [Trait("Category", "Integration")]
    [InlineData("0.0.0.0")]
    [InlineData("255.255.255.255")]
    [InlineData("::")]
    [InlineData("::ffff:10.1.2.3")]
    [InlineData("ff02::1")]
    public void BestRouteQuery_HostileDestinations_NeverThrowAndReportConsistentStatus(string text)
    {
        var result = new NativeBestRouteQuery().Query(IPAddress.Parse(text));

        // Found <=> status 0: never a "found" answer with an error code or an empty answer with a success code
        Assert.Equal(result.Found, result.NativeCode == Win32Error.Success);
        if (!result.Found)
        {
            Assert.Equal(0UL, result.InterfaceLuid);
            Assert.Null(result.NextHop);
            Assert.Null(result.SourceAddress);
        }
    }

    [Fact]
    [Trait("Category", "Integration")]
    public void BestRouteQuery_LinkLocalWithBogusScope_NeverThrows()
    {
        var destination = new IPAddress(IPAddress.Parse("fe80::1").GetAddressBytes(), uint.MaxValue);

        var result = new NativeBestRouteQuery().Query(destination);

        Assert.Equal(result.Found, result.NativeCode == Win32Error.Success);
    }

    [Fact]
    [Trait("Category", "Integration")]
    public void ReadTables_RealOs_ReturnSuccessWithValidPrefixLengthsAndNonCanonicalOnlyFlagged()
    {
        var read = RouteTableReader.Read();

        Assert.Equal(Win32Error.Success, read.Status);
        Assert.All(read.Routes, r => Assert.InRange(r.PrefixLength, 0, 255));

        var (routes, _) = SnapshotMapper.MapRoutes(read.Routes);

        Assert.True(routes.Count <= read.Routes.Count);
        Assert.All(routes, r => Assert.InRange(r.Destination.PrefixLength, 0, r.Destination.IsIpv4 ? 32 : 128));
    }
}
