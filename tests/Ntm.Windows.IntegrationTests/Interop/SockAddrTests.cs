using System.Net;
using Ntm.Windows.Interop;

namespace Ntm.Windows.IntegrationTests.Interop;

public class SockAddrTests
{
    [Fact]
    public void FromIPv4_Address_StoresNetworkOrderBytes()
    {
        var sa = SockAddr.FromIPv4(IPAddress.Parse("10.20.30.40"));

        Assert.Equal(SockAddr.AfInet, sa.si_family);
        Assert.Equal(0u, sa.Ipv6ScopeId);
        // little-endian host: byte 0 of the in_addr is the low byte of the uint
        Assert.Equal(0x281E140Au, sa.Ipv4Address);
    }

    [Theory]
    [InlineData("0.0.0.0")]
    [InlineData("10.20.30.40")]
    [InlineData("192.168.1.1")]
    [InlineData("255.255.255.255")]
    public void ToIPAddress_FromIPv4RoundTrip_ReturnsSameAddress(string text)
    {
        var address = IPAddress.Parse(text);

        Assert.Equal(address, SockAddr.ToIPAddress(SockAddr.FromIPv4(address)));
    }

    [Fact]
    public void FromIPv6_ScopedLinkLocal_RoundTripsWithScopeId()
    {
        var address = IPAddress.Parse("fe80::1234:5678%12");

        var sa = SockAddr.FromIPv6(address);
        var back = SockAddr.ToIPAddress(sa);

        Assert.Equal(SockAddr.AfInet6, sa.si_family);
        Assert.Equal(12u, sa.Ipv6ScopeId);
        Assert.NotNull(back);
        Assert.Equal(address, back);
        Assert.Equal(12, back!.ScopeId);
    }

    [Fact]
    public void ToIPAddress_UnscopedIPv6_HasZeroScope()
    {
        var back = SockAddr.ToIPAddress(SockAddr.FromIPv6(IPAddress.Parse("2001:db8::7")));

        Assert.Equal(IPAddress.Parse("2001:db8::7"), back);
        Assert.Equal(0, back!.ScopeId);
    }

    [Fact]
    public void FromIPAddress_DispatchesOnFamily()
    {
        Assert.Equal(SockAddr.AfInet, SockAddr.FromIPAddress(IPAddress.Loopback).si_family);
        Assert.Equal(SockAddr.AfInet6, SockAddr.FromIPAddress(IPAddress.IPv6Loopback).si_family);
    }

    [Fact]
    public void FromIPv4_IPv6Input_Throws()
    {
        Assert.Throws<ArgumentException>(() => SockAddr.FromIPv4(IPAddress.IPv6Loopback));
        Assert.Throws<ArgumentException>(() => SockAddr.FromIPv6(IPAddress.Loopback));
    }

    [Fact]
    public void IsZero_OnLinkNextHop_IsTrueForUnspecifiedAndZeroAddresses()
    {
        Assert.True(SockAddr.IsZero(default));
        Assert.True(SockAddr.IsZero(SockAddr.FromIPv4(IPAddress.Any)));
        Assert.True(SockAddr.IsZero(SockAddr.FromIPv6(IPAddress.IPv6Any)));
        Assert.False(SockAddr.IsZero(SockAddr.FromIPv4(IPAddress.Parse("10.0.0.1"))));
        Assert.False(SockAddr.IsZero(SockAddr.FromIPv6(IPAddress.Parse("fe80::1"))));
    }

    [Fact]
    public void ToIPAddress_UnspecifiedFamily_ReturnsNull()
    {
        Assert.Null(SockAddr.ToIPAddress(default(SOCKADDR_INET)));
    }

    [Fact]
    public void ToIPAddress_ShortIPv4SockAddr16Bytes_ReadsAddressWithoutOverrun()
    {
        // a real sockaddr_in is 16 bytes (family, port, in_addr, 8 zero bytes), not 28
        byte[] sockaddrIn = [2, 0, 0x01, 0xBB, 192, 168, 7, 9, 0, 0, 0, 0, 0, 0, 0, 0];

        Assert.Equal(IPAddress.Parse("192.168.7.9"), SockAddr.ToIPAddress(sockaddrIn));
    }

    [Fact]
    public void ToIPAddress_SockAddrIn6With28Bytes_ReadsScope()
    {
        byte[] sockaddrIn6 = new byte[28];
        sockaddrIn6[0] = 23;
        sockaddrIn6[8] = 0xFE;
        sockaddrIn6[9] = 0x80;
        sockaddrIn6[23] = 0x01;
        sockaddrIn6[24] = 5;

        var address = SockAddr.ToIPAddress(sockaddrIn6);

        Assert.Equal(IPAddress.Parse("fe80::1%5"), address);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(7)]
    public void ToIPAddress_TruncatedBuffer_ReturnsNull(int length)
    {
        byte[] data = [2, 0, 0, 0, 1, 2, 3, 4];

        Assert.Null(SockAddr.ToIPAddress(data.AsSpan(0, length)));
    }

    [Fact]
    public void ToIPAddress_TruncatedIPv6Buffer_ReturnsNull()
    {
        byte[] data = new byte[20];
        data[0] = 23;

        Assert.Null(SockAddr.ToIPAddress(data));
    }

    [Fact]
    public void ToIPAddress_UnknownFamily_ReturnsNull()
    {
        byte[] data = new byte[28];
        data[0] = 99;

        Assert.Null(SockAddr.ToIPAddress(data));
    }
}
