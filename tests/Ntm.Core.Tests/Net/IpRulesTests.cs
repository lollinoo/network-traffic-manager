using System.Net;
using Ntm.Core.Net;

namespace Ntm.Core.Tests.Net;

public class IpRulesTests
{
    [Theory]
    [InlineData("169.254.0.0", true)]
    [InlineData("169.254.10.20", true)]
    [InlineData("169.254.255.255", true)]
    [InlineData("169.253.255.255", false)]
    [InlineData("169.255.0.0", false)]
    [InlineData("10.0.0.1", false)]
    [InlineData("fe80::1", false)]
    public void IsApipa_Matrix(string address, bool expected)
    {
        Assert.Equal(expected, IpRules.IsApipa(IPAddress.Parse(address)));
    }

    [Theory]
    [InlineData("10.20.0.5", true)]
    [InlineData("192.0.2.1", true)]
    [InlineData("1.1.1.1", true)]
    [InlineData("223.255.255.255", true)]
    [InlineData("0.0.0.0", false)]
    [InlineData("0.255.255.255", false)]
    [InlineData("127.0.0.1", false)]
    [InlineData("127.255.255.255", false)]
    [InlineData("169.254.1.1", false)]
    [InlineData("224.0.0.1", false)]
    [InlineData("239.255.255.255", false)]
    [InlineData("240.0.0.1", false)]
    [InlineData("255.255.255.255", false)]
    [InlineData("2001:db8::1", false)]
    [InlineData("::1", false)]
    [InlineData("::ffff:10.0.0.1", false)]
    public void IsUsableUnicastIpv4_Matrix(string address, bool expected)
    {
        Assert.Equal(expected, IpRules.IsUsableUnicastIpv4(IPAddress.Parse(address)));
    }

    [Theory]
    [InlineData("0.0.0.0/8", true)]
    [InlineData("0.1.0.0/16", true)]
    [InlineData("127.0.0.0/8", true)]
    [InlineData("127.0.0.1/32", true)]
    [InlineData("169.254.0.0/16", true)]
    [InlineData("169.254.1.0/24", true)]
    [InlineData("224.0.0.0/4", true)]
    [InlineData("239.1.2.3/32", true)]
    [InlineData("240.0.0.0/4", true)]
    [InlineData("255.255.255.255/32", true)]
    public void IsReservedIpv4Range_Loopback_LinkLocal_Multicast_Class_E_ZeroNet_True(string prefix, bool expected)
    {
        Assert.Equal(expected, IpRules.IsReservedIpv4Range(Cidr.Parse(prefix)));
    }

    [Theory]
    [InlineData("0.0.0.0/0")]
    [InlineData("0.0.0.0/1")]
    [InlineData("128.0.0.0/1")]
    [InlineData("128.0.0.0/2")]
    [InlineData("192.0.0.0/2")]
    [InlineData("126.0.0.0/7")]
    [InlineData("169.254.0.0/15")]
    [InlineData("224.0.0.0/3")]
    [InlineData("0.0.0.0/7")]
    public void IsReservedIpv4Range_CoveringPrefix_True(string prefix)
    {
        Assert.True(IpRules.IsReservedIpv4Range(Cidr.Parse(prefix)));
    }

    [Theory]
    [InlineData("10.0.0.0/8")]
    [InlineData("1.0.0.0/8")]
    [InlineData("126.0.0.0/8")]
    [InlineData("128.0.0.0/8")]
    [InlineData("169.253.0.0/16")]
    [InlineData("169.255.0.0/16")]
    [InlineData("192.0.2.0/24")]
    [InlineData("203.0.113.0/24")]
    [InlineData("223.255.255.0/24")]
    [InlineData("10.0.0.0/7")]
    public void IsReservedIpv4Range_OrdinaryPrefix_False(string prefix)
    {
        Assert.False(IpRules.IsReservedIpv4Range(Cidr.Parse(prefix)));
    }

    [Theory]
    [InlineData("::/0")]
    [InlineData("::1/128")]
    [InlineData("ff00::/8")]
    [InlineData("2001:db8::/32")]
    public void IsReservedIpv4Range_Ipv6Prefix_False(string prefix)
    {
        Assert.False(IpRules.IsReservedIpv4Range(Cidr.Parse(prefix)));
    }

    [Fact]
    public void IsReservedIpv4Range_DefaultStruct_False()
    {
        Assert.False(IpRules.IsReservedIpv4Range(default));
    }

    [Fact]
    public void Rules_NullAddress_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => IpRules.IsApipa(null!));
        Assert.Throws<ArgumentNullException>(() => IpRules.IsUsableUnicastIpv4(null!));
    }
}
