using System.Net;
using Ntm.Core.Net;
using Ntm.Core.Policy;
using Ntm.Core.Routing;
using Ntm.Core.Tests.TestKit;

namespace Ntm.Core.Tests.Routing;

public class RouteSafetyTests
{
    private static readonly ProtectedPrefix[] Protected =
    [
        new(PolicyFactory.ProtectedY, PrefixOwner.Y),
        new(PolicyFactory.ProtectedX, PrefixOwner.X),
    ];

    public static TheoryData<int> AllIpv4PrefixLengths => [.. Enumerable.Range(0, 33)];

    [Fact]
    public void MinIpv4PrefixLength_Constant_IsEight()
    {
        Assert.Equal(8, RouteSafety.MinIpv4PrefixLength);
    }

    // Property over /0../32 on one base address: only prefixes >= 8 that are not reserved and overlap nothing protected pass.
    [Theory]
    [MemberData(nameof(AllIpv4PrefixLengths))]
    public void CheckDestination_EveryIpv4PrefixLength_OnlyEightAndLongerPass(int prefixLength)
    {
        var destination = Cidr.FromAddress(IPAddress.Parse("192.0.2.0"), prefixLength);

        var result = RouteSafety.CheckDestination(destination, Protected);

        Assert.Equal(prefixLength < 8 ? PlanRejectReason.CatchAll : null, result);
    }

    [Theory]
    [InlineData("2001:db8::/32")]
    [InlineData("::/0")]
    [InlineData("fe80::/64")]
    [InlineData("2001:db8::1/128")]
    public void CheckDestination_Ipv6_Ipv6NotSupported(string cidr)
    {
        Assert.Equal(PlanRejectReason.Ipv6NotSupported, RouteSafety.CheckDestination(Cidr.Parse(cidr), Protected));
    }

    [Fact]
    public void CheckDestination_DefaultCidr_Ipv6NotSupported()
    {
        Assert.Equal(PlanRejectReason.Ipv6NotSupported, RouteSafety.CheckDestination(default, Protected));
    }

    [Theory]
    [InlineData("0.0.0.0/0")]
    [InlineData("0.0.0.0/1")]
    [InlineData("128.0.0.0/1")]
    [InlineData("224.0.0.0/4")]
    [InlineData("10.0.0.0/7")]
    public void CheckDestination_CatchAllOrShorterThanEight_CatchAllEvenWhenAlsoReserved(string cidr)
    {
        Assert.Equal(PlanRejectReason.CatchAll, RouteSafety.CheckDestination(Cidr.Parse(cidr), Protected));
    }

    [Theory]
    [InlineData("0.0.0.0/8")]
    [InlineData("127.0.0.0/8")]
    [InlineData("127.1.2.0/24")]
    [InlineData("127.0.0.1/32")]
    [InlineData("169.254.0.0/16")]
    [InlineData("169.254.10.0/24")]
    [InlineData("224.0.0.0/24")]
    [InlineData("239.255.255.250/32")]
    [InlineData("240.0.0.0/8")]
    [InlineData("255.255.255.255/32")]
    public void CheckDestination_ReservedRange_ReservedRange(string cidr)
    {
        Assert.Equal(PlanRejectReason.ReservedRange, RouteSafety.CheckDestination(Cidr.Parse(cidr), Protected));
    }

    [Theory]
    [InlineData("198.51.100.0/24")]
    [InlineData("198.51.100.128/25")]
    [InlineData("198.51.100.10/32")]
    [InlineData("198.51.0.0/16")]
    [InlineData("198.0.0.0/8")]
    [InlineData("203.0.113.0/24")]
    [InlineData("203.0.113.64/26")]
    [InlineData("203.0.0.0/16")]
    public void CheckDestination_OverlapsProtectedXOrY_OverlapsProtected(string cidr)
    {
        Assert.Equal(PlanRejectReason.OverlapsProtected, RouteSafety.CheckDestination(Cidr.Parse(cidr), Protected));
    }

    [Theory]
    [InlineData("198.51.99.0/24")]
    [InlineData("198.51.101.0/24")]
    [InlineData("203.0.112.0/24")]
    [InlineData("203.0.114.0/24")]
    [InlineData("192.0.2.0/24")]
    public void CheckDestination_AdjacentToProtected_Null(string cidr)
    {
        Assert.Null(RouteSafety.CheckDestination(Cidr.Parse(cidr), Protected));
    }

    [Fact]
    public void CheckDestination_NoProtectedPrefixes_OnlyStaticRulesApply()
    {
        Assert.Null(RouteSafety.CheckDestination(PolicyFactory.ProtectedY, []));
        Assert.Equal(PlanRejectReason.CatchAll, RouteSafety.CheckDestination(Cidr.Parse("0.0.0.0/0"), []));
    }

    [Fact]
    public void CheckDestination_Ipv6ProtectedPrefix_NeverOverlapsIpv4Destination()
    {
        ProtectedPrefix[] ipv6Protected = [new(Cidr.Parse("2001:db8::/32"), PrefixOwner.Y)];

        Assert.Null(RouteSafety.CheckDestination(PolicyFactory.RouteDestination, ipv6Protected));
    }
}
