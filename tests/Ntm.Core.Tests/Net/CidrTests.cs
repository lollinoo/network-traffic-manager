using System.Net;
using System.Net.Sockets;
using Ntm.Core.Net;

namespace Ntm.Core.Tests.Net;

public class CidrTests
{
    [Theory]
    [InlineData("10.1.0.0/16")]
    [InlineData("0.0.0.0/0")]
    [InlineData("192.0.2.5/32")]
    [InlineData("2001:db8::/32")]
    [InlineData("::/0")]
    [InlineData("::1/128")]
    [InlineData("fe80::/64")]
    public void TryParse_Canonical_Succeeds(string text)
    {
        Assert.True(Cidr.TryParse(text, out var cidr, out var error));
        Assert.Equal(CidrError.None, error);
        Assert.Equal(text, cidr.ToString());
    }

    [Fact]
    public void TryParse_CanonicalV4_ExposesFamilyPrefixAndNetwork()
    {
        Assert.True(Cidr.TryParse("10.1.0.0/16", out var cidr, out _));

        Assert.Equal(AddressFamily.InterNetwork, cidr.Family);
        Assert.True(cidr.IsIpv4);
        Assert.Equal(16, cidr.PrefixLength);
        Assert.Equal(IPAddress.Parse("10.1.0.0"), cidr.Network);
    }

    [Fact]
    public void TryParse_CanonicalV6_ExposesFamilyPrefixAndNetwork()
    {
        Assert.True(Cidr.TryParse("2001:db8::/32", out var cidr, out _));

        Assert.Equal(AddressFamily.InterNetworkV6, cidr.Family);
        Assert.False(cidr.IsIpv4);
        Assert.Equal(32, cidr.PrefixLength);
        Assert.Equal(IPAddress.Parse("2001:db8::"), cidr.Network);
    }

    [Theory]
    [InlineData("10.1.0.1/16")]
    [InlineData("11.0.0.0/7")]
    [InlineData("1.0.0.0/0")]
    [InlineData("2001:db8::1/32")]
    [InlineData("::1/0")]
    public void TryParse_HostBitsSet_HostBitsSet(string text)
    {
        Assert.False(Cidr.TryParse(text, out var cidr, out var error));
        Assert.Equal(CidrError.HostBitsSet, error);
        Assert.Equal(default, cidr);
    }

    [Theory]
    [InlineData("010.0.0.0/8")]
    [InlineData("10.0.0.0/08")]
    [InlineData("10.0.00.0/24")]
    public void TryParse_LeadingZero_NotCanonical(string text)
    {
        Assert.False(Cidr.TryParse(text, out _, out var error));
        Assert.Equal(CidrError.NotCanonical, error);
    }

    [Theory]
    [InlineData("10.0/16")]
    [InlineData("10/8")]
    [InlineData("167772160/8")]
    public void TryParse_ShortForms_NotCanonical(string text)
    {
        Assert.False(Cidr.TryParse(text, out _, out var error));
        Assert.Equal(CidrError.NotCanonical, error);
    }

    [Theory]
    [InlineData("2001:DB8::/32")]
    [InlineData("2001:0db8:0000:0000:0000:0000:0000:0000/32")]
    [InlineData("2001:db8:0:0::/32")]
    [InlineData("[2001:db8::]/32")]
    public void TryParse_NonCanonicalV6_NotCanonical(string text)
    {
        Assert.False(Cidr.TryParse(text, out _, out var error));
        Assert.Equal(CidrError.NotCanonical, error);
    }

    [Theory]
    [InlineData("::ffff:10.0.0.0/104")]
    [InlineData("::ffff:a00:0/104")]
    public void TryParse_Ipv4Mapped_NotCanonical(string text)
    {
        Assert.False(Cidr.TryParse(text, out _, out var error));
        Assert.Equal(CidrError.NotCanonical, error);
    }

    [Theory]
    [InlineData("fe80::%5/64")]
    [InlineData("fe80::1%eth0/128")]
    public void TryParse_ScopeId_Rejected(string text)
    {
        Assert.False(Cidr.TryParse(text, out _, out var error));
        Assert.Equal(CidrError.ScopeIdNotAllowed, error);
    }

    [Theory]
    [InlineData("10.0.0.0/33")]
    [InlineData("::/129")]
    [InlineData("10.0.0.0/-1")]
    [InlineData("10.0.0.0/+8")]
    [InlineData("10.0.0.0/ 8")]
    [InlineData("10.0.0.0/8x")]
    [InlineData("10.0.0.0/8/8")]
    [InlineData("10.0.0.0/1000")]
    [InlineData("10.0.0.0/99999999999999999999")]
    public void TryParse_BadPrefix_BadPrefix(string text)
    {
        Assert.False(Cidr.TryParse(text, out _, out var error));
        Assert.Equal(CidrError.BadPrefix, error);
    }

    [Theory]
    [InlineData("10.0.0.0")]
    [InlineData("10.0.0.0/")]
    [InlineData("2001:db8::")]
    public void TryParse_NoPrefix_MissingPrefix(string text)
    {
        Assert.False(Cidr.TryParse(text, out _, out var error));
        Assert.Equal(CidrError.MissingPrefix, error);
    }

    [Theory]
    [InlineData("300.0.0.0/8")]
    [InlineData("garbage/8")]
    [InlineData("/8")]
    [InlineData("10.0.0.0.0/8")]
    [InlineData("1::2::3/64")]
    public void TryParse_BadAddress_BadAddress(string text)
    {
        Assert.False(Cidr.TryParse(text, out _, out var error));
        Assert.Equal(CidrError.BadAddress, error);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void TryParse_NullOrBlank_Empty(string? text)
    {
        Assert.False(Cidr.TryParse(text, out _, out var error));
        Assert.Equal(CidrError.Empty, error);
    }

    [Theory]
    [InlineData(" 10.0.0.0/8")]
    [InlineData("10.0.0.0/8 ")]
    [InlineData("10.0.0.0 /8")]
    public void TryParse_SurroundingWhitespace_Rejected(string text)
    {
        Assert.False(Cidr.TryParse(text, out _, out var error));
        Assert.NotEqual(CidrError.None, error);
    }

    [Fact]
    public void Parse_Valid_ReturnsValue()
    {
        Assert.Equal("172.16.0.0/12", Cidr.Parse("172.16.0.0/12").ToString());
    }

    [Theory]
    [InlineData("10.0.0.1/8")]
    [InlineData("")]
    [InlineData("10.0.0.0")]
    public void Parse_Invalid_ThrowsFormatExceptionWithoutEchoingInput(string text)
    {
        var ex = Assert.Throws<FormatException>(() => Cidr.Parse(text));

        Assert.DoesNotContain("10.0.0", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void FromAddress_HostBits_AreMasked()
    {
        Assert.Equal("10.1.0.0/16", Cidr.FromAddress(IPAddress.Parse("10.1.2.3"), 16).ToString());
        Assert.Equal("2001:db8::/32", Cidr.FromAddress(IPAddress.Parse("2001:db8:1:2::9"), 32).ToString());
        Assert.Equal("0.0.0.0/0", Cidr.FromAddress(IPAddress.Parse("10.1.2.3"), 0).ToString());
        Assert.Equal("::/0", Cidr.FromAddress(IPAddress.Parse("2001:db8::9"), 0).ToString());
    }

    [Fact]
    public void FromAddress_ScopeId_IsIgnored()
    {
        var address = IPAddress.Parse("fe80::1%5");

        Assert.Equal("fe80::/64", Cidr.FromAddress(address, 64).ToString());
    }

    [Theory]
    [InlineData("10.0.0.0", -1)]
    [InlineData("10.0.0.0", 33)]
    [InlineData("::", 129)]
    public void FromAddress_PrefixOutOfRange_Throws(string address, int prefix)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => Cidr.FromAddress(IPAddress.Parse(address), prefix));
    }

    [Fact]
    public void FromAddress_Ipv4MappedIpv6_Throws()
    {
        var mapped = IPAddress.Parse("::ffff:10.0.0.1");

        Assert.Throws<ArgumentException>(() => Cidr.FromAddress(mapped, 128));
        Assert.Throws<ArgumentException>(() => Cidr.Host(mapped));
    }

    [Fact]
    public void FromAddress_Null_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => Cidr.FromAddress(null!, 8));
        Assert.Throws<ArgumentNullException>(() => Cidr.Host(null!));
    }

    [Fact]
    public void Host_V4AndV6_AreFullLength()
    {
        Assert.Equal("192.0.2.7/32", Cidr.Host(IPAddress.Parse("192.0.2.7")).ToString());
        Assert.Equal("2001:db8::7/128", Cidr.Host(IPAddress.Parse("2001:db8::7")).ToString());
    }

    [Theory]
    [InlineData("10.0.0.0/8", "10.255.255.255", true)]
    [InlineData("10.0.0.0/8", "10.0.0.0", true)]
    [InlineData("10.0.0.0/8", "11.0.0.0", false)]
    [InlineData("10.0.0.0/8", "9.255.255.255", false)]
    [InlineData("0.0.0.0/0", "203.0.113.9", true)]
    [InlineData("192.0.2.5/32", "192.0.2.5", true)]
    [InlineData("192.0.2.5/32", "192.0.2.6", false)]
    [InlineData("2001:db8::/32", "2001:db8:ffff::1", true)]
    [InlineData("2001:db8::/32", "2001:db9::1", false)]
    [InlineData("::/0", "2001:db8::1", true)]
    [InlineData("0.0.0.0/0", "2001:db8::1", false)]
    [InlineData("::/0", "10.0.0.1", false)]
    [InlineData("10.0.0.0/8", "::ffff:10.0.0.1", false)]
    public void Contains_Address_Matrix(string prefix, string address, bool expected)
    {
        Assert.Equal(expected, Cidr.Parse(prefix).Contains(IPAddress.Parse(address)));
    }

    [Theory]
    [InlineData("10.0.0.0/8", "10.1.0.0/16", true, true)]
    [InlineData("10.1.0.0/16", "10.0.0.0/8", false, true)]
    [InlineData("10.0.0.0/8", "10.0.0.0/8", true, true)]
    [InlineData("10.0.0.0/8", "11.0.0.0/8", false, false)]
    [InlineData("10.0.0.0/9", "10.128.0.0/9", false, false)]
    [InlineData("0.0.0.0/0", "192.0.2.0/24", true, true)]
    [InlineData("0.0.0.0/0", "::/0", false, false)]
    [InlineData("::/0", "0.0.0.0/0", false, false)]
    [InlineData("2001:db8::/32", "2001:db8:1::/48", true, true)]
    [InlineData("2001:db8:1::/48", "2001:db8::/32", false, true)]
    [InlineData("2001:db8::/32", "2001:db9::/32", false, false)]
    [InlineData("::/0", "2001:db8::/32", true, true)]
    public void Contains_Overlaps_Matrix(string outer, string inner, bool contains, bool overlaps)
    {
        var a = Cidr.Parse(outer);
        var b = Cidr.Parse(inner);

        Assert.Equal(contains, a.Contains(b));
        Assert.Equal(overlaps, a.Overlaps(b));
        Assert.Equal(overlaps, b.Overlaps(a));
    }

    [Fact]
    public void Default_IsDefault()
    {
        Assert.True(Cidr.Parse("0.0.0.0/0").IsDefault);
        Assert.True(Cidr.Parse("::/0").IsDefault);
        Assert.False(Cidr.Parse("0.0.0.0/1").IsDefault);
        Assert.False(Cidr.Parse("10.0.0.0/8").IsDefault);
    }

    [Fact]
    public void DefaultStruct_IsInvalidAndMatchesNothing()
    {
        var invalid = default(Cidr);

        Assert.Equal(AddressFamily.Unspecified, invalid.Family);
        Assert.False(invalid.IsDefault);
        Assert.False(invalid.IsIpv4);
        Assert.False(invalid.Contains(IPAddress.Any));
        Assert.False(invalid.Contains(IPAddress.IPv6Any));
        Assert.False(invalid.Contains(Cidr.Parse("0.0.0.0/0")));
        Assert.False(Cidr.Parse("0.0.0.0/0").Contains(invalid));
        Assert.False(invalid.Overlaps(invalid));
        Assert.Equal(string.Empty, invalid.ToString());
        Assert.Throws<InvalidOperationException>(() => invalid.Network);
    }

    [Theory]
    [InlineData("0.0.0.0/0")]
    [InlineData("10.0.0.0/8")]
    [InlineData("10.1.2.3/32")]
    [InlineData("255.255.255.255/32")]
    [InlineData("128.0.0.0/1")]
    [InlineData("::/0")]
    [InlineData("::1/128")]
    [InlineData("2001:db8::/32")]
    [InlineData("2001:db8:0:1::/64")]
    [InlineData("2001:db8::1:0:0:1/128")]
    [InlineData("ff00::/8")]
    [InlineData("8000::/1")]
    [InlineData("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128")]
    public void RoundTrip_ToString(string text)
    {
        var cidr = Cidr.Parse(text);

        Assert.Equal(text, cidr.ToString());
        Assert.Equal(cidr, Cidr.Parse(cidr.ToString()));
    }

    [Fact]
    public void Equality_SameValue_EqualAndSameHash()
    {
        var a = Cidr.Parse("10.1.0.0/16");
        var b = Cidr.FromAddress(IPAddress.Parse("10.1.9.9"), 16);

        Assert.True(a.Equals(b));
        Assert.True(a.Equals((object)b));
        Assert.True(a == b);
        Assert.False(a != b);
        Assert.Equal(a.GetHashCode(), b.GetHashCode());
    }

    [Theory]
    [InlineData("10.1.0.0/16", "10.1.0.0/17")]
    [InlineData("10.1.0.0/16", "10.2.0.0/16")]
    [InlineData("0.0.0.0/0", "::/0")]
    public void Equality_DifferentValue_NotEqual(string left, string right)
    {
        var a = Cidr.Parse(left);
        var b = Cidr.Parse(right);

        Assert.False(a.Equals(b));
        Assert.True(a != b);
        Assert.False(a == b);
    }

    [Fact]
    public void Equals_OtherType_False()
    {
        Assert.False(Cidr.Parse("10.0.0.0/8").Equals("10.0.0.0/8"));
        Assert.False(Cidr.Parse("10.0.0.0/8").Equals(null));
    }

    [Fact]
    public void CompareTo_OrdersByFamilyBitsThenPrefix()
    {
        var ordered = new[]
        {
            "0.0.0.0/0", "0.0.0.0/8", "10.0.0.0/8", "10.0.0.0/16", "10.1.0.0/16", "192.0.2.0/24",
            "::/0", "::1/128", "2001:db8::/32", "2001:db8::/48", "2001:db9::/32",
        }.Select(Cidr.Parse).ToArray();

        var shuffled = ordered.Reverse().ToArray();
        Array.Sort(shuffled);

        Assert.Equal(ordered, shuffled);
    }

    [Fact]
    public void ComparisonOperators_FollowCompareTo()
    {
        var low = Cidr.Parse("10.0.0.0/8");
        var high = Cidr.Parse("10.0.0.0/16");
        var same = Cidr.Parse("10.0.0.0/8");

        Assert.True(low < high);
        Assert.True(low <= high);
        Assert.True(low <= same);
        Assert.True(high > low);
        Assert.True(high >= low);
        Assert.True(high >= Cidr.Parse("10.0.0.0/16"));
        Assert.False(low > high);
        Assert.False(low >= high);
        Assert.False(high < low);
        Assert.False(high <= low);
        Assert.Equal(0, low.CompareTo(same));
        Assert.True(Cidr.Parse("255.255.255.255/32") < Cidr.Parse("::/0"));
        Assert.True(default(Cidr) < Cidr.Parse("0.0.0.0/0"));
    }

    [Fact]
    public void HashSet_UsesValueEquality()
    {
        var set = new HashSet<Cidr> { Cidr.Parse("10.0.0.0/8"), Cidr.FromAddress(IPAddress.Parse("10.9.9.9"), 8) };

        Assert.Single(set);
    }
}
