using System.Net;
using System.Net.Sockets;
using Ntm.Core.Net;

namespace Ntm.Core.Tests.Qa;

// QA edge cases for Cidr and IpRules that complement Net/CidrTests and Net/IpRulesTests (no duplicated inputs).
public class CidrEdgeCaseTests
{
    private static readonly string[] OrderedSample =
    [
        "0.0.0.0/0", "0.0.0.0/1", "0.0.0.0/32", "10.0.0.0/8", "10.0.0.0/16", "10.0.0.1/32", "127.255.255.255/32",
        "128.0.0.0/1", "128.0.0.0/32", "255.255.255.255/32",
        "::/0", "::/1", "::/128", "::1/128", "7fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128", "8000::/1", "8000::/128",
        "fe80::/10", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128",
    ];

    // ---------- TryParse: hostile / non-canonical text ----------

    [Theory]
    [InlineData("10.0.0.0/0008")]
    [InlineData("10.0.0.0/0000")]
    [InlineData("10.0.0.0//8")]
    [InlineData("10.0.0.0/8\n")]
    [InlineData("10.0.0.0/8\t")]
    [InlineData("10.0.0.0/8\0")]
    [InlineData("10.0.0.0/٨")]
    [InlineData("10.0.0.0/８")]
    [InlineData("10.0.0.0/8%1")]
    [InlineData("10.0.0.0/0x8")]
    [InlineData("10.0.0.0/8.0")]
    [InlineData("10.0.0.0/1e1")]
    [InlineData("::/-0")]
    [InlineData("::/ ")]
    public void TryParse_HostilePrefixText_BadPrefix(string text)
    {
        Assert.False(Cidr.TryParse(text, out var cidr, out var error));
        Assert.Equal(CidrError.BadPrefix, error);
        Assert.Equal(default, cidr);
    }

    [Theory]
    [InlineData("0.0.0.0/00")]
    [InlineData("0.0.0.0/000")]
    [InlineData("::/00")]
    [InlineData("::/000")]
    [InlineData("::1/080")]
    [InlineData("10.0.0.0/008")]
    public void TryParse_LeadingZeroPrefixLength_IsNotCanonical(string text)
    {
        Assert.False(Cidr.TryParse(text, out _, out var error));
        Assert.Equal(CidrError.NotCanonical, error);
    }

    [Theory]
    [InlineData("10.0.0.0 /8")]
    [InlineData("10.0.0.0/ 8")]
    [InlineData("\t10.0.0.0/8")]
    [InlineData("\n10.0.0.0/8")]
    [InlineData("10.0.0.0/8\r\n")]
    [InlineData(" 10.0.0.0/8")]
    [InlineData("10.0.0.0​/8")]
    [InlineData("10. 0.0.0/8")]
    [InlineData("1 0.0.0.0/8")]
    [InlineData(" ::/0")]
    [InlineData(":: /0")]
    [InlineData("::/0 ")]
    [InlineData("2001:db8:: /32")]
    public void TryParse_WhitespaceAnywhere_NeverAccepted(string text)
    {
        Assert.False(Cidr.TryParse(text, out var cidr, out var error));
        Assert.NotEqual(CidrError.None, error);
        Assert.Equal(default, cidr);
    }

    [Theory]
    [InlineData("[::]/0")]
    [InlineData("[::1]/128")]
    [InlineData("[2001:db8::]/32")]
    [InlineData("[10.0.0.0]/8")]
    [InlineData("http://10.0.0.0/8")]
    [InlineData("10.0.0.0:80/8")]
    [InlineData("10.0.0.0,/8")]
    [InlineData("10.0.0.0-10.0.0.255/24")]
    [InlineData("10.0.0.0/255.0.0.0")]
    [InlineData("0xA.0.0.0/8")]
    [InlineData("0x0A000000/8")]
    [InlineData("012.0.0.0/8")]
    [InlineData("10.1/16")]
    [InlineData("10.0.1/24")]
    [InlineData("4294967295/32")]
    public void TryParse_AlternativeNotationsAndGarbage_Rejected(string text)
    {
        Assert.False(Cidr.TryParse(text, out var cidr, out var error));
        Assert.NotEqual(CidrError.None, error);
        Assert.Equal(default, cidr);
    }

    [Theory]
    [InlineData("10.0.0.0%1/8")]
    [InlineData("10.0.0.0%/8")]
    [InlineData("%/8")]
    [InlineData("fe80::%1/10")]
    [InlineData("fe80::%/10")]
    [InlineData("fe80::%eth0/10")]
    [InlineData("fe80::%0/10")]
    [InlineData("fe80::%4294967295/10")]
    [InlineData("::%1/0")]
    [InlineData("::ffff:10.0.0.0%1/104")]
    public void TryParse_ZoneIdInAddress_ScopeIdNotAllowed(string text)
    {
        Assert.False(Cidr.TryParse(text, out var cidr, out var error));
        Assert.Equal(CidrError.ScopeIdNotAllowed, error);
        Assert.Equal(default, cidr);
    }

    [Theory]
    [InlineData("::ffff:0:0/96")]
    [InlineData("::ffff:0.0.0.0/96")]
    [InlineData("::ffff:10.0.0.1/128")]
    [InlineData("::ffff:a00:1/128")]
    [InlineData("::FFFF:A00:1/128")]
    [InlineData("::ffff:255.255.255.255/128")]
    [InlineData("0:0:0:0:0:ffff:a00:1/128")]
    [InlineData("::ffff:0:0/0")]
    [InlineData("::ffff:0:0/80")]
    public void TryParse_Ipv4MappedIpv6_NeverRepresentable(string text)
    {
        Assert.False(Cidr.TryParse(text, out var cidr, out var error));
        Assert.Equal(CidrError.NotCanonical, error);
        Assert.Equal(default, cidr);
    }

    [Theory]
    [InlineData("::10.0.0.1/128")]
    [InlineData("64:ff9b::192.0.2.1/128")]
    [InlineData("::10.0.0.0/104")]
    [InlineData("2001:db8::1.2.3.4/128")]
    [InlineData("fe80::5efe:10.0.0.1/128")]
    public void TryParse_EmbeddedIpv4Notation_IsNotAcceptedAsWritten(string text)
    {
        // Whatever the platform formatter does, an accepted value must round-trip to the exact input text.
        if (Cidr.TryParse(text, out var cidr, out var error))
        {
            Assert.Equal(text, cidr.ToString());
        }
        else
        {
            Assert.NotEqual(CidrError.None, error);
        }
    }

    [Theory]
    [InlineData("64:ff9b::192.0.2.1/128")]
    [InlineData("2001:db8::1.2.3.4/128")]
    public void TryParse_EmbeddedIpv4Notation_NotCanonical(string text)
    {
        Assert.False(Cidr.TryParse(text, out _, out var error));
        Assert.Equal(CidrError.NotCanonical, error);
    }

    [Theory]
    [InlineData("2001:DB8::/32")]
    [InlineData("FE80::/10")]
    [InlineData("::FFFF:0:0/96")]
    [InlineData("FFFF:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF/128")]
    [InlineData("fe80:0:0:0:0:0:0:0/10")]
    [InlineData("fe80:0000::/10")]
    [InlineData("0:0:0:0:0:0:0:0/0")]
    [InlineData("0:0:0:0:0:0:0:1/128")]
    [InlineData("::0/0")]
    [InlineData("2001:db8::0/32")]
    public void TryParse_UppercaseOrUncompressedV6_NotCanonical(string text)
    {
        Assert.False(Cidr.TryParse(text, out _, out var error));
        Assert.True(error is CidrError.NotCanonical, $"Expected NotCanonical for '{text}' but got {error}.");
    }

    [Theory]
    [InlineData("2001:DB8::/32", "2001:db8::/32")]
    [InlineData("FE80::/10", "fe80::/10")]
    [InlineData("2001:0DB8:0000:0000:0000:0000:0000:0000/32", "2001:db8::/32")]
    public void TryParse_OnlyLowercaseCompressedFormRoundTrips(string noisy, string canonical)
    {
        Assert.False(Cidr.TryParse(noisy, out _, out _));
        Assert.True(Cidr.TryParse(canonical, out var cidr, out _));
        Assert.Equal(canonical, cidr.ToString());
        Assert.Equal(canonical, Cidr.FromAddress(IPAddress.Parse(noisy[..noisy.IndexOf('/', StringComparison.Ordinal)]), cidr.PrefixLength).ToString());
    }

    [Theory]
    [InlineData("1:0:0:2:0:0:0:3/128", "1:0:0:2::3/128")]
    [InlineData("1:0:0:2:3:0:0:4/128", "1::2:3:0:0:4/128")]
    [InlineData("0:0:0:1:0:0:0:1/128", "::1:0:0:0:1/128")]
    public void RoundTrip_V6CompressionOfLongestZeroRun_IsStable(string verbose, string canonical)
    {
        Assert.False(Cidr.TryParse(verbose, out _, out var verboseError));
        Assert.Equal(CidrError.NotCanonical, verboseError);

        var parsedFromAddress = Cidr.Host(IPAddress.Parse(verbose[..verbose.IndexOf('/', StringComparison.Ordinal)]));

        Assert.Equal(canonical, parsedFromAddress.ToString());
        Assert.True(Cidr.TryParse(canonical, out var cidr, out _));
        Assert.Equal(parsedFromAddress, cidr);
    }

    [Theory]
    [InlineData("10.0.0.0/8/")]
    [InlineData("10.0.0.0/8/8")]
    [InlineData("//")]
    [InlineData("10.0.0.0/ /8")]
    public void TryParse_ExtraSlashes_Rejected(string text)
    {
        Assert.False(Cidr.TryParse(text, out _, out var error));
        Assert.NotEqual(CidrError.None, error);
    }

    [Theory]
    [InlineData("/")]
    [InlineData("10.0.0.0/")]
    [InlineData("::/")]
    public void TryParse_EmptyPrefixText_MissingPrefix_OrEmpty(string text)
    {
        Assert.False(Cidr.TryParse(text, out _, out var error));
        Assert.Contains(error, new[] { CidrError.MissingPrefix, CidrError.Empty });
    }

    [Fact]
    public void TryParse_VeryLongInput_RejectedWithoutThrowing()
    {
        var longAddress = new string('1', 100_000) + "/8";
        var longPrefix = "10.0.0.0/" + new string('1', 100_000);
        var manySlashes = new string('/', 100_000);

        Assert.False(Cidr.TryParse(longAddress, out _, out var e1));
        Assert.False(Cidr.TryParse(longPrefix, out _, out var e2));
        Assert.False(Cidr.TryParse(manySlashes, out _, out var e3));
        Assert.NotEqual(CidrError.None, e1);
        Assert.Equal(CidrError.BadPrefix, e2);
        Assert.NotEqual(CidrError.None, e3);
    }

    [Fact]
    public void TryParse_Failure_AlwaysYieldsDefaultValue()
    {
        var inputs = new[] { null, "", " ", "10.0.0.1/8", "10.0.0.0/33", "garbage/8", "fe80::%1/10", "::ffff:1.2.3.4/128", "10.0.0.0" };

        foreach (var input in inputs)
        {
            Assert.False(Cidr.TryParse(input, out var cidr, out var error));
            Assert.NotEqual(CidrError.None, error);
            Assert.Equal(AddressFamily.Unspecified, cidr.Family);
            Assert.Equal(default, cidr);
        }
    }

    [Fact]
    public void Parse_NullInput_ThrowsFormatExceptionNotNullReference()
    {
        Assert.Throws<FormatException>(() => Cidr.Parse(null!));
    }

    [Theory]
    [InlineData("fe80::1%25/10")]
    [InlineData("fe80::1%eth0/128")]
    [InlineData("10.0.0.1/8")]
    [InlineData("::ffff:10.0.0.1/128")]
    public void Parse_Invalid_MessageNamesErrorKindButNeverTheInput(string text)
    {
        var ex = Assert.Throws<FormatException>(() => Cidr.Parse(text));

        Assert.DoesNotContain("10.0.0", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("fe80", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("eth0", ex.Message, StringComparison.Ordinal);
    }

    // ---------- Boundaries /0 /1 /32 /128 ----------

    [Theory]
    [InlineData("0.0.0.0/0")]
    [InlineData("0.0.0.0/1")]
    [InlineData("128.0.0.0/1")]
    [InlineData("0.0.0.0/32")]
    [InlineData("255.255.255.255/32")]
    [InlineData("255.255.255.254/31")]
    [InlineData("::/0")]
    [InlineData("::/1")]
    [InlineData("8000::/1")]
    [InlineData("::/128")]
    [InlineData("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128")]
    [InlineData("ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/127")]
    public void TryParse_BoundaryPrefixLengths_Accepted(string text)
    {
        Assert.True(Cidr.TryParse(text, out var cidr, out var error));
        Assert.Equal(CidrError.None, error);
        Assert.Equal(text, cidr.ToString());
    }

    [Theory]
    [InlineData("0.0.0.1/0")]
    [InlineData("128.0.0.0/0")]
    [InlineData("255.255.255.255/0")]
    [InlineData("64.0.0.0/1")]
    [InlineData("0.0.0.1/1")]
    [InlineData("255.255.255.255/1")]
    [InlineData("255.255.255.255/31")]
    [InlineData("0.0.0.1/31")]
    [InlineData("::1/0")]
    [InlineData("8000::/0")]
    [InlineData("4000::/1")]
    [InlineData("::1/1")]
    [InlineData("::1/127")]
    [InlineData("::3/127")]
    [InlineData("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/127")]
    [InlineData("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/1")]
    public void TryParse_HostBitsAtBoundaries_HostBitsSet(string text)
    {
        Assert.False(Cidr.TryParse(text, out var cidr, out var error));
        Assert.Equal(CidrError.HostBitsSet, error);
        Assert.Equal(default, cidr);
    }

    [Theory]
    [InlineData("10.0.0.0/32", "10.0.0.0", true)]
    [InlineData("10.0.0.0/32", "10.0.0.1", false)]
    [InlineData("255.255.255.255/32", "255.255.255.255", true)]
    [InlineData("255.255.255.255/32", "255.255.255.254", false)]
    [InlineData("0.0.0.0/32", "0.0.0.0", true)]
    [InlineData("0.0.0.0/32", "0.0.0.1", false)]
    [InlineData("0.0.0.0/1", "127.255.255.255", true)]
    [InlineData("0.0.0.0/1", "128.0.0.0", false)]
    [InlineData("128.0.0.0/1", "127.255.255.255", false)]
    [InlineData("128.0.0.0/1", "128.0.0.0", true)]
    [InlineData("128.0.0.0/1", "255.255.255.255", true)]
    [InlineData("0.0.0.0/0", "0.0.0.0", true)]
    [InlineData("0.0.0.0/0", "255.255.255.255", true)]
    [InlineData("::1/128", "::1", true)]
    [InlineData("::1/128", "::2", false)]
    [InlineData("::1/128", "::", false)]
    [InlineData("::/128", "::", true)]
    [InlineData("::/128", "::1", false)]
    [InlineData("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true)]
    [InlineData("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe", false)]
    [InlineData("::/1", "7fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true)]
    [InlineData("::/1", "8000::", false)]
    [InlineData("8000::/1", "8000::", true)]
    [InlineData("8000::/1", "7fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false)]
    [InlineData("::/0", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true)]
    [InlineData("::/0", "::", true)]
    public void Contains_Address_BoundaryPrefixes(string prefix, string address, bool expected)
    {
        Assert.Equal(expected, Cidr.Parse(prefix).Contains(IPAddress.Parse(address)));
    }

    [Theory]
    [InlineData("10.0.0.0/31", "10.0.0.0", true)]
    [InlineData("10.0.0.0/31", "10.0.0.1", true)]
    [InlineData("10.0.0.0/31", "10.0.0.2", false)]
    [InlineData("10.0.0.0/30", "10.0.0.3", true)]
    [InlineData("10.0.0.0/30", "10.0.0.4", false)]
    [InlineData("2001:db8::/127", "2001:db8::1", true)]
    [InlineData("2001:db8::/127", "2001:db8::2", false)]
    [InlineData("2001:db8::/33", "2001:db8:7fff::", true)]
    [InlineData("2001:db8::/33", "2001:db8:8000::", false)]
    public void Contains_Address_OffByOneAtPrefixEdge(string prefix, string address, bool expected)
    {
        Assert.Equal(expected, Cidr.Parse(prefix).Contains(IPAddress.Parse(address)));
    }

    [Fact]
    public void Contains_Address_EveryPrefixLength_EdgesOfBlockV4()
    {
        var network = IPAddress.Parse("10.0.0.0");
        const uint Base = 0x0A000000;

        for (var len = 8; len <= 32; len++)
        {
            var cidr = Cidr.FromAddress(network, len);
            var last = Base | (uint)((ulong)uint.MaxValue >> len);

            Assert.True(cidr.Contains(network), $"/{len} first");
            Assert.True(cidr.Contains(ToV4(last)), $"/{len} last");
            Assert.False(cidr.Contains(ToV4(last + 1)), $"/{len} first address after the block");
        }
    }

    private static IPAddress ToV4(uint value) => new([(byte)(value >> 24), (byte)(value >> 16), (byte)(value >> 8), (byte)value]);

    [Fact]
    public void Contains_Address_EveryPrefixLength_V6LastAddressInBlock()
    {
        for (var len = 0; len <= 128; len++)
        {
            var cidr = Cidr.FromAddress(IPAddress.IPv6Any, len);
            var bytes = new byte[16];
            for (var bit = len; bit < 128; bit++)
            {
                bytes[bit / 8] |= (byte)(0x80 >> (bit % 8));
            }

            Assert.True(cidr.Contains(IPAddress.IPv6Any), $"/{len} first");
            Assert.True(cidr.Contains(new IPAddress(bytes)), $"/{len} last");
            if (len > 0)
            {
                var outside = new byte[16];
                outside[(len - 1) / 8] |= (byte)(0x80 >> ((len - 1) % 8));
                Assert.False(cidr.Contains(new IPAddress(outside)), $"/{len} flip of last network bit");
            }
        }
    }

    [Fact]
    public void FromAddress_EveryPrefixLengthV4_RoundTripsThroughText()
    {
        var address = IPAddress.Parse("255.255.255.255");

        for (var len = 0; len <= 32; len++)
        {
            var cidr = Cidr.FromAddress(address, len);

            Assert.Equal(len, cidr.PrefixLength);
            Assert.True(Cidr.TryParse(cidr.ToString(), out var reparsed, out var error), $"/{len}: {error}");
            Assert.Equal(cidr, reparsed);
            Assert.True(cidr.Contains(address), $"/{len} contains the address it was built from");
        }
    }

    [Fact]
    public void FromAddress_EveryPrefixLengthV6_RoundTripsThroughText()
    {
        var address = IPAddress.Parse("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff");

        for (var len = 0; len <= 128; len++)
        {
            var cidr = Cidr.FromAddress(address, len);

            Assert.Equal(len, cidr.PrefixLength);
            Assert.True(Cidr.TryParse(cidr.ToString(), out var reparsed, out var error), $"/{len}: {error}");
            Assert.Equal(cidr, reparsed);
            Assert.True(cidr.Contains(address), $"/{len} contains the address it was built from");
        }
    }

    [Fact]
    public void FromAddress_Slash32And128_KeepEveryBit()
    {
        Assert.Equal("255.255.255.255/32", Cidr.FromAddress(IPAddress.Broadcast, 32).ToString());
        Assert.Equal("0.0.0.0/32", Cidr.FromAddress(IPAddress.Any, 32).ToString());
        Assert.Equal("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128", Cidr.FromAddress(IPAddress.Parse("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"), 128).ToString());
        Assert.Equal("::1/128", Cidr.FromAddress(IPAddress.IPv6Loopback, 128).ToString());
    }

    [Fact]
    public void FromAddress_Slash1_KeepsOnlyTopBit()
    {
        Assert.Equal("128.0.0.0/1", Cidr.FromAddress(IPAddress.Broadcast, 1).ToString());
        Assert.Equal("0.0.0.0/1", Cidr.FromAddress(IPAddress.Parse("127.255.255.255"), 1).ToString());
        Assert.Equal("8000::/1", Cidr.FromAddress(IPAddress.Parse("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"), 1).ToString());
        Assert.Equal("::/1", Cidr.FromAddress(IPAddress.Parse("7fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"), 1).ToString());
    }

    [Theory]
    [InlineData("10.0.0.0", int.MinValue)]
    [InlineData("10.0.0.0", int.MaxValue)]
    [InlineData("10.0.0.0", 128)]
    [InlineData("::", 130)]
    [InlineData("::", int.MaxValue)]
    [InlineData("::", int.MinValue)]
    public void FromAddress_ExtremePrefixLengths_Throw(string address, int prefix)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => Cidr.FromAddress(IPAddress.Parse(address), prefix));
    }

    [Fact]
    public void FromAddress_Ipv4MappedBoundaryAddresses_Throw()
    {
        Assert.Throws<ArgumentException>(() => Cidr.FromAddress(IPAddress.Parse("::ffff:0.0.0.0"), 0));
        Assert.Throws<ArgumentException>(() => Cidr.FromAddress(IPAddress.Parse("::ffff:255.255.255.255"), 96));
        Assert.Throws<ArgumentException>(() => Cidr.Host(IPAddress.Parse("::ffff:1.2.3.4").MapToIPv6()));
    }

    [Fact]
    public void FromAddress_MapToIpv4OfMappedAddress_IsAccepted()
    {
        var cidr = Cidr.Host(IPAddress.Parse("::ffff:10.0.0.1").MapToIPv4());

        Assert.True(cidr.IsIpv4);
        Assert.Equal("10.0.0.1/32", cidr.ToString());
    }

    [Fact]
    public void FromAddress_Ipv4CompatibleAndNat64Addresses_AreIpv6()
    {
        var compat = Cidr.Host(IPAddress.Parse("::10.0.0.1"));
        var nat64 = Cidr.Host(IPAddress.Parse("64:ff9b::a00:1"));

        Assert.Equal(AddressFamily.InterNetworkV6, compat.Family);
        Assert.Equal(AddressFamily.InterNetworkV6, nat64.Family);
        Assert.False(compat.Overlaps(Cidr.Host(IPAddress.Parse("10.0.0.1"))));
        Assert.False(nat64.Overlaps(Cidr.Host(IPAddress.Parse("10.0.0.1"))));
    }

    [Fact]
    public void FromAddress_ScopeIdOnAddress_DoesNotAffectEqualityOrHash()
    {
        var withScope = Cidr.Host(IPAddress.Parse("fe80::1%7"));
        var withoutScope = Cidr.Host(IPAddress.Parse("fe80::1"));

        Assert.Equal(withoutScope, withScope);
        Assert.Equal(withoutScope.GetHashCode(), withScope.GetHashCode());
        Assert.Equal("fe80::1/128", withScope.ToString());
    }

    [Fact]
    public void Network_IsIsolatedFromMutationOfReturnedAddress()
    {
        var cidr = Cidr.Parse("10.1.0.0/16");
        var first = cidr.Network;

        Assert.NotSame(first, cidr.Network);
        Assert.Equal(first, cidr.Network);
        Assert.Equal("10.1.0.0/16", cidr.ToString());
    }

    [Fact]
    public void Network_OfV6Prefix_HasNoScopeId()
    {
        var network = Cidr.Parse("fe80::/10").Network;

        Assert.Equal(0, network.ScopeId);
        Assert.Equal(AddressFamily.InterNetworkV6, network.AddressFamily);
    }

    // ---------- Contains / Overlaps ----------

    [Fact]
    public void Contains_Address_Null_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => Cidr.Parse("10.0.0.0/8").Contains((IPAddress)null!));
        Assert.Throws<ArgumentNullException>(() => default(Cidr).Contains((IPAddress)null!));
    }

    [Fact]
    public void Contains_Address_ScopeIdIsIgnored()
    {
        var prefix = Cidr.Parse("fe80::/10");

        Assert.True(prefix.Contains(IPAddress.Parse("fe80::1%5")));
        Assert.True(prefix.Contains(IPAddress.Parse("fe80::1")));
        Assert.False(Cidr.Parse("fe80::/64").Contains(IPAddress.Parse("fe80:0:0:1::1%5")));
    }

    [Fact]
    public void Contains_Address_MappedIpv6AddressIsTreatedAsIpv6Only()
    {
        var mapped = IPAddress.Parse("::ffff:10.0.0.1");

        Assert.False(Cidr.Parse("10.0.0.0/8").Contains(mapped));
        Assert.False(Cidr.Parse("0.0.0.0/0").Contains(mapped));
        Assert.True(Cidr.Parse("::/0").Contains(mapped));
        Assert.False(Cidr.Parse("::/0").Contains(mapped.MapToIPv4()));
        Assert.True(Cidr.Parse("10.0.0.0/8").Contains(mapped.MapToIPv4()));
    }

    [Theory]
    [InlineData("10.0.0.0/8", "10.0.0.0/8")]
    [InlineData("0.0.0.0/0", "0.0.0.0/0")]
    [InlineData("::/0", "::/0")]
    [InlineData("10.0.0.1/32", "10.0.0.1/32")]
    [InlineData("::1/128", "::1/128")]
    public void Contains_Cidr_IsReflexive(string text, string same)
    {
        var a = Cidr.Parse(text);
        var b = Cidr.Parse(same);

        Assert.True(a.Contains(a));
        Assert.True(a.Contains(b));
        Assert.True(b.Contains(a));
        Assert.True(a.Overlaps(a));
    }

    [Theory]
    [InlineData("10.0.0.0/32", "10.0.0.1/32")]
    [InlineData("10.0.0.0/31", "10.0.0.2/31")]
    [InlineData("0.0.0.0/1", "128.0.0.0/1")]
    [InlineData("::1/128", "::2/128")]
    [InlineData("::/1", "8000::/1")]
    [InlineData("2001:db8::/33", "2001:db8:8000::/33")]
    public void Overlaps_AdjacentSiblings_FalseBothDirections(string left, string right)
    {
        var a = Cidr.Parse(left);
        var b = Cidr.Parse(right);

        Assert.False(a.Overlaps(b));
        Assert.False(b.Overlaps(a));
        Assert.False(a.Contains(b));
        Assert.False(b.Contains(a));
    }

    [Theory]
    [InlineData("0.0.0.0/0", "0.0.0.0/32")]
    [InlineData("0.0.0.0/0", "255.255.255.255/32")]
    [InlineData("128.0.0.0/1", "255.255.255.255/32")]
    [InlineData("::/0", "::/128")]
    [InlineData("::/0", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128")]
    [InlineData("8000::/1", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128")]
    public void Contains_Cidr_ExtremeHostRoutes(string outer, string inner)
    {
        var a = Cidr.Parse(outer);
        var b = Cidr.Parse(inner);

        Assert.True(a.Contains(b));
        Assert.False(b.Contains(a));
        Assert.True(a.Overlaps(b));
        Assert.True(b.Overlaps(a));
    }

    [Fact]
    public void Overlaps_IsSymmetricAndMatchesContainsForEverySamplePair()
    {
        var sample = OrderedSample.Select(Cidr.Parse).Append(default).ToArray();

        foreach (var a in sample)
        {
            foreach (var b in sample)
            {
                Assert.Equal(a.Overlaps(b), b.Overlaps(a));
                Assert.Equal(a.Contains(b) || b.Contains(a), a.Overlaps(b));
                if (a.Contains(b) && b.Contains(a))
                {
                    Assert.Equal(a, b);
                }
            }
        }
    }

    [Fact]
    public void Contains_Cidr_IsTransitive()
    {
        var sample = OrderedSample.Select(Cidr.Parse).ToArray();

        foreach (var a in sample)
        {
            foreach (var b in sample)
            {
                foreach (var c in sample)
                {
                    if (a.Contains(b) && b.Contains(c))
                    {
                        Assert.True(a.Contains(c), $"{a} > {b} > {c}");
                    }
                }
            }
        }
    }

    [Fact]
    public void Contains_Cidr_ImpliesContainsOfNetworkAddress()
    {
        var sample = OrderedSample.Select(Cidr.Parse).ToArray();

        foreach (var outer in sample)
        {
            foreach (var inner in sample)
            {
                if (outer.Contains(inner))
                {
                    Assert.True(outer.Contains(inner.Network), $"{outer} contains {inner} but not {inner.Network}");
                }
            }
        }
    }

    [Fact]
    public void MixedFamily_NeverContainsOrOverlaps()
    {
        var v4 = new[] { "0.0.0.0/0", "10.0.0.0/8", "255.255.255.255/32", "0.0.0.0/32" }.Select(Cidr.Parse).ToArray();
        var v6 = new[] { "::/0", "::/128", "::1/128", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128", "2001:db8::/32" }.Select(Cidr.Parse).ToArray();

        foreach (var a in v4)
        {
            foreach (var b in v6)
            {
                Assert.False(a.Contains(b), $"{a} vs {b}");
                Assert.False(b.Contains(a), $"{b} vs {a}");
                Assert.False(a.Overlaps(b), $"{a} vs {b}");
                Assert.False(b.Overlaps(a), $"{b} vs {a}");
                Assert.NotEqual(a, b);
                Assert.NotEqual(0, a.CompareTo(b));
            }
        }
    }

    [Fact]
    public void MixedFamily_SameNumericBits_AreDifferentValues()
    {
        // 0.0.0.0/0 and ::/0 share all-zero bits and prefix 0 but not the family.
        var v4 = Cidr.Parse("0.0.0.0/0");
        var v6 = Cidr.Parse("::/0");
        var v4Host = Cidr.Parse("0.0.0.1/32");
        var v6Host = Cidr.Parse("::1/128");

        Assert.NotEqual(v4, v6);
        Assert.NotEqual(v4Host, v6Host);
        Assert.False(v4.Equals((object)v6));
        Assert.Equal(2, new HashSet<Cidr> { v4, v6 }.Count);
        Assert.Equal(2, new HashSet<Cidr> { v4Host, v6Host }.Count);
    }

    [Fact]
    public void DefaultStruct_AgainstEverything_IsInertAndSafe()
    {
        var invalid = default(Cidr);
        var sample = OrderedSample.Select(Cidr.Parse).ToArray();

        foreach (var cidr in sample)
        {
            Assert.False(invalid.Contains(cidr));
            Assert.False(cidr.Contains(invalid));
            Assert.False(invalid.Overlaps(cidr));
            Assert.False(cidr.Overlaps(invalid));
            Assert.False(invalid.Contains(cidr.Network));
            Assert.NotEqual(invalid, cidr);
        }

        Assert.Equal(default, invalid);
        Assert.True(invalid == default);
        Assert.Equal(0, invalid.CompareTo(default));
        Assert.Equal(0, invalid.PrefixLength);
        Assert.Equal(invalid.GetHashCode(), default(Cidr).GetHashCode());
    }

    [Fact]
    public void DefaultStruct_ToStringIsNotParseable()
    {
        var text = default(Cidr).ToString();

        Assert.False(Cidr.TryParse(text, out _, out var error));
        Assert.Equal(CidrError.Empty, error);
    }

    [Fact]
    public void IsDefault_OnlyForZeroPrefixOfAValidFamily()
    {
        Assert.False(default(Cidr).IsDefault);
        Assert.True(Cidr.FromAddress(IPAddress.Parse("10.1.2.3"), 0).IsDefault);
        Assert.True(Cidr.FromAddress(IPAddress.Parse("2001:db8::1"), 0).IsDefault);
        Assert.False(Cidr.FromAddress(IPAddress.Any, 1).IsDefault);
        Assert.False(Cidr.FromAddress(IPAddress.IPv6Any, 128).IsDefault);
    }

    // ---------- Ordering, equality, hashing ----------

    [Fact]
    public void CompareTo_UnsignedBitOrder_HighBitSortsAfterLowBit()
    {
        Assert.True(Cidr.Parse("127.255.255.255/32") < Cidr.Parse("128.0.0.0/1"));
        Assert.True(Cidr.Parse("128.0.0.0/32") < Cidr.Parse("255.255.255.255/32"));
        Assert.True(Cidr.Parse("7fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128") < Cidr.Parse("8000::/1"));
        Assert.True(Cidr.Parse("8000::/128") < Cidr.Parse("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"));
        Assert.True(Cidr.Parse("::1/128") > Cidr.Parse("::/128"));
    }

    [Fact]
    public void CompareTo_SameNetworkBits_ShorterPrefixFirst()
    {
        Assert.True(Cidr.Parse("0.0.0.0/0") < Cidr.Parse("0.0.0.0/1"));
        Assert.True(Cidr.Parse("0.0.0.0/1") < Cidr.Parse("0.0.0.0/32"));
        Assert.True(Cidr.Parse("::/0") < Cidr.Parse("::/1"));
        Assert.True(Cidr.Parse("::/1") < Cidr.Parse("::/128"));
        Assert.True(Cidr.Parse("10.0.0.0/8") < Cidr.Parse("10.0.0.0/9"));
    }

    [Fact]
    public void CompareTo_IsATotalOrder_AntisymmetricTransitiveAndConsistentWithEquals()
    {
        var sample = OrderedSample.Select(Cidr.Parse).Append(default).ToArray();

        foreach (var a in sample)
        {
            var copy = a;
            Assert.Equal(0, a.CompareTo(copy));
            Assert.True(a <= copy);
            Assert.True(a >= copy);
            Assert.False(a < copy);
            Assert.False(a > copy);

            foreach (var b in sample)
            {
                Assert.Equal(Math.Sign(a.CompareTo(b)), -Math.Sign(b.CompareTo(a)));
                Assert.Equal(a.CompareTo(b) == 0, a.Equals(b));
                Assert.Equal(a.Equals(b), b.Equals(a));
                Assert.Equal(a == b, a.Equals(b));
                Assert.Equal(a != b, !a.Equals(b));
                Assert.Equal(a < b, a.CompareTo(b) < 0);
                Assert.Equal(a <= b, a.CompareTo(b) <= 0);
                Assert.Equal(a > b, a.CompareTo(b) > 0);
                Assert.Equal(a >= b, a.CompareTo(b) >= 0);
                Assert.True(a < b || a == b || a > b);
                if (a.Equals(b))
                {
                    Assert.Equal(a.GetHashCode(), b.GetHashCode());
                }

                foreach (var c in sample)
                {
                    if (a.CompareTo(b) <= 0 && b.CompareTo(c) <= 0)
                    {
                        Assert.True(a.CompareTo(c) <= 0, $"{a} <= {b} <= {c}");
                    }
                }
            }
        }
    }

    [Fact]
    public void CompareTo_SampleListIsAlreadyInAscendingOrder()
    {
        var parsed = OrderedSample.Select(Cidr.Parse).ToArray();

        for (var i = 1; i < parsed.Length; i++)
        {
            Assert.True(parsed[i - 1] < parsed[i], $"{parsed[i - 1]} should sort before {parsed[i]}");
        }
    }

    [Fact]
    public void Sort_ShuffledSample_IsDeterministic()
    {
        var expected = OrderedSample.Select(Cidr.Parse).ToArray();

        foreach (var seed in new[] { 1, 7, 42, 1234 })
        {
            var shuffled = (Cidr[])expected.Clone();
            new Random(seed).Shuffle(shuffled);

            Array.Sort(shuffled);

            Assert.Equal(expected, shuffled);
            Assert.Equal(expected, shuffled.OrderByDescending(c => c).Reverse().ToArray());
        }
    }

    [Fact]
    public void Sort_WithDuplicatesAndDefault_KeepsDefaultFirstAndDuplicatesAdjacent()
    {
        var items = new[] { "::/0", "10.0.0.0/8", "10.0.0.0/8", "0.0.0.0/0" }.Select(Cidr.Parse).Append(default).ToList();
        items.Add(Cidr.Parse("10.0.0.0/8"));

        items.Sort();

        Assert.Equal(default, items[0]);
        Assert.Equal("0.0.0.0/0", items[1].ToString());
        Assert.All(items.Skip(2).Take(3), c => Assert.Equal("10.0.0.0/8", c.ToString()));
        Assert.Equal("::/0", items[5].ToString());
    }

    [Fact]
    public void Equality_ConstructedViaDifferentPaths_IsEqualWithSameHash()
    {
        var parsed = Cidr.Parse("192.0.2.7/32");
        var host = Cidr.Host(IPAddress.Parse("192.0.2.7"));
        var masked = Cidr.FromAddress(IPAddress.Parse("192.0.2.7"), 32);
        var viaMapped = Cidr.Host(IPAddress.Parse("::ffff:192.0.2.7").MapToIPv4());

        foreach (var other in new[] { host, masked, viaMapped })
        {
            Assert.Equal(parsed, other);
            Assert.Equal(parsed.GetHashCode(), other.GetHashCode());
            Assert.True(parsed == other);
            Assert.Equal(0, parsed.CompareTo(other));
        }
    }

    [Fact]
    public void Equality_V6HostBitsMaskedAway_EqualsCanonicalParse()
    {
        var parsed = Cidr.Parse("2001:db8::/32");
        var masked = Cidr.FromAddress(IPAddress.Parse("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"), 32);

        Assert.Equal(parsed, masked);
        Assert.Equal(parsed.GetHashCode(), masked.GetHashCode());
    }

    [Fact]
    public void Dictionary_KeyedByCidr_FindsEquivalentInstanceAndNotNeighbours()
    {
        var map = new Dictionary<Cidr, string>
        {
            [Cidr.Parse("10.0.0.0/8")] = "ten",
            [Cidr.Parse("10.0.0.0/9")] = "ten-low",
            [Cidr.Parse("::/0")] = "v6-default",
            [Cidr.Parse("0.0.0.0/0")] = "v4-default",
        };

        Assert.Equal("ten", map[Cidr.FromAddress(IPAddress.Parse("10.200.1.1"), 8)]);
        Assert.Equal("ten-low", map[Cidr.FromAddress(IPAddress.Parse("10.1.1.1"), 9)]);
        Assert.Equal("v6-default", map[Cidr.FromAddress(IPAddress.Parse("2001:db8::1"), 0)]);
        Assert.Equal("v4-default", map[Cidr.FromAddress(IPAddress.Parse("1.1.1.1"), 0)]);
        Assert.False(map.ContainsKey(Cidr.Parse("10.128.0.0/9")));
        Assert.False(map.ContainsKey(default));
    }

    [Fact]
    public void SortedSet_UsesCompareToForUniquenessAndOrder()
    {
        var set = new SortedSet<Cidr>(OrderedSample.Select(Cidr.Parse).Reverse());
        set.Add(Cidr.FromAddress(IPAddress.Parse("10.99.99.99"), 8));
        set.Add(Cidr.Parse("10.0.0.0/8"));

        Assert.Equal(OrderedSample.Length, set.Count);
        Assert.Equal(OrderedSample.Select(Cidr.Parse), set);
    }

    [Fact]
    public void IComparable_And_IEquatable_BoxedValuesBehaveLikeStructs()
    {
        object boxedSame = Cidr.Parse("10.0.0.0/8");
        object boxedOther = Cidr.Parse("10.0.0.0/9");

        AssertGenericContracts(Cidr.Parse("10.0.0.0/8"), Cidr.Parse("10.0.0.0/8"), Cidr.Parse("10.0.0.0/9"));
        Assert.True(boxedSame.Equals(Cidr.Parse("10.0.0.0/8")));
        Assert.False(boxedSame.Equals(boxedOther));
    }

    private static void AssertGenericContracts<T>(T value, T same, T bigger)
        where T : IEquatable<T>, IComparable<T>
    {
        Assert.True(value.Equals(same));
        Assert.False(value.Equals(bigger));
        Assert.Equal(0, value.CompareTo(same));
        Assert.True(value.CompareTo(bigger) < 0);
        Assert.True(bigger.CompareTo(value) > 0);
    }

    // ---------- IpRules ----------

    [Theory]
    [InlineData("169.254.169.254", true)]
    [InlineData("169.254.0.1", true)]
    [InlineData("169.254.0.0", true)]
    [InlineData("169.254.255.254", true)]
    [InlineData("169.254.169.253", true)]
    [InlineData("169.253.169.254", false)]
    [InlineData("169.255.169.254", false)]
    [InlineData("168.254.169.254", false)]
    [InlineData("170.254.169.254", false)]
    [InlineData("fe80::1", false)]
    [InlineData("fe80::a9fe:a9fe", false)]
    [InlineData("::ffff:169.254.169.254", false)]
    [InlineData("::ffff:a9fe:a9fe", false)]
    [InlineData("fd00:ec2::254", false)]
    public void IsApipa_MetadataAndNeighbours(string address, bool expected)
    {
        Assert.Equal(expected, IpRules.IsApipa(IPAddress.Parse(address)));
    }

    [Fact]
    public void IsApipa_MappedFormOfApipaAddress_IsFalseButMapToIpv4IsTrue()
    {
        var mapped = IPAddress.Parse("::ffff:169.254.1.1");

        Assert.False(IpRules.IsApipa(mapped));
        Assert.True(IpRules.IsApipa(mapped.MapToIPv4()));
    }

    [Fact]
    public void IsApipa_Ipv6WithScopeId_IsFalse()
    {
        Assert.False(IpRules.IsApipa(IPAddress.Parse("fe80::1%12")));
    }

    [Theory]
    [InlineData("100.64.0.0")]
    [InlineData("100.64.0.1")]
    [InlineData("100.100.100.100")]
    [InlineData("100.127.255.255")]
    [InlineData("100.63.255.255")]
    [InlineData("100.128.0.0")]
    public void IsUsableUnicastIpv4_CgnatSharedAddressSpace_IsUsable(string address)
    {
        // RFC 6598 100.64.0.0/10 is deliberately not in the reserved set: it is routable on ISP-NAT and VPN overlay networks.
        Assert.True(IpRules.IsUsableUnicastIpv4(IPAddress.Parse(address)));
    }

    [Theory]
    [InlineData("192.0.2.0")]
    [InlineData("192.0.2.255")]
    [InlineData("198.51.100.0")]
    [InlineData("198.51.100.1")]
    [InlineData("203.0.113.0")]
    [InlineData("203.0.113.255")]
    [InlineData("198.18.0.1")]
    [InlineData("198.19.255.255")]
    [InlineData("192.0.0.1")]
    [InlineData("192.88.99.1")]
    public void IsUsableUnicastIpv4_DocumentationBenchmarkAndAnycastRelay_AreNotReserved(string address)
    {
        Assert.True(IpRules.IsUsableUnicastIpv4(IPAddress.Parse(address)));
    }

    [Theory]
    [InlineData("10.0.0.0")]
    [InlineData("10.255.255.255")]
    [InlineData("172.16.0.1")]
    [InlineData("172.31.255.255")]
    [InlineData("192.168.0.1")]
    [InlineData("192.168.255.255")]
    [InlineData("192.168.1.255")]
    [InlineData("10.0.0.255")]
    [InlineData("1.0.0.0")]
    [InlineData("126.255.255.255")]
    [InlineData("128.0.0.0")]
    [InlineData("169.253.255.255")]
    [InlineData("169.255.0.0")]
    [InlineData("223.255.255.254")]
    public void IsUsableUnicastIpv4_PrivateAndBoundaryNeighbours_AreUsable(string address)
    {
        Assert.True(IpRules.IsUsableUnicastIpv4(IPAddress.Parse(address)));
    }

    [Theory]
    [InlineData("0.0.0.0")]
    [InlineData("0.0.0.1")]
    [InlineData("0.255.255.255")]
    [InlineData("127.0.0.0")]
    [InlineData("127.0.0.1")]
    [InlineData("127.1.2.3")]
    [InlineData("127.255.255.254")]
    [InlineData("169.254.0.0")]
    [InlineData("169.254.169.254")]
    [InlineData("169.254.255.255")]
    [InlineData("224.0.0.0")]
    [InlineData("224.0.0.251")]
    [InlineData("232.1.1.1")]
    [InlineData("239.255.255.250")]
    [InlineData("240.0.0.0")]
    [InlineData("247.1.2.3")]
    [InlineData("254.255.255.255")]
    [InlineData("255.255.255.254")]
    [InlineData("255.255.255.255")]
    public void IsUsableUnicastIpv4_ReservedRanges_AreNotUsable(string address)
    {
        Assert.False(IpRules.IsUsableUnicastIpv4(IPAddress.Parse(address)));
    }

    [Fact]
    public void IsUsableUnicastIpv4_StaticAddressConstants()
    {
        Assert.False(IpRules.IsUsableUnicastIpv4(IPAddress.Any));
        Assert.False(IpRules.IsUsableUnicastIpv4(IPAddress.Loopback));
        Assert.False(IpRules.IsUsableUnicastIpv4(IPAddress.Broadcast));
        Assert.False(IpRules.IsUsableUnicastIpv4(IPAddress.None));
        Assert.False(IpRules.IsUsableUnicastIpv4(IPAddress.IPv6Any));
        Assert.False(IpRules.IsUsableUnicastIpv4(IPAddress.IPv6Loopback));
        Assert.False(IpRules.IsUsableUnicastIpv4(IPAddress.IPv6None));
    }

    [Theory]
    [InlineData("fe80::1")]
    [InlineData("fe80::1%12")]
    [InlineData("fc00::1")]
    [InlineData("fd12:3456:789a::1")]
    [InlineData("fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")]
    [InlineData("ff02::1")]
    [InlineData("ff02::fb")]
    [InlineData("2001:db8::1")]
    [InlineData("2001:4860:4860::8888")]
    [InlineData("::")]
    [InlineData("::1")]
    [InlineData("64:ff9b::a00:1")]
    [InlineData("::ffff:8.8.8.8")]
    [InlineData("::ffff:127.0.0.1")]
    [InlineData("::ffff:169.254.169.254")]
    [InlineData("::a00:1")]
    public void IsUsableUnicastIpv4_AnyIpv6IncludingMappedAndUla_IsFalse(string address)
    {
        Assert.False(IpRules.IsUsableUnicastIpv4(IPAddress.Parse(address)));
    }

    [Fact]
    public void IsUsableUnicastIpv4_MappedForm_BecomesUsableOnlyAfterExplicitMapToIpv4()
    {
        var mapped = IPAddress.Parse("::ffff:8.8.8.8");

        Assert.False(IpRules.IsUsableUnicastIpv4(mapped));
        Assert.True(IpRules.IsUsableUnicastIpv4(mapped.MapToIPv4()));
        Assert.False(IpRules.IsUsableUnicastIpv4(IPAddress.Parse("::ffff:127.0.0.1").MapToIPv4()));
        Assert.False(IpRules.IsUsableUnicastIpv4(IPAddress.Parse("::ffff:169.254.169.254").MapToIPv4()));
    }

    [Fact]
    public void IsUsableUnicastIpv4_AgreesWithIsReservedIpv4RangeOnHostRoutes()
    {
        var probes = new[]
        {
            "0.0.0.0", "0.255.255.255", "1.0.0.0", "100.64.0.1", "126.255.255.255", "127.0.0.1", "128.0.0.0", "169.253.255.255",
            "169.254.0.0", "169.254.169.254", "169.254.255.255", "169.255.0.0", "192.168.1.1", "223.255.255.255", "224.0.0.0",
            "239.255.255.255", "240.0.0.0", "255.255.255.255",
        };

        foreach (var text in probes)
        {
            var address = IPAddress.Parse(text);

            Assert.Equal(!IpRules.IsReservedIpv4Range(Cidr.Host(address)), IpRules.IsUsableUnicastIpv4(address));
        }
    }

    [Fact]
    public void IsUsableUnicastIpv4_EveryOctetBoundaryOfTheFirstOctet_FollowsTheReservedList()
    {
        for (var first = 0; first <= 255; first++)
        {
            var reserved = first is 0 or 127 or >= 224;
            var address = new IPAddress([(byte)first, 1, 1, 1]);

            Assert.Equal(!reserved, IpRules.IsUsableUnicastIpv4(address));
        }
    }

    [Theory]
    [InlineData("169.254.169.254/32", true)]
    [InlineData("169.254.169.0/24", true)]
    [InlineData("169.254.0.0/16", true)]
    [InlineData("169.254.0.0/15", true)]
    [InlineData("169.252.0.0/14", true)]
    [InlineData("169.0.0.0/8", true)]
    [InlineData("169.253.0.0/16", false)]
    [InlineData("169.255.0.0/16", false)]
    [InlineData("169.255.255.255/32", false)]
    [InlineData("169.253.255.255/32", false)]
    public void IsReservedIpv4Range_MetadataEndpointAndNeighbours(string prefix, bool expected)
    {
        Assert.Equal(expected, IpRules.IsReservedIpv4Range(Cidr.Parse(prefix)));
    }

    [Theory]
    [InlineData("100.64.0.0/10")]
    [InlineData("100.64.0.0/32")]
    [InlineData("100.0.0.0/8")]
    [InlineData("192.0.2.0/24")]
    [InlineData("198.51.100.0/24")]
    [InlineData("203.0.113.0/24")]
    [InlineData("198.18.0.0/15")]
    [InlineData("10.0.0.0/8")]
    [InlineData("172.16.0.0/12")]
    [InlineData("192.168.0.0/16")]
    [InlineData("192.168.255.255/32")]
    public void IsReservedIpv4Range_CgnatDocumentationAndPrivate_AreNotReserved(string prefix)
    {
        Assert.False(IpRules.IsReservedIpv4Range(Cidr.Parse(prefix)));
    }

    [Theory]
    [InlineData("0.0.0.0/32", true)]
    [InlineData("0.255.255.255/32", true)]
    [InlineData("1.0.0.0/32", false)]
    [InlineData("1.0.0.0/8", false)]
    [InlineData("0.0.0.0/9", true)]
    [InlineData("126.255.255.255/32", false)]
    [InlineData("127.0.0.0/32", true)]
    [InlineData("127.255.255.255/32", true)]
    [InlineData("128.0.0.0/32", false)]
    [InlineData("223.255.255.255/32", false)]
    [InlineData("224.0.0.0/32", true)]
    [InlineData("239.255.255.255/32", true)]
    [InlineData("240.0.0.0/32", true)]
    [InlineData("254.255.255.255/32", true)]
    [InlineData("255.255.255.255/32", true)]
    [InlineData("255.255.255.254/31", true)]
    public void IsReservedIpv4Range_RangeEdges(string prefix, bool expected)
    {
        Assert.Equal(expected, IpRules.IsReservedIpv4Range(Cidr.Parse(prefix)));
    }

    [Theory]
    [InlineData("0.0.0.0/0")]
    [InlineData("0.0.0.0/1")]
    [InlineData("128.0.0.0/1")]
    [InlineData("192.0.0.0/2")]
    [InlineData("224.0.0.0/3")]
    [InlineData("128.0.0.0/2")]
    public void IsReservedIpv4Range_CoveringPrefixOfAnyReservedBlock_IsReserved(string prefix)
    {
        Assert.True(IpRules.IsReservedIpv4Range(Cidr.Parse(prefix)));
    }

    [Theory]
    [InlineData("fe80::/10")]
    [InlineData("fe80::/64")]
    [InlineData("fc00::/7")]
    [InlineData("fd00::/8")]
    [InlineData("ff00::/8")]
    [InlineData("::1/128")]
    [InlineData("::/128")]
    [InlineData("64:ff9b::/96")]
    [InlineData("2001:db8::/32")]
    [InlineData("::/1")]
    [InlineData("::/0")]
    public void IsReservedIpv4Range_AnyIpv6Prefix_IsFalseBecauseOfFamilyNotRange(string prefix)
    {
        var cidr = Cidr.Parse(prefix);

        Assert.False(IpRules.IsReservedIpv4Range(cidr));
        Assert.False(cidr.IsIpv4);
    }

    [Fact]
    public void IsReservedIpv4Range_IsMonotonicUnderWidening()
    {
        // If a prefix is reserved, every prefix that contains it is reserved too.
        var sample = new[]
        {
            "0.0.0.0/32", "127.0.0.1/32", "169.254.169.254/32", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
            "255.255.255.255/32", "10.0.0.0/8", "100.64.0.0/10", "8.8.8.8/32", "0.0.0.0/0", "128.0.0.0/1",
        }.Select(Cidr.Parse).ToArray();

        foreach (var inner in sample.Where(IpRules.IsReservedIpv4Range))
        {
            foreach (var outer in sample.Where(o => o.Contains(inner)))
            {
                Assert.True(IpRules.IsReservedIpv4Range(outer), $"{outer} contains reserved {inner}");
            }
        }
    }

    [Fact]
    public void IsReservedIpv4Range_AgreesWithBruteForceOverFirstTwoOctetsAtSlash16()
    {
        for (var a = 0; a <= 255; a++)
        {
            foreach (var b in new[] { 0, 1, 63, 64, 127, 128, 168, 169, 170, 254, 255 })
            {
                var prefix = Cidr.FromAddress(new IPAddress([(byte)a, (byte)b, 0, 0]), 16);
                var expected = a is 0 or 127 or >= 224 || (a == 169 && b == 254);

                Assert.Equal(expected, IpRules.IsReservedIpv4Range(prefix));
            }
        }
    }

    [Fact]
    public void IpRules_NullAddress_ThrowsArgumentNullException()
    {
        Assert.Throws<ArgumentNullException>(() => IpRules.IsApipa(null!));
        Assert.Throws<ArgumentNullException>(() => IpRules.IsUsableUnicastIpv4(null!));
    }

    [Fact]
    public void IpRules_DefaultCidr_IsNotReservedAndDoesNotThrow()
    {
        Assert.False(IpRules.IsReservedIpv4Range(default));
    }
}
