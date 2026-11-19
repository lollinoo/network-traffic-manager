using System.Net;
using System.Runtime.InteropServices;
using Ntm.Core.Execution;
using Ntm.Core.Net;
using Ntm.Windows.Interop;
using Ntm.Windows.Routing;

namespace Ntm.Windows.IntegrationTests.Routing;

// Pure: no P/Invoke and no native writer is ever constructed here (M6, T07 defence, "no default route" proof).
public class RouteRowBuilderTests
{
    private const ulong Luid = 0x0006_0000_0000_0000UL;

    private static RouteWriteRequest Request(string destination, string nextHop = "10.9.0.1", ulong luid = Luid, uint metric = 25) =>
        new(luid, Cidr.Parse(destination), IPAddress.Parse(nextHop), metric);

    // MIB_IPFORWARD_ROW2 contains InlineArray members, so ValueType.Equals is unusable: compare the raw bytes.
    private static void AssertZeroed(MIB_IPFORWARD_ROW2 row) =>
        Assert.True(MemoryMarshal.AsBytes(new ReadOnlySpan<MIB_IPFORWARD_ROW2>(in row)).IndexOfAnyExcept((byte)0) < 0);

    [Fact]
    public void TryBuild_Ipv4Slash16_SetsEveryFieldExplicitly()
    {
        var built = RouteRowBuilder.TryBuild(Request("10.1.0.0/16"), out var row);

        Assert.True(built);
        Assert.Equal(Luid, row.InterfaceLuid);
        Assert.Equal(0u, row.InterfaceIndex);
        Assert.Equal(SockAddr.AfInet, row.DestinationPrefix.Prefix.si_family);
        Assert.Equal(16, row.DestinationPrefix.PrefixLength);
        Assert.Equal(new IPAddress([10, 1, 0, 0]), SockAddr.ToIPAddress(row.DestinationPrefix.Prefix));
        Assert.Equal(SockAddr.AfInet, row.NextHop.si_family);
        Assert.Equal(new IPAddress([10, 9, 0, 1]), SockAddr.ToIPAddress(row.NextHop));
        Assert.Equal(0, row.SitePrefixLength);
        Assert.Equal(uint.MaxValue, row.ValidLifetime);
        Assert.Equal(uint.MaxValue, row.PreferredLifetime);
        Assert.Equal(25u, row.Metric);
        Assert.Equal(3, row.Protocol);
        Assert.Equal(0, row.Loopback);
        Assert.Equal(0, row.AutoconfigureAddress);
        Assert.Equal(0, row.Publish);
        Assert.Equal(0, row.Immortal);
        Assert.Equal(0u, row.Age);
        Assert.Equal(0, row.Origin);
    }

    [Fact]
    public void TryBuild_ZeroNextHop_IsOnLink()
    {
        var built = RouteRowBuilder.TryBuild(Request("10.1.0.0/16", nextHop: "0.0.0.0"), out var row);

        Assert.True(built);
        Assert.Equal(SockAddr.AfInet, row.NextHop.si_family);
        Assert.True(SockAddr.IsZero(row.NextHop));
    }

    [Theory]
    [InlineData("0.0.0.0/0")]
    [InlineData("0.0.0.0/1")]
    [InlineData("128.0.0.0/1")]
    [InlineData("10.0.0.0/7")]
    public void TryBuild_DefaultOrHalfDefaultPrefix_IsRefused(string destination)
    {
        Assert.False(RouteRowBuilder.TryBuild(Request(destination), out var row));
        AssertZeroed(row);
    }

    [Fact]
    public void TryBuild_Ipv6Destination_IsRefused()
    {
        Assert.False(RouteRowBuilder.TryBuild(Request("2001:db8::/32"), out var row));
        AssertZeroed(row);
    }

    [Fact]
    public void TryBuild_Ipv6NextHop_IsRefused()
    {
        Assert.False(RouteRowBuilder.TryBuild(Request("10.1.0.0/16", nextHop: "fe80::1"), out _));
    }

    [Fact]
    public void TryBuild_NullNextHop_IsRefused()
    {
        var request = new RouteWriteRequest(Luid, Cidr.Parse("10.1.0.0/16"), null!, 25);

        Assert.False(RouteRowBuilder.TryBuild(request, out _));
    }

    [Fact]
    public void TryBuild_DefaultCidr_IsRefused()
    {
        var request = new RouteWriteRequest(Luid, default, IPAddress.Parse("10.9.0.1"), 25);

        Assert.False(RouteRowBuilder.TryBuild(request, out _));
    }

    [Fact]
    public void Cidr_NonCanonicalPrefix_CannotReachTheBuilder()
    {
        // Core's Cidr cannot hold host bits, so 10.1.0.1/16 is refused before a RouteWriteRequest exists.
        Assert.False(Cidr.TryParse("10.1.0.1/16", out _, out var error));
        Assert.Equal(CidrError.HostBitsSet, error);
    }

    [Fact]
    public void TryBuild_ZeroLuid_IsRefused()
    {
        Assert.False(RouteRowBuilder.TryBuild(Request("10.1.0.0/16", luid: 0), out var row));
        AssertZeroed(row);
    }

    [Fact]
    public void TryBuild_NullRequest_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => RouteRowBuilder.TryBuild(null!, out _));
    }

    [Fact]
    public void TryBuild_AllPrefixLengths_RefusedExactlyForZeroToSeven()
    {
        for (var length = 0; length <= 32; length++)
        {
            var request = new RouteWriteRequest(Luid, Cidr.FromAddress(IPAddress.Parse("10.0.0.0"), length), IPAddress.Parse("10.9.0.1"), 25);

            var built = RouteRowBuilder.TryBuild(request, out var row);

            Assert.Equal(length >= 8, built);
            if (built)
            {
                Assert.Equal(length, row.DestinationPrefix.PrefixLength);
            }
            else
            {
                AssertZeroed(row);
            }
        }
    }
}
