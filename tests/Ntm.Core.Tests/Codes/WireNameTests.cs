using Ntm.Core.Codes;

namespace Ntm.Core.Tests.Codes;

public enum Sample { Ok, ProbeOk, Ipv6NotSupported, VpnStateUnknown, X, TcpTimeout }

[Flags]
public enum SampleKinds { None = 0, Route = 1, Interface = 2 }

public class WireNameTests
{
    [Theory]
    [InlineData(NtmStatusCode.Ok, "OK")]
    [InlineData(NtmStatusCode.VpnStateUnknown, "VPN_STATE_UNKNOWN")]
    [InlineData(NtmStatusCode.PolicyInvalid, "POLICY_INVALID")]
    [InlineData(NtmStatusCode.NoApproval, "NO_APPROVAL")]
    [InlineData(NtmStatusCode.RouteConflict, "ROUTE_CONFLICT")]
    [InlineData(NtmStatusCode.EnforcementSuspected, "ENFORCEMENT_SUSPECTED")]
    [InlineData(NtmStatusCode.ProxyUnavailable, "PROXY_UNAVAILABLE")]
    [InlineData(NtmStatusCode.DnsFailure, "DNS_FAILURE")]
    [InlineData(NtmStatusCode.RollbackIncomplete, "ROLLBACK_INCOMPLETE")]
    public void Of_NtmStatusCode_MatchesSpec11(NtmStatusCode code, string wire)
    {
        Assert.Equal(wire, WireName.Of(code));
    }

    [Fact]
    public void Of_AllNtmStatusCodes_MatchSpec11()
    {
        var expected = new[]
        {
            "OK", "VPN_STATE_UNKNOWN", "POLICY_INVALID", "NO_APPROVAL", "ROUTE_CONFLICT", "ENFORCEMENT_SUSPECTED",
            "PROXY_UNAVAILABLE", "DNS_FAILURE", "ROLLBACK_INCOMPLETE",
        };

        Assert.Equal(expected, Enum.GetValues<NtmStatusCode>().Select(WireName.Of));
    }

    [Theory]
    [InlineData(Sample.ProbeOk, "PROBE_OK")]
    [InlineData(Sample.Ipv6NotSupported, "IPV6_NOT_SUPPORTED")]
    [InlineData(Sample.TcpTimeout, "TCP_TIMEOUT")]
    [InlineData(Sample.X, "X")]
    public void Of_PascalCase_BecomesScreamingSnake(Sample value, string wire)
    {
        Assert.Equal(wire, WireName.Of(value));
    }

    [Fact]
    public void Of_UndefinedValue_Throws()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => WireName.Of((Sample)99));
        Assert.Throws<ArgumentOutOfRangeException>(() => WireName.Of(SampleKinds.Route | SampleKinds.Interface));
    }

    [Fact]
    public void TryParse_EveryNtmStatusCode_RoundTrips()
    {
        foreach (var code in Enum.GetValues<NtmStatusCode>())
        {
            Assert.True(WireName.TryParse<NtmStatusCode>(WireName.Of(code), out var parsed));
            Assert.Equal(code, parsed);
        }
    }

    [Fact]
    public void TryParse_EverySampleValue_RoundTrips()
    {
        foreach (var value in Enum.GetValues<Sample>())
        {
            Assert.True(WireName.TryParse<Sample>(WireName.Of(value), out var parsed));
            Assert.Equal(value, parsed);
        }
    }

    [Theory]
    [InlineData("")]
    [InlineData("UNKNOWN")]
    [InlineData("vpn_state_unknown")]
    [InlineData("Vpn_State_Unknown")]
    [InlineData("VpnStateUnknown")]
    [InlineData(" OK")]
    [InlineData("OK ")]
    [InlineData("0")]
    [InlineData("1")]
    public void TryParse_Unknown_False(string wire)
    {
        Assert.False(WireName.TryParse<NtmStatusCode>(wire, out var value));
        Assert.Equal(default, value);
    }

    [Fact]
    public void TryParse_Null_False()
    {
        Assert.False(WireName.TryParse<NtmStatusCode>(null, out _));
    }
}
