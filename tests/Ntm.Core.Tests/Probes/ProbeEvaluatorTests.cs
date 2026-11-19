using Ntm.Core.Codes;
using Ntm.Core.Inventory;
using Ntm.Core.Policy;
using Ntm.Core.Probes;

namespace Ntm.Core.Tests.Probes;

public class ProbeEvaluatorTests
{
    private static ProbeTarget Target(ProbeExpectation expect) =>
        new("x-https", PrefixOwner.X, ProbeProtocol.Https, "service.x.example", 443, "/", ExecutionContextKind.Service, expect, false);

    private static ProbeResult Result(ProbeOutcome outcome) =>
        new("x-https", ExecutionContextKind.Service, outcome, null, null, TimeSpan.FromMilliseconds(40), DateTimeOffset.UnixEpoch);

    [Theory]
    [InlineData(ProbeOutcome.ProbeOk, true)]
    [InlineData(ProbeOutcome.DnsFailure, false)]
    [InlineData(ProbeOutcome.TcpRefused, false)]
    [InlineData(ProbeOutcome.TcpTimeout, false)]
    [InlineData(ProbeOutcome.ProbeTimeout, false)]
    [InlineData(ProbeOutcome.NoRouteObserved, false)]
    [InlineData(ProbeOutcome.TlsValidationFailed, false)]
    [InlineData(ProbeOutcome.ProxyUnavailable, false)]
    [InlineData(ProbeOutcome.ProxyTunnelFailed, false)]
    [InlineData(ProbeOutcome.ProxyAuthRequired, false)]
    [InlineData(ProbeOutcome.HttpAuthFailed, false)]
    [InlineData(ProbeOutcome.HttpProtocolAnomaly, false)]
    [InlineData(ProbeOutcome.RedirectObserved, false)]
    [InlineData(ProbeOutcome.HttpGatewayError, false)]
    [InlineData(ProbeOutcome.HttpUnexpectedStatus, false)]
    [InlineData(ProbeOutcome.ProbeCancelled, false)]
    [InlineData(ProbeOutcome.ProbeError, false)]
    public void MeetsExpectation_Reachable_MetOnlyByProbeOk(ProbeOutcome outcome, bool expected)
    {
        Assert.Equal(expected, ProbeEvaluator.MeetsExpectation(Target(ProbeExpectation.Reachable), Result(outcome)));
    }

    [Theory]
    [InlineData(ProbeOutcome.ProbeOk, false)]
    [InlineData(ProbeOutcome.DnsFailure, true)]
    [InlineData(ProbeOutcome.TcpRefused, true)]
    [InlineData(ProbeOutcome.TcpTimeout, true)]
    [InlineData(ProbeOutcome.ProbeTimeout, true)]
    [InlineData(ProbeOutcome.NoRouteObserved, true)]
    [InlineData(ProbeOutcome.TlsValidationFailed, true)]
    [InlineData(ProbeOutcome.ProxyUnavailable, true)]
    [InlineData(ProbeOutcome.ProxyTunnelFailed, true)]
    [InlineData(ProbeOutcome.ProxyAuthRequired, false)]
    [InlineData(ProbeOutcome.HttpAuthFailed, true)]
    [InlineData(ProbeOutcome.HttpProtocolAnomaly, true)]
    [InlineData(ProbeOutcome.RedirectObserved, true)]
    [InlineData(ProbeOutcome.HttpGatewayError, true)]
    [InlineData(ProbeOutcome.HttpUnexpectedStatus, true)]
    [InlineData(ProbeOutcome.ProbeCancelled, false)]
    [InlineData(ProbeOutcome.ProbeError, false)]
    public void MeetsExpectation_Unreachable_NotMetByOkOrInconclusiveOutcomes(ProbeOutcome outcome, bool expected)
    {
        // A credential-less 407 only proves the proxy is up (the destination ACL never ran); ProbeError is the runner's own failure.
        Assert.Equal(expected, ProbeEvaluator.MeetsExpectation(Target(ProbeExpectation.Unreachable), Result(outcome)));
    }

    [Fact]
    public void MeetsExpectation_UnreachableAndTimeout_IsMet()
    {
        Assert.True(ProbeEvaluator.MeetsExpectation(Target(ProbeExpectation.Unreachable), Result(ProbeOutcome.TcpTimeout)));
    }

    [Theory]
    [InlineData(ProbeExpectation.Reachable)]
    [InlineData(ProbeExpectation.Unreachable)]
    public void MeetsExpectation_Cancelled_NeverMet(ProbeExpectation expect)
    {
        Assert.False(ProbeEvaluator.MeetsExpectation(Target(expect), Result(ProbeOutcome.ProbeCancelled)));
    }

    [Fact]
    public void ToStatusCode_DnsFailure_MapsToDnsFailure()
    {
        Assert.Equal(NtmStatusCode.DnsFailure, ProbeEvaluator.ToStatusCode(ProbeOutcome.DnsFailure));
    }

    [Theory]
    [InlineData(ProbeOutcome.ProxyUnavailable)]
    [InlineData(ProbeOutcome.ProxyTunnelFailed)]
    public void ToStatusCode_ProxyOutcomes_MapToProxyUnavailable(ProbeOutcome outcome)
    {
        Assert.Equal(NtmStatusCode.ProxyUnavailable, ProbeEvaluator.ToStatusCode(outcome));
    }

    [Fact]
    public void ToStatusCode_ProxyAuthRequired_IsNotProxyUnavailable()
    {
        // A 407 proves the proxy answered; it stays visible through the PROXY_AUTH_REQUIRED outcome, not as a cause.
        Assert.Equal(NtmStatusCode.Ok, ProbeEvaluator.ToStatusCode(ProbeOutcome.ProxyAuthRequired));
    }

    [Theory]
    [InlineData(ProbeOutcome.ProbeOk)]
    [InlineData(ProbeOutcome.TcpRefused)]
    [InlineData(ProbeOutcome.TcpTimeout)]
    [InlineData(ProbeOutcome.ProbeTimeout)]
    [InlineData(ProbeOutcome.NoRouteObserved)]
    [InlineData(ProbeOutcome.TlsValidationFailed)]
    [InlineData(ProbeOutcome.HttpAuthFailed)]
    [InlineData(ProbeOutcome.HttpProtocolAnomaly)]
    [InlineData(ProbeOutcome.RedirectObserved)]
    [InlineData(ProbeOutcome.HttpGatewayError)]
    [InlineData(ProbeOutcome.HttpUnexpectedStatus)]
    [InlineData(ProbeOutcome.ProbeCancelled)]
    [InlineData(ProbeOutcome.ProbeError)]
    public void ToStatusCode_OtherOutcomes_MapToOk(ProbeOutcome outcome)
    {
        Assert.Equal(NtmStatusCode.Ok, ProbeEvaluator.ToStatusCode(outcome));
    }
}
