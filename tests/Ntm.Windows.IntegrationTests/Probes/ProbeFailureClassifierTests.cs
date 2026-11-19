using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using Ntm.Core.Policy;
using Ntm.Core.Probes;
using Ntm.Windows.Probes;

namespace Ntm.Windows.IntegrationTests.Probes;

public class ProbeFailureClassifierTests
{
    private static SocketException Sock(SocketError error) => new((int)error);

    private static HttpRequestException Http(HttpRequestError error, Exception? inner = null) =>
        new(error, "synthetic", inner);

    [Theory]
    [InlineData(SocketError.HostNotFound, ProbeProtocol.Dns)]
    [InlineData(SocketError.TryAgain, ProbeProtocol.Dns)]
    [InlineData(SocketError.NoData, ProbeProtocol.Dns)]
    [InlineData(SocketError.NoRecovery, ProbeProtocol.Dns)]
    [InlineData(SocketError.HostNotFound, ProbeProtocol.Tcp)]
    [InlineData(SocketError.HostNotFound, ProbeProtocol.Https)]
    public void Classify_DnsSocketErrors_DnsFailureWithNativeCode(SocketError error, ProbeProtocol protocol)
    {
        var (outcome, code) = ProbeFailureClassifier.Classify(Sock(error), protocol, viaProxy: false, timedOut: false);

        Assert.Equal(ProbeOutcome.DnsFailure, outcome);
        Assert.Equal((int)error, code);
    }

    [Fact]
    public void Classify_HttpNameResolutionError_DnsFailure()
    {
        var (outcome, code) = ProbeFailureClassifier.Classify(
            Http(HttpRequestError.NameResolutionError), ProbeProtocol.Https, false, false);

        Assert.Equal(ProbeOutcome.DnsFailure, outcome);
        Assert.Null(code);
    }

    [Theory]
    [InlineData(ProbeProtocol.Tcp)]
    [InlineData(ProbeProtocol.Https)]
    public void Classify_ConnectionRefused_TcpRefused(ProbeProtocol protocol)
    {
        var ex = Http(HttpRequestError.ConnectionError, Sock(SocketError.ConnectionRefused));

        var (outcome, code) = ProbeFailureClassifier.Classify(ex, protocol, false, false);

        Assert.Equal(ProbeOutcome.TcpRefused, outcome);
        Assert.Equal(10061, code);
    }

    [Fact]
    public void Classify_BareRefusedSocketException_TcpRefused()
    {
        var (outcome, code) = ProbeFailureClassifier.Classify(
            Sock(SocketError.ConnectionRefused), ProbeProtocol.Tcp, false, false);

        Assert.Equal(ProbeOutcome.TcpRefused, outcome);
        Assert.Equal(10061, code);
    }

    [Fact]
    public void Classify_ConnectionRefusedViaProxy_ProxyUnavailable()
    {
        var ex = Http(HttpRequestError.ConnectionError, Sock(SocketError.ConnectionRefused));

        var (outcome, code) = ProbeFailureClassifier.Classify(ex, ProbeProtocol.Https, viaProxy: true, false);

        Assert.Equal(ProbeOutcome.ProxyUnavailable, outcome);
        Assert.Equal(10061, code);
    }

    [Fact]
    public void Classify_NameResolutionViaProxy_ProxyUnavailable()
    {
        var ex = Http(HttpRequestError.NameResolutionError, Sock(SocketError.HostNotFound));

        var (outcome, code) = ProbeFailureClassifier.Classify(ex, ProbeProtocol.Https, true, false);

        Assert.Equal(ProbeOutcome.ProxyUnavailable, outcome);
        Assert.Equal(11001, code);
    }

    [Fact]
    public void Classify_ConnectionErrorWithoutSocketViaProxy_ProxyUnavailable()
    {
        var (outcome, code) = ProbeFailureClassifier.Classify(
            Http(HttpRequestError.ConnectionError), ProbeProtocol.Https, true, false);

        Assert.Equal(ProbeOutcome.ProxyUnavailable, outcome);
        Assert.Null(code);
    }

    [Fact]
    public void Classify_ConnectionErrorWithoutSocketDirect_ProbeError()
    {
        var (outcome, _) = ProbeFailureClassifier.Classify(
            Http(HttpRequestError.ConnectionError), ProbeProtocol.Https, false, false);

        Assert.Equal(ProbeOutcome.ProbeError, outcome);
    }

    [Fact]
    public void Classify_SocketTimedOutOnTcp_TcpTimeout()
    {
        var (outcome, code) = ProbeFailureClassifier.Classify(
            Sock(SocketError.TimedOut), ProbeProtocol.Tcp, false, false);

        Assert.Equal(ProbeOutcome.TcpTimeout, outcome);
        Assert.Equal(10060, code);
    }

    [Fact]
    public void Classify_HttpsConnectTimedOut_TcpTimeout()
    {
        var ex = Http(HttpRequestError.ConnectionError, Sock(SocketError.TimedOut));

        var (outcome, code) = ProbeFailureClassifier.Classify(ex, ProbeProtocol.Https, false, false);

        Assert.Equal(ProbeOutcome.TcpTimeout, outcome);
        Assert.Equal(10060, code);
    }

    [Fact]
    public void Classify_ConnectTimedOutViaProxy_ProbeTimeout()
    {
        var ex = Http(HttpRequestError.ConnectionError, Sock(SocketError.TimedOut));

        var (outcome, _) = ProbeFailureClassifier.Classify(ex, ProbeProtocol.Https, true, false);

        Assert.Equal(ProbeOutcome.ProbeTimeout, outcome);
    }

    [Theory]
    [InlineData(ProbeProtocol.Tcp, ProbeOutcome.TcpTimeout)]
    [InlineData(ProbeProtocol.Https, ProbeOutcome.ProbeTimeout)]
    [InlineData(ProbeProtocol.Dns, ProbeOutcome.ProbeTimeout)]
    public void Classify_TimedOutFlag_TimeoutOutcomePerProtocol(ProbeProtocol protocol, ProbeOutcome expected)
    {
        var (outcome, code) = ProbeFailureClassifier.Classify(
            new OperationCanceledException(), protocol, false, timedOut: true);

        Assert.Equal(expected, outcome);
        Assert.Null(code);
    }

    [Fact]
    public void Classify_TimeoutExceptionInChain_BehavesAsTimedOut()
    {
        var ex = new TaskCanceledException("t", new TimeoutException());

        var (outcome, _) = ProbeFailureClassifier.Classify(ex, ProbeProtocol.Https, false, false);

        Assert.Equal(ProbeOutcome.ProbeTimeout, outcome);
    }

    [Fact]
    public void Classify_TimedOutFlagWithRefusedSocket_SocketEvidenceWins()
    {
        var (outcome, _) = ProbeFailureClassifier.Classify(
            Sock(SocketError.ConnectionRefused), ProbeProtocol.Tcp, false, timedOut: true);

        Assert.Equal(ProbeOutcome.TcpRefused, outcome);
    }

    [Theory]
    [InlineData(SocketError.NetworkUnreachable, 10051)]
    [InlineData(SocketError.HostUnreachable, 10065)]
    [InlineData(SocketError.NetworkDown, 10050)]
    public void Classify_UnreachableSocketErrors_NoRouteObserved(SocketError error, int native)
    {
        var (outcome, code) = ProbeFailureClassifier.Classify(Sock(error), ProbeProtocol.Tcp, false, false);

        Assert.Equal(ProbeOutcome.NoRouteObserved, outcome);
        Assert.Equal(native, code);
    }

    [Fact]
    public void Classify_AuthenticationException_TlsValidationFailed()
    {
        var ex = Http(HttpRequestError.SecureConnectionError, new AuthenticationException("The remote certificate is invalid."));

        var (outcome, code) = ProbeFailureClassifier.Classify(ex, ProbeProtocol.Https, false, false);

        Assert.Equal(ProbeOutcome.TlsValidationFailed, outcome);
        Assert.Null(code);
    }

    [Fact]
    public void Classify_SecureConnectionErrorWithoutInner_TlsValidationFailed()
    {
        var (outcome, _) = ProbeFailureClassifier.Classify(
            Http(HttpRequestError.SecureConnectionError), ProbeProtocol.Https, false, false);

        Assert.Equal(ProbeOutcome.TlsValidationFailed, outcome);
    }

    [Fact]
    public void Classify_TlsFailureViaProxy_StillTlsValidationFailed()
    {
        var ex = Http(HttpRequestError.SecureConnectionError, new AuthenticationException("x"));

        var (outcome, _) = ProbeFailureClassifier.Classify(ex, ProbeProtocol.Https, viaProxy: true, false);

        Assert.Equal(ProbeOutcome.TlsValidationFailed, outcome);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Classify_ProxyTunnelError_ProxyTunnelFailed(bool viaProxy)
    {
        var (outcome, _) = ProbeFailureClassifier.Classify(
            Http(HttpRequestError.ProxyTunnelError), ProbeProtocol.Https, viaProxy, false);

        Assert.Equal(ProbeOutcome.ProxyTunnelFailed, outcome);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Classify_ProxyTunnelError_With407_ProxyAuthRequired(bool nested)
    {
        // A 407 on CONNECT proves the proxy is reachable; .NET reports it as ProxyTunnelError carrying the status.
        Exception ex = new HttpRequestException(HttpRequestError.ProxyTunnelError, "synthetic", null, HttpStatusCode.ProxyAuthenticationRequired);
        if (nested)
        {
            ex = new InvalidOperationException("wrapper", ex);
        }

        var (outcome, code) = ProbeFailureClassifier.Classify(ex, ProbeProtocol.Https, viaProxy: true, false);

        Assert.Equal(ProbeOutcome.ProxyAuthRequired, outcome);
        Assert.Null(code);
    }

    [Theory]
    [InlineData(HttpStatusCode.Forbidden)]
    [InlineData(HttpStatusCode.BadGateway)]
    [InlineData(HttpStatusCode.ServiceUnavailable)]
    [InlineData(HttpStatusCode.GatewayTimeout)]
    public void Classify_ProxyTunnelError_WithOtherStatus_ProxyTunnelFailed(HttpStatusCode status)
    {
        var ex = new HttpRequestException(HttpRequestError.ProxyTunnelError, "synthetic", null, status);

        var (outcome, _) = ProbeFailureClassifier.Classify(ex, ProbeProtocol.Https, viaProxy: true, false);

        Assert.Equal(ProbeOutcome.ProxyTunnelFailed, outcome);
    }

    [Fact]
    public void Classify_UserAuthenticationError_HttpAuthFailed()
    {
        var (outcome, _) = ProbeFailureClassifier.Classify(
            Http(HttpRequestError.UserAuthenticationError), ProbeProtocol.Https, false, false);

        Assert.Equal(ProbeOutcome.HttpAuthFailed, outcome);
    }

    [Theory]
    [InlineData(HttpRequestError.HttpProtocolError)]
    [InlineData(HttpRequestError.InvalidResponse)]
    [InlineData(HttpRequestError.ResponseEnded)]
    public void Classify_ProtocolErrors_HttpProtocolAnomaly(HttpRequestError error)
    {
        var (outcome, code) = ProbeFailureClassifier.Classify(Http(error), ProbeProtocol.Https, false, false);

        Assert.Equal(ProbeOutcome.HttpProtocolAnomaly, outcome);
        Assert.Null(code);
    }

    [Fact]
    public void Classify_HttpIOExceptionResponseEnded_HttpProtocolAnomaly()
    {
        var ex = new HttpIOException(HttpRequestError.ResponseEnded, "ended");

        var (outcome, _) = ProbeFailureClassifier.Classify(ex, ProbeProtocol.Https, false, false);

        Assert.Equal(ProbeOutcome.HttpProtocolAnomaly, outcome);
    }

    [Fact]
    public void Classify_InnerChainOfDepthThree_FindsSocketException()
    {
        var ex = new InvalidOperationException("outer",
            new HttpRequestException("mid", new IOException("io", Sock(SocketError.ConnectionRefused))));

        var (outcome, code) = ProbeFailureClassifier.Classify(ex, ProbeProtocol.Https, false, false);

        Assert.Equal(ProbeOutcome.TcpRefused, outcome);
        Assert.Equal(10061, code);
    }

    [Fact]
    public void Classify_DeepInnerChainWithTlsAtDepthFour_TlsValidationFailed()
    {
        var ex = new InvalidOperationException("a", new InvalidOperationException("b",
            new InvalidOperationException("c", new InvalidOperationException("d", new AuthenticationException("tls")))));

        var (outcome, _) = ProbeFailureClassifier.Classify(ex, ProbeProtocol.Https, false, false);

        Assert.Equal(ProbeOutcome.TlsValidationFailed, outcome);
    }

    [Fact]
    public void Classify_UnknownSocketError_ProbeErrorWithNativeCode()
    {
        var (outcome, code) = ProbeFailureClassifier.Classify(
            Sock(SocketError.ConnectionReset), ProbeProtocol.Tcp, false, false);

        Assert.Equal(ProbeOutcome.ProbeError, outcome);
        Assert.Equal(10054, code);
    }

    [Fact]
    public void Classify_UnrecognisedException_ProbeErrorWithoutNativeCode()
    {
        var (outcome, code) = ProbeFailureClassifier.Classify(
            new InvalidOperationException("boom"), ProbeProtocol.Https, false, false);

        Assert.Equal(ProbeOutcome.ProbeError, outcome);
        Assert.Null(code);
    }

    [Fact]
    public void Classify_Win32HResultInChain_UsedAsNativeCode()
    {
        var ex = new IOException("io") { HResult = unchecked((int)0x80070057) };

        var (outcome, code) = ProbeFailureClassifier.Classify(ex, ProbeProtocol.Tcp, false, false);

        Assert.Equal(ProbeOutcome.ProbeError, outcome);
        Assert.Equal(unchecked((int)0x80070057), code);
    }

    [Fact]
    public void Classify_CancellationWithoutTimeout_ProbeCancelled()
    {
        var (outcome, _) = ProbeFailureClassifier.Classify(
            new OperationCanceledException(), ProbeProtocol.Https, false, timedOut: false);

        Assert.Equal(ProbeOutcome.ProbeCancelled, outcome);
    }

    [Fact]
    public void Classify_VeryLongChain_Terminates()
    {
        Exception ex = new InvalidOperationException("leaf");
        for (var i = 0; i < 100; i++)
        {
            ex = new InvalidOperationException("n" + i, ex);
        }

        var (outcome, _) = ProbeFailureClassifier.Classify(ex, ProbeProtocol.Tcp, false, false);

        Assert.Equal(ProbeOutcome.ProbeError, outcome);
    }

    [Fact]
    public void Classify_NullException_Throws()
    {
        Assert.Throws<ArgumentNullException>(() =>
            ProbeFailureClassifier.Classify(null!, ProbeProtocol.Tcp, false, false));
    }
}
