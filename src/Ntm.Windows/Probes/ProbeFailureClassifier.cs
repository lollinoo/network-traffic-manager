using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using Ntm.Core.Policy;
using Ntm.Core.Probes;

namespace Ntm.Windows.Probes;

// Maps a probe exception to a symptom outcome (never an asserted cause). Pure: no I/O, no logging.
public static class ProbeFailureClassifier
{
    private const int MaxChainDepth = 16;
    private const int Win32HResultFacilityMask = 0x1FFF0000;
    private const int Win32HResultFacility = 0x00070000;

    public static (ProbeOutcome Outcome, int? NativeCode) Classify(
        Exception ex, ProbeProtocol protocol, bool viaProxy, bool timedOut)
    {
        ArgumentNullException.ThrowIfNull(ex);

        SocketException? socket = null;
        HttpRequestError? httpError = null;
        HttpStatusCode? httpStatus = null;
        var tls = false;
        var timeoutInChain = false;
        int? win32HResult = null;

        var current = ex;
        for (var depth = 0; current is not null && depth < MaxChainDepth; depth++, current = current.InnerException)
        {
            socket ??= current as SocketException;
            httpError ??= current switch
            {
                HttpRequestException h => h.HttpRequestError,
                HttpIOException io => io.HttpRequestError,
                _ => null,
            };
            httpStatus ??= (current as HttpRequestException)?.StatusCode;
            tls |= current is AuthenticationException;
            timeoutInChain |= current is TimeoutException;
            if (win32HResult is null && (current.HResult & Win32HResultFacilityMask) == Win32HResultFacility)
            {
                win32HResult = current.HResult;
            }
        }

        var native = socket?.ErrorCode;

        if (httpError == HttpRequestError.ProxyTunnelError)
        {
            // A 407 on CONNECT proves the proxy answered: reported as auth required, never as a tunnel/proxy outage.
            return (httpStatus == HttpStatusCode.ProxyAuthenticationRequired
                ? ProbeOutcome.ProxyAuthRequired : ProbeOutcome.ProxyTunnelFailed, native);
        }

        if (tls || httpError == HttpRequestError.SecureConnectionError)
        {
            return (ProbeOutcome.TlsValidationFailed, native);
        }

        if (httpError == HttpRequestError.UserAuthenticationError)
        {
            return (ProbeOutcome.HttpAuthFailed, native);
        }

        if (httpError is HttpRequestError.HttpProtocolError or HttpRequestError.InvalidResponse
            or HttpRequestError.ResponseEnded)
        {
            return (ProbeOutcome.HttpProtocolAnomaly, native);
        }

        switch (socket?.SocketErrorCode)
        {
            case SocketError.HostNotFound or SocketError.TryAgain or SocketError.NoData or SocketError.NoRecovery:
                return (viaProxy ? ProbeOutcome.ProxyUnavailable : ProbeOutcome.DnsFailure, native);
            case SocketError.ConnectionRefused:
                return (viaProxy ? ProbeOutcome.ProxyUnavailable : ProbeOutcome.TcpRefused, native);
            case SocketError.NetworkUnreachable or SocketError.HostUnreachable or SocketError.NetworkDown:
                return (ProbeOutcome.NoRouteObserved, native);
            case SocketError.TimedOut:
                // A socket-level timeout is a connect timeout; through a proxy the stage is unknown.
                return (protocol == ProbeProtocol.Tcp || (protocol == ProbeProtocol.Https && !viaProxy)
                    ? ProbeOutcome.TcpTimeout : ProbeOutcome.ProbeTimeout, native);
        }

        if (timedOut || timeoutInChain)
        {
            return (protocol == ProbeProtocol.Tcp ? ProbeOutcome.TcpTimeout : ProbeOutcome.ProbeTimeout, native);
        }

        if (httpError == HttpRequestError.NameResolutionError)
        {
            return (viaProxy ? ProbeOutcome.ProxyUnavailable : ProbeOutcome.DnsFailure, native);
        }

        if (httpError == HttpRequestError.ConnectionError && viaProxy)
        {
            return (ProbeOutcome.ProxyUnavailable, native);
        }

        if (ex is OperationCanceledException)
        {
            return (ProbeOutcome.ProbeCancelled, native);
        }

        return (ProbeOutcome.ProbeError, native ?? win32HResult);
    }
}
