using Ntm.Core.Inventory;
using Ntm.Core.Policy;

namespace Ntm.Core.Probes;

// Wire names via WireName.Of (PROBE_OK, ...).
public enum ProbeOutcome
{
    ProbeOk, DnsFailure, TcpRefused, TcpTimeout, ProbeTimeout, NoRouteObserved, TlsValidationFailed,
    ProxyUnavailable, ProxyTunnelFailed, ProxyAuthRequired, HttpAuthFailed, HttpProtocolAnomaly, RedirectObserved,
    HttpGatewayError, HttpUnexpectedStatus, ProbeCancelled, ProbeError,
}

public sealed record ProbeRequest(ProbeTarget Target, TimeSpan Timeout, ProxyEndpoint? Proxy);

public sealed record ProbeResult(
    string TargetId, ExecutionContextKind Context, ProbeOutcome Outcome, int? HttpStatus, int? NativeCode, TimeSpan Elapsed,
    DateTimeOffset StartedUtc);
