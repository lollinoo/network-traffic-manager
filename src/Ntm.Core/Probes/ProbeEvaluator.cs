using Ntm.Core.Codes;
using Ntm.Core.Policy;

namespace Ntm.Core.Probes;

public static class ProbeEvaluator
{
    // Reachable is met only by ProbeOk. Unreachable (a negative probe) is met only when no response came from the destination: a DNS,
    // TCP or TLS failure, or a proxy that is down or denied the tunnel. Any HTTP answer over verified TLS (3xx, 401, 4xx, 5xx) means
    // the destination is reachable; a cancelled probe, the runner's own ProbeError and a credential-less 407 (the proxy answered, the
    // destination ACL never ran) are inconclusive. An undefined outcome never passes.
    public static bool MeetsExpectation(ProbeTarget target, ProbeResult result)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(result);

        return target.Expect == ProbeExpectation.Reachable
            ? result.Outcome == ProbeOutcome.ProbeOk
            : result.Outcome is ProbeOutcome.DnsFailure or ProbeOutcome.TcpRefused or ProbeOutcome.TcpTimeout or ProbeOutcome.ProbeTimeout
                or ProbeOutcome.NoRouteObserved or ProbeOutcome.TlsValidationFailed or ProbeOutcome.ProxyUnavailable
                or ProbeOutcome.ProxyTunnelFailed;
    }

    // ProxyAuthRequired is deliberately Ok: a 407 proves the proxy is reachable and stays visible as its own outcome.
    public static NtmStatusCode ToStatusCode(ProbeOutcome outcome) => outcome switch
    {
        ProbeOutcome.DnsFailure => NtmStatusCode.DnsFailure,
        ProbeOutcome.ProxyUnavailable or ProbeOutcome.ProxyTunnelFailed => NtmStatusCode.ProxyUnavailable,
        _ => NtmStatusCode.Ok,
    };
}
