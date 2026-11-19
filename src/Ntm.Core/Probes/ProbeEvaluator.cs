using Ntm.Core.Codes;
using Ntm.Core.Policy;

namespace Ntm.Core.Probes;

public static class ProbeEvaluator
{
    // Reachable is met only by ProbeOk. Unreachable is met by a failure, not by an inconclusive outcome: a cancelled probe, the
    // runner's own ProbeError, or a credential-less 407 (the proxy answered, the destination ACL never ran) is no passed negative test.
    public static bool MeetsExpectation(ProbeTarget target, ProbeResult result)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(result);

        return target.Expect == ProbeExpectation.Reachable
            ? result.Outcome == ProbeOutcome.ProbeOk
            : result.Outcome is not (ProbeOutcome.ProbeOk or ProbeOutcome.ProbeCancelled or ProbeOutcome.ProbeError or ProbeOutcome.ProxyAuthRequired);
    }

    // ProxyAuthRequired is deliberately Ok: a 407 proves the proxy is reachable and stays visible as its own outcome.
    public static NtmStatusCode ToStatusCode(ProbeOutcome outcome) => outcome switch
    {
        ProbeOutcome.DnsFailure => NtmStatusCode.DnsFailure,
        ProbeOutcome.ProxyUnavailable or ProbeOutcome.ProxyTunnelFailed => NtmStatusCode.ProxyUnavailable,
        _ => NtmStatusCode.Ok,
    };
}
