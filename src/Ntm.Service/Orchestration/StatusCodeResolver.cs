using Ntm.Core.Codes;
using Ntm.Core.Probes;

namespace Ntm.Service.Orchestration;

internal sealed record StatusResolution(NtmStatusCode Code, IReadOnlyList<NtmStatusCode> Reasons);

// Primary status code = highest-priority active code; Reasons = the remaining active codes in priority order.
internal static class StatusCodeResolver
{
    // RollbackIncomplete (Degraded) > RouteConflict/EnforcementSuspected (Blocked) > PolicyInvalid > NoApproval > VpnStateUnknown
    // > probe-derived DnsFailure/ProxyUnavailable. Ok is never listed.
    private static readonly NtmStatusCode[] Priority =
    [
        NtmStatusCode.RollbackIncomplete, NtmStatusCode.RouteConflict, NtmStatusCode.EnforcementSuspected, NtmStatusCode.PolicyInvalid,
        NtmStatusCode.NoApproval, NtmStatusCode.VpnStateUnknown, NtmStatusCode.DnsFailure, NtmStatusCode.ProxyUnavailable,
    ];

    // conditions: codes the orchestrator derived from state (rollback, latch, policy, authorization, VPN).
    // probeResults: the latest result per target; each one contributes ProbeEvaluator.ToStatusCode(outcome).
    public static StatusResolution Resolve(IEnumerable<NtmStatusCode> conditions, IEnumerable<ProbeResult> probeResults)
    {
        ArgumentNullException.ThrowIfNull(conditions);
        ArgumentNullException.ThrowIfNull(probeResults);

        var active = new HashSet<NtmStatusCode>();
        foreach (var code in conditions)
        {
            if (!Enum.IsDefined(code))
            {
                throw new ArgumentOutOfRangeException(nameof(conditions), code, "Undefined status code.");
            }

            active.Add(code);
        }

        foreach (var result in probeResults)
        {
            active.Add(ProbeEvaluator.ToStatusCode(result.Outcome));
        }

        var ordered = Priority.Where(active.Contains).ToArray();
        return ordered.Length == 0 ? new StatusResolution(NtmStatusCode.Ok, []) : new StatusResolution(ordered[0], ordered[1..]);
    }
}
