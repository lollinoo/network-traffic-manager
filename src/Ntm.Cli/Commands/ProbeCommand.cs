using Ntm.Core.Codes;
using Ntm.Core.Inventory;
using Ntm.Core.Ports;
using Ntm.Core.Probes;

namespace Ntm.Cli.Commands;

// ntm probe [--id <id>]...: runs the policy's User-context probes sequentially (FR-05, T21). The kill switch gates active operations only
// (SPEC 9.2), so it never blocks diagnostics. Service-context targets belong to the service and are reported, not run.
internal sealed class ProbeCommand(IPolicyProvider policy, IProbeRunner runner, TextWriter stdout, TextWriter stderr)
{
    public const string NoProbesCode = "NO_PROBES";
    public const string ProbeNotInPolicyCode = "PROBE_NOT_IN_POLICY";
    public const string SkippedContextCode = "SKIPPED_CONTEXT";

    public async Task<int> RunAsync(IReadOnlyList<string> ids, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(ids);

        var loaded = await policy.LoadAsync(ct).ConfigureAwait(false);
        if (loaded.Policy is not { } validated)
        {
            return Fail(WireName.Of(loaded.Code), "The protected machine policy is missing or invalid.");
        }

        var targets = validated.Health.Targets;
        if (targets.Count == 0)
        {
            return Fail(NoProbesCode, "The policy defines no probe targets.");
        }

        var unknown = ids.Where(id => targets.All(t => t.Id != id)).Distinct(StringComparer.Ordinal).ToList();
        if (unknown.Count > 0)
        {
            return Fail(ProbeNotInPolicyCode, $"Probe id not defined in the policy: {string.Join(", ", unknown)}.");
        }

        var selected = ids.Count == 0
            ? targets
            : ids.Distinct(StringComparer.Ordinal).Select(id => targets.First(t => t.Id == id)).ToList();

        var timeout = TimeSpan.FromSeconds(validated.Health.ProbeTimeoutSeconds);
        var lines = new List<ProbeLine>(selected.Count);
        foreach (var target in selected)
        {
            if (target.Context != ExecutionContextKind.User)
            {
                // Not run, so the expectation is not met; it does not count towards the exit code.
                lines.Add(new ProbeLine(target.Id, target.Protocol, target.Context, null, SkippedContextCode, false, 0, null));
                continue;
            }

            var proxy = target.ViaProxy ? validated.Browser.ApprovedProxyEndpoint : null;
            var result = await runner.RunAsync(new ProbeRequest(target, timeout, proxy), ct).ConfigureAwait(false);
            lines.Add(new ProbeLine(
                target.Id, target.Protocol, ExecutionContextKind.User, result.Outcome, WireName.Of(result.Outcome),
                ProbeEvaluator.MeetsExpectation(target, result), (long)result.Elapsed.TotalMilliseconds, result.HttpStatus));
        }

        CliOutput.WriteJson(stdout, new ProbeReport(ExecutionContextKind.User, lines, null), CliJsonContext.Default.ProbeReport);
        return lines.All(l => l.Outcome is null || l.MeetsExpectation) ? ExitCodes.Ok : ExitCodes.Negative;
    }

    // Nothing ran: the report carries only the code, and the same code goes to stderr.
    private int Fail(string code, string message)
    {
        CliOutput.WriteJson(stdout, new ProbeReport(ExecutionContextKind.User, [], code), CliJsonContext.Default.ProbeReport);
        return CliOutput.WriteError(stderr, code, message, ExitCodes.Negative);
    }
}
