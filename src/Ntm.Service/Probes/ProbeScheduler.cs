using Microsoft.Extensions.Hosting;
using Ntm.Contracts;
using Ntm.Core.Codes;
using Ntm.Core.Inventory;
using Ntm.Core.Policy;
using Ntm.Core.Ports;
using Ntm.Core.Probes;
using Ntm.Service.Audit;
using Ntm.Service.Hosting;
using Ntm.Service.Ipc;

namespace Ntm.Service.Probes;

// Accepted: Code and RetryAfter are null. Not accepted (rate limited): Code is RateLimited and RetryAfter says when to retry.
// ProbeIds are the ids of the run (the in-flight one when JoinedRunningRun).
internal sealed record ManualRunTicket(
    bool Accepted, string? RunId, IpcErrorCode? Code, TimeSpan? RetryAfter, bool JoinedRunningRun, IReadOnlyList<string> ProbeIds);

// Periodic and manual service-context probes (NFR-05, T21): targets come only from the current valid policy, at most
// ProbeMaxConcurrency probes run at once, each probe has a timeout, and a failing target backs off. Nothing probes without a policy.
internal sealed class ProbeScheduler(
    IProbeRunner runner, ProbeResultStore store, ManualProbeGate gate, IAuditLog audit, TimeProvider time, ServiceOptions options)
    : BackgroundService
{
    private readonly Lock _sync = new();
    private readonly SemaphoreSlim _slots = new(Math.Max(1, options.ProbeMaxConcurrency));
    private readonly CancellationTokenSource _stop = new();
    private Plan? _plan;
    private CancellationTokenSource _planChanged = new();
    private IReadOnlyList<string> _manualIds = [];
    private Task _manualRun = Task.CompletedTask;
    private volatile bool _paused;

    // Orchestrator calls this with the current valid policy (null when missing or invalid). An unchanged probe set is a no-op, so the
    // cadence is not reset by every policy poll.
    public void SetPolicy(ValidatedPolicy? policy)
    {
        var next = Plan.From(policy);
        CancellationTokenSource previous;
        lock (_sync)
        {
            if (Plan.Same(_plan, next))
            {
                return;
            }

            _plan = next;
            previous = _planChanged;
            _planChanged = new CancellationTokenSource();
        }

        store.Retain((next?.Targets.Select(t => t.Id) ?? []).ToHashSet(StringComparer.Ordinal));
        previous.Cancel();
        previous.Dispose();
    }

    // Suspended: periodic ticks are skipped until Resume.
    public void Pause() => _paused = true;

    public void Resume() => _paused = false;

    // Ids must be a subset of the policy probe ids (null = all); anything else is BadRequest and nothing runs. The run is
    // asynchronous: this returns at once with the run id, and a request while a run is in flight joins it.
    public ValueTask<ManualRunTicket> RequestManualAsync(IReadOnlyList<string>? probeIds, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        lock (_sync)
        {
            var selected = Select(_plan, probeIds);
            var decision = gate.Enter();
            switch (decision.Outcome)
            {
                case ManualGateOutcome.RateLimited:
                    return ValueTask.FromResult(new ManualRunTicket(false, null, IpcErrorCode.RateLimited, decision.RetryAfter, false, []));
                case ManualGateOutcome.Joined:
                    return ValueTask.FromResult(new ManualRunTicket(true, decision.RunId, null, null, true, _manualIds));
            }

            var runId = decision.RunId!;
            var plan = _plan!;
            _manualIds = [.. selected.Select(t => t.Id)];
            store.Begin(runId, time.GetUtcNow(), true);
            _manualRun = Task.Run(() => RunManualAsync(runId, plan, selected), CancellationToken.None);
            return ValueTask.FromResult(new ManualRunTicket(true, runId, null, null, false, _manualIds));
        }
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        await _stop.CancelAsync().ConfigureAwait(false);
        await base.StopAsync(cancellationToken).ConfigureAwait(false);
        await _manualRun.WaitAsync(cancellationToken).ConfigureAwait(false);
    }

    public override void Dispose()
    {
        _stop.Dispose();
        _planChanged.Dispose();
        _slots.Dispose();
        base.Dispose();
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            Plan? plan;
            CancellationToken changed;
            lock (_sync)
            {
                plan = _plan;
                changed = _planChanged.Token;
            }

            using var linked = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken, changed);
            try
            {
                if (plan is null)
                {
                    await Task.Delay(Timeout.InfiniteTimeSpan, linked.Token).ConfigureAwait(false);
                }
                else
                {
                    await RunPlanAsync(plan, linked.Token).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException)
            {
                // Policy changed (rebuild the timer) or the service is stopping (the loop condition ends it).
            }
        }
    }

    private static IReadOnlyList<ProbeTarget> Select(Plan? plan, IReadOnlyList<string>? probeIds)
    {
        if (plan is null || probeIds is { Count: 0 })
        {
            throw new IpcRequestException(IpcErrorCode.BadRequest);
        }

        if (probeIds is null)
        {
            return plan.Targets;
        }

        var byId = plan.Targets.ToDictionary(t => t.Id, StringComparer.Ordinal);
        var selected = new List<ProbeTarget>();
        foreach (var id in probeIds.Distinct(StringComparer.Ordinal))
        {
            selected.Add(id is not null && byId.TryGetValue(id, out var target) ? target : throw new IpcRequestException(IpcErrorCode.BadRequest));
        }

        return selected;
    }

    private async Task RunPlanAsync(Plan plan, CancellationToken ct)
    {
        var states = plan.Targets.ToDictionary(t => t.Id, _ => new TargetState(), StringComparer.Ordinal);
        using var timer = new PeriodicTimer(plan.Interval, time);
        do
        {
            await TickAsync(plan, states, ct).ConfigureAwait(false);
        }
        while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false));
    }

    private async Task TickAsync(Plan plan, Dictionary<string, TargetState> states, CancellationToken ct)
    {
        if (_paused)
        {
            return;
        }

        var due = new List<ProbeTarget>();
        foreach (var target in plan.Targets)
        {
            var state = states[target.Id];
            if (state.SkipTicks > 0)
            {
                state.SkipTicks--;
            }
            else
            {
                due.Add(target);
            }
        }

        if (due.Count == 0)
        {
            return;
        }

        var runId = Guid.NewGuid().ToString("N");
        store.Begin(runId, time.GetUtcNow(), false);
        var results = await Task.WhenAll(due.Select(t => ProbeAsync(t, plan, runId, ct))).ConfigureAwait(false);
        store.Complete(runId, time.GetUtcNow());

        for (var i = 0; i < due.Count; i++)
        {
            var state = states[due[i].Id];
            if (ProbeEvaluator.MeetsExpectation(due[i], results[i]))
            {
                state.Failures = 0;
                state.SkipTicks = 0;
            }
            else
            {
                state.Failures++;
                var delay = ProbeBackoff.NextDelay(plan.Interval, state.Failures, options.ProbeBackoffMaxExponent);
                state.SkipTicks = (int)(delay.Ticks / plan.Interval.Ticks) - 1;
            }
        }
    }

    private async Task RunManualAsync(string runId, Plan plan, IReadOnlyList<ProbeTarget> targets)
    {
        try
        {
            await Task.WhenAll(targets.Select(t => ProbeAsync(t, plan, runId, _stop.Token))).ConfigureAwait(false);
            store.Complete(runId, time.GetUtcNow());
        }
        catch (OperationCanceledException)
        {
            // Service stopping: the run is abandoned.
        }
        finally
        {
            gate.Complete(runId);
        }
    }

    // Waits for a slot, then runs one probe under a timeout. Only caller cancellation propagates; a runner that throws is a ProbeError.
    private async Task<ProbeResult> ProbeAsync(ProbeTarget target, Plan plan, string runId, CancellationToken ct)
    {
        await _slots.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var startedUtc = time.GetUtcNow();
            var started = time.GetTimestamp();
            using var timeout = new CancellationTokenSource(plan.Timeout, time);
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, timeout.Token);
            ProbeResult result;
            try
            {
                var request = new ProbeRequest(target, plan.Timeout, target.ViaProxy ? plan.Proxy : null);
                result = await runner.RunAsync(request, linked.Token).ConfigureAwait(false);
                ct.ThrowIfCancellationRequested();
                if (result.Outcome == ProbeOutcome.ProbeCancelled && timeout.IsCancellationRequested)
                {
                    // The runner stopped because our deadline fired: that is a timeout, not a cancellation.
                    result = result with { Outcome = ProbeOutcome.ProbeTimeout };
                }
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                result = Failure(target, ProbeOutcome.ProbeTimeout, started, startedUtc);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                result = Failure(target, ProbeOutcome.ProbeError, started, startedUtc);
            }

            store.Record(runId, result);
            if (!ProbeEvaluator.MeetsExpectation(target, result))
            {
                AuditFailure(target, result);
            }

            return result;
        }
        finally
        {
            _slots.Release();
        }
    }

    private ProbeResult Failure(ProbeTarget target, ProbeOutcome outcome, long started, DateTimeOffset startedUtc) =>
        new(target.Id, ExecutionContextKind.Service, outcome, null, null, time.GetElapsedTime(started), startedUtc);

    private void AuditFailure(ProbeTarget target, ProbeResult result)
    {
        var outcome = WireName.Of(result.Outcome);
        audit.Write(new AuditEntry(
            AuditEventId.ProbeFailed,
            AuditSeverity.Warning,
            outcome,
            Correlation.New(),
            new Dictionary<string, string> { ["probeId"] = target.Id, ["result"] = outcome },
            "probe:" + target.Id));
    }

    private sealed class TargetState
    {
        public int Failures { get; set; }

        public int SkipTicks { get; set; }
    }

    // The part of a policy the scheduler cares about; service-context targets only.
    private sealed record Plan(TimeSpan Interval, TimeSpan Timeout, ProxyEndpoint? Proxy, IReadOnlyList<ProbeTarget> Targets)
    {
        public static Plan? From(ValidatedPolicy? policy)
        {
            if (policy is null)
            {
                return null;
            }

            var targets = policy.Health.Targets.Where(t => t.Context == ExecutionContextKind.Service).ToList();
            return targets.Count == 0
                ? null
                : new Plan(
                    TimeSpan.FromSeconds(policy.Health.ProbeIntervalSeconds),
                    TimeSpan.FromSeconds(policy.Health.ProbeTimeoutSeconds),
                    policy.Browser.ApprovedProxyEndpoint,
                    targets);
        }

        public static bool Same(Plan? a, Plan? b) =>
            a is null || b is null
                ? a is null && b is null
                : a.Interval == b.Interval && a.Timeout == b.Timeout && a.Proxy == b.Proxy && a.Targets.SequenceEqual(b.Targets);
    }
}
