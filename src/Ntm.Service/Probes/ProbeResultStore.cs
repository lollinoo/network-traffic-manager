using Ntm.Core.Probes;
using Ntm.Service.Orchestration;

namespace Ntm.Service.Probes;

// Latest result per target plus the run summary shown as ServiceStatus.LastDiagnostics. Two run slots: the last manual run (the one
// a client polls for by RunId) and the last periodic run; a periodic run never displaces a manual one. Thread-safe.
internal sealed class ProbeResultStore
{
    private readonly Lock _sync = new();
    private readonly Dictionary<string, ProbeResult> _latest = new(StringComparer.Ordinal);
    private DiagnosticsSummary? _manual;
    private DiagnosticsSummary? _periodic;

    // Manual run if there is one, else the last periodic run.
    public DiagnosticsSummary? Last
    {
        get
        {
            lock (_sync)
            {
                return _manual ?? _periodic;
            }
        }
    }

    // Most recent result of every target, ordered by target id.
    public IReadOnlyList<ProbeResult> Latest
    {
        get
        {
            lock (_sync)
            {
                return [.. _latest.Values.OrderBy(r => r.TargetId, StringComparer.Ordinal)];
            }
        }
    }

    public void Begin(string runId, DateTimeOffset startedUtc, bool manual)
    {
        var run = new DiagnosticsSummary(runId, startedUtc, null, [], false);
        lock (_sync)
        {
            if (manual)
            {
                _manual = run;
            }
            else
            {
                _periodic = run;
            }
        }
    }

    // Always updates Latest; the run summary only when runId is still the manual or periodic slot.
    public void Record(string runId, ProbeResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        lock (_sync)
        {
            _latest[result.TargetId] = result;
            _manual = Append(_manual, runId, result);
            _periodic = Append(_periodic, runId, result);
        }
    }

    // Raised after a run that is still in a slot has been closed, outside the lock. The status is published by the orchestrator only,
    // so it subscribes and republishes; without this a run that ends between two evaluations stays invisible to GetStatus.
    public event Action? RunCompleted;

    public void Complete(string runId, DateTimeOffset completedUtc)
    {
        bool closed;
        lock (_sync)
        {
            closed = _manual?.RunId == runId || _periodic?.RunId == runId;
            _manual = Close(_manual, runId, completedUtc);
            _periodic = Close(_periodic, runId, completedUtc);
        }

        if (closed)
        {
            RunCompleted?.Invoke();
        }
    }

    // Drops the latest result of targets that left the policy.
    public void Retain(IReadOnlySet<string> targetIds)
    {
        ArgumentNullException.ThrowIfNull(targetIds);
        lock (_sync)
        {
            foreach (var id in _latest.Keys.Where(k => !targetIds.Contains(k)).ToList())
            {
                _latest.Remove(id);
            }
        }
    }

    private static DiagnosticsSummary? Append(DiagnosticsSummary? run, string runId, ProbeResult result) =>
        run is not null && run.RunId == runId ? run with { Results = [.. run.Results, result] } : run;

    private static DiagnosticsSummary? Close(DiagnosticsSummary? run, string runId, DateTimeOffset completedUtc) =>
        run is not null && run.RunId == runId ? run with { CompletedUtc = completedUtc } : run;
}
