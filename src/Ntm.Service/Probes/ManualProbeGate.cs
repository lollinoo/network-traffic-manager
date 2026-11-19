namespace Ntm.Service.Probes;

internal enum ManualGateOutcome { Started, Joined, RateLimited }

// RunId is set for Started and Joined; RetryAfter only for RateLimited.
internal readonly record struct ManualGateDecision(ManualGateOutcome Outcome, string? RunId, TimeSpan RetryAfter);

// Global gate for manual diagnostics: one run per minInterval (measured from the start of the last accepted run), and a request
// made while a run is in flight joins that run instead of starting another. Monotonic time only.
internal sealed class ManualProbeGate(TimeProvider time, TimeSpan minInterval)
{
    private readonly Lock _sync = new();
    private string? _running;
    private long? _lastStart;

    public ManualGateDecision Enter()
    {
        lock (_sync)
        {
            if (_running is { } running)
            {
                return new ManualGateDecision(ManualGateOutcome.Joined, running, TimeSpan.Zero);
            }

            if (_lastStart is { } last)
            {
                var remaining = minInterval - time.GetElapsedTime(last);
                if (remaining > TimeSpan.Zero)
                {
                    return new ManualGateDecision(ManualGateOutcome.RateLimited, null, remaining);
                }
            }

            _running = Guid.NewGuid().ToString("N");
            _lastStart = time.GetTimestamp();
            return new ManualGateDecision(ManualGateOutcome.Started, _running, TimeSpan.Zero);
        }
    }

    // Ends the in-flight run; the rate-limit window keeps counting from its start.
    public void Complete(string runId)
    {
        lock (_sync)
        {
            if (_running == runId)
            {
                _running = null;
            }
        }
    }
}
