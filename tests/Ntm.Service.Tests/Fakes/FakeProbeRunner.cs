using Ntm.Core.Policy;
using Ntm.Core.Ports;
using Ntm.Core.Probes;

namespace Ntm.Service.Tests.Fakes;

// What the runner was asked: the request (target, timeout, proxy, execution context) and when the call started.
public sealed record ProbeCall(ProbeRequest Request, DateTimeOffset StartedUtc);

// Scripted probes: per-target outcome and delay (defaults ProbeOk, no delay), a call log and the highest number of runs that were
// in flight together. A delay waits on the TimeProvider (advance a FakeTimeProvider to finish it); a delay longer than the request
// timeout ends as ProbeTimeout after the timeout, and a cancelled run ends as ProbeCancelled, like the real runner.
public sealed class FakeProbeRunner(TimeProvider time) : IProbeRunner
{
    private readonly Lock _gate = new();
    private readonly Dictionary<string, ProbeOutcome> _outcomes = [];
    private readonly Dictionary<string, TimeSpan> _delays = [];
    private readonly List<ProbeCall> _calls = [];
    private int _inFlight;
    private int _maxConcurrency;

    public ProbeOutcome DefaultOutcome { get; set; } = ProbeOutcome.ProbeOk;

    public TimeSpan DefaultDelay { get; set; } = TimeSpan.Zero;

    public int MaxConcurrency
    {
        get
        {
            lock (_gate)
            {
                return _maxConcurrency;
            }
        }
    }

    public int InFlight
    {
        get
        {
            lock (_gate)
            {
                return _inFlight;
            }
        }
    }

    public IReadOnlyList<ProbeCall> Calls
    {
        get
        {
            lock (_gate)
            {
                return [.. _calls];
            }
        }
    }

    public void SetOutcome(string targetId, ProbeOutcome outcome)
    {
        lock (_gate)
        {
            _outcomes[targetId] = outcome;
        }
    }

    public void SetDelay(string targetId, TimeSpan delay)
    {
        lock (_gate)
        {
            _delays[targetId] = delay;
        }
    }

    public async Task<ProbeResult> RunAsync(ProbeRequest request, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        var target = request.Target;
        var started = time.GetUtcNow();
        ProbeOutcome outcome;
        TimeSpan delay;
        lock (_gate)
        {
            _calls.Add(new ProbeCall(request, started));
            _inFlight++;
            _maxConcurrency = Math.Max(_maxConcurrency, _inFlight);
            outcome = _outcomes.GetValueOrDefault(target.Id, DefaultOutcome);
            delay = _delays.GetValueOrDefault(target.Id, DefaultDelay);
        }

        try
        {
            var wait = delay > request.Timeout ? request.Timeout : delay;
            if (wait > TimeSpan.Zero)
            {
                await Task.Delay(wait, time, ct);
            }

            if (delay > request.Timeout)
            {
                outcome = ProbeOutcome.ProbeTimeout;
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            outcome = ProbeOutcome.ProbeCancelled;
        }
        finally
        {
            lock (_gate)
            {
                _inFlight--;
            }
        }

        int? httpStatus = outcome == ProbeOutcome.ProbeOk && target.Protocol == ProbeProtocol.Https ? 200 : null;
        return new ProbeResult(target.Id, target.Context, outcome, httpStatus, null, time.GetUtcNow() - started, started);
    }
}
