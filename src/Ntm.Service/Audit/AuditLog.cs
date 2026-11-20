using System.Diagnostics.CodeAnalysis;
using Ntm.Service.Hosting;

namespace Ntm.Service.Audit;

// Snapshot of the service state stamped on every record; wave C wires the delegate from the status store.
internal sealed record AuditScope(string? PolicyId, long? PolicyRevision, string? State);

// Enriches (sequence, UTC, agent version, scope), rate-limits, applies the context policy and fans out to the sinks.
// Write never throws and a failing sink never affects the caller or the other sinks.
// A suppressed entry is not lost for good: when its window ends and no later entry of the same kind passed first, the latest
// one is written with the time and scope it was observed with (only its sequence number is assigned at that point).
internal sealed class AuditLog(TimeProvider time, Func<AuditScope> scope, AuditRateLimiter limiter, IEnumerable<IAuditSink> sinks)
    : IAuditLog, IDisposable
{
    private readonly IAuditSink[] _sinks = [.. sinks];
    private readonly Lock _gate = new();
    private readonly Lock _timerGate = new();
    private readonly Dictionary<AuditRateKey, ITimer> _flushTimers = [];
    private long _sequence;
    private bool _disposed;

    [SuppressMessage("Design", "CA1031:Do not catch general exception types", Justification = "IAuditLog.Write must never throw; auditing may not break the audited operation.")]
    public void Write(AuditEntry entry)
    {
        try
        {
            var now = time.GetUtcNow();
            var current = CurrentScope();
            if (!limiter.TryPass(entry, now, current, out var suppressed, out var flushAt))
            {
                if (flushAt is { } due)
                {
                    ScheduleFlush(AuditRateKey.Of(entry), due - now);
                }

                return;
            }

            if (entry.RateKey is not null)
            {
                // This pass carried the window's pending entry in its suppressed count: nothing is left to flush.
                CancelFlush(AuditRateKey.Of(entry));
            }

            Deliver(entry, now, current, suppressed);
        }
        catch (Exception)
        {
            // Never propagate.
        }
    }

    public void Dispose()
    {
        lock (_timerGate)
        {
            _disposed = true;
            foreach (var timer in _flushTimers.Values)
            {
                timer.Dispose();
            }

            _flushTimers.Clear();
        }
    }

    [SuppressMessage("Design", "CA1031:Do not catch general exception types", Justification = "A record must reach every sink even when one of them fails.")]
    private void Deliver(AuditEntry entry, DateTimeOffset utc, AuditScope current, int suppressed)
    {
        var context = AuditContextPolicy.Apply(entry.Context);

        // One lock keeps sequence numbers and sink delivery in the same order for concurrent writers.
        lock (_gate)
        {
            var record = new AuditRecord(
                ++_sequence,
                utc,
                (int?)entry.EventId,
                entry.Severity,
                entry.Code,
                AgentVersion.Value,
                current.PolicyId,
                current.PolicyRevision,
                entry.CorrelationId,
                current.State,
                context,
                suppressed);

            foreach (var sink in _sinks)
            {
                try
                {
                    sink.Write(record);
                }
                catch (Exception)
                {
                    // Isolated: the remaining sinks still get the record.
                }
            }
        }
    }

    private void ScheduleFlush(AuditRateKey key, TimeSpan dueIn)
    {
        lock (_timerGate)
        {
            if (_disposed)
            {
                return;
            }

            if (_flushTimers.TryGetValue(key, out var existing))
            {
                existing.Change(dueIn, Timeout.InfiniteTimeSpan);
                return;
            }

            // The key travels as the timer state so the callback needs no closure over a mutable variable.
            _flushTimers[key] = time.CreateTimer(state => Flush((AuditRateKey)state!), key, dueIn, Timeout.InfiniteTimeSpan);
        }
    }

    private void CancelFlush(AuditRateKey key)
    {
        lock (_timerGate)
        {
            if (_flushTimers.Remove(key, out var timer))
            {
                timer.Dispose();
            }
        }
    }

    [SuppressMessage("Design", "CA1031:Do not catch general exception types", Justification = "A timer callback must never throw.")]
    private void Flush(AuditRateKey key)
    {
        try
        {
            if (limiter.TryTakeDue(key, time.GetUtcNow(), out var pending, out var retryIn))
            {
                CancelFlush(key);
                Deliver(pending.Entry, pending.Utc, pending.Scope ?? CurrentScope(), pending.Suppressed);
            }
            else if (retryIn is { } remaining)
            {
                // Fired early (clock granularity): try again when the window really ends.
                ScheduleFlush(key, remaining);
            }
            else
            {
                CancelFlush(key);
            }
        }
        catch (Exception)
        {
            // Never propagate from a timer thread.
        }
    }

    [SuppressMessage("Design", "CA1031:Do not catch general exception types", Justification = "A failing scope provider must not stop auditing.")]
    private AuditScope CurrentScope()
    {
        try
        {
            return scope();
        }
        catch (Exception)
        {
            return new AuditScope(null, null, null);
        }
    }
}
