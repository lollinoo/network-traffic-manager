using System.Diagnostics.CodeAnalysis;
using Ntm.Service.Hosting;

namespace Ntm.Service.Audit;

// Snapshot of the service state stamped on every record; wave C wires the delegate from the status store.
internal sealed record AuditScope(string? PolicyId, long? PolicyRevision, string? State);

// Enriches (sequence, UTC, agent version, scope), rate-limits, applies the context policy and fans out to the sinks.
// Write never throws and a failing sink never affects the caller or the other sinks.
internal sealed class AuditLog(TimeProvider time, Func<AuditScope> scope, AuditRateLimiter limiter, IEnumerable<IAuditSink> sinks) : IAuditLog
{
    private readonly IAuditSink[] _sinks = [.. sinks];
    private readonly Lock _gate = new();
    private long _sequence;

    [SuppressMessage("Design", "CA1031:Do not catch general exception types", Justification = "IAuditLog.Write must never throw; auditing may not break the audited operation.")]
    public void Write(AuditEntry entry)
    {
        try
        {
            var now = time.GetUtcNow();
            if (!limiter.TryPass(entry, now, out var suppressed))
            {
                return;
            }

            var context = AuditContextPolicy.Apply(entry.Context);
            var current = CurrentScope();

            // One lock keeps sequence numbers and sink delivery in the same order for concurrent writers.
            lock (_gate)
            {
                var record = new AuditRecord(
                    ++_sequence,
                    now,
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
        catch (Exception)
        {
            // Never propagate.
        }
    }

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
