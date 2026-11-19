using System.Collections.ObjectModel;

namespace Ntm.Service.Audit;

// One user-visible event: the projection of an AuditRecord that GetRecentEvents may expose (T23).
internal sealed record RecentEvent(
    long Sequence,
    DateTimeOffset Utc,
    int? EventId,
    AuditSeverity Severity,
    string Code,
    string CorrelationId,
    IReadOnlyDictionary<string, string> Context);

// Items are newest first; NextCursor is the Sequence of the last item (the next page holds events with
// Sequence < cursor) or null when no older event is retained. Same convention as EventsPageDto.
internal sealed record RecentEventsPage(IReadOnlyList<RecentEvent> Items, long? NextCursor);

// In-memory ring of the most recent user-visible events (FR-13). It re-filters the context itself, so a sink
// wired before AuditContextPolicy still never keeps callerSid, prefix, interfaceGuid or exceptionType (T23).
// Read order: NEWEST FIRST; the cursor is an exclusive upper bound on Sequence (events with Sequence < cursor).
// An absent or invalid (< 1) cursor means the first page. Sequences are assumed to arrive in ascending order.
internal sealed class RecentEventsRing : IAuditSink
{
    public const int MaxPageSize = 100;

    private static readonly string[] VisibleKeys = ["vpnState", "probeId", "result", "count", "reason", "exceptionId"];

    private readonly Lock gate = new();
    private readonly RecentEvent[] buffer;
    private int next;
    private int count;

    public RecentEventsRing(int capacity)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(capacity, 1);
        buffer = new RecentEvent[capacity];
    }

    public void Write(AuditRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);

        var context = new Dictionary<string, string>();
        foreach (var key in VisibleKeys)
        {
            if (record.Context.TryGetValue(key, out var value))
            {
                context[key] = value;
            }
        }

        var projected = new RecentEvent(
            record.Sequence,
            record.Utc,
            record.EventId,
            record.Severity,
            record.Code,
            record.CorrelationId,
            new ReadOnlyDictionary<string, string>(context));

        lock (gate)
        {
            buffer[next] = projected;
            next = (next + 1) % buffer.Length;
            if (count < buffer.Length)
            {
                count++;
            }
        }
    }

    public RecentEventsPage Read(long? afterSequence, int pageSize)
    {
        var size = Math.Clamp(pageSize, 1, MaxPageSize);
        var upperBound = afterSequence is >= 1 ? afterSequence.Value : long.MaxValue;
        var items = new List<RecentEvent>(size);
        var hasOlder = false;

        lock (gate)
        {
            for (var i = 0; i < count; i++)
            {
                var item = buffer[(next - 1 - i + buffer.Length) % buffer.Length];
                if (item.Sequence >= upperBound)
                {
                    continue;
                }

                if (items.Count == size)
                {
                    hasOlder = true;
                    break;
                }

                items.Add(item);
            }
        }

        return new RecentEventsPage(items, hasOlder ? items[^1].Sequence : null);
    }
}
