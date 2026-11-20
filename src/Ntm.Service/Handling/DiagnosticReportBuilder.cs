using System.Text.RegularExpressions;
using Ntm.Contracts.Dto;
using Ntm.Core.Privacy;
using Ntm.Service.Audit;

namespace Ntm.Service.Handling;

// Builds the diagnostic report in memory from DTOs that are already sanitised (FR-13, T23); nothing is cached or written here.
// Events are re-projected through ToEventDto, the single RecentEvent -> EventDto mapping (also used by GetRecentEvents).
internal static partial class DiagnosticReportBuilder
{
    internal const int MaxEvents = 200;
    internal const int MaxMessageLength = 512;

    // Newest first, at most MaxEvents; Truncated when older events were left out or the snapshot itself was cut.
    public static DiagnosticReportDto Build(StatusDto status, SnapshotSummaryDto? snapshot, RecentEventsRing events, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(status);
        ArgumentNullException.ThrowIfNull(events);

        var items = new List<EventDto>(MaxEvents);
        long? cursor = null;
        bool more;
        do
        {
            var page = events.Read(cursor, Math.Min(RecentEventsRing.MaxPageSize, MaxEvents - items.Count));
            items.AddRange(page.Items.Select(ToEventDto));
            cursor = page.NextCursor;
            more = cursor is not null;
        }
        while (more && items.Count < MaxEvents);

        return new DiagnosticReportDto
        {
            GeneratedUtc = now,
            Status = status,
            Snapshot = snapshot,
            RecentEvents = items,
            Truncated = more || snapshot is { Truncated: true },
        };
    }

    // The message is a server template: the code plus the ring-visible context values, masked and bounded. An id of null (a record
    // that only went to JSONL) becomes 0; a code outside the wire pattern never reaches the client.
    public static EventDto ToEventDto(RecentEvent item)
    {
        ArgumentNullException.ThrowIfNull(item);

        var code = WireCode().IsMatch(item.Code) ? item.Code : "UNKNOWN";
        var message = Sanitizer.Text(
            code + string.Concat(item.Context.OrderBy(c => c.Key, StringComparer.Ordinal).Select(c => $" {c.Key}={c.Value}")));
        return new EventDto
        {
            Sequence = item.Sequence,
            TimestampUtc = item.Utc,
            EventId = item.EventId ?? 0,
            Severity = item.Severity switch
            {
                AuditSeverity.Information => EventSeverity.Information,
                AuditSeverity.Warning => EventSeverity.Warning,
                AuditSeverity.Error => EventSeverity.Error,
                _ => throw new ArgumentOutOfRangeException(nameof(item), item.Severity, "Undefined audit severity."),
            },
            Code = code,
            Message = message.Length <= MaxMessageLength ? message : message[..MaxMessageLength],
            CorrelationId = item.CorrelationId.Length == 0 ? null : item.CorrelationId,
        };
    }

    [GeneratedRegex("^[A-Z][A-Z0-9_]{0,63}$", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex WireCode();
}
