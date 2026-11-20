namespace Ntm.Service.Audit;

// What a producer hands to IAuditLog. EventId null => JSONL + ring only (no Event Log entry).
internal readonly record struct AuditEntry(
    AuditEventId? EventId,
    AuditSeverity Severity,
    string Code,
    string CorrelationId,
    IReadOnlyDictionary<string, string>? Context = null,
    string? RateKey = null);

// The enriched, sanitised record every IAuditSink receives.
internal sealed record AuditRecord(
    long Sequence,
    DateTimeOffset Utc,
    int? EventId,
    AuditSeverity Severity,
    string Code,
    string AgentVersion,
    string? PolicyId,
    long? PolicyRevision,
    string CorrelationId,
    string? State,
    IReadOnlyDictionary<string, string> Context,
    int Suppressed);
