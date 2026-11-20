namespace Ntm.Contracts.Dto;

// newest first; page = events with Sequence < Cursor
public sealed record EventsPageDto
{
    public IReadOnlyList<EventDto> Items { get; init; } = [];

    public long? NextCursor { get; init; }
}

public sealed record EventDto
{
    public required long Sequence { get; init; }

    public required DateTimeOffset TimestampUtc { get; init; }

    // SPEC section 15.1
    public required int EventId { get; init; }

    public required EventSeverity Severity { get; init; }

    // wire code ^[A-Z][A-Z0-9_]{0,63}$ (audit codes such as POLICY_ACCEPTED are not NtmStatusCodes)
    public required string Code { get; init; }

    // server template, sanitized, <= 512 chars
    public required string Message { get; init; }

    public string? CorrelationId { get; init; }
}
