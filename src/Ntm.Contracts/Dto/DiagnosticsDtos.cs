namespace Ntm.Contracts.Dto;

public sealed record DiagnosticsRunDto
{
    public required string RunId { get; init; }

    public required DateTimeOffset StartedUtc { get; init; }

    public DateTimeOffset? CompletedUtc { get; init; }

    public IReadOnlyList<ProbeResultDto> Results { get; init; } = [];
}

public sealed record ProbeResultDto
{
    public required string ProbeId { get; init; }

    public required ProbeKind Kind { get; init; }

    public required ProbeOutcome Outcome { get; init; }

    public required ProbeContext Context { get; init; }

    // Core DiagnosticCode wire name (^[A-Z][A-Z0-9_]{0,63}$), e.g. TLS_VALIDATION_FAILED
    public string? Code { get; init; }

    public int? DurationMs { get; init; }
}

public sealed record DiagnosticsRunAcceptedDto
{
    public required string RunId { get; init; }

    public required bool JoinedRunningRun { get; init; }

    public IReadOnlyList<string> ProbeIds { get; init; } = [];
}
