namespace Ntm.Contracts.Dto;

// generated in memory per request, never cached or written by the service
public sealed record DiagnosticReportDto
{
    public required DateTimeOffset GeneratedUtc { get; init; }

    public required StatusDto Status { get; init; }

    public SnapshotSummaryDto? Snapshot { get; init; }

    // <= 200
    public IReadOnlyList<EventDto> RecentEvents { get; init; } = [];

    public bool Truncated { get; init; }
}
