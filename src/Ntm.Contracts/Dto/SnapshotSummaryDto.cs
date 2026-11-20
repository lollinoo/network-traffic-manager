namespace Ntm.Contracts.Dto;

// bounded: <=64 interfaces, <=16 values per list, <=256 diff entries
public sealed record SnapshotSummaryDto
{
    public required DateTimeOffset CapturedUtc { get; init; }

    public IReadOnlyList<InterfaceSummaryDto> Interfaces { get; init; } = [];

    public required int Ipv4RouteCount { get; init; }

    public required int Ipv6RouteCount { get; init; }

    public SnapshotDiffDto? DiffSinceBaseline { get; init; }

    public bool Truncated { get; init; }
}

public sealed record InterfaceSummaryDto
{
    public required string DisplayName { get; init; }

    public required InterfaceKind Kind { get; init; }

    public required bool IsUp { get; init; }

    public bool IsVpnCandidate { get; init; }

    public bool HasDefaultRoute { get; init; }

    public int? Ipv4Metric { get; init; }

    // already masked by the sanitizer
    public IReadOnlyList<string> Addresses { get; init; } = [];

    public IReadOnlyList<string> Gateways { get; init; } = [];

    public IReadOnlyList<string> DnsServers { get; init; } = [];
}

public sealed record SnapshotDiffDto
{
    public required DateTimeOffset BaselineUtc { get; init; }

    public IReadOnlyList<DiffEntryDto> Entries { get; init; } = [];

    public bool Truncated { get; init; }
}

public sealed record DiffEntryDto
{
    public required DiffChange Change { get; init; }

    public required DiffSubject Subject { get; init; }

    public required DiffAttribution Attribution { get; init; }

    // sanitized, <= 256 chars
    public required string Summary { get; init; }
}
