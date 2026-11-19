namespace Ntm.Contracts;

// wire: {"version":1,"requestId":"demo-001","operation":"GetStatus"}
public sealed record IpcRequest
{
    public required int Version { get; init; }

    // ^[A-Za-z0-9-]{1,64}\z
    public required string RequestId { get; init; }

    public required IpcOperation Operation { get; init; }

    // RunApprovedDiagnostics only; null = all approved probes
    public IReadOnlyList<string>? ProbeIds { get; init; }

    // GetRecentEvents only; >= 1
    public long? Cursor { get; init; }

    // GetRecentEvents only; 1..100
    public int? PageSize { get; init; }
}
