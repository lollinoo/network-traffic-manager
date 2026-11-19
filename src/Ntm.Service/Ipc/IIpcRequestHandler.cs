using Ntm.Contracts.Dto;

namespace Ntm.Service.Ipc;

// Implemented by the service. Must answer from cached state within the ct deadline (5 s).
public interface IIpcRequestHandler
{
    ValueTask<StatusDto> GetStatusAsync(IpcCaller caller, CancellationToken ct);

    ValueTask<SnapshotSummaryDto> GetSnapshotSummaryAsync(IpcCaller caller, CancellationToken ct);

    // Enqueue only: the run itself is asynchronous.
    ValueTask<DiagnosticsRunAcceptedDto> RunApprovedDiagnosticsAsync(IpcCaller caller, IReadOnlyList<string>? probeIds, CancellationToken ct);

    ValueTask<EventsPageDto> GetRecentEventsAsync(IpcCaller caller, long? cursor, int pageSize, CancellationToken ct);

    ValueTask<DiagnosticReportDto> ExportDiagnosticReportAsync(IpcCaller caller, CancellationToken ct);

    // Fixed protected path, no payload.
    ValueTask<ReloadPolicyResultDto> ReloadPolicyAsync(IpcCaller caller, CancellationToken ct);
}
