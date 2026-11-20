using Ntm.Contracts.Dto;

namespace Ntm.Ui.Ipc;

// The UI's whole view of the service. Deliberately NO ReloadPolicy: no admin operation is reachable from the UI (M5, FR-11).
public interface INtmServiceClient
{
    Task<StatusDto> GetStatusAsync(CancellationToken ct);

    Task<SnapshotSummaryDto> GetSnapshotSummaryAsync(CancellationToken ct);

    // null = all approved probes
    Task<DiagnosticsRunAcceptedDto> RunApprovedDiagnosticsAsync(IReadOnlyList<string>? probeIds, CancellationToken ct);

    Task<EventsPageDto> GetRecentEventsAsync(long? cursor, int pageSize, CancellationToken ct);

    Task<DiagnosticReportDto> ExportDiagnosticReportAsync(CancellationToken ct);
}
