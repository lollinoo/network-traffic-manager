using Ntm.Contracts;
using Ntm.Contracts.Dto;
using Ntm.Core.Codes;
using Ntm.Service.Audit;
using Ntm.Service.Hosting;
using Ntm.Service.Ipc;
using Ntm.Service.Orchestration;
using Ntm.Service.Probes;
using Ntm.Service.Snapshots;

namespace Ntm.Service.Handling;

// Answers the typed IPC operations from the service's cached state only: no network I/O, no registry or file access, and every
// payload goes through the mappers (allowlisted fields, Core Sanitizer) so nothing sensitive leaves the service (FR-13, T23).
// Failures that have a wire code are IpcRequestException; anything else becomes INTERNAL_ERROR in the dispatcher.
internal sealed class IpcRequestHandler(
    ServiceStatusStore status,
    SnapshotStore snapshots,
    ProbeScheduler probes,
    RecentEventsRing events,
    TriggerInbox inbox,
    IAuditLog audit,
    TimeProvider time,
    ServiceOptions options) : IIpcRequestHandler
{
    public ValueTask<StatusDto> GetStatusAsync(IpcCaller caller, CancellationToken ct) =>
        ValueTask.FromResult(StatusMapper.ToDto(Ready(caller, ct), AgentVersion.Value, time.GetUtcNow()));

    // Nothing captured yet is Unavailable (there is no NOT_READY wire code).
    public ValueTask<SnapshotSummaryDto> GetSnapshotSummaryAsync(IpcCaller caller, CancellationToken ct)
    {
        var dto = Summary(Ready(caller, ct)) ?? throw new IpcRequestException(IpcErrorCode.Unavailable);
        return ValueTask.FromResult(dto);
    }

    public async ValueTask<DiagnosticsRunAcceptedDto> RunApprovedDiagnosticsAsync(
        IpcCaller caller, IReadOnlyList<string>? probeIds, CancellationToken ct)
    {
        Ready(caller, ct);
        var ticket = await probes.RequestManualAsync(probeIds, ct).ConfigureAwait(false);
        if (!ticket.Accepted)
        {
            throw new IpcRequestException(ticket.Code ?? IpcErrorCode.RateLimited, ticket.RetryAfter);
        }

        if (!ticket.JoinedRunningRun)
        {
            audit.Write(new AuditEntry(
                null, AuditSeverity.Information, "DIAGNOSTICS_STARTED", Correlation.New(),
                new Dictionary<string, string> { ["runId"] = ticket.RunId!, ["callerSid"] = caller.UserSid }));
        }

        return new DiagnosticsRunAcceptedDto { RunId = ticket.RunId!, JoinedRunningRun = ticket.JoinedRunningRun, ProbeIds = ticket.ProbeIds };
    }

    public ValueTask<EventsPageDto> GetRecentEventsAsync(IpcCaller caller, long? cursor, int pageSize, CancellationToken ct)
    {
        Ready(caller, ct);
        var page = events.Read(cursor, pageSize);
        return ValueTask.FromResult(new EventsPageDto { Items = [.. page.Items.Select(DiagnosticReportBuilder.ToEventDto)], NextCursor = page.NextCursor });
    }

    public ValueTask<DiagnosticReportDto> ExportDiagnosticReportAsync(IpcCaller caller, CancellationToken ct)
    {
        var current = Ready(caller, ct);
        var now = time.GetUtcNow();
        var report = DiagnosticReportBuilder.Build(
            StatusMapper.ToDto(current, AgentVersion.Value, now),
            Summary(current),
            events,
            now);
        audit.Write(new AuditEntry(
            null, AuditSeverity.Information, "REPORT_EXPORTED", Correlation.New(), new Dictionary<string, string> { ["callerSid"] = caller.UserSid }));
        return ValueTask.FromResult(report);
    }

    // The pipe server checks the token first; this re-check keeps the handler safe on its own. A reload that is not answered in time
    // is Timeout: the request stays queued, so the client can ask GetStatus for the outcome.
    public async ValueTask<ReloadPolicyResultDto> ReloadPolicyAsync(IpcCaller caller, CancellationToken ct)
    {
        Ready(caller, ct);
        if (!caller.IsPolicyAdmin)
        {
            audit.Write(new AuditEntry(
                AuditEventId.IpcAccessDenied,
                AuditSeverity.Warning,
                "IPC_ACCESS_DENIED",
                Correlation.New(),
                new Dictionary<string, string>
                {
                    ["operation"] = nameof(IpcOperation.ReloadPolicy),
                    ["callerSid"] = caller.UserSid,
                    ["reason"] = WireName.Of(IpcErrorCode.AccessDenied),
                }));
            throw new IpcRequestException(IpcErrorCode.AccessDenied);
        }

        using var deadline = new CancellationTokenSource(options.ReloadReplyTimeout, time);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, deadline.Token);
        try
        {
            var outcome = await inbox.RequestReloadAsync(linked.Token).ConfigureAwait(false);
            return new ReloadPolicyResultDto
            {
                Accepted = outcome.Accepted,
                Code = Enum.TryParse<Contracts.Dto.NtmStatusCode>(outcome.Code.ToString(), out var code) && Enum.IsDefined(code)
                    ? code
                    : throw new InvalidOperationException(),
                PolicyRevision = outcome.Revision,
            };
        }
        catch (OperationCanceledException) when (deadline.IsCancellationRequested && !ct.IsCancellationRequested)
        {
            throw new IpcRequestException(IpcErrorCode.Timeout);
        }
    }

    // The interfaces the VPN assessment (built from the policy's VPN identity) names as candidates are flagged in the summary.
    private SnapshotSummaryDto? Summary(ServiceStatus current) =>
        SnapshotSummaryMapper.ToDto(
            snapshots.Current, snapshots.VpnDiff(), snapshots.LastVpnDisconnected?.CapturedUtc, current.Vpn?.CandidateInterfaceIds.ToHashSet());

    // Starting is the only state without a published picture yet.
    private ServiceStatus Ready(IpcCaller caller, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(caller);
        ct.ThrowIfCancellationRequested();
        var current = status.Current;
        return current.State == Core.State.ServiceState.Starting ? throw new IpcRequestException(IpcErrorCode.Unavailable) : current;
    }
}
