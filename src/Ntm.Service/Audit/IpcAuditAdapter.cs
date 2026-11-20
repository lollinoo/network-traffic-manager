using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using Ntm.Contracts;
using Ntm.Core.Codes;
using Ntm.Service.Ipc;

namespace Ntm.Service.Audit;

// Bridges IPC security events to the service audit log (Event 1600, SPEC 15.1). The caller SID, session id and
// client PID go to the "callerSid", "sessionId" and "clientPid" context keys only: AuditContextPolicy allow-lists
// them for the admin-only sinks (Event Log / JSONL) and keeps all three out of the ring.
internal sealed class IpcAuditAdapter : IIpcAuditSink
{
    private readonly IAuditLog log;
    private volatile bool listenerSquatted;

    public IpcAuditAdapter(IAuditLog log)
    {
        ArgumentNullException.ThrowIfNull(log);
        this.log = log;
    }

    // Set once a foreign process owned the pipe name; the orchestrator reads it to report Degraded.
    public bool ListenerSquatted => listenerSquatted;

    [SuppressMessage("Design", "CA1031:Do not catch general exception types",
        Justification = "IIpcAuditSink.Record must never throw into the pipe server.")]
    public void Record(IpcAuditEvent auditEvent)
    {
        if (auditEvent is null)
        {
            return;
        }

        if (auditEvent.Kind == IpcAuditKind.ListenerSquatted)
        {
            listenerSquatted = true;
        }

        try
        {
            log.Write(ToEntry(auditEvent));
        }
        catch (Exception)
        {
            // Auditing must never take the pipe server down.
        }
    }

    private static AuditEntry ToEntry(IpcAuditEvent e)
    {
        (AuditEventId? eventId, AuditSeverity severity, string code) = e.Kind switch
        {
            IpcAuditKind.AccessDenied => (AuditEventId.IpcAccessDenied, AuditSeverity.Warning, "IPC_ACCESS_DENIED"),
            IpcAuditKind.ListenerSquatted => (AuditEventId.IpcAccessDenied, AuditSeverity.Warning, "IPC_LISTENER_SQUATTED"),
            IpcAuditKind.RateLimited => ((AuditEventId?)null, AuditSeverity.Warning, "IPC_RATE_LIMITED"),
            IpcAuditKind.BadRequest => (null, AuditSeverity.Warning, "IPC_INVALID_REQUEST"),
            IpcAuditKind.ListenerFault => (null, AuditSeverity.Error, "IPC_LISTENER_FAULT"),
            _ => (null, AuditSeverity.Error, "IPC_HANDLER_FAULT"),
        };

        var context = new Dictionary<string, string>();
        if (e.Operation is { } operation && operation != IpcOperation.Unknown && Enum.IsDefined(operation))
        {
            context["operation"] = operation.ToString();
        }

        if (e.SessionId is { } sessionId)
        {
            context["sessionId"] = sessionId.ToString(CultureInfo.InvariantCulture);
        }

        if (e.ClientProcessIdForAudit is { } pid)
        {
            context["clientPid"] = pid.ToString(CultureInfo.InvariantCulture);
        }

        if (e.UserSid is { Length: > 0 } sid)
        {
            context["callerSid"] = sid;
        }

        if (e.Code is { } errorCode && Enum.IsDefined(errorCode))
        {
            context["reason"] = WireName.Of(errorCode);
        }

        return new AuditEntry(eventId, severity, code, Correlation.New(), context, $"{e.Kind}:{e.UserSid ?? "-"}");
    }
}
