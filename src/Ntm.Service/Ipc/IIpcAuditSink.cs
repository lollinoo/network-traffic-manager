using Ntm.Contracts;

namespace Ntm.Service.Ipc;

public enum IpcAuditKind
{
    AccessDenied,
    RateLimited,
    BadRequest,
    ListenerSquatted,
    ListenerFault,
    HandlerFault,
}

public sealed record IpcAuditEvent(
    IpcAuditKind Kind,
    IpcErrorCode? Code,
    IpcOperation? Operation,
    string? UserSid,
    int? SessionId,
    int? ClientProcessIdForAudit);

// Non-throwing and non-blocking. The service maps events to Event 1600 and sets Degraded on ListenerSquatted.
public interface IIpcAuditSink
{
    void Record(IpcAuditEvent auditEvent);
}
