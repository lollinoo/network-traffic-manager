namespace Ntm.Service.Audit;

// SPEC 15.1 Windows Event Log event ids.
internal enum AuditEventId
{
    ServiceLifecycle = 1000,
    NetworkOrVpnChanged = 1100,
    PolicyAccepted = 1200,
    PolicyRejectedOrExpired = 1201,
    PlanGenerated = 1300,
    ExceptionApplied = 1301,
    ConflictSuspended = 1302,
    RollbackCompleted = 1400,
    RollbackIncomplete = 1401,
    ProbeFailed = 1500,
    IpcAccessDenied = 1600,
}

internal enum AuditSeverity
{
    Information,
    Warning,
    Error,
}
