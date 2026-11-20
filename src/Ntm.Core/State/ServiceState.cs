namespace Ntm.Core.State;

public enum ServiceState { Starting, Monitoring, AwaitingApproval, Applying, Healthy, Degraded, Blocked, RollingBack, Stopped }

public enum ServiceTrigger
{
    Initialized, ActivePolicyReady, ActivePolicyWithdrawn, GateOpened, ApplySucceeded, ApplyRolledBack,
    RevocationRequired, RollbackCompleted, RollbackIncomplete, ConflictDetected, AmbiguityDetected, ItAcknowledged, StopRequested,
}

public sealed record StateTransition(ServiceState From, ServiceState To, ServiceTrigger Trigger, bool Allowed, DateTimeOffset Utc);
