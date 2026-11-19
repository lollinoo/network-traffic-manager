namespace Ntm.Core.State;

// Transition table of ARCHITECTURE.md 5.1 (SPEC 4.1). Not thread-safe (the orchestrator serialises calls).
public sealed class ServiceStateMachine(TimeProvider time)
{
    private readonly TimeProvider _time = time;

    public ServiceState Current { get; private set; } = ServiceState.Starting;

    // Stopped is terminal: nothing, StopRequested included, is allowed from it. A denied trigger yields to == from.
    public static bool IsAllowed(ServiceState from, ServiceTrigger trigger, out ServiceState to)
    {
        ServiceState? next = from == ServiceState.Stopped
            ? null
            : trigger switch
            {
                ServiceTrigger.Initialized when from == ServiceState.Starting => ServiceState.Monitoring,
                ServiceTrigger.ActivePolicyReady when from == ServiceState.Monitoring => ServiceState.AwaitingApproval,
                ServiceTrigger.ActivePolicyWithdrawn when from == ServiceState.AwaitingApproval => ServiceState.Monitoring,
                ServiceTrigger.GateOpened when from is ServiceState.AwaitingApproval or ServiceState.Healthy => ServiceState.Applying,
                ServiceTrigger.ApplySucceeded when from == ServiceState.Applying => ServiceState.Healthy,
                ServiceTrigger.ApplyRolledBack when from == ServiceState.Applying => ServiceState.AwaitingApproval,
                // Monitoring included: it can still hold owned routes (Blocked/Degraded keep them until IT acknowledges, or a
                // crash while Healthy), and the kill switch / invalid-policy rollback (T19) must be able to remove them.
                ServiceTrigger.RevocationRequired when from is ServiceState.Starting or ServiceState.Monitoring
                    or ServiceState.AwaitingApproval or ServiceState.Healthy or ServiceState.Degraded
                    or ServiceState.Blocked => ServiceState.RollingBack,
                ServiceTrigger.RollbackCompleted when from == ServiceState.RollingBack => ServiceState.Monitoring,
                ServiceTrigger.RollbackIncomplete when from is ServiceState.Applying or ServiceState.RollingBack => ServiceState.Degraded,
                ServiceTrigger.ConflictDetected => ServiceState.Blocked,
                ServiceTrigger.AmbiguityDetected when from is ServiceState.Starting or ServiceState.Applying or ServiceState.Healthy
                    or ServiceState.AwaitingApproval or ServiceState.RollingBack => ServiceState.Degraded,
                ServiceTrigger.ItAcknowledged when from is ServiceState.Blocked or ServiceState.Degraded => ServiceState.Monitoring,
                ServiceTrigger.StopRequested => ServiceState.Stopped,
                _ => null,
            };

        to = next ?? from;
        return next is not null;
    }

    // A denied trigger returns Allowed = false and leaves Current unchanged.
    public StateTransition Fire(ServiceTrigger trigger)
    {
        var from = Current;
        var allowed = IsAllowed(from, trigger, out var to);
        Current = to;
        return new StateTransition(from, to, trigger, allowed, _time.GetUtcNow());
    }
}
