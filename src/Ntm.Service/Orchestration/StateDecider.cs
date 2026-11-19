using Ntm.Core.Codes;
using Ntm.Core.Policy;
using Ntm.Core.Routing;
using Ntm.Core.State;

namespace Ntm.Service.Orchestration;

// Pure decision table of ARCHITECTURE.md 5.5 step 5 (rows top-down, first match wins).
internal static class StateDecider
{
    public static Decision Decide(DecisionInput input)
    {
        ArgumentNullException.ThrowIfNull(input);

        var owned = input.OwnedRouteCount > 0;
        var rollbackIfOwned = owned ? RouteAction.RollbackAll : RouteAction.None;

        // Revocation: kill switch, missing/invalid policy, expired authorization, DiagnosticsOnly or a mode cap.
        var revoked = input.Policy != PolicyStatus.Valid
            || input.KillSwitch
            || input.Mode.EffectiveMode != PolicyMode.ApprovedRoutes;

        if (input.StopRequested)
        {
            return new Decision(rollbackIfOwned, null, NtmStatusCode.Ok, ServiceState.Stopped);
        }

        // Degraded clears only through a newer revision plus recovery, so it never leaves the state here.
        if (input.Degraded)
        {
            return new Decision(revoked ? rollbackIfOwned : RouteAction.None, null, NtmStatusCode.RollbackIncomplete, ServiceState.Degraded);
        }

        // Before the latch row: revocation removes our routes even while latched (T19).
        if (revoked)
        {
            var code = input.Policy == PolicyStatus.Invalid ? NtmStatusCode.PolicyInvalid : NtmStatusCode.NoApproval;
            return new Decision(rollbackIfOwned, null, code, ServiceState.Monitoring);
        }

        // T05: a latched conflict never writes again, but it only forbids re-applying: while the latch is the sole blocker the owned
        // routes stay, and once another G0 condition is lost (VPN, identity, journal, rejected exception) they are removed as on any closed gate.
        if (input.LatchActive)
        {
            var gateLost = input.Gate.Blockers.Any(b => b != GateBlocker.ConflictLatched);
            return new Decision(gateLost ? rollbackIfOwned : RouteAction.None, null, NtmStatusCode.RouteConflict, ServiceState.Blocked);
        }

        // PLAN: closing the gate rolls back immediately.
        if (!input.Gate.IsOpen)
        {
            return new Decision(rollbackIfOwned, null, input.Gate.Code, ServiceState.AwaitingApproval);
        }

        // An open gate without a plan cannot be acted on: fail closed.
        if (input.Plan is not { } plan)
        {
            return new Decision(RouteAction.None, null, NtmStatusCode.Ok, ServiceState.AwaitingApproval);
        }

        var removeIds = plan.Operations.Where(o => o.Action == PlannedAction.Remove).Select(o => o.ExceptionId).Distinct().ToArray();
        var hasAdds = plan.Operations.Any(o => o.Action == PlannedAction.Add);

        var action = (removeIds.Length > 0, hasAdds) switch
        {
            (true, true) => RouteAction.RollbackSubsetThenApply,
            (true, false) => RouteAction.RollbackSubset,
            (false, true) => RouteAction.Apply,
            _ => RouteAction.None,
        };

        return new Decision(action, removeIds.Length > 0 ? removeIds : null, NtmStatusCode.Ok, ServiceState.Healthy);
    }
}
