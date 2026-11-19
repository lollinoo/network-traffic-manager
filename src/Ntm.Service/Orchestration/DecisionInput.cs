using Ntm.Core.Codes;
using Ntm.Core.Policy;
using Ntm.Core.Routing;
using Ntm.Core.State;

namespace Ntm.Service.Orchestration;

internal enum PolicyStatus { Missing, Invalid, Valid }

internal enum RouteAction { None, RollbackAll, RollbackSubset, Apply, RollbackSubsetThenApply }

// Everything StateDecider needs, already resolved by the orchestrator (steps 1-4): no I/O, no clock.
internal sealed record DecisionInput(
    PolicyStatus Policy,
    ModeDecision Mode,
    bool KillSwitch,
    bool LatchActive,
    bool Degraded,
    GateDecision Gate,
    RoutePlan? Plan,
    int OwnedRouteCount,
    bool StopRequested);

// Target is the state once Action has succeeded (the orchestrator steps through RollingBack / Applying).
// RollbackIds is the exception ids to remove for RollbackSubset(ThenApply); null otherwise.
internal sealed record Decision(RouteAction Action, IReadOnlyList<string>? RollbackIds, NtmStatusCode Code, ServiceState Target);
