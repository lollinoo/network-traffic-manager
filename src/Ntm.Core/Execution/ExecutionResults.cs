using System.Net;
using Ntm.Core.Codes;
using Ntm.Core.Net;
using Ntm.Core.Probes;
using Ntm.Core.Routing;

namespace Ntm.Core.Execution;

public enum RouteWriteStatus { Ok, AlreadyExists, NotFound, AccessDenied, InvalidParameter, Failed }

public readonly record struct RouteWriteResult(RouteWriteStatus Status, int NativeCode);

public sealed record RouteWriteRequest(ulong InterfaceLuid, Cidr Destination, IPAddress NextHop, uint Metric);

public enum OwnedRouteStatus { Present, RemovedWithInterface, RemovedExternal, ReplacedOrModified, GoneAfterReboot }

public sealed record ReconcileFinding(OwnedRoute Route, OwnedRouteStatus Status);

public enum ExecutionOutcome { Applied, NothingToDo, Refused, RolledBack, Blocked, Degraded }

public enum RefusalReason { None, PlanExpired, StalePlan, ConflictLatched, JournalUnhealthy, InvariantViolated, Busy }

public sealed record RouteOperationResult(string ExceptionId, PlannedAction Action, RouteKey Key, RouteWriteStatus Status, int NativeCode);

public sealed record ApplyResult(ExecutionOutcome Outcome, NtmStatusCode Code, RefusalReason Refusal, Guid BatchId,
    IReadOnlyList<RouteOperationResult> Operations, IReadOnlyList<ProbeResult> Verification);

public enum RollbackOutcome { Completed, NothingOwned, Incomplete }

public sealed record RollbackResult(RollbackOutcome Outcome, NtmStatusCode Code, IReadOnlyList<RouteOperationResult> Operations,
    IReadOnlyList<RouteKey> SkippedAmbiguous);

public sealed record RecoveryResult(ExecutionOutcome Outcome, NtmStatusCode Code, LedgerState Ledger,
    IReadOnlyList<ReconcileFinding> Findings, bool UncommittedBatchPresent);
