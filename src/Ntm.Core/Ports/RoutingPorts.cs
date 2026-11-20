using Ntm.Core.Codes;
using Ntm.Core.Execution;
using Ntm.Core.Inventory;
using Ntm.Core.Policy;
using Ntm.Core.Routing;

namespace Ntm.Core.Ports;

public interface IRoutePlanner
{
    RoutePlan Preview(NetworkSnapshot snapshot, ValidatedPolicy policy, PlanningContext context);

    AuthorizationResult Authorize(NetworkSnapshot snapshot, ValidatedPolicy policy, PlanningContext context);
}

public interface IApprovedRouteExecutor
{
    LedgerState Ledger { get; }

    Task<RecoveryResult> RecoverAsync(NetworkSnapshot live, DateTimeOffset bootUtc, CancellationToken ct);

    IReadOnlyList<ReconcileFinding> Reconcile(NetworkSnapshot live, DateTimeOffset bootUtc);

    Task<ApplyResult> ApplyAsync(AuthorizedRoutePlan plan, CancellationToken ct);

    Task<RollbackResult> RollbackOwnedAsync(IReadOnlyCollection<string>? exceptionIds, CancellationToken ct);

    Task RecordGoneAsync(IReadOnlyList<ReconcileFinding> findings, CancellationToken ct);

    Task LatchConflictAsync(NtmStatusCode code, string? policyId, long policyRevision, CancellationToken ct);

    Task<bool> TryClearLatchAsync(string policyId, long acceptedRevision, CancellationToken ct);
}

// Windows NativeRouteTableWriter (G0 only); must itself refuse non-IPv4 and prefix < 8.
public interface IRouteTableWriter
{
    RouteWriteResult Create(RouteWriteRequest request);

    RouteWriteResult Delete(RouteWriteRequest request);
}

// Windows JsonlRouteJournal; lines encoded with Core JournalCodec.
public interface IRouteJournal
{
    Task<JournalReadResult> ReadAllAsync(CancellationToken ct);

    // Durable (flushed) before completing; throws on failure.
    Task AppendAsync(JournalRecord record, CancellationToken ct);
}
