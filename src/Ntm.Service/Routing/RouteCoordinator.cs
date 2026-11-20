using Ntm.Core.Codes;
using Ntm.Core.Execution;
using Ntm.Core.Inventory;
using Ntm.Core.Policy;
using Ntm.Core.Ports;
using Ntm.Core.Routing;

namespace Ntm.Service.Routing;

// The ONLY holder of the approved-route executor (D16): it is built here, never exposed and never registered in DI.
// Every apply re-runs RoutePlanner.Authorize against a fresh PlanningContext (TOCTOU guard); the executor is called only
// when that fresh evaluation returns an authorized plan.
internal sealed class RouteCoordinator : IDisposable
{
    private readonly ApprovedRouteExecutor _executor;
    private readonly IRoutePlanner _planner;

    public RouteCoordinator(INetworkInventory inventory, IRouteTableWriter writer, IRouteJournal journal, IProbeRunner probes,
        IRoutePlanner planner, TimeProvider time)
    {
        ArgumentNullException.ThrowIfNull(inventory);
        ArgumentNullException.ThrowIfNull(writer);
        ArgumentNullException.ThrowIfNull(journal);
        ArgumentNullException.ThrowIfNull(probes);
        ArgumentNullException.ThrowIfNull(planner);
        ArgumentNullException.ThrowIfNull(time);
        _planner = planner;
        _executor = new ApprovedRouteExecutor(inventory, writer, journal, probes, time);
    }

    public LedgerState Ledger => _executor.Ledger;

    public void Dispose() => _executor.Dispose();

    public Task<RecoveryResult> RecoverAsync(NetworkSnapshot snapshot, DateTimeOffset bootUtc, CancellationToken ct) =>
        _executor.RecoverAsync(snapshot, bootUtc, ct);

    public IReadOnlyList<ReconcileFinding> Reconcile(NetworkSnapshot snapshot, DateTimeOffset bootUtc) =>
        _executor.Reconcile(snapshot, bootUtc);

    public async Task<ApplyResult> ApplyAsync(NetworkSnapshot snapshot, ValidatedPolicy policy, Func<PlanningContext> freshContext,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(freshContext);

        // G0 is re-evaluated here, at "now", on the caller's freshly built context: an earlier preview is never trusted.
        var authorization = _planner.Authorize(snapshot, policy, freshContext());
        if (authorization.Authorized is null)
        {
            var outcome = authorization.Plan.Gate.IsOpen && !authorization.Plan.HasChanges
                ? ExecutionOutcome.NothingToDo
                : ExecutionOutcome.Refused;
            return new ApplyResult(outcome, authorization.Plan.Gate.Code, RefusalReason.None, Guid.Empty, [], []);
        }

        return await _executor.ApplyAsync(authorization.Authorized, ct).ConfigureAwait(false);
    }

    public Task<RollbackResult> RollbackAsync(IReadOnlyCollection<string>? exceptionIds, CancellationToken ct) =>
        _executor.RollbackOwnedAsync(exceptionIds, ct);

    public Task RecordGoneAsync(IReadOnlyList<ReconcileFinding> findings, CancellationToken ct) =>
        _executor.RecordGoneAsync(findings, ct);

    public Task LatchConflictAsync(NtmStatusCode code, string? policyId, long policyRevision, CancellationToken ct) =>
        _executor.LatchConflictAsync(code, policyId, policyRevision, ct);

    public Task<bool> TryClearLatchAsync(string policyId, long acceptedRevision, CancellationToken ct) =>
        _executor.TryClearLatchAsync(policyId, acceptedRevision, ct);
}
