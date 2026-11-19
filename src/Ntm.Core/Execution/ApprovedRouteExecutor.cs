using Ntm.Core.Codes;
using Ntm.Core.Inventory;
using Ntm.Core.Ports;
using Ntm.Core.Routing;

namespace Ntm.Core.Execution;

// Stub; implemented by slice C-EXEC (M6). One SemaphoreSlim = SPEC "lock singolo del servizio".
public sealed class ApprovedRouteExecutor(INetworkInventory inventory, IRouteTableWriter writer, IRouteJournal journal,
    IProbeRunner probes, TimeProvider time) : IApprovedRouteExecutor
{
    // Captured so the primary-constructor parameters are read (CS9113); the implementing slice uses them.
    private readonly INetworkInventory _inventory = inventory;
    private readonly IRouteTableWriter _writer = writer;
    private readonly IRouteJournal _journal = journal;
    private readonly IProbeRunner _probes = probes;
    private readonly TimeProvider _time = time;

    public LedgerState Ledger => throw new NotImplementedException();

    public Task<RecoveryResult> RecoverAsync(NetworkSnapshot live, DateTimeOffset bootUtc, CancellationToken ct)
        => throw new NotImplementedException();

    public IReadOnlyList<ReconcileFinding> Reconcile(NetworkSnapshot live, DateTimeOffset bootUtc)
        => throw new NotImplementedException();

    public Task<ApplyResult> ApplyAsync(AuthorizedRoutePlan plan, CancellationToken ct)
        => throw new NotImplementedException();

    public Task<RollbackResult> RollbackOwnedAsync(IReadOnlyCollection<string>? exceptionIds, CancellationToken ct)
        => throw new NotImplementedException();

    public Task RecordGoneAsync(IReadOnlyList<ReconcileFinding> findings, CancellationToken ct)
        => throw new NotImplementedException();

    public Task LatchConflictAsync(NtmStatusCode code, string? policyId, long policyRevision, CancellationToken ct)
        => throw new NotImplementedException();

    public Task<bool> TryClearLatchAsync(string policyId, long acceptedRevision, CancellationToken ct)
        => throw new NotImplementedException();
}
