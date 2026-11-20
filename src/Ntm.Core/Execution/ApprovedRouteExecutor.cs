using System.Diagnostics.CodeAnalysis;
using System.Net.Sockets;
using Ntm.Core.Codes;
using Ntm.Core.Inventory;
using Ntm.Core.Policy;
using Ntm.Core.Ports;
using Ntm.Core.Probes;
using Ntm.Core.Routing;

namespace Ntm.Core.Execution;

// The only code that writes routes (G0 only; the caller holds an AuthorizedRoutePlan). One SemaphoreSlim = SPEC "lock singolo del
// servizio". Invariants: the journal record is durable before the matching write (no append, no write); only routes this executor
// created (ledger Owned) are ever deleted; an absence is trusted only on a complete capture; recovery never writes routes.
public sealed class ApprovedRouteExecutor(INetworkInventory inventory, IRouteTableWriter writer, IRouteJournal journal,
    IProbeRunner probes, TimeProvider time) : IApprovedRouteExecutor, IDisposable
{
    private static readonly CaptureOptions LiveRoutes = CaptureOptions.RoutesAndInterfacesOnly(ExecutionContextKind.Service);

    private readonly SemaphoreSlim _lock = new(1, 1);
    private readonly List<JournalRecord> _records = [];
    private volatile LedgerState _ledger = LedgerState.Empty;
    private JournalIssue _issue;
    private bool _loaded;
    private DateTimeOffset _bootUtc = DateTimeOffset.MinValue;

    public LedgerState Ledger => _ledger;

    public void Dispose() => _lock.Dispose();

    public async Task<RecoveryResult> RecoverAsync(NetworkSnapshot live, DateTimeOffset bootUtc, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(live);
        await _lock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            _bootUtc = bootUtc;
            await ReloadAsync(ct).ConfigureAwait(false);
            if (!_ledger.Healthy)
            {
                return new RecoveryResult(ExecutionOutcome.Degraded, NtmStatusCode.RollbackIncomplete, _ledger, [], false);
            }

            return await RecoverCoreAsync(live, ct).ConfigureAwait(false);
        }
        catch (JournalUnavailableException)
        {
            return new RecoveryResult(ExecutionOutcome.Degraded, NtmStatusCode.RollbackIncomplete, _ledger, [], false);
        }
        finally
        {
            _lock.Release();
        }
    }

    public IReadOnlyList<ReconcileFinding> Reconcile(NetworkSnapshot live, DateTimeOffset bootUtc)
    {
        ArgumentNullException.ThrowIfNull(live);
        return ClassifyOwned(_ledger.Owned, live, bootUtc);
    }

    public async Task<ApplyResult> ApplyAsync(AuthorizedRoutePlan plan, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(plan);
        if (!await _lock.WaitAsync(TimeSpan.Zero, ct).ConfigureAwait(false))
        {
            return Refused(RefusalReason.Busy, NtmStatusCode.Ok);
        }

        try
        {
            await LoadAsync(ct).ConfigureAwait(false);
            if (time.GetUtcNow() >= plan.ExpiresUtc)
            {
                return Refused(RefusalReason.PlanExpired, NtmStatusCode.NoApproval);
            }

            if (_ledger.Latch is not null)
            {
                return Refused(RefusalReason.ConflictLatched, NtmStatusCode.RouteConflict);
            }

            if (!_ledger.Healthy)
            {
                return Refused(RefusalReason.JournalUnhealthy, NtmStatusCode.RollbackIncomplete);
            }

            if (!SatisfiesInvariants(plan))
            {
                return Refused(RefusalReason.InvariantViolated, NtmStatusCode.RouteConflict);
            }

            if (plan.Operations.Count == 0)
            {
                return new ApplyResult(ExecutionOutcome.NothingToDo, NtmStatusCode.Ok, RefusalReason.None, Guid.Empty, [], []);
            }

            var live = await inventory.CaptureAsync(LiveRoutes, ct).ConfigureAwait(false);
            return IsStale(plan, live)
                ? Refused(RefusalReason.StalePlan, NtmStatusCode.NoApproval)
                : await ApplyBatchAsync(plan, live, ct).ConfigureAwait(false);
        }
        finally
        {
            _lock.Release();
        }
    }

    // Kill switch, revocation and shutdown must happen: this waits for the lock instead of refusing. Routes of other parties are
    // never touched (T19): only ledger-owned keys are candidates.
    public async Task<RollbackResult> RollbackOwnedAsync(IReadOnlyCollection<string>? exceptionIds, CancellationToken ct)
    {
        await _lock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await LoadAsync(ct).ConfigureAwait(false);
            List<RouteOperationResult> operations = [];
            List<RouteKey> skipped = [];
            if (!_ledger.Healthy)
            {
                return new RollbackResult(RollbackOutcome.Incomplete, NtmStatusCode.RollbackIncomplete, operations, skipped);
            }

            // Newest first; the sort is stable, so equal timestamps keep the reversed journal order.
            List<OwnedRoute> routes =
            [
                .. Enumerable.Reverse(_ledger.Owned).Where(o => exceptionIds is null || exceptionIds.Contains(o.ExceptionId))
                    .OrderByDescending(o => o.AppliedUtc),
            ];
            if (routes.Count == 0)
            {
                return new RollbackResult(RollbackOutcome.NothingOwned, NtmStatusCode.Ok, operations, skipped);
            }

            var complete = false;
            try
            {
                complete = await RemoveOwnedAsync(routes, null, operations, skipped, ct).ConfigureAwait(false);
            }
            catch (JournalUnavailableException)
            {
                // The ledger is now unhealthy and the result below reports the rollback as incomplete.
            }

            return complete
                ? new RollbackResult(RollbackOutcome.Completed, NtmStatusCode.Ok, operations, skipped)
                : new RollbackResult(RollbackOutcome.Incomplete, NtmStatusCode.RollbackIncomplete, operations, skipped);
        }
        finally
        {
            _lock.Release();
        }
    }

    // Releases ownership of routes that left with their interface or a reboot (T08, T09). RemovedExternal is never released here:
    // the latch decides, and the route is never re-added.
    public async Task RecordGoneAsync(IReadOnlyList<ReconcileFinding> findings, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(findings);
        await _lock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await LoadAsync(ct).ConfigureAwait(false);
            foreach (var finding in findings)
            {
                var reason = finding.Status switch
                {
                    OwnedRouteStatus.RemovedWithInterface => ReleaseReason.RemovedWithInterface,
                    OwnedRouteStatus.GoneAfterReboot => ReleaseReason.GoneAfterReboot,
                    _ => (ReleaseReason?)null,
                };
                if (reason is { } release && _ledger.Owned.Any(o => o.OperationId == finding.Route.OperationId))
                {
                    await ReleaseAsync(finding.Route, release, ct).ConfigureAwait(false);
                }
            }
        }
        catch (JournalUnavailableException)
        {
            // The ledger is now unhealthy: callers see Ledger.Healthy == false and the gate stays closed.
        }
        finally
        {
            _lock.Release();
        }
    }

    // The first latch wins: it keeps the revision that only a higher accepted revision can clear.
    public async Task LatchConflictAsync(NtmStatusCode code, string? policyId, long policyRevision, CancellationToken ct)
    {
        await _lock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await LoadAsync(ct).ConfigureAwait(false);
            if (_ledger.Latch is null)
            {
                await AppendAsync(JournalRecordKind.ConflictLatched, new Batch(Guid.Empty, policyId, policyRevision, 0), ct,
                    latch: code).ConfigureAwait(false);
            }
        }
        catch (JournalUnavailableException)
        {
            // The ledger is now unhealthy: callers see Ledger.Healthy == false and the gate stays closed.
        }
        finally
        {
            _lock.Release();
        }
    }

    public async Task<bool> TryClearLatchAsync(string policyId, long acceptedRevision, CancellationToken ct)
    {
        await _lock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await LoadAsync(ct).ConfigureAwait(false);
            if (_ledger.Latch is not { } latch || acceptedRevision <= latch.PolicyRevision)
            {
                return false;
            }

            await AppendAsync(JournalRecordKind.LatchCleared, new Batch(Guid.Empty, policyId, acceptedRevision, 0), ct)
                .ConfigureAwait(false);
            return true;
        }
        catch (JournalUnavailableException)
        {
            return false;
        }
        finally
        {
            _lock.Release();
        }
    }

    private static ApplyResult Refused(RefusalReason reason, NtmStatusCode code) =>
        new(ExecutionOutcome.Refused, code, reason, Guid.Empty, [], []);

    private static RouteKey? KeyOf(NetworkSnapshot live, RouteEntry route) =>
        live.InterfaceByLuid(route.InterfaceLuid) is { } iface ? new RouteKey(iface.Id, route.Destination, route.NextHop) : null;

    private static bool IsPresent(NetworkSnapshot live, RouteKey key) => live.Routes.Any(r => KeyOf(live, r) == key);

    private static bool IsIpv4(RouteKey key) => key.Destination.IsIpv4 && key.NextHop.AddressFamily == AddressFamily.InterNetwork;

    // Defense in depth: the planner already applied RouteSafety, but nothing but IPv4 /8-/32 may ever reach the writer. The
    // protected prefixes are not part of the plan; the planner checked them against the policy.
    private static bool IsWritable(RouteKey key) => IsIpv4(key) && RouteSafety.CheckDestination(key.Destination, []) is null;

    // A partial capture cannot prove an absence: such routes stay ambiguous (never released, never deleted).
    private static IReadOnlyList<ReconcileFinding> ClassifyOwned(IReadOnlyList<OwnedRoute> owned, NetworkSnapshot live, DateTimeOffset bootUtc)
    {
        var findings = OwnedRouteReconciler.Classify(owned, live, bootUtc);
        return live.Complete
            ? findings
            : [.. findings.Select(f => f.Status is OwnedRouteStatus.RemovedExternal or OwnedRouteStatus.RemovedWithInterface
                ? f with { Status = OwnedRouteStatus.ReplacedOrModified }
                : f)];
    }

    // An Add of a key the ledger already owns is refused up front: a second owner would make the ledger unhealthy (the planner turns an
    // owned key into Keep, so only a tampered plan gets here).
    private bool SatisfiesInvariants(AuthorizedRoutePlan plan) => plan.Operations.All(op => op.Action switch
    {
        PlannedAction.Add => IsWritable(op.Key) && !_ledger.Owned.Any(o => o.Key == op.Key),
        PlannedAction.Remove => IsWritable(op.Key) && _ledger.Owned.Any(o => o.Key == op.Key),
        _ => false,
    });

    private bool IsStale(AuthorizedRoutePlan plan, NetworkSnapshot live)
    {
        if (!live.Complete)
        {
            return true;
        }

        // Routes this agent owns are replaced or removed by this very batch, so they are no conflict.
        var owned = _ledger.Owned.Select(o => o.Key).ToHashSet();
        foreach (var op in plan.Operations)
        {
            if (op.Action == PlannedAction.Remove)
            {
                var route = _ledger.Owned.First(o => o.Key == op.Key);
                if (ClassifyOwned([route], live, _bootUtc)[0].Status != OwnedRouteStatus.Present)
                {
                    return true;
                }
            }
            else if (live.InterfaceById(op.Key.InterfaceId) is not { OperStatus: OperStatus.Up } iface || iface.Luid != op.InterfaceLuid
                || live.Routes.Any(r => r.Destination == op.Key.Destination
                    && (KeyOf(live, r) is not { } key || key == op.Key || !owned.Contains(key))))
            {
                return true;
            }
        }

        return false;
    }

    private async Task<ApplyResult> ApplyBatchAsync(AuthorizedRoutePlan plan, NetworkSnapshot live, CancellationToken ct)
    {
        var batch = new Batch(Guid.NewGuid(), plan.PolicyId, plan.PolicyRevision, plan.NetworkGeneration);
        List<RouteOperationResult> operations = [];
        List<Guid> added = [];
        List<ProbeResult> verification = [];
        var wrote = false;
        try
        {
            if (!await AppendAsync(JournalRecordKind.BatchStarted, batch, ct, refusable: true).ConfigureAwait(false))
            {
                return Refused(RefusalReason.JournalUnhealthy, NtmStatusCode.RollbackIncomplete);
            }

            foreach (var op in plan.Operations.Where(o => o.Action == PlannedAction.Remove))
            {
                var route = _ledger.Owned.First(o => o.Key == op.Key);
                wrote = true;
                var status = await DeleteOwnedAsync(route, batch, live, operations, ct).ConfigureAwait(false);
                if (status is not (RouteWriteStatus.Ok or RouteWriteStatus.NotFound))
                {
                    return await AbortAsync(batch, added, operations, verification, NtmStatusCode.RouteConflict,
                        status == RouteWriteStatus.AccessDenied).ConfigureAwait(false);
                }
            }

            foreach (var op in plan.Operations.Where(o => o.Action == PlannedAction.Add))
            {
                var operationId = Guid.NewGuid();
                if (!await AppendAsync(JournalRecordKind.AddIntent, batch, ct, operationId, op.ExceptionId, op.Key, op.InterfaceLuid,
                    op.Metric, prior: PriorRouteState.Absent, refusable: true).ConfigureAwait(false))
                {
                    // This route is not written; what the batch already did is undone (rollback records fit in the journal's headroom).
                    return wrote
                        ? await AbortAsync(batch, added, operations, verification, NtmStatusCode.RollbackIncomplete, false).ConfigureAwait(false)
                        : Refused(RefusalReason.JournalUnhealthy, NtmStatusCode.RollbackIncomplete);
                }

                wrote = true;
                var result = writer.Create(new RouteWriteRequest(op.InterfaceLuid, op.Key.Destination, op.Key.NextHop, op.Metric));
                await AppendAsync(JournalRecordKind.AddResult, batch, CancellationToken.None, operationId, op.ExceptionId, op.Key,
                    op.InterfaceLuid, op.Metric, status: result.Status, nativeCode: result.NativeCode).ConfigureAwait(false);
                operations.Add(new RouteOperationResult(op.ExceptionId, PlannedAction.Add, op.Key, result.Status, result.NativeCode));
                if (result.Status != RouteWriteStatus.Ok)
                {
                    // AlreadyExists is a race (T06): the route is somebody else's and stays unowned. AccessDenied is SPEC 4.1: Blocked.
                    return await AbortAsync(batch, added, operations, verification, NtmStatusCode.RouteConflict,
                        result.Status == RouteWriteStatus.AccessDenied).ConfigureAwait(false);
                }

                added.Add(operationId);
            }

            var after = await inventory.CaptureAsync(LiveRoutes, ct).ConfigureAwait(false);
            if (plan.Operations.Any(o => o.Action == PlannedAction.Add && !IsPresentWithAttributes(after, o)))
            {
                // Removed right after the write (T05): latch, never retry. A partial capture proves nothing, so it only rolls back.
                return await AbortAsync(batch, added, operations, verification, NtmStatusCode.RouteConflict, after.Complete)
                    .ConfigureAwait(false);
            }

            List<ProbeTarget> failed = [];
            foreach (var target in plan.VerificationProbes)
            {
                var result = await probes.RunAsync(new ProbeRequest(target, plan.ProbeTimeout, null), ct).ConfigureAwait(false);
                verification.Add(result);
                if (!ProbeEvaluator.MeetsExpectation(target, result))
                {
                    failed.Add(target);
                }
            }

            if (failed.Count > 0)
            {
                // A failing Y probe means Y is affected; an X-only failure is just the hypothesis that enforcement blocks the route.
                var code = failed.Any(t => t.Owner == PrefixOwner.Y) ? NtmStatusCode.RouteConflict : NtmStatusCode.EnforcementSuspected;
                return await AbortAsync(batch, added, operations, verification, code, false).ConfigureAwait(false);
            }

            await AppendAsync(JournalRecordKind.BatchCommitted, batch, ct).ConfigureAwait(false);
            return new ApplyResult(ExecutionOutcome.Applied, NtmStatusCode.Ok, RefusalReason.None, batch.Id, operations, verification);
        }
        catch (JournalUnavailableException)
        {
            return wrote
                ? new ApplyResult(ExecutionOutcome.Degraded, NtmStatusCode.RollbackIncomplete, RefusalReason.None, batch.Id, operations,
                    verification)
                : Refused(RefusalReason.JournalUnhealthy, NtmStatusCode.RollbackIncomplete);
        }
        catch (Exception) when (wrote)
        {
            // Cancellation or a failing port: never leave an unverified route behind, then let the caller see the failure.
            await RollbackBatchAsync(batch, added, operations).ConfigureAwait(false);
            throw;
        }
    }

    private static bool IsPresentWithAttributes(NetworkSnapshot live, PlannedRouteOp op) => live.Routes.Any(r =>
        r.Destination == op.Key.Destination && r.NextHop.Equals(op.Key.NextHop) && r.InterfaceLuid == op.InterfaceLuid && r.Metric == op.Metric);

    // Compensates the batch (reverse order), then latches when asked (Blocked, no retry). An incomplete rollback outranks the rest.
    private async Task<ApplyResult> AbortAsync(Batch batch, List<Guid> added, List<RouteOperationResult> operations,
        List<ProbeResult> verification, NtmStatusCode code, bool latch)
    {
        var complete = await RollbackBatchAsync(batch, added, operations).ConfigureAwait(false);
        if (latch && _ledger.Latch is null)
        {
            await AppendAsync(JournalRecordKind.ConflictLatched, batch, CancellationToken.None, latch: NtmStatusCode.RouteConflict)
                .ConfigureAwait(false);
        }

        return complete
            ? new ApplyResult(latch ? ExecutionOutcome.Blocked : ExecutionOutcome.RolledBack, code, RefusalReason.None, batch.Id, operations, verification)
            : new ApplyResult(ExecutionOutcome.Degraded, NtmStatusCode.RollbackIncomplete, RefusalReason.None, batch.Id, operations,
                verification);
    }

    // The batch's successful Adds, newest first. Removes are never compensated: re-adding a route would be a new change.
    private async Task<bool> RollbackBatchAsync(Batch batch, List<Guid> added, List<RouteOperationResult> operations)
    {
        List<OwnedRoute> routes =
            [.. Enumerable.Reverse(added).Select(id => _ledger.Owned.FirstOrDefault(o => o.OperationId == id)).OfType<OwnedRoute>()];
        var complete = await RemoveOwnedAsync(routes, batch, operations, [], CancellationToken.None).ConfigureAwait(false);
        await AppendAsync(JournalRecordKind.BatchRolledBack, batch, CancellationToken.None).ConfigureAwait(false);
        return complete;
    }

    // Per route (given order): Present is deleted; absent is released; ReplacedOrModified (or anything unsafe to delete) is skipped
    // and makes the result incomplete. Returns false when anything was skipped or a delete failed.
    private async Task<bool> RemoveOwnedAsync(List<OwnedRoute> routes, Batch? batch, List<RouteOperationResult> operations,
        List<RouteKey> skipped, CancellationToken ct)
    {
        if (routes.Count == 0)
        {
            return true;
        }

        var live = await inventory.CaptureAsync(LiveRoutes, ct).ConfigureAwait(false);
        var complete = true;
        foreach (var (route, status) in ClassifyOwned(routes, live, _bootUtc))
        {
            switch (status)
            {
                case OwnedRouteStatus.Present when IsWritable(route.Key):
                    var result = await DeleteOwnedAsync(route, batch ?? BatchOf(route), live, operations, ct).ConfigureAwait(false);
                    complete &= result is RouteWriteStatus.Ok or RouteWriteStatus.NotFound;
                    break;
                case OwnedRouteStatus.RemovedExternal:
                    await ReleaseAsync(route, ReleaseReason.RemovedExternal, ct).ConfigureAwait(false);
                    break;
                case OwnedRouteStatus.RemovedWithInterface:
                    await ReleaseAsync(route, ReleaseReason.RemovedWithInterface, ct).ConfigureAwait(false);
                    break;
                case OwnedRouteStatus.GoneAfterReboot:
                    await ReleaseAsync(route, ReleaseReason.GoneAfterReboot, ct).ConfigureAwait(false);
                    break;
                default:
                    skipped.Add(route.Key);
                    complete = false;
                    break;
            }
        }

        return complete;
    }

    // The intent and result reuse the route's OperationId, so the ledger pairs them and drops the ownership. The LUID is re-resolved
    // from the interface GUID (LUIDs are not stable across reboots).
    private async Task<RouteWriteStatus> DeleteOwnedAsync(OwnedRoute route, Batch batch, NetworkSnapshot live,
        List<RouteOperationResult> operations, CancellationToken ct)
    {
        var luid = live.InterfaceById(route.Key.InterfaceId)?.Luid ?? route.InterfaceLuidAtApply;
        await AppendAsync(JournalRecordKind.DeleteIntent, batch, ct, route.OperationId, route.ExceptionId, route.Key, luid, route.Metric)
            .ConfigureAwait(false);
        var result = writer.Delete(new RouteWriteRequest(luid, route.Key.Destination, route.Key.NextHop, route.Metric));
        await AppendAsync(JournalRecordKind.DeleteResult, batch, CancellationToken.None, route.OperationId, route.ExceptionId, route.Key,
            luid, route.Metric, status: result.Status, nativeCode: result.NativeCode).ConfigureAwait(false);
        operations.Add(new RouteOperationResult(route.ExceptionId, PlannedAction.Remove, route.Key, result.Status, result.NativeCode));
        return result.Status;
    }

    private async Task ReleaseAsync(OwnedRoute route, ReleaseReason reason, CancellationToken ct) =>
        await AppendAsync(JournalRecordKind.OwnershipReleased, BatchOf(route), ct,
            route.OperationId, route.ExceptionId, route.Key, route.InterfaceLuidAtApply, route.Metric, release: reason).ConfigureAwait(false);

    private async Task<RecoveryResult> RecoverCoreAsync(NetworkSnapshot live, CancellationToken ct)
    {
        var ambiguous = false;
        foreach (var intent in _ledger.PendingIntents)
        {
            if (intent.Destination is not { } destination || intent.NextHop is null)
            {
                ambiguous = true;
                continue;
            }

            var key = new RouteKey(intent.InterfaceId, destination, intent.NextHop);
            if (IsPresent(live, key))
            {
                // A pending Add whose route exists cannot be proven ours (never deleted); a pending Delete leaves it owned.
                ambiguous |= intent.Kind == JournalRecordKind.AddIntent;
            }
            else if (live.Complete)
            {
                await AppendAsync(JournalRecordKind.OwnershipReleased,
                    new Batch(intent.BatchId, intent.PolicyId, intent.PolicyRevision, intent.NetworkGeneration), ct, intent.OperationId,
                    intent.ExceptionId, key, intent.InterfaceLuid, intent.Metric, release: ReleaseReason.AbandonedIntent)
                    .ConfigureAwait(false);
            }
            else
            {
                ambiguous = true;
            }
        }

        var findings = ClassifyOwned(_ledger.Owned, live, _bootUtc);
        OwnedRoute? external = null;
        foreach (var (route, status) in findings)
        {
            switch (status)
            {
                case OwnedRouteStatus.GoneAfterReboot:
                    await ReleaseAsync(route, ReleaseReason.GoneAfterReboot, ct).ConfigureAwait(false);
                    break;
                case OwnedRouteStatus.RemovedWithInterface:
                    await ReleaseAsync(route, ReleaseReason.RemovedWithInterface, ct).ConfigureAwait(false);
                    break;
                case OwnedRouteStatus.RemovedExternal:
                    external ??= route;
                    break;
                case OwnedRouteStatus.ReplacedOrModified:
                    ambiguous = true;
                    break;
            }
        }

        if (external is not null && _ledger.Latch is null)
        {
            await AppendAsync(JournalRecordKind.ConflictLatched, new Batch(Guid.Empty, external.PolicyId, external.PolicyRevision, 0), ct,
                latch: NtmStatusCode.RouteConflict).ConfigureAwait(false);
        }

        var uncommitted = _ledger.Owned.Any(o => !o.BatchCommitted);
        if (ambiguous)
        {
            return new RecoveryResult(ExecutionOutcome.Degraded, NtmStatusCode.RollbackIncomplete, _ledger, findings, uncommitted);
        }

        if (_ledger.Latch is { } latch)
        {
            return new RecoveryResult(ExecutionOutcome.Blocked, latch.Code, _ledger, findings, uncommitted);
        }

        return new RecoveryResult(_ledger.Owned.Count > 0 ? ExecutionOutcome.Applied : ExecutionOutcome.NothingToDo, NtmStatusCode.Ok,
            _ledger, findings, uncommitted);
    }

    // The ledger is loaded once, lazily, so a Seq is never reused even when RecoverAsync was not called first.
    private async Task LoadAsync(CancellationToken ct)
    {
        if (!_loaded)
        {
            await ReloadAsync(ct).ConfigureAwait(false);
        }
    }

    [SuppressMessage("Design", "CA1031:Do not catch general exception types",
        Justification = "A journal that cannot be read is Unavailable: the executor degrades instead of propagating the adapter's failure.")]
    private async Task ReloadAsync(CancellationToken ct)
    {
        JournalReadResult read;
        try
        {
            read = await journal.ReadAllAsync(ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            read = new JournalReadResult([], JournalIssue.Unavailable);
        }

        _records.Clear();
        _records.AddRange(read.Records);
        _issue = read.Issue;
        _ledger = OwnershipLedger.Replay(read);
        _loaded = true;
    }

    // Seq comes from the ledger. The record is durable before this returns, so callers write only afterwards. A failed append whose
    // outcome is unknown makes the ledger unhealthy for good (until RecoverAsync re-reads the journal): no further record, hence no
    // further write. A refusable record (the journal's size cap refuses BatchStarted and AddIntent; no write follows a refusal) that a
    // re-read proves the journal did not take returns false and leaves the ledger healthy: a full journal must never block the
    // rollback of owned routes.
    [SuppressMessage("Design", "CA1031:Do not catch general exception types",
        Justification = "Any journal failure means the write must not happen; the executor degrades instead of propagating it.")]
    private async Task<bool> AppendAsync(JournalRecordKind kind, Batch batch, CancellationToken ct, Guid operationId = default,
        string? exceptionId = null, RouteKey? key = null, ulong luid = 0, uint metric = 0, PriorRouteState? prior = null,
        RouteWriteStatus? status = null, int nativeCode = 0, ReleaseReason? release = null, NtmStatusCode? latch = null,
        bool refusable = false)
    {
        if (!_ledger.Healthy)
        {
            throw new JournalUnavailableException(null);
        }

        var record = new JournalRecord(_ledger.LastSeq + 1, kind, time.GetUtcNow(), batch.Id, operationId, batch.PolicyId,
            batch.PolicyRevision, batch.NetworkGeneration, exceptionId, key?.InterfaceId ?? Guid.Empty, luid, key?.Destination,
            key?.NextHop, metric, prior, status, nativeCode, release, latch);
        try
        {
            await journal.AppendAsync(record, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            if (refusable && await IsJournalUnchangedAsync(record.Seq - 1).ConfigureAwait(false))
            {
                return false;
            }

            _ledger = _ledger with { Healthy = false };
            throw new JournalUnavailableException(ex);
        }

        _records.Add(record);
        _ledger = OwnershipLedger.Replay(new JournalReadResult(_records, _issue));
        return true;
    }

    // True only when the journal reads back healthy and still ends at the record the failed append would have followed. A read that
    // fails or a record that landed leaves the outcome unknown (false).
    private async Task<bool> IsJournalUnchangedAsync(long lastSeq)
    {
        await ReloadAsync(CancellationToken.None).ConfigureAwait(false);
        return _ledger.Healthy && _ledger.LastSeq == lastSeq;
    }

    private static Batch BatchOf(OwnedRoute route) => new(route.BatchId, route.PolicyId, route.PolicyRevision, 0);

    private sealed record Batch(Guid Id, string? PolicyId, long PolicyRevision, long NetworkGeneration);

    private sealed class JournalUnavailableException(Exception? inner) : Exception("The route journal is unavailable.", inner);
}
