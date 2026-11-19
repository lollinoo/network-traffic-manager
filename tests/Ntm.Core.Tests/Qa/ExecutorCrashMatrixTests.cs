using System.Net;
using Ntm.Core.Codes;
using Ntm.Core.Execution;
using Ntm.Core.Inventory;
using Ntm.Core.Net;
using Ntm.Core.Policy;
using Ntm.Core.Ports;
using Ntm.Core.Probes;
using Ntm.Core.Routing;
using Ntm.Core.Tests.Execution;
using Ntm.Core.Tests.TestKit;

namespace Ntm.Core.Tests.Qa;

// QA matrix for ApprovedRouteExecutor (SPEC 7.4, T04-T10, T19, T22): crash points, recovery outcomes, external removal, third-party
// recreation, kill switch order, access denied, verification failure, and "never a default route, never a blind delete".
public class ExecutorCrashMatrixTests
{
    private const string ThirdDestination = "10.98.0.0/16";
    private static readonly Cidr First = Cidr.Parse(ExecutorRig.FirstDestination);
    private static readonly Cidr Second = Cidr.Parse(ExecutorRig.SecondDestination);
    private static readonly RouteKey FirstKey = ExecutorRig.Key(ExecutorRig.FirstDestination);
    private static readonly RouteKey SecondKey = ExecutorRig.Key(ExecutorRig.SecondDestination);
    private static readonly ulong Luid = ExecutorRig.EthernetLuid;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static ValidatedPolicy PolicyOf(ExecutorRig rig, params (string Id, string Destination)[] routes) =>
        PolicyFactory.Active(rig.Now, routeExceptions: [.. routes.Select(r => rig.Exception(r.Id, r.Destination))]);

    private static Task<RecoveryResult> RecoverAsync(ExecutorRig rig, ApprovedRouteExecutor executor, NetworkSnapshot? live = null) =>
        executor.RecoverAsync(live ?? rig.Table.Snapshot(), ExecutorRig.BootUtc, Ct);

    // A pending Add (journaled intent, optionally its result) as an earlier service run could have left it.
    private static Guid SeedAdd(ExecutorRig rig, Guid batch, string exceptionId, RouteKey key, DateTimeOffset utc, bool result)
    {
        var op = Guid.NewGuid();
        rig.Journal.Seed(JournalRecordKind.AddIntent, utc, batch, op, key, Luid, exceptionId: exceptionId);
        if (result)
        {
            rig.Journal.Seed(JournalRecordKind.AddResult, utc, batch, op, key, Luid, status: RouteWriteStatus.Ok, exceptionId: exceptionId);
        }

        return op;
    }

    // What a crash leaves behind: the executor's compensation records (written after the "crash point") never reached the disk.
    private static void DropRollbackRecords(ExecutorRig rig) =>
        rig.Journal.Records.RemoveAll(r => r.Kind == JournalRecordKind.BatchRolledBack);

    // ---- T10: crash after the journal intent, before CreateIpForwardEntry2 ----

    [Fact]
    public async Task WriterDiesAfterIntent_RouteNeverCreated_RestartReleasesTheIntent_NoOwnership()
    {
        using var rig = new ExecutorRig();
        rig.Table.CreateScript = _ => throw new InvalidOperationException("process died inside the writer");

        await Assert.ThrowsAsync<InvalidOperationException>(() => rig.ApplyAsync());
        DropRollbackRecords(rig);
        Assert.Equal([JournalRecordKind.BatchStarted, JournalRecordKind.AddIntent], rig.Journal.Records.Select(r => r.Kind));
        var restarted = rig.NewExecutor();

        var result = await RecoverAsync(rig, restarted);

        Assert.Equal(ExecutionOutcome.NothingToDo, result.Outcome);
        Assert.Equal(NtmStatusCode.Ok, result.Code);
        Assert.Empty(result.Ledger.Owned);
        Assert.Empty(result.Ledger.PendingIntents);
        Assert.Null(result.Ledger.Latch);
        var released = Assert.Single(rig.Journal.Records, r => r.Kind == JournalRecordKind.OwnershipReleased);
        Assert.Equal(ReleaseReason.AbandonedIntent, released.Release);
        Assert.Empty(rig.Table.Deletes);
        rig.Journal.AssertSeqContiguous();
    }

    // ---- T10: crash after the create, before the journal confirmation ----

    [Fact]
    public async Task WriterDiesAfterCreate_RestartDegraded_NeverBlindDeletes_ReapplyIsStale()
    {
        using var rig = new ExecutorRig();
        var plan = rig.Authorize();
        rig.Table.CreateScript = _ =>
        {
            rig.Table.AddAgentRoute(FirstKey, Luid);
            throw new InvalidOperationException("process died right after the OS accepted the route");
        };

        await Assert.ThrowsAsync<InvalidOperationException>(() => rig.Executor.ApplyAsync(plan, Ct));
        DropRollbackRecords(rig);
        var restarted = rig.NewExecutor();

        var recovery = await RecoverAsync(rig, restarted);

        Assert.Equal(ExecutionOutcome.Degraded, recovery.Outcome);
        Assert.Equal(NtmStatusCode.RollbackIncomplete, recovery.Code);
        Assert.Empty(recovery.Ledger.Owned);
        Assert.Equal(JournalRecordKind.AddIntent, Assert.Single(recovery.Ledger.PendingIntents).Kind);
        Assert.True(rig.Table.Has(FirstKey));
        Assert.Empty(rig.Table.Deletes);

        var killSwitch = await restarted.RollbackOwnedAsync(null, Ct);
        Assert.Equal(RollbackOutcome.NothingOwned, killSwitch.Outcome);
        Assert.Empty(rig.Table.Deletes);

        var reapply = await restarted.ApplyAsync(plan, Ct);
        Assert.Equal(RefusalReason.StalePlan, reapply.Refusal);
        Assert.Empty(rig.Table.Deletes);
        Assert.Empty(rig.Table.Creates);
        rig.Table.AssertInvariants();
    }

    [Fact]
    public async Task AddResultNeverJournaled_RestartDegraded_RouteKept_NotOwned()
    {
        using var rig = new ExecutorRig();
        rig.Journal.FailAppendWhen = r => r.Kind == JournalRecordKind.AddResult;
        Assert.Equal(ExecutionOutcome.Degraded, (await rig.ApplyAsync()).Outcome);
        rig.Journal.FailAppendWhen = null;
        var restarted = rig.NewExecutor();

        var recovery = await RecoverAsync(rig, restarted);

        Assert.Equal(ExecutionOutcome.Degraded, recovery.Outcome);
        Assert.True(recovery.Ledger.Healthy);
        Assert.Empty(recovery.Ledger.Owned);
        Assert.True(rig.Table.Has(FirstKey));
        Assert.Empty(rig.Table.Deletes);
        Assert.Equal(RollbackOutcome.NothingOwned, (await restarted.RollbackOwnedAsync(null, Ct)).Outcome);
        Assert.Empty(rig.Table.Deletes);
    }

    // ---- T10: crash in the middle of a multi-route batch ----

    [Fact]
    public async Task CrashBetweenTwoAdds_SecondRouteAbsent_IntentReleased_FirstStaysOwnedAndUncommitted()
    {
        using var rig = new ExecutorRig();
        var batch = Guid.NewGuid();
        rig.Journal.Seed(JournalRecordKind.BatchStarted, rig.Now, batch);
        SeedAdd(rig, batch, PolicyFactory.RouteExceptionId, FirstKey, rig.Now, result: true);
        var secondOp = SeedAdd(rig, batch, "route-2", SecondKey, rig.Now, result: false);
        rig.Table.AddAgentRoute(FirstKey, Luid);

        var result = await RecoverAsync(rig, rig.Executor);

        Assert.Equal(ExecutionOutcome.Applied, result.Outcome);
        Assert.True(result.UncommittedBatchPresent);
        Assert.Equal(PolicyFactory.RouteExceptionId, Assert.Single(result.Ledger.Owned).ExceptionId);
        Assert.Empty(result.Ledger.PendingIntents);
        var released = Assert.Single(rig.Journal.Appended);
        Assert.Equal((JournalRecordKind.OwnershipReleased, ReleaseReason.AbandonedIntent, secondOp),
            (released.Kind, released.Release, released.OperationId));
        Assert.Empty(rig.Table.Calls);
    }

    [Fact]
    public async Task CrashBetweenTwoAdds_SecondRoutePresent_Degraded_KillSwitchDeletesOnlyTheConfirmedRoute()
    {
        using var rig = new ExecutorRig();
        var batch = Guid.NewGuid();
        rig.Journal.Seed(JournalRecordKind.BatchStarted, rig.Now, batch);
        SeedAdd(rig, batch, PolicyFactory.RouteExceptionId, FirstKey, rig.Now, result: true);
        SeedAdd(rig, batch, "route-2", SecondKey, rig.Now, result: false);
        rig.Table.AddAgentRoute(FirstKey, Luid);
        rig.Table.AddAgentRoute(SecondKey, Luid);

        var recovery = await RecoverAsync(rig, rig.Executor);

        Assert.Equal(ExecutionOutcome.Degraded, recovery.Outcome);
        Assert.Single(recovery.Ledger.Owned);
        Assert.Single(recovery.Ledger.PendingIntents);
        Assert.Empty(rig.Table.Calls);

        await rig.Executor.RollbackOwnedAsync(null, Ct);

        Assert.Equal(First, Assert.Single(rig.Table.Deletes).Destination);
        Assert.False(rig.Table.Has(FirstKey));
        Assert.True(rig.Table.Has(SecondKey));
    }

    // ---- T10: crash during rollback ----

    [Fact]
    public async Task CrashDuringKillSwitch_OneRouteAlreadyDeleted_OtherHasPendingDelete_RestartFinishesTheJob()
    {
        using var rig = new ExecutorRig();
        var batch = Guid.NewGuid();
        rig.Journal.Seed(JournalRecordKind.BatchStarted, rig.Now, batch);
        var firstOp = SeedAdd(rig, batch, PolicyFactory.RouteExceptionId, FirstKey, rig.Now, result: true);
        var secondOp = SeedAdd(rig, batch, "route-2", SecondKey, rig.Now, result: true);
        rig.Journal.Seed(JournalRecordKind.BatchCommitted, rig.Now, batch);
        var rollbackBatch = Guid.NewGuid();
        rig.Journal.Seed(JournalRecordKind.DeleteIntent, rig.Now, rollbackBatch, secondOp, SecondKey, Luid, exceptionId: "route-2");
        rig.Journal.Seed(JournalRecordKind.DeleteResult, rig.Now, rollbackBatch, secondOp, SecondKey, Luid, status: RouteWriteStatus.Ok,
            exceptionId: "route-2");
        rig.Journal.Seed(JournalRecordKind.DeleteIntent, rig.Now, rollbackBatch, firstOp, FirstKey, Luid);
        rig.Table.AddAgentRoute(FirstKey, Luid);

        var recovery = await RecoverAsync(rig, rig.Executor);

        Assert.Equal(ExecutionOutcome.Applied, recovery.Outcome);
        Assert.Equal(firstOp, Assert.Single(recovery.Ledger.Owned).OperationId);
        Assert.Empty(rig.Table.Calls);

        var result = await rig.Executor.RollbackOwnedAsync(null, Ct);

        Assert.Equal(RollbackOutcome.Completed, result.Outcome);
        Assert.Equal(First, Assert.Single(rig.Table.Deletes).Destination);
        Assert.Empty(rig.Executor.Ledger.Owned);
        Assert.Empty(rig.Executor.Ledger.PendingIntents);
        Assert.True(rig.Executor.Ledger.Healthy);
        rig.Table.AssertInvariants();
    }

    [Fact]
    public async Task WriterDiesDuringKillSwitch_RestartKeepsOwnership_ThenCompletes()
    {
        using var rig = new ExecutorRig();
        Assert.Equal(ExecutionOutcome.Applied, (await rig.ApplyAsync(rig.Policy(2))).Outcome);
        rig.Table.DeleteScript = r => r.Destination == First ? throw new InvalidOperationException("process died") : null;

        await Assert.ThrowsAsync<InvalidOperationException>(() => rig.Executor.RollbackOwnedAsync(null, Ct));

        Assert.False(rig.Table.Has(SecondKey));
        Assert.True(rig.Table.Has(FirstKey));
        rig.Table.DeleteScript = null;
        var restarted = rig.NewExecutor();
        var recovery = await RecoverAsync(rig, restarted);
        Assert.Equal(ExecutionOutcome.Applied, recovery.Outcome);
        Assert.Equal(PolicyFactory.RouteExceptionId, Assert.Single(recovery.Ledger.Owned).ExceptionId);

        var result = await restarted.RollbackOwnedAsync(null, Ct);

        Assert.Equal(RollbackOutcome.Completed, result.Outcome);
        Assert.False(rig.Table.Has(FirstKey));
        Assert.Empty(restarted.Ledger.Owned);
        rig.Table.AssertInvariants();
    }

    [Fact]
    public async Task DeleteResultNeverJournaled_RouteGone_RestartReleasesQuietly_NoLatch()
    {
        using var rig = new ExecutorRig();
        await rig.ApplyAsync();
        rig.Journal.FailAppendWhen = r => r.Kind == JournalRecordKind.DeleteResult;

        var killSwitch = await rig.Executor.RollbackOwnedAsync(null, Ct);

        Assert.Equal(RollbackOutcome.Incomplete, killSwitch.Outcome);
        Assert.False(rig.Executor.Ledger.Healthy);
        Assert.False(rig.Table.Has(FirstKey));
        rig.Journal.FailAppendWhen = null;
        var restarted = rig.NewExecutor();

        var recovery = await RecoverAsync(rig, restarted);

        Assert.Equal(ExecutionOutcome.NothingToDo, recovery.Outcome);
        Assert.Null(recovery.Ledger.Latch);
        Assert.Empty(recovery.Ledger.Owned);
        Assert.Empty(recovery.Ledger.PendingIntents);
        Assert.Single(rig.Table.Deletes);
    }

    // ---- T22: ambiguous journal, never a delete in the dark ----

    [Fact]
    public async Task PendingAddIntent_PartialCapture_AbsenceProvesNothing_DegradedNothingReleased()
    {
        using var rig = new ExecutorRig();
        var batch = Guid.NewGuid();
        rig.Journal.Seed(JournalRecordKind.BatchStarted, rig.Now, batch);
        SeedAdd(rig, batch, PolicyFactory.RouteExceptionId, FirstKey, rig.Now, result: false);
        rig.Table.CaptureComplete = false;

        var result = await RecoverAsync(rig, rig.Executor);

        Assert.Equal(ExecutionOutcome.Degraded, result.Outcome);
        Assert.Single(result.Ledger.PendingIntents);
        Assert.Empty(rig.Journal.Appended);
        Assert.Empty(rig.Table.Calls);
    }

    [Fact]
    public async Task PendingIntentWithoutRouteKey_HostileJournal_Degraded_NothingWritten()
    {
        using var rig = new ExecutorRig();
        var batch = Guid.NewGuid();
        rig.Journal.Seed(JournalRecordKind.BatchStarted, rig.Now, batch);
        rig.Journal.Seed(JournalRecordKind.AddIntent, rig.Now, batch, Guid.NewGuid());

        var result = await RecoverAsync(rig, rig.Executor);

        Assert.Equal(ExecutionOutcome.Degraded, result.Outcome);
        Assert.Empty(rig.Journal.Appended);
        Assert.Empty(rig.Table.Calls);
    }

    [Theory]
    [InlineData(0L, ExecutionOutcome.Blocked)]
    [InlineData(-1L, ExecutionOutcome.NothingToDo)]
    public async Task OwnedRouteMissing_BootBoundary_AppliedAtBootIsSameBoot_OneTickEarlierIsReboot(long ticksFromBoot, ExecutionOutcome expected)
    {
        using var rig = new ExecutorRig();
        var utc = ExecutorRig.BootUtc.AddTicks(ticksFromBoot);
        var batch = Guid.NewGuid();
        rig.Journal.Seed(JournalRecordKind.BatchStarted, utc, batch);
        SeedAdd(rig, batch, PolicyFactory.RouteExceptionId, FirstKey, utc, result: true);
        rig.Journal.Seed(JournalRecordKind.BatchCommitted, utc, batch);

        var result = await RecoverAsync(rig, rig.Executor);

        Assert.Equal(expected, result.Outcome);
        Assert.Empty(rig.Table.Calls);
    }

    // ---- T05: Ivanti removes the route ----

    [Fact]
    public async Task ExternalRemoval_InSession_LatchBlocked_ZeroReAdd_ThroughTwoRestarts()
    {
        using var rig = new ExecutorRig();
        var plan = rig.Authorize();
        Assert.Equal(ExecutionOutcome.Applied, (await rig.Executor.ApplyAsync(plan, Ct)).Outcome);
        rig.Table.Remove(FirstKey);

        var findings = rig.Executor.Reconcile(rig.Table.Snapshot(), ExecutorRig.BootUtc);
        await rig.Executor.RecordGoneAsync(findings, Ct);
        await rig.Executor.LatchConflictAsync(NtmStatusCode.RouteConflict, PolicyFactory.DefaultPolicyId, 1, Ct);

        Assert.Equal(OwnedRouteStatus.RemovedExternal, Assert.Single(findings).Status);
        Assert.Single(rig.Executor.Ledger.Owned);
        var again = await rig.Executor.ApplyAsync(plan, Ct);
        Assert.Equal(RefusalReason.ConflictLatched, again.Refusal);

        var firstRestart = rig.NewExecutor();
        Assert.Equal(ExecutionOutcome.Blocked, (await RecoverAsync(rig, firstRestart)).Outcome);
        Assert.Equal(RefusalReason.ConflictLatched, (await firstRestart.ApplyAsync(plan, Ct)).Refusal);
        var secondRestart = rig.NewExecutor();
        Assert.Equal(ExecutionOutcome.Blocked, (await RecoverAsync(rig, secondRestart)).Outcome);
        Assert.Equal(RefusalReason.ConflictLatched, (await secondRestart.ApplyAsync(plan, Ct)).Refusal);

        Assert.Single(rig.Table.Creates);
        Assert.Empty(rig.Table.Deletes);
        Assert.Single(rig.Journal.Records, r => r.Kind == JournalRecordKind.ConflictLatched);
        rig.Table.AssertInvariants();
    }

    [Fact]
    public async Task TwoRoutes_OneVanishesRightAfterCreate_OnlyThePresentOneIsDeleted_Blocked()
    {
        using var rig = new ExecutorRig();
        rig.Table.VanishAfterCreate.Add(First);

        var result = await rig.ApplyAsync(rig.Policy(2));

        Assert.Equal(ExecutionOutcome.Blocked, result.Outcome);
        Assert.Equal(Second, Assert.Single(rig.Table.Deletes).Destination);
        Assert.Empty(rig.Executor.Ledger.Owned);
        Assert.Equal(NtmStatusCode.RouteConflict, rig.Executor.Ledger.Latch?.Code);
        Assert.Empty(rig.Probes.Requests);
        Assert.Equal(2, rig.Table.Creates.Count());
        rig.Table.AssertInvariants();
    }

    [Fact]
    public async Task RouteVanishesButCaptureIsPartial_NoLatch_Degraded_NothingDeletedNothingReleased()
    {
        using var rig = new ExecutorRig();
        rig.Table.VanishAfterCreate.Add(First);
        rig.Table.CreateScript = _ =>
        {
            rig.Table.CaptureComplete = false;
            return null;
        };

        var result = await rig.ApplyAsync();

        Assert.Equal(ExecutionOutcome.Degraded, result.Outcome);
        Assert.Equal(NtmStatusCode.RollbackIncomplete, result.Code);
        Assert.Null(rig.Executor.Ledger.Latch);
        Assert.Single(rig.Executor.Ledger.Owned);
        Assert.Empty(rig.Table.Deletes);
        Assert.DoesNotContain(JournalRecordKind.OwnershipReleased, rig.Journal.Appended.Select(r => r.Kind));
    }

    // ---- T06/T22: a third party owns the same key ----

    [Theory]
    [InlineData(0, OwnedRouteStatus.Present)]
    [InlineData(5, OwnedRouteStatus.Present)]
    [InlineData(6, OwnedRouteStatus.ReplacedOrModified)]
    [InlineData(600, OwnedRouteStatus.ReplacedOrModified)]
    public async Task RouteRecreatedBySomeoneElse_AgeToleranceBoundary(int secondsAfterApply, OwnedRouteStatus expected)
    {
        using var rig = new ExecutorRig();
        await rig.ApplyAsync();
        Assert.Equal(5, OwnedRouteReconciler.AgeTolerance.TotalSeconds);
        rig.Time.Advance(TimeSpan.FromSeconds(secondsAfterApply));
        rig.Table.Replace(FirstKey);

        var finding = Assert.Single(rig.Executor.Reconcile(rig.Table.Snapshot(), ExecutorRig.BootUtc));

        Assert.Equal(expected, finding.Status);
    }

    [Fact]
    public async Task RouteRecreatedWithOtherMetric_NotOurs_KillSwitchNeverDeletes()
    {
        using var rig = new ExecutorRig();
        await rig.ApplyAsync();
        rig.Table.Replace(FirstKey, 25);

        var finding = Assert.Single(rig.Executor.Reconcile(rig.Table.Snapshot(), ExecutorRig.BootUtc));
        var result = await rig.Executor.RollbackOwnedAsync(null, Ct);

        Assert.Equal(OwnedRouteStatus.ReplacedOrModified, finding.Status);
        Assert.Equal(RollbackOutcome.Incomplete, result.Outcome);
        Assert.Equal([FirstKey], result.SkippedAmbiguous);
        Assert.Empty(rig.Table.Deletes);
        Assert.True(rig.Table.Has(FirstKey));
    }

    [Fact]
    public async Task ThirdPartyRecreatesRouteWhileProbesRun_BatchRollbackSkipsIt_Degraded_NeverDeleted()
    {
        using var rig = new ExecutorRig();
        rig.Probes.Script("probe-y", ProbeOutcome.TcpTimeout);
        rig.Probes.Gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var apply = rig.Executor.ApplyAsync(rig.Authorize(), Ct);
        await rig.Probes.Entered.Task.WaitAsync(Ct);
        rig.Time.Advance(TimeSpan.FromSeconds(10));
        rig.Table.Replace(FirstKey);
        rig.Probes.Gate.SetResult();

        var result = await apply;

        Assert.Equal(ExecutionOutcome.Degraded, result.Outcome);
        Assert.Equal(NtmStatusCode.RollbackIncomplete, result.Code);
        Assert.Empty(rig.Table.Deletes);
        Assert.True(rig.Table.Has(FirstKey));
        Assert.Single(rig.Executor.Ledger.Owned);
        Assert.Null(rig.Executor.Ledger.Latch);
        Assert.DoesNotContain(JournalRecordKind.OwnershipReleased, rig.Journal.Appended.Select(r => r.Kind));
    }

    [Fact]
    public async Task ForeignRouteSameDestinationOtherNextHop_IsNotOurs_KillSwitchLeavesIt()
    {
        using var rig = new ExecutorRig();
        await rig.ApplyAsync();
        rig.Table.AddForeignRoute(ExecutorRig.FirstDestination, "203.0.113.9", Luid);

        var result = await rig.Executor.RollbackOwnedAsync(null, Ct);

        Assert.Equal(RollbackOutcome.Completed, result.Outcome);
        Assert.Equal(IPAddress.Parse("203.0.113.1"), Assert.Single(rig.Table.Deletes).NextHop);
        Assert.True(rig.Table.Has(ExecutorRig.Key(ExecutorRig.FirstDestination, "203.0.113.9")));
        rig.Table.AssertInvariants();
    }

    // ---- T19: kill switch ----

    [Fact]
    public async Task KillSwitch_RoutesFromThreeBatches_RemovedNewestAppliedFirst()
    {
        using var rig = new ExecutorRig();
        Assert.Equal(ExecutionOutcome.Applied,
            (await rig.ApplyAsync(PolicyOf(rig, (PolicyFactory.RouteExceptionId, ExecutorRig.FirstDestination)))).Outcome);
        rig.Time.Advance(TimeSpan.FromSeconds(10));
        Assert.Equal(ExecutionOutcome.Applied, (await rig.ApplyAsync(PolicyOf(rig, (PolicyFactory.RouteExceptionId, ExecutorRig.FirstDestination),
            ("route-2", ExecutorRig.SecondDestination)))).Outcome);
        rig.Time.Advance(TimeSpan.FromSeconds(10));
        Assert.Equal(ExecutionOutcome.Applied, (await rig.ApplyAsync(PolicyOf(rig, (PolicyFactory.RouteExceptionId, ExecutorRig.FirstDestination),
            ("route-2", ExecutorRig.SecondDestination), ("route-3", ThirdDestination)))).Outcome);
        Assert.Equal(3, rig.Executor.Ledger.Owned.Count);

        var result = await rig.Executor.RollbackOwnedAsync(null, Ct);

        Assert.Equal(RollbackOutcome.Completed, result.Outcome);
        Assert.Equal([Cidr.Parse(ThirdDestination), Second, First], rig.Table.Deletes.Select(d => d.Destination));
        Assert.Empty(rig.Executor.Ledger.Owned);
        rig.Table.AssertInvariants();
    }

    [Fact]
    public async Task KillSwitch_DeleteAccessDenied_ContinuesWithTheOthers_IncompleteThenRetryCompletes()
    {
        using var rig = new ExecutorRig();
        await rig.ApplyAsync(rig.Policy(2));
        rig.Table.DeleteScript = r => r.Destination == Second ? RouteWriteStatus.AccessDenied : null;

        var result = await rig.Executor.RollbackOwnedAsync(null, Ct);

        Assert.Equal(RollbackOutcome.Incomplete, result.Outcome);
        Assert.Equal(NtmStatusCode.RollbackIncomplete, result.Code);
        Assert.Equal([(Second, RouteWriteStatus.AccessDenied), (First, RouteWriteStatus.Ok)],
            result.Operations.Select(o => (o.Key.Destination, o.Status)));
        Assert.Equal("route-2", Assert.Single(rig.Executor.Ledger.Owned).ExceptionId);
        Assert.True(rig.Table.Has(SecondKey));
        Assert.False(rig.Table.Has(FirstKey));

        rig.Table.DeleteScript = null;
        var retry = await rig.Executor.RollbackOwnedAsync(null, Ct);

        Assert.Equal(RollbackOutcome.Completed, retry.Outcome);
        Assert.Empty(rig.Executor.Ledger.Owned);
        rig.Table.AssertInvariants();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task KillSwitch_EmptyOrUnknownExceptionFilter_NothingOwned_NoWrites(bool unknownId)
    {
        using var rig = new ExecutorRig();
        await rig.ApplyAsync();
        var writes = rig.Table.Calls.Count;
        var appended = rig.Journal.Appended.Count;

        var result = await rig.Executor.RollbackOwnedAsync(unknownId ? ["no-such-exception"] : [], Ct);

        Assert.Equal(RollbackOutcome.NothingOwned, result.Outcome);
        Assert.Equal(writes, rig.Table.Calls.Count);
        Assert.Equal(appended, rig.Journal.Appended.Count);
        Assert.Single(rig.Executor.Ledger.Owned);
    }

    [Fact]
    public async Task KillSwitch_Twice_SecondIsANoOp()
    {
        using var rig = new ExecutorRig();
        await rig.ApplyAsync(rig.Policy(2));
        Assert.Equal(RollbackOutcome.Completed, (await rig.Executor.RollbackOwnedAsync(null, Ct)).Outcome);
        var writes = rig.Table.Calls.Count;
        var appended = rig.Journal.Appended.Count;

        var second = await rig.Executor.RollbackOwnedAsync(null, Ct);

        Assert.Equal(RollbackOutcome.NothingOwned, second.Outcome);
        Assert.Equal(writes, rig.Table.Calls.Count);
        Assert.Equal(appended, rig.Journal.Appended.Count);
    }

    [Fact]
    public async Task KillSwitch_PartialCapture_AbsentRouteIsNotTrusted_SkippedNothingReleased()
    {
        using var rig = new ExecutorRig();
        await rig.ApplyAsync();
        rig.Table.Remove(FirstKey);
        rig.Table.CaptureComplete = false;
        var appended = rig.Journal.Appended.Count;

        var result = await rig.Executor.RollbackOwnedAsync(null, Ct);

        Assert.Equal(RollbackOutcome.Incomplete, result.Outcome);
        Assert.Equal([FirstKey], result.SkippedAmbiguous);
        Assert.Single(rig.Executor.Ledger.Owned);
        Assert.Equal(appended, rig.Journal.Appended.Count);
        Assert.Empty(rig.Table.Deletes);
    }

    // ---- SPEC 4.1: access denied is Blocked ----

    [Fact]
    public async Task AccessDeniedOnTheOnlyAdd_BlockedNothingCreated_NoRetry_SurvivesRestart()
    {
        using var rig = new ExecutorRig();
        rig.Table.CreateScript = _ => RouteWriteStatus.AccessDenied;
        var plan = rig.Authorize();

        var result = await rig.Executor.ApplyAsync(plan, Ct);

        Assert.Equal(ExecutionOutcome.Blocked, result.Outcome);
        Assert.Equal(NtmStatusCode.RouteConflict, result.Code);
        Assert.Equal(RouteWriteStatus.AccessDenied, Assert.Single(result.Operations).Status);
        Assert.Equal([JournalRecordKind.BatchStarted, JournalRecordKind.AddIntent, JournalRecordKind.AddResult,
            JournalRecordKind.BatchRolledBack, JournalRecordKind.ConflictLatched], rig.AppendedKinds);
        Assert.Empty(rig.Table.Deletes);
        Assert.Empty(rig.Executor.Ledger.Owned);

        var restarted = rig.NewExecutor();
        Assert.Equal(ExecutionOutcome.Blocked, (await RecoverAsync(rig, restarted)).Outcome);
        Assert.Equal(RefusalReason.ConflictLatched, (await restarted.ApplyAsync(plan, Ct)).Refusal);
        Assert.Single(rig.Table.Creates);
    }

    [Fact]
    public async Task AccessDeniedOnReplacementDelete_Blocked_NoNewRoute_OldRouteStaysOwned()
    {
        using var rig = new ExecutorRig();
        await rig.ApplyAsync();
        rig.Table.DeleteScript = _ => RouteWriteStatus.AccessDenied;
        var moved = PolicyFactory.Active(rig.Now, routeExceptions:
            [rig.Exception(PolicyFactory.RouteExceptionId, ExecutorRig.FirstDestination, "203.0.113.2")]);

        var result = await rig.ApplyAsync(moved);

        Assert.Equal(ExecutionOutcome.Blocked, result.Outcome);
        Assert.Equal([(PlannedAction.Remove, RouteWriteStatus.AccessDenied)], result.Operations.Select(o => (o.Action, o.Status)));
        Assert.Single(rig.Table.Creates);
        Assert.Equal(FirstKey, Assert.Single(rig.Executor.Ledger.Owned).Key);
        Assert.True(rig.Table.Has(FirstKey));
        Assert.NotNull(rig.Executor.Ledger.Latch);
    }

    [Theory]
    [InlineData(RouteWriteStatus.AlreadyExists)]
    [InlineData(RouteWriteStatus.InvalidParameter)]
    [InlineData(RouteWriteStatus.Failed)]
    public async Task NonAccessDeniedWriteFailure_RolledBackNotBlocked_NoLatch(RouteWriteStatus status)
    {
        using var rig = new ExecutorRig();
        rig.Table.CreateScript = _ => status;

        var result = await rig.ApplyAsync();

        Assert.Equal(ExecutionOutcome.RolledBack, result.Outcome);
        Assert.Equal(NtmStatusCode.RouteConflict, result.Code);
        Assert.Equal(status, Assert.Single(result.Operations).Status);
        Assert.Null(rig.Executor.Ledger.Latch);
        Assert.Empty(rig.Executor.Ledger.Owned);
        Assert.Empty(rig.Table.Deletes);
    }

    [Fact]
    public async Task AccessDenied_ButLatchRecordCannotBeWritten_Degraded_GateClosed()
    {
        using var rig = new ExecutorRig();
        rig.Table.CreateScript = _ => RouteWriteStatus.AccessDenied;
        rig.Journal.FailAppendWhen = r => r.Kind == JournalRecordKind.ConflictLatched;

        var result = await rig.ApplyAsync();

        Assert.Equal(ExecutionOutcome.Degraded, result.Outcome);
        Assert.Equal(NtmStatusCode.RollbackIncomplete, result.Code);
        Assert.False(rig.Executor.Ledger.Healthy);
        Assert.Null(rig.Executor.Ledger.Latch);
        Assert.Single(rig.Table.Creates);
    }

    // ---- Verification probe failure: only this batch is rolled back ----

    [Fact]
    public async Task ProbeFailsOnSecondBatch_OnlyTheSecondBatchIsRolledBack_FirstBatchStaysOwnedAndCommitted()
    {
        using var rig = new ExecutorRig();
        Assert.Equal(ExecutionOutcome.Applied, (await rig.ApplyAsync()).Outcome);
        rig.Probes.Script("probe-y", ProbeOutcome.TcpTimeout);

        var result = await rig.ApplyAsync(rig.Policy(2));

        Assert.Equal(ExecutionOutcome.RolledBack, result.Outcome);
        Assert.Equal(NtmStatusCode.RouteConflict, result.Code);
        Assert.Equal(Second, Assert.Single(rig.Table.Deletes).Destination);
        Assert.True(rig.Table.Has(FirstKey));
        Assert.False(rig.Table.Has(SecondKey));
        var kept = Assert.Single(rig.Executor.Ledger.Owned);
        Assert.Equal(FirstKey, kept.Key);
        Assert.True(kept.BatchCommitted);
        Assert.Null(rig.Executor.Ledger.Latch);
    }

    [Fact]
    public async Task ProbeFailsAfterReplacement_RemoveIsNotCompensated_NothingReAdded()
    {
        using var rig = new ExecutorRig();
        await rig.ApplyAsync();
        rig.Probes.Script("probe-x", ProbeOutcome.HttpUnexpectedStatus);
        var moved = PolicyFactory.Active(rig.Now, routeExceptions:
            [rig.Exception(PolicyFactory.RouteExceptionId, ExecutorRig.FirstDestination, "203.0.113.2")]);

        var result = await rig.ApplyAsync(moved);

        Assert.Equal(ExecutionOutcome.RolledBack, result.Outcome);
        Assert.Equal(NtmStatusCode.EnforcementSuspected, result.Code);
        Assert.False(rig.Table.Has(FirstKey));
        Assert.False(rig.Table.Has(ExecutorRig.Key(ExecutorRig.FirstDestination, "203.0.113.2")));
        Assert.Empty(rig.Executor.Ledger.Owned);
        Assert.Equal(2, rig.Table.Creates.Count());
        rig.Table.AssertInvariants();
    }

    [Fact]
    public async Task ProbeFails_AndRollbackDeleteFails_Degraded_RouteStaysOwned_NoLatch_KillSwitchCanRetry()
    {
        using var rig = new ExecutorRig();
        rig.Probes.Script("probe-y", ProbeOutcome.TcpTimeout);
        rig.Table.DeleteScript = _ => RouteWriteStatus.Failed;

        var result = await rig.ApplyAsync();

        Assert.Equal(ExecutionOutcome.Degraded, result.Outcome);
        Assert.Equal(NtmStatusCode.RollbackIncomplete, result.Code);
        Assert.Null(rig.Executor.Ledger.Latch);
        Assert.Single(rig.Executor.Ledger.Owned);
        Assert.True(rig.Table.Has(FirstKey));

        rig.Table.DeleteScript = null;
        Assert.Equal(RollbackOutcome.Completed, (await rig.Executor.RollbackOwnedAsync(null, Ct)).Outcome);
        Assert.False(rig.Table.Has(FirstKey));
    }

    [Fact]
    public async Task ProbeFails_ButRolledBackRecordCannotBeWritten_Degraded_RouteAlreadyDeleted()
    {
        using var rig = new ExecutorRig();
        rig.Probes.Script("probe-y", ProbeOutcome.TcpTimeout);
        rig.Journal.FailAppendWhen = r => r.Kind == JournalRecordKind.BatchRolledBack;

        var result = await rig.ApplyAsync();

        Assert.Equal(ExecutionOutcome.Degraded, result.Outcome);
        Assert.False(rig.Executor.Ledger.Healthy);
        Assert.False(rig.Table.Has(FirstKey));
        Assert.Single(rig.Table.Deletes);
    }

    [Fact]
    public async Task ProbeRunnerThrows_RouteRolledBackBeforeTheExceptionEscapes()
    {
        using var rig = new ExecutorRig();
        using var executor = new ApprovedRouteExecutor(rig.Table, rig.Table, rig.Journal, new ThrowingProbeRunner(), rig.Time);

        await Assert.ThrowsAsync<InvalidOperationException>(() => executor.ApplyAsync(rig.Authorize(), Ct));

        Assert.False(rig.Table.Has(FirstKey));
        Assert.Empty(executor.Ledger.Owned);
        Assert.Equal(JournalRecordKind.BatchRolledBack, rig.Journal.Appended[^1].Kind);
        rig.Journal.AssertSeqContiguous();
        rig.Table.AssertInvariants();
    }

    // ---- Never a default route, never a metric, never the VPN adapter ----

    [Fact]
    public async Task FullLifecycle_BaselineRoutesAndMetricsUntouched_WritesOnlyOnTheApprovedInterfaceWithAgentMetric()
    {
        using var rig = new ExecutorRig();
        rig.Table.AddForeignRoute("172.16.0.0/12", "203.0.113.1", Luid, 25);
        var baseline = rig.Table.Routes;

        await rig.ApplyAsync(rig.Policy(2));
        Assert.All(baseline, route => Assert.Contains(route, rig.Table.Routes));
        await rig.Executor.RollbackOwnedAsync(null, Ct);

        Assert.Equal(baseline, rig.Table.Routes);
        Assert.NotEmpty(rig.Table.Creates);
        Assert.All(rig.Table.Creates, c =>
        {
            Assert.Equal(Luid, c.InterfaceLuid);
            Assert.Equal(RoutePlanner.AgentRouteMetric, c.Metric);
            Assert.True(c.Destination.IsIpv4 && c.Destination.PrefixLength >= RouteSafety.MinIpv4PrefixLength);
        });
        rig.Table.AssertInvariants();
    }

    [Theory]
    [InlineData("0.0.0.0/0", "198.51.100.1")]
    [InlineData("0.0.0.0/1", "198.51.100.1")]
    [InlineData("128.0.0.0/1", "198.51.100.1")]
    public async Task TamperedRemoveOfTheVpnTunnelRoutes_Refused_NothingWritten(string destination, string nextHop)
    {
        using var rig = new ExecutorRig();
        var key = new RouteKey(PolicyFactory.VpnAdapterId, Cidr.Parse(destination), IPAddress.Parse(nextHop));
        var plan = rig.Tamper(rig.Authorize(), ExecutorRig.Op(PlannedAction.Remove, key));

        var result = await rig.Executor.ApplyAsync(plan, Ct);

        Assert.Equal(ExecutionOutcome.Refused, result.Outcome);
        Assert.Equal(RefusalReason.InvariantViolated, result.Refusal);
        Assert.Empty(rig.Table.Calls);
        Assert.Empty(rig.Journal.Appended);
    }

    // A tampered journal that "owns" a catch-all or sub-/8 route: the planned Remove must not reach the writer either (the kill
    // switch path already refuses it; Apply's Remove step must be just as strict).
    [Theory]
    [InlineData("0.0.0.0/0")]
    [InlineData("0.0.0.0/1")]
    [InlineData("10.0.0.0/7")]
    public async Task TamperedPlanRemovesAJournalOwnedCatchAll_NeverReachesTheWriter(string destination)
    {
        using var rig = new ExecutorRig();
        var key = ExecutorRig.Key(destination);
        var plan = rig.Tamper(rig.Authorize(), ExecutorRig.Op(PlannedAction.Remove, key));
        var batch = Guid.NewGuid();
        rig.Journal.Seed(JournalRecordKind.BatchStarted, rig.Now, batch);
        SeedAdd(rig, batch, PolicyFactory.RouteExceptionId, key, rig.Now, result: true);
        rig.Journal.Seed(JournalRecordKind.BatchCommitted, rig.Now, batch);
        rig.Table.AddAgentRoute(key, Luid);

        var result = await rig.Executor.ApplyAsync(plan, Ct);

        Assert.Empty(rig.Table.Deletes);
        Assert.Equal(ExecutionOutcome.Refused, result.Outcome);
        Assert.True(rig.Table.Has(key));
    }

    private sealed class ThrowingProbeRunner : IProbeRunner
    {
        public Task<ProbeResult> RunAsync(ProbeRequest request, CancellationToken ct) =>
            throw new InvalidOperationException("probe runner blew up");
    }
}
