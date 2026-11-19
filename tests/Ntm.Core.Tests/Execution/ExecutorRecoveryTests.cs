using Ntm.Core.Codes;
using Ntm.Core.Execution;
using Ntm.Core.Inventory;
using Ntm.Core.Routing;
using Ntm.Core.Tests.TestKit;

namespace Ntm.Core.Tests.Execution;

public class ExecutorRecoveryTests
{
    private static readonly RouteKey FirstKey = ExecutorRig.Key(ExecutorRig.FirstDestination);
    private static readonly ulong Luid = ExecutorRig.EthernetLuid;

    // An earlier service run journaled an Add of route-1. The result and the commit are optional (a crash can cut the run short).
    private static Guid SeedAdd(ExecutorRig rig, DateTimeOffset utc, bool result = true, bool commit = true)
    {
        var batch = Guid.NewGuid();
        var op = Guid.NewGuid();
        rig.Journal.Seed(JournalRecordKind.BatchStarted, utc, batch);
        rig.Journal.Seed(JournalRecordKind.AddIntent, utc, batch, op, FirstKey, Luid);
        if (result)
        {
            rig.Journal.Seed(JournalRecordKind.AddResult, utc, batch, op, FirstKey, Luid, status: RouteWriteStatus.Ok);
        }

        if (commit)
        {
            rig.Journal.Seed(JournalRecordKind.BatchCommitted, utc, batch);
        }

        return op;
    }

    private static Task<RecoveryResult> RecoverAsync(ExecutorRig rig, ApprovedRouteExecutor? executor = null, NetworkSnapshot? live = null) =>
        (executor ?? rig.Executor).RecoverAsync(live ?? rig.Table.Snapshot(), ExecutorRig.BootUtc, TestContext.Current.CancellationToken);

    [Fact]
    public async Task CrashAfterIntentBeforeCreate_RouteAbsent_Released()
    {
        using var rig = new ExecutorRig();
        SeedAdd(rig, rig.Now, result: false, commit: false);

        var result = await RecoverAsync(rig);

        Assert.Equal(ExecutionOutcome.NothingToDo, result.Outcome);
        Assert.Equal(NtmStatusCode.Ok, result.Code);
        var released = Assert.Single(rig.Journal.Appended);
        Assert.Equal((JournalRecordKind.OwnershipReleased, ReleaseReason.AbandonedIntent), (released.Kind, released.Release));
        Assert.Empty(result.Ledger.PendingIntents);
        Assert.Empty(result.Ledger.Owned);
        Assert.False(result.UncommittedBatchPresent);
        Assert.Empty(rig.Table.Calls);
    }

    [Fact]
    public async Task CrashAfterIntent_RoutePresent_Degraded_NoDelete()
    {
        using var rig = new ExecutorRig();
        SeedAdd(rig, rig.Now, result: false, commit: false);
        rig.Table.AddForeignRoute(ExecutorRig.FirstDestination, "203.0.113.1", Luid);

        var result = await RecoverAsync(rig);

        Assert.Equal(ExecutionOutcome.Degraded, result.Outcome);
        Assert.Equal(NtmStatusCode.RollbackIncomplete, result.Code);
        Assert.Empty(rig.Table.Calls);
        Assert.Empty(rig.Journal.Appended);
        Assert.True(rig.Table.Has(FirstKey));
        Assert.Empty(result.Ledger.Owned);
    }

    [Fact]
    public async Task CrashAfterCreateBeforeCommit_UncommittedBatchPresent()
    {
        using var rig = new ExecutorRig();
        SeedAdd(rig, rig.Now, commit: false);
        rig.Table.AddAgentRoute(FirstKey, Luid);

        var result = await RecoverAsync(rig);

        Assert.Equal(ExecutionOutcome.Applied, result.Outcome);
        Assert.True(result.UncommittedBatchPresent);
        Assert.Equal(OwnedRouteStatus.Present, Assert.Single(result.Findings).Status);
        Assert.False(Assert.Single(result.Ledger.Owned).BatchCommitted);
        Assert.Empty(rig.Table.Calls);
        Assert.Empty(rig.Journal.Appended);

        // The orchestrator reacts with RevocationRequired: removing our own unverified route is allowed.
        var rollback = await rig.Executor.RollbackOwnedAsync(null, TestContext.Current.CancellationToken);
        Assert.Equal(RollbackOutcome.Completed, rollback.Outcome);
        Assert.False(rig.Table.Has(FirstKey));
    }

    [Theory]
    [InlineData(JournalIssue.CorruptLine)]
    [InlineData(JournalIssue.Insecure)]
    [InlineData(JournalIssue.Unavailable)]
    public async Task CorruptJournal_Degraded_NoWrites(JournalIssue issue)
    {
        using var rig = new ExecutorRig();
        SeedAdd(rig, rig.Now);
        rig.Table.AddAgentRoute(FirstKey, Luid);
        rig.Journal.Issue = issue;

        var result = await RecoverAsync(rig);

        Assert.Equal(ExecutionOutcome.Degraded, result.Outcome);
        Assert.Equal(NtmStatusCode.RollbackIncomplete, result.Code);
        Assert.False(result.Ledger.Healthy);
        Assert.Empty(rig.Table.Calls);
        Assert.Empty(rig.Journal.Appended);
        Assert.True(rig.Table.Has(FirstKey));
    }

    [Fact]
    public async Task SeqGapInJournal_Degraded_NoWrites()
    {
        using var rig = new ExecutorRig();
        SeedAdd(rig, rig.Now);
        rig.Journal.Records.RemoveAt(1);

        var result = await RecoverAsync(rig);

        Assert.Equal(ExecutionOutcome.Degraded, result.Outcome);
        Assert.False(result.Ledger.Healthy);
        Assert.Empty(rig.Table.Calls);
        Assert.Empty(rig.Journal.Appended);
    }

    [Fact]
    public async Task UnreadableJournal_Degraded_NoWrites()
    {
        using var rig = new ExecutorRig();
        rig.Journal.ThrowOnRead = true;

        var result = await RecoverAsync(rig);

        Assert.Equal(ExecutionOutcome.Degraded, result.Outcome);
        Assert.False(rig.Executor.Ledger.Healthy);
        Assert.Empty(rig.Table.Calls);
    }

    [Fact]
    public async Task TornTail_StaysHealthy()
    {
        using var rig = new ExecutorRig();
        SeedAdd(rig, rig.Now);
        rig.Table.AddAgentRoute(FirstKey, Luid);
        rig.Journal.Issue = JournalIssue.TornTail;

        var result = await RecoverAsync(rig);

        Assert.Equal(ExecutionOutcome.Applied, result.Outcome);
        Assert.True(result.Ledger.Healthy);
    }

    [Fact]
    public async Task OwnedMissingSameBoot_LatchedBlocked()
    {
        using var rig = new ExecutorRig();
        SeedAdd(rig, rig.Now);
        var plan = rig.Authorize(PolicyFactory.Active(rig.Now, routeExceptions: [rig.Exception("route-2", ExecutorRig.SecondDestination)]));

        var result = await RecoverAsync(rig);

        Assert.Equal(ExecutionOutcome.Blocked, result.Outcome);
        Assert.Equal(NtmStatusCode.RouteConflict, result.Code);
        Assert.Equal(OwnedRouteStatus.RemovedExternal, Assert.Single(result.Findings).Status);
        Assert.Equal(NtmStatusCode.RouteConflict, rig.Executor.Ledger.Latch?.Code);
        Assert.Equal(JournalRecordKind.ConflictLatched, Assert.Single(rig.Journal.Appended).Kind);
        Assert.Empty(rig.Table.Calls);
        var apply = await rig.Executor.ApplyAsync(plan, TestContext.Current.CancellationToken);
        Assert.Equal(RefusalReason.ConflictLatched, apply.Refusal);
        Assert.Empty(rig.Table.Creates);
    }

    [Fact]
    public async Task OwnedFromPreviousBoot_GoneAfterReboot_Released()
    {
        using var rig = new ExecutorRig();
        SeedAdd(rig, ExecutorRig.BootUtc.AddMinutes(-30));

        var result = await RecoverAsync(rig);

        Assert.Equal(ExecutionOutcome.NothingToDo, result.Outcome);
        Assert.Equal(OwnedRouteStatus.GoneAfterReboot, Assert.Single(result.Findings).Status);
        Assert.Empty(result.Ledger.Owned);
        Assert.Null(result.Ledger.Latch);
        Assert.Equal(ReleaseReason.GoneAfterReboot, Assert.Single(rig.Journal.Appended).Release);
        Assert.Empty(rig.Table.Calls);
    }

    [Fact]
    public async Task OwnedInterfaceGone_RemovedWithInterface_Released()
    {
        using var rig = new ExecutorRig();
        SeedAdd(rig, rig.Now);
        var live = rig.Table.Snapshot();
        live = live with { Interfaces = [.. live.Interfaces.Where(i => i.Id != PolicyFactory.ApprovedInterfaceId)] };

        var result = await RecoverAsync(rig, live: live);

        Assert.Equal(ExecutionOutcome.NothingToDo, result.Outcome);
        Assert.Equal(ReleaseReason.RemovedWithInterface, Assert.Single(rig.Journal.Appended).Release);
        Assert.Null(result.Ledger.Latch);
    }

    [Fact]
    public async Task OwnedReplacedByThirdParty_Degraded()
    {
        using var rig = new ExecutorRig();
        SeedAdd(rig, rig.Now);
        rig.Time.Advance(TimeSpan.FromMinutes(1));
        rig.Table.AddAgentRoute(FirstKey, Luid);

        var result = await RecoverAsync(rig);

        Assert.Equal(ExecutionOutcome.Degraded, result.Outcome);
        Assert.Equal(OwnedRouteStatus.ReplacedOrModified, Assert.Single(result.Findings).Status);
        Assert.Single(result.Ledger.Owned);
        Assert.Empty(rig.Table.Calls);
    }

    [Fact]
    public async Task IncompleteCapture_AbsenceProvesNothing_DegradedNothingReleased()
    {
        using var rig = new ExecutorRig();
        SeedAdd(rig, rig.Now);
        rig.Table.CaptureComplete = false;

        var result = await RecoverAsync(rig);

        Assert.Equal(ExecutionOutcome.Degraded, result.Outcome);
        Assert.Null(result.Ledger.Latch);
        Assert.Single(result.Ledger.Owned);
        Assert.Empty(rig.Journal.Appended);
    }

    [Fact]
    public async Task PendingDeleteIntent_RoutePresent_StaysOwned_RouteAbsent_Released()
    {
        using var rig = new ExecutorRig();
        var op = SeedAdd(rig, rig.Now);
        rig.Journal.Seed(JournalRecordKind.DeleteIntent, rig.Now, Guid.NewGuid(), op, FirstKey, Luid);
        rig.Table.AddAgentRoute(FirstKey, Luid);

        var present = await RecoverAsync(rig);

        Assert.Equal(ExecutionOutcome.Applied, present.Outcome);
        Assert.Single(present.Ledger.Owned);
        Assert.Empty(rig.Journal.Appended);

        rig.Table.Remove(FirstKey);
        var absent = await RecoverAsync(rig);

        Assert.Equal(ExecutionOutcome.NothingToDo, absent.Outcome);
        Assert.Empty(absent.Ledger.Owned);
        Assert.Empty(absent.Ledger.PendingIntents);
        Assert.Null(absent.Ledger.Latch);
    }

    [Fact]
    public async Task LatchPersistsAcrossRestart()
    {
        using var rig = new ExecutorRig();
        var plan = rig.Authorize();
        await rig.Executor.LatchConflictAsync(NtmStatusCode.RouteConflict, PolicyFactory.DefaultPolicyId, 3, TestContext.Current.CancellationToken);
        var restarted = rig.NewExecutor();

        var result = await RecoverAsync(rig, restarted);

        Assert.Equal(ExecutionOutcome.Blocked, result.Outcome);
        Assert.Equal(NtmStatusCode.RouteConflict, result.Code);
        Assert.Equal(3L, restarted.Ledger.Latch!.PolicyRevision);
        var apply = await restarted.ApplyAsync(plan, TestContext.Current.CancellationToken);
        Assert.Equal(ExecutionOutcome.Refused, apply.Outcome);
        Assert.Equal(RefusalReason.ConflictLatched, apply.Refusal);
        Assert.Empty(rig.Table.Creates);
    }

    [Fact]
    public async Task LatchConflictAsync_FirstLatchWins()
    {
        using var rig = new ExecutorRig();
        await rig.Executor.LatchConflictAsync(NtmStatusCode.EnforcementSuspected, PolicyFactory.DefaultPolicyId, 2, TestContext.Current.CancellationToken);
        await rig.Executor.LatchConflictAsync(NtmStatusCode.RouteConflict, PolicyFactory.DefaultPolicyId, 9, TestContext.Current.CancellationToken);

        Assert.Equal(NtmStatusCode.EnforcementSuspected, rig.Executor.Ledger.Latch?.Code);
        Assert.Equal(2L, rig.Executor.Ledger.Latch!.PolicyRevision);
        Assert.Single(rig.Journal.Appended);
    }

    [Fact]
    public async Task ClearLatch_RequiresHigherRevision()
    {
        using var rig = new ExecutorRig();
        var ct = TestContext.Current.CancellationToken;
        Assert.False(await rig.Executor.TryClearLatchAsync(PolicyFactory.DefaultPolicyId, 9, ct));
        await rig.Executor.LatchConflictAsync(NtmStatusCode.RouteConflict, PolicyFactory.DefaultPolicyId, 3, ct);

        Assert.False(await rig.Executor.TryClearLatchAsync(PolicyFactory.DefaultPolicyId, 2, ct));
        Assert.False(await rig.Executor.TryClearLatchAsync(PolicyFactory.DefaultPolicyId, 3, ct));
        Assert.NotNull(rig.Executor.Ledger.Latch);

        Assert.True(await rig.Executor.TryClearLatchAsync(PolicyFactory.DefaultPolicyId, 4, ct));
        Assert.Null(rig.Executor.Ledger.Latch);
        var restarted = rig.NewExecutor();
        Assert.Equal(ExecutionOutcome.NothingToDo, (await RecoverAsync(rig, restarted)).Outcome);
        Assert.Null(restarted.Ledger.Latch);
        Assert.Equal(ExecutionOutcome.Applied, (await rig.Executor.ApplyAsync(rig.Authorize(), ct)).Outcome);
    }

    [Fact]
    public async Task Reconcile_ClassifiesWithoutWriting()
    {
        using var rig = new ExecutorRig();
        SeedAdd(rig, rig.Now);
        rig.Table.AddAgentRoute(FirstKey, Luid);
        await RecoverAsync(rig);
        var appends = rig.Journal.AppendAttempts;

        var present = rig.Executor.Reconcile(rig.Table.Snapshot(), ExecutorRig.BootUtc);
        rig.Table.Remove(FirstKey);
        var gone = rig.Executor.Reconcile(rig.Table.Snapshot(), ExecutorRig.BootUtc);
        var afterReboot = rig.Executor.Reconcile(rig.Table.Snapshot(), rig.Now.AddMinutes(1));

        Assert.Equal(OwnedRouteStatus.Present, Assert.Single(present).Status);
        Assert.Equal(OwnedRouteStatus.RemovedExternal, Assert.Single(gone).Status);
        Assert.Equal(OwnedRouteStatus.GoneAfterReboot, Assert.Single(afterReboot).Status);
        Assert.Equal(appends, rig.Journal.AppendAttempts);
        Assert.Empty(rig.Table.Calls);
    }

    [Fact]
    public async Task RecordGoneAsync_ReleasesInterfaceAndRebootLossesOnly()
    {
        using var rig = new ExecutorRig();
        SeedAdd(rig, rig.Now);
        rig.Table.AddAgentRoute(FirstKey, Luid);
        await RecoverAsync(rig);
        var ct = TestContext.Current.CancellationToken;
        rig.Table.Remove(FirstKey);
        var external = rig.Executor.Reconcile(rig.Table.Snapshot(), ExecutorRig.BootUtc);

        await rig.Executor.RecordGoneAsync(external, ct);

        Assert.Equal(OwnedRouteStatus.RemovedExternal, Assert.Single(external).Status);
        Assert.Single(rig.Executor.Ledger.Owned);
        Assert.Empty(rig.Journal.Appended);

        var live = rig.Table.Snapshot();
        live = live with { Interfaces = [.. live.Interfaces.Where(i => i.Id != PolicyFactory.ApprovedInterfaceId)] };
        await rig.Executor.RecordGoneAsync(rig.Executor.Reconcile(live, ExecutorRig.BootUtc), ct);

        Assert.Empty(rig.Executor.Ledger.Owned);
        Assert.Equal(ReleaseReason.RemovedWithInterface, Assert.Single(rig.Journal.Appended).Release);
        Assert.Empty(rig.Table.Calls);
    }

    [Fact]
    public async Task ApplyWithoutRecover_ContinuesTheJournalSeq()
    {
        using var rig = new ExecutorRig();
        SeedAdd(rig, rig.Now);
        rig.Table.AddAgentRoute(FirstKey, Luid);

        var result = await rig.ApplyAsync(rig.Policy(2));

        Assert.Equal(ExecutionOutcome.Applied, result.Outcome);
        Assert.Equal(["route-2"], result.Operations.Select(o => o.ExceptionId));
        Assert.Equal(2, rig.Executor.Ledger.Owned.Count);
        rig.Journal.AssertSeqContiguous();
    }
}
