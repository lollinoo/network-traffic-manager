using Ntm.Core.Codes;
using Ntm.Core.Execution;
using Ntm.Core.Net;
using Ntm.Core.Routing;
using Ntm.Core.Tests.TestKit;

namespace Ntm.Core.Tests.Execution;

public class ExecutorRollbackTests
{
    private static readonly Cidr First = Cidr.Parse(ExecutorRig.FirstDestination);
    private static readonly Cidr Second = Cidr.Parse(ExecutorRig.SecondDestination);
    private static readonly RouteKey FirstKey = ExecutorRig.Key(ExecutorRig.FirstDestination);
    private static readonly RouteKey SecondKey = ExecutorRig.Key(ExecutorRig.SecondDestination);

    private static async Task ApplyTwoAsync(ExecutorRig rig) =>
        Assert.Equal(ExecutionOutcome.Applied, (await rig.ApplyAsync(rig.Policy(2))).Outcome);

    [Fact]
    public async Task KillSwitch_RemovesOnlyOwned()
    {
        using var rig = new ExecutorRig();
        rig.Table.AddForeignRoute("172.16.0.0/12", "203.0.113.1", ExecutorRig.EthernetLuid);
        rig.Table.AddForeignRoute("10.50.0.0/16", "203.0.113.1", ExecutorRig.EthernetLuid);
        await ApplyTwoAsync(rig);
        var foreign = rig.Table.Routes.Where(r => r.Destination != First && r.Destination != Second).ToList();

        var result = await rig.Executor.RollbackOwnedAsync(null, TestContext.Current.CancellationToken);

        Assert.Equal(RollbackOutcome.Completed, result.Outcome);
        Assert.Equal(NtmStatusCode.Ok, result.Code);
        Assert.Equal([Second, First], rig.Table.Deletes.Select(d => d.Destination));
        Assert.Equal(foreign, rig.Table.Routes.Where(r => r.Destination != First && r.Destination != Second));
        Assert.False(rig.Table.Has(FirstKey));
        Assert.False(rig.Table.Has(SecondKey));
        Assert.Empty(rig.Executor.Ledger.Owned);
        Assert.Empty(result.SkippedAmbiguous);
        rig.Table.AssertInvariants();
        rig.Journal.AssertSeqContiguous();
    }

    [Fact]
    public async Task KillSwitch_WhileLatched_StillRemovesOwnedRoutes()
    {
        using var rig = new ExecutorRig();
        await ApplyTwoAsync(rig);
        await rig.Executor.LatchConflictAsync(NtmStatusCode.RouteConflict, PolicyFactory.DefaultPolicyId, 1, TestContext.Current.CancellationToken);

        var result = await rig.Executor.RollbackOwnedAsync(null, TestContext.Current.CancellationToken);

        Assert.Equal(RollbackOutcome.Completed, result.Outcome);
        Assert.Empty(rig.Executor.Ledger.Owned);
        Assert.NotNull(rig.Executor.Ledger.Latch);
    }

    [Fact]
    public async Task OwnedReplacedByThirdParty_Skipped_Incomplete_RollbackIncomplete()
    {
        using var rig = new ExecutorRig();
        await rig.ApplyAsync();
        rig.Time.Advance(TimeSpan.FromMinutes(1));
        rig.Table.Replace(FirstKey);

        var result = await rig.Executor.RollbackOwnedAsync(null, TestContext.Current.CancellationToken);

        Assert.Equal(RollbackOutcome.Incomplete, result.Outcome);
        Assert.Equal(NtmStatusCode.RollbackIncomplete, result.Code);
        Assert.Equal([FirstKey], result.SkippedAmbiguous);
        Assert.Empty(rig.Table.Deletes);
        Assert.True(rig.Table.Has(FirstKey));
        Assert.Single(rig.Executor.Ledger.Owned);
    }

    [Fact]
    public async Task OwnedAlreadyGone_Released_Completed()
    {
        using var rig = new ExecutorRig();
        await rig.ApplyAsync();
        rig.Table.Remove(FirstKey);

        var result = await rig.Executor.RollbackOwnedAsync(null, TestContext.Current.CancellationToken);

        Assert.Equal(RollbackOutcome.Completed, result.Outcome);
        Assert.Equal(NtmStatusCode.Ok, result.Code);
        Assert.Empty(rig.Table.Deletes);
        Assert.Empty(rig.Executor.Ledger.Owned);
        Assert.Contains(rig.Journal.Appended, r => r.Kind == JournalRecordKind.OwnershipReleased && r.Release == ReleaseReason.RemovedExternal);
    }

    [Fact]
    public async Task DeleteFails_Incomplete()
    {
        using var rig = new ExecutorRig();
        await rig.ApplyAsync();
        rig.Table.DeleteScript = _ => RouteWriteStatus.Failed;

        var result = await rig.Executor.RollbackOwnedAsync(null, TestContext.Current.CancellationToken);

        Assert.Equal(RollbackOutcome.Incomplete, result.Outcome);
        Assert.Equal(NtmStatusCode.RollbackIncomplete, result.Code);
        Assert.Equal(RouteWriteStatus.Failed, Assert.Single(result.Operations).Status);
        Assert.Single(rig.Executor.Ledger.Owned);
        Assert.True(rig.Table.Has(FirstKey));
    }

    [Fact]
    public async Task FilterByExceptionId_OnlyThose()
    {
        using var rig = new ExecutorRig();
        await ApplyTwoAsync(rig);

        var result = await rig.Executor.RollbackOwnedAsync(["route-2"], TestContext.Current.CancellationToken);

        Assert.Equal(RollbackOutcome.Completed, result.Outcome);
        Assert.Equal(Second, Assert.Single(rig.Table.Deletes).Destination);
        Assert.Equal("route-1", Assert.Single(rig.Executor.Ledger.Owned).ExceptionId);
        Assert.True(rig.Table.Has(FirstKey));
        Assert.False(rig.Table.Has(SecondKey));
    }

    [Fact]
    public async Task NothingOwned_NothingToDo()
    {
        using var rig = new ExecutorRig();

        var result = await rig.Executor.RollbackOwnedAsync(null, TestContext.Current.CancellationToken);

        Assert.Equal(RollbackOutcome.NothingOwned, result.Outcome);
        Assert.Equal(NtmStatusCode.Ok, result.Code);
        Assert.Empty(rig.Table.Calls);
        Assert.Empty(rig.Journal.Appended);
    }

    [Fact]
    public async Task JournalFailsBeforeDelete_NoDelete_Incomplete()
    {
        using var rig = new ExecutorRig();
        await rig.ApplyAsync();
        rig.Journal.FailAppendWhen = r => r.Kind == JournalRecordKind.DeleteIntent;

        var result = await rig.Executor.RollbackOwnedAsync(null, TestContext.Current.CancellationToken);

        Assert.Equal(RollbackOutcome.Incomplete, result.Outcome);
        Assert.Empty(rig.Table.Deletes);
        Assert.True(rig.Table.Has(FirstKey));
        Assert.False(rig.Executor.Ledger.Healthy);
    }

    [Fact]
    public async Task UnhealthyJournal_RollbackWritesNothing()
    {
        using var rig = new ExecutorRig();
        rig.Journal.Issue = JournalIssue.CorruptLine;

        var result = await rig.Executor.RollbackOwnedAsync(null, TestContext.Current.CancellationToken);

        Assert.Equal(RollbackOutcome.Incomplete, result.Outcome);
        Assert.Equal(NtmStatusCode.RollbackIncomplete, result.Code);
        Assert.Empty(rig.Table.Calls);
        Assert.Equal(0, rig.Journal.AppendAttempts);
    }

    // A journal that claims ownership of a catch-all route (tampered): the executor must never delete it.
    [Theory]
    [InlineData("0.0.0.0/0")]
    [InlineData("0.0.0.0/1")]
    [InlineData("128.0.0.0/1")]
    public async Task OwnedCatchAllInJournal_NeverDeleted_Incomplete(string destination)
    {
        using var rig = new ExecutorRig();
        var key = ExecutorRig.Key(destination);
        var batch = Guid.NewGuid();
        var op = Guid.NewGuid();
        rig.Journal.Seed(JournalRecordKind.BatchStarted, rig.Now, batch);
        rig.Journal.Seed(JournalRecordKind.AddIntent, rig.Now, batch, op, key, ExecutorRig.EthernetLuid);
        rig.Journal.Seed(JournalRecordKind.AddResult, rig.Now, batch, op, key, ExecutorRig.EthernetLuid, status: RouteWriteStatus.Ok);
        rig.Journal.Seed(JournalRecordKind.BatchCommitted, rig.Now, batch);
        rig.Table.AddAgentRoute(key, ExecutorRig.EthernetLuid);

        var result = await rig.Executor.RollbackOwnedAsync(null, TestContext.Current.CancellationToken);

        Assert.Equal(RollbackOutcome.Incomplete, result.Outcome);
        Assert.Equal([key], result.SkippedAmbiguous);
        Assert.Empty(rig.Table.Deletes);
        Assert.True(rig.Table.Has(key));
    }

    [Fact]
    public async Task RollbackRequestedWhileApplying_WaitsForTheLockThenRemoves()
    {
        using var rig = new ExecutorRig();
        rig.Probes.Gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var apply = rig.Executor.ApplyAsync(rig.Authorize(), TestContext.Current.CancellationToken);
        await rig.Probes.Entered.Task.WaitAsync(TestContext.Current.CancellationToken);

        var rollback = rig.Executor.RollbackOwnedAsync(null, TestContext.Current.CancellationToken);
        await Task.Delay(50, TestContext.Current.CancellationToken);
        Assert.False(rollback.IsCompleted);
        rig.Probes.Gate.SetResult();

        Assert.Equal(ExecutionOutcome.Applied, (await apply).Outcome);
        Assert.Equal(RollbackOutcome.Completed, (await rollback).Outcome);
        Assert.False(rig.Table.Has(FirstKey));
    }
}
