using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Time.Testing;
using Ntm.Core.Codes;
using Ntm.Core.Execution;
using Ntm.Core.Inventory;
using Ntm.Core.Net;
using Ntm.Core.Policy;
using Ntm.Core.Probes;
using Ntm.Core.Routing;
using Ntm.Core.Tests.TestKit;
using Ntm.Core.Vpn;

namespace Ntm.Core.Tests.Execution;

// Executor test rig shared by the Executor*Tests: approved Ethernet + Ivanti tunnel snapshot, fake table/journal/probes and a fake
// clock. Plans come only from RoutePlanner.Authorize.
internal sealed class ExecutorRig : IDisposable
{
    public const string FirstDestination = "192.0.2.0/24";
    public const string SecondDestination = "10.99.0.0/16";

    public static readonly ulong EthernetLuid = SnapshotBuilder.LuidOf(1);
    public static readonly DateTimeOffset BootUtc = PolicyFactory.DefaultNowUtc.AddHours(-2);

    private static readonly VpnAssessment ConnectedVpn =
        new(VpnState.Connected, Confidence.High, [VpnEvidence.IdentApproved], [PolicyFactory.VpnAdapterId]);

    private readonly List<ApprovedRouteExecutor> _executors = [];
    private RoutePlan? _lastPlan;

    public ExecutorRig()
    {
        Time = new FakeTimeProvider(PolicyFactory.DefaultNowUtc);
        Table = new FakeRouteTable(Network().Build(), Time) { Journal = Journal };
        Executor = NewExecutor();
    }

    public FakeTimeProvider Time { get; }

    public FakeRouteTable Table { get; }

    public FakeJournal Journal { get; } = new();

    public FakeProbeRunner Probes { get; } = new();

    public ApprovedRouteExecutor Executor { get; }

    public DateTimeOffset Now => Time.GetUtcNow();

    public static SnapshotBuilder Network() => new SnapshotBuilder()
        .Interface("Ethernet", PolicyFactory.ApprovedInterfaceId).Address("203.0.113.10/24").Gateway("203.0.113.1")
            .DnsSuffix(PolicyFactory.DnsSuffix).Category(NetworkCategory.DomainAuthenticated)
        .Interface("Tunnel", PolicyFactory.VpnAdapterId).IfType(131).Address("198.51.100.5/24")
            .Route("0.0.0.0/1", "198.51.100.1").Route("128.0.0.0/1", "198.51.100.1");

    public static RouteKey Key(string destination, string nextHop = "203.0.113.1") =>
        new(PolicyFactory.ApprovedInterfaceId, Cidr.Parse(destination), IPAddress.Parse(nextHop));

    // A second executor over the same table, journal and probes: a service restart.
    public ApprovedRouteExecutor NewExecutor()
    {
        var executor = new ApprovedRouteExecutor(Table, Table, Journal, Probes, Time);
        _executors.Add(executor);
        return executor;
    }

    public RouteException Exception(string id, string destination, string nextHop = "203.0.113.1") =>
        new(id, Cidr.Parse(destination), RouteScope.ActiveStore, PolicyFactory.ApprovedInterfaceId, IPAddress.Parse(nextHop),
            Now.AddHours(-1), Now.AddDays(30), PolicyFactory.ApprovalReference);

    // Default: one exception (route-1, 192.0.2.0/24). Two: route-1 plus route-2 (10.99.0.0/16).
    public ValidatedPolicy Policy(int routes = 1) => PolicyFactory.Active(Now, routeExceptions: routes == 1
        ? [Exception(PolicyFactory.RouteExceptionId, FirstDestination)]
        : [Exception(PolicyFactory.RouteExceptionId, FirstDestination), Exception("route-2", SecondDestination)]);

    // Null when the planner refuses to authorize (gate closed, rejected exception, nothing to change).
    public AuthorizedRoutePlan? TryAuthorize(ValidatedPolicy? policy = null)
    {
        var context = new PlanningContext(ConnectedVpn, new AdminOverrides(false, PolicyMode.ApprovedRoutes), Executor.Ledger, 7, Now);
        var result = new RoutePlanner().Authorize(Table.Snapshot(), policy ?? Policy(), context);
        _lastPlan = result.Plan;
        return result.Authorized;
    }

    public AuthorizedRoutePlan Authorize(ValidatedPolicy? policy = null) =>
        TryAuthorize(policy) ?? throw new InvalidOperationException($"Not authorized: {string.Join(',', _lastPlan!.Gate.Blockers)}");

    public async Task<ApplyResult> ApplyAsync(ValidatedPolicy? policy = null) =>
        await Executor.ApplyAsync(Authorize(policy), TestContext.Current.CancellationToken);

    // The same authorization with other operations: only tests can do this (internal constructor), to prove the executor does not
    // trust the plan.
    public AuthorizedRoutePlan Tamper(AuthorizedRoutePlan plan, params PlannedRouteOp[] operations) =>
        new(_lastPlan!, operations, plan.VerificationProbes, plan.ProbeTimeout, plan.NetworkGeneration, plan.ExpiresUtc);

    public static PlannedRouteOp Op(PlannedAction action, RouteKey key, string exceptionId = PolicyFactory.RouteExceptionId) =>
        new(exceptionId, action, key, EthernetLuid, RoutePlanner.AgentRouteMetric, null);

    public IEnumerable<JournalRecordKind> AppendedKinds => Journal.Appended.Select(r => r.Kind);

    public void Dispose()
    {
        foreach (var executor in _executors)
        {
            executor.Dispose();
        }
    }
}

public class ExecutorApplyTests
{
    private static readonly Cidr First = Cidr.Parse(ExecutorRig.FirstDestination);
    private static readonly Cidr Second = Cidr.Parse(ExecutorRig.SecondDestination);

    [Fact]
    public async Task JournalWrittenBeforeEveryWrite()
    {
        using var rig = new ExecutorRig();
        Assert.Equal(ExecutionOutcome.Applied, (await rig.ApplyAsync(rig.Policy(2))).Outcome);

        // Second batch: the next hop of route-1 changes, so the owned route is deleted and the new one added.
        var moved = PolicyFactory.Active(rig.Now, routeExceptions:
        [
            rig.Exception(PolicyFactory.RouteExceptionId, ExecutorRig.FirstDestination, "203.0.113.2"),
            rig.Exception("route-2", ExecutorRig.SecondDestination),
        ]);
        var result = await rig.ApplyAsync(moved);

        Assert.Equal(ExecutionOutcome.Applied, result.Outcome);
        Assert.Equal(3, rig.Table.Creates.Count());
        Assert.Single(rig.Table.Deletes);
        rig.Table.AssertInvariants();
        rig.Journal.AssertSeqContiguous();
        Assert.All(rig.Journal.Records.Where(r => r.Kind is JournalRecordKind.AddIntent or JournalRecordKind.DeleteIntent),
            intent => Assert.Contains(rig.Journal.Records, r => r.Seq == intent.Seq + 1 && r.OperationId == intent.OperationId));
    }

    [Theory]
    [InlineData(JournalRecordKind.BatchStarted)]
    [InlineData(JournalRecordKind.AddIntent)]
    public async Task AppendRefusedBeforeDisk_NoWrite_Refused_LedgerStaysHealthy(JournalRecordKind failing)
    {
        // The fake journal throws without storing the record (a JOURNAL_FULL refusal): the re-read proves nothing reached the disk.
        using var rig = new ExecutorRig();
        rig.Journal.FailAppendWhen = r => r.Kind == failing;
        var plan = rig.Authorize();

        var result = await rig.Executor.ApplyAsync(plan, TestContext.Current.CancellationToken);

        Assert.Equal(ExecutionOutcome.Refused, result.Outcome);
        Assert.Equal(RefusalReason.JournalUnhealthy, result.Refusal);
        Assert.Equal(NtmStatusCode.RollbackIncomplete, result.Code);
        Assert.Empty(rig.Table.Calls);
        Assert.True(rig.Executor.Ledger.Healthy);

        rig.Journal.FailAppendWhen = null;
        var again = await rig.Executor.ApplyAsync(plan, TestContext.Current.CancellationToken);
        Assert.Equal(ExecutionOutcome.Applied, again.Outcome);
        rig.Journal.AssertSeqContiguous();
    }

    [Fact]
    public async Task BatchStartedRefusedBeforeDisk_OwnedRoutesCanStillBeRolledBack()
    {
        using var rig = new ExecutorRig();
        Assert.Equal(ExecutionOutcome.Applied, (await rig.ApplyAsync()).Outcome);
        rig.Journal.FailAppendWhen = r => r.Kind == JournalRecordKind.BatchStarted;
        Assert.Equal(ExecutionOutcome.Refused, (await rig.ApplyAsync(rig.Policy(2))).Outcome);
        rig.Journal.FailAppendWhen = null;

        var rollback = await rig.Executor.RollbackOwnedAsync(null, TestContext.Current.CancellationToken);

        Assert.Equal(RollbackOutcome.Completed, rollback.Outcome);
        Assert.Single(rig.Table.Deletes);
        Assert.False(rig.Table.Has(ExecutorRig.Key(ExecutorRig.FirstDestination)));
        Assert.Empty(rig.Executor.Ledger.Owned);
        Assert.True(rig.Executor.Ledger.Healthy);
    }

    [Fact]
    public async Task AddIntentRefusedBeforeDisk_MidBatch_RollsTheBatchBack_LedgerStaysHealthy()
    {
        using var rig = new ExecutorRig();
        rig.Journal.FailAppendWhen = r => r.Kind == JournalRecordKind.AddIntent && r.Destination == Second;

        var result = await rig.ApplyAsync(rig.Policy(2));

        Assert.Equal(ExecutionOutcome.RolledBack, result.Outcome);
        Assert.Equal(NtmStatusCode.RollbackIncomplete, result.Code);
        Assert.Single(rig.Table.Creates);
        Assert.Single(rig.Table.Deletes);
        Assert.False(rig.Table.Has(ExecutorRig.Key(ExecutorRig.FirstDestination)));
        Assert.True(rig.Executor.Ledger.Healthy);
        Assert.Empty(rig.Executor.Ledger.Owned);
        Assert.Null(rig.Executor.Ledger.Latch);
        Assert.Equal(JournalRecordKind.BatchRolledBack, rig.Journal.Appended[^1].Kind);
        rig.Table.AssertInvariants();
    }

    [Fact]
    public async Task AppendWithUnknownOutcome_RecordLanded_PoisonsTheLedger()
    {
        // The append throws although the record reached the disk: the ledger cannot tell, so no further record or write.
        using var rig = new ExecutorRig();
        rig.Journal.FailAppendWhen = r =>
        {
            if (r.Kind != JournalRecordKind.BatchStarted)
            {
                return false;
            }

            rig.Journal.Records.Add(r);
            return true;
        };

        var result = await rig.ApplyAsync();

        Assert.Equal(RefusalReason.JournalUnhealthy, result.Refusal);
        Assert.Empty(rig.Table.Calls);
        Assert.False(rig.Executor.Ledger.Healthy);
    }

    [Fact]
    public async Task AppendWithUnknownOutcome_JournalUnreadableAfterwards_PoisonsTheLedger()
    {
        using var rig = new ExecutorRig();
        rig.Journal.FailAppendWhen = r =>
        {
            rig.Journal.ThrowOnRead = true;
            return true;
        };

        var result = await rig.ApplyAsync();

        Assert.Equal(RefusalReason.JournalUnhealthy, result.Refusal);
        Assert.Empty(rig.Table.Calls);
        Assert.False(rig.Executor.Ledger.Healthy);
    }

    [Fact]
    public async Task AddResultAppendFails_Degraded_NoCompensatingDelete()
    {
        using var rig = new ExecutorRig();
        rig.Journal.FailAppendWhen = r => r.Kind == JournalRecordKind.AddResult;

        var result = await rig.ApplyAsync();

        Assert.Equal(ExecutionOutcome.Degraded, result.Outcome);
        Assert.Equal(NtmStatusCode.RollbackIncomplete, result.Code);
        Assert.Single(rig.Table.Creates);
        Assert.Empty(rig.Table.Deletes);
        Assert.False(rig.Executor.Ledger.Healthy);
    }

    [Fact]
    public async Task Success_AppliedAndCommitted()
    {
        using var rig = new ExecutorRig();

        var result = await rig.ApplyAsync();

        Assert.Equal(ExecutionOutcome.Applied, result.Outcome);
        Assert.Equal(NtmStatusCode.Ok, result.Code);
        Assert.Equal(RefusalReason.None, result.Refusal);
        var operation = Assert.Single(result.Operations);
        Assert.Equal((PlannedAction.Add, RouteWriteStatus.Ok), (operation.Action, operation.Status));
        var create = Assert.Single(rig.Table.Creates);
        Assert.Equal((ExecutorRig.EthernetLuid, First, IPAddress.Parse("203.0.113.1"), RoutePlanner.AgentRouteMetric),
            (create.InterfaceLuid, create.Destination, create.NextHop, create.Metric));
        Assert.True(rig.Table.Has(ExecutorRig.Key(ExecutorRig.FirstDestination)));
        Assert.Equal([JournalRecordKind.BatchStarted, JournalRecordKind.AddIntent, JournalRecordKind.AddResult,
            JournalRecordKind.BatchCommitted], rig.AppendedKinds);
        var owned = Assert.Single(rig.Executor.Ledger.Owned);
        Assert.True(owned.BatchCommitted);
        Assert.Equal(result.BatchId, owned.BatchId);
        Assert.Equal(["probe-x", "probe-y"], result.Verification.Select(v => v.TargetId));
        Assert.Equal(["probe-x", "probe-y"], rig.Probes.Requests.Select(r => r.Target.Id));
        rig.Table.AssertInvariants();
    }

    [Fact]
    public async Task AccessDenied_RollsBackBatch_Latches_Blocked()
    {
        using var rig = new ExecutorRig();
        rig.Table.CreateScript = r => r.Destination == Second ? RouteWriteStatus.AccessDenied : null;

        var result = await rig.ApplyAsync(rig.Policy(2));

        Assert.Equal(ExecutionOutcome.Blocked, result.Outcome);
        Assert.Equal(NtmStatusCode.RouteConflict, result.Code);
        Assert.Equal([(PlannedAction.Add, RouteWriteStatus.Ok), (PlannedAction.Add, RouteWriteStatus.AccessDenied),
            (PlannedAction.Remove, RouteWriteStatus.Ok)], result.Operations.Select(o => (o.Action, o.Status)));
        Assert.False(rig.Table.Has(ExecutorRig.Key(ExecutorRig.FirstDestination)));
        Assert.Empty(rig.Executor.Ledger.Owned);
        Assert.Equal(NtmStatusCode.RouteConflict, rig.Executor.Ledger.Latch?.Code);
        Assert.Equal(JournalRecordKind.BatchRolledBack, rig.Journal.Appended[^2].Kind);
        Assert.Equal(JournalRecordKind.ConflictLatched, rig.Journal.Appended[^1].Kind);
        Assert.Empty(rig.Probes.Requests);
        rig.Table.AssertInvariants();
    }

    [Fact]
    public async Task RouteVanishesAfterCreate_Blocked_NoRetry()
    {
        using var rig = new ExecutorRig();
        rig.Table.VanishAfterCreate.Add(First);
        var plan = rig.Authorize();

        var result = await rig.Executor.ApplyAsync(plan, TestContext.Current.CancellationToken);

        Assert.Equal(ExecutionOutcome.Blocked, result.Outcome);
        Assert.Equal(NtmStatusCode.RouteConflict, result.Code);
        Assert.NotNull(rig.Executor.Ledger.Latch);
        Assert.Empty(rig.Executor.Ledger.Owned);
        Assert.Empty(rig.Table.Deletes);
        Assert.Empty(rig.Probes.Requests);
        Assert.Contains(rig.Journal.Appended, r => r.Kind == JournalRecordKind.OwnershipReleased && r.Release == ReleaseReason.RemovedExternal);

        var again = await rig.Executor.ApplyAsync(plan, TestContext.Current.CancellationToken);

        Assert.Equal(ExecutionOutcome.Refused, again.Outcome);
        Assert.Equal(RefusalReason.ConflictLatched, again.Refusal);
        Assert.Single(rig.Table.Creates);
        rig.Table.AssertInvariants();
    }

    [Fact]
    public async Task AlreadyExistsRace_NotOwned_RolledBack()
    {
        using var rig = new ExecutorRig();
        rig.Table.CreateScript = r =>
        {
            if (r.Destination == Second)
            {
                rig.Table.AddForeignRoute(ExecutorRig.SecondDestination, "203.0.113.1", ExecutorRig.EthernetLuid);
            }

            return null;
        };

        var result = await rig.ApplyAsync(rig.Policy(2));

        Assert.Equal(ExecutionOutcome.RolledBack, result.Outcome);
        Assert.Equal(NtmStatusCode.RouteConflict, result.Code);
        Assert.Contains(result.Operations, o => o.Action == PlannedAction.Add && o.Status == RouteWriteStatus.AlreadyExists);
        Assert.Empty(rig.Executor.Ledger.Owned);
        Assert.Null(rig.Executor.Ledger.Latch);
        Assert.True(rig.Table.Has(ExecutorRig.Key(ExecutorRig.SecondDestination)));
        Assert.False(rig.Table.Has(ExecutorRig.Key(ExecutorRig.FirstDestination)));
        Assert.Equal(First, Assert.Single(rig.Table.Deletes).Destination);
        rig.Table.AssertInvariants();
    }

    [Fact]
    public async Task YProbeFails_RollbackReverseOrder_RouteConflict()
    {
        using var rig = new ExecutorRig();
        rig.Probes.Script("probe-y", ProbeOutcome.TcpTimeout);

        var result = await rig.ApplyAsync(rig.Policy(2));

        Assert.Equal(ExecutionOutcome.RolledBack, result.Outcome);
        Assert.Equal(NtmStatusCode.RouteConflict, result.Code);
        Assert.Equal([Second, First], rig.Table.Deletes.Select(d => d.Destination));
        Assert.Equal(ProbeOutcome.TcpTimeout, result.Verification.Single(v => v.TargetId == "probe-y").Outcome);
        Assert.Empty(rig.Executor.Ledger.Owned);
        Assert.Null(rig.Executor.Ledger.Latch);
        Assert.Equal(JournalRecordKind.BatchRolledBack, rig.Journal.Appended[^1].Kind);
        Assert.DoesNotContain(JournalRecordKind.BatchCommitted, rig.AppendedKinds);
        rig.Table.AssertInvariants();
    }

    [Fact]
    public async Task XProbeFails_EnforcementSuspected()
    {
        using var rig = new ExecutorRig();
        rig.Probes.Script("probe-x", ProbeOutcome.HttpUnexpectedStatus);

        var result = await rig.ApplyAsync();

        Assert.Equal(ExecutionOutcome.RolledBack, result.Outcome);
        Assert.Equal(NtmStatusCode.EnforcementSuspected, result.Code);
        Assert.Empty(rig.Executor.Ledger.Owned);
        Assert.False(rig.Table.Has(ExecutorRig.Key(ExecutorRig.FirstDestination)));
        rig.Table.AssertInvariants();
    }

    [Fact]
    public async Task XAndYProbesFail_YWins_RouteConflict()
    {
        using var rig = new ExecutorRig();
        rig.Probes.Script("probe-x", ProbeOutcome.TcpTimeout).Script("probe-y", ProbeOutcome.TcpTimeout);

        var result = await rig.ApplyAsync();

        Assert.Equal(NtmStatusCode.RouteConflict, result.Code);
        Assert.Equal(2, result.Verification.Count);
    }

    [Fact]
    public async Task ExpiredPlan_Refused()
    {
        using var rig = new ExecutorRig();
        var plan = rig.Authorize();
        rig.Time.Advance(RoutePlanner.AuthorizationLifetime);

        var result = await rig.Executor.ApplyAsync(plan, TestContext.Current.CancellationToken);

        Assert.Equal(ExecutionOutcome.Refused, result.Outcome);
        Assert.Equal(RefusalReason.PlanExpired, result.Refusal);
        Assert.Empty(rig.Table.Calls);
        Assert.Empty(rig.Journal.Appended);
    }

    [Theory]
    [InlineData("203.0.113.9")]
    [InlineData("203.0.113.1")]
    public async Task StalePlan_Refused_NoWrite(string foreignNextHop)
    {
        using var rig = new ExecutorRig();
        var plan = rig.Authorize();
        rig.Table.AddForeignRoute(ExecutorRig.FirstDestination, foreignNextHop, ExecutorRig.EthernetLuid);

        var result = await rig.Executor.ApplyAsync(plan, TestContext.Current.CancellationToken);

        Assert.Equal(ExecutionOutcome.Refused, result.Outcome);
        Assert.Equal(RefusalReason.StalePlan, result.Refusal);
        Assert.Empty(rig.Table.Calls);
        Assert.Empty(rig.Journal.Appended);
    }

    [Fact]
    public async Task StalePlan_IncompleteCapture_Refused_NoWrite()
    {
        using var rig = new ExecutorRig();
        var plan = rig.Authorize();
        rig.Table.CaptureComplete = false;

        var result = await rig.Executor.ApplyAsync(plan, TestContext.Current.CancellationToken);

        Assert.Equal(RefusalReason.StalePlan, result.Refusal);
        Assert.Empty(rig.Table.Calls);
    }

    [Fact]
    public async Task NextHopChanged_OwnedOldRouteIsNoConflict_RemovedThenAdded()
    {
        using var rig = new ExecutorRig();
        Assert.Equal(ExecutionOutcome.Applied, (await rig.ApplyAsync()).Outcome);
        var moved = PolicyFactory.Active(rig.Now, routeExceptions:
            [rig.Exception(PolicyFactory.RouteExceptionId, ExecutorRig.FirstDestination, "203.0.113.2")]);

        var result = await rig.ApplyAsync(moved);

        Assert.Equal(ExecutionOutcome.Applied, result.Outcome);
        Assert.Equal([PlannedAction.Remove, PlannedAction.Add], result.Operations.Select(o => o.Action));
        Assert.False(rig.Table.Has(ExecutorRig.Key(ExecutorRig.FirstDestination)));
        Assert.True(rig.Table.Has(ExecutorRig.Key(ExecutorRig.FirstDestination, "203.0.113.2")));
        Assert.Equal(ExecutorRig.Key(ExecutorRig.FirstDestination, "203.0.113.2"), Assert.Single(rig.Executor.Ledger.Owned).Key);
        rig.Table.AssertInvariants();
    }

    [Fact]
    public async Task ForeignRoutesUntouched()
    {
        using var rig = new ExecutorRig();
        rig.Table.AddForeignRoute("172.16.0.0/12", "203.0.113.1", ExecutorRig.EthernetLuid);
        rig.Table.AddForeignRoute("10.50.0.0/16", "203.0.113.1", ExecutorRig.EthernetLuid, 25);
        var before = rig.Table.Routes;

        var result = await rig.ApplyAsync(rig.Policy(2));

        Assert.Equal(ExecutionOutcome.Applied, result.Outcome);
        var after = rig.Table.Routes;
        Assert.All(before, route => Assert.Contains(route, after));
        Assert.Equal(new HashSet<Cidr> { First, Second }, after.Except(before).Select(r => r.Destination).ToHashSet());
        Assert.Empty(rig.Table.Deletes);
        rig.Table.AssertInvariants();
    }

    [Fact]
    public async Task ConcurrentApply_SecondRefusedBusy()
    {
        using var rig = new ExecutorRig();
        rig.Probes.Gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var plan = rig.Authorize();
        var first = rig.Executor.ApplyAsync(plan, TestContext.Current.CancellationToken);
        await rig.Probes.Entered.Task.WaitAsync(TestContext.Current.CancellationToken);

        var second = await rig.Executor.ApplyAsync(plan, TestContext.Current.CancellationToken);

        Assert.Equal(ExecutionOutcome.Refused, second.Outcome);
        Assert.Equal(RefusalReason.Busy, second.Refusal);
        rig.Probes.Gate.SetResult();
        Assert.Equal(ExecutionOutcome.Applied, (await first).Outcome);
        Assert.Single(rig.Table.Creates);
    }

    [Fact]
    public async Task Cancelled_AfterWrite_RollsBackBeforeRethrowing()
    {
        using var rig = new ExecutorRig();
        rig.Probes.Gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        var apply = rig.Executor.ApplyAsync(rig.Authorize(), cts.Token);
        await rig.Probes.Entered.Task.WaitAsync(TestContext.Current.CancellationToken);

        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => apply);
        Assert.False(rig.Table.Has(ExecutorRig.Key(ExecutorRig.FirstDestination)));
        Assert.Empty(rig.Executor.Ledger.Owned);
        Assert.Equal(JournalRecordKind.BatchRolledBack, rig.Journal.Appended[^1].Kind);
        rig.Table.AssertInvariants();
    }

    [Fact]
    public async Task UnhealthyJournal_Refused_NothingAppendedNothingWritten()
    {
        using var rig = new ExecutorRig();
        rig.Journal.Issue = JournalIssue.CorruptLine;

        var result = await rig.ApplyAsync();

        Assert.Equal(RefusalReason.JournalUnhealthy, result.Refusal);
        Assert.Empty(rig.Table.Calls);
        Assert.Equal(0, rig.Journal.AppendAttempts);
    }

    [Theory]
    [InlineData("0.0.0.0/0", "203.0.113.1")]
    [InlineData("0.0.0.0/1", "203.0.113.1")]
    [InlineData("128.0.0.0/1", "203.0.113.1")]
    [InlineData("10.0.0.0/7", "203.0.113.1")]
    [InlineData("127.0.0.0/8", "203.0.113.1")]
    [InlineData("224.0.0.0/4", "203.0.113.1")]
    [InlineData("2001:db8::/32", "203.0.113.1")]
    [InlineData("::/0", "203.0.113.1")]
    [InlineData("10.99.0.0/16", "fe80::1")]
    public async Task TamperedPlan_AddThatBreaksAnInvariant_RefusedBeforeAnyWrite(string destination, string nextHop)
    {
        using var rig = new ExecutorRig();
        var plan = rig.Tamper(rig.Authorize(), ExecutorRig.Op(PlannedAction.Add, ExecutorRig.Key(destination, nextHop)));

        var result = await rig.Executor.ApplyAsync(plan, TestContext.Current.CancellationToken);

        Assert.Equal(ExecutionOutcome.Refused, result.Outcome);
        Assert.Equal(RefusalReason.InvariantViolated, result.Refusal);
        Assert.Empty(rig.Table.Calls);
        Assert.Empty(rig.Journal.Appended);
        Assert.Equal(0, rig.Table.Captures);
    }

    [Theory]
    [InlineData(PlannedAction.Keep)]
    [InlineData(PlannedAction.SkipPreexisting)]
    [InlineData(PlannedAction.Inactive)]
    [InlineData(PlannedAction.Reject)]
    public async Task TamperedPlan_ActionOtherThanAddOrRemove_Refused(PlannedAction action)
    {
        using var rig = new ExecutorRig();
        var plan = rig.Tamper(rig.Authorize(), ExecutorRig.Op(action, ExecutorRig.Key(ExecutorRig.FirstDestination)));

        var result = await rig.Executor.ApplyAsync(plan, TestContext.Current.CancellationToken);

        Assert.Equal(RefusalReason.InvariantViolated, result.Refusal);
        Assert.Empty(rig.Table.Calls);
    }

    [Fact]
    public async Task TamperedPlan_AddOfAKeyTheLedgerAlreadyOwns_RefusedBeforeAnyWrite_LedgerStaysHealthy()
    {
        using var rig = new ExecutorRig();
        Assert.Equal(ExecutionOutcome.Applied, (await rig.ApplyAsync()).Outcome);
        var creates = rig.Table.Creates.Count();
        var appended = rig.Journal.Appended.Count;
        var plan = rig.Tamper(rig.Authorize(rig.Policy(2)),
            ExecutorRig.Op(PlannedAction.Add, ExecutorRig.Key(ExecutorRig.FirstDestination)));

        var result = await rig.Executor.ApplyAsync(plan, TestContext.Current.CancellationToken);

        Assert.Equal(RefusalReason.InvariantViolated, result.Refusal);
        Assert.Equal(creates, rig.Table.Creates.Count());
        Assert.Equal(appended, rig.Journal.Appended.Count);
        Assert.True(rig.Executor.Ledger.Healthy);
        Assert.Equal(RollbackOutcome.Completed, (await rig.Executor.RollbackOwnedAsync(null, TestContext.Current.CancellationToken)).Outcome);
    }

    [Fact]
    public async Task TamperedPlan_RemoveOfARouteWeDoNotOwn_Refused()
    {
        using var rig = new ExecutorRig();
        rig.Table.AddForeignRoute("172.16.0.0/12", "203.0.113.1", ExecutorRig.EthernetLuid);
        var plan = rig.Tamper(rig.Authorize(), ExecutorRig.Op(PlannedAction.Remove, ExecutorRig.Key("172.16.0.0/12")));

        var result = await rig.Executor.ApplyAsync(plan, TestContext.Current.CancellationToken);

        Assert.Equal(RefusalReason.InvariantViolated, result.Refusal);
        Assert.Empty(rig.Table.Calls);
        Assert.Empty(rig.Journal.Appended);
    }

    [Fact]
    public async Task PlanWithoutOperations_NothingToDo_NoJournalNoWrite()
    {
        using var rig = new ExecutorRig();
        var plan = rig.Tamper(rig.Authorize());

        var result = await rig.Executor.ApplyAsync(plan, TestContext.Current.CancellationToken);

        Assert.Equal(ExecutionOutcome.NothingToDo, result.Outcome);
        Assert.Empty(rig.Table.Calls);
        Assert.Empty(rig.Journal.Appended);
    }

    // M6: no path creates a default or catch-all route. Every prefix length of representative IPv4 and IPv6 bases goes through the
    // planner (Authorize) and, as a hostile plan, straight into the executor; the table must never see /0, a prefix < 8 or IPv6.
    [Fact]
    public async Task NoInputCanMakeTheWriterCreateACatchAllOrIpv6Route()
    {
        string[] bases =
        [
            "0.0.0.0", "10.0.0.0", "64.0.0.0", "128.0.0.0", "172.16.0.0", "192.0.2.0", "198.51.100.0", "203.0.113.0", "224.0.0.0",
            "255.255.255.255", "::", "2000::", "2001:db8::", "fe80::",
        ];
        var applied = 0;
        foreach (var text in bases)
        {
            var address = IPAddress.Parse(text);
            var maxPrefix = address.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
            for (var prefix = 0; prefix <= maxPrefix; prefix += maxPrefix == 32 ? 1 : 8)
            {
                var destination = Cidr.FromAddress(address, prefix);
                using var viaPlanner = new ExecutorRig();
                var policy = PolicyFactory.Active(viaPlanner.Now, routeExceptions:
                    [viaPlanner.Exception(PolicyFactory.RouteExceptionId, destination.ToString())]);
                if (viaPlanner.TryAuthorize(policy) is { } authorized)
                {
                    var result = await viaPlanner.Executor.ApplyAsync(authorized, TestContext.Current.CancellationToken);
                    applied += result.Outcome == ExecutionOutcome.Applied ? 1 : 0;
                }

                viaPlanner.Table.AssertInvariants();
                Assert.All(viaPlanner.Table.Creates, c => Assert.True(c.Destination.IsIpv4 && c.Destination.PrefixLength >= 8));

                using var hostile = new ExecutorRig();
                var hostilePlan = hostile.Tamper(hostile.Authorize(), ExecutorRig.Op(PlannedAction.Add, new RouteKey(
                    PolicyFactory.ApprovedInterfaceId, destination, IPAddress.Parse("203.0.113.1"))));
                var hostileResult = await hostile.Executor.ApplyAsync(hostilePlan, TestContext.Current.CancellationToken);
                hostile.Table.AssertInvariants();
                if (!destination.IsIpv4 || destination.PrefixLength < RouteSafety.MinIpv4PrefixLength)
                {
                    Assert.Equal(RefusalReason.InvariantViolated, hostileResult.Refusal);
                    Assert.Empty(hostile.Table.Creates);
                }
            }
        }

        Assert.True(applied > 0, "the loop must reach the writer at least once, or it proves nothing");
    }
}
