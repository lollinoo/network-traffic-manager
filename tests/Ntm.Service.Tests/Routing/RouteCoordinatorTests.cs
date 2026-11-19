using System.Net;
using System.Reflection;
using Microsoft.Extensions.Time.Testing;
using Ntm.Core.Codes;
using Ntm.Core.Execution;
using Ntm.Core.Inventory;
using Ntm.Core.Net;
using Ntm.Core.Policy;
using Ntm.Core.Ports;
using Ntm.Core.Routing;
using Ntm.Core.Vpn;
using Ntm.Service.Routing;
using Ntm.Service.Tests.Builders;
using Ntm.Service.Tests.Fakes;

namespace Ntm.Service.Tests.Routing;

// RouteCoordinator is the only holder of the executor (D16): every apply re-runs RoutePlanner.Authorize on a fresh context, and
// the executor is reached only through an authorized plan. Real Core planner/executor over the in-memory route table.
public sealed class RouteCoordinatorTests : IDisposable
{
    private static readonly AdminOverrides Open = new(false, PolicyMode.ApprovedRoutes);
    private static readonly AdminOverrides KillSwitchOn = new(true, PolicyMode.ApprovedRoutes);
    private static readonly DateTimeOffset Boot = SnapshotBuilder.DefaultNowUtc.AddDays(-1);

    private readonly FakeTimeProvider _time = new(SnapshotBuilder.DefaultNowUtc);
    private readonly FakeRouteTable _table;
    private readonly InMemoryRouteJournal _journal = new();
    private readonly FakeProbeRunner _probes;
    private readonly FakeNetworkInventory _inventory;
    private readonly ValidatedPolicy _policy;
    private readonly RouteCoordinator _coordinator;

    public RouteCoordinatorTests()
    {
        _table = new FakeRouteTable(_time);
        _probes = new FakeProbeRunner(_time);
        _inventory = new FakeNetworkInventory(_time, _table);
        _policy = LoadPolicy(PolicyJsonBuilder.Active(_time.GetUtcNow()));
        _coordinator = NewCoordinator();
    }

    public void Dispose() => _coordinator.Dispose();

    [Fact]
    public async Task ApplyAsync_GateOpen_AppliesAndOwnsTheRoute()
    {
        var result = await _coordinator.ApplyAsync(await CaptureAsync(), _policy, () => Context(), TestContext.Current.CancellationToken);

        Assert.Equal(ExecutionOutcome.Applied, result.Outcome);
        var owned = Assert.Single(_coordinator.Ledger.Owned);
        Assert.Equal(PolicyJsonBuilder.RouteExceptionId, owned.ExceptionId);
        var create = Assert.Single(_table.Calls);
        Assert.Equal(RouteCallKind.Create, create.Kind);
        Assert.Equal(Cidr.Parse(PolicyJsonBuilder.RouteDestination), create.Request.Destination);
        Assert.Equal(IPAddress.Parse(SnapshotBuilder.PhysicalGateway), create.Request.NextHop);
        _table.AssertInvariants();
    }

    [Fact]
    public async Task ApplyAsync_KillSwitchFlippedAtRecheck_RefusesAndNeverCallsTheExecutor()
    {
        var snapshot = await CaptureAsync();
        Assert.True(new RoutePlanner().Preview(snapshot, _policy, Context()).Gate.IsOpen);
        var contexts = 0;

        var result = await _coordinator.ApplyAsync(snapshot, _policy, () =>
        {
            contexts++;
            return Context(admin: KillSwitchOn);
        }, TestContext.Current.CancellationToken);

        Assert.Equal(1, contexts);
        Assert.Equal(ExecutionOutcome.Refused, result.Outcome);
        Assert.Equal(NtmStatusCode.NoApproval, result.Code);
        Assert.Empty(result.Operations);
        AssertExecutorUntouched();
    }

    [Fact]
    public async Task ApplyAsync_VpnUnknownInFreshContext_RefusesWithTheGateCodeAndWritesNothing()
    {
        var result = await _coordinator.ApplyAsync(await CaptureAsync(), _policy,
            () => Context(vpn: VpnAssessment.Unknown(VpnEvidence.SnapshotIncomplete)), TestContext.Current.CancellationToken);

        Assert.Equal(ExecutionOutcome.Refused, result.Outcome);
        Assert.Equal(NtmStatusCode.VpnStateUnknown, result.Code);
        AssertExecutorUntouched();
    }

    [Fact]
    public async Task ApplyAsync_AuthorizationExpiredAtRecheckTime_RefusesAndWritesNothing()
    {
        var late = _time.GetUtcNow().AddDays(31);

        var result = await _coordinator.ApplyAsync(await CaptureAsync(), _policy, () => Context(now: late), TestContext.Current.CancellationToken);

        Assert.Equal(ExecutionOutcome.Refused, result.Outcome);
        AssertExecutorUntouched();
    }

    [Fact]
    public async Task ApplyAsync_ContextIsBuiltAtApplyTime_NotBeforeTheCall()
    {
        var snapshot = await CaptureAsync();
        var open = true;
        PlanningContext Fresh() => Context(admin: open ? Open : KillSwitchOn);

        // The preview was open; the situation changes before the apply call and the coordinator must see the change.
        Assert.True(new RoutePlanner().Preview(snapshot, _policy, Fresh()).Gate.IsOpen);
        open = false;
        var result = await _coordinator.ApplyAsync(snapshot, _policy, Fresh, TestContext.Current.CancellationToken);

        Assert.Equal(ExecutionOutcome.Refused, result.Outcome);
        AssertExecutorUntouched();
    }

    [Fact]
    public async Task ApplyAsync_AlreadyApplied_ReportsNothingToDoAndWritesNothingMore()
    {
        await _coordinator.ApplyAsync(await CaptureAsync(), _policy, () => Context(), TestContext.Current.CancellationToken);

        var result = await _coordinator.ApplyAsync(await CaptureAsync(), _policy, () => Context(), TestContext.Current.CancellationToken);

        Assert.Equal(ExecutionOutcome.NothingToDo, result.Outcome);
        Assert.Single(_table.Calls);
        Assert.Single(_coordinator.Ledger.Owned);
        _table.AssertInvariants();
    }

    [Fact]
    public async Task RollbackAsync_DeletesOnlyOwnedRoutes()
    {
        _table.SeedForeign(SnapshotBuilder.PhysicalLuid, "10.0.0.0/8", SnapshotBuilder.PhysicalGateway);
        await _coordinator.ApplyAsync(await CaptureAsync(), _policy, () => Context(), TestContext.Current.CancellationToken);

        var result = await _coordinator.RollbackAsync(null, TestContext.Current.CancellationToken);

        Assert.Equal(RollbackOutcome.Completed, result.Outcome);
        Assert.Empty(_coordinator.Ledger.Owned);
        var delete = Assert.Single(_table.Calls, c => c.Kind == RouteCallKind.Delete);
        Assert.Equal(Cidr.Parse(PolicyJsonBuilder.RouteDestination), delete.Request.Destination);
        Assert.Contains(_table.Routes, r => r.Destination == Cidr.Parse("10.0.0.0/8"));
        Assert.DoesNotContain(_table.Routes, r => r.Destination == Cidr.Parse(PolicyJsonBuilder.RouteDestination));
        _table.AssertInvariants();
    }

    [Fact]
    public async Task RollbackAsync_NothingOwned_ReportsNothingOwnedAndWritesNothing()
    {
        var result = await _coordinator.RollbackAsync(null, TestContext.Current.CancellationToken);

        Assert.Equal(RollbackOutcome.NothingOwned, result.Outcome);
        Assert.Empty(_table.Calls);
    }

    [Fact]
    public async Task ApplyAsync_ConflictLatched_NeverCreatesTheRouteAgain()
    {
        await _coordinator.ApplyAsync(await CaptureAsync(), _policy, () => Context(), TestContext.Current.CancellationToken);
        _table.SimulateExternalRemoval(PolicyJsonBuilder.RouteDestination);
        await _coordinator.LatchConflictAsync(NtmStatusCode.RouteConflict, _policy.PolicyId, _policy.Revision, TestContext.Current.CancellationToken);

        var result = await _coordinator.ApplyAsync(await CaptureAsync(), _policy, () => Context(), TestContext.Current.CancellationToken);

        Assert.Equal(ExecutionOutcome.Refused, result.Outcome);
        Assert.NotNull(_coordinator.Ledger.Latch);
        Assert.Single(_table.Calls, c => c.Kind == RouteCallKind.Create);
        _table.AssertInvariants();
    }

    [Fact]
    public async Task TryClearLatchAsync_NewerRevision_ClearsTheLatchAndTheNextApplyProceeds()
    {
        await _coordinator.LatchConflictAsync(NtmStatusCode.EnforcementSuspected, _policy.PolicyId, _policy.Revision, TestContext.Current.CancellationToken);
        var blocked = await _coordinator.ApplyAsync(await CaptureAsync(), _policy, () => Context(), TestContext.Current.CancellationToken);

        var cleared = await _coordinator.TryClearLatchAsync(_policy.PolicyId, _policy.Revision + 1, TestContext.Current.CancellationToken);
        var applied = await _coordinator.ApplyAsync(await CaptureAsync(), _policy, () => Context(), TestContext.Current.CancellationToken);

        Assert.Equal(ExecutionOutcome.Refused, blocked.Outcome);
        Assert.True(cleared);
        Assert.Null(_coordinator.Ledger.Latch);
        Assert.Equal(ExecutionOutcome.Applied, applied.Outcome);
        _table.AssertInvariants();
    }

    [Fact]
    public async Task Reconcile_RouteRemovedByTheVpnClient_ReportsRemovedExternalAndRecordGoneKeepsOwnership()
    {
        await _coordinator.ApplyAsync(await CaptureAsync(), _policy, () => Context(), TestContext.Current.CancellationToken);
        _table.SimulateExternalRemoval(PolicyJsonBuilder.RouteDestination);

        var findings = _coordinator.Reconcile(await CaptureAsync(), Boot);
        await _coordinator.RecordGoneAsync(findings, TestContext.Current.CancellationToken);

        var finding = Assert.Single(findings);
        Assert.Equal(OwnedRouteStatus.RemovedExternal, finding.Status);
        Assert.Single(_coordinator.Ledger.Owned);
        Assert.Single(_table.Calls);
        _table.AssertInvariants();
    }

    [Fact]
    public async Task RecordGoneAsync_InterfaceVanished_ReleasesOwnershipWithoutAnyWrite()
    {
        await _coordinator.ApplyAsync(await CaptureAsync(), _policy, () => Context(), TestContext.Current.CancellationToken);
        var withoutPhysical = await CaptureAsync();
        withoutPhysical = withoutPhysical with { Interfaces = [.. withoutPhysical.Interfaces.Where(i => i.Id != SnapshotBuilder.PhysicalId)] };

        var findings = _coordinator.Reconcile(withoutPhysical, Boot);
        await _coordinator.RecordGoneAsync(findings, TestContext.Current.CancellationToken);

        Assert.Equal(OwnedRouteStatus.RemovedWithInterface, Assert.Single(findings).Status);
        Assert.Empty(_coordinator.Ledger.Owned);
        Assert.Single(_table.Calls);
        _table.AssertInvariants();
    }

    [Fact]
    public async Task RecoverAsync_FreshCoordinatorOverTheSameJournal_RestoresTheOwnedRoute()
    {
        await _coordinator.ApplyAsync(await CaptureAsync(), _policy, () => Context(), TestContext.Current.CancellationToken);
        using var restarted = NewCoordinator();

        var recovery = await restarted.RecoverAsync(await CaptureAsync(), Boot, TestContext.Current.CancellationToken);

        Assert.False(recovery.UncommittedBatchPresent);
        Assert.Single(restarted.Ledger.Owned);
        Assert.Single(_table.Calls);
        _table.AssertInvariants();
    }

    [Fact]
    public void Constructor_NullDependency_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => new RouteCoordinator(null!, _table, _journal, _probes, new RoutePlanner(), _time));
        Assert.Throws<ArgumentNullException>(() => new RouteCoordinator(_inventory, null!, _journal, _probes, new RoutePlanner(), _time));
        Assert.Throws<ArgumentNullException>(() => new RouteCoordinator(_inventory, _table, null!, _probes, new RoutePlanner(), _time));
        Assert.Throws<ArgumentNullException>(() => new RouteCoordinator(_inventory, _table, _journal, null!, new RoutePlanner(), _time));
        Assert.Throws<ArgumentNullException>(() => new RouteCoordinator(_inventory, _table, _journal, _probes, null!, _time));
        Assert.Throws<ArgumentNullException>(() => new RouteCoordinator(_inventory, _table, _journal, _probes, new RoutePlanner(), null!));
    }

    [Fact]
    public void RouteCoordinator_ExposesNoMemberOfExecutorType()
    {
        const BindingFlags All = BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly;
        var exposed = typeof(RouteCoordinator).GetMembers(All).Where(m => m switch
        {
            PropertyInfo p => typeof(IApprovedRouteExecutor).IsAssignableFrom(p.PropertyType),
            MethodInfo method => typeof(IApprovedRouteExecutor).IsAssignableFrom(method.ReturnType),
            _ => false,
        });

        Assert.Empty(exposed);
    }

    private static ValidatedPolicy LoadPolicy(byte[] json)
    {
        var result = PolicyLoader.Load(new PolicySourceData(PolicySourceStatus.Ok, json, SignatureStatus.NotPresent), null, SnapshotBuilder.DefaultNowUtc);
        Assert.True(result.IsValid, string.Join("; ", result.Issues.Select(i => $"{i.Code} {i.Path}")));
        return result.Policy!;
    }

    private RouteCoordinator NewCoordinator() => new(_inventory, _table, _journal, _probes, new RoutePlanner(), _time);

    private Task<NetworkSnapshot> CaptureAsync() =>
        _inventory.CaptureAsync(CaptureOptions.RoutesAndInterfacesOnly(ExecutionContextKind.Service), TestContext.Current.CancellationToken);

    // A fresh context at "now" with the VPN assessed from the healthy picture; each override simulates a change since the plan.
    private PlanningContext Context(AdminOverrides? admin = null, VpnAssessment? vpn = null, DateTimeOffset? now = null)
    {
        var assessment = vpn ?? new VpnAssessor(VpnIdentity.From(_policy)).Assess(new SnapshotBuilder().AtUtc(_time.GetUtcNow()).Build());
        return new PlanningContext(assessment, admin ?? Open, _coordinator.Ledger, 1, now ?? _time.GetUtcNow());
    }

    private void AssertExecutorUntouched()
    {
        Assert.Empty(_table.Calls);
        Assert.Empty(_journal.Records);
        Assert.Equal(0, _journal.AppendAttempts);
        Assert.Empty(_probes.Calls);
        Assert.Empty(_coordinator.Ledger.Owned);
        _table.AssertInvariants();
    }
}
