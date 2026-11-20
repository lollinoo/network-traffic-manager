using System.Globalization;
using System.Net;
using System.ServiceProcess;
using System.Text.Json.Nodes;
using Ntm.Core.Codes;
using Ntm.Core.Execution;
using Ntm.Core.Inventory;
using Ntm.Core.Policy;
using Ntm.Core.Routing;
using Ntm.Core.State;
using Ntm.Core.Vpn;
using Ntm.Service.Audit;
using Ntm.Service.Hosting;
using Ntm.Service.Orchestration;
using Ntm.Service.Probes;
using Ntm.Service.Routing;
using Ntm.Service.Snapshots;
using Ntm.Service.Tests.Builders;
using Ntm.Service.Tests.Fakes;
using Ntm.Service.Tests.Harness;

namespace Ntm.Service.Tests.Qa;

// QA scenario sequences over the real ServiceOrchestrator (SPEC 4.1, 12; T01-T10, T19, T21). They add the edges the per-feature
// suites leave out: debounce boundaries, VPN flapping, DHCP moves, revocation racing an apply, expiry variants, latch persistence
// across restart and reboot, Unknown VPN, Degraded recovery, and the console-mode refusing writer under the orchestrator.
public class OrchestratorScenarioTests
{
    private static int Creates(ServiceHarness h) => h.Table.Calls.Count(c => c.Kind == RouteCallKind.Create);

    private static int Deletes(ServiceHarness h) => h.Table.Calls.Count(c => c.Kind == RouteCallKind.Delete);

    private static string Utc(DateTimeOffset value) => value.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);

    private static byte[] ExpiringAt(DateTimeOffset now, DateTimeOffset until, long revision = 1) =>
        PolicyJsonBuilder.Active(now, revision)
            .With("/authorization/validUntilUtc", JsonValue.Create(Utc(until)))
            .With("/network/routeExceptions/0/validUntilUtc", JsonValue.Create(Utc(until)));

    private static async Task<ServiceHarness> HealthyAsync()
    {
        var h = new ServiceHarness();
        h.UseActivePolicy();
        await h.StartStableAsync();
        Assert.Equal(ServiceState.Healthy, h.Status.State);
        return h;
    }

    // Healthy, and the apply is older than the 60 s window in which a VPN end reads as enforcement (SPEC 4.1).
    private static async Task<ServiceHarness> SettledHealthyAsync()
    {
        var h = await HealthyAsync();
        await h.AdvanceAsync(TimeSpan.FromSeconds(61));
        Assert.Equal(ServiceState.Healthy, h.Status.State);
        return h;
    }

    // ---- VPN connect, disconnect, reconnect with debounce (T01, T09) ----

    [Fact]
    public async Task VpnFlap_DisconnectReconnectInsideTheConfirmWindow_GateClosesThenReopensWithoutNewSession()
    {
        await using var h = await SettledHealthyAsync();
        var session = h.Status.VpnSessionGeneration;

        h.UseVpnDisconnected();
        await h.NetworkChangedAsync();

        // The unconfirmed change already closes the gate (fail-safe), but the stable state is still the old one.
        Assert.Equal(ServiceState.AwaitingApproval, h.Status.State);
        Assert.Equal(VpnState.Connected, h.Status.StableVpn);
        Assert.Equal(0, h.Status.OwnedRouteCount);
        Assert.Equal(1, Deletes(h));

        await h.AdvanceAsync(TimeSpan.FromSeconds(1));
        h.UseVpnConnected();
        await h.NetworkChangedAsync();
        await h.AdvanceAsync(h.Options.VpnConfirmDelay);

        Assert.Equal(ServiceState.Healthy, h.Status.State);
        Assert.Equal(VpnState.Connected, h.Status.StableVpn);
        Assert.Equal(session, h.Status.VpnSessionGeneration);
        Assert.Equal(2, Creates(h));
        Assert.Equal(1, Deletes(h));
        Assert.Null(h.Coordinator.Ledger.Latch);
        Assert.Empty(h.Events(1302));
    }

    [Fact]
    public async Task VpnReconnect_AfterAConfirmedDisconnect_AppliesExactlyAtTheDebounceBoundary()
    {
        await using var h = await SettledHealthyAsync();
        var session = h.Status.VpnSessionGeneration;
        h.UseVpnDisconnected();
        await h.NetworkChangedAsync();
        await h.AdvanceAsync(h.Options.VpnConfirmDelay);
        Assert.Equal(VpnState.Disconnected, h.Status.StableVpn);
        Assert.Equal(ServiceState.AwaitingApproval, h.Status.State);

        h.UseVpnConnected();
        await h.NetworkChangedAsync();
        Assert.Equal(1, Creates(h));

        await h.AdvanceAsync(h.Options.VpnConfirmDelay - TimeSpan.FromMilliseconds(1));
        Assert.Equal(1, Creates(h));
        Assert.Equal(VpnState.Disconnected, h.Status.StableVpn);

        await h.AdvanceAsync(TimeSpan.FromMilliseconds(1));

        Assert.Equal(ServiceState.Healthy, h.Status.State);
        Assert.Equal(2, Creates(h));
        Assert.Equal(session + 1, h.Status.VpnSessionGeneration);
    }

    [Fact]
    public async Task VpnFlapping_FasterThanTheConfirmDelay_NeverWritesARoute()
    {
        await using var h = new ServiceHarness();
        h.UseActivePolicy();
        h.UseVpnDisconnected();
        await h.StartStableAsync();
        Assert.Equal(VpnState.Disconnected, h.Status.StableVpn);

        for (var i = 0; i < 10; i++)
        {
            h.UseVpnConnected();
            await h.NetworkChangedAsync();
            await h.AdvanceAsync(TimeSpan.FromSeconds(1));
            h.UseVpnDisconnected();
            await h.NetworkChangedAsync();
            await h.AdvanceAsync(TimeSpan.FromSeconds(1));
        }

        Assert.Equal(VpnState.Disconnected, h.Status.StableVpn);
        Assert.Equal(ServiceState.AwaitingApproval, h.Status.State);
        Assert.Empty(h.Table.Calls);
        Assert.Empty(h.Journal.Records);
    }

    // ---- DHCP and interface changes (T08) ----

    [Fact]
    public async Task Dhcp_LeaseRenewedInTheSameSubnet_WritesNothingAndStaysHealthy()
    {
        await using var h = await SettledHealthyAsync();
        var calls = h.Table.Calls.Count;

        h.Inventory.Returns(new SnapshotBuilder().EditPhysical(i => i with { Addresses = [new InterfaceAddress(IPAddress.Parse("203.0.113.77"), 24)] }).Build());
        await h.NetworkChangedAsync();

        Assert.Equal(ServiceState.Healthy, h.Status.State);
        Assert.Equal(1, h.Status.OwnedRouteCount);
        Assert.Equal(calls, h.Table.Calls.Count);
    }

    [Fact]
    public async Task Dhcp_InterfaceMovesToAnotherNetwork_TheOsDropsTheRoute_OwnershipReleasedWithoutDeleteThenAppliedAgainWhenTheDomainNetworkReturns()
    {
        await using var h = await SettledHealthyAsync();

        // A new lease in another subnet: the OS removes the route whose next hop is no longer on link.
        h.Table.SimulateExternalRemoval(PolicyJsonBuilder.RouteDestination);
        h.Inventory.Returns(new SnapshotBuilder().EditPhysical(i => i with
        {
            Addresses = [new InterfaceAddress(IPAddress.Parse("198.18.0.10"), 24)],
            Gateways = [IPAddress.Parse("198.18.0.1")],
            DnsServers = [IPAddress.Parse("198.18.0.2")],
            DnsSuffix = "hotel.example.invalid",
            Category = NetworkCategory.Public,
        }).Build());
        await h.NetworkChangedAsync();

        Assert.Equal(ServiceState.AwaitingApproval, h.Status.State);
        Assert.Equal(0, h.Status.OwnedRouteCount);
        Assert.Equal(0, Deletes(h));
        Assert.Null(h.Coordinator.Ledger.Latch);
        Assert.Empty(h.Events(1302));
        Assert.Contains(h.Events(1100), r => r.Context.GetValueOrDefault("reason") == "RemovedWithInterface");

        h.UseVpnConnected();
        await h.NetworkChangedAsync();

        Assert.Equal(ServiceState.Healthy, h.Status.State);
        Assert.Equal(2, Creates(h));
        Assert.Equal(0, Deletes(h));
    }

    [Fact]
    public async Task Dhcp_ProfileTurnsPublicWithTheSameAddressing_GateClosesAndTheOwnedRouteIsRolledBack()
    {
        await using var h = await SettledHealthyAsync();

        h.Inventory.Returns(new SnapshotBuilder().EditPhysical(i => i with { Category = NetworkCategory.Public }).Build());
        await h.NetworkChangedAsync();

        Assert.Equal(ServiceState.AwaitingApproval, h.Status.State);
        Assert.Equal(0, h.Status.OwnedRouteCount);
        Assert.Equal(1, Deletes(h));
        Assert.Null(h.Coordinator.Ledger.Latch);
        Assert.Empty(h.Events(1302));
        Assert.Contains(h.Events(1400), r => r.Code == "ROLLBACK_COMPLETED");

        h.UseVpnConnected();
        await h.NetworkChangedAsync();

        Assert.Equal(ServiceState.Healthy, h.Status.State);
        Assert.Equal(2, Creates(h));
        Assert.Equal(1, Deletes(h));
    }

    // A policy poll or an expiry batch takes no new capture; the route written by the previous batch is in the live table, so two such
    // batches in a row must never read it as removed by someone else (T05 latches only on a real removal).
    [Fact]
    public async Task PolicyPolls_TwiceAfterTheApplyWithoutAnyNetworkChange_NeverLatchANonexistentConflict()
    {
        await using var h = await SettledHealthyAsync();

        await h.PollAsync();
        await h.PollAsync();
        await h.PollAsync();

        Assert.Equal(ServiceState.Healthy, h.Status.State);
        Assert.Null(h.Coordinator.Ledger.Latch);
        Assert.Empty(h.Events(1302));
        Assert.Equal(1, Creates(h));
        Assert.Equal(0, Deletes(h));
    }


    [Fact]
    public async Task Dhcp_NewNetworkWhileTheVpnIsDown_NeverAppliesAnything()
    {
        await using var h = new ServiceHarness();
        h.UseActivePolicy();
        h.UseVpnDisconnected();
        await h.StartStableAsync();

        h.Inventory.Returns(new SnapshotBuilder().VpnDown().EditPhysical(i => i with { Addresses = [new InterfaceAddress(IPAddress.Parse("203.0.113.99"), 24)] }).Build());
        await h.NetworkChangedAsync();
        await h.AdvanceAsync(h.Options.VpnConfirmDelay);

        Assert.Equal(ServiceState.AwaitingApproval, h.Status.State);
        Assert.Empty(h.Table.Calls);
    }

    // ---- Sleep and resume (T09) ----

    [Fact]
    public async Task Resume_WhileConflictLatched_StaysBlockedAndNeverRetries()
    {
        await using var h = new ServiceHarness();
        h.UseActivePolicy();
        h.Table.DenyNextAdd();
        await h.StartStableAsync();
        Assert.Equal(ServiceState.Blocked, h.Status.State);
        using var power = new PowerSignalSource(h.Inbox, h.Time, h.Options.ResumeDebounce);

        power.Post(PowerBroadcastStatus.Suspend);
        await h.AdvanceAsync(TimeSpan.Zero);
        power.Post(PowerBroadcastStatus.ResumeSuspend);
        await h.AdvanceAsync(h.Options.ResumeDebounce);
        await h.AdvanceAsync(h.Options.VpnConfirmDelay);

        Assert.Equal(ServiceState.Blocked, h.Status.State);
        Assert.NotNull(h.Coordinator.Ledger.Latch);
        Assert.Equal(1, Creates(h));
    }

    [Fact]
    public async Task Resume_WithTheTunnelGoneAfterTheSleep_RollsBackWithoutLatchingAndStaysUnapplied()
    {
        await using var h = await SettledHealthyAsync();
        using var power = new PowerSignalSource(h.Inbox, h.Time, h.Options.ResumeDebounce);
        power.Post(PowerBroadcastStatus.Suspend);
        await h.AdvanceAsync(TimeSpan.Zero);

        h.UseVpnDisconnected();
        power.Post(PowerBroadcastStatus.ResumeAutomatic);
        await h.AdvanceAsync(h.Options.ResumeDebounce);

        Assert.Equal(ServiceState.AwaitingApproval, h.Status.State);
        Assert.Equal(0, h.Status.OwnedRouteCount);
        Assert.Equal(1, Deletes(h));
        Assert.Null(h.Coordinator.Ledger.Latch);

        await h.AdvanceAsync(h.Options.VpnConfirmDelay);

        Assert.Equal(VpnState.Disconnected, h.Status.StableVpn);
        Assert.Equal(1, Creates(h));
        Assert.Null(h.Coordinator.Ledger.Latch);
    }

    [Fact]
    public async Task Resume_WhileTheVpnWasDownBeforeTheSleep_NeverWritesAndReportsUnknownUntilConfirmed()
    {
        await using var h = new ServiceHarness();
        h.UseActivePolicy();
        h.UseVpnDisconnected();
        await h.StartStableAsync();
        using var power = new PowerSignalSource(h.Inbox, h.Time, h.Options.ResumeDebounce);

        power.Post(PowerBroadcastStatus.Suspend);
        await h.AdvanceAsync(TimeSpan.Zero);
        power.Post(PowerBroadcastStatus.ResumeSuspend);
        await h.AdvanceAsync(h.Options.ResumeDebounce);

        Assert.Equal(VpnState.Unknown, h.Status.StableVpn);
        Assert.Equal(ServiceState.AwaitingApproval, h.Status.State);

        await h.AdvanceAsync(h.Options.VpnConfirmDelay);

        Assert.Equal(VpnState.Disconnected, h.Status.StableVpn);
        Assert.Empty(h.Table.Calls);
    }

    [Fact]
    public async Task Resume_WhenTheOsDroppedTheRouteDuringTheSleep_NoLatchAndTheRouteIsAppliedOnceMoreWhenTheVpnIsStable()
    {
        await using var h = await SettledHealthyAsync();
        using var power = new PowerSignalSource(h.Inbox, h.Time, h.Options.ResumeDebounce);
        power.Post(PowerBroadcastStatus.Suspend);
        await h.AdvanceAsync(TimeSpan.Zero);
        h.Table.SimulateExternalRemoval(PolicyJsonBuilder.RouteDestination);

        power.Post(PowerBroadcastStatus.ResumeSuspend);
        await h.AdvanceAsync(h.Options.ResumeDebounce);
        await h.AdvanceAsync(h.Options.VpnConfirmDelay);

        Assert.Null(h.Coordinator.Ledger.Latch);
        Assert.Equal(ServiceState.Healthy, h.Status.State);
        Assert.Equal(1, h.Status.OwnedRouteCount);
        Assert.Single(h.Table.Routes, r => r.Destination == Ntm.Core.Net.Cidr.Parse(PolicyJsonBuilder.RouteDestination));
    }

    // ---- Policy reload while an apply is running (SPEC 4.1: revocation always wins) ----

    [Fact]
    public async Task KillSwitchArrivingDuringTheApply_TheAppliedRouteIsRolledBackByTheNextBatch()
    {
        await using var h = new ServiceHarness();
        h.UseActivePolicy();
        await h.StartAsync();
        var fired = false;
        h.Inventory.Returns(o =>
        {
            if (!o.IncludeVendorEvents && !fired)
            {
                fired = true;
                h.Admin.SetKillSwitch(true);
                h.Inbox.Post(TriggerKind.PolicyReload);
            }

            return new SnapshotBuilder().Build();
        });

        await h.AdvanceAsync(h.Options.VpnConfirmDelay);
        await h.PollAsync();

        Assert.True(fired);
        Assert.Equal(1, Creates(h));
        Assert.Equal(1, Deletes(h));
        Assert.Equal(ServiceState.Monitoring, h.Status.State);
        Assert.Equal(0, h.Status.OwnedRouteCount);
        Assert.DoesNotContain(h.Table.Routes, r => r.Destination == Ntm.Core.Net.Cidr.Parse(PolicyJsonBuilder.RouteDestination));
        Assert.Contains(h.Events(1400), r => r.Context.GetValueOrDefault("reason") == "KillSwitch");
    }

    [Fact]
    public async Task NewRevisionArrivingDuringTheApply_ReplacesTheRouteWithoutLeavingAnOrphan()
    {
        await using var h = new ServiceHarness();
        h.UseActivePolicy();
        await h.StartAsync();
        var fired = false;
        h.Inventory.Returns(o =>
        {
            if (!o.IncludeVendorEvents && !fired)
            {
                fired = true;
                h.Policy.Set(PolicyJsonBuilder.Active(h.Time.GetUtcNow(), revision: 2).With("/network/routeExceptions/0/nextHop", JsonValue.Create("203.0.113.5")));
                h.Inbox.Post(TriggerKind.PolicyReload);
            }

            return new SnapshotBuilder().Build();
        });

        await h.AdvanceAsync(h.Options.VpnConfirmDelay);
        await h.PollAsync();

        Assert.True(fired);
        Assert.Equal(ServiceState.Healthy, h.Status.State);
        Assert.Equal(2, h.Status.Policy!.Revision);
        Assert.Equal([RouteCallKind.Create, RouteCallKind.Delete, RouteCallKind.Create], h.Table.Calls.Select(c => c.Kind));
        var owned = Assert.Single(h.Coordinator.Ledger.Owned);
        Assert.Equal(IPAddress.Parse("203.0.113.5"), owned.Key.NextHop);
        Assert.Single(h.Table.Routes, r => r.Destination == Ntm.Core.Net.Cidr.Parse(PolicyJsonBuilder.RouteDestination));
    }

    [Fact]
    public async Task PolicyDowngrade_LowerRevisionOnDisk_FailsClosedAndRemovesTheOwnedRoute()
    {
        await using var h = new ServiceHarness();
        h.UseActivePolicy(revision: 5);
        await h.StartStableAsync();
        Assert.Equal(ServiceState.Healthy, h.Status.State);

        h.Policy.Set(PolicyJsonBuilder.Active(h.Time.GetUtcNow(), revision: 3));
        await h.PollAsync();

        Assert.Equal(ServiceState.Monitoring, h.Status.State);
        Assert.Equal(NtmStatusCode.PolicyInvalid, h.Status.Code);
        Assert.Equal(5, h.Status.Policy!.Revision);
        Assert.False(h.Status.Policy.IsValid);
        Assert.Equal(0, h.Status.OwnedRouteCount);
        Assert.Equal(1, Deletes(h));
    }

    [Theory]
    [InlineData(PolicySourceStatus.ReadError)]
    [InlineData(PolicySourceStatus.TooLarge)]
    [InlineData(PolicySourceStatus.Untrusted)]
    public async Task PolicySourceFailure_WhileHealthy_FailsClosedAndRemovesOnlyTheOwnedRoute(PolicySourceStatus failure)
    {
        await using var h = await HealthyAsync();
        h.Table.SeedForeign(SnapshotBuilder.PhysicalLuid, "10.0.0.0/8", SnapshotBuilder.PhysicalGateway);

        h.Policy.Set(failure);
        await h.PollAsync();

        Assert.Equal(ServiceState.Monitoring, h.Status.State);
        Assert.Equal(NtmStatusCode.PolicyInvalid, h.Status.Code);
        Assert.Equal(0, h.Status.OwnedRouteCount);
        Assert.Equal(1, Deletes(h));
        Assert.Contains(h.Table.Routes, r => r.Destination == Ntm.Core.Net.Cidr.Parse("10.0.0.0/8"));
    }

    // ---- Kill switch via GPO while Healthy (T19) ----

    [Fact]
    public async Task GpoKillSwitch_StaysInertAcrossVpnFlapsAndRestart_ThenReappliesWhenLifted()
    {
        await using var h = await HealthyAsync();
        h.Admin.SetKillSwitch(true);
        await h.PollAsync();
        Assert.Equal(ServiceState.Monitoring, h.Status.State);
        Assert.Equal(1, Deletes(h));

        h.UseVpnDisconnected();
        await h.NetworkChangedAsync();
        await h.AdvanceAsync(h.Options.VpnConfirmDelay);
        h.UseVpnConnected();
        await h.NetworkChangedAsync();
        await h.AdvanceAsync(h.Options.VpnConfirmDelay);
        Assert.Equal(VpnState.Connected, h.Status.StableVpn);
        Assert.Equal(ServiceState.Monitoring, h.Status.State);

        await h.RestartAsync();
        await h.AdvanceAsync(h.Options.VpnConfirmDelay);

        Assert.Equal(ServiceState.Monitoring, h.Status.State);
        Assert.True(h.Status.Policy!.KillSwitch);
        Assert.Equal(1, Creates(h));
        Assert.Equal(1, Deletes(h));

        h.Admin.SetKillSwitch(false);
        await h.PollAsync();

        Assert.Equal(ServiceState.Healthy, h.Status.State);
        Assert.Equal(2, Creates(h));
    }

    [Fact]
    public async Task GpoKillSwitch_WhileTheOwnedRouteIsAlreadyGone_RemovesNothingAndNeverLatches()
    {
        await using var h = await SettledHealthyAsync();
        h.Table.SimulateExternalRemoval(PolicyJsonBuilder.RouteDestination);

        h.Admin.SetKillSwitch(true);
        await h.PollAsync();

        Assert.Equal(ServiceState.Monitoring, h.Status.State);
        Assert.Equal(0, h.Status.OwnedRouteCount);
        Assert.Null(h.Coordinator.Ledger.Latch);
        Assert.Empty(h.Table.Violations);
    }

    // ---- Expiry timer (T19, T22) ----

    [Fact]
    public async Task Expiry_FiresOnlyOnceEvenWithLaterNetworkChangesAndPolls()
    {
        await using var h = new ServiceHarness();
        h.Admin.AllowApprovedRoutes();
        h.Policy.Set(ExpiringAt(h.Time.GetUtcNow(), h.Time.GetUtcNow().AddMinutes(10)));
        await h.StartStableAsync();
        Assert.Equal(ServiceState.Healthy, h.Status.State);

        await h.AdvanceAsync(TimeSpan.FromMinutes(10));
        await h.NetworkChangedAsync();
        await h.PollAsync();
        await h.AdvanceAsync(TimeSpan.FromMinutes(5));
        await h.NetworkChangedAsync();

        Assert.Equal(ServiceState.Monitoring, h.Status.State);
        Assert.Single(h.Events(1201), r => r.Code == "POLICY_EXPIRED");
        Assert.Equal(1, Deletes(h));
        Assert.Equal(1, Creates(h));
    }

    [Fact]
    public async Task Expiry_PolicyRefreshedBeforeTheDeadline_MovesTheDeadlineAndKeepsTheRoute()
    {
        await using var h = new ServiceHarness();
        h.Admin.AllowApprovedRoutes();
        var start = h.Time.GetUtcNow();
        h.Policy.Set(ExpiringAt(start, start.AddMinutes(10)));
        await h.StartStableAsync();

        await h.AdvanceAsync(TimeSpan.FromMinutes(5));
        h.Policy.Set(ExpiringAt(h.Time.GetUtcNow(), start.AddMinutes(60), revision: 2));
        await h.PollAsync();
        await h.AdvanceAsync(TimeSpan.FromMinutes(5) + TimeSpan.FromSeconds(2));

        Assert.Equal(ServiceState.Healthy, h.Status.State);
        Assert.Equal(0, Deletes(h));
        Assert.Empty(h.Events(1201));

        await h.AdvanceAsync(start.AddMinutes(60) - h.Time.GetUtcNow());

        Assert.Equal(ServiceState.Monitoring, h.Status.State);
        Assert.Equal(1, Deletes(h));
        Assert.Single(h.Events(1201), r => r.Code == "POLICY_EXPIRED");
    }

    [Fact]
    public async Task Expiry_OnlyTheRouteExceptionEnds_RemovesTheRouteWithoutDeclaringTheAuthorizationExpired()
    {
        await using var h = new ServiceHarness();
        h.Admin.AllowApprovedRoutes();
        var start = h.Time.GetUtcNow();
        h.Policy.Set(PolicyJsonBuilder.Active(start)
            .With("/network/routeExceptions/0/validUntilUtc", JsonValue.Create(Utc(start.AddMinutes(10)))));
        await h.StartStableAsync();
        Assert.Equal(ServiceState.Healthy, h.Status.State);

        await h.AdvanceAsync(TimeSpan.FromMinutes(10) + TimeSpan.FromSeconds(1));

        Assert.Equal(0, h.Status.OwnedRouteCount);
        Assert.Equal(1, Deletes(h));
        Assert.Empty(h.Events(1201));
        Assert.NotEqual(ServiceState.Degraded, h.Status.State);
        Assert.NotEqual(ServiceState.Blocked, h.Status.State);
        Assert.Empty(h.Table.Violations);
    }

    [Fact]
    public async Task Expiry_WhileConflictLatched_RemovesTheOwnedRouteAndKeepsTheLatch()
    {
        await using var h = new ServiceHarness();
        h.Admin.AllowApprovedRoutes();
        h.Policy.Set(ExpiringAt(h.Time.GetUtcNow(), h.Time.GetUtcNow().AddMinutes(10)));
        await h.StartStableAsync();
        // A latch with the gate still open (VPN connected) keeps the route; only a lost G0 condition or a revocation removes it.
        await h.Coordinator.LatchConflictAsync(NtmStatusCode.RouteConflict, PolicyJsonBuilder.PolicyId, 1, TestContext.Current.CancellationToken);
        await h.PollAsync();
        Assert.Equal(ServiceState.Blocked, h.Status.State);
        Assert.Equal(0, Deletes(h));

        await h.AdvanceAsync(TimeSpan.FromMinutes(10));

        Assert.Equal(ServiceState.Monitoring, h.Status.State);
        Assert.Equal(1, Deletes(h));
        Assert.Equal(0, h.Status.OwnedRouteCount);
        Assert.NotNull(h.Coordinator.Ledger.Latch);
    }

    [Fact]
    public async Task Expiry_ThenCrashRestartAfterTheDeadline_StaysInertAndNeverReapplies()
    {
        await using var h = new ServiceHarness();
        h.Admin.AllowApprovedRoutes();
        h.Policy.Set(ExpiringAt(h.Time.GetUtcNow(), h.Time.GetUtcNow().AddMinutes(10)));
        await h.StartStableAsync();
        await h.AdvanceAsync(TimeSpan.FromMinutes(10));
        Assert.Equal(ServiceState.Monitoring, h.Status.State);
        var calls = h.Table.Calls.Count;

        await h.RestartAsync();
        await h.AdvanceAsync(h.Options.VpnConfirmDelay);

        Assert.Equal(ServiceState.Monitoring, h.Status.State);
        Assert.Equal(NtmStatusCode.NoApproval, h.Status.Code);
        Assert.Equal(PolicyMode.DiagnosticsOnly, h.Status.Policy!.Mode);
        Assert.Equal(calls, h.Table.Calls.Count);
        Assert.Contains(h.Events(1201), r => r.Code == "POLICY_EXPIRED");
    }

    // ---- Latch persisted across restart and reboot (T05, T10) ----

    [Fact]
    public async Task Latch_SurvivesAReboot_NoReapplyEvenWhenTheVpnIsStableAgain()
    {
        await using var h = await HealthyAsync();
        h.UseVpnDisconnected();
        await h.NetworkChangedAsync();

        // The enforcement latch is set and, the G0 gate being closed, the route is removed at once (the latch only forbids re-applying).
        Assert.Equal(ServiceState.Blocked, h.Status.State);
        Assert.Equal(0, h.Status.OwnedRouteCount);
        Assert.Equal(1, Deletes(h));

        await h.RestartAsync(reboot: true);
        h.UseVpnConnected();
        await h.NetworkChangedAsync();
        await h.AdvanceAsync(h.Options.VpnConfirmDelay);
        await h.NetworkChangedAsync();

        Assert.Equal(ServiceState.Blocked, h.Status.State);
        Assert.NotNull(h.Coordinator.Ledger.Latch);
        Assert.Equal(1, Creates(h));
        Assert.Equal(1, Deletes(h));
    }

    [Fact]
    public async Task Latch_FromADeniedAdd_SurvivesACrashRestart_AndOnlyANewerRevisionLiftsIt()
    {
        await using var h = new ServiceHarness();
        h.UseActivePolicy();
        h.Table.DenyNextAdd();
        await h.StartStableAsync();
        Assert.Equal(ServiceState.Blocked, h.Status.State);

        await h.RestartAsync();
        await h.AdvanceAsync(h.Options.VpnConfirmDelay);
        await h.PollAsync();

        Assert.Equal(ServiceState.Blocked, h.Status.State);
        Assert.NotNull(h.Coordinator.Ledger.Latch);
        Assert.Equal(1, Creates(h));

        h.UseActivePolicy(revision: 2);
        await h.PollAsync();
        await h.AdvanceAsync(h.Options.VpnConfirmDelay);

        Assert.Equal(ServiceState.Healthy, h.Status.State);
        Assert.Null(h.Coordinator.Ledger.Latch);
        Assert.Equal(2, Creates(h));
    }

    // ---- Unknown VPN never applies (SPEC 4.1) ----

    [Fact]
    public async Task UnknownVpn_EveryCaptureIncomplete_NeverAppliesAcrossTimeAndChanges()
    {
        await using var h = new ServiceHarness();
        h.UseActivePolicy();
        h.Inventory.Returns(new SnapshotBuilder().Incomplete("routes-unavailable").Build());

        await h.StartStableAsync();
        for (var i = 0; i < 5; i++)
        {
            await h.NetworkChangedAsync();
            await h.AdvanceAsync(TimeSpan.FromMinutes(1));
        }

        Assert.Equal(VpnState.Unknown, h.Status.StableVpn);
        Assert.Equal(ServiceState.AwaitingApproval, h.Status.State);
        Assert.Equal(NtmStatusCode.VpnStateUnknown, h.Status.Code);
        Assert.Empty(h.Table.Calls);
        Assert.Empty(h.Journal.Records);
    }

    [Fact]
    public async Task UnknownVpn_EveryCaptureThrows_NeverAppliesAndTheLoopKeepsRunning()
    {
        await using var h = new ServiceHarness();
        h.UseActivePolicy();
        h.Inventory.Returns(_ => throw new InvalidOperationException("capture failed (fake)"));

        await h.StartStableAsync();
        await h.NetworkChangedAsync();
        await h.AdvanceAsync(TimeSpan.FromMinutes(1));
        await h.PollAsync();

        Assert.Equal(VpnState.Unknown, h.Status.StableVpn);
        Assert.Equal(NtmStatusCode.VpnStateUnknown, h.Status.Code);
        Assert.Empty(h.Table.Calls);
        Assert.Contains(h.Events(1000), r => r.Code == "SERVICE_FAULT");
    }

    [Fact]
    public async Task UnknownVpn_InterleavedWithConnected_RestartsTheDebounceEachTimeAndAppliesOnlyAfterTwoConsistentAssessments()
    {
        await using var h = await SettledHealthyAsync();
        h.Inventory.Returns(new SnapshotBuilder().Incomplete("routes-unavailable").Build());
        await h.NetworkChangedAsync();
        Assert.Equal(VpnState.Unknown, h.Status.StableVpn);
        Assert.Equal(1, Deletes(h));

        h.UseVpnConnected();
        await h.NetworkChangedAsync();
        await h.AdvanceAsync(TimeSpan.FromSeconds(1));
        h.Inventory.Returns(new SnapshotBuilder().Incomplete("routes-unavailable").Build());
        await h.NetworkChangedAsync();
        h.UseVpnConnected();
        await h.NetworkChangedAsync();

        await h.AdvanceAsync(h.Options.VpnConfirmDelay - TimeSpan.FromMilliseconds(1));
        Assert.Equal(1, Creates(h));
        Assert.Equal(VpnState.Unknown, h.Status.StableVpn);

        await h.AdvanceAsync(TimeSpan.FromMilliseconds(1));

        Assert.Equal(VpnState.Connected, h.Status.StableVpn);
        Assert.Equal(ServiceState.Healthy, h.Status.State);
        Assert.Equal(2, Creates(h));
    }

    [Fact]
    public async Task UnknownVpn_VendorServiceStoppedWithTheAdapterUp_NeverReportsConnectedOrApplies()
    {
        await using var h = new ServiceHarness();
        h.UseActivePolicy();
        h.Inventory.Returns(new SnapshotBuilder().VendorService(VendorServiceState.Stopped).Build());

        await h.StartStableAsync();
        await h.NetworkChangedAsync();
        await h.AdvanceAsync(h.Options.VpnConfirmDelay);

        Assert.NotEqual(VpnState.Connected, h.Status.StableVpn);
        Assert.Empty(h.Table.Calls);
    }

    // ---- Startup with a corrupt or unusable journal (T10, T22) ----

    [Fact]
    public async Task Startup_CorruptJournalWithAnActivePolicy_DegradedAndNeverWritesEvenWhenTheVpnIsStable()
    {
        await using var h = new ServiceHarness();
        h.UseActivePolicy();
        h.Journal.Corrupt();

        await h.StartStableAsync();
        await h.NetworkChangedAsync();
        h.UseVpnDisconnected();
        await h.NetworkChangedAsync();
        await h.AdvanceAsync(h.Options.VpnConfirmDelay);
        h.UseVpnConnected();
        await h.NetworkChangedAsync();
        await h.AdvanceAsync(h.Options.VpnConfirmDelay);
        await h.PollAsync();

        Assert.Equal(ServiceState.Degraded, h.Status.State);
        Assert.Equal(NtmStatusCode.RollbackIncomplete, h.Status.Code);
        Assert.Empty(h.Table.Calls);
        Assert.Equal(1, h.Events(1401).Count(r => r.Code == "STATE_CORRUPT"));
    }

    [Fact]
    public async Task Startup_CorruptJournal_NewerRevisionDoesNotClearDegradedWhileTheJournalStaysCorrupt()
    {
        await using var h = new ServiceHarness();
        h.UseActivePolicy();
        h.Journal.Corrupt();
        await h.StartStableAsync();
        Assert.Equal(ServiceState.Degraded, h.Status.State);

        h.UseActivePolicy(revision: 2);
        await h.PollAsync();
        await h.AdvanceAsync(h.Options.VpnConfirmDelay);

        Assert.Equal(ServiceState.Degraded, h.Status.State);
        Assert.Equal(2, h.Status.Policy!.Revision);
        Assert.Empty(h.Table.Calls);
    }

    [Theory]
    [InlineData(JournalIssue.Insecure)]
    [InlineData(JournalIssue.Unavailable)]
    public async Task Startup_UnusableJournal_DegradedAndNoRouteCallsAtAll(JournalIssue issue)
    {
        await using var h = new ServiceHarness();
        h.UseActivePolicy();
        h.Journal.Issue = issue;

        await h.StartStableAsync();

        Assert.Equal(ServiceState.Degraded, h.Status.State);
        Assert.Equal(NtmStatusCode.RollbackIncomplete, h.Status.Code);
        Assert.Empty(h.Table.Calls);
    }

    [Fact]
    public async Task Startup_CorruptJournalAndCorruptStateFile_DegradedAndNeverDeletesAKnownOwnedRoute()
    {
        await using var h = new ServiceHarness();
        h.UseActivePolicy();
        h.Table.Create(new RouteWriteRequest(
            SnapshotBuilder.PhysicalLuid, Ntm.Core.Net.Cidr.Parse(PolicyJsonBuilder.RouteDestination), IPAddress.Parse(SnapshotBuilder.PhysicalGateway), 0));
        h.Journal.SeedIncompleteBatch(h.Time.GetUtcNow());
        h.Journal.Corrupt();
        await File.WriteAllTextAsync(h.StateFilePath, "{ not json", TestContext.Current.CancellationToken);
        var seeded = h.Table.Calls.Count;

        await h.StartStableAsync();
        h.Admin.SetKillSwitch(true);
        await h.PollAsync();

        Assert.Equal(ServiceState.Degraded, h.Status.State);
        Assert.Equal(seeded, h.Table.Calls.Count);
        Assert.Single(h.Table.Routes, r => r.Destination == Ntm.Core.Net.Cidr.Parse(PolicyJsonBuilder.RouteDestination));
    }

    // ---- Console mode always uses the refusing route writer (NFR-08) ----

    [Fact]
    public async Task ConsoleMode_RefusingWriterUnderTheOrchestrator_NeverCreatesARouteAndTheLoopSurvives()
    {
        await using var h = new ServiceHarness();
        h.UseActivePolicy();
        var audit = new AuditLog(h.Time, () => new AuditScope(null, null, null), new AuditRateLimiter(), [h.Sink]);
        var inbox = new TriggerInbox();
        var statusStore = new ServiceStatusStore(ServiceStatus.Starting(h.Time.GetUtcNow()));
        var planner = new RoutePlanner();
        var writer = new RefusingRouteTableWriter();
        using var coordinator = new RouteCoordinator(h.Inventory, writer, h.Journal, h.Probes, planner, h.Time);
        using var expiry = new ExpiryScheduler(inbox, h.Time);
        var results = new ProbeResultStore();
        using var scheduler = new ProbeScheduler(h.Probes, results, new ManualProbeGate(h.Time, h.Options.ManualProbeMinInterval), audit, h.Time, h.Options);
        using var orchestrator = new ServiceOrchestrator(
            inbox,
            new PolicyLoader(h.Policy, h.StateFile, h.Time),
            h.Admin,
            h.StateFile,
            h.Inventory,
            h.Edge,
            planner,
            coordinator,
            new StartupRecovery(coordinator, audit, h.Time, ServiceHarness.DefaultBootUtc),
            new SnapshotStore(),
            scheduler,
            results,
            expiry,
            statusStore,
            audit,
            new IpcAuditAdapter(audit),
            h.LogWriter,
            DataDirectoryReport.Secure,
            h.Options,
            h.Time);
        using var run = new CancellationTokenSource();
        await orchestrator.StartAsync(run.Token);
        try
        {
            await orchestrator.WhenDrainedAsync().WaitAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);
            h.Time.Advance(h.Options.VpnConfirmDelay);
            await orchestrator.WhenDrainedAsync().WaitAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);

            Assert.Empty(h.Table.Calls);
            Assert.Empty(coordinator.Ledger.Owned);
            Assert.Equal(0, statusStore.Current.OwnedRouteCount);
            Assert.NotEqual(ServiceState.Healthy, statusStore.Current.State);

            // The failed write did not end the loop: further triggers are still evaluated.
            inbox.Post(TriggerKind.NetworkChanged, 1);
            await orchestrator.WhenDrainedAsync().WaitAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);
            Assert.False(orchestrator.ExecuteTask?.IsCompleted ?? true);
            Assert.Empty(h.Table.Calls);
        }
        finally
        {
            await run.CancelAsync();
            await (orchestrator.ExecuteTask ?? Task.CompletedTask).WaitAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);
        }
    }
}
