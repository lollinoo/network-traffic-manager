using System.ServiceProcess;
using Ntm.Core.Codes;
using Ntm.Core.Execution;
using Ntm.Core.Net;
using Ntm.Core.State;
using Ntm.Core.Vpn;
using Ntm.Service.Orchestration;
using Ntm.Service.Tests.Builders;
using Ntm.Service.Tests.Fakes;
using Ntm.Service.Tests.Harness;

namespace Ntm.Service.Tests.Orchestration;

// Sleep/resume and process restarts (T09, T10, T20): the service re-captures after a resume, trusts nothing until the VPN is stable
// again, adopts or releases journaled routes conservatively after a crash or reboot, and removes its own routes on a graceful stop.
public class PowerAndRestartTests
{
    private static int Creates(ServiceHarness h) => h.Table.Calls.Count(c => c.Kind == RouteCallKind.Create);

    private static int Deletes(ServiceHarness h) => h.Table.Calls.Count(c => c.Kind == RouteCallKind.Delete);

    private static int ServiceCaptures(ServiceHarness h) => h.Inventory.Calls.Count(c => c.IncludeVendorEvents);

    private static async Task<ServiceHarness> HealthyAsync()
    {
        var h = new ServiceHarness();
        h.UseActivePolicy();
        await h.StartStableAsync();
        Assert.Equal(ServiceState.Healthy, h.Status.State);
        return h;
    }

    [Fact]
    public async Task SuspendResume_RecapturesAndAppliesAgainOnlyOnceTheVpnIsStable()
    {
        await using var h = await HealthyAsync();
        using var power = new PowerSignalSource(h.Inbox, h.Time, h.Options.ResumeDebounce);

        power.Post(PowerBroadcastStatus.Suspend);
        await h.AdvanceAsync(TimeSpan.Zero);
        Assert.Equal(ServiceState.Healthy, h.Status.State);

        var capturesBefore = ServiceCaptures(h);
        power.Post(PowerBroadcastStatus.ResumeSuspend);
        await h.AdvanceAsync(h.Options.ResumeDebounce);

        // The debounced Resumed trigger re-captured once; the tunnel is not trusted after a sleep, so the gate is closed again.
        Assert.Equal(capturesBefore + 1, ServiceCaptures(h));
        Assert.Equal(VpnState.Unknown, h.Status.StableVpn);
        Assert.Equal(ServiceState.AwaitingApproval, h.Status.State);
        Assert.Equal(NtmStatusCode.VpnStateUnknown, h.Status.Code);
        Assert.Equal(0, h.Status.OwnedRouteCount);
        Assert.Equal(1, Creates(h));
        Assert.Equal(1, Deletes(h));

        await h.AdvanceAsync(h.Options.VpnConfirmDelay);

        Assert.Equal(ServiceState.Healthy, h.Status.State);
        Assert.Equal(VpnState.Connected, h.Status.StableVpn);
        Assert.Equal(2, Creates(h));
        Assert.Equal(2, h.Status.VpnSessionGeneration);
        Assert.Null(h.Coordinator.Ledger.Latch);
    }

    [Fact]
    public async Task SuspendResumeBurst_YieldsOneRecapture()
    {
        await using var h = await HealthyAsync();
        using var power = new PowerSignalSource(h.Inbox, h.Time, h.Options.ResumeDebounce);
        var capturesBefore = ServiceCaptures(h);

        power.Post(PowerBroadcastStatus.ResumeAutomatic);
        h.Time.Advance(TimeSpan.FromMilliseconds(500));
        power.Post(PowerBroadcastStatus.ResumeSuspend);
        await h.AdvanceAsync(h.Options.ResumeDebounce);

        Assert.Equal(capturesBefore + 1, ServiceCaptures(h));
    }

    [Fact]
    public async Task Restart_AfterACrashWithTheRouteStillInstalled_RecoversWithoutOrphans()
    {
        await using var h = await HealthyAsync();

        await h.RestartAsync();

        // Recovery adopts the committed route; the VPN is unconfirmed after a start, so the gate closes first and the route is rolled
        // back, then applied once the VPN is stable. The journal and the table agree at every point: no orphan, no foreign delete.
        Assert.Equal(ServiceState.AwaitingApproval, h.Status.State);
        Assert.Equal(0, h.Status.OwnedRouteCount);
        Assert.Equal(1, Deletes(h));

        await h.AdvanceAsync(h.Options.VpnConfirmDelay);

        Assert.Equal(ServiceState.Healthy, h.Status.State);
        Assert.Equal(1, h.Status.OwnedRouteCount);
        Assert.Single(h.Table.Routes, r => r.Destination == Cidr.Parse(PolicyJsonBuilder.RouteDestination));
        Assert.Equal(2, Creates(h));
        Assert.Null(h.Coordinator.Ledger.Latch);
    }

    [Fact]
    public async Task Restart_AfterARebootWhereTheRouteIsGone_ReleasesOwnershipWithoutALatchAndAppliesAgain()
    {
        await using var h = await HealthyAsync();
        // A crash left the route in the journal; the reboot dropped the ActiveStore route itself.
        h.Table.SimulateExternalRemoval(PolicyJsonBuilder.RouteDestination);

        await h.RestartAsync(reboot: true);
        await h.AdvanceAsync(h.Options.VpnConfirmDelay);

        Assert.Contains(h.Journal.Records, r => r.Kind == JournalRecordKind.OwnershipReleased && r.Release == ReleaseReason.GoneAfterReboot);
        Assert.Null(h.Coordinator.Ledger.Latch);
        Assert.Empty(h.Events(1302));
        Assert.Equal(ServiceState.Healthy, h.Status.State);
        Assert.Equal(2, Creates(h));
        Assert.Equal(0, Deletes(h));
    }

    [Fact]
    public async Task Stop_WithOwnedRoutes_RollsThemBackThenStops()
    {
        await using var h = await HealthyAsync();

        await h.StopAsync();

        Assert.Equal(ServiceState.Stopped, h.Status.State);
        Assert.Equal(0, h.Status.OwnedRouteCount);
        Assert.Equal(1, Deletes(h));
        Assert.DoesNotContain(h.Table.Routes, r => r.Destination == Cidr.Parse(PolicyJsonBuilder.RouteDestination));
        Assert.Single(h.Events(1400));
        Assert.Contains(h.Events(1000), r => r.Code == "SERVICE_STOPPED");
        Assert.Empty(h.Coordinator.Ledger.Owned);
    }

    [Fact]
    public async Task Stop_WithoutOwnedRoutes_StopsWithoutAnyRollback()
    {
        await using var h = new ServiceHarness();
        h.UseActivePolicy();
        h.UseVpnDisconnected();
        await h.StartStableAsync();

        await h.StopAsync();

        Assert.Equal(ServiceState.Stopped, h.Status.State);
        Assert.Empty(h.Table.Calls);
        Assert.Empty(h.Events(1400));
        Assert.Contains(h.Events(1000), r => r.Code == "SERVICE_STOPPED");
    }

    [Fact]
    public async Task Stop_ThenRestart_StartsCleanAndAppliesOnce()
    {
        await using var h = await HealthyAsync();
        await h.StopAsync();

        await h.RestartAsync();
        await h.AdvanceAsync(h.Options.VpnConfirmDelay);

        Assert.Equal(ServiceState.Healthy, h.Status.State);
        Assert.Equal(2, Creates(h));
        Assert.Equal(1, Deletes(h));
        Assert.Null(h.Coordinator.Ledger.Latch);
    }

    [Fact]
    public async Task Stop_WhenTheJournalCannotBeWritten_EndsDegradedWithoutDeletingAnything()
    {
        await using var h = await HealthyAsync();
        h.Journal.FailAppends = true;

        await h.StopAsync();

        // No journal record, no delete: the route stays for the next start, which reads the journal again.
        Assert.Equal(0, Deletes(h));
        Assert.Equal(ServiceState.Stopped, h.Status.State);
        Assert.Equal("ROLLBACK_INCOMPLETE", Assert.Single(h.Events(1401)).Code);
    }
}
