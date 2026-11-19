using System.Globalization;
using System.Text.Json.Nodes;
using Ntm.Core.Codes;
using Ntm.Core.Net;
using Ntm.Core.Policy;
using Ntm.Core.State;
using Ntm.Service.Tests.Builders;
using Ntm.Service.Tests.Fakes;
using Ntm.Service.Tests.Harness;

namespace Ntm.Service.Tests.Orchestration;

// Revocation (T19, T22, T03): the kill switch (policy file or GPO), a rejected or tampered policy, a lowered mode cap and the end of
// the authorization all remove the agent's own routes and nothing else, even while a conflict latch is held; the expiry fires on
// the deadline without any other trigger.
public class KillSwitchAndExpiryTests
{
    private static readonly Cidr Destination = Cidr.Parse(PolicyJsonBuilder.RouteDestination);

    private static int Creates(ServiceHarness h) => h.Table.Calls.Count(c => c.Kind == RouteCallKind.Create);

    private static IReadOnlyList<RouteTableCall> Deletes(ServiceHarness h) => [.. h.Table.Calls.Where(c => c.Kind == RouteCallKind.Delete)];

    // Healthy with one owned route and one foreign route (10.0.0.0/8 via the gateway) that must never be touched.
    private static async Task<ServiceHarness> HealthyWithForeignRouteAsync()
    {
        var h = new ServiceHarness();
        h.Table.SeedForeign(SnapshotBuilder.PhysicalLuid, "10.0.0.0/8", SnapshotBuilder.PhysicalGateway);
        h.UseActivePolicy();
        await h.StartStableAsync();
        Assert.Equal(ServiceState.Healthy, h.Status.State);
        return h;
    }

    private static void AssertOnlyTheOwnedRouteWasRemoved(ServiceHarness h)
    {
        var delete = Assert.Single(Deletes(h));
        Assert.Equal(Destination, delete.Request.Destination);
        Assert.DoesNotContain(h.Table.Routes, r => r.Destination == Destination);
        Assert.Contains(h.Table.Routes, r => r.Destination == Cidr.Parse("10.0.0.0/8"));
        Assert.Empty(h.Coordinator.Ledger.Owned);
        Assert.Equal(0, h.Status.OwnedRouteCount);
    }

    [Fact]
    public async Task GpoKillSwitch_RemovesOnlyTheOwnedRouteAndMonitors()
    {
        await using var h = await HealthyWithForeignRouteAsync();

        h.Admin.SetKillSwitch(true);
        await h.PollAsync();

        Assert.Equal(ServiceState.Monitoring, h.Status.State);
        Assert.Equal(NtmStatusCode.NoApproval, h.Status.Code);
        Assert.True(h.Status.Policy!.KillSwitch);
        Assert.Equal(PolicyMode.DiagnosticsOnly, h.Status.Policy.Mode);
        AssertOnlyTheOwnedRouteWasRemoved(h);
        var rollback = Assert.Single(h.Events(1400));
        Assert.Equal("ROLLBACK_COMPLETED", rollback.Code);
        Assert.Equal("KillSwitch", rollback.Context["reason"]);
    }

    [Fact]
    public async Task FilePolicyKillSwitch_NewRevisionRemovesOnlyTheOwnedRoute()
    {
        await using var h = await HealthyWithForeignRouteAsync();

        h.Policy.Set(PolicyJsonBuilder.KillSwitch(h.Time.GetUtcNow(), revision: 2));
        await h.PollAsync();

        Assert.Equal(ServiceState.Monitoring, h.Status.State);
        Assert.Equal(2, h.Status.Policy!.Revision);
        AssertOnlyTheOwnedRouteWasRemoved(h);
    }

    [Fact]
    public async Task KillSwitch_WhileConflictLatched_StillRemovesTheOwnedRouteAndKeepsTheLatch()
    {
        await using var h = await HealthyWithForeignRouteAsync();

        // Latched while the gate is still open: Blocked, the owned route kept (the latch only forbids re-applying).
        await h.Coordinator.LatchConflictAsync(NtmStatusCode.RouteConflict, PolicyJsonBuilder.PolicyId, 1, TestContext.Current.CancellationToken);
        await h.PollAsync();
        Assert.Equal(ServiceState.Blocked, h.Status.State);
        Assert.Empty(Deletes(h));

        h.Admin.SetKillSwitch(true);
        await h.PollAsync();

        Assert.Equal(ServiceState.Monitoring, h.Status.State);
        AssertOnlyTheOwnedRouteWasRemoved(h);
        Assert.NotNull(h.Coordinator.Ledger.Latch);
    }

    [Fact]
    public async Task KillSwitchLifted_ByANewRevision_AppliesTheRouteAgain()
    {
        await using var h = await HealthyWithForeignRouteAsync();
        h.Admin.SetKillSwitch(true);
        await h.PollAsync();
        Assert.Equal(ServiceState.Monitoring, h.Status.State);

        h.Admin.SetKillSwitch(false);
        h.Policy.Set(PolicyJsonBuilder.Active(h.Time.GetUtcNow(), revision: 2));
        await h.PollAsync();

        Assert.Equal(ServiceState.Healthy, h.Status.State);
        Assert.Equal(2, Creates(h));
        Assert.Single(Deletes(h));
    }

    [Fact]
    public async Task GpoModeCapLowered_RevokesTheApprovalAndRemovesTheOwnedRoute()
    {
        await using var h = await HealthyWithForeignRouteAsync();

        h.Admin.Current = h.Admin.Current with { MaxMode = PolicyMode.DiagnosticsOnly };
        await h.PollAsync();

        Assert.Equal(ServiceState.Monitoring, h.Status.State);
        Assert.Equal(NtmStatusCode.NoApproval, h.Status.Code);
        AssertOnlyTheOwnedRouteWasRemoved(h);
    }

    [Fact]
    public async Task TamperedPolicy_InvalidSignature_FailsClosedAndRemovesTheOwnedRoute()
    {
        await using var h = await HealthyWithForeignRouteAsync();

        h.Policy.Set(PolicyJsonBuilder.Active(h.Time.GetUtcNow(), revision: 2), SignatureStatus.Invalid);
        await h.PollAsync();

        Assert.Equal(ServiceState.Monitoring, h.Status.State);
        Assert.Equal(NtmStatusCode.PolicyInvalid, h.Status.Code);
        Assert.False(h.Status.Policy!.IsValid);
        Assert.Equal(1, h.Status.Policy.Revision);
        Assert.Equal("POLICY_INVALID", Assert.Single(h.Events(1201)).Code);
        AssertOnlyTheOwnedRouteWasRemoved(h);
    }

    [Fact]
    public async Task PolicyIdChange_IsRejectedAndRevokesTheApproval()
    {
        await using var h = await HealthyWithForeignRouteAsync();

        h.Policy.Set(PolicyJsonBuilder.Active(h.Time.GetUtcNow(), revision: 2).With("/policyId", JsonValue.Create("another-policy")));
        await h.PollAsync();

        Assert.Equal(ServiceState.Monitoring, h.Status.State);
        Assert.Equal(NtmStatusCode.PolicyInvalid, h.Status.Code);
        var rejected = Assert.Single(h.Events(1201));
        Assert.Contains("PolicyIdChanged", rejected.Context["errors"], StringComparison.Ordinal);
        AssertOnlyTheOwnedRouteWasRemoved(h);
    }

    [Fact]
    public async Task PolicyFileRemoved_FailsClosedAndRemovesTheOwnedRoute()
    {
        await using var h = await HealthyWithForeignRouteAsync();

        h.Policy.Set(PolicySourceStatus.NotFound);
        await h.PollAsync();

        Assert.Equal(ServiceState.Monitoring, h.Status.State);
        Assert.Equal(NtmStatusCode.NoApproval, h.Status.Code);
        AssertOnlyTheOwnedRouteWasRemoved(h);
    }

    [Fact]
    public async Task Authorization_ExpiresAtTheDeadline_TimerRollsBackTheOwnedRouteWithoutAnyOtherTrigger()
    {
        await using var h = await HealthyWithForeignRouteAsync();
        var validUntil = h.Status.Policy!.ValidUntilUtc!.Value;
        Assert.True(validUntil > h.Time.GetUtcNow());

        await h.AdvanceAsync(validUntil - h.Time.GetUtcNow() - TimeSpan.FromMilliseconds(1));
        Assert.Equal(ServiceState.Healthy, h.Status.State);
        Assert.Empty(Deletes(h));

        await h.AdvanceAsync(TimeSpan.FromMilliseconds(1));

        Assert.Equal(ServiceState.Monitoring, h.Status.State);
        Assert.Equal(NtmStatusCode.NoApproval, h.Status.Code);
        AssertOnlyTheOwnedRouteWasRemoved(h);
        Assert.Equal("POLICY_EXPIRED", Assert.Single(h.Events(1201)).Code);
        Assert.Equal("AuthorizationExpired", Assert.Single(h.Events(1201)).Context["reason"]);
        Assert.Equal(PolicyMode.DiagnosticsOnly, h.Status.Policy.Mode);
    }

    [Fact]
    public async Task RouteException_StartsInTheFuture_IsAppliedWhenItsValidityBegins()
    {
        await using var h = new ServiceHarness();
        h.Admin.AllowApprovedRoutes();
        var validFrom = h.Time.GetUtcNow().AddHours(1);
        h.Policy.Set(PolicyJsonBuilder.Active(h.Time.GetUtcNow())
            .With("/network/routeExceptions/0/validFromUtc", JsonValue.Create(validFrom.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture))));
        await h.StartStableAsync();

        Assert.Equal(0, Creates(h));
        Assert.Equal(ServiceState.Healthy, h.Status.State);

        await h.AdvanceAsync(validFrom - h.Time.GetUtcNow());

        Assert.Equal(1, Creates(h));
        Assert.Equal(1, h.Status.OwnedRouteCount);
        Assert.Equal(ServiceState.Healthy, h.Status.State);
    }
}
