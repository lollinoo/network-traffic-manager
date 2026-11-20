using System.Net;
using System.Text.Json.Nodes;
using Ntm.Core.Codes;
using Ntm.Core.Execution;
using Ntm.Core.Inventory;
using Ntm.Core.Net;
using Ntm.Core.Policy;
using Ntm.Core.State;
using Ntm.Service.Tests.Builders;
using Ntm.Service.Tests.Fakes;
using Ntm.Service.Tests.Harness;

namespace Ntm.Service.Tests.Orchestration;

// The approved-route runtime end to end (T04, T06, T07, M6): the executor is reached only when every G0 condition holds, and then it
// writes exactly the planned route (IPv4, never a default route) with the journal ahead of the write.
public class ApprovedRouteFlowTests
{
    // One G0 condition at a time is made false; every other condition holds.
    public enum MissingCondition
    {
        GpoModeCap,
        PolicyKillSwitch,
        GpoKillSwitch,
        AuthorizationExpired,
        PolicyDiagnosticsOnly,
        VpnDisconnected,
        VpnUnknown,
        VpnNotYetConfirmed,
        NetworkNotDomainAuthenticated,
        JournalUnhealthy,
    }

    private static readonly Cidr Destination = Cidr.Parse(PolicyJsonBuilder.RouteDestination);

    private static void Arrange(ServiceHarness h, MissingCondition missing)
    {
        var now = h.Time.GetUtcNow();
        h.UseActivePolicy();
        switch (missing)
        {
            case MissingCondition.GpoModeCap:
                h.Admin.Current = h.Admin.Current with { MaxMode = PolicyMode.DiagnosticsOnly };
                break;
            case MissingCondition.PolicyKillSwitch:
                h.Policy.Set(PolicyJsonBuilder.KillSwitch(now));
                break;
            case MissingCondition.GpoKillSwitch:
                h.Admin.SetKillSwitch(true);
                break;
            case MissingCondition.AuthorizationExpired:
                h.Policy.Set(PolicyJsonBuilder.Expired(now));
                break;
            case MissingCondition.PolicyDiagnosticsOnly:
                h.Policy.Set(PolicyJsonBuilder.Active(now).With("/mode", JsonValue.Create("DiagnosticsOnly")));
                break;
            case MissingCondition.VpnDisconnected:
                h.UseVpnDisconnected();
                break;
            case MissingCondition.VpnUnknown:
                h.Inventory.Returns(_ => throw new InvalidOperationException("capture failed (fake)"));
                break;
            case MissingCondition.NetworkNotDomainAuthenticated:
                h.Inventory.Returns(new SnapshotBuilder().EditPhysical(i => i with { Category = NetworkCategory.Public }).Build());
                break;
            case MissingCondition.JournalUnhealthy:
                h.Journal.Corrupt();
                break;
        }
    }

    [Fact]
    public async Task Start_EveryG0ConditionHolds_AppliesExactlyThePlannedRouteAndIsHealthy()
    {
        await using var h = new ServiceHarness();
        h.UseActivePolicy();

        await h.StartStableAsync();

        Assert.Equal(ServiceState.Healthy, h.Status.State);
        Assert.Equal(NtmStatusCode.Ok, h.Status.Code);
        Assert.Equal(1, h.Status.OwnedRouteCount);
        var create = Assert.Single(h.Table.Calls);
        Assert.Equal(RouteCallKind.Create, create.Kind);
        Assert.Equal(Destination, create.Request.Destination);
        Assert.Equal(IPAddress.Parse(SnapshotBuilder.PhysicalGateway), create.Request.NextHop);
        Assert.Equal(SnapshotBuilder.PhysicalLuid, create.Request.InterfaceLuid);
        Assert.Contains(h.Table.Routes, r => r.Destination == Destination);
        Assert.Equal(
            [JournalRecordKind.BatchStarted, JournalRecordKind.AddIntent, JournalRecordKind.AddResult, JournalRecordKind.BatchCommitted],
            h.Journal.Records.Select(r => r.Kind));
    }

    [Fact]
    public async Task Start_EveryG0ConditionHolds_VerifiesWithTheServiceContextProbes()
    {
        await using var h = new ServiceHarness();
        h.UseActivePolicy();

        await h.StartStableAsync();

        Assert.Equal([PolicyJsonBuilder.ProbeXId, PolicyJsonBuilder.ProbeYId], h.Probes.Calls.Select(c => c.Request.Target.Id));
        Assert.All(h.Probes.Calls, c => Assert.Equal(ExecutionContextKind.Service, c.Request.Target.Context));
    }

    [Fact]
    public async Task Apply_AuditsThePlanOnceAndEveryAppliedRoute()
    {
        await using var h = new ServiceHarness();
        h.UseActivePolicy();

        await h.StartStableAsync();

        var plan = Assert.Single(h.Events(1300));
        Assert.Equal("PLAN_GENERATED", plan.Code);
        Assert.Equal("1", plan.Context["adds"]);
        Assert.Equal("0", plan.Context["removes"]);
        var applied = Assert.Single(h.Events(1301));
        Assert.Equal("EXCEPTION_APPLIED", applied.Code);
        Assert.Equal(PolicyJsonBuilder.RouteExceptionId, applied.Context["exceptionId"]);
    }

    [Fact]
    public async Task Apply_WhileTheVpnIsStillUnconfirmed_WaitsForTwoConsistentAssessments()
    {
        await using var h = new ServiceHarness();
        h.UseActivePolicy();

        await h.StartAsync();

        Assert.Equal(ServiceState.AwaitingApproval, h.Status.State);
        Assert.Equal(NtmStatusCode.VpnStateUnknown, h.Status.Code);
        Assert.Empty(h.Table.Calls);
        Assert.Equal(0, h.Journal.AppendAttempts);

        await h.AdvanceAsync(h.Options.VpnConfirmDelay);

        Assert.Equal(ServiceState.Healthy, h.Status.State);
        Assert.Single(h.Table.Calls);
    }

    [Theory]
    [InlineData(MissingCondition.GpoModeCap, ServiceState.Monitoring)]
    [InlineData(MissingCondition.PolicyKillSwitch, ServiceState.Monitoring)]
    [InlineData(MissingCondition.GpoKillSwitch, ServiceState.Monitoring)]
    [InlineData(MissingCondition.AuthorizationExpired, ServiceState.Monitoring)]
    [InlineData(MissingCondition.PolicyDiagnosticsOnly, ServiceState.Monitoring)]
    [InlineData(MissingCondition.VpnDisconnected, ServiceState.AwaitingApproval)]
    [InlineData(MissingCondition.VpnUnknown, ServiceState.AwaitingApproval)]
    [InlineData(MissingCondition.VpnNotYetConfirmed, ServiceState.AwaitingApproval)]
    [InlineData(MissingCondition.NetworkNotDomainAuthenticated, ServiceState.AwaitingApproval)]
    [InlineData(MissingCondition.JournalUnhealthy, ServiceState.Degraded)]
    public async Task Start_OneG0ConditionMissing_ExecutorIsNeverCalled(MissingCondition missing, ServiceState expected)
    {
        await using var h = new ServiceHarness();
        Arrange(h, missing);

        if (missing == MissingCondition.VpnNotYetConfirmed)
        {
            await h.StartAsync();
        }
        else
        {
            await h.StartStableAsync();
        }

        Assert.Empty(h.Table.Calls);
        Assert.Equal(0, h.Journal.AppendAttempts);
        Assert.Equal(0, h.Status.OwnedRouteCount);
        Assert.NotEqual(ServiceState.Healthy, h.Status.State);
        Assert.NotEqual(ServiceState.Applying, h.Status.State);
        Assert.Equal(expected, h.Status.State);
    }

    [Fact]
    public async Task Start_PreexistingEquivalentRoute_IsNotOwnedAndNeverDeleted()
    {
        await using var h = new ServiceHarness();
        h.UseActivePolicy();
        h.Table.SeedForeign(SnapshotBuilder.PhysicalLuid, PolicyJsonBuilder.RouteDestination, SnapshotBuilder.PhysicalGateway);

        await h.StartStableAsync();

        Assert.Equal(ServiceState.Healthy, h.Status.State);
        Assert.Empty(h.Table.Calls);
        Assert.Empty(h.Coordinator.Ledger.Owned);
        Assert.Equal("1", Assert.Single(h.Events(1300)).Context["preexisting"]);

        // Revocation removes only what the agent owns: the foreign route stays and no delete is ever issued (a delete would be a violation).
        h.Admin.SetKillSwitch(true);
        await h.PollAsync();

        Assert.Equal(ServiceState.Monitoring, h.Status.State);
        Assert.Empty(h.Table.Calls);
        Assert.Contains(h.Table.Routes, r => r.Destination == Destination);
    }

    [Fact]
    public async Task Start_ExceptionOverlapsProtectedPrefix_PolicyRejectedWithAuditAndNoWrites()
    {
        await using var h = new ServiceHarness();
        h.Admin.AllowApprovedRoutes();
        h.Policy.Set(PolicyJsonBuilder.Active(h.Time.GetUtcNow()).With("/network/routeExceptions/0/cidr", JsonValue.Create("198.51.100.0/25")));

        await h.StartStableAsync();

        Assert.Equal(ServiceState.Monitoring, h.Status.State);
        Assert.Equal(NtmStatusCode.PolicyInvalid, h.Status.Code);
        var rejected = Assert.Single(h.Events(1201));
        Assert.Equal("POLICY_INVALID", rejected.Code);
        Assert.Contains("RouteOverlapsProtected", rejected.Context["errors"], StringComparison.Ordinal);
        Assert.Empty(h.Table.Calls);
        Assert.Equal(0, h.Journal.AppendAttempts);
    }

    [Fact]
    public async Task Start_ExceptionNextHopNotOnLink_PlanRejectedAuditedAndNothingWritten()
    {
        await using var h = new ServiceHarness();
        h.UseActivePolicy();
        h.Policy.Set(PolicyJsonBuilder.Active(h.Time.GetUtcNow()).With("/network/routeExceptions/0/nextHop", JsonValue.Create("10.9.9.9")));

        await h.StartStableAsync();

        var plan = Assert.Single(h.Events(1300));
        Assert.Equal("1", plan.Context["rejected"]);
        Assert.Equal("0", plan.Context["adds"]);
        Assert.Equal(ServiceState.AwaitingApproval, h.Status.State);
        Assert.Empty(h.Table.Calls);
        Assert.Equal(0, h.Journal.AppendAttempts);
    }

    [Fact]
    public async Task Apply_NeverProducesADefaultRouteOrAnIpv6Write()
    {
        await using var h = new ServiceHarness();
        h.UseActivePolicy();

        await h.StartStableAsync();
        await h.NetworkChangedAsync();
        await h.PollAsync();

        Assert.All(h.Table.Calls, c =>
        {
            Assert.True(c.Request.Destination.IsIpv4);
            Assert.False(c.Request.Destination.IsDefault);
            Assert.True(c.Request.Destination.PrefixLength >= 8);
        });
        Assert.Single(h.Table.Calls);
    }

    [Fact]
    public async Task Apply_NextNetworkChangeWithTheRoutePresent_WritesNothingMore()
    {
        await using var h = new ServiceHarness();
        h.UseActivePolicy();
        await h.StartStableAsync();

        await h.NetworkChangedAsync();
        await h.NetworkChangedAsync();

        Assert.Equal(ServiceState.Healthy, h.Status.State);
        Assert.Single(h.Table.Calls);
        Assert.Equal(1, h.Status.OwnedRouteCount);
    }

    // The status carries each probe's expectation and proxy flag: without them an expected-Unreachable probe that is correctly
    // refused would be shown as Failed, and the proxy health could never be Reachable.
    [Fact]
    public async Task Status_PolicyProbes_CarryTheExpectationAndTheViaProxyFlag()
    {
        await using var h = new ServiceHarness();
        h.Policy.Set(PolicyJsonBuilder.Active(h.Time.GetUtcNow())
            .With("/browser/proxyExpected", JsonValue.Create(true))
            .With("/browser/approvedProxyEndpoint", JsonValue.Create("proxy.corp.example.invalid:8080"))
            .With("/health/targets/0/viaProxy", JsonValue.Create(true))
            .With("/health/targets/1/expect", JsonValue.Create("Unreachable")));
        h.Admin.AllowApprovedRoutes();

        await h.StartAsync();

        var probes = h.Status.Policy!.Probes;
        var x = Assert.Single(probes, p => p.Id == PolicyJsonBuilder.ProbeXId);
        Assert.Equal((ProbeExpectation.Reachable, true), (x.Expect, x.ViaProxy));
        var y = Assert.Single(probes, p => p.Id == PolicyJsonBuilder.ProbeYId);
        Assert.Equal((ProbeExpectation.Unreachable, false), (y.Expect, y.ViaProxy));
    }
}
