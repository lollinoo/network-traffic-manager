using System.Net;
using System.Reflection;
using System.Text.Json;
using Ntm.Core.Inventory;
using Ntm.Core.Net;
using Ntm.Core.Policy;
using Ntm.Core.Routing;
using Ntm.Core.Tests.TestKit;
using Ntm.Core.Vpn;

namespace Ntm.Core.Tests.Routing;

public class RouteAuthorizationTests
{
    private const BindingFlags PublicInstance = BindingFlags.Public | BindingFlags.Instance;

    private static AuthorizationResult Authorize(NetworkSnapshot snapshot, ValidatedPolicy policy, PlanningContext context) =>
        new RoutePlanner().Authorize(snapshot, policy, context);

    private static void AssertNoPublicSetters(Type type) =>
        Assert.All(type.GetProperties(PublicInstance), p => Assert.False(p.SetMethod?.IsPublic ?? false, $"{type.Name}.{p.Name}"));

    [Fact]
    public void Authorize_GateClosed_NoAuthorizedPlan()
    {
        var context = RoutePlannerTests.Context(vpn: VpnAssessment.Unknown(VpnEvidence.Fallthrough));

        var result = Authorize(RoutePlannerTests.Network().Build(), PolicyFactory.Active(), context);

        Assert.Null(result.Authorized);
        Assert.False(result.Plan.Gate.IsOpen);
        Assert.Contains(GateBlocker.VpnStateUnknown, result.Plan.Gate.Blockers);
    }

    [Fact]
    public void Authorize_DiagnosticsOnlyPolicy_NoAuthorizedPlan()
    {
        var policy = PolicyFactory.Active() with { Mode = PolicyMode.DiagnosticsOnly };

        var result = Authorize(RoutePlannerTests.Network().Build(), policy, RoutePlannerTests.Context());

        Assert.Null(result.Authorized);
        Assert.True(result.Plan.HasChanges);
    }

    [Fact]
    public void Authorize_GateOpen_RemovesBeforeAddsWithServiceProbesAndShortExpiry()
    {
        var owned = RoutePlannerTests.Owned(RoutePlannerTests.OldExceptionId, "10.99.0.0/16", "203.0.113.1");
        var snapshot = RoutePlannerTests.Network()
            .Route("10.99.0.0/16", "203.0.113.1", luid: RoutePlannerTests.EthernetLuid).Build();
        var userProbe = new ProbeTarget("probe-user", PrefixOwner.X, ProbeProtocol.Tcp, "x.corp.example.invalid", 443, "",
            ExecutionContextKind.User, ProbeExpectation.Reachable, false);
        var active = PolicyFactory.Active();
        var policy = active with { Health = active.Health with { Targets = [.. active.Health.Targets, userProbe] } };
        var context = RoutePlannerTests.Context(ledger: RoutePlannerTests.Ledger(owned));

        var result = Authorize(snapshot, policy, context);

        var authorized = Assert.IsType<AuthorizedRoutePlan>(result.Authorized);
        Assert.Equal([PlannedAction.Remove, PlannedAction.Add], authorized.Operations.Select(o => o.Action));
        Assert.Equal(result.Plan.PlanId, authorized.PlanId);
        Assert.Equal(policy.PolicyId, authorized.PolicyId);
        Assert.Equal(policy.Revision, authorized.PolicyRevision);
        Assert.Equal(context.NetworkGeneration, authorized.NetworkGeneration);
        Assert.Equal(RoutePlannerTests.Now.AddSeconds(30), authorized.ExpiresUtc);
        Assert.Equal(["probe-x", "probe-y"], authorized.VerificationProbes.Select(p => p.Id));
        Assert.Equal(TimeSpan.FromSeconds(policy.Health.ProbeTimeoutSeconds), authorized.ProbeTimeout);
    }

    [Fact]
    public void Authorize_OwnedRouteRemovedExternally_NothingToAuthorizeSoItIsNeverReAdded()
    {
        var owned = RoutePlannerTests.Owned(PolicyFactory.RouteExceptionId, "192.0.2.0/24", "203.0.113.1");
        var context = RoutePlannerTests.Context(ledger: RoutePlannerTests.Ledger(owned));

        var result = Authorize(RoutePlannerTests.Network().Build(), PolicyFactory.Active(), context);

        Assert.True(result.Plan.Gate.IsOpen);
        Assert.DoesNotContain(result.Plan.Operations, o => o.Action == PlannedAction.Add);
        Assert.Null(result.Authorized);
    }

    [Fact]
    public void Authorize_ChangedNextHop_RemovesTheOwnedOldRouteBeforeAddingTheNewOne()
    {
        var owned = RoutePlannerTests.Owned(PolicyFactory.RouteExceptionId, "192.0.2.0/24", "203.0.113.1");
        var snapshot = RoutePlannerTests.Network()
            .Route("192.0.2.0/24", "203.0.113.1", luid: RoutePlannerTests.EthernetLuid).Build();
        var active = PolicyFactory.Active();
        var moved = active.Network.RouteExceptions[0] with { NextHop = IPAddress.Parse("203.0.113.2") };
        var policy = active with { Network = active.Network with { RouteExceptions = [moved] } };

        var result = Authorize(snapshot, policy, RoutePlannerTests.Context(ledger: RoutePlannerTests.Ledger(owned)));

        var authorized = Assert.IsType<AuthorizedRoutePlan>(result.Authorized);
        Assert.Equal([PlannedAction.Remove, PlannedAction.Add], authorized.Operations.Select(o => o.Action));
        Assert.Equal(owned.Key, authorized.Operations[0].Key);
        Assert.Equal(moved.NextHop, authorized.Operations[1].Key.NextHop);
    }

    [Fact]
    public void AuthorizedRoutePlan_OperationsAndProbes_AreReadOnlyViewsThatCannotBeCastBackAndChanged()
    {
        var owned = RoutePlannerTests.Owned(RoutePlannerTests.OldExceptionId, "10.99.0.0/16", "203.0.113.1");
        var snapshot = RoutePlannerTests.Network().Route("10.99.0.0/16", "203.0.113.1", luid: RoutePlannerTests.EthernetLuid).Build();
        var authorized = Assert.IsType<AuthorizedRoutePlan>(
            Authorize(snapshot, PolicyFactory.Active(), RoutePlannerTests.Context(ledger: RoutePlannerTests.Ledger(owned))).Authorized);
        var last = authorized.Operations[^1];
        var catchAll = last with { Key = last.Key with { Destination = Cidr.Parse("0.0.0.0/0") } };
        var operationCount = authorized.Operations.Count;
        var probeCount = authorized.VerificationProbes.Count;

        Assert.IsNotType<List<PlannedRouteOp>>(authorized.Operations);
        Assert.IsNotType<List<ProbeTarget>>(authorized.VerificationProbes);
        var operations = Assert.IsAssignableFrom<IList<PlannedRouteOp>>(authorized.Operations);
        var probes = Assert.IsAssignableFrom<IList<ProbeTarget>>(authorized.VerificationProbes);
        Assert.True(operations.IsReadOnly);
        Assert.True(probes.IsReadOnly);
        Assert.Throws<NotSupportedException>(() => operations.Add(catchAll));
        Assert.Throws<NotSupportedException>(() => probes.Clear());
        Assert.Equal(operationCount, authorized.Operations.Count);
        Assert.Equal(probeCount, authorized.VerificationProbes.Count);
    }

    [Fact]
    public void AuthorizedRoutePlan_ConstructedFromMutableLists_IsNotAffectedWhenThoseListsChangeLater()
    {
        var plan = Authorize(RoutePlannerTests.Network().Build(), PolicyFactory.Active(), RoutePlannerTests.Context()).Plan;
        List<PlannedRouteOp> operations = [.. plan.Operations];
        List<ProbeTarget> probes = [.. PolicyFactory.Active().Health.Targets];

        var authorized = new AuthorizedRoutePlan(plan, operations, probes, TimeSpan.FromSeconds(5), 7, RoutePlannerTests.Now);
        operations.Clear();
        probes.Clear();

        Assert.NotEmpty(authorized.Operations);
        Assert.NotEmpty(authorized.VerificationProbes);
    }

    [Fact]
    public void Authorize_NoChanges_NotAuthorized()
    {
        var snapshot = RoutePlannerTests.Network().Route("192.0.2.0/24", "203.0.113.1", luid: RoutePlannerTests.EthernetLuid).Build();

        var result = Authorize(snapshot, PolicyFactory.Active(), RoutePlannerTests.Context());

        Assert.True(result.Plan.Gate.IsOpen);
        Assert.False(result.Plan.HasChanges);
        Assert.Null(result.Authorized);
    }

    [Fact]
    public void AuthorizedRoutePlan_HasNoPublicConstructor()
    {
        Assert.Empty(typeof(AuthorizedRoutePlan).GetConstructors(PublicInstance));
        AssertNoPublicSetters(typeof(AuthorizedRoutePlan));
    }

    [Fact]
    public void AuthorizedRoutePlan_JsonDeserialization_Throws()
    {
        Assert.Throws<NotSupportedException>(() => JsonSerializer.Deserialize<AuthorizedRoutePlan>("{}"));
    }

    [Fact]
    public void ValidatedPolicy_HasNoPublicConstructorOrInitAccessors()
    {
        Assert.Empty(typeof(ValidatedPolicy).GetConstructors(PublicInstance));
        AssertNoPublicSetters(typeof(ValidatedPolicy));
    }
}
