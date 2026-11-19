using Ntm.Core.Codes;
using Ntm.Core.Inventory;
using Ntm.Core.Probes;
using Ntm.Service.Orchestration;

namespace Ntm.Service.Tests.Orchestration;

public class StatusCodeResolverTests
{
    private static readonly NtmStatusCode[] Priority =
    [
        NtmStatusCode.RollbackIncomplete, NtmStatusCode.RouteConflict, NtmStatusCode.EnforcementSuspected, NtmStatusCode.PolicyInvalid,
        NtmStatusCode.NoApproval, NtmStatusCode.VpnStateUnknown, NtmStatusCode.DnsFailure, NtmStatusCode.ProxyUnavailable,
    ];

    public static TheoryData<NtmStatusCode, NtmStatusCode> OrderedPairs()
    {
        var data = new TheoryData<NtmStatusCode, NtmStatusCode>();
        for (var i = 0; i < Priority.Length; i++)
        {
            for (var j = i + 1; j < Priority.Length; j++)
            {
                data.Add(Priority[i], Priority[j]);
            }
        }

        return data;
    }

    private static ProbeResult Probe(ProbeOutcome outcome) =>
        new("t1", ExecutionContextKind.Service, outcome, null, null, TimeSpan.FromMilliseconds(5), DateTimeOffset.UnixEpoch);

    [Fact]
    public void Resolve_NoConditionsNoProbes_IsOkWithoutReasons()
    {
        var r = StatusCodeResolver.Resolve([], []);

        Assert.Equal(NtmStatusCode.Ok, r.Code);
        Assert.Empty(r.Reasons);
    }

    [Fact]
    public void Resolve_InertPolicy_IsNoApproval()
    {
        var r = StatusCodeResolver.Resolve([NtmStatusCode.NoApproval], []);

        Assert.Equal(NtmStatusCode.NoApproval, r.Code);
        Assert.Empty(r.Reasons);
    }

    [Fact]
    public void Resolve_OkConditionOnly_IsOkWithoutReasons()
    {
        var r = StatusCodeResolver.Resolve([NtmStatusCode.Ok], []);

        Assert.Equal(NtmStatusCode.Ok, r.Code);
        Assert.Empty(r.Reasons);
    }

    [Theory]
    [MemberData(nameof(OrderedPairs))]
    public void Resolve_TwoConditions_HigherPriorityWinsInEitherInputOrder(NtmStatusCode higher, NtmStatusCode lower)
    {
        var forward = StatusCodeResolver.Resolve([higher, lower], []);
        var reverse = StatusCodeResolver.Resolve([lower, higher], []);

        Assert.Equal(higher, forward.Code);
        Assert.Equal([lower], forward.Reasons);
        Assert.Equal(higher, reverse.Code);
        Assert.Equal([lower], reverse.Reasons);
    }

    [Fact]
    public void Resolve_AllConditions_ReasonsFollowPriorityAndExcludePrimary()
    {
        var r = StatusCodeResolver.Resolve(Priority.Reverse().Append(NtmStatusCode.Ok).ToArray(), []);

        Assert.Equal(NtmStatusCode.RollbackIncomplete, r.Code);
        Assert.Equal(Priority.Skip(1), r.Reasons);
    }

    [Fact]
    public void Resolve_DuplicateConditions_ListedOnce()
    {
        var r = StatusCodeResolver.Resolve([NtmStatusCode.NoApproval, NtmStatusCode.VpnStateUnknown, NtmStatusCode.VpnStateUnknown], []);

        Assert.Equal(NtmStatusCode.NoApproval, r.Code);
        Assert.Equal([NtmStatusCode.VpnStateUnknown], r.Reasons);
    }

    [Theory]
    [InlineData(ProbeOutcome.DnsFailure, NtmStatusCode.DnsFailure)]
    [InlineData(ProbeOutcome.ProxyUnavailable, NtmStatusCode.ProxyUnavailable)]
    [InlineData(ProbeOutcome.ProxyTunnelFailed, NtmStatusCode.ProxyUnavailable)]
    public void Resolve_ProbeFailure_UsesProbeEvaluatorCode(ProbeOutcome outcome, NtmStatusCode expected)
    {
        var r = StatusCodeResolver.Resolve([], [Probe(outcome)]);

        Assert.Equal(expected, r.Code);
        Assert.Equal(expected, ProbeEvaluator.ToStatusCode(outcome));
    }

    [Theory]
    [InlineData(ProbeOutcome.ProbeOk)]
    [InlineData(ProbeOutcome.ProxyAuthRequired)]
    [InlineData(ProbeOutcome.TcpTimeout)]
    [InlineData(ProbeOutcome.ProbeCancelled)]
    public void Resolve_ProbeOutcomeWithoutDedicatedCode_IsOk(ProbeOutcome outcome)
    {
        var r = StatusCodeResolver.Resolve([], [Probe(outcome)]);

        Assert.Equal(NtmStatusCode.Ok, r.Code);
        Assert.Empty(r.Reasons);
    }

    [Fact]
    public void Resolve_DnsAndProxyProbeFailures_DnsFirstThenProxyReason()
    {
        var r = StatusCodeResolver.Resolve([], [Probe(ProbeOutcome.ProxyUnavailable), Probe(ProbeOutcome.DnsFailure), Probe(ProbeOutcome.DnsFailure)]);

        Assert.Equal(NtmStatusCode.DnsFailure, r.Code);
        Assert.Equal([NtmStatusCode.ProxyUnavailable], r.Reasons);
    }

    [Fact]
    public void Resolve_ConditionAndProbeFailure_ConditionWins()
    {
        var r = StatusCodeResolver.Resolve([NtmStatusCode.VpnStateUnknown], [Probe(ProbeOutcome.DnsFailure)]);

        Assert.Equal(NtmStatusCode.VpnStateUnknown, r.Code);
        Assert.Equal([NtmStatusCode.DnsFailure], r.Reasons);
    }

    [Fact]
    public void Resolve_ProbeCodeAlsoPassedAsCondition_ListedOnce()
    {
        var r = StatusCodeResolver.Resolve([NtmStatusCode.NoApproval, NtmStatusCode.DnsFailure], [Probe(ProbeOutcome.DnsFailure)]);

        Assert.Equal([NtmStatusCode.DnsFailure], r.Reasons);
    }

    [Fact]
    public void Resolve_NullArguments_Throw()
    {
        Assert.Throws<ArgumentNullException>(() => StatusCodeResolver.Resolve(null!, []));
        Assert.Throws<ArgumentNullException>(() => StatusCodeResolver.Resolve([], null!));
    }

    [Fact]
    public void Resolve_UndefinedCode_Throws()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => StatusCodeResolver.Resolve([(NtmStatusCode)99], []));
    }

    [Fact]
    public void Starting_IsStartingOkWithEmptyView()
    {
        var now = new DateTimeOffset(2026, 11, 19, 12, 0, 0, TimeSpan.Zero);

        var s = ServiceStatus.Starting(now);

        Assert.Equal(Ntm.Core.State.ServiceState.Starting, s.State);
        Assert.Equal(NtmStatusCode.Ok, s.Code);
        Assert.Empty(s.Reasons);
        Assert.Equal(Ntm.Core.Vpn.VpnState.Unknown, s.StableVpn);
        Assert.Null(s.Policy);
        Assert.Equal(0, s.OwnedRouteCount);
        Assert.Equal(now, s.UpdatedUtc);
    }

    [Fact]
    public void Store_PublishReplacesCurrent()
    {
        var now = DateTimeOffset.UnixEpoch;
        var store = new ServiceStatusStore(ServiceStatus.Starting(now));
        var next = store.Current with { State = Ntm.Core.State.ServiceState.Monitoring, Code = NtmStatusCode.NoApproval };

        store.Publish(next);

        Assert.Same(next, store.Current);
    }

    [Fact]
    public void Store_PublishNull_Throws()
    {
        var store = new ServiceStatusStore(ServiceStatus.Starting(DateTimeOffset.UnixEpoch));

        Assert.Throws<ArgumentNullException>(() => store.Publish(null!));
    }
}
