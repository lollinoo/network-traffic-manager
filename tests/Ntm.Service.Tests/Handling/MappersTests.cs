using System.Net;
using Ntm.Contracts;
using Ntm.Contracts.Dto;
using Ntm.Core.Browser;
using Ntm.Core.Codes;
using Ntm.Core.Identity;
using Ntm.Core.Inventory;
using Ntm.Core.Net;
using Ntm.Core.Policy;
using Ntm.Service.Handling;
using Ntm.Service.Orchestration;

namespace Ntm.Service.Tests.Handling;

public class MappersTests
{
    private static readonly DateTimeOffset Now = new(2026, 11, 19, 12, 0, 0, TimeSpan.Zero);

    public static TheoryData<Core.Codes.NtmStatusCode> StatusCodes => [.. Enum.GetValues<Core.Codes.NtmStatusCode>()];

    public static TheoryData<Core.State.ServiceState> ServiceStates => [.. Enum.GetValues<Core.State.ServiceState>()];

    public static TheoryData<Core.Vpn.VpnState> VpnStates => [.. Enum.GetValues<Core.Vpn.VpnState>()];

    public static TheoryData<Core.Vpn.Confidence> Confidences => [.. Enum.GetValues<Core.Vpn.Confidence>()];

    public static TheoryData<PolicyMode> PolicyModes => [.. Enum.GetValues<PolicyMode>()];

    public static TheoryData<ProbeProtocol> Protocols => [.. Enum.GetValues<ProbeProtocol>()];

    public static TheoryData<ExecutionContextKind> Contexts => [.. Enum.GetValues<ExecutionContextKind>()];

    public static TheoryData<Core.Probes.ProbeOutcome> Outcomes => [.. Enum.GetValues<Core.Probes.ProbeOutcome>()];

    public static TheoryData<DiffArea> Areas => [.. Enum.GetValues<DiffArea>()];

    public static TheoryData<ChangeKind> ChangeKinds => [.. Enum.GetValues<ChangeKind>()];

    // ---- StatusMapper ----

    [Theory]
    [MemberData(nameof(StatusCodes))]
    public void ToDto_EveryNtmStatusCode_MapsToTheSameWireName(Core.Codes.NtmStatusCode code)
    {
        var dto = StatusMapper.ToDto(Status() with { Code = code, Reasons = [code] }, "1.0.0", Now);

        Assert.Equal(WireName.Of(code), WireName.Of(dto.Code));
        Assert.Equal(WireName.Of(code), WireName.Of(Assert.Single(dto.Anomalies)));
        Assert.Equal(WireName.Of(code), Roundtrip(dto)["code"]);
    }

    [Theory]
    [MemberData(nameof(ServiceStates))]
    public void ToDto_EveryServiceState_Maps(Core.State.ServiceState state) =>
        Assert.Equal(state.ToString(), StatusMapper.ToDto(Status() with { State = state }, "1.0.0", Now).ServiceState.ToString());

    [Theory]
    [MemberData(nameof(VpnStates))]
    public void ToDto_EveryVpnState_Maps(Core.Vpn.VpnState state) =>
        Assert.Equal(state.ToString(), StatusMapper.ToDto(Status() with { StableVpn = state }, "1.0.0", Now).VpnState.ToString());

    [Theory]
    [MemberData(nameof(Confidences))]
    public void ToDto_EveryConfidence_Maps(Core.Vpn.Confidence confidence)
    {
        var vpn = new Core.Vpn.VpnAssessment(Core.Vpn.VpnState.Connected, confidence, [], []);
        Assert.Equal(confidence.ToString(), StatusMapper.ToDto(Status() with { Vpn = vpn }, "1.0.0", Now).VpnConfidence.ToString());
    }

    [Theory]
    [MemberData(nameof(PolicyModes))]
    public void ToDto_EveryPolicyMode_MapsWhenValid(PolicyMode mode) =>
        Assert.Equal(mode.ToString(), StatusMapper.ToDto(Status() with { Policy = Policy() with { Mode = mode } }, "1.0.0", Now).Mode.ToString());

    [Theory]
    [MemberData(nameof(Protocols))]
    public void ToDto_EveryProbeProtocol_MapsToKind(ProbeProtocol protocol)
    {
        var status = Status() with { Policy = Policy() with { Probes = [Probe("p1", protocol: protocol)] } };

        Assert.Equal(protocol.ToString(), Assert.Single(StatusMapper.ToDto(status, "1.0.0", Now).Policy!.Probes).Kind.ToString());
    }

    [Theory]
    [MemberData(nameof(Contexts))]
    public void ToDto_EveryExecutionContext_MapsToProbeContext(ExecutionContextKind context)
    {
        var status = WithRun(Result("p1", Core.Probes.ProbeOutcome.ProbeOk) with { Context = context });

        Assert.Equal(context.ToString(), Assert.Single(StatusMapper.ToDto(status, "1.0.0", Now).LastDiagnostics!.Results).Context.ToString());
    }

    [Fact]
    public void ToDto_InertStatus_IsMonitoringDiagnosticsOnlyNoApproval()
    {
        var status = Status() with
        {
            State = Core.State.ServiceState.Monitoring,
            Code = Core.Codes.NtmStatusCode.NoApproval,
            Policy = Policy() with { Mode = PolicyMode.DiagnosticsOnly, KillSwitch = true },
        };

        var dto = StatusMapper.ToDto(status, "1.2.3", Now);

        Assert.Equal(Contracts.Dto.ServiceState.Monitoring, dto.ServiceState);
        Assert.Equal(OperatingMode.DiagnosticsOnly, dto.Mode);
        Assert.Equal(Contracts.Dto.NtmStatusCode.NoApproval, dto.Code);
        Assert.Equal("NO_APPROVAL", Roundtrip(dto)["code"]);
        Assert.True(dto.Policy!.KillSwitch);
        Assert.Equal("1.2.3", dto.AgentVersion);
        Assert.Equal(Now, dto.GeneratedUtc);
    }

    [Fact]
    public void ToDto_StartingStatusWithoutPolicy_HasNullRevisionAndSerializes()
    {
        var dto = StatusMapper.ToDto(ServiceStatus.Starting(Now), "1.0.0", Now);

        Assert.Null(dto.PolicyRevision);
        Assert.Null(dto.Policy);
        Assert.Equal(OperatingMode.DiagnosticsOnly, dto.Mode);
        Assert.Equal(Contracts.Dto.ServiceState.Starting, dto.ServiceState);
        Assert.Null(dto.VpnConfidence);
        Assert.Equal(NetworkIdentityState.Unknown, dto.CorporateNetwork);
        Assert.Equal(HealthState.NotVerified, dto.ServiceXHealth);
        Assert.Equal(HealthState.NotVerified, dto.ServiceYHealth);
        Assert.Equal(EdgePolicyState.Unknown, dto.EdgePolicy);
        Assert.Equal(ProxyState.Unknown, dto.Proxy);
        Assert.Contains("policyRevision", Json(dto), StringComparison.Ordinal);
    }

    [Fact]
    public void ToDto_RejectedPolicy_ReportsDiagnosticsOnlyAndInvalid()
    {
        var status = Status() with { Policy = Policy() with { Mode = PolicyMode.ApprovedRoutes, IsValid = false } };

        var dto = StatusMapper.ToDto(status, "1.0.0", Now);

        Assert.Equal(OperatingMode.DiagnosticsOnly, dto.Mode);
        Assert.False(dto.Policy!.IsValid);
        Assert.Equal(7, dto.PolicyRevision);
    }

    [Fact]
    public void ToDto_PolicySummary_CarriesIdsAndKindsNeverHosts()
    {
        var status = Status() with
        {
            Policy = Policy() with
            {
                Probes = [Probe("dns-x", protocol: ProbeProtocol.Dns)],
                Capabilities = [Capability.ApprovedRoutes],
                RouteExceptionIds = ["rx-1"],
                ValidUntilUtc = Now.AddDays(1),
            },
        };

        var dto = StatusMapper.ToDto(status, "1.0.0", Now);

        var probe = Assert.Single(dto.Policy!.Probes);
        Assert.Equal("dns-x", probe.Id);
        Assert.Equal(ProbeKind.Dns, probe.Kind);
        Assert.Equal(["ApprovedRoutes"], dto.Policy.ApprovedCapabilities);
        Assert.Equal(["rx-1"], dto.Policy.RouteExceptionIds);
        Assert.Equal(Now.AddDays(1), dto.Policy.ValidUntilUtc);
        Assert.DoesNotContain("contoso", Json(dto), StringComparison.Ordinal);
    }

    [Theory]
    [MemberData(nameof(Outcomes))]
    public void ToDto_EveryProbeOutcome_MapsPerRule(Core.Probes.ProbeOutcome outcome)
    {
        var dto = Assert.Single(StatusMapper.ToDto(WithRun(Result("p1", outcome)), "1.0.0", Now).LastDiagnostics!.Results);

        var expected = outcome switch
        {
            Core.Probes.ProbeOutcome.ProbeOk => Contracts.Dto.ProbeOutcome.Passed,
            Core.Probes.ProbeOutcome.ProbeTimeout or Core.Probes.ProbeOutcome.TcpTimeout => Contracts.Dto.ProbeOutcome.TimedOut,
            Core.Probes.ProbeOutcome.ProbeCancelled => Contracts.Dto.ProbeOutcome.Skipped,
            _ => Contracts.Dto.ProbeOutcome.Failed,
        };
        Assert.Equal(expected, dto.Outcome);
        Assert.Equal(WireName.Of(outcome), dto.Code);
        Assert.Equal("p1", dto.ProbeId);
        Assert.Equal(250, dto.DurationMs);
    }

    [Theory]
    [InlineData(Core.Probes.ProbeOutcome.TcpRefused, ProbeOutcome.Passed)]
    [InlineData(Core.Probes.ProbeOutcome.ProbeTimeout, ProbeOutcome.Passed)]
    [InlineData(Core.Probes.ProbeOutcome.ProbeOk, ProbeOutcome.Failed)]
    [InlineData(Core.Probes.ProbeOutcome.ProbeCancelled, ProbeOutcome.Skipped)]
    [InlineData(Core.Probes.ProbeOutcome.ProbeError, ProbeOutcome.Failed)]
    public void ToDto_UnreachableExpectation_PassedOnlyWhenAConclusiveFailureIsObserved(Core.Probes.ProbeOutcome outcome, ProbeOutcome expected)
    {
        var status = WithRun(Probe("p1", PrefixOwner.Y, ProbeProtocol.Tcp, ProbeExpectation.Unreachable), Result("p1", outcome));

        var dto = Assert.Single(StatusMapper.ToDto(status, "1.0.0", Now).LastDiagnostics!.Results);

        Assert.Equal(expected, dto.Outcome);
    }

    [Fact]
    public void ToDto_UnreachableProbeRefused_IsPassedAndItsOwnerHealthIsReachable()
    {
        var status = WithRun(Probe("p1", PrefixOwner.Y, ProbeProtocol.Tcp, ProbeExpectation.Unreachable), Result("p1", Core.Probes.ProbeOutcome.TcpRefused));

        var dto = StatusMapper.ToDto(status, "1.0.0", Now);

        Assert.Equal(ProbeOutcome.Passed, Assert.Single(dto.LastDiagnostics!.Results).Outcome);
        Assert.Equal(HealthState.Reachable, dto.ServiceYHealth);
        Assert.Equal(HealthState.NotVerified, dto.ServiceXHealth);
    }

    [Fact]
    public void ToDto_ResultOfAProbeNoLongerInThePolicy_IsDropped()
    {
        var dto = StatusMapper.ToDto(WithRun(Result("gone", Core.Probes.ProbeOutcome.ProbeOk)), "1.0.0", Now);

        Assert.Empty(dto.LastDiagnostics!.Results);
    }

    [Fact]
    public void ToDto_Run_CarriesIdAndTimes()
    {
        var run = new DiagnosticsSummary("run-1", Now.AddSeconds(-5), Now, [Result("p1", Core.Probes.ProbeOutcome.ProbeOk)], false);

        var dto = StatusMapper.ToDto(Status() with { Policy = Policy(), LastDiagnostics = run }, "1.0.0", Now).LastDiagnostics!;

        Assert.Equal("run-1", dto.RunId);
        Assert.Equal(Now.AddSeconds(-5), dto.StartedUtc);
        Assert.Equal(Now, dto.CompletedUtc);
    }

    [Fact]
    public void ToDto_Health_IsAggregatedPerOwner()
    {
        var status = Status() with
        {
            Policy = Policy() with
            {
                Probes =
                [
                    Probe("x1"),
                    Probe("x2", protocol: ProbeProtocol.Tcp),
                    Probe("y1", PrefixOwner.Y, ProbeProtocol.Dns),
                ],
            },
            LastDiagnostics = new DiagnosticsSummary("r", Now, Now,
                [Result("x1", Core.Probes.ProbeOutcome.ProbeOk), Result("x2", Core.Probes.ProbeOutcome.TcpRefused), Result("y1", Core.Probes.ProbeOutcome.ProbeCancelled)], false),
        };

        var dto = StatusMapper.ToDto(status, "1.0.0", Now);

        Assert.Equal(HealthState.Unreachable, dto.ServiceXHealth);
        Assert.Equal(HealthState.NotVerified, dto.ServiceYHealth);
    }

    [Fact]
    public void ToDto_Health_AllPassedIsReachable()
    {
        var status = WithRun(Result("p1", Core.Probes.ProbeOutcome.ProbeOk));

        Assert.Equal(HealthState.Reachable, StatusMapper.ToDto(status, "1.0.0", Now).ServiceXHealth);
    }

    [Theory]
    [InlineData(null, ProxyState.Unknown)]
    [InlineData(BrowserCheck.NotExpected, ProxyState.NotExpected)]
    [InlineData(BrowserCheck.ProxyNotConfigured, ProxyState.NotConfigured)]
    [InlineData(BrowserCheck.ProxyMismatch, ProxyState.NotConfigured)]
    [InlineData(BrowserCheck.LegacyPolicyConflict, ProxyState.Unknown)]
    [InlineData(BrowserCheck.Ok, ProxyState.Unknown)]
    public void ToDto_Proxy_FollowsTheBrowserCheck(BrowserCheck? check, ProxyState expected) =>
        Assert.Equal(expected, StatusMapper.ToDto(Status() with { Browser = check }, "1.0.0", Now).Proxy);

    [Fact]
    public void ToDto_ProxyOk_ViaProxyTargetsDecideReachability()
    {
        var proxied = Probe("p1", PrefixOwner.Y, viaProxy: true);

        var reachable = StatusMapper.ToDto(WithRun(proxied, Result("p1", Core.Probes.ProbeOutcome.ProbeOk)) with { Browser = BrowserCheck.Ok }, "1.0.0", Now);
        var broken = StatusMapper.ToDto(WithRun(proxied, Result("p1", Core.Probes.ProbeOutcome.ProxyTunnelFailed)) with { Browser = BrowserCheck.Ok }, "1.0.0", Now);

        Assert.Equal(ProxyState.Reachable, reachable.Proxy);
        Assert.Equal(ProxyState.Unreachable, broken.Proxy);
    }

    // only an answer through the proxy (a response, a 407) proves it works
    [Theory]
    [InlineData(Core.Probes.ProbeOutcome.ProbeOk)]
    [InlineData(Core.Probes.ProbeOutcome.RedirectObserved)]
    [InlineData(Core.Probes.ProbeOutcome.HttpAuthFailed)]
    [InlineData(Core.Probes.ProbeOutcome.ProxyAuthRequired)]
    [InlineData(Core.Probes.ProbeOutcome.HttpGatewayError)]
    [InlineData(Core.Probes.ProbeOutcome.HttpUnexpectedStatus)]
    public void ToDto_ProxyOk_AViaProxyAnswerProvesTheProxyReachable(Core.Probes.ProbeOutcome outcome)
    {
        var dto = StatusMapper.ToDto(WithRun(Probe("p1", PrefixOwner.Y, viaProxy: true), Result("p1", outcome)) with { Browser = BrowserCheck.Ok }, "1.0.0", Now);

        Assert.Equal(ProxyState.Reachable, dto.Proxy);
    }

    // a timeout, a missing route, an internal error or a cancelled probe says nothing about the proxy (SPEC 11: no verdict without evidence)
    [Theory]
    [InlineData(Core.Probes.ProbeOutcome.ProbeTimeout)]
    [InlineData(Core.Probes.ProbeOutcome.TcpTimeout)]
    [InlineData(Core.Probes.ProbeOutcome.NoRouteObserved)]
    [InlineData(Core.Probes.ProbeOutcome.ProbeError)]
    [InlineData(Core.Probes.ProbeOutcome.ProbeCancelled)]
    [InlineData(Core.Probes.ProbeOutcome.DnsFailure)]
    [InlineData(Core.Probes.ProbeOutcome.TcpRefused)]
    [InlineData(Core.Probes.ProbeOutcome.TlsValidationFailed)]
    [InlineData(Core.Probes.ProbeOutcome.HttpProtocolAnomaly)]
    public void ToDto_ProxyOk_ViaProxyNonAnswerLeavesTheProxyUnknown(Core.Probes.ProbeOutcome outcome)
    {
        var dto = StatusMapper.ToDto(WithRun(Probe("p1", PrefixOwner.Y, viaProxy: true), Result("p1", outcome)) with { Browser = BrowserCheck.Ok }, "1.0.0", Now);

        Assert.Equal(ProxyState.Unknown, dto.Proxy);
    }

    // a via-proxy target that EXPECTS a failure passes on a timeout, yet the timeout still proves nothing about the proxy
    [Fact]
    public void ToDto_ProxyOk_ViaProxyTimeoutPassingAnUnreachableExpectationLeavesTheProxyUnknown()
    {
        var probe = Probe("p1", PrefixOwner.Y, expect: ProbeExpectation.Unreachable, viaProxy: true);

        var dto = StatusMapper.ToDto(WithRun(probe, Result("p1", Core.Probes.ProbeOutcome.ProbeTimeout)) with { Browser = BrowserCheck.Ok }, "1.0.0", Now);

        Assert.Equal(ProxyState.Unknown, dto.Proxy);
    }

    [Fact]
    public void ToDto_ProxyOk_ViaProxyAnswerWinsOverAnotherViaProxyTimeout()
    {
        var status = Status() with
        {
            Policy = Policy() with { Probes = [Probe("p1", PrefixOwner.Y, viaProxy: true), Probe("p2", PrefixOwner.Y, viaProxy: true)] },
            LastDiagnostics = new DiagnosticsSummary(
                "run-1", Now, Now, [Result("p1", Core.Probes.ProbeOutcome.ProbeTimeout), Result("p2", Core.Probes.ProbeOutcome.ProbeOk)], false),
            Browser = BrowserCheck.Ok,
        };

        Assert.Equal(ProxyState.Reachable, StatusMapper.ToDto(status, "1.0.0", Now).Proxy);
    }

    [Fact]
    public void ToDto_ProxyOk_DirectProbeSaysNothingAboutTheProxy()
    {
        var direct = StatusMapper.ToDto(WithRun(Result("p1", Core.Probes.ProbeOutcome.ProbeOk)) with { Browser = BrowserCheck.Ok }, "1.0.0", Now);

        Assert.Equal(ProxyState.Unknown, direct.Proxy);
    }

    [Fact]
    public void ToDto_CorporateNetwork_FollowsIdentity()
    {
        var confirmed = new NetworkIdentityResult([new InterfaceIdentityCheck(Guid.NewGuid(), true, [])]);
        var denied = new NetworkIdentityResult([new InterfaceIdentityCheck(Guid.NewGuid(), false, [IdentityFinding.InterfaceDown])]);

        Assert.Equal(NetworkIdentityState.Confirmed, StatusMapper.ToDto(Status() with { Identity = confirmed }, "1.0.0", Now).CorporateNetwork);
        Assert.Equal(NetworkIdentityState.NotDetected, StatusMapper.ToDto(Status() with { Identity = denied }, "1.0.0", Now).CorporateNetwork);
        Assert.Equal(NetworkIdentityState.Unknown, StatusMapper.ToDto(Status() with { Identity = NetworkIdentityResult.None }, "1.0.0", Now).CorporateNetwork);
    }

    [Fact]
    public void ToDto_EdgePolicy_FollowsTheReport()
    {
        var configured = new EdgePolicyReport(PolicyHive.Machine, true, true, "fixed_servers", "proxy:8080", false, null, null, null, []);
        var absent = new EdgePolicyReport(PolicyHive.Machine, false, false, null, null, false, null, null, null, []);

        Assert.Equal(EdgePolicyState.Configured, StatusMapper.ToDto(Status() with { Edge = configured }, "1.0.0", Now).EdgePolicy);
        Assert.Equal(EdgePolicyState.NotConfigured, StatusMapper.ToDto(Status() with { Edge = absent }, "1.0.0", Now).EdgePolicy);
    }

    [Fact]
    public void ToDto_UndefinedCoreEnum_Throws()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => StatusMapper.ToDto(Status() with { State = (Core.State.ServiceState)99 }, "1.0.0", Now));
        Assert.Throws<ArgumentOutOfRangeException>(() => StatusMapper.ToDto(Status() with { Code = (Core.Codes.NtmStatusCode)99 }, "1.0.0", Now));
    }

    [Fact]
    public void ToDto_FullStatus_SerializesWithoutRawAddressesOrHosts()
    {
        var status = WithRun(Result("p1", Core.Probes.ProbeOutcome.TlsValidationFailed)) with
        {
            Vpn = new Core.Vpn.VpnAssessment(Core.Vpn.VpnState.Connected, Core.Vpn.Confidence.High, [Core.Vpn.VpnEvidence.IdentApproved], [Guid.NewGuid()]),
            Edge = new EdgePolicyReport(PolicyHive.Machine, true, true, "fixed_servers", "10.20.30.40:8080", false, null, null, null, []),
        };

        var json = Json(StatusMapper.ToDto(status, "1.0.0", Now));

        Assert.DoesNotContain("10.20.30.40", json, StringComparison.Ordinal);
        Assert.DoesNotContain("intranet", json, StringComparison.Ordinal);
        Assert.DoesNotContain("corp.example", json, StringComparison.Ordinal);
        Assert.DoesNotContain("/health", json, StringComparison.Ordinal);
        Assert.Contains("TLS_VALIDATION_FAILED", json, StringComparison.Ordinal);
    }

    // ---- SnapshotSummaryMapper ----

    [Fact]
    public void ToDto_NoSnapshot_ReturnsNull() => Assert.Null(SnapshotSummaryMapper.ToDto(null, null));

    [Fact]
    public void ToDto_Snapshot_MasksEveryAddressAndHostInTheSerializedDto()
    {
        var snapshot = Snapshot(
            Interface(1, "vpn.hq.example.com", ifType: 131, addresses: ["192.168.1.10", "2001:db8:abcd::1"], gateways: ["192.168.1.1", "fe80::1"],
                dns: ["10.99.0.53", "2001:db8:ffff::53"]));

        var dto = SnapshotSummaryMapper.ToDto(snapshot, null)!;
        var json = JsonSnapshot(dto);

        var item = Assert.Single(dto.Interfaces);
        Assert.Equal(["192.168.x.x", "2001:db8:x::"], item.Addresses);
        Assert.Equal(["192.168.x.x", "fe80:0:x::"], item.Gateways);
        Assert.Equal(["10.99.x.x", "2001:db8:x::"], item.DnsServers);
        Assert.Equal(InterfaceKind.Tunnel, item.Kind);
        Assert.DoesNotContain("192.168.1", json, StringComparison.Ordinal);
        Assert.DoesNotContain("10.99.0", json, StringComparison.Ordinal);
        Assert.DoesNotContain("abcd", json, StringComparison.Ordinal);
        Assert.DoesNotContain("ffff", json, StringComparison.Ordinal);
        Assert.DoesNotContain("vpn.hq", json, StringComparison.Ordinal);
        Assert.DoesNotContain("00000001-0000", json, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(6u, 0u, InterfaceKind.Ethernet)]
    [InlineData(71u, 0u, InterfaceKind.Wireless)]
    [InlineData(131u, 0u, InterfaceKind.Tunnel)]
    [InlineData(53u, 11u, InterfaceKind.Tunnel)]
    [InlineData(24u, 0u, InterfaceKind.Loopback)]
    [InlineData(53u, 0u, InterfaceKind.Other)]
    public void ToDto_InterfaceKind_FollowsIfTypeAndTunnelType(uint ifType, uint tunnelType, InterfaceKind expected)
    {
        var snapshot = Snapshot(Interface(1, "x", ifType: ifType, tunnelType: tunnelType));

        Assert.Equal(expected, Assert.Single(SnapshotSummaryMapper.ToDto(snapshot, null)!.Interfaces).Kind);
    }

    [Fact]
    public void ToDto_InterfaceFlags_AreDerivedFromTheSnapshot()
    {
        var up = Interface(1, "Ethernet", metric: 25);
        var down = Interface(2, "Wi-Fi", status: OperStatus.Down);
        var snapshot = Snapshot(up, down) with
        {
            Routes = [Route("0.0.0.0/0", "10.0.0.1", up.Luid), Route("10.1.0.0/16", "10.0.0.1", up.Luid), Route("::/0", "::", down.Luid), Route("fd00::/8", "::", up.Luid)],
        };

        var dto = SnapshotSummaryMapper.ToDto(snapshot, null, vpnInterfaceIds: new HashSet<Guid> { down.Id })!;

        Assert.Equal(2, dto.Interfaces.Count);
        Assert.True(dto.Interfaces[0].IsUp);
        Assert.True(dto.Interfaces[0].HasDefaultRoute);
        Assert.False(dto.Interfaces[0].IsVpnCandidate);
        Assert.Equal(25, dto.Interfaces[0].Ipv4Metric);
        Assert.False(dto.Interfaces[1].IsUp);
        Assert.True(dto.Interfaces[1].HasDefaultRoute);
        Assert.True(dto.Interfaces[1].IsVpnCandidate);
        Assert.Equal(2, dto.Ipv4RouteCount);
        Assert.Equal(2, dto.Ipv6RouteCount);
        Assert.Equal(snapshot.CapturedUtc, dto.CapturedUtc);
        Assert.False(dto.Truncated);
    }

    [Fact]
    public void ToDto_MoreThan64Interfaces_AreCappedAndTruncated()
    {
        var snapshot = Snapshot([.. Enumerable.Range(1, 70).Select(i => Interface(i, $"if{i}"))]);

        var dto = SnapshotSummaryMapper.ToDto(snapshot, null)!;

        Assert.Equal(64, dto.Interfaces.Count);
        Assert.True(dto.Truncated);
    }

    [Fact]
    public void ToDto_FilterInterfaces_AreLeftOutOfTheList()
    {
        var wifi = Interface(1, "Wi-Fi", ifType: 71);
        var filter = Interface(2, "Wi-Fi-QoS Packet Scheduler-0000", ifType: 71) with { FilterInterface = true };

        var dto = SnapshotSummaryMapper.ToDto(Snapshot(wifi, filter), null)!;

        Assert.Equal(["Wi-Fi"], dto.Interfaces.Select(i => i.DisplayName));
        Assert.False(dto.Truncated);
    }

    [Fact]
    public void ToDto_FilterInterfaces_DoNotCountTowardTheCap()
    {
        var filters = Enumerable.Range(1, 30).Select(i => Interface(i, $"filter{i}") with { FilterInterface = true });
        var real = Enumerable.Range(31, 64).Select(i => Interface(i, $"if{i}"));

        var dto = SnapshotSummaryMapper.ToDto(Snapshot([.. filters, .. real]), null)!;

        Assert.Equal(64, dto.Interfaces.Count);
        Assert.False(dto.Truncated);
    }

    [Fact]
    public void ToDto_MoreThan16ValuesPerList_AreCappedAndTruncated()
    {
        var many = Enumerable.Range(1, 20).Select(i => $"10.{i}.0.1").ToArray();
        var snapshot = Snapshot(Interface(1, "Ethernet", addresses: many, gateways: many, dns: many));

        var dto = SnapshotSummaryMapper.ToDto(snapshot, null)!;

        var item = Assert.Single(dto.Interfaces);
        Assert.Equal(16, item.Addresses.Count);
        Assert.Equal(16, item.Gateways.Count);
        Assert.Equal(16, item.DnsServers.Count);
        Assert.True(dto.Truncated);
    }

    [Fact]
    public void ToDto_ExactlyAtTheBounds_IsNotTruncated()
    {
        var sixteen = Enumerable.Range(1, 16).Select(i => $"10.{i}.0.1").ToArray();
        var snapshot = Snapshot([.. Enumerable.Range(1, 64).Select(i => Interface(i, $"if{i}", addresses: sixteen))]);

        var dto = SnapshotSummaryMapper.ToDto(snapshot, null)!;

        Assert.Equal(64, dto.Interfaces.Count);
        Assert.False(dto.Truncated);
    }

    [Theory]
    [MemberData(nameof(Areas))]
    public void ToDto_EveryDiffArea_Maps(DiffArea area)
    {
        var diff = Diff(new DiffEntry(area, ChangeKind.Added, "k", DiffTag.Unattributed, []));

        var entry = Assert.Single(SnapshotSummaryMapper.ToDto(Snapshot(), diff, Now.AddHours(-1))!.DiffSinceBaseline!.Entries);

        Assert.True(Enum.IsDefined(entry.Subject));
        Assert.StartsWith(area.ToString(), entry.Summary, StringComparison.Ordinal);
    }

    [Theory]
    [MemberData(nameof(ChangeKinds))]
    public void ToDto_EveryChangeKind_Maps(ChangeKind kind)
    {
        var diff = Diff(new DiffEntry(DiffArea.Route, kind, "k", DiffTag.Unattributed, []));

        var entry = Assert.Single(SnapshotSummaryMapper.ToDto(Snapshot(), diff, Now)!.DiffSinceBaseline!.Entries);

        Assert.Equal(kind == ChangeKind.Modified ? DiffChange.Changed : Enum.Parse<DiffChange>(kind.ToString()), entry.Change);
    }

    [Theory]
    [InlineData(DiffTag.ExpectedVpnChange, DiffAttribution.ExpectedVpnChange)]
    [InlineData(DiffTag.PhysicalChanged, DiffAttribution.PhysicalChanged)]
    [InlineData(DiffTag.Unattributed, DiffAttribution.Unattributed)]
    public void ToDto_EverySignificantDiffTag_MapsToItsAttribution(DiffTag tag, DiffAttribution expected)
    {
        var diff = Diff(new DiffEntry(DiffArea.Route, ChangeKind.Added, "k", tag, []));

        var entry = Assert.Single(SnapshotSummaryMapper.ToDto(Snapshot(), diff, Now)!.DiffSinceBaseline!.Entries);

        Assert.Equal(expected, entry.Attribution);
    }

    [Fact]
    public void DiffAttribution_CoversEveryDiffTagButNoise()
    {
        // Noise never leaves the service (ToDto drops it), every other tag must have a wire value
        Assert.Equal(
            Enum.GetNames<DiffTag>().Where(n => n != nameof(DiffTag.Noise)).Order(),
            Enum.GetNames<DiffAttribution>().Order());
    }

    [Fact]
    public void ToDto_Diff_CarriesBaselineAndDropsNoise()
    {
        var diff = Diff(
            new DiffEntry(DiffArea.Route, ChangeKind.Added, "route:224.0.0.0/4:0.0.0.0:x", DiffTag.Noise, []),
            new DiffEntry(DiffArea.DefaultRoute, ChangeKind.Modified, "default:ipv4", DiffTag.ExpectedVpnChange, [new FieldChange("owner", "a", "b")]));

        var dto = SnapshotSummaryMapper.ToDto(Snapshot(), diff, Now.AddMinutes(-3))!.DiffSinceBaseline!;

        Assert.Equal(Now.AddMinutes(-3), dto.BaselineUtc);
        var entry = Assert.Single(dto.Entries);
        Assert.Equal(DiffSubject.Route, entry.Subject);
        Assert.Equal(DiffChange.Changed, entry.Change);
        Assert.False(dto.Truncated);
    }

    [Fact]
    public void ToDto_DiffWithoutBaseline_FallsBackToTheSnapshotTime()
    {
        var snapshot = Snapshot();

        var dto = SnapshotSummaryMapper.ToDto(snapshot, Diff(new DiffEntry(DiffArea.Dns, ChangeKind.Added, "dns:global", DiffTag.Unattributed, [])))!;

        Assert.Equal(snapshot.CapturedUtc, dto.DiffSinceBaseline!.BaselineUtc);
    }

    [Fact]
    public void ToDto_NoDiff_LeavesDiffNull() => Assert.Null(SnapshotSummaryMapper.ToDto(Snapshot(), null)!.DiffSinceBaseline);

    [Fact]
    public void ToDto_MoreThan256DiffEntries_AreCappedAndTruncated()
    {
        var entries = Enumerable.Range(0, 300).Select(i => new DiffEntry(DiffArea.Address, ChangeKind.Added, $"addr:{i}", DiffTag.Unattributed, [])).ToArray();

        var dto = SnapshotSummaryMapper.ToDto(Snapshot(), Diff(entries), Now)!;

        Assert.Equal(256, dto.DiffSinceBaseline!.Entries.Count);
        Assert.True(dto.DiffSinceBaseline.Truncated);
        Assert.True(dto.Truncated);
    }

    [Fact]
    public void ToDto_DiffSummaries_NeverLeakAddressesGuidsOrNamespaces()
    {
        var guid = Guid.NewGuid();
        var diff = Diff(
            new DiffEntry(DiffArea.Route, ChangeKind.Added, $"route:10.20.30.0/24:10.20.30.1:{guid}", DiffTag.Unattributed,
                [new FieldChange("metric", null, "5")]),
            new DiffEntry(DiffArea.Address, ChangeKind.Removed, $"addr:{guid}:192.168.7.9/24", DiffTag.PhysicalChanged, []),
            new DiffEntry(DiffArea.Address, ChangeKind.Removed, $"addr:{guid}:2001:db8:1234:5678::9/64", DiffTag.PhysicalChanged, []),
            new DiffEntry(DiffArea.Nrpt, ChangeKind.Added, "nrpt:GroupPolicy:.corp.example.com,.hq.example.com", DiffTag.Unattributed, []),
            new DiffEntry(DiffArea.Dns, ChangeKind.Modified, $"dns:{guid}", DiffTag.Unattributed,
                [new FieldChange("servers", "10.0.0.53", "172.16.9.9"), new FieldChange("suffix", "corp.example.com", "other.example.com")]),
            new DiffEntry(DiffArea.Interface, ChangeKind.Added, $"if:{guid}", DiffTag.Unattributed, []));

        var dto = SnapshotSummaryMapper.ToDto(Snapshot(Interface(1, "Ethernet")), diff, Now)!;
        var json = JsonSnapshot(dto);

        Assert.Equal(6, dto.DiffSinceBaseline!.Entries.Count);
        foreach (var forbidden in new[] { guid.ToString(), "10.20.30", "192.168.7", "2001:db8:1234", "5678", "172.16.9", "10.0.0.53", "corp.example", "hq.example", "other.example" })
        {
            Assert.DoesNotContain(forbidden, json, StringComparison.Ordinal);
        }

        Assert.All(dto.DiffSinceBaseline.Entries, e => Assert.InRange(e.Summary.Length, 1, 256));
    }

    [Fact]
    public void ToDto_DiffSummary_NamesTheInterfaceWhenTheSnapshotKnowsIt()
    {
        var iface = Interface(1, "Ethernet 3");
        var diff = Diff(new DiffEntry(DiffArea.Interface, ChangeKind.Modified, $"if:{iface.Id}", DiffTag.PhysicalChanged,
            [new FieldChange("operStatus", "Up", "Down")]));

        var entry = Assert.Single(SnapshotSummaryMapper.ToDto(Snapshot(iface), diff, Now)!.DiffSinceBaseline!.Entries);

        Assert.Contains("Ethernet 3", entry.Summary, StringComparison.Ordinal);
        Assert.Contains("operStatus", entry.Summary, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("FullTunnelOPN", "fe80::a4eb:3dd7:1f5:601a/64")]
    [InlineData("Interface", "2001:db8:1234:5678::9/64")]
    [InlineData("Wi-Fi", "::1/128")] // starts with "::": the separator must still be told apart from the address
    public void ToDto_DiffSummary_Ipv6AddressKeepsTheSeparatorAfterTheInterfaceName(string name, string address)
    {
        var iface = Interface(1, name);
        var diff = Diff(new DiffEntry(DiffArea.Address, ChangeKind.Added, $"addr:{iface.Id}:{address}", DiffTag.PhysicalChanged, []));

        var entry = Assert.Single(SnapshotSummaryMapper.ToDto(Snapshot(iface), diff, Now)!.DiffSinceBaseline!.Entries);

        Assert.Equal($"Address Added {name}:[ipv6]", entry.Summary);
    }

    // ---- helpers ----

    private static ServiceStatus Status() => ServiceStatus.Starting(Now);

    private static PolicySummary Policy() =>
        new("policy-1", 7, PolicyMode.DiagnosticsOnly, false, null, true, [], [], []);

    private static ProbeRef Probe(
        string id, PrefixOwner owner = PrefixOwner.X, ProbeProtocol protocol = ProbeProtocol.Https,
        ProbeExpectation expect = ProbeExpectation.Reachable, bool viaProxy = false) =>
        new(id, protocol, ExecutionContextKind.Service, owner, expect, viaProxy);

    // a status whose policy knows probe "p1" (X, Https, Service, Reachable, direct) and whose last run holds the given results
    private static ServiceStatus WithRun(params Core.Probes.ProbeResult[] results) => WithRun(Probe("p1"), results);

    private static ServiceStatus WithRun(ProbeRef probe, params Core.Probes.ProbeResult[] results) =>
        Status() with
        {
            Policy = Policy() with { Probes = [probe] },
            LastDiagnostics = new DiagnosticsSummary("run-1", Now, Now, results, false),
        };

    private static Core.Probes.ProbeResult Result(string id, Core.Probes.ProbeOutcome outcome) =>
        new(id, ExecutionContextKind.Service, outcome, null, null, TimeSpan.FromMilliseconds(250), Now);

    private static string Json(StatusDto dto) =>
        System.Text.Encoding.UTF8.GetString(IpcJson.SerializeResponse(new IpcResponse<StatusDto> { Version = IpcProtocol.Version, Ok = true, Data = dto }));

    private static string JsonSnapshot(SnapshotSummaryDto dto) =>
        System.Text.Encoding.UTF8.GetString(IpcJson.SerializeResponse(new IpcResponse<SnapshotSummaryDto> { Version = IpcProtocol.Version, Ok = true, Data = dto }));

    // the top-level members of the serialized data object, as strings
    private static Dictionary<string, string> Roundtrip(StatusDto dto)
    {
        using var doc = System.Text.Json.JsonDocument.Parse(Json(dto));
        return doc.RootElement.GetProperty("data").EnumerateObject()
            .Where(p => p.Value.ValueKind == System.Text.Json.JsonValueKind.String)
            .ToDictionary(p => p.Name, p => p.Value.GetString()!);
    }

    private static SnapshotDiff Diff(params DiffEntry[] entries) =>
        new(entries, new Dictionary<DiffArea, int>(), []);

    private static NetworkSnapshot Snapshot(params NetworkInterfaceInfo[] interfaces) =>
        new(NetworkSnapshot.CurrentSchemaVersion, Now, ExecutionContextKind.Service, true, [], interfaces, [], [], [], null, null);

    private static NetworkInterfaceInfo Interface(
        int index, string name, uint ifType = 6, uint tunnelType = 0, OperStatus status = OperStatus.Up, uint metric = 25,
        string[]? addresses = null, string[]? gateways = null, string[]? dns = null) =>
        new(new Guid(index, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0), (ulong)index << 24, (uint)index, name, name, ifType, tunnelType, status,
            new IpFamilyState(true, metric, false), null,
            [.. (addresses ?? []).Select(a => new InterfaceAddress(IPAddress.Parse(a), a.Contains(':', StringComparison.Ordinal) ? 64 : 24))],
            [.. (gateways ?? []).Select(IPAddress.Parse)], [.. (dns ?? []).Select(IPAddress.Parse)], "", null);

    private static RouteEntry Route(string destination, string nextHop, ulong luid) =>
        new(Cidr.Parse(destination), IPAddress.Parse(nextHop), luid, 10, 3, 0, 0, false, false, true);
}
