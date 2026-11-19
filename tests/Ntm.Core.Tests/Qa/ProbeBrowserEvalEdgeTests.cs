using System.Globalization;
using Ntm.Core.Browser;
using Ntm.Core.Codes;
using Ntm.Core.Inventory;
using Ntm.Core.Policy;
using Ntm.Core.Probes;

namespace Ntm.Core.Tests.Qa;

public class ProbeBrowserEvalEdgeTests
{
    private static readonly ProbeOutcome[] AllOutcomes = Enum.GetValues<ProbeOutcome>();

    private static readonly ProbeOutcome[] TimeoutLikeOutcomes =
        [ProbeOutcome.TcpTimeout, ProbeOutcome.ProbeTimeout, ProbeOutcome.NoRouteObserved];

    private static readonly BrowserPolicy ProxyRequired = new(true, true, new ProxyEndpoint("proxy.corp.example", 8080));

    private static ProbeTarget Target(ExecutionContextKind context = ExecutionContextKind.Service,
        ProbeExpectation expect = ProbeExpectation.Reachable) =>
        new("x-https", PrefixOwner.X, ProbeProtocol.Https, "service.x.example", 443, "/", context, expect, false);

    private static ProbeResult Result(ProbeOutcome outcome, ExecutionContextKind context = ExecutionContextKind.Service,
        int? httpStatus = null, int? nativeCode = null) =>
        new("x-https", context, outcome, httpStatus, nativeCode, TimeSpan.FromSeconds(5), DateTimeOffset.UnixEpoch);

    private static EdgePolicyReport Report(bool keyPresent = true, bool proxySettingsPresent = true, string? proxyMode = "fixed_servers",
        string? proxyServer = "proxy.corp.example:8080", bool legacy = false, PolicyHive hive = PolicyHive.Machine,
        IReadOnlyList<string>? findings = null, bool? quic = null, string? doh = null, string? webRtc = null) =>
        new(hive, keyPresent, proxySettingsPresent, proxyMode, proxyServer, legacy, quic, doh, webRtc, findings ?? []);

    // ---- ProbeEvaluator: symptoms versus causes (SPEC 11, FR-05) ----

    [Fact]
    public void ToStatusCode_EveryOutcome_NeverClaimsAnEnforcementOrVpnCause()
    {
        // A probe is a symptom: only DNS and proxy transport failures may be named, never a VPN/enforcement/route cause.
        NtmStatusCode[] allowed = [NtmStatusCode.Ok, NtmStatusCode.DnsFailure, NtmStatusCode.ProxyUnavailable];

        foreach (var outcome in AllOutcomes)
        {
            Assert.Contains(ProbeEvaluator.ToStatusCode(outcome), allowed);
        }
    }

    [Theory]
    [InlineData(ProbeOutcome.TcpTimeout)]
    [InlineData(ProbeOutcome.ProbeTimeout)]
    [InlineData(ProbeOutcome.NoRouteObserved)]
    public void ToStatusCode_TimeoutLikeOutcome_IsNeitherEnforcementSuspectedNorRouteConflict(ProbeOutcome outcome)
    {
        var code = ProbeEvaluator.ToStatusCode(outcome);

        Assert.NotEqual(NtmStatusCode.EnforcementSuspected, code);
        Assert.NotEqual(NtmStatusCode.RouteConflict, code);
        Assert.NotEqual(NtmStatusCode.VpnStateUnknown, code);
        Assert.Equal(NtmStatusCode.Ok, code);
    }

    [Theory]
    [InlineData(ExecutionContextKind.Service)]
    [InlineData(ExecutionContextKind.User)]
    public void MeetsExpectation_TimeoutLikeOutcomes_NeverSatisfyReachableInEitherContext(ExecutionContextKind context)
    {
        foreach (var outcome in TimeoutLikeOutcomes)
        {
            Assert.False(ProbeEvaluator.MeetsExpectation(Target(context), Result(outcome, context)));
        }
    }

    [Fact]
    public void MeetsExpectation_ReachableAndUnreachable_NeverBothMet_AndNeitherOnlyForInconclusiveOrAnsweredOutcomes()
    {
        // Neither is met by an inconclusive outcome (cancelled, runner error, 407) or by one where the destination answered over
        // verified TLS: that is no pass for a negative probe and no 2xx for a positive one.
        ProbeOutcome[] neither =
        [
            ProbeOutcome.ProbeCancelled, ProbeOutcome.ProbeError, ProbeOutcome.ProxyAuthRequired, ProbeOutcome.HttpAuthFailed,
            ProbeOutcome.HttpProtocolAnomaly, ProbeOutcome.RedirectObserved, ProbeOutcome.HttpGatewayError, ProbeOutcome.HttpUnexpectedStatus,
        ];

        foreach (var outcome in AllOutcomes)
        {
            var reachable = ProbeEvaluator.MeetsExpectation(Target(expect: ProbeExpectation.Reachable), Result(outcome));
            var unreachable = ProbeEvaluator.MeetsExpectation(Target(expect: ProbeExpectation.Unreachable), Result(outcome));

            Assert.False(reachable && unreachable);
            Assert.Equal(neither.Contains(outcome), !reachable && !unreachable);
        }
    }

    [Theory]
    [InlineData(200)]
    [InlineData(204)]
    [InlineData(500)]
    [InlineData(null)]
    public void MeetsExpectation_ProbeOkWithAnyHttpStatus_UnreachableIsNeverMet(int? httpStatus)
    {
        Assert.False(ProbeEvaluator.MeetsExpectation(Target(expect: ProbeExpectation.Unreachable), Result(ProbeOutcome.ProbeOk, httpStatus: httpStatus)));
    }

    [Theory]
    [InlineData(ProbeOutcome.HttpGatewayError, 502)]
    [InlineData(ProbeOutcome.HttpUnexpectedStatus, 301)]
    [InlineData(ProbeOutcome.RedirectObserved, 302)]
    [InlineData(ProbeOutcome.HttpAuthFailed, 401)]
    public void MeetsExpectation_HttpStatusFailureOutcomes_DoNotSatisfyReachable(ProbeOutcome outcome, int httpStatus)
    {
        // A server answered, but the outcome (not the raw status) decides; none of these counts as reachable.
        Assert.False(ProbeEvaluator.MeetsExpectation(Target(), Result(outcome, httpStatus: httpStatus)));
    }

    [Fact]
    public void MeetsExpectation_ProbeErrorWithNativeCode_IsNotReachable()
    {
        Assert.False(ProbeEvaluator.MeetsExpectation(Target(), Result(ProbeOutcome.ProbeError, nativeCode: 10060)));
    }

    [Fact]
    public void MeetsExpectation_UndefinedOutcome_NeverSatisfiesReachable()
    {
        // A garbled/forward-version outcome must not read as success.
        Assert.False(ProbeEvaluator.MeetsExpectation(Target(), Result((ProbeOutcome)999)));
        Assert.False(ProbeEvaluator.MeetsExpectation(Target(), Result((ProbeOutcome)(-1))));
    }

    [Fact]
    public void ToStatusCode_UndefinedOutcome_DoesNotThrowAndIsOk()
    {
        Assert.Equal(NtmStatusCode.Ok, ProbeEvaluator.ToStatusCode((ProbeOutcome)999));
    }

    [Fact]
    public void MeetsExpectation_NullArguments_Throw()
    {
        Assert.Throws<ArgumentNullException>(() => ProbeEvaluator.MeetsExpectation(null!, Result(ProbeOutcome.ProbeOk)));
        Assert.Throws<ArgumentNullException>(() => ProbeEvaluator.MeetsExpectation(Target(), null!));
    }

    [Theory]
    [InlineData(ExecutionContextKind.Service, ExecutionContextKind.User)]
    [InlineData(ExecutionContextKind.User, ExecutionContextKind.Service)]
    public void MeetsExpectation_DoesNotRewriteContextOfTargetOrResult(ExecutionContextKind targetContext, ExecutionContextKind resultContext)
    {
        // T21: results stay labelled with the context they were measured in.
        var target = Target(targetContext);
        var result = Result(ProbeOutcome.ProbeOk, resultContext);
        var targetBefore = target with { };
        var resultBefore = result with { };

        _ = ProbeEvaluator.MeetsExpectation(target, result);

        Assert.Equal(targetBefore, target);
        Assert.Equal(resultBefore, result);
        Assert.Equal(targetContext, target.Context);
        Assert.Equal(resultContext, result.Context);
    }

    [Theory]
    [InlineData(ExecutionContextKind.Service)]
    [InlineData(ExecutionContextKind.User)]
    public void MeetsExpectation_ProbeOkReachable_MetInBothContexts(ExecutionContextKind context)
    {
        Assert.True(ProbeEvaluator.MeetsExpectation(Target(context), Result(ProbeOutcome.ProbeOk, context)));
    }

    [Fact]
    public void ToStatusCode_ProxyOutcomes_AreAllDistinctFromDnsFailure()
    {
        Assert.NotEqual(ProbeEvaluator.ToStatusCode(ProbeOutcome.DnsFailure), ProbeEvaluator.ToStatusCode(ProbeOutcome.ProxyUnavailable));
        Assert.NotEqual(ProbeEvaluator.ToStatusCode(ProbeOutcome.DnsFailure), ProbeEvaluator.ToStatusCode(ProbeOutcome.ProxyTunnelFailed));
        Assert.NotEqual(ProbeEvaluator.ToStatusCode(ProbeOutcome.DnsFailure), ProbeEvaluator.ToStatusCode(ProbeOutcome.ProxyAuthRequired));
    }

    // ---- BrowserPolicyEvaluator ----

    [Fact]
    public void Evaluate_NullArguments_Throw()
    {
        Assert.Throws<ArgumentNullException>(() => BrowserPolicyEvaluator.Evaluate(null!, ProxyRequired));
        Assert.Throws<ArgumentNullException>(() => BrowserPolicyEvaluator.Evaluate(Report(), null!));
    }

    [Fact]
    public void Evaluate_LegacyOnlyWithoutProxySettings_IsProxyNotConfigured()
    {
        // EDGE_LEGACY_PROXY_ONLY: legacy Proxy* values alone are not the approved ProxySettings policy.
        var report = Report(proxySettingsPresent: false, proxyMode: null, proxyServer: null, legacy: true);

        Assert.Equal(BrowserCheck.ProxyNotConfigured, BrowserPolicyEvaluator.Evaluate(report, ProxyRequired));
    }

    [Fact]
    public void Evaluate_LegacyOnlyWithMatchingLegacyServerText_IsStillProxyNotConfigured()
    {
        var report = Report(proxySettingsPresent: false, proxyServer: "proxy.corp.example:8080", legacy: true);

        Assert.Equal(BrowserCheck.ProxyNotConfigured, BrowserPolicyEvaluator.Evaluate(report, ProxyRequired));
    }

    [Fact]
    public void Evaluate_KeyAbsent_IsProxyNotConfigured()
    {
        var report = Report(keyPresent: false, proxySettingsPresent: false, proxyMode: null, proxyServer: null);

        Assert.Equal(BrowserCheck.ProxyNotConfigured, BrowserPolicyEvaluator.Evaluate(report, ProxyRequired));
    }

    [Theory]
    [InlineData(PolicyHive.Machine)]
    [InlineData(PolicyHive.User)]
    public void Evaluate_ResultIsIndependentOfHive(PolicyHive hive)
    {
        Assert.Equal(BrowserCheck.Ok, BrowserPolicyEvaluator.Evaluate(Report(hive: hive), ProxyRequired));
        Assert.Equal(BrowserCheck.ProxyNotConfigured, BrowserPolicyEvaluator.Evaluate(Report(hive: hive, proxySettingsPresent: false), ProxyRequired));
    }

    [Fact]
    public void Evaluate_ProxyNotExpectedWithApprovedEndpointStillSet_IsNotExpected()
    {
        var policy = new BrowserPolicy(true, false, new ProxyEndpoint("proxy.corp.example", 8080));

        Assert.Equal(BrowserCheck.NotExpected, BrowserPolicyEvaluator.Evaluate(Report(), policy));
        Assert.Equal(BrowserCheck.NotExpected, BrowserPolicyEvaluator.Evaluate(Report(proxyServer: "rogue.example:1"), policy));
    }

    [Fact]
    public void Evaluate_ProxyExpectedWithoutApprovedEndpointAndNoSettings_IsProxyNotConfiguredNotMismatch()
    {
        var policy = new BrowserPolicy(true, true, null);

        Assert.Equal(BrowserCheck.ProxyNotConfigured, BrowserPolicyEvaluator.Evaluate(Report(proxySettingsPresent: false, proxyServer: null), policy));
    }

    [Fact]
    public void Evaluate_ProxyExpectedWithoutApprovedEndpointAndLegacyValues_IsLegacyConflict()
    {
        var policy = new BrowserPolicy(true, true, null);

        Assert.Equal(BrowserCheck.LegacyPolicyConflict, BrowserPolicyEvaluator.Evaluate(Report(legacy: true), policy));
    }

    [Theory]
    [InlineData(" proxy.corp.example:8080")]
    [InlineData("proxy.corp.example:8080 ")]
    [InlineData("proxy.corp.example :8080")]
    [InlineData("proxy.corp.example:8080\n")]
    [InlineData("proxy.corp.example.:8080")]
    [InlineData("http://proxy.corp.example:8080")]
    [InlineData("https://proxy.corp.example:8080/")]
    [InlineData("proxy.corp.example:08080")]
    [InlineData("proxy.corp.example:+8080")]
    [InlineData("proxy.corp.example:80800")]
    [InlineData("proxy.corp.example:808")]
    [InlineData("user@proxy.corp.example:8080")]
    public void Evaluate_NearMissProxyServerText_IsProxyMismatch(string proxyServer)
    {
        Assert.Equal(BrowserCheck.ProxyMismatch, BrowserPolicyEvaluator.Evaluate(Report(proxyServer: proxyServer), ProxyRequired));
    }

    [Theory]
    [InlineData("proxy.corp.example:8080;other.example:8080")]
    [InlineData("other.example:8080;proxy.corp.example:8080")]
    [InlineData("proxy.corp.example:8080,direct://")]
    [InlineData("http=proxy.corp.example:8080;https=proxy.corp.example:8080")]
    [InlineData("proxy.corp.example:8080;direct://")]
    public void Evaluate_ProxyServerListOrFallbackEntry_IsProxyMismatch(string proxyServer)
    {
        // A list that merely contains the approved endpoint (or adds a direct fallback) is not the approved single proxy.
        Assert.Equal(BrowserCheck.ProxyMismatch, BrowserPolicyEvaluator.Evaluate(Report(proxyServer: proxyServer), ProxyRequired));
    }

    [Theory]
    [InlineData("pac_script")]
    [InlineData("auto_detect")]
    [InlineData("direct")]
    [InlineData("system")]
    [InlineData("")]
    [InlineData(null)]
    public void Evaluate_NonFixedProxyModeWithoutServer_IsProxyMismatch(string? proxyMode)
    {
        // PAC / auto-detect / direct mode carries no approved fixed server: never Ok (SPEC 10: PAC only without direct fallback).
        var report = Report(proxyMode: proxyMode, proxyServer: null);

        Assert.Equal(BrowserCheck.ProxyMismatch, BrowserPolicyEvaluator.Evaluate(report, ProxyRequired));
    }

    [Fact]
    public void Evaluate_PacModeWithLegacyValues_IsLegacyPolicyConflict()
    {
        var report = Report(proxyMode: "pac_script", proxyServer: null, legacy: true);

        Assert.Equal(BrowserCheck.LegacyPolicyConflict, BrowserPolicyEvaluator.Evaluate(report, ProxyRequired));
    }

    [Theory]
    [InlineData(true, null, null)]
    [InlineData(false, "1", "2")]
    [InlineData(true, "0", "1")]
    [InlineData(null, "automatic", "disable_non_proxified_udp")]
    [InlineData(false, "off", "default_public_interface_only")]
    public void Evaluate_QuicDohWebRtcState_DoesNotAffectProxyVerdict(bool? quic, string? doh, string? webRtc)
    {
        // QUIC/DoH/WebRTC states are reported (T17) but never flip the proxy check, in either direction.
        Assert.Equal(BrowserCheck.Ok, BrowserPolicyEvaluator.Evaluate(Report(quic: quic, doh: doh, webRtc: webRtc), ProxyRequired));
        Assert.Equal(BrowserCheck.ProxyMismatch, BrowserPolicyEvaluator.Evaluate(Report(proxyServer: "rogue:1", quic: quic, doh: doh, webRtc: webRtc), ProxyRequired));
        Assert.Equal(BrowserCheck.ProxyNotConfigured, BrowserPolicyEvaluator.Evaluate(Report(proxySettingsPresent: false, quic: quic, doh: doh, webRtc: webRtc), ProxyRequired));
    }

    [Fact]
    public void Evaluate_ReportCarriesUnparseableFindingButNoProxyServer_IsNeverOk()
    {
        // Garbled ProxySettings JSON: the reader reports it as a finding and no usable server; that must not read as safe.
        var report = Report(proxySettingsPresent: false, proxyMode: null, proxyServer: null,
            findings: ["EDGE_PROXY_SETTINGS_UNPARSEABLE"]);

        Assert.NotEqual(BrowserCheck.Ok, BrowserPolicyEvaluator.Evaluate(report, ProxyRequired));
        Assert.Equal(BrowserCheck.ProxyNotConfigured, BrowserPolicyEvaluator.Evaluate(report, ProxyRequired));
    }

    [Fact]
    public void Evaluate_ValueTypeMismatchFindingWithEmptyServer_IsNeverOk()
    {
        var report = Report(proxyServer: "", findings: ["EDGE_VALUE_TYPE_MISMATCH:ProxySettings"]);

        Assert.NotEqual(BrowserCheck.Ok, BrowserPolicyEvaluator.Evaluate(report, ProxyRequired));
    }

    [Fact]
    public void Evaluate_ManagedByGpoFlag_DoesNotChangeVerdict()
    {
        var gpo = new BrowserPolicy(true, true, new ProxyEndpoint("proxy.corp.example", 8080));
        var local = new BrowserPolicy(false, true, new ProxyEndpoint("proxy.corp.example", 8080));

        Assert.Equal(BrowserPolicyEvaluator.Evaluate(Report(), gpo), BrowserPolicyEvaluator.Evaluate(Report(), local));
        Assert.Equal(BrowserPolicyEvaluator.Evaluate(Report(proxyServer: "x:1"), gpo), BrowserPolicyEvaluator.Evaluate(Report(proxyServer: "x:1"), local));
    }

    [Theory]
    [InlineData("a.example", 1)]
    [InlineData("proxy.corp.example", 443)]
    [InlineData("proxy.corp.example", 8080)]
    [InlineData("proxy.corp.example", 65535)]
    [InlineData("10.0.0.5", 3128)]
    public void Evaluate_PortFormattedWithoutSeparators_MatchesExactEndpoint(string host, int port)
    {
        var policy = new BrowserPolicy(true, true, new ProxyEndpoint(host, port));

        Assert.Equal(BrowserCheck.Ok, BrowserPolicyEvaluator.Evaluate(Report(proxyServer: $"{host}:{port}"), policy));
    }

    [Fact]
    public void Evaluate_Ipv6LiteralEndpoint_ComparesOrdinally()
    {
        var policy = new BrowserPolicy(true, true, new ProxyEndpoint("2001:db8::1", 8080));

        Assert.Equal(BrowserCheck.Ok, BrowserPolicyEvaluator.Evaluate(Report(proxyServer: "2001:db8::1:8080"), policy));
        Assert.Equal(BrowserCheck.Ok, BrowserPolicyEvaluator.Evaluate(Report(proxyServer: "2001:DB8::1:8080"), policy));
        Assert.Equal(BrowserCheck.ProxyMismatch, BrowserPolicyEvaluator.Evaluate(Report(proxyServer: "2001:db8::2:8080"), policy));
    }

    [Fact]
    public void Evaluate_UnderTurkishCulture_HostCaseInsensitivityStaysOrdinal()
    {
        var policy = new BrowserPolicy(true, true, new ProxyEndpoint("ISA.corp.example", 8080));
        var original = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo("tr-TR");

            Assert.Equal(BrowserCheck.Ok, BrowserPolicyEvaluator.Evaluate(Report(proxyServer: "isa.corp.example:8080"), policy));
            Assert.Equal(BrowserCheck.Ok, BrowserPolicyEvaluator.Evaluate(Report(proxyServer: "ISA.CORP.EXAMPLE:8080"), policy));
            // Dotless i is a distinct character, never equivalent to ASCII i.
            Assert.Equal(BrowserCheck.ProxyMismatch, BrowserPolicyEvaluator.Evaluate(Report(proxyServer: "ısa.corp.example:8080"), policy));
        }
        finally
        {
            CultureInfo.CurrentCulture = original;
        }
    }

    [Fact]
    public void Evaluate_UnderArabicIndicDigitCulture_PortIsStillAsciiDigits()
    {
        var original = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo("ar-SA");

            Assert.Equal(BrowserCheck.Ok, BrowserPolicyEvaluator.Evaluate(Report(), ProxyRequired));
        }
        finally
        {
            CultureInfo.CurrentCulture = original;
        }
    }

    [Fact]
    public void Evaluate_NonAsciiLookalikeHost_IsProxyMismatch()
    {
        // Cyrillic 'o' (U+043E) in place of Latin 'o'.
        Assert.Equal(BrowserCheck.ProxyMismatch, BrowserPolicyEvaluator.Evaluate(Report(proxyServer: "prоxy.corp.example:8080"), ProxyRequired));
    }

    [Fact]
    public void Evaluate_DoesNotMutateInputs()
    {
        var report = Report(findings: ["EDGE_PROXY_POLICY_CONFLICT"]);
        var before = report with { };

        _ = BrowserPolicyEvaluator.Evaluate(report, ProxyRequired);

        Assert.Equal(before, report);
        Assert.Equal(new BrowserPolicy(true, true, new ProxyEndpoint("proxy.corp.example", 8080)), ProxyRequired);
    }

    [Fact]
    public void Evaluate_EveryBrowserCheckValue_IsReachableFromSomeInput()
    {
        var seen = new HashSet<BrowserCheck>
        {
            BrowserPolicyEvaluator.Evaluate(Report(), new BrowserPolicy(false, false, null)),
            BrowserPolicyEvaluator.Evaluate(Report(), ProxyRequired),
            BrowserPolicyEvaluator.Evaluate(Report(proxySettingsPresent: false), ProxyRequired),
            BrowserPolicyEvaluator.Evaluate(Report(proxyServer: "z:1"), ProxyRequired),
            BrowserPolicyEvaluator.Evaluate(Report(legacy: true), ProxyRequired),
        };

        Assert.Equal(Enum.GetValues<BrowserCheck>().Length, seen.Count);
    }
}
