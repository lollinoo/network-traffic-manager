using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Ntm.Core.Codes;
using Ntm.Core.Policy;
using Ntm.Core.Tests.TestKit;

namespace Ntm.Core.Tests.Qa;

// One block per SPEC 9.2 rule, driven through PolicyLoader.Load (PolicyParser + PolicyValidator). Only codes, severities and
// JSON-pointer paths are asserted, never message text.
public class PolicyRuleCoverageTests
{
    private static readonly DateTimeOffset Now = PolicyFactory.DefaultNowUtc;
    private static readonly AdminOverrides Admin = new(false, PolicyMode.ApprovedRoutes);
    private const string Route0 = "/network/routeExceptions/0";

    private static PolicyValidationResult Load(byte[] json, AcceptedRevision? lastAccepted = null, DateTimeOffset? now = null,
        SignatureStatus signature = SignatureStatus.NotPresent)
        => PolicyLoader.Load(new PolicySourceData(PolicySourceStatus.Ok, json, signature), lastAccepted, now ?? Now);

    private static AcceptedRevision Accepted(long revision, string sha = "stored-sha", string policyId = PolicyFactory.DefaultPolicyId)
        => new(policyId, revision, sha, Now.AddDays(-1));

    private static string Sha(byte[] json) => Convert.ToHexStringLower(SHA256.HashData(json));

    private static void AssertRejected(PolicyValidationResult result, PolicyErrorCode code, string path)
    {
        Assert.False(result.IsValid);
        Assert.Null(result.Policy);
        Assert.Equal(NtmStatusCode.PolicyInvalid, result.Code);
        Assert.Contains(result.Issues, i => i.Code == code && i.Severity == IssueSeverity.Error && i.Path == path);
    }

    private static void AssertMalformed(PolicyValidationResult result)
    {
        Assert.False(result.IsValid);
        Assert.Contains(result.Issues, i => i.Code == PolicyErrorCode.PolicyMalformed && i.Severity == IssueSeverity.Error);
    }

    private static void AssertWarning(PolicyValidationResult result, PolicyErrorCode code, string path)
        => Assert.Contains(result.Issues, i => i.Code == code && i.Severity == IssueSeverity.Warning && i.Path == path);

    private static void AssertNoIssue(PolicyValidationResult result, PolicyErrorCode code)
        => Assert.DoesNotContain(result.Issues, i => i.Code == code);

    private static void AssertAccepted(PolicyValidationResult result)
    {
        Assert.True(result.IsValid, string.Join(", ", result.Issues.Select(i => $"{i.Code}@{i.Path}")));
        Assert.NotNull(result.Policy);
        Assert.DoesNotContain(result.Issues, i => i.Severity == IssueSeverity.Error);
    }

    private static byte[] Utf8(string json) => Encoding.UTF8.GetBytes(json);

    private static string Utc(DateTimeOffset value)
        => value.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);

    // Active policy as text with the first occurrence of a compact fragment replaced (PolicyJson.Active is compact JSON).
    private static byte[] ActiveReplacing(string fragment, string replacement)
    {
        var text = JsonNode.Parse(PolicyJson.Active())!.ToJsonString();
        Assert.Contains(fragment, text, StringComparison.Ordinal);
        return Utf8(text.Replace(fragment, replacement, StringComparison.Ordinal));
    }

    // Active policy whose routeExceptions are clones of route 0 with the given destinations (ids route-0, route-1, ...).
    private static byte[] ActiveWithRoutes(params string[] cidrs)
    {
        var root = JsonNode.Parse(PolicyJson.Active())!;
        var routes = root["network"]!["routeExceptions"]!.AsArray();
        var template = routes[0]!.ToJsonString();
        routes.Clear();
        for (var i = 0; i < cidrs.Length; i++)
        {
            var route = JsonNode.Parse(template)!;
            route["id"] = $"route-{i}";
            route["cidr"] = cidrs[i];
            routes.Add(route);
        }

        return Encoding.UTF8.GetBytes(root.ToJsonString());
    }

    private static byte[] ActiveWithRoute(string cidr) => ActiveWithRoutes(cidr);

    // ---- Rule 1: allowed modes only -------------------------------------------------------------------------------------------

    [Fact]
    public void Load_DiagnosticsOnlyMode_Accepted()
    {
        var result = Load(PolicyJson.Spec91());

        AssertAccepted(result);
        Assert.Equal(PolicyMode.DiagnosticsOnly, result.Policy!.Mode);
    }

    [Fact]
    public void Load_ApprovedRoutesMode_Accepted()
    {
        var result = Load(PolicyJson.Active());

        AssertAccepted(result);
        Assert.Equal(PolicyMode.ApprovedRoutes, result.Policy!.Mode);
    }

    [Theory]
    [InlineData("")]
    [InlineData("approvedroutes")]
    [InlineData("APPROVEDROUTES")]
    [InlineData("ApprovedRoutes ")]
    [InlineData(" DiagnosticsOnly")]
    [InlineData("Active")]
    [InlineData("Disabled")]
    [InlineData("0")]
    [InlineData("1")]
    [InlineData("DiagnosticsOnly,ApprovedRoutes")]
    public void Load_ModeNotAnExactAllowedName_UnknownValue(string mode)
    {
        var result = Load(PolicyJson.Active().With("/mode", mode));

        AssertRejected(result, PolicyErrorCode.UnknownValue, "/mode");
    }

    [Fact]
    public void Load_ModeMissing_MissingField()
    {
        var result = Load(PolicyJson.Spec91().Without("/mode"));

        AssertRejected(result, PolicyErrorCode.MissingField, "/mode");
    }

    [Fact]
    public void Load_ModeNull_MissingField()
    {
        var result = Load(PolicyJson.Spec91().With("/mode", null));

        AssertRejected(result, PolicyErrorCode.MissingField, "/mode");
    }

    [Fact]
    public void Load_ModeIsNumber_MalformedAtMode()
    {
        var result = Load(PolicyJson.Spec91().With("/mode", 1));

        AssertRejected(result, PolicyErrorCode.PolicyMalformed, "/mode");
    }

    // ---- Rule 2: route exception completeness ---------------------------------------------------------------------------------

    [Theory]
    [InlineData("id")]
    [InlineData("cidr")]
    [InlineData("scope")]
    [InlineData("interfaceId")]
    [InlineData("nextHop")]
    [InlineData("validFromUtc")]
    [InlineData("validUntilUtc")]
    [InlineData("approvalReference")]
    public void Load_RouteExceptionMemberMissing_MissingFieldAtMember(string member)
    {
        var result = Load(PolicyJson.Active().Without($"{Route0}/{member}"));

        AssertRejected(result, PolicyErrorCode.MissingField, $"{Route0}/{member}");
    }

    [Theory]
    [InlineData("id")]
    [InlineData("cidr")]
    [InlineData("scope")]
    [InlineData("interfaceId")]
    [InlineData("nextHop")]
    [InlineData("validFromUtc")]
    [InlineData("validUntilUtc")]
    [InlineData("approvalReference")]
    public void Load_RouteExceptionMemberNull_MissingFieldAtMember(string member)
    {
        var result = Load(PolicyJson.Active().With($"{Route0}/{member}", null));

        AssertRejected(result, PolicyErrorCode.MissingField, $"{Route0}/{member}");
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("\t\r\n")]
    public void Load_RouteApprovalReferenceBlank_MissingField(string reference)
    {
        var result = Load(PolicyJson.Active().With($"{Route0}/approvalReference", reference));

        AssertRejected(result, PolicyErrorCode.MissingField, $"{Route0}/approvalReference");
    }

    [Theory]
    [InlineData("1bad")]
    [InlineData("has space")]
    [InlineData("")]
    [InlineData("-leading")]
    [InlineData("this-id-is-way-too-long-this-id-is-way-too-long-this-id-is-way-too-long-xx")]
    public void Load_RouteIdNotAValidId_IdInvalid(string id)
    {
        var result = Load(PolicyJson.Active().With($"{Route0}/id", id));

        AssertRejected(result, PolicyErrorCode.IdInvalid, $"{Route0}/id");
    }

    [Fact]
    public void Load_DuplicateRouteIds_DuplicateIdOnSecondOccurrence()
    {
        var json = ActiveWithRoutes("192.0.2.0/25", "192.0.2.128/25").With("/network/routeExceptions/1/id", "route-0");

        AssertRejected(Load(json), PolicyErrorCode.DuplicateId, "/network/routeExceptions/1/id");
    }

    [Fact]
    public void Load_RouteScopeUnknown_UnknownValue()
    {
        var result = Load(PolicyJson.Active().With($"{Route0}/scope", "PersistentStore"));

        AssertRejected(result, PolicyErrorCode.UnknownValue, $"{Route0}/scope");
    }

    [Fact]
    public void Load_RouteInterfaceNotInApprovedList_RouteInterfaceNotApproved()
    {
        var result = Load(PolicyJson.Active().With($"{Route0}/interfaceId", "11111111-2222-4333-8444-555555555555"));

        AssertRejected(result, PolicyErrorCode.RouteInterfaceNotApproved, $"{Route0}/interfaceId");
    }

    [Theory]
    [InlineData("not-a-guid")]
    [InlineData("{a1b2c3d4-0000-4000-8000-000000000001}")]
    [InlineData("a1b2c3d4000040008000000000000001")]
    public void Load_RouteInterfaceIdNotHyphenatedGuid_InterfaceIdInvalid(string interfaceId)
    {
        var result = Load(PolicyJson.Active().With($"{Route0}/interfaceId", interfaceId));

        AssertRejected(result, PolicyErrorCode.InterfaceIdInvalid, $"{Route0}/interfaceId");
    }

    [Theory]
    [InlineData("0.0.0.0")]
    [InlineData("255.255.255.255")]
    [InlineData("224.0.0.1")]
    [InlineData("127.0.0.1")]
    [InlineData("203.0.113")]
    [InlineData("203.000.113.001")]
    [InlineData("fe80::1")]
    [InlineData("example.invalid")]
    [InlineData("")]
    public void Load_RouteNextHopNotUsableCanonicalUnicastIpv4_NextHopInvalid(string nextHop)
    {
        var result = Load(PolicyJson.Active().With($"{Route0}/nextHop", nextHop));

        AssertRejected(result, PolicyErrorCode.NextHopInvalid, $"{Route0}/nextHop");
    }

    [Fact]
    public void Load_RouteValidityEndEqualsStart_RouteValidityInvalid()
    {
        var at = Utc(Now.AddHours(-1));
        var result = Load(PolicyJson.Active().With($"{Route0}/validFromUtc", at).With($"{Route0}/validUntilUtc", at));

        AssertRejected(result, PolicyErrorCode.RouteValidityInvalid, $"{Route0}/validUntilUtc");
    }

    [Fact]
    public void Load_RouteValidityEndBeforeStart_RouteValidityInvalid()
    {
        var result = Load(PolicyJson.Active().With($"{Route0}/validUntilUtc", Utc(Now.AddHours(-2))));

        AssertRejected(result, PolicyErrorCode.RouteValidityInvalid, $"{Route0}/validUntilUtc");
    }

    [Fact]
    public void Load_RouteValidityOneSecondBeyondAuthorization_RouteValidityExceedsAuthorization()
    {
        var result = Load(PolicyJson.Active().With($"{Route0}/validUntilUtc", Utc(Now.AddDays(30).AddSeconds(1))));

        AssertRejected(result, PolicyErrorCode.RouteValidityExceedsAuthorization, $"{Route0}/validUntilUtc");
    }

    [Fact]
    public void Load_RouteValidityEqualsAuthorizationEnd_Accepted()
    {
        AssertAccepted(Load(PolicyJson.Active().With($"{Route0}/validUntilUtc", Utc(Now.AddDays(30)))));
    }

    [Theory]
    [InlineData("2026-06-01T12:00:00+01:00")]
    [InlineData("2026-06-01T12:00:00")]
    [InlineData("2026-06-01 12:00:00Z")]
    [InlineData("2026-06-01T12:00:00z")]
    [InlineData("2026-06-01T12:00Z")]
    [InlineData("2026-06-01T12:00:00.12345678Z")]
    [InlineData("2026-13-01T12:00:00Z")]
    [InlineData(" 2026-06-01T12:00:00Z")]
    [InlineData("1780315200")]
    [InlineData("")]
    public void Load_RouteTimestampNotStrictUtc_TimestampInvalid(string timestamp)
    {
        var result = Load(PolicyJson.Active().With($"{Route0}/validFromUtc", timestamp));

        AssertRejected(result, PolicyErrorCode.TimestampInvalid, $"{Route0}/validFromUtc");
    }

    [Fact]
    public void Load_MultipleBrokenRouteMembers_AllReportedAtTheirOwnPaths()
    {
        var json = PolicyJson.Active().With($"{Route0}/scope", "x").With($"{Route0}/nextHop", "1.2.3").Without($"{Route0}/approvalReference");

        var result = Load(json);

        AssertRejected(result, PolicyErrorCode.UnknownValue, $"{Route0}/scope");
        AssertRejected(result, PolicyErrorCode.NextHopInvalid, $"{Route0}/nextHop");
        AssertRejected(result, PolicyErrorCode.MissingField, $"{Route0}/approvalReference");
    }

    [Fact]
    public void Load_RouteExceptionsMemberMissing_MissingField()
    {
        AssertRejected(Load(PolicyJson.Active().Without("/network/routeExceptions")), PolicyErrorCode.MissingField, "/network/routeExceptions");
    }

    [Fact]
    public void Load_RouteExceptionElementNull_MissingFieldAtElement()
    {
        AssertRejected(Load(PolicyJson.Active().With(Route0, null)), PolicyErrorCode.MissingField, Route0);
    }

    [Fact]
    public void Load_IncompleteRouteInDiagnosticsOnlyPolicy_StillRejected()
    {
        var json = PolicyJson.Spec91().With("/network/routeExceptions", new JsonArray(JsonNode.Parse("""{"id":"r1"}""")));

        var result = Load(json);

        AssertRejected(result, PolicyErrorCode.MissingField, "/network/routeExceptions/0/cidr");
    }

    // ---- Rule 3: probe target completeness ------------------------------------------------------------------------------------

    [Theory]
    [InlineData("id")]
    [InlineData("owner")]
    [InlineData("protocol")]
    [InlineData("host")]
    [InlineData("port")]
    [InlineData("context")]
    [InlineData("expect")]
    public void Load_ProbeTargetMemberMissing_MissingFieldAtMember(string member)
    {
        var result = Load(PolicyJson.Active().Without($"/health/targets/0/{member}"));

        AssertRejected(result, PolicyErrorCode.MissingField, $"/health/targets/0/{member}");
    }

    [Theory]
    [InlineData("owner", "Z")]
    [InlineData("owner", "x")]
    [InlineData("protocol", "Udp")]
    [InlineData("protocol", "https")]
    [InlineData("context", "Admin")]
    [InlineData("expect", "Maybe")]
    public void Load_ProbeTargetEnumUnknown_UnknownValue(string member, string value)
    {
        var result = Load(PolicyJson.Active().With($"/health/targets/0/{member}", value));

        AssertRejected(result, PolicyErrorCode.UnknownValue, $"/health/targets/0/{member}");
    }

    [Theory]
    [InlineData("http://x.corp.example.invalid")]
    [InlineData("x.corp.example.invalid/evil")]
    [InlineData("user@x.corp.example.invalid")]
    [InlineData("x.corp.example.invalid:443")]
    [InlineData("10.0.0")]
    [InlineData("010.0.0.1")]
    [InlineData("999.1.1.1")]
    [InlineData("a..b")]
    [InlineData("")]
    [InlineData("::1")]
    public void Load_ProbeHostArbitraryOrMalformed_ProbeHostInvalid(string host)
    {
        var result = Load(PolicyJson.Active().With("/health/targets/0/host", host));

        AssertRejected(result, PolicyErrorCode.ProbeHostInvalid, "/health/targets/0/host");
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(65536)]
    public void Load_ProbePortOutOfRange_ProbePortInvalid(int port)
    {
        var result = Load(PolicyJson.Active().With("/health/targets/0/port", port));

        AssertRejected(result, PolicyErrorCode.ProbePortInvalid, "/health/targets/0/port");
    }

    [Theory]
    [InlineData(1)]
    [InlineData(65535)]
    public void Load_ProbePortBoundaryValues_Accepted(int port)
    {
        AssertAccepted(Load(PolicyJson.Active().With("/health/targets/0/port", port)));
    }

    [Theory]
    [InlineData("/health?x=1")]
    [InlineData("/a/../b")]
    [InlineData("health")]
    [InlineData("/a#frag")]
    [InlineData("/a b")]
    public void Load_ProbeHttpsPathUnsafe_ProbePathInvalid(string path)
    {
        var result = Load(PolicyJson.Active().With("/health/targets/0/path", path));

        AssertRejected(result, PolicyErrorCode.ProbePathInvalid, "/health/targets/0/path");
    }

    [Fact]
    public void Load_ProbeTcpWithPath_ProbePathInvalid()
    {
        var result = Load(PolicyJson.Active().With("/health/targets/1/path", "/x"));

        AssertRejected(result, PolicyErrorCode.ProbePathInvalid, "/health/targets/1/path");
    }

    [Fact]
    public void Load_DuplicateProbeIds_DuplicateIdOnSecondOccurrence()
    {
        var result = Load(PolicyJson.Active().With("/health/targets/1/id", "probe-x"));

        AssertRejected(result, PolicyErrorCode.DuplicateId, "/health/targets/1/id");
    }

    [Fact]
    public void Load_ProbeViaProxyWithoutApprovedEndpoint_ProbeProxyNotConfigured()
    {
        var result = Load(PolicyJson.Active().With("/health/targets/0/viaProxy", true));

        AssertRejected(result, PolicyErrorCode.ProbeProxyNotConfigured, "/health/targets/0/viaProxy");
    }

    [Fact]
    public void Load_ProbeViaProxyOnTcpProbe_ProbeProxyNotConfigured()
    {
        var json = PolicyJson.Active().With("/browser/approvedProxyEndpoint", "proxy.corp.example.invalid:8080")
            .With("/health/targets/1/viaProxy", true);

        AssertRejected(Load(json), PolicyErrorCode.ProbeProxyNotConfigured, "/health/targets/1/viaProxy");
    }

    [Fact]
    public void Load_ProbeViaProxyHttpsWithApprovedEndpoint_Accepted()
    {
        var json = PolicyJson.Active().With("/browser/approvedProxyEndpoint", "proxy.corp.example.invalid:8080")
            .With("/health/targets/0/viaProxy", true);

        AssertAccepted(Load(json));
    }

    [Fact]
    public void Load_ProbeTargetElementNull_MissingFieldAtElement()
    {
        AssertRejected(Load(PolicyJson.Active().With("/health/targets/0", null)), PolicyErrorCode.MissingField, "/health/targets/0");
    }

    // ---- Rule 4: kill switch --------------------------------------------------------------------------------------------------

    [Fact]
    public void Load_ActivePolicyWithKillSwitchTrue_ValidButResolvesToDiagnosticsOnly()
    {
        var result = Load(PolicyJson.Active().With("/killSwitch", true));

        AssertAccepted(result);
        Assert.True(result.Policy!.KillSwitch);
        var decision = ModeResolver.Resolve(result, Admin, Now);
        Assert.Equal(PolicyMode.DiagnosticsOnly, decision.EffectiveMode);
        Assert.Equal(ModeReason.KillSwitch, decision.Reason);
    }

    [Fact]
    public void Load_ActivePolicyWithKillSwitchFalse_ResolvesToApprovedRoutes()
    {
        var result = Load(PolicyJson.Active());

        var decision = ModeResolver.Resolve(result, Admin, Now);

        Assert.Equal(PolicyMode.ApprovedRoutes, decision.EffectiveMode);
        Assert.Equal(ModeReason.Approved, decision.Reason);
    }

    [Fact]
    public void Load_KillSwitchWinsOverExpiredAuthorization_ReasonIsKillSwitch()
    {
        var later = Now.AddDays(31);
        var result = Load(PolicyJson.Active().With("/killSwitch", true), now: later);

        Assert.Equal(ModeReason.KillSwitch, ModeResolver.Resolve(result, Admin, later).Reason);
    }

    [Fact]
    public void Load_KillSwitchMissing_MissingField()
    {
        AssertRejected(Load(PolicyJson.Active().Without("/killSwitch")), PolicyErrorCode.MissingField, "/killSwitch");
    }

    [Fact]
    public void Load_KillSwitchNull_MissingField()
    {
        AssertRejected(Load(PolicyJson.Active().With("/killSwitch", null)), PolicyErrorCode.MissingField, "/killSwitch");
    }

    [Fact]
    public void Load_KillSwitchAsString_MalformedAtKillSwitch()
    {
        AssertRejected(Load(PolicyJson.Active().With("/killSwitch", "false")), PolicyErrorCode.PolicyMalformed, "/killSwitch");
    }

    [Fact]
    public void Load_KillSwitchIsNumber_MalformedAtKillSwitch()
    {
        AssertRejected(Load(PolicyJson.Active().With("/killSwitch", 0)), PolicyErrorCode.PolicyMalformed, "/killSwitch");
    }

    // ---- Rule 5: revision / anti-rollback -------------------------------------------------------------------------------------

    [Fact]
    public void Load_RevisionBelowAccepted_RevisionDowngrade()
    {
        var result = Load(PolicyJson.Active().With("/revision", 4), Accepted(5));

        AssertRejected(result, PolicyErrorCode.RevisionDowngrade, "/revision");
    }

    [Fact]
    public void Load_RevisionBelowAcceptedWithIdenticalBytesHash_StillRevisionDowngrade()
    {
        var json = PolicyJson.Active().With("/revision", 9);

        AssertRejected(Load(json, Accepted(10, Sha(json))), PolicyErrorCode.RevisionDowngrade, "/revision");
    }

    [Fact]
    public void Load_RevisionEqualAcceptedWithSameContent_Accepted()
    {
        var json = PolicyJson.Active();

        var result = Load(json, Accepted(1, Sha(json)));

        AssertAccepted(result);
        AssertNoIssue(result, PolicyErrorCode.RevisionNotIncremented);
    }

    [Fact]
    public void Load_RevisionEqualAcceptedWithSameContentUppercaseStoredHash_Accepted()
    {
        var json = PolicyJson.Active();

        AssertAccepted(Load(json, Accepted(1, Sha(json).ToUpperInvariant())));
    }

    [Fact]
    public void Load_RevisionEqualAcceptedWithDifferentContent_RevisionNotIncremented()
    {
        var result = Load(PolicyJson.Active(), Accepted(1, "some-other-hash"));

        AssertRejected(result, PolicyErrorCode.RevisionNotIncremented, "/revision");
    }

    [Fact]
    public void Load_RevisionAboveAccepted_AcceptedEvenWithDifferentContent()
    {
        AssertAccepted(Load(PolicyJson.Active().With("/revision", 2), Accepted(1)));
    }

    [Fact]
    public void Load_NoAcceptedRevisionYet_AnyPositiveRevisionAccepted()
    {
        AssertAccepted(Load(PolicyJson.Active().With("/revision", long.MaxValue), null));
    }

    // Re-keying (A5 -> B1 -> A3) would bypass anti-rollback, so a changed id fails closed; IT resets the accepted-revision state instead.
    [Theory]
    [InlineData(1)]
    [InlineData(50)]
    [InlineData(51)]
    public void Load_DifferentPolicyIdFromAccepted_RejectedWhateverTheRevision(long revision)
    {
        var result = Load(PolicyJson.Active().With("/revision", revision), Accepted(50, policyId: "another-policy"));

        AssertRejected(result, PolicyErrorCode.PolicyIdChanged, "/policyId");
        AssertNoIssue(result, PolicyErrorCode.RevisionDowngrade);
    }

    [Fact]
    public void Load_PolicyIdCaseDiffersFromAccepted_TreatedAsDifferentId()
    {
        var result = Load(PolicyJson.Active().With("/revision", 1), Accepted(50, policyId: "NTM-X-PILOT"));

        AssertRejected(result, PolicyErrorCode.PolicyIdChanged, "/policyId");
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(long.MinValue)]
    public void Load_RevisionNotPositive_RevisionInvalid(long revision)
    {
        AssertRejected(Load(PolicyJson.Active().With("/revision", revision)), PolicyErrorCode.RevisionInvalid, "/revision");
    }

    [Fact]
    public void Load_RevisionMissing_MissingField()
    {
        AssertRejected(Load(PolicyJson.Active().Without("/revision")), PolicyErrorCode.MissingField, "/revision");
    }

    [Fact]
    public void Load_RevisionFractional_MalformedAtRevision()
    {
        AssertRejected(Load(PolicyJson.Active().With("/revision", 1.5)), PolicyErrorCode.PolicyMalformed, "/revision");
    }

    [Fact]
    public void Load_RevisionBeyondInt64_MalformedAtRevision()
    {
        var json = ActiveReplacing("\"revision\":1,", "\"revision\":9223372036854775808,");

        AssertRejected(Load(json), PolicyErrorCode.PolicyMalformed, "/revision");
    }

    [Fact]
    public void Load_RevisionAsString_MalformedAtRevision()
    {
        AssertRejected(Load(PolicyJson.Active().With("/revision", "1")), PolicyErrorCode.PolicyMalformed, "/revision");
    }

    [Fact]
    public void Load_DowngradeAndOtherDefect_BothReported()
    {
        var json = PolicyJson.Active().With("/revision", 1).With("/logging/level", "Verbose");

        var result = Load(json, Accepted(2));

        AssertRejected(result, PolicyErrorCode.RevisionDowngrade, "/revision");
        AssertRejected(result, PolicyErrorCode.UnknownValue, "/logging/level");
    }

    // ---- Rule 6: unknown values for critical fields ---------------------------------------------------------------------------

    [Theory]
    [InlineData(0)]
    [InlineData(2)]
    [InlineData(-1)]
    public void Load_SchemaVersionUnsupported_SchemaVersionUnsupported(int version)
    {
        AssertRejected(Load(PolicyJson.Active().With("/schemaVersion", version)), PolicyErrorCode.SchemaVersionUnsupported, "/schemaVersion");
    }

    [Fact]
    public void Load_SchemaVersionMissing_MissingField()
    {
        AssertRejected(Load(PolicyJson.Active().Without("/schemaVersion")), PolicyErrorCode.MissingField, "/schemaVersion");
    }

    [Theory]
    [InlineData("Pulse")]
    [InlineData("ivanti")]
    [InlineData("")]
    public void Load_VpnVendorUnknown_VpnVendorUnsupported(string vendor)
    {
        AssertRejected(Load(PolicyJson.Active().With("/vpn/vendor", vendor)), PolicyErrorCode.VpnVendorUnsupported, "/vpn/vendor");
    }

    [Theory]
    [InlineData("Verbose")]
    [InlineData("information")]
    [InlineData("Trace")]
    public void Load_LoggingLevelUnknown_UnknownValue(string level)
    {
        AssertRejected(Load(PolicyJson.Active().With("/logging/level", level)), PolicyErrorCode.UnknownValue, "/logging/level");
    }

    [Fact]
    public void Load_ApprovedCapabilityUnknown_UnknownValueAtElement()
    {
        var json = PolicyJson.Active().With("/authorization/approvedCapabilities/0", "AllTheThings");

        AssertRejected(Load(json), PolicyErrorCode.UnknownValue, "/authorization/approvedCapabilities/0");
    }

    [Fact]
    public void Load_AllowedNetworkProfileUnknown_UnknownValueAtElement()
    {
        var json = PolicyJson.Active().With("/network/allowedNetworkProfiles/0", "Bogus");

        AssertRejected(Load(json), PolicyErrorCode.UnknownValue, "/network/allowedNetworkProfiles/0");
    }

    [Fact]
    public void Load_ProtectedPrefixOwnerUnknown_UnknownValue()
    {
        AssertRejected(Load(PolicyJson.Active().With("/network/protectedPrefixes/0/owner", "Z")), PolicyErrorCode.UnknownValue,
            "/network/protectedPrefixes/0/owner");
    }

    [Fact]
    public void Load_ProtectedPrefixOwnerMissing_MissingField()
    {
        AssertRejected(Load(PolicyJson.Active().Without("/network/protectedPrefixes/0/owner")), PolicyErrorCode.MissingField,
            "/network/protectedPrefixes/0/owner");
    }

    [Fact]
    public void Load_UnknownValueInDiagnosticsOnlyPolicy_StillRejected()
    {
        AssertRejected(Load(PolicyJson.Spec91().With("/logging/level", "Verbose")), PolicyErrorCode.UnknownValue, "/logging/level");
    }

    [Theory]
    [InlineData("/authorization")]
    [InlineData("/network")]
    [InlineData("/vpn")]
    [InlineData("/browser")]
    [InlineData("/health")]
    [InlineData("/logging")]
    public void Load_SectionMissing_MissingFieldAtSection(string section)
    {
        AssertRejected(Load(PolicyJson.Spec91().Without(section)), PolicyErrorCode.MissingField, section);
    }

    // ---- Rule 7: invalid CIDR -------------------------------------------------------------------------------------------------

    [Theory]
    [InlineData("not-a-cidr")]
    [InlineData("192.0.2.0")]
    [InlineData("192.0.2.0/33")]
    [InlineData("192.0.2.0/-1")]
    [InlineData("192.0.2.0/")]
    [InlineData("/24")]
    [InlineData("")]
    [InlineData("256.0.2.0/24")]
    [InlineData("192.0.2.5/24")]
    [InlineData("192.0.2.0/24 ")]
    [InlineData("192.0.2.0/24/24")]
    [InlineData("2001:db8::/129")]
    public void Load_RouteCidrInvalid_RejectedAtCidrPath(string cidr)
    {
        var result = Load(ActiveWithRoute(cidr));

        Assert.False(result.IsValid);
        Assert.Contains(result.Issues, i => i.Severity == IssueSeverity.Error && i.Path == $"{Route0}/cidr"
            && i.Code is PolicyErrorCode.CidrInvalid or PolicyErrorCode.CidrNotCanonical);
    }

    [Fact]
    public void Load_RouteCidrHostBitsSet_CidrInvalid()
    {
        AssertRejected(Load(ActiveWithRoute("192.0.2.5/24")), PolicyErrorCode.CidrInvalid, $"{Route0}/cidr");
    }

    [Fact]
    public void Load_ProtectedPrefixCidrInvalid_RejectedAtItsPath()
    {
        AssertRejected(Load(PolicyJson.Active().With("/network/protectedPrefixes/1/cidr", "203.0.113.7/24")), PolicyErrorCode.CidrInvalid,
            "/network/protectedPrefixes/1/cidr");
    }

    [Fact]
    public void Load_ExpectedGatewayPrefixInvalid_RejectedAtElement()
    {
        AssertRejected(Load(PolicyJson.Active().With("/network/expectedGatewayPrefixes/0", "gateway")), PolicyErrorCode.CidrInvalid,
            "/network/expectedGatewayPrefixes/0");
    }

    // ---- Rule 8: universal / catch-all routes ---------------------------------------------------------------------------------

    [Theory]
    [InlineData("0.0.0.0/0")]
    [InlineData("0.0.0.0/1")]
    [InlineData("128.0.0.0/1")]
    [InlineData("0.0.0.0/2")]
    [InlineData("192.0.0.0/3")]
    [InlineData("0.0.0.0/7")]
    public void Load_RouteShorterThanSlash8_RouteCatchAll(string cidr)
    {
        AssertRejected(Load(ActiveWithRoute(cidr)), PolicyErrorCode.RouteCatchAll, $"{Route0}/cidr");
    }

    [Fact]
    public void Load_SplitDefaultRoutePair_BothHalvesRejectedAsCatchAll()
    {
        var result = Load(ActiveWithRoutes("0.0.0.0/1", "128.0.0.0/1"));

        AssertRejected(result, PolicyErrorCode.RouteCatchAll, "/network/routeExceptions/0/cidr");
        AssertRejected(result, PolicyErrorCode.RouteCatchAll, "/network/routeExceptions/1/cidr");
    }

    [Fact]
    public void Load_CatchAllInDiagnosticsOnlyPolicy_StillRejected()
    {
        var json = PolicyJson.Active().With("/mode", "DiagnosticsOnly").With($"{Route0}/cidr", "0.0.0.0/0");

        AssertRejected(Load(json), PolicyErrorCode.RouteCatchAll, $"{Route0}/cidr");
    }

    [Theory]
    [InlineData("::/0")]
    [InlineData("::/1")]
    [InlineData("8000::/1")]
    [InlineData("2001:db8::/32")]
    [InlineData("fd00::/8")]
    public void Load_RouteIpv6_RejectedAndNeverAccepted(string cidr)
    {
        var result = Load(ActiveWithRoute(cidr));

        AssertRejected(result, PolicyErrorCode.RouteIpv6NotSupported, $"{Route0}/cidr");
    }

    [Theory]
    [InlineData("10.0.0.0/8")]
    [InlineData("192.0.2.0/24")]
    [InlineData("192.0.2.1/32")]
    public void Load_RouteAtOrAboveSlash8Boundary_NoCatchAllError(string cidr)
    {
        var result = Load(ActiveWithRoute(cidr));

        AssertNoIssue(result, PolicyErrorCode.RouteCatchAll);
    }

    [Theory]
    [InlineData("0.0.0.0/8")]
    [InlineData("127.0.0.0/8")]
    [InlineData("224.0.0.0/4")]
    [InlineData("169.254.0.0/16")]
    [InlineData("255.255.255.255/32")]
    public void Load_RouteInReservedRange_RejectedAtCidrPath(string cidr)
    {
        var result = Load(ActiveWithRoute(cidr));

        Assert.False(result.IsValid);
        Assert.Contains(result.Issues, i => i.Severity == IssueSeverity.Error && i.Path == $"{Route0}/cidr"
            && i.Code is PolicyErrorCode.RouteReservedRange or PolicyErrorCode.RouteCatchAll);
    }

    // ---- Rule 9: exceptions overlapping protected prefixes (and each other) ---------------------------------------------------

    [Theory]
    [InlineData("198.51.100.0/24")]
    [InlineData("198.51.100.128/25")]
    [InlineData("198.51.100.10/32")]
    [InlineData("198.51.0.0/16")]
    [InlineData("203.0.113.0/24")]
    [InlineData("203.0.113.64/26")]
    [InlineData("203.0.0.0/16")]
    public void Load_RouteOverlapsProtectedPrefix_RouteOverlapsProtected(string cidr)
    {
        AssertRejected(Load(ActiveWithRoute(cidr)), PolicyErrorCode.RouteOverlapsProtected, $"{Route0}/cidr");
    }

    [Theory]
    [InlineData("198.51.101.0/24")]
    [InlineData("198.51.99.0/24")]
    [InlineData("203.0.114.0/24")]
    [InlineData("203.0.112.0/24")]
    public void Load_RouteAdjacentToProtectedPrefix_NoOverlapError(string cidr)
    {
        var result = Load(ActiveWithRoute(cidr));

        AssertNoIssue(result, PolicyErrorCode.RouteOverlapsProtected);
    }

    [Fact]
    public void Load_RouteOverlapsProtectedPrefixInDiagnosticsOnlyPolicy_StillRejected()
    {
        var json = ActiveWithRoute("198.51.100.0/24").With("/mode", "DiagnosticsOnly");

        AssertRejected(Load(json), PolicyErrorCode.RouteOverlapsProtected, $"{Route0}/cidr");
    }

    [Theory]
    [InlineData("192.0.2.0/24", "192.0.2.0/24")]
    [InlineData("192.0.2.0/24", "192.0.2.128/25")]
    [InlineData("192.0.2.128/25", "192.0.2.0/24")]
    [InlineData("192.0.2.0/25", "192.0.2.0/32")]
    public void Load_RouteExceptionsOverlapEachOther_RouteExceptionsOverlapOnLater(string first, string second)
    {
        AssertRejected(Load(ActiveWithRoutes(first, second)), PolicyErrorCode.RouteExceptionsOverlap, "/network/routeExceptions/1/cidr");
    }

    [Fact]
    public void Load_DisjointRouteExceptions_Accepted()
    {
        AssertAccepted(Load(ActiveWithRoutes("192.0.2.0/25", "192.0.2.128/25")));
    }

    // ---- Rule 10: active configuration needs authorization, protected-prefix map and validity window -------------------------

    [Fact]
    public void Load_ActiveReferenceNull_AuthorizationMissing()
    {
        AssertRejected(Load(PolicyJson.Active().With("/authorization/reference", null)), PolicyErrorCode.AuthorizationMissing,
            "/authorization/reference");
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void Load_ActiveReferenceBlank_AuthorizationMissing(string reference)
    {
        AssertRejected(Load(PolicyJson.Active().With("/authorization/reference", reference)), PolicyErrorCode.AuthorizationMissing,
            "/authorization/reference");
    }

    // The schema requires the member (null allowed), so an absent one is rejected by the parser before any authorization rule runs.
    [Fact]
    public void Load_ActiveReferenceMemberAbsent_MissingField()
    {
        AssertRejected(Load(PolicyJson.Active().Without("/authorization/reference")), PolicyErrorCode.MissingField,
            "/authorization/reference");
    }

    [Fact]
    public void Load_ActiveValidUntilNull_AuthorizationMissing()
    {
        AssertRejected(Load(PolicyJson.Active().With("/authorization/validUntilUtc", null)), PolicyErrorCode.AuthorizationMissing,
            "/authorization/validUntilUtc");
    }

    [Fact]
    public void Load_ActiveWithoutApprovedRoutesCapability_CapabilityMissing()
    {
        AssertRejected(Load(PolicyJson.Active().With("/authorization/approvedCapabilities", new JsonArray())), PolicyErrorCode.CapabilityMissing,
            "/authorization/approvedCapabilities");
    }

    [Fact]
    public void Load_ActiveProtectedPrefixesEmpty_ProtectedPrefixesMissing()
    {
        AssertRejected(Load(PolicyJson.Active().With("/network/protectedPrefixes", new JsonArray())), PolicyErrorCode.ProtectedPrefixesMissing,
            "/network/protectedPrefixes");
    }

    [Fact]
    public void Load_ActiveProtectedPrefixesOnlyOwnerX_ProtectedPrefixesMissing()
    {
        var json = PolicyJson.Active().Without("/network/protectedPrefixes/0");

        AssertRejected(Load(json), PolicyErrorCode.ProtectedPrefixesMissing, "/network/protectedPrefixes");
    }

    [Fact]
    public void Load_ActiveProtectedPrefixesMemberAbsent_MissingField()
    {
        AssertRejected(Load(PolicyJson.Active().Without("/network/protectedPrefixes")), PolicyErrorCode.MissingField,
            "/network/protectedPrefixes");
    }

    [Fact]
    public void Load_ActiveApprovedInterfacesEmpty_ApprovedInterfacesMissing()
    {
        var json = PolicyJson.Active().With("/network/approvedInterfaceIds", new JsonArray());

        AssertRejected(Load(json), PolicyErrorCode.ApprovedInterfacesMissing, "/network/approvedInterfaceIds");
    }

    [Fact]
    public void Load_ActiveDomainNetworkNotRequired_DomainNetworkNotRequired()
    {
        var json = PolicyJson.Active().With("/network/requireAuthenticatedDomainNetwork", false);

        AssertRejected(Load(json), PolicyErrorCode.DomainNetworkNotRequired, "/network/requireAuthenticatedDomainNetwork");
    }

    [Fact]
    public void Load_ActiveNetworkIdentityConditionsEmpty_NetworkIdentityConditionsMissing()
    {
        var json = PolicyJson.Active().With("/network/expectedDnsSuffixes", new JsonArray()).With("/network/expectedGatewayPrefixes", new JsonArray());

        var result = Load(json);

        AssertRejected(result, PolicyErrorCode.NetworkIdentityConditionsMissing, "/network/expectedDnsSuffixes");
        AssertRejected(result, PolicyErrorCode.NetworkIdentityConditionsMissing, "/network/expectedGatewayPrefixes");
    }

    [Fact]
    public void Load_ActiveVpnSafetyDisabled_VpnSafetyDisabled()
    {
        var json = PolicyJson.Active().With("/vpn/requireKnownStateForChanges", false).With("/vpn/stopOnConflict", false);

        var result = Load(json);

        AssertRejected(result, PolicyErrorCode.VpnSafetyDisabled, "/vpn/requireKnownStateForChanges");
        AssertRejected(result, PolicyErrorCode.VpnSafetyDisabled, "/vpn/stopOnConflict");
    }

    [Fact]
    public void Load_ApprovedInterfaceIsVpnAdapter_VpnAdapterAlsoApproved()
    {
        var json = PolicyJson.Active().With("/vpn/adapterIds/0", PolicyFactory.ApprovedInterfaceId.ToString());

        AssertRejected(Load(json), PolicyErrorCode.VpnAdapterAlsoApproved, "/network/approvedInterfaceIds/0");
    }

    [Fact]
    public void Load_DiagnosticsOnlyWithoutAuthorizationOrPrefixes_Accepted()
    {
        var result = Load(PolicyJson.Spec91());

        AssertAccepted(result);
        Assert.Null(result.Policy!.Authorization.Reference);
        Assert.Null(result.Policy.Authorization.ValidUntilUtc);
        Assert.Empty(result.Policy.Network.ProtectedPrefixes);
    }

    [Fact]
    public void Load_ActiveWithNoActiveRouteException_AcceptedWithWarningOnly()
    {
        var json = PolicyJson.Active().With($"{Route0}/validFromUtc", Utc(Now.AddHours(1)));

        var result = Load(json);

        AssertAccepted(result);
        AssertWarning(result, PolicyErrorCode.NoActiveRouteExceptions, "/network/routeExceptions");
    }

    [Fact]
    public void Load_ActiveWithEmptyRouteExceptionList_AcceptedWithWarningOnly()
    {
        var result = Load(PolicyJson.Active().With("/network/routeExceptions", new JsonArray()));

        AssertAccepted(result);
        AssertWarning(result, PolicyErrorCode.NoActiveRouteExceptions, "/network/routeExceptions");
    }

    // ---- Rule 11: expiry ------------------------------------------------------------------------------------------------------

    [Fact]
    public void Load_AuthorizationExpired_PolicyLoadsButResolvesToDiagnosticsOnly()
    {
        var later = Now.AddDays(31);

        var result = Load(PolicyJson.Active(), now: later);

        AssertAccepted(result);
        var decision = ModeResolver.Resolve(result, Admin, later);
        Assert.Equal(PolicyMode.DiagnosticsOnly, decision.EffectiveMode);
        Assert.Equal(ModeReason.AuthorizationExpired, decision.Reason);
    }

    [Fact]
    public void Load_NowEqualsAuthorizationEnd_ResolvesToDiagnosticsOnly()
    {
        var end = Now.AddDays(30);

        var result = Load(PolicyJson.Active(), now: end);

        Assert.Equal(ModeReason.AuthorizationExpired, ModeResolver.Resolve(result, Admin, end).Reason);
    }

    [Fact]
    public void Load_OneTickBeforeAuthorizationEnd_StillApproved()
    {
        var justBefore = Now.AddDays(30).AddTicks(-1);

        var result = Load(PolicyJson.Active(), now: justBefore);

        Assert.Equal(ModeReason.Approved, ModeResolver.Resolve(result, Admin, justBefore).Reason);
    }

    [Fact]
    public void Load_RouteExpiredByClock_WarnsRouteExceptionExpiredAtValidUntilPath()
    {
        var result = Load(PolicyJson.Active(), now: Now.AddDays(31));

        AssertWarning(result, PolicyErrorCode.RouteExceptionExpired, $"{Route0}/validUntilUtc");
        AssertWarning(result, PolicyErrorCode.NoActiveRouteExceptions, "/network/routeExceptions");
    }

    [Fact]
    public void Load_NowEqualsRouteEnd_RouteCountsAsExpired()
    {
        var result = Load(PolicyJson.Active(), now: Now.AddDays(30));

        AssertWarning(result, PolicyErrorCode.RouteExceptionExpired, $"{Route0}/validUntilUtc");
    }

    [Fact]
    public void Load_OneTickBeforeRouteEnd_RouteNotExpired()
    {
        var result = Load(PolicyJson.Active(), now: Now.AddDays(30).AddTicks(-1));

        AssertNoIssue(result, PolicyErrorCode.RouteExceptionExpired);
        AssertNoIssue(result, PolicyErrorCode.NoActiveRouteExceptions);
    }

    [Fact]
    public void Load_NowEqualsRouteStart_RouteIsActive()
    {
        var result = Load(PolicyJson.Active(), now: Now.AddHours(-1));

        AssertNoIssue(result, PolicyErrorCode.NoActiveRouteExceptions);
    }

    [Fact]
    public void Load_AuthorizationAlreadyExpiredBeforeLoad_NotAnErrorInDiagnosticsOnly()
    {
        var json = PolicyJson.Spec91().With("/authorization/validUntilUtc", Utc(Now.AddDays(-400)));

        AssertAccepted(Load(json));
    }

    [Fact]
    public void Load_AuthorizationValidUntilMalformed_TimestampInvalid()
    {
        var json = PolicyJson.Active().With("/authorization/validUntilUtc", "next tuesday");

        AssertRejected(Load(json), PolicyErrorCode.TimestampInvalid, "/authorization/validUntilUtc");
    }

    // ---- Rule 12: unknown properties, duplicate keys --------------------------------------------------------------------------

    [Fact]
    public void Load_UnknownTopLevelProperty_UnknownFieldAtItsPointer()
    {
        AssertRejected(Load(PolicyJson.Active().With("/extra", "x")), PolicyErrorCode.UnknownField, "/extra");
    }

    [Fact]
    public void Load_UnknownNestedProperty_UnknownFieldAtItsPointer()
    {
        AssertRejected(Load(PolicyJson.Active().With($"{Route0}/persistent", true)), PolicyErrorCode.UnknownField, $"{Route0}/persistent");
    }

    [Fact]
    public void Load_UnknownPropertyInProbeTarget_UnknownFieldAtItsPointer()
    {
        AssertRejected(Load(PolicyJson.Active().With("/health/targets/0/url", "http://evil.invalid")), PolicyErrorCode.UnknownField,
            "/health/targets/0/url");
    }

    [Theory]
    [InlineData("Mode")]
    [InlineData("MODE")]
    [InlineData("killswitch")]
    public void Load_PropertyNameWithWrongCase_UnknownField(string name)
    {
        AssertRejected(Load(PolicyJson.Active().With($"/{name}", "x")), PolicyErrorCode.UnknownField, $"/{name}");
    }

    [Fact]
    public void Load_DuplicateTopLevelKey_Malformed()
    {
        AssertMalformed(Load(Utf8("""{"schemaVersion":1,"schemaVersion":1}""")));
    }

    [Fact]
    public void Load_DuplicateKeyWhereSecondWouldLoosenPolicy_Malformed()
    {
        AssertMalformed(Load(ActiveReplacing("\"killSwitch\":false", "\"killSwitch\":true,\"killSwitch\":false")));
    }

    [Fact]
    public void Load_DuplicateKeyInsideRouteException_Malformed()
    {
        AssertMalformed(Load(ActiveReplacing("\"scope\":\"ActiveStore\"", "\"scope\":\"ActiveStore\",\"scope\":\"ActiveStore\"")));
    }

    [Fact]
    public void Load_IssuePathNeverContainsTheOffendingValue()
    {
        var result = Load(PolicyJson.Active().With($"{Route0}/nextHop", "SECRET-VALUE-123"));

        Assert.NotEmpty(result.Issues);
        Assert.All(result.Issues, i => Assert.DoesNotContain("SECRET", i.Path, StringComparison.Ordinal));
    }

    // ---- Rule 13: BOM, comments, trailing commas, structure -------------------------------------------------------------------

    [Fact]
    public void Load_Utf8Bom_PolicyMalformed()
    {
        var withBom = Encoding.UTF8.GetPreamble().Concat(PolicyJson.Spec91()).ToArray();

        AssertRejected(Load(withBom), PolicyErrorCode.PolicyMalformed, "");
    }

    [Fact]
    public void Load_Utf16Bytes_Rejected()
    {
        var utf16 = Encoding.Unicode.GetBytes(Encoding.UTF8.GetString(PolicyJson.Spec91()));

        Assert.False(Load(utf16).IsValid);
    }

    [Fact]
    public void Load_InvalidUtf8Bytes_Rejected()
    {
        var bytes = Utf8("""{"policyId":"AAAA"}""");
        bytes[14] = 0xFF;

        Assert.False(Load(bytes).IsValid);
    }

    [Fact]
    public void Load_LineComment_PolicyMalformed()
    {
        var text = "// approved by nobody\n" + Encoding.UTF8.GetString(PolicyJson.Spec91());

        AssertMalformed(Load(Utf8(text)));
    }

    [Fact]
    public void Load_BlockCommentInsideObject_PolicyMalformed()
    {
        AssertMalformed(Load(ActiveReplacing("\"killSwitch\":false", "/* off */ \"killSwitch\":false")));
    }

    [Fact]
    public void Load_TrailingCommaInObject_PolicyMalformed()
    {
        AssertMalformed(Load(ActiveReplacing("\"killSwitch\":false", "\"killSwitch\":false,")));
    }

    [Fact]
    public void Load_TrailingCommaInArray_PolicyMalformed()
    {
        AssertMalformed(Load(ActiveReplacing("\"approvedCapabilities\":[\"ApprovedRoutes\"]", "\"approvedCapabilities\":[\"ApprovedRoutes\",]")));
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("null")]
    [InlineData("[]")]
    [InlineData("42")]
    [InlineData("\"text\"")]
    [InlineData("{")]
    [InlineData("{\"schemaVersion\":1")]
    [InlineData("{} {}")]
    [InlineData("{}garbage")]
    public void Load_NotASingleJsonObject_PolicyMalformed(string text)
    {
        AssertMalformed(Load(Utf8(text)));
    }

    [Fact]
    public void Load_EmptyObject_NoPolicyAndErrorsOnly()
    {
        var result = Load(Utf8("{}"));

        Assert.False(result.IsValid);
        Assert.NotEmpty(result.Issues);
        Assert.All(result.Issues, i => Assert.Equal(IssueSeverity.Error, i.Severity));
    }

    [Fact]
    public void Load_ExcessiveNesting_PolicyMalformed()
    {
        var nested = JsonNode.Parse(new string('[', 40) + new string(']', 40), documentOptions: new JsonDocumentOptions { MaxDepth = 64 });
        var json = PolicyJson.Active().With("/authorization/approvedCapabilities", nested);

        AssertMalformed(Load(json));
    }

    [Fact]
    public void Load_WrongTypeForNestedField_MalformedAtThatPointer()
    {
        AssertRejected(Load(PolicyJson.Active().With("/health/probeIntervalSeconds", "60")), PolicyErrorCode.PolicyMalformed,
            "/health/probeIntervalSeconds");
    }

    [Fact]
    public void Load_WrongTypeInsideArrayElement_MalformedAtElementPointer()
    {
        AssertRejected(Load(PolicyJson.Active().With("/health/targets/0/port", "443")), PolicyErrorCode.PolicyMalformed, "/health/targets/0/port");
    }

    // ---- Rule 14: oversized documents / untrusted sources ---------------------------------------------------------------------

    private static byte[] PaddedTo(byte[] json, int length)
    {
        var padded = new byte[length];
        json.CopyTo(padded, 0);
        padded.AsSpan(json.Length).Fill((byte)' ');
        return padded;
    }

    [Fact]
    public void Load_DocumentExactlyAtLimit_Accepted()
    {
        AssertAccepted(Load(PaddedTo(PolicyJson.Active(), PolicyParser.MaxBytes)));
    }

    [Fact]
    public void Load_DocumentOneByteOverLimit_PolicyTooLarge()
    {
        AssertRejected(Load(PaddedTo(PolicyJson.Active(), PolicyParser.MaxBytes + 1)), PolicyErrorCode.PolicyTooLarge, "");
    }

    [Fact]
    public void Load_HugeGarbageDocument_PolicyTooLargeBeforeAnyParsing()
    {
        var garbage = new byte[PolicyParser.MaxBytes * 4];
        garbage.AsSpan().Fill((byte)'{');

        AssertRejected(Load(garbage), PolicyErrorCode.PolicyTooLarge, "");
    }

    [Fact]
    public void Load_OversizedWithBom_PolicyTooLargeWins()
    {
        var bytes = new byte[PolicyParser.MaxBytes + 10];
        Encoding.UTF8.GetPreamble().CopyTo(bytes, 0);

        AssertRejected(Load(bytes), PolicyErrorCode.PolicyTooLarge, "");
    }

    [Fact]
    public void Load_ManyIdenticalRouteExceptions_EveryOverlapReported()
    {
        var cidrs = Enumerable.Range(0, 50).Select(_ => "192.0.2.0/24").ToArray();

        var result = Load(ActiveWithRoutes(cidrs));

        Assert.False(result.IsValid);
        Assert.Equal(49, result.Issues.Count(i => i.Code == PolicyErrorCode.RouteExceptionsOverlap));
    }

    [Theory]
    [InlineData(PolicySourceStatus.NotFound, PolicyErrorCode.PolicyMissing)]
    [InlineData(PolicySourceStatus.TooLarge, PolicyErrorCode.PolicyTooLarge)]
    [InlineData(PolicySourceStatus.Untrusted, PolicyErrorCode.PolicySourceUntrusted)]
    [InlineData(PolicySourceStatus.ReadError, PolicyErrorCode.PolicyReadError)]
    public void Load_SourceFailure_RejectedAtRootEvenWhenContentIsValid(PolicySourceStatus status, PolicyErrorCode code)
    {
        var result = PolicyLoader.Load(new PolicySourceData(status, PolicyJson.Active(), SignatureStatus.NotPresent), null, Now);

        Assert.False(result.IsValid);
        var issue = Assert.Single(result.Issues);
        Assert.Equal(code, issue.Code);
        Assert.Equal("", issue.Path);
    }

    [Fact]
    public void Load_InvalidSignatureOnValidContent_PolicySignatureInvalid()
    {
        AssertRejected(Load(PolicyJson.Active(), signature: SignatureStatus.Invalid), PolicyErrorCode.PolicySignatureInvalid, "");
    }

    [Fact]
    public void Load_AcceptedPolicyCarriesSha256OfTheExactBytes()
    {
        var json = PolicyJson.Active();

        var result = Load(json);

        Assert.Equal(Sha(json), result.Policy!.ContentSha256);
    }
}
