using System.Globalization;
using Ntm.Core.Codes;
using Ntm.Core.Policy;
using Ntm.Core.Tests.TestKit;

namespace Ntm.Core.Tests.Policy;

// Root section rules (schema, ids, revision, authorization, vpn, browser, logging). The network and health sections are
// delegated to PolicyValidator.ValidateNetwork / ValidateHealth (see their own test classes).
public class PolicyValidatorRootTests
{
    private const string Secret = "SECRET-VALUE";
    private static readonly DateTimeOffset Now = PolicyFactory.DefaultNowUtc;

    [Fact]
    public void Validate_Spec91Example_ValidDiagnosticsOnly()
    {
        var result = Validate(Inert());

        Assert.True(result.IsValid);
        Assert.Empty(result.Issues);
        Assert.Equal(NtmStatusCode.Ok, result.Code);
        var policy = result.Policy!;
        Assert.Equal(PolicyMode.DiagnosticsOnly, policy.Mode);
        Assert.True(policy.KillSwitch);
        Assert.Equal(1, policy.SchemaVersion);
        Assert.Equal(PolicyFactory.DefaultPolicyId, policy.PolicyId);
        Assert.Equal(1, policy.Revision);
        Assert.Equal(PolicyFactory.Sha256, policy.ContentSha256);
        Assert.Empty(policy.Warnings);
    }

    [Fact]
    public void Validate_ActiveDocument_MapsEverySection()
    {
        var result = Validate(Active());

        Assert.True(result.IsValid, string.Join(", ", result.Issues));
        var policy = result.Policy!;
        Assert.Equal(PolicyMode.ApprovedRoutes, policy.Mode);
        Assert.False(policy.KillSwitch);
        Assert.Equal(PolicyFactory.ApprovalReference, policy.Authorization.Reference);
        Assert.Equal(Now.AddDays(30), policy.Authorization.ValidUntilUtc);
        Assert.Equal(new[] { Capability.ApprovedRoutes }, policy.Authorization.ApprovedCapabilities.ToArray());
        Assert.Equal("Ivanti", policy.Vpn.Vendor);
        Assert.Equal(new[] { PolicyFactory.VpnAdapterId }, policy.Vpn.AdapterIds.ToArray());
        Assert.True(policy.Vpn.RequireKnownStateForChanges);
        Assert.True(policy.Vpn.StopOnConflict);
        Assert.True(policy.Browser.ManagedByGpo);
        Assert.False(policy.Browser.ProxyExpected);
        Assert.Null(policy.Browser.ApprovedProxyEndpoint);
        Assert.Equal(new LoggingPolicy(PolicyLogLevel.Information, 30, 50), policy.Logging);
        Assert.NotNull(policy.Network);
        Assert.NotNull(policy.Health);
    }

    [Fact]
    public void Validate_SchemaVersion2_Unsupported()
    {
        var result = Validate(Inert() with { SchemaVersion = 2 });

        Assert.False(result.IsValid);
        Assert.Null(result.Policy);
        Assert.Equal(NtmStatusCode.PolicyInvalid, result.Code);
        AssertIssue(result, PolicyErrorCode.SchemaVersionUnsupported, "/schemaVersion");
    }

    [Theory]
    [InlineData("1abc")]
    [InlineData("")]
    [InlineData("a.b")]
    [InlineData("a b")]
    public void Validate_PolicyIdNotAnId_IdInvalid(string policyId)
    {
        AssertIssue(Validate(Inert() with { PolicyId = policyId }), PolicyErrorCode.IdInvalid, "/policyId");
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void Validate_RevisionBelowOne_RevisionInvalid(long revision)
    {
        AssertIssue(Validate(Inert() with { Revision = revision }), PolicyErrorCode.RevisionInvalid, "/revision");
    }

    [Theory]
    [InlineData("/schemaVersion")]
    [InlineData("/policyId")]
    [InlineData("/revision")]
    [InlineData("/mode")]
    [InlineData("/killSwitch")]
    [InlineData("/authorization")]
    [InlineData("/authorization/approvedCapabilities")]
    [InlineData("/network")]
    [InlineData("/vpn")]
    [InlineData("/vpn/vendor")]
    [InlineData("/vpn/requireKnownStateForChanges")]
    [InlineData("/vpn/stopOnConflict")]
    [InlineData("/browser")]
    [InlineData("/browser/managedByGpo")]
    [InlineData("/browser/proxyExpected")]
    [InlineData("/health")]
    [InlineData("/logging")]
    [InlineData("/logging/level")]
    [InlineData("/logging/retentionDays")]
    [InlineData("/logging/maxLocalLogMiB")]
    public void Validate_RequiredValueMissing_MissingFieldWithPointer(string jsonPath)
    {
        var result = Validate(Remove(Inert(), jsonPath));

        Assert.False(result.IsValid);
        AssertIssue(result, PolicyErrorCode.MissingField, jsonPath);
    }

    [Fact]
    public void Validate_ActiveModeSectionsMissing_DoesNotCascadeIntoRuleErrors()
    {
        var document = Active() with { Authorization = null, Vpn = null, Browser = null, Logging = null };

        var result = Validate(document);

        Assert.Equal(new[] { "/authorization", "/browser", "/logging", "/vpn" },
            result.Issues.Where(i => i.Code == PolicyErrorCode.MissingField).Select(i => i.Path).Order(StringComparer.Ordinal).ToArray());
        Assert.DoesNotContain(result.Issues, i => i.Code is PolicyErrorCode.AuthorizationMissing or PolicyErrorCode.CapabilityMissing
            or PolicyErrorCode.VpnSafetyDisabled);
    }

    [Theory]
    [InlineData("approvedroutes")]
    [InlineData("Active")]
    [InlineData("")]
    public void Validate_UnknownMode_UnknownValue(string mode)
    {
        var result = Validate(Active() with { Mode = mode });

        AssertIssue(result, PolicyErrorCode.UnknownValue, "/mode");
        Assert.DoesNotContain(result.Issues, i => i.Code is PolicyErrorCode.AuthorizationMissing or PolicyErrorCode.CapabilityMissing);
    }

    [Fact]
    public void Validate_UnknownCapability_UnknownValue()
    {
        var document = Active() with { Authorization = Active().Authorization! with { ApprovedCapabilities = ["ApprovedRoutes", "Bogus"] } };

        AssertIssue(Validate(document), PolicyErrorCode.UnknownValue, "/authorization/approvedCapabilities/1");
    }

    [Fact]
    public void Validate_RevisionLowerThanAccepted_Downgrade()
    {
        var result = Validate(Inert() with { Revision = 4 }, Accepted(revision: 5));

        Assert.False(result.IsValid);
        AssertIssue(result, PolicyErrorCode.RevisionDowngrade, "/revision");
    }

    [Fact]
    public void Validate_SameRevisionDifferentContent_NotIncremented()
    {
        var result = Validate(Inert() with { Revision = 5 }, Accepted(revision: 5, sha: "ffff"));

        Assert.False(result.IsValid);
        AssertIssue(result, PolicyErrorCode.RevisionNotIncremented, "/revision");
    }

    [Fact]
    public void Validate_SameRevisionSameContent_Valid()
    {
        var result = Validate(Inert() with { Revision = 5 }, Accepted(revision: 5, sha: PolicyFactory.Sha256.ToUpperInvariant()));

        Assert.True(result.IsValid);
        Assert.Empty(result.Issues);
    }

    [Fact]
    public void Validate_HigherRevisionThanAccepted_Valid()
    {
        Assert.True(Validate(Inert() with { Revision = 6 }, Accepted(revision: 5, sha: "ffff")).IsValid);
    }

    // A re-key would bypass anti-rollback (A5 -> B1 -> A3), so only an admin reset of the accepted-revision state may change the id.
    [Theory]
    [InlineData(1)]
    [InlineData(9)]
    [InlineData(10)]
    public void Validate_DifferentPolicyId_Rejected(long revision)
    {
        var result = Validate(Inert() with { Revision = revision }, Accepted(policyId: "other-policy", revision: 9, sha: "ffff"));

        Assert.False(result.IsValid);
        Assert.Null(result.Policy);
        Assert.Equal(new[] { new PolicyIssue(PolicyErrorCode.PolicyIdChanged, IssueSeverity.Error, "/policyId") }, result.Issues.ToArray());
    }

    [Fact]
    public void Validate_ActiveWithoutReference_AuthorizationMissing()
    {
        foreach (var reference in new[] { null, "", "   " })
        {
            var document = Active() with { Authorization = Active().Authorization! with { Reference = reference } };

            AssertIssue(Validate(document), PolicyErrorCode.AuthorizationMissing, "/authorization/reference");
        }
    }

    // The schema requires at least one character whenever the reference is a string, in any mode.
    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void Validate_DiagnosticsOnlyBlankReference_ValueOutOfRange(string reference)
    {
        var document = Inert() with { Authorization = new AuthorizationDocument(reference, null, []) };

        var result = Validate(document);

        Assert.False(result.IsValid);
        Assert.Equal(new[] { new PolicyIssue(PolicyErrorCode.ValueOutOfRange, IssueSeverity.Error, "/authorization/reference") },
            result.Issues.ToArray());
    }

    [Fact]
    public void Validate_ActiveWithoutValidUntil_AuthorizationMissing()
    {
        var document = Active() with { Authorization = Active().Authorization! with { ValidUntilUtc = null } };

        AssertIssue(Validate(document), PolicyErrorCode.AuthorizationMissing, "/authorization/validUntilUtc");
    }

    [Fact]
    public void Validate_ActiveWithoutCapability_CapabilityMissing()
    {
        var document = Active() with { Authorization = Active().Authorization! with { ApprovedCapabilities = [] } };

        AssertIssue(Validate(document), PolicyErrorCode.CapabilityMissing, "/authorization/approvedCapabilities");
    }

    [Fact]
    public void Validate_DiagnosticsOnlyWithoutAuthorizationDetails_Valid()
    {
        var document = Inert() with { Authorization = new AuthorizationDocument(null, null, []) };

        Assert.True(Validate(document).IsValid);
    }

    [Fact]
    public void Validate_ExpiredAuthorization_StillValid()
    {
        var expired = Utc(Now.AddDays(-1));
        var document = Active() with
        {
            Authorization = Active().Authorization! with { ValidUntilUtc = expired },
            Network = Active().Network! with
            {
                RouteExceptions =
                [
                    Active().Network!.RouteExceptions![0] with { ValidFromUtc = Utc(Now.AddDays(-30)), ValidUntilUtc = expired },
                ],
            },
        };

        var result = Validate(document);

        Assert.True(result.IsValid, string.Join(", ", result.Issues));
        Assert.DoesNotContain(result.Issues, i => i.Severity == IssueSeverity.Error || i.Code == PolicyErrorCode.AuthorizationExpired);
        Assert.Equal(Now.AddDays(-1), result.Policy!.Authorization.ValidUntilUtc);
    }

    [Fact]
    public void Validate_ActiveWithoutYPrefix_ProtectedPrefixesMissing()
    {
        var network = Active().Network! with { ProtectedPrefixes = [new ProtectedPrefixDocument(PolicyFactory.ProtectedX.ToString(), "X")] };

        AssertCode(Validate(Active() with { Network = network }), PolicyErrorCode.ProtectedPrefixesMissing);
    }

    [Fact]
    public void Validate_ActiveDomainNotRequired_Rejected()
    {
        var network = Active().Network! with { RequireAuthenticatedDomainNetwork = false };

        AssertCode(Validate(Active() with { Network = network }), PolicyErrorCode.DomainNetworkNotRequired);
    }

    [Fact]
    public void Validate_ActiveWithoutIdentityConditions_Rejected()
    {
        var network = Active().Network! with { ExpectedDnsSuffixes = null, ExpectedGatewayPrefixes = null };

        AssertCode(Validate(Active() with { Network = network }), PolicyErrorCode.NetworkIdentityConditionsMissing);
    }

    [Fact]
    public void Validate_VpnAdapterAlsoApproved_RejectedBySharedAdapterIds()
    {
        var vpn = Active().Vpn! with { AdapterIds = [PolicyFactory.ApprovedInterfaceId.ToString()] };

        AssertCode(Validate(Active() with { Vpn = vpn }), PolicyErrorCode.VpnAdapterAlsoApproved);
    }

    [Theory]
    [InlineData("/vpn/requireKnownStateForChanges")]
    [InlineData("/vpn/stopOnConflict")]
    public void Validate_ActiveVpnSafetyDisabled_Rejected(string jsonPath)
    {
        var vpn = jsonPath.EndsWith("stopOnConflict", StringComparison.Ordinal)
            ? Active().Vpn! with { StopOnConflict = false }
            : Active().Vpn! with { RequireKnownStateForChanges = false };

        AssertIssue(Validate(Active() with { Vpn = vpn }), PolicyErrorCode.VpnSafetyDisabled, jsonPath);
    }

    [Fact]
    public void Validate_DiagnosticsOnlyVpnSafetyDisabled_Valid()
    {
        var vpn = Inert().Vpn! with { RequireKnownStateForChanges = false, StopOnConflict = false };

        Assert.True(Validate(Inert() with { Vpn = vpn }).IsValid);
    }

    [Theory]
    [InlineData("Pulse")]
    [InlineData("ivanti")]
    [InlineData("")]
    public void Validate_VendorNotIvanti_Rejected(string vendor)
    {
        var result = Validate(Inert() with { Vpn = Inert().Vpn! with { Vendor = vendor } });

        Assert.False(result.IsValid);
        AssertIssue(result, PolicyErrorCode.VpnVendorUnsupported, "/vpn/vendor");
    }

    // Only the hyphenated 36-character form is accepted: no braces, no 32-digit form, no surrounding whitespace (Guid parsing trims it).
    [Theory]
    [InlineData("not-a-guid")]
    [InlineData("{a1b2c3d4-0000-4000-8000-000000000001}")]
    [InlineData("(a1b2c3d4-0000-4000-8000-000000000001)")]
    [InlineData("a1b2c3d4000040008000000000000001")]
    [InlineData(" a1b2c3d4-0000-4000-8000-000000000001")]
    [InlineData("a1b2c3d4-0000-4000-8000-000000000001 ")]
    [InlineData("a1b2c3d4-0000-4000-8000-000000000001\n")]
    [InlineData("0x000000-0000-0000-0000-000000000000")]
    [InlineData("+0000000-0000-0000-0000-000000000000")]
    [InlineData("00000000-0x00-0000-0000-000000000000")]
    [InlineData("")]
    public void Validate_VpnAdapterIdNotHyphenatedGuid_InterfaceIdInvalid(string adapterId)
    {
        var vpn = Inert().Vpn! with { AdapterIds = [PolicyFactory.VpnAdapterId.ToString(), adapterId] };

        var result = Validate(Inert() with { Vpn = vpn });

        Assert.Equal(new[] { new PolicyIssue(PolicyErrorCode.InterfaceIdInvalid, IssueSeverity.Error, "/vpn/adapterIds/1") },
            result.Issues.ToArray());
    }

    [Fact]
    public void Validate_VpnAdapterIdNull_MissingFieldAtElement()
    {
        var vpn = Inert().Vpn! with { AdapterIds = [null!] };

        var result = Validate(Inert() with { Vpn = vpn });

        Assert.Equal(new[] { new PolicyIssue(PolicyErrorCode.MissingField, IssueSeverity.Error, "/vpn/adapterIds/0") }, result.Issues.ToArray());
    }

    [Fact]
    public void Validate_VpnAdapterIdUpperCaseHyphenated_Valid()
    {
        var vpn = Inert().Vpn! with { AdapterIds = [PolicyFactory.VpnAdapterId.ToString().ToUpperInvariant()] };

        var result = Validate(Inert() with { Vpn = vpn });

        Assert.True(result.IsValid, string.Join(", ", result.Issues));
        Assert.Equal(new[] { PolicyFactory.VpnAdapterId }, result.Policy!.Vpn.AdapterIds.ToArray());
    }

    // A blank entry would replace the default service name or match every adapter; both lists follow the expectedDnsSuffixes rule.
    [Theory]
    [InlineData("/vpn/expectedAdapterDescriptions", "")]
    [InlineData("/vpn/expectedAdapterDescriptions", "  ")]
    [InlineData("/vpn/expectedServiceNames", "")]
    [InlineData("/vpn/expectedServiceNames", "  ")]
    public void Validate_VpnExpectedListBlankEntry_ValueOutOfRange(string jsonPath, string entry)
    {
        var result = Validate(Inert() with { Vpn = WithExpectedList(jsonPath, ["PulseSecureService", entry]) });

        Assert.Equal(new[] { new PolicyIssue(PolicyErrorCode.ValueOutOfRange, IssueSeverity.Error, $"{jsonPath}/1") }, result.Issues.ToArray());
    }

    [Theory]
    [InlineData("/vpn/expectedAdapterDescriptions")]
    [InlineData("/vpn/expectedServiceNames")]
    public void Validate_VpnExpectedListNullEntry_MissingFieldAtElement(string jsonPath)
    {
        var result = Validate(Inert() with { Vpn = WithExpectedList(jsonPath, [null!]) });

        Assert.Equal(new[] { new PolicyIssue(PolicyErrorCode.MissingField, IssueSeverity.Error, $"{jsonPath}/0") }, result.Issues.ToArray());
    }

    [Fact]
    public void Validate_VpnExpectedListsFilled_Mapped()
    {
        var vpn = Inert().Vpn! with { ExpectedAdapterDescriptions = ["Ivanti Secure Access"], ExpectedServiceNames = ["PulseSecureService"] };

        var result = Validate(Inert() with { Vpn = vpn });

        Assert.True(result.IsValid, string.Join(", ", result.Issues));
        Assert.Equal(new[] { "Ivanti Secure Access" }, result.Policy!.Vpn.ExpectedAdapterDescriptions.ToArray());
        Assert.Equal(new[] { "PulseSecureService" }, result.Policy.Vpn.ExpectedServiceNames.ToArray());
    }

    private static VpnDocument WithExpectedList(string jsonPath, IReadOnlyList<string> entries) => jsonPath switch
    {
        "/vpn/expectedAdapterDescriptions" => Inert().Vpn! with { ExpectedAdapterDescriptions = entries },
        "/vpn/expectedServiceNames" => Inert().Vpn! with { ExpectedServiceNames = entries },
        _ => throw new ArgumentOutOfRangeException(nameof(jsonPath), jsonPath, null),
    };

    [Theory]
    [InlineData("2026-07-01T00:00:00")]
    [InlineData("2026-07-01T00:00:00+02:00")]
    [InlineData("2026-07-01 00:00:00Z")]
    [InlineData("tomorrow")]
    public void Validate_TimestampWithoutZ_Invalid(string validUntil)
    {
        var result = Validate(Active() with { Authorization = Active().Authorization! with { ValidUntilUtc = validUntil } });

        AssertIssue(result, PolicyErrorCode.TimestampInvalid, "/authorization/validUntilUtc");
        Assert.DoesNotContain(result.Issues, i => i.Code == PolicyErrorCode.AuthorizationMissing);
    }

    [Fact]
    public void Validate_ProxyExpectedWithoutEndpoint_ProxyEndpointMissing()
    {
        var browser = Inert().Browser! with { ProxyExpected = true, ApprovedProxyEndpoint = null };

        AssertIssue(Validate(Inert() with { Browser = browser }), PolicyErrorCode.ProxyEndpointMissing, "/browser/approvedProxyEndpoint");
    }

    [Fact]
    public void Validate_ValidProxyEndpoint_Mapped()
    {
        var browser = Inert().Browser! with { ProxyExpected = true, ApprovedProxyEndpoint = "Proxy.corp.example.invalid:8080" };

        var result = Validate(Inert() with { Browser = browser });

        Assert.True(result.IsValid, string.Join(", ", result.Issues));
        Assert.Equal(new ProxyEndpoint("Proxy.corp.example.invalid", 8080), result.Policy!.Browser.ApprovedProxyEndpoint);
    }

    [Theory]
    [InlineData("http://proxy.example.invalid:8080")]
    [InlineData("proxy.example.invalid")]
    [InlineData("proxy.example.invalid:")]
    [InlineData(":8080")]
    [InlineData("")]
    [InlineData("proxy.example.invalid:0")]
    [InlineData("proxy.example.invalid:65536")]
    [InlineData("proxy.example.invalid:000080")]
    [InlineData("proxy.example.invalid:0000000000000000000080")]
    [InlineData("proxy.example.invalid:80a")]
    [InlineData("proxy.example.invalid:+80")]
    [InlineData("proxy.example.invalid: 80")]
    [InlineData("proxy.example.invalid:80:81")]
    [InlineData("pro xy:80")]
    [InlineData("proxy@example.invalid:80")]
    [InlineData("proxy..example.invalid:80")]
    [InlineData("[::1]:8080")]
    [InlineData("café.example.invalid:80")]
    public void Validate_ProxyEndpointNotHostPort_ProxyEndpointInvalid(string endpoint)
    {
        var browser = Inert().Browser! with { ApprovedProxyEndpoint = endpoint };

        var result = Validate(Inert() with { Browser = browser });

        Assert.False(result.IsValid);
        AssertIssue(result, PolicyErrorCode.ProxyEndpointInvalid, "/browser/approvedProxyEndpoint");
    }

    [Fact]
    public void Validate_ProxyEndpointLabelLongerThan63_ProxyEndpointInvalid()
    {
        var browser = Inert().Browser! with { ApprovedProxyEndpoint = new string('a', 64) + ".example.invalid:80" };

        AssertIssue(Validate(Inert() with { Browser = browser }), PolicyErrorCode.ProxyEndpointInvalid, "/browser/approvedProxyEndpoint");
    }

    // The schema pattern allows up to five port digits, so a leading zero within five digits stays valid.
    [Fact]
    public void Validate_ProxyEndpointFiveDigitPortWithLeadingZero_Valid()
    {
        var browser = Inert().Browser! with { ApprovedProxyEndpoint = "proxy.example.invalid:08080" };

        var result = Validate(Inert() with { Browser = browser });

        Assert.True(result.IsValid);
        Assert.Equal(8080, result.Policy!.Browser.ApprovedProxyEndpoint!.Port);
    }

    [Fact]
    public void Validate_ProxyEndpointLabelOf63_Valid()
    {
        var browser = Inert().Browser! with { ApprovedProxyEndpoint = new string('a', 63) + ".example.invalid:65535" };

        Assert.True(Validate(Inert() with { Browser = browser }).IsValid);
    }

    [Theory]
    [InlineData(0, 50, "/logging/retentionDays")]
    [InlineData(366, 50, "/logging/retentionDays")]
    [InlineData(30, 0, "/logging/maxLocalLogMiB")]
    [InlineData(30, 1025, "/logging/maxLocalLogMiB")]
    public void Validate_LoggingOutOfRange_ValueOutOfRange(int retentionDays, int maxLocalLogMiB, string jsonPath)
    {
        var logging = Inert().Logging! with { RetentionDays = retentionDays, MaxLocalLogMiB = maxLocalLogMiB };

        var result = Validate(Inert() with { Logging = logging });

        Assert.False(result.IsValid);
        Assert.Equal(new[] { new PolicyIssue(PolicyErrorCode.ValueOutOfRange, IssueSeverity.Error, jsonPath) }, result.Issues.ToArray());
    }

    [Theory]
    [InlineData(1, 1)]
    [InlineData(365, 1024)]
    public void Validate_LoggingAtLimits_Valid(int retentionDays, int maxLocalLogMiB)
    {
        var logging = Inert().Logging! with { RetentionDays = retentionDays, MaxLocalLogMiB = maxLocalLogMiB };

        var result = Validate(Inert() with { Logging = logging });

        Assert.True(result.IsValid, string.Join(", ", result.Issues));
        Assert.Equal(new LoggingPolicy(PolicyLogLevel.Information, retentionDays, maxLocalLogMiB), result.Policy!.Logging);
    }

    [Fact]
    public void Validate_UnknownLogLevel_UnknownValue()
    {
        var logging = Inert().Logging! with { Level = "Verbose" };

        AssertIssue(Validate(Inert() with { Logging = logging }), PolicyErrorCode.UnknownValue, "/logging/level");
    }

    [Fact]
    public void Validate_SeveralProblems_AllReportedAndNoPolicy()
    {
        var document = Inert() with
        {
            SchemaVersion = 2,
            PolicyId = "1bad",
            Revision = 0,
            Mode = "Bogus",
            Vpn = Inert().Vpn! with { Vendor = "Other" },
            Logging = Inert().Logging! with { Level = "Verbose", RetentionDays = 0 },
        };

        var result = Validate(document);

        Assert.Null(result.Policy);
        string[] expected =
        [
            "/schemaVersion:SchemaVersionUnsupported", "/policyId:IdInvalid", "/revision:RevisionInvalid", "/mode:UnknownValue",
            "/vpn/vendor:VpnVendorUnsupported", "/logging/level:UnknownValue", "/logging/retentionDays:ValueOutOfRange",
        ];
        Assert.Equal(expected.Order(StringComparer.Ordinal).ToArray(),
            result.Issues.Select(i => $"{i.Path}:{i.Code}").Order(StringComparer.Ordinal).ToArray());
    }

    [Fact]
    public void Validate_BadValues_IssuesNeverContainValues()
    {
        var document = Active() with
        {
            PolicyId = Secret,
            Mode = Secret,
            Authorization = new AuthorizationDocument(Secret, Secret, [Secret]),
            Vpn = Active().Vpn! with { Vendor = Secret, AdapterIds = [Secret] },
            Browser = new BrowserDocument(true, true, Secret),
            Logging = new LoggingDocument(Secret, 0, 0),
        };

        var result = Validate(document, Accepted(policyId: Secret, revision: 9));

        Assert.NotEmpty(result.Issues);
        Assert.All(result.Issues, issue => Assert.DoesNotContain(Secret, issue.Path, StringComparison.OrdinalIgnoreCase));
        Assert.All(result.Issues, issue => Assert.StartsWith("/", issue.Path, StringComparison.Ordinal));
    }

    private static PolicyValidationResult Validate(PolicyDocument document, AcceptedRevision? lastAccepted = null)
        => PolicyValidator.Validate(document, PolicyFactory.Sha256, lastAccepted, Now);

    private static AcceptedRevision Accepted(string policyId = PolicyFactory.DefaultPolicyId, long revision = 1, string sha = "0000")
        => new(policyId, revision, sha, Now.AddDays(-1));

    private static void AssertIssue(PolicyValidationResult result, PolicyErrorCode code, string path)
        => Assert.Contains(new PolicyIssue(code, IssueSeverity.Error, path), result.Issues);

    private static void AssertCode(PolicyValidationResult result, PolicyErrorCode code)
    {
        Assert.False(result.IsValid);
        Assert.Contains(result.Issues, i => i.Code == code && i.Severity == IssueSeverity.Error);
    }

    // SPEC 9.1 example as a document.
    private static PolicyDocument Inert() => new(
        1, PolicyFactory.DefaultPolicyId, 1, "DiagnosticsOnly", true,
        new AuthorizationDocument(null, null, []),
        new NetworkDocument(true, [], [], [], [], null, null),
        new VpnDocument("Ivanti", true, true, null, null, null),
        new BrowserDocument(true, false, null),
        new HealthDocument(60, 5, []),
        new LoggingDocument("Information", 30, 50));

    // The same policy as PolicyFactory.Active(), as a document.
    private static PolicyDocument Active() => new(
        1, PolicyFactory.DefaultPolicyId, 1, "ApprovedRoutes", false,
        new AuthorizationDocument(PolicyFactory.ApprovalReference, Utc(Now.AddDays(30)), ["ApprovedRoutes"]),
        new NetworkDocument(
            true,
            ["DomainAuthenticated"],
            [PolicyFactory.ApprovedInterfaceId.ToString()],
            [
                new ProtectedPrefixDocument(PolicyFactory.ProtectedY.ToString(), "Y"),
                new ProtectedPrefixDocument(PolicyFactory.ProtectedX.ToString(), "X"),
            ],
            [
                new RouteExceptionDocument(PolicyFactory.RouteExceptionId, PolicyFactory.RouteDestination.ToString(), "ActiveStore",
                    PolicyFactory.ApprovedInterfaceId.ToString(), PolicyFactory.NextHop.ToString(), Utc(Now.AddHours(-1)),
                    Utc(Now.AddDays(30)), PolicyFactory.ApprovalReference),
            ],
            [PolicyFactory.DnsSuffix],
            [PolicyFactory.GatewayPrefix.ToString()]),
        new VpnDocument("Ivanti", true, true, [PolicyFactory.VpnAdapterId.ToString()], null, null),
        new BrowserDocument(true, false, null),
        new HealthDocument(60, 5,
        [
            new ProbeTargetDocument("probe-x", "X", "Https", "x.corp.example.invalid", 443, "/health", "Service", "Reachable", null),
            new ProbeTargetDocument("probe-y", "Y", "Tcp", "198.51.100.10", 443, null, "Service", "Reachable", null),
        ]),
        new LoggingDocument("Information", 30, 50));

    // Sets the member at the JSON jsonPath to null (what a missing JSON member parses to).
    private static PolicyDocument Remove(PolicyDocument d, string jsonPath) => jsonPath switch
    {
        "/schemaVersion" => d with { SchemaVersion = null },
        "/policyId" => d with { PolicyId = null },
        "/revision" => d with { Revision = null },
        "/mode" => d with { Mode = null },
        "/killSwitch" => d with { KillSwitch = null },
        "/authorization" => d with { Authorization = null },
        "/authorization/approvedCapabilities" => d with { Authorization = d.Authorization! with { ApprovedCapabilities = null } },
        "/network" => d with { Network = null },
        "/vpn" => d with { Vpn = null },
        "/vpn/vendor" => d with { Vpn = d.Vpn! with { Vendor = null } },
        "/vpn/requireKnownStateForChanges" => d with { Vpn = d.Vpn! with { RequireKnownStateForChanges = null } },
        "/vpn/stopOnConflict" => d with { Vpn = d.Vpn! with { StopOnConflict = null } },
        "/browser" => d with { Browser = null },
        "/browser/managedByGpo" => d with { Browser = d.Browser! with { ManagedByGpo = null } },
        "/browser/proxyExpected" => d with { Browser = d.Browser! with { ProxyExpected = null } },
        "/health" => d with { Health = null },
        "/logging" => d with { Logging = null },
        "/logging/level" => d with { Logging = d.Logging! with { Level = null } },
        "/logging/retentionDays" => d with { Logging = d.Logging! with { RetentionDays = null } },
        "/logging/maxLocalLogMiB" => d with { Logging = d.Logging! with { MaxLocalLogMiB = null } },
        _ => throw new ArgumentOutOfRangeException(nameof(jsonPath), jsonPath, null),
    };

    private static string Utc(DateTimeOffset value) => value.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);
}
