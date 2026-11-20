using System.Security.Cryptography;
using System.Text;
using Ntm.Core.Policy;
using Ntm.Core.Tests.TestKit;

namespace Ntm.Core.Tests.Policy;

public class PolicyParserTests
{
    private static byte[] Utf8(string json) => Encoding.UTF8.GetBytes(json);

    private static string Sha256Hex(byte[] bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));

    private static byte[] PaddedToLength(byte[] json, int length)
    {
        var padded = new byte[length];
        json.CopyTo(padded, 0);
        padded.AsSpan(json.Length).Fill((byte)' ');
        return padded;
    }

    private static void AssertError(PolicyParseResult result, PolicyErrorCode code, string path)
    {
        Assert.Null(result.Document);
        Assert.NotNull(result.Error);
        Assert.Equal(code, result.Error.Code);
        Assert.Equal(IssueSeverity.Error, result.Error.Severity);
        Assert.Equal(path, result.Error.Path);
    }

    [Fact]
    public void Parse_Spec91Example_ParsesDocument()
    {
        var result = PolicyParser.Parse(PolicyJson.Spec91());

        Assert.Null(result.Error);
        var doc = result.Document;
        Assert.NotNull(doc);
        Assert.Equal(1, doc.SchemaVersion);
        Assert.Equal("ntm-x-pilot", doc.PolicyId);
        Assert.Equal(1, doc.Revision);
        Assert.Equal("DiagnosticsOnly", doc.Mode);
        Assert.True(doc.KillSwitch);
        Assert.Null(doc.Authorization!.Reference);
        Assert.Null(doc.Authorization.ValidUntilUtc);
        Assert.Empty(doc.Authorization.ApprovedCapabilities!);
        Assert.True(doc.Network!.RequireAuthenticatedDomainNetwork);
        Assert.Empty(doc.Network.RouteExceptions!);
        Assert.Null(doc.Network.ExpectedDnsSuffixes);
        Assert.Equal("Ivanti", doc.Vpn!.Vendor);
        Assert.True(doc.Vpn.StopOnConflict);
        Assert.Null(doc.Vpn.AdapterIds);
        Assert.True(doc.Browser!.ManagedByGpo);
        Assert.Null(doc.Browser.ApprovedProxyEndpoint);
        Assert.Equal(60, doc.Health!.ProbeIntervalSeconds);
        Assert.Equal(5, doc.Health.ProbeTimeoutSeconds);
        Assert.Empty(doc.Health.Targets!);
        Assert.Equal("Information", doc.Logging!.Level);
        Assert.Equal(30, doc.Logging.RetentionDays);
        Assert.Equal(50, doc.Logging.MaxLocalLogMiB);
    }

    [Fact]
    public void Parse_ActivePolicy_MapsNestedItems()
    {
        var result = PolicyParser.Parse(PolicyJson.Active());

        Assert.Null(result.Error);
        var network = result.Document!.Network!;
        Assert.Equal(["DomainAuthenticated"], network.AllowedNetworkProfiles);
        Assert.Equal(2, network.ProtectedPrefixes!.Count);
        Assert.Equal(new ProtectedPrefixDocument("198.51.100.0/24", "Y"), network.ProtectedPrefixes[0]);
        var route = Assert.Single(network.RouteExceptions!);
        Assert.Equal("route-1", route.Id);
        Assert.Equal("192.0.2.0/24", route.Cidr);
        Assert.Equal("ActiveStore", route.Scope);
        Assert.Equal("203.0.113.1", route.NextHop);
        Assert.Equal("APPR-0001", route.ApprovalReference);
        Assert.Equal(["corp.example.invalid"], network.ExpectedDnsSuffixes);
        var targets = result.Document.Health!.Targets!;
        Assert.Equal(2, targets.Count);
        Assert.Equal(new ProbeTargetDocument("probe-x", "X", "Https", "x.corp.example.invalid", 443, "/health", "Service", "Reachable", null), targets[0]);
        Assert.Null(targets[1].Path);
        Assert.Equal(["ApprovedRoutes"], result.Document.Authorization!.ApprovedCapabilities);
    }

    [Fact]
    public void Parse_EmptyObject_AllMembersNull()
    {
        var result = PolicyParser.Parse(Utf8("{}"));

        Assert.Null(result.Error);
        Assert.Equal(new PolicyDocument(null, null, null, null, null, null, null, null, null, null, null), result.Document);
    }

    [Fact]
    public void Parse_UnknownTopLevelField_UnknownFieldWithPath()
    {
        var result = PolicyParser.Parse(PolicyJson.Spec91().With("/bogus", 1));

        AssertError(result, PolicyErrorCode.UnknownField, "/bogus");
    }

    [Fact]
    public void Parse_UnknownNestedField_UnknownFieldWithPointerPath()
    {
        var result = PolicyParser.Parse(PolicyJson.Active().With("/network/routeExceptions/0/extra", "secret-value"));

        AssertError(result, PolicyErrorCode.UnknownField, "/network/routeExceptions/0/extra");
    }

    [Fact]
    public void Parse_UnknownFieldWithSpecialCharacters_PointerIsEscaped()
    {
        var result = PolicyParser.Parse(Utf8("""{ "a/b~c-d": 1 }"""));

        AssertError(result, PolicyErrorCode.UnknownField, "/a~1b~0c-d");
    }

    [Fact]
    public void Parse_PascalCaseMemberName_UnknownField()
    {
        var result = PolicyParser.Parse(Utf8("""{ "SchemaVersion": 1 }"""));

        AssertError(result, PolicyErrorCode.UnknownField, "/SchemaVersion");
    }

    // The schema lists these as required (null allowed); the document model reads absent and null alike, so the parser checks presence.
    [Theory]
    [InlineData("/authorization/reference")]
    [InlineData("/authorization/validUntilUtc")]
    [InlineData("/browser/approvedProxyEndpoint")]
    public void Parse_RequiredNullableMemberAbsent_MissingFieldWithPath(string jsonPath)
    {
        AssertError(PolicyParser.Parse(PolicyJson.Spec91().Without(jsonPath)), PolicyErrorCode.MissingField, jsonPath);
    }

    [Theory]
    [InlineData("/authorization/reference")]
    [InlineData("/authorization/validUntilUtc")]
    [InlineData("/browser/approvedProxyEndpoint")]
    public void Parse_RequiredNullableMemberExplicitNull_Parses(string jsonPath)
    {
        var result = PolicyParser.Parse(PolicyJson.Spec91().With(jsonPath, null));

        Assert.Null(result.Error);
        Assert.NotNull(result.Document);
    }

    [Fact]
    public void Parse_SectionMissingEntirely_StillParsesSoTheValidatorReportsTheSection()
    {
        var result = PolicyParser.Parse(PolicyJson.Spec91().Without("/authorization").Without("/browser"));

        Assert.Null(result.Error);
        Assert.Null(result.Document!.Authorization);
        Assert.Null(result.Document.Browser);
    }

    // The schema allows these to be absent but not null; an explicit null must not read as "absent".
    [Theory]
    [InlineData("/network/expectedDnsSuffixes")]
    [InlineData("/network/expectedGatewayPrefixes")]
    [InlineData("/vpn/adapterIds")]
    [InlineData("/vpn/expectedAdapterDescriptions")]
    [InlineData("/vpn/expectedServiceNames")]
    [InlineData("/health/targets/0/path")]
    [InlineData("/health/targets/1/viaProxy")]
    public void Parse_OptionalMemberExplicitNull_MalformedWithPath(string jsonPath)
    {
        AssertError(PolicyParser.Parse(PolicyJson.Active().With(jsonPath, null)), PolicyErrorCode.PolicyMalformed, jsonPath);
    }

    [Fact]
    public void Parse_DuplicateKey_Malformed()
    {
        var result = PolicyParser.Parse(Utf8("""{ "schemaVersion": 1, "schemaVersion": 2 }"""));

        Assert.Null(result.Document);
        Assert.Equal(PolicyErrorCode.PolicyMalformed, result.Error!.Code);
    }

    [Fact]
    public void Parse_RevisionAsString_MalformedWithoutEchoingValue()
    {
        var result = PolicyParser.Parse(PolicyJson.Spec91().With("/revision", "secret-7"));

        AssertError(result, PolicyErrorCode.PolicyMalformed, "/revision");
    }

    [Fact]
    public void Parse_WrongValueTypeInsideArray_MalformedWithIndexedPath()
    {
        var result = PolicyParser.Parse(PolicyJson.Active().With("/health/targets/1/port", "443"));

        AssertError(result, PolicyErrorCode.PolicyMalformed, "/health/targets/1/port");
    }

    [Fact]
    public void Parse_JustOverMaxBytes_TooLargeWithSha()
    {
        var oversized = PaddedToLength(PolicyJson.Spec91(), PolicyParser.MaxBytes + 1);

        var result = PolicyParser.Parse(oversized);

        AssertError(result, PolicyErrorCode.PolicyTooLarge, "");
        Assert.Equal(Sha256Hex(oversized), result.ContentSha256);
    }

    [Fact]
    public void Parse_ExactlyMaxBytes_Parses()
    {
        var result = PolicyParser.Parse(PaddedToLength(PolicyJson.Spec91(), PolicyParser.MaxBytes));

        Assert.Null(result.Error);
        Assert.NotNull(result.Document);
    }

    [Fact]
    public void Parse_MaxBytes_Is256KiB()
    {
        Assert.Equal(262144, PolicyParser.MaxBytes);
    }

    [Theory]
    [InlineData("{ // note\n \"schemaVersion\": 1 }")]
    [InlineData("""{ /* note */ "schemaVersion": 1 }""")]
    public void Parse_Comments_Malformed(string json)
    {
        var result = PolicyParser.Parse(Utf8(json));

        Assert.Null(result.Document);
        Assert.Equal(PolicyErrorCode.PolicyMalformed, result.Error!.Code);
    }

    [Theory]
    [InlineData("""{ "schemaVersion": 1, }""")]
    [InlineData("""{ "network": { "approvedInterfaceIds": ["a",] } }""")]
    public void Parse_TrailingComma_Malformed(string json)
    {
        var result = PolicyParser.Parse(Utf8(json));

        Assert.Null(result.Document);
        Assert.Equal(PolicyErrorCode.PolicyMalformed, result.Error!.Code);
    }

    [Fact]
    public void Parse_Utf8Bom_MalformedWithSha()
    {
        var withBom = Encoding.UTF8.GetPreamble().Concat(PolicyJson.Spec91()).ToArray();

        var result = PolicyParser.Parse(withBom);

        AssertError(result, PolicyErrorCode.PolicyMalformed, "");
        Assert.Equal(Sha256Hex(withBom), result.ContentSha256);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("null")]
    [InlineData("[]")]
    [InlineData("42")]
    [InlineData("{")]
    [InlineData("""{ "schemaVersion": 1 } {}""")]
    public void Parse_NotASingleJsonObject_Malformed(string json)
    {
        var result = PolicyParser.Parse(Utf8(json));

        Assert.Null(result.Document);
        Assert.Equal(PolicyErrorCode.PolicyMalformed, result.Error!.Code);
    }

    [Fact]
    public void Parse_InvalidUtf8_Malformed()
    {
        var result = PolicyParser.Parse(Encoding.ASCII.GetBytes("""{ "policyId": "x""").Concat(new byte[] { 0xFF, 0xFE }).Concat(Encoding.ASCII.GetBytes("\" }")).ToArray());

        Assert.Null(result.Document);
        Assert.Equal(PolicyErrorCode.PolicyMalformed, result.Error!.Code);
    }

    [Fact]
    public void Parse_ValidDocument_ShaIsLowerCaseHexOfRawBytes()
    {
        var json = PolicyJson.Active();

        var result = PolicyParser.Parse(json);

        Assert.Equal(Sha256Hex(json), result.ContentSha256);
        Assert.Matches("^[0-9a-f]{64}$", result.ContentSha256);
    }

    [Fact]
    public void Parse_SameContentDifferentWhitespace_ShaDiffersBecauseRawBytesAreHashed()
    {
        var compact = Utf8("""{"schemaVersion":1}""");
        var spaced = Utf8("""{ "schemaVersion" : 1 }""");

        Assert.NotEqual(PolicyParser.Parse(compact).ContentSha256, PolicyParser.Parse(spaced).ContentSha256);
    }

    [Fact]
    public void Parse_MalformedInput_StillReportsSha()
    {
        var json = Utf8("{ not json");

        var result = PolicyParser.Parse(json);

        Assert.Equal(Sha256Hex(json), result.ContentSha256);
    }
}
