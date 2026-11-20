using System.Globalization;
using Ntm.Core.Inventory;
using Ntm.Core.Net;
using Ntm.Core.Policy;
using Ntm.Core.Tests.TestKit;

namespace Ntm.Core.Tests.Policy;

public class PolicyValidatorNetworkTests
{
    private const string FirstCidrPath = "/network/routeExceptions/0/cidr";
    private const string SecondCidrPath = "/network/routeExceptions/1/cidr";

    private static readonly DateTimeOffset Now = PolicyFactory.DefaultNowUtc;
    private static readonly DateTimeOffset AuthorizationUntil = Now.AddDays(30);
    private static readonly string ApprovedId = PolicyFactory.ApprovedInterfaceId.ToString();

    private static string Utc(DateTimeOffset value) => value.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);

    // Valid: 192.0.2.0/24 via the approved interface, active from now-1h until the authorization end.
    private static RouteExceptionDocument Route() => new("route-1", "192.0.2.0/24", "ActiveStore", ApprovedId, "203.0.113.1",
        Utc(Now.AddHours(-1)), Utc(AuthorizationUntil), "APPR-0001");

    // Valid active-mode section with protected Y 198.51.100.0/24 and X 203.0.113.0/24.
    private static NetworkDocument Network(params RouteExceptionDocument[] routes) => new(true, ["DomainAuthenticated"], [ApprovedId],
        [new("198.51.100.0/24", "Y"), new("203.0.113.0/24", "X")], routes, [PolicyFactory.DnsSuffix], ["203.0.113.0/24"]);

    private static (NetworkPolicy? Policy, List<PolicyIssue> Issues) Validate(NetworkDocument? network,
        PolicyMode? mode = PolicyMode.ApprovedRoutes, IReadOnlyList<Guid>? vpnAdapterIds = null)
    {
        List<PolicyIssue> issues = [];
        var policy = PolicyValidator.ValidateNetwork(network, mode, vpnAdapterIds ?? [PolicyFactory.VpnAdapterId], AuthorizationUntil, Now, issues);
        return (policy, issues);
    }

    private static List<PolicyIssue> IssuesFor(RouteExceptionDocument route) => Validate(Network(route)).Issues;

    private static List<PolicyIssue> Errors(List<PolicyIssue> issues) => [.. issues.Where(i => i.Severity == IssueSeverity.Error)];

    // Exactly one Error; warnings (for example NoActiveRouteExceptions on a broken exception) are ignored.
    private static void AssertSingleError(List<PolicyIssue> issues, PolicyErrorCode code, string path)
    {
        Assert.Equal(new PolicyIssue(code, IssueSeverity.Error, path), Assert.Single(Errors(issues)));
    }

    [Fact]
    public void ValidateNetwork_ValidActiveSection_NoIssuesAndMappedPolicy()
    {
        var (policy, issues) = Validate(Network(Route()));

        Assert.Empty(issues);
        Assert.NotNull(policy);
        Assert.True(policy.RequireAuthenticatedDomainNetwork);
        Assert.Equal([NetworkCategory.DomainAuthenticated], policy.AllowedNetworkProfiles);
        Assert.Equal([PolicyFactory.ApprovedInterfaceId], policy.ApprovedInterfaceIds);
        Assert.Equal([new ProtectedPrefix(PolicyFactory.ProtectedY, PrefixOwner.Y), new ProtectedPrefix(PolicyFactory.ProtectedX, PrefixOwner.X)],
            policy.ProtectedPrefixes);
        Assert.Equal([PolicyFactory.DnsSuffix], policy.ExpectedDnsSuffixes);
        Assert.Equal([PolicyFactory.GatewayPrefix], policy.ExpectedGatewayPrefixes);
        var route = Assert.Single(policy.RouteExceptions);
        Assert.Equal("route-1", route.Id);
        Assert.Equal(PolicyFactory.RouteDestination, route.Destination);
        Assert.Equal(RouteScope.ActiveStore, route.Scope);
        Assert.Equal(PolicyFactory.ApprovedInterfaceId, route.InterfaceId);
        Assert.Equal(PolicyFactory.NextHop, route.NextHop);
        Assert.Equal(Now.AddHours(-1), route.ValidFromUtc);
        Assert.Equal(AuthorizationUntil, route.ValidUntilUtc);
        Assert.Equal("APPR-0001", route.ApprovalReference);
    }

    [Fact]
    public void ValidateNetwork_MissingSection_NullAndMissingField()
    {
        var (policy, issues) = Validate(null);

        Assert.Null(policy);
        AssertSingleError(issues, PolicyErrorCode.MissingField, "/network");
    }

    [Fact]
    public void ValidateNetwork_DiagnosticsOnlyInertSection_NoIssues()
    {
        var inert = new NetworkDocument(true, [], [], [], [], null, null);

        var (policy, issues) = Validate(inert, PolicyMode.DiagnosticsOnly);

        Assert.Empty(issues);
        Assert.NotNull(policy);
        Assert.Empty(policy.ExpectedDnsSuffixes);
        Assert.Empty(policy.ExpectedGatewayPrefixes);
    }

    [Fact]
    public void ValidateNetwork_MissingRequiredMembers_MissingFieldForEach()
    {
        var (policy, issues) = Validate(new NetworkDocument(null, null, null, null, null, null, null), PolicyMode.DiagnosticsOnly);

        Assert.NotNull(policy);
        Assert.All(issues, i => Assert.Equal(PolicyErrorCode.MissingField, i.Code));
        Assert.Equal(
            [
                "/network/requireAuthenticatedDomainNetwork", "/network/allowedNetworkProfiles", "/network/approvedInterfaceIds",
                "/network/protectedPrefixes", "/network/routeExceptions",
            ],
            issues.Select(i => i.Path));
    }

    [Fact]
    public void ValidateNetwork_RouteExceptionMissingMembers_MissingFieldForEach()
    {
        var issues = Errors(IssuesFor(new RouteExceptionDocument(null, null, null, null, null, null, null, null)));

        Assert.All(issues, i => Assert.Equal(PolicyErrorCode.MissingField, i.Code));
        Assert.Equal(["id", "cidr", "scope", "interfaceId", "nextHop", "validFromUtc", "validUntilUtc", "approvalReference"],
            issues.Select(i => i.Path["/network/routeExceptions/0/".Length..]));
    }

    [Theory]
    [InlineData("0.0.0.0/0")]
    [InlineData("0.0.0.0/1")]
    [InlineData("128.0.0.0/1")]
    [InlineData("192.0.0.0/7")]
    public void ValidateNetwork_CatchAllRoute_RouteCatchAll(string cidr)
    {
        AssertSingleError(IssuesFor(Route() with { Cidr = cidr }), PolicyErrorCode.RouteCatchAll, FirstCidrPath);
    }

    [Fact]
    public void ValidateNetwork_HalfDefaultPair_BothRejectedAsCatchAll()
    {
        var issues = Validate(Network(Route() with { Id = "low", Cidr = "0.0.0.0/1" }, Route() with { Id = "high", Cidr = "128.0.0.0/1" })).Issues;

        Assert.Contains(new PolicyIssue(PolicyErrorCode.RouteCatchAll, IssueSeverity.Error, FirstCidrPath), issues);
        Assert.Contains(new PolicyIssue(PolicyErrorCode.RouteCatchAll, IssueSeverity.Error, SecondCidrPath), issues);
    }

    [Theory]
    [InlineData("2001:db8::/32")]
    [InlineData("::/0")]
    public void ValidateNetwork_Ipv6Route_RouteIpv6NotSupported(string cidr)
    {
        AssertSingleError(IssuesFor(Route() with { Cidr = cidr }), PolicyErrorCode.RouteIpv6NotSupported, FirstCidrPath);
    }

    [Theory]
    [InlineData("192.000.2.0/24")]
    [InlineData("192.0.2/24")]
    [InlineData("192.0.2.0/024")]
    [InlineData("2001:DB8::/32")]
    public void ValidateNetwork_NonCanonicalCidr_CidrNotCanonical(string cidr)
    {
        AssertSingleError(IssuesFor(Route() with { Cidr = cidr }), PolicyErrorCode.CidrNotCanonical, FirstCidrPath);
    }

    [Theory]
    [InlineData("192.0.2.1/24")]
    [InlineData("192.0.2.0")]
    [InlineData("192.0.2.0/33")]
    [InlineData(" 192.0.2.0/24")]
    [InlineData("not-a-cidr")]
    [InlineData("")]
    public void ValidateNetwork_MalformedCidr_CidrInvalid(string cidr)
    {
        AssertSingleError(IssuesFor(Route() with { Cidr = cidr }), PolicyErrorCode.CidrInvalid, FirstCidrPath);
    }

    [Theory]
    [InlineData("127.0.0.0/8")]
    [InlineData("127.1.0.0/16")]
    [InlineData("224.0.0.0/24")]
    [InlineData("239.255.255.250/32")]
    [InlineData("169.254.0.0/16")]
    [InlineData("240.0.0.0/8")]
    public void ValidateNetwork_LoopbackMulticastOrReservedRoute_RouteReservedRange(string cidr)
    {
        AssertSingleError(IssuesFor(Route() with { Cidr = cidr }), PolicyErrorCode.RouteReservedRange, FirstCidrPath);
    }

    [Theory]
    [InlineData("198.51.100.0/24")]
    [InlineData("198.51.100.128/25")]
    [InlineData("198.51.0.0/16")]
    public void ValidateNetwork_RouteOverlapsProtectedY_RouteOverlapsProtected(string cidr)
    {
        AssertSingleError(IssuesFor(Route() with { Cidr = cidr }), PolicyErrorCode.RouteOverlapsProtected, FirstCidrPath);
    }

    [Theory]
    [InlineData("203.0.113.0/24")]
    [InlineData("203.0.113.64/26")]
    [InlineData("203.0.0.0/16")]
    public void ValidateNetwork_RouteOverlapsProtectedX_RouteOverlapsProtected(string cidr)
    {
        AssertSingleError(IssuesFor(Route() with { Cidr = cidr }), PolicyErrorCode.RouteOverlapsProtected, FirstCidrPath);
    }

    [Fact]
    public void ValidateNetwork_RouteExceptionsOverlapEachOther_RouteExceptionsOverlapOnTheLater()
    {
        var issues = Validate(Network(Route(), Route() with { Id = "route-2", Cidr = "192.0.2.128/25" })).Issues;

        AssertSingleError(issues, PolicyErrorCode.RouteExceptionsOverlap, SecondCidrPath);
    }

    [Fact]
    public void ValidateNetwork_AdjacentRouteExceptions_NoOverlap()
    {
        Assert.Empty(Validate(Network(Route(), Route() with { Id = "route-2", Cidr = "192.0.3.0/24" })).Issues);
    }

    [Fact]
    public void ValidateNetwork_DuplicateExceptionId_DuplicateIdOnTheLater()
    {
        var issues = Validate(Network(Route(), Route() with { Cidr = "192.0.3.0/24" })).Issues;

        AssertSingleError(issues, PolicyErrorCode.DuplicateId, "/network/routeExceptions/1/id");
    }

    [Theory]
    [InlineData("1route")]
    [InlineData("route.1")]
    [InlineData("")]
    public void ValidateNetwork_InvalidExceptionId_IdInvalid(string id)
    {
        AssertSingleError(IssuesFor(Route() with { Id = id }), PolicyErrorCode.IdInvalid, "/network/routeExceptions/0/id");
    }

    [Fact]
    public void ValidateNetwork_InterfaceNotApproved_RouteInterfaceNotApproved()
    {
        var other = new Guid("a1b2c3d4-0000-4000-8000-0000000000ff").ToString();

        AssertSingleError(IssuesFor(Route() with { InterfaceId = other }), PolicyErrorCode.RouteInterfaceNotApproved,
            "/network/routeExceptions/0/interfaceId");
    }

    [Theory]
    [InlineData("not-a-guid")]
    [InlineData("{a1b2c3d4-0000-4000-8000-000000000001}")]
    [InlineData("a1b2c3d4000040008000000000000001")]
    [InlineData(" a1b2c3d4-0000-4000-8000-000000000001")]
    [InlineData("a1b2c3d4-0000-4000-8000-000000000001 ")]
    [InlineData("a1b2c3d4-0000-4000-8000-000000000001\n")]
    public void ValidateNetwork_InvalidRouteInterfaceGuid_InterfaceIdInvalid(string interfaceId)
    {
        AssertSingleError(IssuesFor(Route() with { InterfaceId = interfaceId }), PolicyErrorCode.InterfaceIdInvalid,
            "/network/routeExceptions/0/interfaceId");
    }

    // Guid parsing trims whitespace, so the text length is checked as well: only the exact 36-character form is canonical.
    [Theory]
    [InlineData("not-a-guid")]
    [InlineData(" a1b2c3d4-0000-4000-8000-000000000001")]
    [InlineData("a1b2c3d4-0000-4000-8000-000000000001\t")]
    [InlineData("{a1b2c3d4-0000-4000-8000-000000000001}")]
    public void ValidateNetwork_InvalidApprovedInterfaceGuid_InterfaceIdInvalid(string interfaceId)
    {
        var network = Network(Route()) with { ApprovedInterfaceIds = [ApprovedId, interfaceId] };

        AssertSingleError(Validate(network).Issues, PolicyErrorCode.InterfaceIdInvalid, "/network/approvedInterfaceIds/1");
    }

    [Fact]
    public void ValidateNetwork_VpnAdapterAmongApprovedInterfaces_VpnAdapterAlsoApproved()
    {
        var network = Network(Route()) with { ApprovedInterfaceIds = [ApprovedId, PolicyFactory.VpnAdapterId.ToString()] };

        AssertSingleError(Validate(network).Issues, PolicyErrorCode.VpnAdapterAlsoApproved, "/network/approvedInterfaceIds/1");
    }

    [Theory]
    [InlineData("169.254.1.1")]
    [InlineData("127.0.0.1")]
    [InlineData("224.0.0.1")]
    [InlineData("0.0.0.0")]
    [InlineData("255.255.255.255")]
    [InlineData("2001:db8::1")]
    [InlineData("::ffff:203.0.113.1")]
    [InlineData("203.0.113")]
    [InlineData("not-an-ip")]
    [InlineData("")]
    public void ValidateNetwork_UnusableNextHop_NextHopInvalid(string nextHop)
    {
        AssertSingleError(IssuesFor(Route() with { NextHop = nextHop }), PolicyErrorCode.NextHopInvalid, "/network/routeExceptions/0/nextHop");
    }

    [Fact]
    public void ValidateNetwork_ScopeNotActiveStore_UnknownValue()
    {
        AssertSingleError(IssuesFor(Route() with { Scope = "Persistent" }), PolicyErrorCode.UnknownValue, "/network/routeExceptions/0/scope");
    }

    [Fact]
    public void ValidateNetwork_ValidFromNotBeforeValidUntil_RouteValidityInvalid()
    {
        var route = Route() with { ValidFromUtc = Utc(Now), ValidUntilUtc = Utc(Now) };

        AssertSingleError(IssuesFor(route), PolicyErrorCode.RouteValidityInvalid, "/network/routeExceptions/0/validUntilUtc");
    }

    [Fact]
    public void ValidateNetwork_ValidityBeyondAuthorization_RouteValidityExceedsAuthorization()
    {
        var route = Route() with { ValidUntilUtc = Utc(AuthorizationUntil.AddSeconds(1)) };

        AssertSingleError(IssuesFor(route), PolicyErrorCode.RouteValidityExceedsAuthorization, "/network/routeExceptions/0/validUntilUtc");
    }

    [Fact]
    public void ValidateNetwork_ValidityEqualToAuthorizationEnd_Accepted()
    {
        Assert.Empty(IssuesFor(Route() with { ValidUntilUtc = Utc(AuthorizationUntil) }));
    }

    [Theory]
    [InlineData("2026-06-01T12:00:00+00:00")]
    [InlineData("2026-06-01 12:00:00Z")]
    [InlineData("tomorrow")]
    public void ValidateNetwork_BadTimestamp_TimestampInvalid(string timestamp)
    {
        AssertSingleError(IssuesFor(Route() with { ValidFromUtc = timestamp }), PolicyErrorCode.TimestampInvalid,
            "/network/routeExceptions/0/validFromUtc");
    }

    [Fact]
    public void ValidateNetwork_ExpiredException_WarningKeptInPolicyAndNoActiveWarning()
    {
        var expired = Route() with { ValidFromUtc = Utc(Now.AddDays(-2)), ValidUntilUtc = Utc(Now) };

        var (policy, issues) = Validate(Network(expired));

        Assert.Equal(
            [
                new PolicyIssue(PolicyErrorCode.RouteExceptionExpired, IssueSeverity.Warning, "/network/routeExceptions/0/validUntilUtc"),
                new PolicyIssue(PolicyErrorCode.NoActiveRouteExceptions, IssueSeverity.Warning, "/network/routeExceptions"),
            ],
            issues);
        Assert.NotNull(policy);
        Assert.Single(policy.RouteExceptions);
    }

    [Fact]
    public void ValidateNetwork_NotYetValidException_NoActiveRouteExceptionsWarningOnly()
    {
        var future = Route() with { ValidFromUtc = Utc(Now.AddHours(1)) };

        var issues = Validate(Network(future)).Issues;

        Assert.Equal(new PolicyIssue(PolicyErrorCode.NoActiveRouteExceptions, IssueSeverity.Warning, "/network/routeExceptions"),
            Assert.Single(issues));
    }

    [Fact]
    public void ValidateNetwork_ActiveModeWithoutExceptions_NoActiveRouteExceptionsWarning()
    {
        var issues = Validate(Network()).Issues;

        Assert.Equal(new PolicyIssue(PolicyErrorCode.NoActiveRouteExceptions, IssueSeverity.Warning, "/network/routeExceptions"),
            Assert.Single(issues));
    }

    [Fact]
    public void ValidateNetwork_DiagnosticsOnlyWithoutExceptions_NoWarning()
    {
        Assert.Empty(Validate(Network(), PolicyMode.DiagnosticsOnly).Issues);
    }

    [Fact]
    public void ValidateNetwork_ActiveModeWithoutYPrefix_ProtectedPrefixesMissing()
    {
        var network = Network(Route()) with { ProtectedPrefixes = [new("203.0.113.0/24", "X")] };

        AssertSingleError(Validate(network).Issues, PolicyErrorCode.ProtectedPrefixesMissing, "/network/protectedPrefixes");
    }

    [Fact]
    public void ValidateNetwork_DiagnosticsOnlyWithoutYPrefix_NoIssue()
    {
        var network = Network() with { ProtectedPrefixes = [] };

        Assert.Empty(Validate(network, PolicyMode.DiagnosticsOnly).Issues);
    }

    [Fact]
    public void ValidateNetwork_ActiveModeDomainNotRequired_DomainNetworkNotRequired()
    {
        var network = Network(Route()) with { RequireAuthenticatedDomainNetwork = false };

        AssertSingleError(Validate(network).Issues, PolicyErrorCode.DomainNetworkNotRequired, "/network/requireAuthenticatedDomainNetwork");
    }

    [Theory]
    [InlineData("Private")]
    [InlineData("Public,DomainAuthenticated")]
    [InlineData("DomainAuthenticated,DomainAuthenticated")]
    public void ValidateNetwork_ActiveModeProfilesNotExactlyDomainAuthenticated_DomainNetworkNotRequired(string profiles)
    {
        var network = Network(Route()) with { AllowedNetworkProfiles = profiles.Split(',') };

        AssertSingleError(Validate(network).Issues, PolicyErrorCode.DomainNetworkNotRequired, "/network/allowedNetworkProfiles");
    }

    [Fact]
    public void ValidateNetwork_ActiveModeEmptyProfiles_DomainNetworkNotRequired()
    {
        var network = Network(Route()) with { AllowedNetworkProfiles = [] };

        AssertSingleError(Validate(network).Issues, PolicyErrorCode.DomainNetworkNotRequired, "/network/allowedNetworkProfiles");
    }

    [Fact]
    public void ValidateNetwork_UnknownProfile_UnknownValue()
    {
        var network = Network(Route()) with { AllowedNetworkProfiles = ["DomainAuthenticated", "domainauthenticated"] };

        AssertSingleError(Validate(network).Issues, PolicyErrorCode.UnknownValue, "/network/allowedNetworkProfiles/1");
    }

    [Fact]
    public void ValidateNetwork_DiagnosticsOnlyProfilesNotDomain_NoIssue()
    {
        var network = Network() with { RequireAuthenticatedDomainNetwork = false, AllowedNetworkProfiles = ["Public", "Private"] };

        Assert.Empty(Validate(network, PolicyMode.DiagnosticsOnly).Issues);
    }

    [Fact]
    public void ValidateNetwork_ActiveModeWithoutIdentityConditions_NetworkIdentityConditionsMissingForEach()
    {
        var network = Network(Route()) with { ExpectedDnsSuffixes = null, ExpectedGatewayPrefixes = [] };

        var issues = Validate(network).Issues;

        Assert.Equal(
            [
                new PolicyIssue(PolicyErrorCode.NetworkIdentityConditionsMissing, IssueSeverity.Error, "/network/expectedDnsSuffixes"),
                new PolicyIssue(PolicyErrorCode.NetworkIdentityConditionsMissing, IssueSeverity.Error, "/network/expectedGatewayPrefixes"),
            ],
            issues);
    }

    [Fact]
    public void ValidateNetwork_BlankDnsSuffix_ValueOutOfRange()
    {
        var network = Network(Route()) with { ExpectedDnsSuffixes = [PolicyFactory.DnsSuffix, " "] };

        AssertSingleError(Validate(network).Issues, PolicyErrorCode.ValueOutOfRange, "/network/expectedDnsSuffixes/1");
    }

    [Fact]
    public void ValidateNetwork_NonCanonicalGatewayPrefix_CidrNotCanonical()
    {
        var network = Network(Route()) with { ExpectedGatewayPrefixes = ["203.0.113.0/24", "203.0.113.00/24"] };

        AssertSingleError(Validate(network).Issues, PolicyErrorCode.CidrNotCanonical, "/network/expectedGatewayPrefixes/1");
    }

    // A catch-all prefix would satisfy "a gateway condition exists" while matching every gateway, so anything shorter than /8 is refused
    // in every mode and family.
    [Theory]
    [InlineData("0.0.0.0/0", PolicyMode.ApprovedRoutes)]
    [InlineData("0.0.0.0/0", PolicyMode.DiagnosticsOnly)]
    [InlineData("0.0.0.0/1", PolicyMode.ApprovedRoutes)]
    [InlineData("128.0.0.0/1", PolicyMode.ApprovedRoutes)]
    [InlineData("192.0.0.0/3", PolicyMode.ApprovedRoutes)]
    [InlineData("0.0.0.0/7", PolicyMode.ApprovedRoutes)]
    [InlineData("::/0", PolicyMode.ApprovedRoutes)]
    [InlineData("8000::/1", PolicyMode.DiagnosticsOnly)]
    public void ValidateNetwork_GatewayPrefixShorterThanSlash8_ValueOutOfRange(string prefix, PolicyMode mode)
    {
        var network = Network(Route()) with { ExpectedGatewayPrefixes = ["203.0.113.0/24", prefix] };

        AssertSingleError(Validate(network, mode).Issues, PolicyErrorCode.ValueOutOfRange, "/network/expectedGatewayPrefixes/1");
    }

    [Theory]
    [InlineData("10.0.0.0/8")]
    [InlineData("192.0.2.1/32")]
    public void ValidateNetwork_GatewayPrefixSlash8OrLonger_Accepted(string prefix)
    {
        var network = Network(Route()) with { ExpectedGatewayPrefixes = [prefix] };

        var (policy, issues) = Validate(network);

        Assert.Empty(issues);
        Assert.Equal([Cidr.Parse(prefix)], policy!.ExpectedGatewayPrefixes);
    }

    [Fact]
    public void ValidateNetwork_ActiveModeWithoutApprovedInterfaces_ApprovedInterfacesMissing()
    {
        var network = Network() with { ApprovedInterfaceIds = [] };

        AssertSingleError(Validate(network).Issues, PolicyErrorCode.ApprovedInterfacesMissing, "/network/approvedInterfaceIds");
    }

    [Fact]
    public void ValidateNetwork_InvalidProtectedPrefix_CidrInvalidOrUnknownOwner()
    {
        var network = Network(Route()) with
        {
            ProtectedPrefixes = [new("198.51.100.0/24", "Y"), new("203.0.113.5/24", "X"), new("203.0.114.0/24", "Z"), new(null, null)],
        };

        var issues = Validate(network).Issues;

        Assert.Equal(
            [
                new PolicyIssue(PolicyErrorCode.CidrInvalid, IssueSeverity.Error, "/network/protectedPrefixes/1/cidr"),
                new PolicyIssue(PolicyErrorCode.UnknownValue, IssueSeverity.Error, "/network/protectedPrefixes/2/owner"),
                new PolicyIssue(PolicyErrorCode.MissingField, IssueSeverity.Error, "/network/protectedPrefixes/3/cidr"),
                new PolicyIssue(PolicyErrorCode.MissingField, IssueSeverity.Error, "/network/protectedPrefixes/3/owner"),
            ],
            issues);
    }

    [Fact]
    public void ValidateNetwork_ProtectedPrefixIsIpv6_Accepted()
    {
        var network = Network(Route()) with { ProtectedPrefixes = [new("198.51.100.0/24", "Y"), new("2001:db8::/32", "X")] };

        Assert.Empty(Validate(network).Issues);
    }

    [Fact]
    public void ValidateNetwork_IssuePaths_NeverContainTheOffendingValues()
    {
        var route = Route() with { Id = "secret.id", Cidr = "10.99.99.99/8", NextHop = "169.254.7.7", InterfaceId = "leaky-guid" };

        var issues = IssuesFor(route);

        Assert.NotEmpty(issues);
        Assert.All(issues, i =>
        {
            Assert.DoesNotContain("secret", i.Path, StringComparison.Ordinal);
            Assert.DoesNotContain("99", i.Path, StringComparison.Ordinal);
            Assert.DoesNotContain("169", i.Path, StringComparison.Ordinal);
            Assert.DoesNotContain("leaky", i.Path, StringComparison.Ordinal);
        });
    }

    [Fact]
    public void ValidateNetwork_MultipleDefects_AllReportedInOneCall()
    {
        var bad = Route() with { Cidr = "0.0.0.0/0", NextHop = "169.254.0.1", Scope = "Other" };

        var codes = IssuesFor(bad).Select(i => i.Code).ToList();

        Assert.Contains(PolicyErrorCode.RouteCatchAll, codes);
        Assert.Contains(PolicyErrorCode.NextHopInvalid, codes);
        Assert.Contains(PolicyErrorCode.UnknownValue, codes);
    }
}
