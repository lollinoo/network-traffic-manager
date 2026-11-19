using System.Net;
using Ntm.Core.Inventory;
using Ntm.Core.Net;
using Ntm.Core.Policy;

namespace Ntm.Core.Tests.TestKit;

// Builds ValidatedPolicy instances directly through the internal init accessors, bypassing parser and validator.
// Documentation ranges only: route 192.0.2.0/24, protected Y 198.51.100.0/24, protected X 203.0.113.0/24.
internal static class PolicyFactory
{
    public const string DefaultPolicyId = "ntm-x-pilot";
    public const string ApprovalReference = "APPR-0001";
    public const string RouteExceptionId = "route-1";
    public const string DnsSuffix = "corp.example.invalid";
    public const string Sha256 = "0000000000000000000000000000000000000000000000000000000000000000";

    public static readonly DateTimeOffset DefaultNowUtc = new(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
    public static readonly Guid ApprovedInterfaceId = new("a1b2c3d4-0000-4000-8000-000000000001");
    public static readonly Guid VpnAdapterId = new("a1b2c3d4-0000-4000-8000-000000000002");
    public static readonly Cidr RouteDestination = Cidr.Parse("192.0.2.0/24");
    public static readonly Cidr ProtectedY = Cidr.Parse("198.51.100.0/24");
    public static readonly Cidr ProtectedX = Cidr.Parse("203.0.113.0/24");
    public static readonly Cidr GatewayPrefix = Cidr.Parse("203.0.113.0/24");
    public static readonly IPAddress NextHop = IPAddress.Parse("203.0.113.1");

    // SPEC 9.1 semantics: DiagnosticsOnly, kill switch on, nothing approved.
    public static ValidatedPolicy Inert() => new()
    {
        SchemaVersion = 1,
        PolicyId = DefaultPolicyId,
        Revision = 1,
        Mode = PolicyMode.DiagnosticsOnly,
        KillSwitch = true,
        ContentSha256 = Sha256,
        Authorization = new AuthorizationInfo(null, null, new HashSet<Capability>()),
        Network = new NetworkPolicy(true, [], [], [], [], [], []),
        Vpn = new VpnPolicy("Ivanti", true, true, [], [], []),
        Browser = new BrowserPolicy(true, false, null),
        Health = new HealthPolicy(60, 5, []),
        Logging = new LoggingPolicy(PolicyLogLevel.Information, 30, 50),
    };

    // A fully valid ApprovedRoutes policy: one route exception valid from now-1h until the authorization end (now+30d).
    public static ValidatedPolicy Active(DateTimeOffset? nowUtc = null, string policyId = DefaultPolicyId, long revision = 1,
        bool killSwitch = false, DateTimeOffset? authorizationValidUntilUtc = null, IReadOnlyList<RouteException>? routeExceptions = null)
    {
        var now = nowUtc ?? DefaultNowUtc;
        var validUntil = authorizationValidUntilUtc ?? now.AddDays(30);
        return new()
        {
            SchemaVersion = 1,
            PolicyId = policyId,
            Revision = revision,
            Mode = PolicyMode.ApprovedRoutes,
            KillSwitch = killSwitch,
            ContentSha256 = Sha256,
            Authorization = new AuthorizationInfo(ApprovalReference, validUntil, new HashSet<Capability> { Capability.ApprovedRoutes }),
            Network = new NetworkPolicy(
                true,
                [NetworkCategory.DomainAuthenticated],
                [ApprovedInterfaceId],
                [new ProtectedPrefix(ProtectedY, PrefixOwner.Y), new ProtectedPrefix(ProtectedX, PrefixOwner.X)],
                routeExceptions ??
                [
                    new RouteException(RouteExceptionId, RouteDestination, RouteScope.ActiveStore, ApprovedInterfaceId, NextHop,
                        now.AddHours(-1), validUntil, ApprovalReference),
                ],
                [DnsSuffix],
                [GatewayPrefix]),
            Vpn = new VpnPolicy("Ivanti", true, true, [VpnAdapterId], [], []),
            Browser = new BrowserPolicy(true, false, null),
            Health = new HealthPolicy(60, 5,
            [
                new ProbeTarget("probe-x", PrefixOwner.X, ProbeProtocol.Https, "x.corp.example.invalid", 443, "/health",
                    ExecutionContextKind.Service, ProbeExpectation.Reachable, false),
                new ProbeTarget("probe-y", PrefixOwner.Y, ProbeProtocol.Tcp, "198.51.100.10", 443, "",
                    ExecutionContextKind.Service, ProbeExpectation.Reachable, false),
            ]),
            Logging = new LoggingPolicy(PolicyLogLevel.Information, 30, 50),
        };
    }
}
