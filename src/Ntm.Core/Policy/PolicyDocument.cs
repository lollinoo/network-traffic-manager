namespace Ntm.Core.Policy;

// Raw JSON mirror of the policy file; every member is nullable so the validator can report MissingField.
public sealed record PolicyDocument(int? SchemaVersion, string? PolicyId, long? Revision, string? Mode, bool? KillSwitch,
    AuthorizationDocument? Authorization, NetworkDocument? Network, VpnDocument? Vpn, BrowserDocument? Browser,
    HealthDocument? Health, LoggingDocument? Logging);

public sealed record AuthorizationDocument(string? Reference, string? ValidUntilUtc, IReadOnlyList<string>? ApprovedCapabilities);

// ExpectedDnsSuffixes and ExpectedGatewayPrefixes are optional in the file.
public sealed record NetworkDocument(bool? RequireAuthenticatedDomainNetwork, IReadOnlyList<string>? AllowedNetworkProfiles,
    IReadOnlyList<string>? ApprovedInterfaceIds, IReadOnlyList<ProtectedPrefixDocument>? ProtectedPrefixes,
    IReadOnlyList<RouteExceptionDocument>? RouteExceptions,
    IReadOnlyList<string>? ExpectedDnsSuffixes, IReadOnlyList<string>? ExpectedGatewayPrefixes);

public sealed record ProtectedPrefixDocument(string? Cidr, string? Owner);

public sealed record RouteExceptionDocument(string? Id, string? Cidr, string? Scope, string? InterfaceId, string? NextHop,
    string? ValidFromUtc, string? ValidUntilUtc, string? ApprovalReference);

// AdapterIds, ExpectedAdapterDescriptions and ExpectedServiceNames are optional in the file.
public sealed record VpnDocument(string? Vendor, bool? RequireKnownStateForChanges, bool? StopOnConflict,
    IReadOnlyList<string>? AdapterIds, IReadOnlyList<string>? ExpectedAdapterDescriptions, IReadOnlyList<string>? ExpectedServiceNames);

// ApprovedProxyEndpoint is "host:port".
public sealed record BrowserDocument(bool? ManagedByGpo, bool? ProxyExpected, string? ApprovedProxyEndpoint);

public sealed record HealthDocument(int? ProbeIntervalSeconds, int? ProbeTimeoutSeconds, IReadOnlyList<ProbeTargetDocument>? Targets);

// Path and ViaProxy are optional in the file.
public sealed record ProbeTargetDocument(string? Id, string? Owner, string? Protocol, string? Host, int? Port, string? Path,
    string? Context, string? Expect, bool? ViaProxy);

public sealed record LoggingDocument(string? Level, int? RetentionDays, int? MaxLocalLogMiB);
