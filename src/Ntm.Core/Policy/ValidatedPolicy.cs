using System.Diagnostics.CodeAnalysis;
using System.Net;
using Ntm.Core.Inventory;
using Ntm.Core.Net;

namespace Ntm.Core.Policy;

public enum PolicyMode { DiagnosticsOnly, ApprovedRoutes }

public enum Capability { ApprovedRoutes }

public enum PrefixOwner { X, Y }

public enum RouteScope { ActiveStore }

public enum ProbeProtocol { Dns, Tcp, Https }

public enum ProbeExpectation { Reachable, Unreachable }

public enum PolicyLogLevel { Debug, Information, Warning, Error }

public sealed record ProtectedPrefix(Cidr Prefix, PrefixOwner Owner);

// "Route exception" is the SPEC term for an approved route; the type is not a System.Exception.
[SuppressMessage("Naming", "CA1711:Identifiers should not have incorrect suffix",
    Justification = "Domain term from the SPEC (eccezione di route); not an exception type.")]
public sealed record RouteException(string Id, Cidr Destination, RouteScope Scope, Guid InterfaceId, IPAddress NextHop,
    DateTimeOffset ValidFromUtc, DateTimeOffset ValidUntilUtc, string ApprovalReference)
{
    public bool IsActiveAt(DateTimeOffset nowUtc) => nowUtc >= ValidFromUtc && nowUtc < ValidUntilUtc;
}

// Path is "" unless the protocol is Https.
public sealed record ProbeTarget(string Id, PrefixOwner Owner, ProbeProtocol Protocol, string Host, int Port, string Path,
    ExecutionContextKind Context, ProbeExpectation Expect, bool ViaProxy);

public sealed record ProxyEndpoint(string Host, int Port);

public sealed record AuthorizationInfo(string? Reference, DateTimeOffset? ValidUntilUtc, IReadOnlySet<Capability> ApprovedCapabilities);

public sealed record NetworkPolicy(bool RequireAuthenticatedDomainNetwork, IReadOnlyList<NetworkCategory> AllowedNetworkProfiles,
    IReadOnlyList<Guid> ApprovedInterfaceIds, IReadOnlyList<ProtectedPrefix> ProtectedPrefixes, IReadOnlyList<RouteException> RouteExceptions,
    IReadOnlyList<string> ExpectedDnsSuffixes, IReadOnlyList<Cidr> ExpectedGatewayPrefixes);

public sealed record VpnPolicy(string Vendor, bool RequireKnownStateForChanges, bool StopOnConflict, IReadOnlyList<Guid> AdapterIds,
    IReadOnlyList<string> ExpectedAdapterDescriptions, IReadOnlyList<string> ExpectedServiceNames);

public sealed record BrowserPolicy(bool ManagedByGpo, bool ProxyExpected, ProxyEndpoint? ApprovedProxyEndpoint);

public sealed record HealthPolicy(int ProbeIntervalSeconds, int ProbeTimeoutSeconds, IReadOnlyList<ProbeTarget> Targets);

public sealed record LoggingPolicy(PolicyLogLevel Level, int RetentionDays, int MaxLocalLogMiB);

// Trust root: only PolicyValidator (and the Core.Tests TestKit via InternalsVisibleTo) creates it; never deserialisable.
public sealed record ValidatedPolicy
{
    internal ValidatedPolicy() { }

    public int SchemaVersion { get; internal init; }
    public string PolicyId { get; internal init; } = "";
    public long Revision { get; internal init; }
    public PolicyMode Mode { get; internal init; }
    public bool KillSwitch { get; internal init; }
    public string ContentSha256 { get; internal init; } = "";
    public AuthorizationInfo Authorization { get; internal init; } = null!;
    public NetworkPolicy Network { get; internal init; } = null!;
    public VpnPolicy Vpn { get; internal init; } = null!;
    public BrowserPolicy Browser { get; internal init; } = null!;
    public HealthPolicy Health { get; internal init; } = null!;
    public LoggingPolicy Logging { get; internal init; } = null!;
    public IReadOnlyList<PolicyIssue> Warnings { get; internal init; } = [];
}
