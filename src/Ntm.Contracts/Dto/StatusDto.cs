using System.Text.Json.Serialization;

namespace Ntm.Contracts.Dto;

// the first five members are exactly the SPEC section 10.2 example
public sealed record StatusDto
{
    public required ServiceState ServiceState { get; init; }

    public required VpnState VpnState { get; init; }

    public required OperatingMode Mode { get; init; }

    // null = no policy loaded: always written (null), because a required member must be present on read
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public required long? PolicyRevision { get; init; }

    public required NtmStatusCode Code { get; init; }

    public Confidence? VpnConfidence { get; init; }

    public IReadOnlyList<NtmStatusCode> Anomalies { get; init; } = [];

    public NetworkIdentityState CorporateNetwork { get; init; } = NetworkIdentityState.Unknown;

    public HealthState ServiceXHealth { get; init; } = HealthState.NotVerified;

    public HealthState ServiceYHealth { get; init; } = HealthState.NotVerified;

    public EdgePolicyState EdgePolicy { get; init; } = EdgePolicyState.Unknown;

    public ProxyState Proxy { get; init; } = ProxyState.Unknown;

    // null = no policy loaded
    public PolicySummaryDto? Policy { get; init; }

    public DiagnosticsRunDto? LastDiagnostics { get; init; }

    public string? AgentVersion { get; init; }

    public DateTimeOffset? GeneratedUtc { get; init; }
}

public sealed record PolicySummaryDto
{
    public required string PolicyId { get; init; }

    public required bool IsValid { get; init; }

    public required bool KillSwitch { get; init; }

    public DateTimeOffset? ValidUntilUtc { get; init; }

    public IReadOnlyList<string> ApprovedCapabilities { get; init; } = [];

    public IReadOnlyList<ApprovedProbeDto> Probes { get; init; } = [];

    public IReadOnlyList<string> RouteExceptionIds { get; init; } = [];
}

public sealed record ApprovedProbeDto
{
    public required string Id { get; init; }

    public required ProbeKind Kind { get; init; }
}
