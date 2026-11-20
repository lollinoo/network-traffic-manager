using System.Text.Json.Serialization;

namespace Ntm.Contracts.Dto;

// Every enum carries StrictStringEnumConverter<T>; wire value = member name, except NtmStatusCode.
[JsonConverter(typeof(StrictStringEnumConverter<ServiceState>))]
public enum ServiceState
{
    Starting,
    Monitoring,
    AwaitingApproval,
    Applying,
    Healthy,
    Degraded,
    Blocked,
    RollingBack,
    Stopped,
}

[JsonConverter(typeof(StrictStringEnumConverter<VpnState>))]
public enum VpnState
{
    Connected,
    Disconnected,
    Unknown,
}

[JsonConverter(typeof(StrictStringEnumConverter<Confidence>))]
public enum Confidence
{
    Low,
    Medium,
    High,
}

[JsonConverter(typeof(StrictStringEnumConverter<OperatingMode>))]
public enum OperatingMode
{
    DiagnosticsOnly,
    ApprovedRoutes,
}

// SPEC section 11
[JsonConverter(typeof(StrictStringEnumConverter<NtmStatusCode>))]
public enum NtmStatusCode
{
    [JsonStringEnumMemberName("OK")] Ok,
    [JsonStringEnumMemberName("VPN_STATE_UNKNOWN")] VpnStateUnknown,
    [JsonStringEnumMemberName("POLICY_INVALID")] PolicyInvalid,
    [JsonStringEnumMemberName("NO_APPROVAL")] NoApproval,
    [JsonStringEnumMemberName("ROUTE_CONFLICT")] RouteConflict,
    [JsonStringEnumMemberName("ENFORCEMENT_SUSPECTED")] EnforcementSuspected,
    [JsonStringEnumMemberName("PROXY_UNAVAILABLE")] ProxyUnavailable,
    [JsonStringEnumMemberName("DNS_FAILURE")] DnsFailure,
    [JsonStringEnumMemberName("ROLLBACK_INCOMPLETE")] RollbackIncomplete,
}

[JsonConverter(typeof(StrictStringEnumConverter<NetworkIdentityState>))]
public enum NetworkIdentityState
{
    Confirmed,
    NotDetected,
    Unknown,
}

[JsonConverter(typeof(StrictStringEnumConverter<HealthState>))]
public enum HealthState
{
    NotVerified,
    Reachable,
    Unreachable,
}

[JsonConverter(typeof(StrictStringEnumConverter<EdgePolicyState>))]
public enum EdgePolicyState
{
    NotConfigured,
    Configured,
    Unknown,
}

[JsonConverter(typeof(StrictStringEnumConverter<ProxyState>))]
public enum ProxyState
{
    NotExpected,
    Reachable,
    Unreachable,
    NotConfigured,
    Unknown,
}

[JsonConverter(typeof(StrictStringEnumConverter<ProbeKind>))]
public enum ProbeKind
{
    Dns,
    Tcp,
    Https,
}

[JsonConverter(typeof(StrictStringEnumConverter<ProbeOutcome>))]
public enum ProbeOutcome
{
    Passed,
    Failed,
    TimedOut,
    Skipped,
}

// T21
[JsonConverter(typeof(StrictStringEnumConverter<ProbeContext>))]
public enum ProbeContext
{
    Service,
    User,
}

[JsonConverter(typeof(StrictStringEnumConverter<InterfaceKind>))]
public enum InterfaceKind
{
    Ethernet,
    Wireless,
    Tunnel,
    Loopback,
    Other,
}

[JsonConverter(typeof(StrictStringEnumConverter<DiffChange>))]
public enum DiffChange
{
    Added,
    Removed,
    Changed,
}

[JsonConverter(typeof(StrictStringEnumConverter<DiffSubject>))]
public enum DiffSubject
{
    Interface,
    Address,
    Route,
    DnsServer,
    Gateway,
}

// Why a difference happened, as the service attributes it: on a VPN candidate interface, on an interface with a gateway, or neither.
// Background noise (loopback, multicast, filter modules) is dropped before the summary and has no value here.
[JsonConverter(typeof(StrictStringEnumConverter<DiffAttribution>))]
public enum DiffAttribution
{
    ExpectedVpnChange,
    PhysicalChanged,
    Unattributed,
}

[JsonConverter(typeof(StrictStringEnumConverter<EventSeverity>))]
public enum EventSeverity
{
    Information,
    Warning,
    Error,
}
