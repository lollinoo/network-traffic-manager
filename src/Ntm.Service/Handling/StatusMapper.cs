using Ntm.Contracts.Dto;
using Ntm.Core.Browser;
using Ntm.Core.Codes;
using Ntm.Core.Policy;
using Ntm.Core.Probes;
using Ntm.Service.Orchestration;
using CoreProbeOutcome = Ntm.Core.Probes.ProbeOutcome;
using CoreStatusCode = Ntm.Core.Codes.NtmStatusCode;

namespace Ntm.Service.Handling;

// The single outbound mapping from the published ServiceStatus to the IPC StatusDto (FR-13, T21, T23). Every member is an
// allowlisted projection: ids, enums, wire codes and times only; never a host, path, address, approval reference or exception text.
internal static class StatusMapper
{
    // Each result is judged against the expectation of its policy probe (ProbeRef.Expect: an Unreachable probe passes on a
    // failure), and ProbeRef.ViaProxy tells which probes speak for the proxy.
    public static StatusDto ToDto(ServiceStatus status, string agentVersion, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(status);
        ArgumentNullException.ThrowIfNull(agentVersion);

        var known = Known(status.Policy);
        var mapped = (status.LastDiagnostics?.Results ?? [])
            .Where(r => known.ContainsKey(r.TargetId))
            .Select(r => new Mapped(r, known[r.TargetId]))
            .ToList();

        var policy = status.Policy;
        return new StatusDto
        {
            ServiceState = Map<Core.State.ServiceState, ServiceState>(status.State),
            VpnState = Map<Core.Vpn.VpnState, VpnState>(status.StableVpn),
            Mode = policy is { IsValid: true } ? Map<PolicyMode, OperatingMode>(policy.Mode) : OperatingMode.DiagnosticsOnly,
            PolicyRevision = policy?.Revision,
            Code = Map<CoreStatusCode, Contracts.Dto.NtmStatusCode>(status.Code),
            VpnConfidence = status.Vpn is { } vpn ? Map<Core.Vpn.Confidence, Confidence>(vpn.Confidence) : null,
            Anomalies = [.. status.Reasons.Distinct().Select(Map<CoreStatusCode, Contracts.Dto.NtmStatusCode>)],
            CorporateNetwork = CorporateNetwork(status),
            ServiceXHealth = Health(PrefixOwner.X, mapped),
            ServiceYHealth = Health(PrefixOwner.Y, mapped),
            EdgePolicy = EdgePolicy(status.Edge),
            Proxy = Proxy(status.Browser, mapped),
            Policy = policy is null ? null : ToPolicySummaryDto(policy),
            LastDiagnostics = status.LastDiagnostics is { } run ? Run(run, mapped) : null,
            AgentVersion = agentVersion,
            GeneratedUtc = now,
        };
    }

    // Core and Contracts share member names; a value outside the enum (undefined or flag combination) never reaches a DTO.
    private static TTo Map<TFrom, TTo>(TFrom value)
        where TFrom : struct, Enum
        where TTo : struct, Enum =>
        Enum.IsDefined(value) && Enum.TryParse(value.ToString(), out TTo result) && Enum.IsDefined(result)
            ? result
            : throw new ArgumentOutOfRangeException(nameof(value), value, $"{typeof(TFrom).Name} has no {typeof(TTo).Name} counterpart.");

    // The probes of the current policy by id.
    private static Dictionary<string, ProbeRef> Known(PolicySummary? policy)
    {
        var known = new Dictionary<string, ProbeRef>(StringComparer.Ordinal);
        foreach (var probe in policy?.Probes ?? [])
        {
            known[probe.Id] = probe;
        }

        return known;
    }

    private static PolicySummaryDto ToPolicySummaryDto(PolicySummary policy) => new()
    {
        PolicyId = policy.PolicyId,
        IsValid = policy.IsValid,
        KillSwitch = policy.KillSwitch,
        ValidUntilUtc = policy.ValidUntilUtc,
        ApprovedCapabilities = [.. policy.Capabilities.Select(c => c.ToString())],
        Probes = [.. policy.Probes.Select(p => new ApprovedProbeDto { Id = p.Id, Kind = Map<ProbeProtocol, ProbeKind>(p.Protocol) })],
        RouteExceptionIds = [.. policy.RouteExceptionIds],
    };

    private static DiagnosticsRunDto Run(DiagnosticsSummary run, List<Mapped> mapped) => new()
    {
        RunId = run.RunId,
        StartedUtc = run.StartedUtc,
        CompletedUtc = run.CompletedUtc,
        Results = [.. mapped.Select(ResultDto)],
    };

    private static ProbeResultDto ResultDto(Mapped m) => new()
    {
        ProbeId = m.Result.TargetId,
        Kind = Map<ProbeProtocol, ProbeKind>(m.Info.Protocol),
        Outcome = Outcome(m),
        Context = Map<Core.Inventory.ExecutionContextKind, ProbeContext>(m.Result.Context),
        Code = WireName.Of(m.Result.Outcome),
        DurationMs = (int)Math.Clamp(m.Result.Elapsed.TotalMilliseconds, 0, int.MaxValue),
    };

    // Passed when the observed outcome is the one the target expects; otherwise the kind of miss.
    private static Contracts.Dto.ProbeOutcome Outcome(Mapped m) =>
        MeetsExpectation(m) ? Contracts.Dto.ProbeOutcome.Passed
        : m.Result.Outcome switch
        {
            CoreProbeOutcome.ProbeTimeout or CoreProbeOutcome.TcpTimeout => Contracts.Dto.ProbeOutcome.TimedOut,
            CoreProbeOutcome.ProbeCancelled => Contracts.Dto.ProbeOutcome.Skipped,
            _ => Contracts.Dto.ProbeOutcome.Failed,
        };

    private static bool MeetsExpectation(Mapped m) =>
        ProbeEvaluator.MeetsExpectation(
            new ProbeTarget(m.Result.TargetId, m.Info.Owner, m.Info.Protocol, "-", 1, "", m.Result.Context, m.Info.Expect, m.Info.ViaProxy),
            m.Result);

    // Skipped results say nothing about health. All remaining results of the owner passed => Reachable, else Unreachable.
    private static HealthState Health(PrefixOwner owner, List<Mapped> mapped)
    {
        var own = mapped.Where(m => m.Info.Owner == owner && Outcome(m) != Contracts.Dto.ProbeOutcome.Skipped).ToList();
        return own.Count == 0 ? HealthState.NotVerified
            : own.All(m => Outcome(m) == Contracts.Dto.ProbeOutcome.Passed) ? HealthState.Reachable
            : HealthState.Unreachable;
    }

    // No checks at all (no approved interface, nothing evaluated) is Unknown, not "not detected".
    private static NetworkIdentityState CorporateNetwork(ServiceStatus status) => status.Identity switch
    {
        null or { Checks.Count: 0 } => NetworkIdentityState.Unknown,
        { AnyConfirmed: true } => NetworkIdentityState.Confirmed,
        _ => NetworkIdentityState.NotDetected,
    };

    private static EdgePolicyState EdgePolicy(EdgePolicyReport? edge) => edge switch
    {
        null => EdgePolicyState.Unknown,
        { KeyPresent: true, ProxySettingsPresent: true } => EdgePolicyState.Configured,
        _ => EdgePolicyState.NotConfigured,
    };

    // The browser check says whether a proxy is expected and configured; reachability comes from the probes: a proxy failure in
    // any result is Unreachable, a via-proxy target that got an answer is Reachable, and with neither it is not known.
    private static ProxyState Proxy(BrowserCheck? check, List<Mapped> mapped) => check switch
    {
        null or BrowserCheck.LegacyPolicyConflict => ProxyState.Unknown,
        BrowserCheck.NotExpected => ProxyState.NotExpected,
        BrowserCheck.ProxyNotConfigured or BrowserCheck.ProxyMismatch => ProxyState.NotConfigured,
        BrowserCheck.Ok => mapped.Any(m => m.Result.Outcome is CoreProbeOutcome.ProxyUnavailable or CoreProbeOutcome.ProxyTunnelFailed)
            ? ProxyState.Unreachable
            : mapped.Any(m => m.Info.ViaProxy && ProxyAnswered(m.Result.Outcome)) ? ProxyState.Reachable : ProxyState.Unknown,
        _ => throw new ArgumentOutOfRangeException(nameof(check), check, "Undefined browser check."),
    };

    // Only an HTTP answer through the proxy (a destination response, a 407, a gateway status) proves the proxy works. A timeout, a
    // missing route, an internal error or a cancelled probe does not (SPEC 11: no verdict without sufficient evidence), and a TLS or
    // framing failure cannot tell the proxy from the destination, so they all leave the proxy Unknown.
    private static bool ProxyAnswered(CoreProbeOutcome outcome) => outcome is CoreProbeOutcome.ProbeOk
        or CoreProbeOutcome.RedirectObserved or CoreProbeOutcome.HttpAuthFailed or CoreProbeOutcome.ProxyAuthRequired
        or CoreProbeOutcome.HttpGatewayError or CoreProbeOutcome.HttpUnexpectedStatus;

    private sealed record Mapped(Core.Probes.ProbeResult Result, ProbeRef Info);
}
