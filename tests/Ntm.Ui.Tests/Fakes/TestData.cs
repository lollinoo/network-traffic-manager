using Ntm.Contracts.Dto;

namespace Ntm.Ui.Tests.Fakes;

// DTO builders for view model tests. Policy dates are relative to Now: set the FakeTimeProvider to Now
// so "valid" and "expired" policies are classified as intended.
internal static class TestData
{
    public const string AgentVersion = "1.0.0-test";

    public const string PolicyId = "test-policy";

    public const string RunId = "run-0001";

    public static readonly DateTimeOffset Now = new(2026, 1, 15, 10, 0, 0, TimeSpan.Zero);

    // inert default: Monitoring, DiagnosticsOnly, NO_APPROVAL, VPN disconnected, valid policy with the default probes
    public static StatusDto Status() => new()
    {
        ServiceState = ServiceState.Monitoring,
        VpnState = VpnState.Disconnected,
        Mode = OperatingMode.DiagnosticsOnly,
        PolicyRevision = 1,
        Code = NtmStatusCode.NoApproval,
        VpnConfidence = Confidence.High,
        CorporateNetwork = NetworkIdentityState.NotDetected,
        Policy = Policy(),
        AgentVersion = AgentVersion,
        GeneratedUtc = Now,
    };

    // VPN connected, corporate network confirmed, still inert (no approval)
    public static StatusDto StatusConnected() => Status() with
    {
        VpnState = VpnState.Connected,
        CorporateNetwork = NetworkIdentityState.Confirmed,
    };

    // approved-route mode, everything reachable, last diagnostics completed and all passed
    public static StatusDto StatusHealthy() => Status() with
    {
        ServiceState = ServiceState.Healthy,
        VpnState = VpnState.Connected,
        Mode = OperatingMode.ApprovedRoutes,
        PolicyRevision = 7,
        Code = NtmStatusCode.Ok,
        CorporateNetwork = NetworkIdentityState.Confirmed,
        ServiceXHealth = HealthState.Reachable,
        ServiceYHealth = HealthState.Reachable,
        EdgePolicy = EdgePolicyState.Configured,
        Proxy = ProxyState.Reachable,
        Policy = Policy(routeExceptionIds: ["x-route-1"]),
        LastDiagnostics = Run(),
    };

    public static StatusDto StatusBlocked() => StatusConnected() with
    {
        ServiceState = ServiceState.Blocked,
        Mode = OperatingMode.ApprovedRoutes,
        Code = NtmStatusCode.RouteConflict,
        Anomalies = [NtmStatusCode.RouteConflict],
        ServiceXHealth = HealthState.Unreachable,
        Policy = Policy(routeExceptionIds: ["x-route-1"]),
    };

    public static StatusDto StatusDegraded() => StatusConnected() with
    {
        ServiceState = ServiceState.Degraded,
        Code = NtmStatusCode.ProxyUnavailable,
        Anomalies = [NtmStatusCode.ProxyUnavailable, NtmStatusCode.DnsFailure],
        ServiceXHealth = HealthState.Reachable,
        ServiceYHealth = HealthState.Unreachable,
        EdgePolicy = EdgePolicyState.Configured,
        Proxy = ProxyState.Unreachable,
        LastDiagnostics = Run(failedProbeId: "https-x"),
    };

    // service has no policy loaded: Policy and PolicyRevision are null
    public static StatusDto StatusPolicyMissing() => Status() with
    {
        PolicyRevision = null,
        Policy = null,
    };

    public static StatusDto StatusPolicyInvalid() => Status() with
    {
        Code = NtmStatusCode.PolicyInvalid,
        Policy = Policy(isValid: false),
    };

    // policy accepted earlier but ValidUntilUtc is already in the past relative to Now
    public static StatusDto StatusPolicyExpired() => Status() with
    {
        Policy = Policy(validUntilUtc: Now.AddDays(-1)),
    };

    public static PolicySummaryDto Policy(
        bool isValid = true,
        bool killSwitch = false,
        DateTimeOffset? validUntilUtc = null,
        IReadOnlyList<ApprovedProbeDto>? probes = null,
        IReadOnlyList<string>? routeExceptionIds = null) => new()
    {
        PolicyId = PolicyId,
        IsValid = isValid,
        KillSwitch = killSwitch,
        ValidUntilUtc = validUntilUtc ?? Now.AddDays(30),
        ApprovedCapabilities = [],
        Probes = probes ?? Probes(),
        RouteExceptionIds = routeExceptionIds ?? [],
    };

    // approved probes: ids are opaque and must be sent back exactly as received
    public static IReadOnlyList<ApprovedProbeDto> Probes() =>
    [
        new ApprovedProbeDto { Id = "dns-x", Kind = ProbeKind.Dns },
        new ApprovedProbeDto { Id = "tcp-x", Kind = ProbeKind.Tcp },
        new ApprovedProbeDto { Id = "https-x", Kind = ProbeKind.Https },
    ];

    public static ProbeResultDto ProbeResult(
        string probeId,
        ProbeKind kind,
        ProbeOutcome outcome = ProbeOutcome.Passed,
        ProbeContext context = ProbeContext.Service,
        string? code = null,
        int? durationMs = 12) => new()
    {
        ProbeId = probeId,
        Kind = kind,
        Outcome = outcome,
        Context = context,
        Code = code,
        DurationMs = durationMs,
    };

    // completed run over Probes(); the probe named by failedProbeId (if any) fails with TLS_VALIDATION_FAILED
    public static DiagnosticsRunDto Run(string runId = RunId, string? failedProbeId = null) => new()
    {
        RunId = runId,
        StartedUtc = Now.AddSeconds(-5),
        CompletedUtc = Now,
        Results = [.. Probes().Select(probe => probe.Id == failedProbeId
            ? ProbeResult(probe.Id, probe.Kind, ProbeOutcome.Failed, code: "TLS_VALIDATION_FAILED", durationMs: 250)
            : ProbeResult(probe.Id, probe.Kind))],
    };

    // run still in progress: no CompletedUtc and no results yet
    public static DiagnosticsRunDto RunInProgress(string runId = RunId) => new()
    {
        RunId = runId,
        StartedUtc = Now,
        CompletedUtc = null,
        Results = [],
    };

    public static DiagnosticsRunAcceptedDto RunAccepted(
        string runId = RunId,
        bool joinedRunningRun = false,
        IReadOnlyList<string>? probeIds = null) => new()
    {
        RunId = runId,
        JoinedRunningRun = joinedRunningRun,
        ProbeIds = probeIds ?? [.. Probes().Select(probe => probe.Id)],
    };

    // Ethernet + Wi-Fi + a VPN tunnel, with the VPN diff against the baseline
    public static SnapshotSummaryDto Snapshot() => new()
    {
        CapturedUtc = Now,
        Interfaces =
        [
            new InterfaceSummaryDto
            {
                DisplayName = "Ethernet",
                Kind = InterfaceKind.Ethernet,
                IsUp = true,
                HasDefaultRoute = true,
                Ipv4Metric = 25,
                Addresses = ["10.20.x.x/24"],
                Gateways = ["10.20.x.x"],
                DnsServers = ["10.20.x.x"],
            },
            new InterfaceSummaryDto
            {
                DisplayName = "Wi-Fi",
                Kind = InterfaceKind.Wireless,
                IsUp = false,
            },
            new InterfaceSummaryDto
            {
                DisplayName = "Corporate VPN",
                Kind = InterfaceKind.Tunnel,
                IsUp = true,
                IsVpnCandidate = true,
                Ipv4Metric = 1,
                Addresses = ["172.16.x.x/32"],
                DnsServers = ["172.16.x.x"],
            },
        ],
        Ipv4RouteCount = 14,
        Ipv6RouteCount = 6,
        DiffSinceBaseline = Diff(),
    };

    public static SnapshotSummaryDto SnapshotWithoutDiff() => Snapshot() with { DiffSinceBaseline = null };

    public static SnapshotDiffDto Diff() => new()
    {
        BaselineUtc = Now.AddMinutes(-10),
        Entries =
        [
            new DiffEntryDto { Change = DiffChange.Added, Subject = DiffSubject.Interface, Attribution = DiffAttribution.ExpectedVpnChange, Summary = "Corporate VPN added" },
            new DiffEntryDto { Change = DiffChange.Added, Subject = DiffSubject.Route, Attribution = DiffAttribution.Unattributed, Summary = "10.30.x.x/24 via 172.16.x.x added" },
            new DiffEntryDto { Change = DiffChange.Changed, Subject = DiffSubject.DnsServer, Attribution = DiffAttribution.PhysicalChanged, Summary = "Ethernet DNS 10.20.x.x changed" },
        ],
    };

    public static EventDto Event(
        long sequence,
        EventSeverity severity = EventSeverity.Information,
        string code = "POLICY_ACCEPTED",
        int eventId = 1000) => new()
    {
        Sequence = sequence,
        TimestampUtc = Now.AddSeconds(-sequence),
        EventId = eventId,
        Severity = severity,
        Code = code,
        Message = $"Event {sequence}",
    };

    // `count` events with sequences firstSequence, firstSequence - 1, ... (newest first)
    public static EventsPageDto EventsPage(int count = 3, long firstSequence = 3, long? nextCursor = null) => new()
    {
        Items = [.. Enumerable.Range(0, count).Select(offset => Event(firstSequence - offset))],
        NextCursor = nextCursor,
    };

    // pages of pageSize events over total events, newest first; every page but the last carries the cursor of the next
    public static IReadOnlyList<EventsPageDto> EventsPages(int total, int pageSize)
    {
        var pages = new List<EventsPageDto>();
        for (var start = 0; start < total; start += pageSize)
        {
            var count = Math.Min(pageSize, total - start);
            var firstSequence = total - start;
            var hasMore = start + count < total;
            pages.Add(EventsPage(count, firstSequence, hasMore ? firstSequence - count + 1 : null));
        }

        return pages;
    }

    public static DiagnosticReportDto Report() => new()
    {
        GeneratedUtc = Now,
        Status = StatusHealthy(),
        Snapshot = Snapshot(),
        RecentEvents = EventsPage().Items,
    };
}
