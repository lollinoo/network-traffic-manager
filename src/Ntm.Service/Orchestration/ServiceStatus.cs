using Ntm.Core.Browser;
using Ntm.Core.Codes;
using Ntm.Core.Identity;
using Ntm.Core.Inventory;
using Ntm.Core.Policy;
using Ntm.Core.Probes;
using Ntm.Core.State;
using Ntm.Core.Vpn;

namespace Ntm.Service.Orchestration;

// Immutable snapshot published by the orchestrator (single writer) and read by the IPC handler. Code is the primary status code,
// Reasons the other active codes in priority order (primary excluded), both from StatusCodeResolver.
internal sealed record ServiceStatus(
    ServiceState State,
    NtmStatusCode Code,
    IReadOnlyList<NtmStatusCode> Reasons,
    VpnAssessment? Vpn,
    VpnState StableVpn,
    NetworkIdentityResult? Identity,
    PolicySummary? Policy,
    EdgePolicyReport? Edge,
    BrowserCheck? Browser,
    DiagnosticsSummary? LastDiagnostics,
    int OwnedRouteCount,
    long NetworkGeneration,
    long VpnSessionGeneration,
    DateTimeOffset UpdatedUtc)
{
    public static ServiceStatus Starting(DateTimeOffset now) =>
        new(ServiceState.Starting, NtmStatusCode.Ok, [], null, VpnState.Unknown, null, null, null, null, null, 0, 0, 0, now);
}

// Policy view without hosts, paths or approval references; IsValid is false when the last load was rejected.
internal sealed record PolicySummary(
    string PolicyId,
    long Revision,
    PolicyMode Mode,
    bool KillSwitch,
    DateTimeOffset? ValidUntilUtc,
    bool IsValid,
    IReadOnlyList<Capability> Capabilities,
    IReadOnlyList<ProbeRef> Probes,
    IReadOnlyList<string> RouteExceptionIds);

internal sealed record ProbeRef(string Id, ProbeProtocol Protocol, ExecutionContextKind Context, PrefixOwner Owner, ProbeExpectation Expect, bool ViaProxy);

internal sealed record DiagnosticsSummary(
    string RunId,
    DateTimeOffset StartedUtc,
    DateTimeOffset? CompletedUtc,
    IReadOnlyList<ProbeResult> Results,
    bool JoinedRunningRun);
