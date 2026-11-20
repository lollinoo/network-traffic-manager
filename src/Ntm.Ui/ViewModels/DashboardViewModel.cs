using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using Ntm.Contracts.Dto;
using Ntm.Ui.Presentation;
using Ntm.Ui.Resources;

namespace Ntm.Ui.ViewModels;

// Dashboard tab: service X/Y, proxy X, last diagnostics run and the active code messages (FR-13). Display only.
public sealed partial class DashboardViewModel : ObservableObject
{
    public DashboardViewModel()
    {
        ServiceXText = Strings.Common_Unavailable;
        ServiceYText = Strings.Common_Unavailable;
        ProxyXText = Strings.Common_Unavailable;
        LastDiagnosticsText = Strings.Common_Unavailable;
        ActiveMessages = [];
    }

    [ObservableProperty]
    public partial string ServiceXText { get; private set; }

    [ObservableProperty]
    public partial string ServiceYText { get; private set; }

    [ObservableProperty]
    public partial string ProxyXText { get; private set; }

    [ObservableProperty]
    public partial string LastDiagnosticsText { get; private set; }

    [ObservableProperty]
    public partial IReadOnlyList<StatusMessage> ActiveMessages { get; private set; }

    // null = service not reachable: nothing from the previous status stays on screen
    internal void Apply(StatusDto? status)
    {
        if (status is null)
        {
            ServiceXText = Strings.Common_Unavailable;
            ServiceYText = Strings.Common_Unavailable;
            ProxyXText = Strings.Common_Unavailable;
            LastDiagnosticsText = Strings.Common_Unavailable;
            ActiveMessages = [];
            return;
        }

        ServiceXText = HealthText(status.ServiceXHealth, status.GeneratedUtc);
        ServiceYText = HealthText(status.ServiceYHealth, status.GeneratedUtc);
        ProxyXText = ProxyText(status.Proxy, status.GeneratedUtc);
        LastDiagnosticsText = DiagnosticsText(status.LastDiagnostics);
        ActiveMessages = Messages(status);
    }

    private static string HealthText(HealthState health, DateTimeOffset? checkedUtc) => health switch
    {
        HealthState.Reachable => AtTime(Strings.Dashboard_ReachableAtFormat, checkedUtc, StateLabels.Label(health)),
        HealthState.Unreachable => AtTime(Strings.Dashboard_UnreachableAtFormat, checkedUtc, StateLabels.Label(health)),
        _ => StateLabels.Label(health),
    };

    private static string ProxyText(ProxyState proxy, DateTimeOffset? checkedUtc) => proxy switch
    {
        ProxyState.Reachable => AtTime(Strings.Dashboard_ReachableAtFormat, checkedUtc, StateLabels.Label(proxy)),
        ProxyState.Unreachable => AtTime(Strings.Dashboard_UnreachableAtFormat, checkedUtc, StateLabels.Label(proxy)),
        _ => StateLabels.Label(proxy),
    };

    private static string DiagnosticsText(DiagnosticsRunDto? run)
    {
        if (run is null)
        {
            return Strings.Dashboard_NoDiagnostics;
        }

        var passed = run.Results.Count(r => r.Outcome == ProbeOutcome.Passed);
        var notPassed = run.Results.Count(r => r.Outcome is ProbeOutcome.Failed or ProbeOutcome.TimedOut);
        return Format(Strings.Dashboard_DiagnosticsSummaryFormat, passed, notPassed, LocalTime(run.CompletedUtc ?? run.StartedUtc));
    }

    // Code first, then the anomalies; OK means "nothing to report" and each code appears once.
    private static StatusMessage[] Messages(StatusDto status) =>
        [.. status.Anomalies.Prepend(status.Code)
            .Where(c => c != NtmStatusCode.Ok)
            .Distinct()
            .Select(c => MessageCatalog.For(WireName(c)))];

    private static string AtTime(string format, DateTimeOffset? utc, string fallback) =>
        utc is null ? fallback : Format(format, LocalTime(utc.Value));

    // resource templates are only known at run time, so there is no CompositeFormat to cache
    private static string Format(string template, params object[] args) => string.Format(CultureInfo.CurrentCulture, template, args);

    private static string LocalTime(DateTimeOffset utc) => utc.ToLocalTime().ToString(Strings.Common_TimeFormat, CultureInfo.InvariantCulture);

    // SPEC 11 wire names, the keys of MessageCatalog
    private static string WireName(NtmStatusCode code) => code switch
    {
        NtmStatusCode.VpnStateUnknown => "VPN_STATE_UNKNOWN",
        NtmStatusCode.PolicyInvalid => "POLICY_INVALID",
        NtmStatusCode.NoApproval => "NO_APPROVAL",
        NtmStatusCode.RouteConflict => "ROUTE_CONFLICT",
        NtmStatusCode.EnforcementSuspected => "ENFORCEMENT_SUSPECTED",
        NtmStatusCode.ProxyUnavailable => "PROXY_UNAVAILABLE",
        NtmStatusCode.DnsFailure => "DNS_FAILURE",
        NtmStatusCode.RollbackIncomplete => "ROLLBACK_INCOMPLETE",
        _ => throw new ArgumentOutOfRangeException(nameof(code), code, null),
    };
}
