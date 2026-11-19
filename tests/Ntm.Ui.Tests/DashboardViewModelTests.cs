using System.Globalization;
using Ntm.Contracts.Dto;
using Ntm.Ui.Presentation;
using Ntm.Ui.Resources;
using Ntm.Ui.ViewModels;

namespace Ntm.Ui.Tests;

public sealed class DashboardViewModelTests
{
    private static readonly DateTimeOffset Generated = new(2026, 11, 19, 8, 41, 0, TimeSpan.Zero);

    private static string LocalTime(DateTimeOffset utc) =>
        utc.ToLocalTime().ToString("HH:mm", CultureInfo.InvariantCulture);

    private static string AtTime(string template) =>
        string.Format(CultureInfo.CurrentCulture, template, LocalTime(Generated));

    private static StatusDto Status(
        NtmStatusCode code = NtmStatusCode.Ok,
        IReadOnlyList<NtmStatusCode>? anomalies = null,
        HealthState x = HealthState.NotVerified,
        HealthState y = HealthState.NotVerified,
        ProxyState proxy = ProxyState.Unknown,
        DiagnosticsRunDto? last = null) =>
        new()
        {
            ServiceState = ServiceState.Monitoring,
            VpnState = VpnState.Connected,
            Mode = OperatingMode.DiagnosticsOnly,
            PolicyRevision = 1,
            Code = code,
            Anomalies = anomalies ?? [],
            ServiceXHealth = x,
            ServiceYHealth = y,
            Proxy = proxy,
            LastDiagnostics = last,
            GeneratedUtc = Generated,
        };

    private static ProbeResultDto Result(ProbeOutcome outcome) =>
        new() { ProbeId = "p", Kind = ProbeKind.Https, Outcome = outcome, Context = ProbeContext.Service };

    [Fact]
    public void Apply_InertStatus_ShowsNotVerifiedAndNoDiagnostics()
    {
        var vm = new DashboardViewModel();

        vm.Apply(Status());

        Assert.Equal("Non verificato", vm.ServiceXText);
        Assert.Equal("Non verificato", vm.ServiceYText);
        Assert.Equal("Non determinabile", vm.ProxyXText);
        Assert.Equal("Nessuna diagnostica eseguita", vm.LastDiagnosticsText);
        Assert.Empty(vm.ActiveMessages);
    }

    [Fact]
    public void Apply_HealthyStatus_ShowsReachableWithCheckTime()
    {
        var vm = new DashboardViewModel();

        vm.Apply(Status(x: HealthState.Reachable, y: HealthState.Reachable, proxy: ProxyState.Reachable));

        var expected = AtTime(Strings.Dashboard_ReachableAtFormat);
        Assert.Equal(expected, vm.ServiceXText);
        Assert.Equal(expected, vm.ServiceYText);
        Assert.Equal(expected, vm.ProxyXText);
        Assert.StartsWith("Raggiungibile alla verifica delle ", vm.ServiceXText, StringComparison.Ordinal);
    }

    [Fact]
    public void Apply_ServiceYUnreachable_ShowsUnreachableWithCheckTimeOnlyForY()
    {
        var vm = new DashboardViewModel();

        vm.Apply(Status(x: HealthState.Reachable, y: HealthState.Unreachable, proxy: ProxyState.Unreachable));

        Assert.StartsWith("Raggiungibile alla verifica delle ", vm.ServiceXText, StringComparison.Ordinal);
        Assert.Equal(
            AtTime(Strings.Dashboard_UnreachableAtFormat),
            vm.ServiceYText);
        Assert.StartsWith("Non raggiungibile alla verifica delle ", vm.ProxyXText, StringComparison.Ordinal);
    }

    [Fact]
    public void Apply_ReachableWithoutGeneratedTime_ShowsPlainLabel()
    {
        var vm = new DashboardViewModel();
        var status = Status(x: HealthState.Reachable) with { GeneratedUtc = null };

        vm.Apply(status);

        Assert.Equal("Raggiungibile", vm.ServiceXText);
    }

    [Theory]
    [InlineData(ProxyState.NotExpected, "Non previsto dalla policy")]
    [InlineData(ProxyState.NotConfigured, "Non configurato")]
    [InlineData(ProxyState.Unknown, "Non determinabile")]
    public void Apply_ProxyWithoutVerification_ShowsStateLabel(ProxyState proxy, string expected)
    {
        var vm = new DashboardViewModel();

        vm.Apply(Status(proxy: proxy));

        Assert.Equal(expected, vm.ProxyXText);
    }

    [Fact]
    public void Apply_Null_ShowsUnavailableEverywhere()
    {
        var vm = new DashboardViewModel();
        vm.Apply(Status(x: HealthState.Reachable, code: NtmStatusCode.PolicyInvalid));

        vm.Apply(null);

        Assert.Equal("Non disponibile", vm.ServiceXText);
        Assert.Equal("Non disponibile", vm.ServiceYText);
        Assert.Equal("Non disponibile", vm.ProxyXText);
        Assert.Equal("Non disponibile", vm.LastDiagnosticsText);
        Assert.Empty(vm.ActiveMessages);
    }

    [Fact]
    public void Constructor_BeforeFirstStatus_ShowsUnavailable()
    {
        var vm = new DashboardViewModel();

        Assert.Equal("Non disponibile", vm.ServiceXText);
        Assert.Equal("Non disponibile", vm.LastDiagnosticsText);
    }

    [Fact]
    public void Apply_LastDiagnostics_ShowsPassedAndNotPassedCountsWithCompletionTime()
    {
        var completed = new DateTimeOffset(2026, 11, 19, 8, 30, 0, TimeSpan.Zero);
        var run = new DiagnosticsRunDto
        {
            RunId = "r1",
            StartedUtc = completed.AddSeconds(-5),
            CompletedUtc = completed,
            Results =
            [
                Result(ProbeOutcome.Passed),
                Result(ProbeOutcome.Passed),
                Result(ProbeOutcome.Passed),
                Result(ProbeOutcome.Failed),
                Result(ProbeOutcome.TimedOut),
            ],
        };
        var vm = new DashboardViewModel();

        vm.Apply(Status(last: run));

        Assert.Equal($"3 superati, 2 non superati — {LocalTime(completed)}", vm.LastDiagnosticsText);
    }

    [Fact]
    public void Apply_RunStillInProgress_UsesStartTime()
    {
        var started = new DateTimeOffset(2026, 11, 19, 8, 39, 0, TimeSpan.Zero);
        var run = new DiagnosticsRunDto { RunId = "r1", StartedUtc = started };
        var vm = new DashboardViewModel();

        vm.Apply(Status(last: run));

        Assert.Equal($"0 superati, 0 non superati — {LocalTime(started)}", vm.LastDiagnosticsText);
    }

    [Fact]
    public void Apply_EveryStatusCode_BecomesAMessageViaCatalog()
    {
        var codes = Enum.GetValues<NtmStatusCode>().Where(c => c != NtmStatusCode.Ok).ToArray();
        var vm = new DashboardViewModel();

        vm.Apply(Status(code: codes[0], anomalies: codes.Skip(1).ToArray()));

        var expected = new[]
        {
            "VPN_STATE_UNKNOWN", "POLICY_INVALID", "NO_APPROVAL", "ROUTE_CONFLICT",
            "ENFORCEMENT_SUSPECTED", "PROXY_UNAVAILABLE", "DNS_FAILURE", "ROLLBACK_INCOMPLETE",
        };
        Assert.Equal(expected.Length, codes.Length);
        Assert.Equal(expected, vm.ActiveMessages.Select(m => m.Code));
        Assert.All(vm.ActiveMessages, m => Assert.Equal(MessageCatalog.For(m.Code), m));
    }

    [Fact]
    public void Apply_CodeAlsoListedInAnomalies_AppearsOnce()
    {
        var vm = new DashboardViewModel();

        vm.Apply(Status(
            code: NtmStatusCode.ProxyUnavailable,
            anomalies: [NtmStatusCode.ProxyUnavailable, NtmStatusCode.DnsFailure]));

        Assert.Equal(["PROXY_UNAVAILABLE", "DNS_FAILURE"], vm.ActiveMessages.Select(m => m.Code));
    }

    [Fact]
    public void Apply_OkCodeWithAnomalies_ListsOnlyAnomalies()
    {
        var vm = new DashboardViewModel();

        vm.Apply(Status(anomalies: [NtmStatusCode.DnsFailure]));

        var message = Assert.Single(vm.ActiveMessages);
        Assert.Equal("DNS_FAILURE", message.Code);
    }

    [Fact]
    public void Apply_NewStatus_RaisesPropertyChanged()
    {
        var vm = new DashboardViewModel();
        var changed = new List<string?>();
        vm.PropertyChanged += (_, e) => changed.Add(e.PropertyName);

        vm.Apply(Status(x: HealthState.Reachable, code: NtmStatusCode.NoApproval));

        Assert.Contains(nameof(DashboardViewModel.ServiceXText), changed);
        Assert.Contains(nameof(DashboardViewModel.ActiveMessages), changed);
    }

    [Fact]
    public void Texts_AllStates_NeverUseCertificationWording()
    {
        var vm = new DashboardViewModel();
        var forbidden = new[] { "protett", "sicur", "garantit", "certificat" };
        var texts = new List<string>();

        foreach (var health in Enum.GetValues<HealthState>())
        {
            foreach (var proxy in Enum.GetValues<ProxyState>())
            {
                vm.Apply(Status(x: health, y: health, proxy: proxy, anomalies: Enum.GetValues<NtmStatusCode>()));
                texts.AddRange([vm.ServiceXText, vm.ServiceYText, vm.ProxyXText, vm.LastDiagnosticsText]);
                texts.AddRange(vm.ActiveMessages.Select(m => m.Text));
            }
        }

        foreach (var text in texts)
        {
            foreach (var word in forbidden)
            {
                Assert.DoesNotContain(word, text, StringComparison.OrdinalIgnoreCase);
            }
        }
    }
}
