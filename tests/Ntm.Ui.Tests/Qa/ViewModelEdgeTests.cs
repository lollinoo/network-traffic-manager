using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Time.Testing;
using Ntm.Contracts;
using Ntm.Contracts.Dto;
using Ntm.Ui.Ipc;
using Ntm.Ui.Presentation;
using Ntm.Ui.Resources;
using Ntm.Ui.Tests.Fakes;
using Ntm.Ui.ViewModels;

namespace Ntm.Ui.Tests.Qa;

// Cycle-2 QA: view-model edge cases (SPEC 11, NFR-03/11) that the per-class tests do not cover.
public sealed class ViewModelEdgeTests : IDisposable
{
    private const string ForbiddenWordsPattern = "(?i)protett|sicur|garantit|certificat";

    private static readonly TimeSpan Wait = TimeSpan.FromSeconds(5);

    private readonly FakeServiceClient _client = new();
    private readonly FakeTimeProvider _time = new(TestData.Now);
    private readonly FakeReportSaveDialog _dialog = new();
    private readonly string _dir = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "ntm-qa-vm-" + Guid.NewGuid().ToString("N"))).FullName;
    private readonly List<MainViewModel> _created = [];

    public void Dispose()
    {
        foreach (MainViewModel viewModel in _created)
        {
            viewModel.OnWindowHidden();
        }

        foreach (string file in Directory.EnumerateFiles(_dir))
        {
            File.SetAttributes(file, FileAttributes.Normal);
        }

        Directory.Delete(_dir, recursive: true);
    }

    private MainViewModel CreateMain()
    {
        var viewModel = new MainViewModel(_client, new InlineUiDispatcher(), _time, _dialog, "1.2.3");
        _created.Add(viewModel);
        return viewModel;
    }

    private DiagnosticsViewModel CreateDiagnostics(StatusDto? status = null)
    {
        var viewModel = new DiagnosticsViewModel(_client, new InlineUiDispatcher(), _time);
        viewModel.Apply(status ?? TestData.Status());
        return viewModel;
    }

    private SupportViewModel CreateSupport() => new(_client, _dialog, _time, "1.2.3");

    private static async Task WaitUntilAsync(Func<bool> condition)
    {
        using var timeout = new CancellationTokenSource(Wait);
        while (!condition())
        {
            await Task.Delay(1, timeout.Token);
        }
    }

    private static Task SettleAsync() => Task.Delay(150, TestContext.Current.CancellationToken);

    // ---- service failures: the right Italian message for each client failure -----------------------------------

    [Theory]
    [InlineData(NtmClientFailure.NotInstalled, "CLIENT_NOT_INSTALLED", "installato")]
    [InlineData(NtmClientFailure.NotRunning, "CLIENT_NOT_RUNNING", "esecuzione")]
    [InlineData(NtmClientFailure.NotAuthentic, "CLIENT_NOT_AUTHENTIC", "autenticità")]
    [InlineData(NtmClientFailure.Timeout, "CLIENT_TIMEOUT", "in tempo")]
    [InlineData(NtmClientFailure.ProtocolMismatch, "CLIENT_PROTOCOL_MISMATCH", "compatibile")]
    public async Task Refresh_EachClientFailure_FooterShowsItsOwnItalianMessage(NtmClientFailure failure, string code, string keyword)
    {
        _client.StatusException = new NtmServiceException(failure, inner: new InvalidOperationException("SECRET-INNER-TEXT"));
        MainViewModel viewModel = CreateMain();

        await viewModel.RefreshCommand.ExecuteAsync(null);

        Assert.False(viewModel.IsConnected);
        Assert.Equal(code, viewModel.Message?.Code);
        Assert.Contains(keyword, viewModel.Message?.Text, StringComparison.Ordinal);
        Assert.DoesNotContain("SECRET", viewModel.Message?.Text, StringComparison.Ordinal);
        Assert.Matches("^(Errore|Attenzione): ", viewModel.Message?.Text);
        Assert.Equal(Strings.Common_Unavailable, viewModel.VpnText);
        Assert.Null(viewModel.LastUpdated);
    }

    [Fact]
    public async Task Refresh_FailureAfterSuccess_KeepsLastUpdatedButMarksHeaderUnavailable()
    {
        MainViewModel viewModel = CreateMain();
        await viewModel.RefreshCommand.ExecuteAsync(null);
        DateTimeOffset? lastGood = viewModel.LastUpdated;
        Assert.NotNull(lastGood);

        _time.Advance(TimeSpan.FromMinutes(5));
        _client.StatusException = new NtmServiceException(NtmClientFailure.Timeout);
        await viewModel.RefreshCommand.ExecuteAsync(null);

        Assert.Equal(lastGood, viewModel.LastUpdated);
        Assert.False(viewModel.IsConnected);
        Assert.Equal(Strings.Common_Unavailable, viewModel.ServiceText);
        Assert.False(viewModel.RunDiagnosticsCommand.CanExecute(null));
    }

    [Theory]
    [InlineData(0.001, "1")]
    [InlineData(1.0, "1")]
    [InlineData(1.001, "2")]
    [InlineData(59.5, "60")]
    [InlineData(3600.0, "3600")]
    public async Task RunCommand_RateLimitedFractionalRetryAfter_RoundsSecondsUp(double seconds, string expected)
    {
        DiagnosticsViewModel viewModel = CreateDiagnostics();
        _client.RunException = new NtmServiceException(NtmClientFailure.ServerError, IpcErrorCode.RateLimited, TimeSpan.FromSeconds(seconds));

        await viewModel.RunCommand.ExecuteAsync(null);

        Assert.Equal("RATE_LIMITED", viewModel.Error?.Code);
        Assert.Contains(" " + expected + " secondi", viewModel.Error?.Text, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(NtmClientFailure.NotInstalled)]
    [InlineData(NtmClientFailure.NotRunning)]
    [InlineData(NtmClientFailure.NotAuthentic)]
    [InlineData(NtmClientFailure.Timeout)]
    [InlineData(NtmClientFailure.ProtocolMismatch)]
    public async Task RunCommand_EachClientFailure_ShowsMappedErrorAndSurvivesForRerun(NtmClientFailure failure)
    {
        DiagnosticsViewModel viewModel = CreateDiagnostics();
        _client.RunException = new NtmServiceException(failure);

        await viewModel.RunCommand.ExecuteAsync(null);

        Assert.Equal(ServiceErrorMapper.Map(new NtmServiceException(failure)), viewModel.Error);
        Assert.False(viewModel.IsRunning);
        Assert.True(viewModel.RunCommand.CanExecute(null));
        Assert.Empty(viewModel.Results);
    }

    // ---- SPEC 11: every status code renders; Unknown VPN stays unknown; no protection claims -------------------

    [Fact]
    public async Task Refresh_EverySpec11CodeAsAnomaly_ShowsOneDistinctMessageEach()
    {
        NtmStatusCode[] codes = [.. Enum.GetValues<NtmStatusCode>().Where(c => c != NtmStatusCode.Ok)];
        _client.Status = TestData.Status() with { Code = NtmStatusCode.Ok, Anomalies = codes };
        MainViewModel viewModel = CreateMain();

        await viewModel.RefreshCommand.ExecuteAsync(null);

        IReadOnlyList<StatusMessage> messages = viewModel.Dashboard.ActiveMessages;
        Assert.Equal(codes.Length, messages.Count);
        Assert.Equal(codes.Length, messages.Select(m => m.Text).Distinct(StringComparer.Ordinal).Count());
        Assert.All(messages, m => Assert.False(string.IsNullOrWhiteSpace(m.Text)));
        Assert.All(messages, m => Assert.DoesNotMatch(ForbiddenWordsPattern, m.Text));
        Assert.All(messages, m => Assert.DoesNotContain("Condizione segnalata", m.Text, StringComparison.Ordinal));
    }

    [Fact]
    public async Task Refresh_VpnUnknown_HeaderShowsUndeterminableNeverConnectedOrDisconnected()
    {
        _client.Status = TestData.Status() with
        {
            VpnState = VpnState.Unknown,
            VpnConfidence = Confidence.High,
            Code = NtmStatusCode.VpnStateUnknown,
        };
        MainViewModel viewModel = CreateMain();

        await viewModel.RefreshCommand.ExecuteAsync(null);

        Assert.Equal(StateLabels.Label(VpnState.Unknown), viewModel.VpnText);
        Assert.NotEqual(StateLabels.Label(VpnState.Connected), viewModel.VpnText);
        Assert.NotEqual(StateLabels.Label(VpnState.Disconnected), viewModel.VpnText);
        Assert.DoesNotContain("connessa", viewModel.VpnText, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(StateLabels.Label(Confidence.High), viewModel.VpnText, StringComparison.Ordinal);
        StatusMessage unknown = Assert.Single(viewModel.Dashboard.ActiveMessages);
        Assert.Equal("VPN_STATE_UNKNOWN", unknown.Code);
        Assert.Equal(MessageSeverity.Warning, unknown.Severity);
    }

    [Fact]
    public async Task Refresh_VpnConnectedWithoutConfidence_AssumesLowConfidence()
    {
        _client.Status = TestData.StatusConnected() with { VpnConfidence = null };
        MainViewModel viewModel = CreateMain();

        await viewModel.RefreshCommand.ExecuteAsync(null);

        Assert.Equal(StateLabels.Vpn(VpnState.Connected, Confidence.Low), viewModel.VpnText);
    }

    [Fact]
    public async Task Refresh_EveryStateCombination_NeverClaimsProtectionOrCertification()
    {
        MainViewModel viewModel = CreateMain();
        foreach (ServiceState service in Enum.GetValues<ServiceState>())
        {
            foreach (VpnState vpn in Enum.GetValues<VpnState>())
            {
                foreach (Confidence confidence in Enum.GetValues<Confidence>())
                {
                    _client.Status = TestData.StatusHealthy() with { ServiceState = service, VpnState = vpn, VpnConfidence = confidence };

                    await viewModel.RefreshCommand.ExecuteAsync(null);

                    string[] texts =
                    [
                        viewModel.VpnText, viewModel.NetworkXText, viewModel.ServiceText, viewModel.PolicyText, viewModel.TrayToolTip,
                        viewModel.Dashboard.ServiceXText, viewModel.Dashboard.ServiceYText, viewModel.Dashboard.ProxyXText,
                        viewModel.Dashboard.LastDiagnosticsText, viewModel.Browser.EdgePolicyText, viewModel.Browser.ProxyText,
                    ];
                    Assert.All(texts, text => Assert.False(string.IsNullOrWhiteSpace(text)));
                    Assert.All(texts, text => Assert.DoesNotMatch(ForbiddenWordsPattern, text));
                }
            }
        }
    }

    [Fact]
    public async Task Refresh_ServerErrorCodes_NeverClaimProtectionOrCertification()
    {
        MainViewModel viewModel = CreateMain();
        foreach (IpcErrorCode error in Enum.GetValues<IpcErrorCode>())
        {
            _client.StatusException = new NtmServiceException(NtmClientFailure.ServerError, error, TimeSpan.FromSeconds(3));

            await viewModel.RefreshCommand.ExecuteAsync(null);

            Assert.NotNull(viewModel.Message);
            Assert.False(string.IsNullOrWhiteSpace(viewModel.Message.Text));
            Assert.DoesNotMatch(ForbiddenWordsPattern, viewModel.Message.Text);
        }
    }

    // ---- refresh scheduling: never overlaps, stops when hidden --------------------------------------------------

    [Fact]
    public async Task OnWindowShown_CalledTwice_KeepsASingleSchedule()
    {
        MainViewModel viewModel = CreateMain();
        viewModel.OnWindowShown();
        await WaitUntilAsync(() => _client.GetStatusCalls == 1);
        viewModel.OnWindowShown();
        await WaitUntilAsync(() => _client.GetStatusCalls == 2);
        await SettleAsync();

        _time.Advance(MainViewModel.RefreshInterval);
        await WaitUntilAsync(() => _client.GetStatusCalls == 3);
        await SettleAsync();

        Assert.Equal(3, _client.GetStatusCalls);
    }

    [Fact]
    public async Task OnWindowShown_SlowRefreshAcrossManyTicks_NeverOverlapsAndDoesNotBurstAfterwards()
    {
        var gate = new TaskCompletionSource();
        _client.StatusGate = gate;
        MainViewModel viewModel = CreateMain();
        viewModel.OnWindowShown();
        await WaitUntilAsync(() => _client.GetStatusCalls == 1);
        await SettleAsync();

        for (int i = 0; i < 3; i++)
        {
            _time.Advance(MainViewModel.RefreshInterval);
            await SettleAsync();
        }

        Assert.Equal(1, _client.GetStatusCalls);

        gate.SetResult();
        await WaitUntilAsync(() => viewModel.IsConnected);
        await SettleAsync();

        Assert.Equal(1, _client.GetStatusCalls);

        _time.Advance(MainViewModel.RefreshInterval);
        await WaitUntilAsync(() => _client.GetStatusCalls == 2);
    }

    [Fact]
    public async Task OnWindowShown_HiddenAndShownWhileRefreshInFlight_IgnoresTheImmediateRefresh()
    {
        var gate = new TaskCompletionSource();
        _client.StatusGate = gate;
        MainViewModel viewModel = CreateMain();
        viewModel.OnWindowShown();
        await WaitUntilAsync(() => _client.GetStatusCalls == 1);

        viewModel.OnWindowHidden();
        viewModel.OnWindowShown();
        await SettleAsync();

        Assert.Equal(1, _client.GetStatusCalls);
        gate.SetResult();
    }

    [Fact]
    public async Task OnWindowHidden_RefreshInFlight_ResultStillAppliedAndNoFurtherCalls()
    {
        var gate = new TaskCompletionSource();
        _client.StatusGate = gate;
        MainViewModel viewModel = CreateMain();
        viewModel.OnWindowShown();
        await WaitUntilAsync(() => _client.GetStatusCalls == 1);

        viewModel.OnWindowHidden();
        gate.SetResult();
        await WaitUntilAsync(() => viewModel.IsConnected);
        _time.Advance(TimeSpan.FromMinutes(30));
        await SettleAsync();

        Assert.Equal(1, _client.GetStatusCalls);
    }

    [Fact]
    public async Task OnWindowHidden_CalledTwiceOrBeforeShown_IsHarmless()
    {
        MainViewModel viewModel = CreateMain();

        viewModel.OnWindowHidden();
        viewModel.OnWindowShown();
        await WaitUntilAsync(() => _client.GetStatusCalls == 1);
        viewModel.OnWindowHidden();
        viewModel.OnWindowHidden();
        _time.Advance(TimeSpan.FromMinutes(5));
        await SettleAsync();

        Assert.Equal(1, _client.GetStatusCalls);
    }

    // ---- diagnostics: exactly the probe ids of the last status -----------------------------------------------------

    [Fact]
    public async Task RunCommand_HostileProbeIds_AreSentVerbatimAndUnchanged()
    {
        string[] ids = [" padded ", "DNS-X", "dns-x", "sonde-è日本", "a;b|c", string.Empty + "ID{0}", "dns-x"];
        IReadOnlyList<ApprovedProbeDto> probes = [.. ids.Select(id => new ApprovedProbeDto { Id = id, Kind = ProbeKind.Dns })];
        DiagnosticsViewModel viewModel = CreateDiagnostics(TestData.Status() with { Policy = TestData.Policy(probes: probes) });
        _client.RunException = new NtmServiceException(NtmClientFailure.Timeout);

        await viewModel.RunCommand.ExecuteAsync(null);

        IReadOnlyList<string>? sent = Assert.Single(_client.RunProbeIds);
        Assert.Equal(ids, sent);
    }

    [Fact]
    public async Task RunCommand_AfterSecondStatusWithFewerProbes_SendsOnlyTheNewList()
    {
        DiagnosticsViewModel viewModel = CreateDiagnostics();
        viewModel.Apply(TestData.Status() with
        {
            Policy = TestData.Policy(probes: [new ApprovedProbeDto { Id = "only-one", Kind = ProbeKind.Tcp }]),
        });
        _client.RunException = new NtmServiceException(NtmClientFailure.Timeout);

        await viewModel.RunCommand.ExecuteAsync(null);

        Assert.Equal(["only-one"], Assert.Single(_client.RunProbeIds));
    }

    [Fact]
    public async Task RunCommand_ProbesChangeWhileRunning_RequestKeepsTheIdsFromWhenItStarted()
    {
        var gate = new TaskCompletionSource();
        _client.RunGate = gate;
        _client.RunException = new NtmServiceException(NtmClientFailure.Timeout);
        DiagnosticsViewModel viewModel = CreateDiagnostics();

        Task run = viewModel.RunCommand.ExecuteAsync(null);
        await WaitUntilAsync(() => _client.RunApprovedDiagnosticsCalls == 1);
        viewModel.Apply(null);
        gate.SetResult();
        await run;

        Assert.Equal(["dns-x", "tcp-x", "https-x"], Assert.Single(_client.RunProbeIds));
        Assert.Empty(viewModel.ApprovedProbes);
        Assert.False(viewModel.RunCommand.CanExecute(null));
    }

    [Fact]
    public async Task RunCommand_ServiceGoneAfterStatus_CannotRunAndSendsNothing()
    {
        MainViewModel viewModel = CreateMain();
        await viewModel.RefreshCommand.ExecuteAsync(null);
        Assert.True(viewModel.RunDiagnosticsCommand.CanExecute(null));

        _client.StatusException = new NtmServiceException(NtmClientFailure.NotRunning);
        await viewModel.RefreshCommand.ExecuteAsync(null);

        Assert.False(viewModel.RunDiagnosticsCommand.CanExecute(null));
        Assert.Equal(0, _client.RunApprovedDiagnosticsCalls);
    }

    [Fact]
    public async Task RunCommand_ResultsWithMissingDurationCodeAndSkippedOutcome_RenderBlankCellsNotExceptions()
    {
        DiagnosticsViewModel viewModel = CreateDiagnostics();
        DiagnosticsRunDto run = TestData.Run() with
        {
            Results =
            [
                TestData.ProbeResult("dns-x", ProbeKind.Dns, ProbeOutcome.Skipped, durationMs: null),
                TestData.ProbeResult("tcp-x", ProbeKind.Tcp, ProbeOutcome.TimedOut, code: "{0}{1}", durationMs: 0),
            ],
        };
        _client.StatusResponder = _ => TestData.Status() with { LastDiagnostics = run };
        Task execution = viewModel.RunCommand.ExecuteAsync(null);
        await WaitUntilAsync(() => _client.RunApprovedDiagnosticsCalls == 1);
        await Task.Delay(20, TestContext.Current.CancellationToken);
        _time.Advance(DiagnosticsViewModel.PollInterval);

        await execution.WaitAsync(Wait, TestContext.Current.CancellationToken);

        Assert.Null(viewModel.Error);
        Assert.Equal(2, viewModel.Results.Count);
        Assert.Equal(string.Empty, viewModel.Results[0].DurationText);
        Assert.Equal(string.Empty, viewModel.Results[0].CodeMessage);
        Assert.Equal(StateLabels.Label(ProbeOutcome.Skipped), viewModel.Results[0].OutcomeLabel);
        Assert.Contains("0 ms", viewModel.Results[1].DurationText, StringComparison.Ordinal);
        Assert.Contains("{0}{1}", viewModel.Results[1].CodeMessage, StringComparison.Ordinal);
    }

    [Fact]
    public async Task LoadMoreEventsCommand_ThreePages_ChainsCursorsWithoutDuplicates()
    {
        IReadOnlyList<EventsPageDto> pages = TestData.EventsPages(120, DiagnosticsViewModel.EventsPageSize);
        _client.EventsResponder = (cursor, _) => cursor is null ? pages[0] : pages.First(p => p.Items[0].Sequence == cursor - 1);
        DiagnosticsViewModel viewModel = CreateDiagnostics();

        await viewModel.LoadCommand.ExecuteAsync(null);
        for (int guard = 0; guard < 10 && viewModel.LoadMoreEventsCommand.CanExecute(null); guard++)
        {
            await viewModel.LoadMoreEventsCommand.ExecuteAsync(null);
        }

        Assert.Equal(120, viewModel.RecentEvents.Count);
        Assert.Equal(120, viewModel.RecentEvents.Select(e => e.EventId + "/" + e.Summary).Distinct(StringComparer.Ordinal).Count());
        Assert.False(viewModel.HasMoreEvents);
        Assert.Equal(3, _client.EventRequests.Count);
        Assert.All(_client.EventRequests, request => Assert.Equal(DiagnosticsViewModel.EventsPageSize, request.PageSize));
    }

    // ---- export: UTF-8 through the save dialog abstraction, cancel and I/O errors -----------------------------------

    [Fact]
    public async Task Export_NonAsciiReport_WritesStrictUtf8WithoutBomThatRoundTrips()
    {
        const string text = "Evento è ù 日本語 \U0001F600 \"quote\" \\ \n riga";
        _client.Report = TestData.Report() with
        {
            RecentEvents = [TestData.Event(1) with { Message = text }],
        };
        string path = Path.Combine(_dir, "report.json");
        _dialog.PathToReturn = path;

        await CreateSupport().ExportCommand.ExecuteAsync(null);

        byte[] bytes = await File.ReadAllBytesAsync(path, TestContext.Current.CancellationToken);
        Assert.False(bytes.AsSpan().StartsWith(Encoding.UTF8.GetPreamble()));
        string decoded = new UTF8Encoding(false, throwOnInvalidBytes: true).GetString(bytes);
        using JsonDocument document = JsonDocument.Parse(decoded);
        Assert.Contains(text, StringValues(document.RootElement), StringComparer.Ordinal);
        Assert.Empty(Directory.EnumerateFiles(_dir, "*.tmp"));
    }

    [Fact]
    public async Task Export_ExistingLargerFile_IsReplacedCompletelyWithoutLeftovers()
    {
        string path = Path.Combine(_dir, "report.json");
        await File.WriteAllTextAsync(path, new string('x', 200_000), TestContext.Current.CancellationToken);
        _dialog.PathToReturn = path;

        await CreateSupport().ExportCommand.ExecuteAsync(null);

        byte[] expected = IpcJson.SerializeReport(_client.Report);
        Assert.Equal(expected, await File.ReadAllBytesAsync(path, TestContext.Current.CancellationToken));
        Assert.Empty(Directory.EnumerateFiles(_dir, "*.tmp"));
    }

    [Fact]
    public async Task Export_TargetIsAnExistingDirectory_ShowsExportFailedWithoutPathOrLeftovers()
    {
        string target = Directory.CreateDirectory(Path.Combine(_dir, "target.json")).FullName;
        _dialog.PathToReturn = target;
        SupportViewModel viewModel = CreateSupport();

        await viewModel.ExportCommand.ExecuteAsync(null);

        Assert.Equal("EXPORT_FAILED", viewModel.ExportResult?.Code);
        Assert.Equal(MessageSeverity.Error, viewModel.ExportResult?.Severity);
        Assert.DoesNotContain(_dir, viewModel.ExportResult?.Text, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(Directory.EnumerateFiles(_dir, "*.tmp"));
        Assert.True(Directory.Exists(target));
    }

    [Fact]
    public async Task Export_TargetLockedByAnotherProcess_ShowsExportFailedAndKeepsOriginal()
    {
        string path = Path.Combine(_dir, "locked.json");
        await File.WriteAllTextAsync(path, "original", TestContext.Current.CancellationToken);
        _dialog.PathToReturn = path;
        SupportViewModel viewModel = CreateSupport();

        using (new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.None))
        {
            await viewModel.ExportCommand.ExecuteAsync(null);
        }

        Assert.Equal("EXPORT_FAILED", viewModel.ExportResult?.Code);
        Assert.DoesNotContain(path, viewModel.ExportResult?.Text, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("original", await File.ReadAllTextAsync(path, TestContext.Current.CancellationToken));
        Assert.Empty(Directory.EnumerateFiles(_dir, "*.tmp"));
    }

    [Fact]
    public async Task Export_TargetReadOnly_ShowsExportFailedAndKeepsOriginal()
    {
        string path = Path.Combine(_dir, "readonly.json");
        await File.WriteAllTextAsync(path, "original", TestContext.Current.CancellationToken);
        File.SetAttributes(path, FileAttributes.ReadOnly);
        _dialog.PathToReturn = path;
        SupportViewModel viewModel = CreateSupport();

        await viewModel.ExportCommand.ExecuteAsync(null);

        Assert.Equal("EXPORT_FAILED", viewModel.ExportResult?.Code);
        Assert.Equal("original", await File.ReadAllTextAsync(path, TestContext.Current.CancellationToken));
        Assert.Empty(Directory.EnumerateFiles(_dir, "*.tmp"));
    }

    [Fact]
    public async Task Export_PathWithInvalidCharacters_ShowsExportFailedNotACrash()
    {
        _dialog.PathToReturn = Path.Combine(_dir, "bad|name?.json");
        SupportViewModel viewModel = CreateSupport();

        await viewModel.ExportCommand.ExecuteAsync(null);

        Assert.NotNull(viewModel.ExportResult);
        Assert.NotEqual("EXPORT_DONE", viewModel.ExportResult.Code);
        Assert.Equal(MessageSeverity.Error, viewModel.ExportResult.Severity);
        Assert.DoesNotContain("bad|name", viewModel.ExportResult.Text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Export_BlankPathFromDialog_ShowsGenericErrorAndCreatesNothing()
    {
        _dialog.PathToReturn = "   ";
        SupportViewModel viewModel = CreateSupport();

        await viewModel.ExportCommand.ExecuteAsync(null);

        Assert.Equal(MessageSeverity.Error, viewModel.ExportResult?.Severity);
        Assert.NotEqual("EXPORT_DONE", viewModel.ExportResult?.Code);
        Assert.Empty(Directory.EnumerateFileSystemEntries(_dir));
    }

    [Theory]
    [InlineData(NtmClientFailure.NotInstalled)]
    [InlineData(NtmClientFailure.NotRunning)]
    [InlineData(NtmClientFailure.NotAuthentic)]
    [InlineData(NtmClientFailure.Timeout)]
    [InlineData(NtmClientFailure.ProtocolMismatch)]
    public async Task Export_EachClientFailure_ShowsMappedMessageAndWritesNothing(NtmClientFailure failure)
    {
        _client.ExportException = new NtmServiceException(failure);
        _dialog.PathToReturn = Path.Combine(_dir, "report.json");
        SupportViewModel viewModel = CreateSupport();

        await viewModel.ExportCommand.ExecuteAsync(null);

        Assert.Equal(ServiceErrorMapper.Map(new NtmServiceException(failure)), viewModel.ExportResult);
        Assert.Empty(Directory.EnumerateFileSystemEntries(_dir));
    }

    [Fact]
    public async Task Export_CancelledDialogAfterEarlierSuccess_DoesNotCallServiceOrChangeFiles()
    {
        string path = Path.Combine(_dir, "report.json");
        _dialog.PathToReturn = path;
        SupportViewModel viewModel = CreateSupport();
        await viewModel.ExportCommand.ExecuteAsync(null);
        byte[] before = await File.ReadAllBytesAsync(path, TestContext.Current.CancellationToken);
        Assert.Equal(1, _client.ExportDiagnosticReportCalls);

        _dialog.PathToReturn = null;
        await viewModel.ExportCommand.ExecuteAsync(null);

        Assert.Equal(1, _client.ExportDiagnosticReportCalls);
        Assert.Equal(2, _dialog.PickCount);
        Assert.Equal(before, await File.ReadAllBytesAsync(path, TestContext.Current.CancellationToken));
        Assert.Single(Directory.EnumerateFileSystemEntries(_dir));
    }

    [Fact]
    public async Task Export_ServiceReportsEmptyCollections_StillWritesValidJson()
    {
        _client.Report = TestData.Report() with { RecentEvents = [] };
        string path = Path.Combine(_dir, "empty.json");
        _dialog.PathToReturn = path;

        await CreateSupport().ExportCommand.ExecuteAsync(null);

        using JsonDocument document = JsonDocument.Parse(await File.ReadAllBytesAsync(path, TestContext.Current.CancellationToken));
        Assert.Equal(JsonValueKind.Object, document.RootElement.ValueKind);
    }

    // ---- constructors --------------------------------------------------------------------------------------------

    [Fact]
    public void Constructor_NullDependencies_ThrowArgumentNull()
    {
        var ui = new InlineUiDispatcher();
        Assert.Throws<ArgumentNullException>(() => new MainViewModel(null!, ui, _time, _dialog, "v"));
        Assert.Throws<ArgumentNullException>(() => new MainViewModel(_client, null!, _time, _dialog, "v"));
        Assert.Throws<ArgumentNullException>(() => new MainViewModel(_client, ui, null!, _dialog, "v"));
        Assert.Throws<ArgumentNullException>(() => new MainViewModel(_client, ui, _time, null!, "v"));
        Assert.Throws<ArgumentNullException>(() => new MainViewModel(_client, ui, _time, _dialog, null!));
        Assert.Throws<ArgumentNullException>(() => new DiagnosticsViewModel(null!, ui, _time));
        Assert.Throws<ArgumentNullException>(() => new DiagnosticsViewModel(_client, null!, _time));
        Assert.Throws<ArgumentNullException>(() => new DiagnosticsViewModel(_client, ui, null!));
        Assert.Throws<ArgumentNullException>(() => new InterfacesViewModel(null!, ui));
        Assert.Throws<ArgumentNullException>(() => new InterfacesViewModel(_client, null!));
    }

    private static IEnumerable<string> StringValues(JsonElement element)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.String:
                yield return element.GetString()!;
                break;
            case JsonValueKind.Array:
                foreach (JsonElement item in element.EnumerateArray())
                {
                    foreach (string value in StringValues(item))
                    {
                        yield return value;
                    }
                }

                break;
            case JsonValueKind.Object:
                foreach (JsonProperty property in element.EnumerateObject())
                {
                    foreach (string value in StringValues(property.Value))
                    {
                        yield return value;
                    }
                }

                break;
            default:
                break;
        }
    }
}
