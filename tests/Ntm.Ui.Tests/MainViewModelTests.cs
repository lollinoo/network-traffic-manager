using Microsoft.Extensions.Time.Testing;
using Ntm.Contracts.Dto;
using Ntm.Ui.Infrastructure;
using Ntm.Ui.Ipc;
using Ntm.Ui.Presentation;
using Ntm.Ui.Resources;
using Ntm.Ui.Tests.Fakes;
using Ntm.Ui.ViewModels;

namespace Ntm.Ui.Tests;

public sealed class MainViewModelTests : IDisposable
{
    private static readonly TimeSpan Wait = TimeSpan.FromSeconds(5);

    private readonly FakeServiceClient _client = new();
    private readonly FakeTimeProvider _time = new(TestData.Now);
    private readonly FakeReportSaveDialog _dialog = new();
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "ntm-main-vm-" + Guid.NewGuid().ToString("N"));
    private readonly List<MainViewModel> _created = [];

    public MainViewModelTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        foreach (var viewModel in _created)
        {
            viewModel.OnWindowHidden();
        }

        Directory.Delete(_dir, recursive: true);
    }

    private MainViewModel Create(IUiDispatcher? ui = null)
    {
        var viewModel = new MainViewModel(_client, ui ?? new InlineUiDispatcher(), _time, _dialog, "1.2.3");
        _created.Add(viewModel);
        return viewModel;
    }

    // keeps every posted action until Drain, like a WPF dispatcher whose queue has not been pumped yet
    private sealed class QueuedUiDispatcher : IUiDispatcher
    {
        private readonly Lock _sync = new();
        private readonly Queue<Action> _queue = new();

        public int Pending
        {
            get
            {
                lock (_sync)
                {
                    return _queue.Count;
                }
            }
        }

        public void Post(Action action)
        {
            ArgumentNullException.ThrowIfNull(action);
            lock (_sync)
            {
                _queue.Enqueue(action);
            }
        }

        public void Drain()
        {
            while (true)
            {
                Action action;
                lock (_sync)
                {
                    if (!_queue.TryDequeue(out action!))
                    {
                        return;
                    }
                }

                action();
            }
        }
    }

    private static async Task WaitUntilAsync(Func<bool> condition)
    {
        using var timeout = new CancellationTokenSource(Wait);
        while (!condition())
        {
            await Task.Delay(1, timeout.Token);
        }
    }

    // lets the scheduler loop drain whatever it would still run after a time advance
    private static Task SettleAsync() => Task.Delay(150, TestContext.Current.CancellationToken);

    // RefreshScheduler skips a tick that finds the previous refresh still finishing, so a fixed number of advances can lose
    // one under load: offer a virtual interval again until the next refresh starts (event-driven, no fixed real-time delay)
    private async Task AdvanceUntilStatusCallsAsync(int calls)
    {
        using var timeout = new CancellationTokenSource(Wait);
        while (_client.GetStatusCalls < calls)
        {
            _time.Advance(MainViewModel.RefreshInterval);
            await Task.Delay(1, timeout.Token);
        }
    }

    // ---- window shown / hidden ----------------------------------------------------------------------------------

    [Fact]
    public async Task OnWindowShown_Always_RefreshesHeaderAndEveryScreen()
    {
        _client.Status = TestData.StatusConnected();
        var viewModel = Create();

        viewModel.OnWindowShown();
        await WaitUntilAsync(() => viewModel.IsConnected);

        Assert.Equal(1, _client.GetStatusCalls);
        Assert.Equal(StateLabels.Vpn(VpnState.Connected, Confidence.High), viewModel.VpnText);
        Assert.Equal(StateLabels.Label(_client.Status.CorporateNetwork), viewModel.NetworkXText);
        Assert.Equal(StateLabels.Label(ServiceState.Monitoring), viewModel.ServiceText);
        Assert.Contains(StateLabels.Label(OperatingMode.DiagnosticsOnly), viewModel.PolicyText, StringComparison.Ordinal);
        Assert.Contains("1", viewModel.PolicyText, StringComparison.Ordinal);
        Assert.Equal(TestData.Now, viewModel.LastUpdated);
        Assert.Null(viewModel.Message);
        Assert.NotEmpty(viewModel.Diagnostics.ApprovedProbes);
        Assert.Equal(TestData.AgentVersion, viewModel.Support.ServiceVersionText);
        Assert.NotEqual(Strings.Common_Unavailable, viewModel.Dashboard.ServiceXText);
        Assert.Equal("1.2.3", viewModel.Support.UiVersion);
    }

    [Fact]
    public async Task OnWindowShown_VpnConnected_HeaderNeverUsesCertificationWording()
    {
        _client.Status = TestData.StatusConnected();
        var viewModel = Create();

        viewModel.OnWindowShown();
        await WaitUntilAsync(() => viewModel.IsConnected);

        string[] texts = [viewModel.VpnText, viewModel.NetworkXText, viewModel.ServiceText, viewModel.PolicyText, viewModel.TrayToolTip];
        Assert.All(texts, text => Assert.DoesNotMatch("(?i)protett|sicur|garantit|certific", text));
    }

    [Fact]
    public async Task OnWindowShown_PolicyMissing_ShowsAssente()
    {
        _client.Status = TestData.StatusPolicyMissing();
        var viewModel = Create();

        viewModel.OnWindowShown();
        await WaitUntilAsync(() => viewModel.IsConnected);

        Assert.Equal(Strings.Header_PolicyMissing, viewModel.PolicyText);
    }

    [Fact]
    public void Constructor_BeforeFirstRefresh_HeaderShowsLoadingAndIsNotConnected()
    {
        var viewModel = Create();

        Assert.Equal(Strings.Main_Loading, viewModel.VpnText);
        Assert.False(viewModel.IsConnected);
        Assert.Null(viewModel.LastUpdated);
        Assert.Equal(0, _client.GetStatusCalls);
    }

    [Fact]
    public async Task OnWindowShown_ThirtySecondsPass_RefreshesAgainEveryThirtySeconds()
    {
        var viewModel = Create();
        viewModel.OnWindowShown();
        await WaitUntilAsync(() => _client.GetStatusCalls == 1);

        // the first interval is not due yet: no timer has fired, so nothing can have started a refresh
        _time.Advance(MainViewModel.RefreshInterval - TimeSpan.FromSeconds(1));
        Assert.Equal(1, _client.GetStatusCalls);

        // the immediate refresh finished inline, so this tick cannot be skipped
        _time.Advance(TimeSpan.FromSeconds(1));
        await WaitUntilAsync(() => _client.GetStatusCalls == 2);

        await AdvanceUntilStatusCallsAsync(3);
    }

    [Fact]
    public async Task OnWindowHidden_LongTimePasses_MakesNoServiceCalls()
    {
        var viewModel = Create();
        viewModel.OnWindowShown();
        await WaitUntilAsync(() => _client.GetStatusCalls == 1);
        await SettleAsync();

        viewModel.OnWindowHidden();
        _time.Advance(TimeSpan.FromMinutes(10));
        await SettleAsync();

        Assert.Equal(1, _client.GetStatusCalls);
        Assert.Equal(["GetStatus"], _client.Calls);
    }

    [Fact]
    public async Task OnWindowShown_AfterHidden_RefreshesImmediatelyAgain()
    {
        var viewModel = Create();
        viewModel.OnWindowShown();
        await WaitUntilAsync(() => _client.GetStatusCalls == 1);
        viewModel.OnWindowHidden();

        viewModel.OnWindowShown();
        await WaitUntilAsync(() => _client.GetStatusCalls == 2);
    }

    // ---- RefreshCommand ----------------------------------------------------------------------------------------

    [Fact]
    public async Task RefreshCommand_SlowStatusInFlight_DoesNotStartAnOverlappingCall()
    {
        var gate = new TaskCompletionSource();
        _client.StatusGate = gate;
        var viewModel = Create();

        var first = viewModel.RefreshCommand.ExecuteAsync(null);
        await WaitUntilAsync(() => _client.GetStatusCalls == 1);
        await viewModel.RefreshCommand.ExecuteAsync(null);
        Assert.Equal(1, _client.GetStatusCalls);

        gate.SetResult();
        await first;
        await viewModel.RefreshCommand.ExecuteAsync(null);

        Assert.Equal(2, _client.GetStatusCalls);
    }

    [Theory]
    [InlineData(NtmClientFailure.NotRunning, "CLIENT_NOT_RUNNING")]
    [InlineData(NtmClientFailure.NotInstalled, "CLIENT_NOT_INSTALLED")]
    [InlineData(NtmClientFailure.NotAuthentic, "CLIENT_NOT_AUTHENTIC")]
    [InlineData(NtmClientFailure.ProtocolMismatch, "CLIENT_PROTOCOL_MISMATCH")]
    public async Task RefreshCommand_ServiceDown_ShowsNonDisponibileWithMappedMessage(NtmClientFailure failure, string code)
    {
        var viewModel = Create();
        await viewModel.RefreshCommand.ExecuteAsync(null);
        Assert.True(viewModel.IsConnected);

        _client.StatusException = new NtmServiceException(failure);
        await viewModel.RefreshCommand.ExecuteAsync(null);

        Assert.False(viewModel.IsConnected);
        Assert.Equal(Strings.Common_Unavailable, viewModel.VpnText);
        Assert.Equal(Strings.Common_Unavailable, viewModel.NetworkXText);
        Assert.Equal(Strings.Common_Unavailable, viewModel.ServiceText);
        Assert.Equal(Strings.Common_Unavailable, viewModel.PolicyText);
        Assert.Equal(code, viewModel.Message?.Code);
        Assert.Equal(ServiceErrorMapper.Map(new NtmServiceException(failure)).Text, viewModel.Message?.Text);
        Assert.Contains(Strings.Common_Unavailable, viewModel.TrayToolTip, StringComparison.Ordinal);
    }

    [Fact]
    public async Task RefreshCommand_ServiceDown_ClearsEveryScreen()
    {
        var viewModel = Create();
        await viewModel.RefreshCommand.ExecuteAsync(null);
        Assert.NotEmpty(viewModel.Diagnostics.ApprovedProbes);

        _client.StatusException = new NtmServiceException(NtmClientFailure.NotRunning);
        await viewModel.RefreshCommand.ExecuteAsync(null);

        Assert.Empty(viewModel.Diagnostics.ApprovedProbes);
        Assert.Equal(Strings.Common_Unavailable, viewModel.Dashboard.ServiceXText);
        Assert.NotEqual(TestData.AgentVersion, viewModel.Support.ServiceVersionText);
    }

    [Fact]
    public async Task RefreshCommand_UnexpectedException_ShowsNonDisponibileAndDoesNotThrow()
    {
        _client.StatusException = new InvalidOperationException("boom");
        var viewModel = Create();

        await viewModel.RefreshCommand.ExecuteAsync(null);

        Assert.False(viewModel.IsConnected);
        Assert.Equal(Strings.Common_Unavailable, viewModel.ServiceText);
        Assert.NotNull(viewModel.Message);
        Assert.DoesNotContain("boom", viewModel.Message.Text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task RefreshCommand_ServiceBackAfterFailure_RestoresHeaderAndClearsMessage()
    {
        _client.StatusException = new NtmServiceException(NtmClientFailure.NotRunning);
        var viewModel = Create();
        await viewModel.RefreshCommand.ExecuteAsync(null);

        _client.StatusException = null;
        await viewModel.RefreshCommand.ExecuteAsync(null);

        Assert.True(viewModel.IsConnected);
        Assert.Null(viewModel.Message);
        Assert.Equal(StateLabels.Label(ServiceState.Monitoring), viewModel.ServiceText);
    }

    [Fact]
    public async Task RefreshCommand_Success_TrayToolTipNamesTheServiceState()
    {
        _client.Status = TestData.Status() with { ServiceState = ServiceState.Healthy };
        var viewModel = Create();

        await viewModel.RefreshCommand.ExecuteAsync(null);

        Assert.Equal("Network Traffic Manager - " + StateLabels.Label(ServiceState.Healthy), viewModel.TrayToolTip);
    }

    // ---- tabs --------------------------------------------------------------------------------------------------

    [Fact]
    public async Task SelectedTab_InterfacesSelectedTwice_LoadsTheSnapshotOnce()
    {
        var viewModel = Create();

        viewModel.SelectedTab = MainTab.Interfaces;
        await WaitUntilAsync(() => viewModel.Interfaces.Items.Count > 0);
        viewModel.SelectedTab = MainTab.Dashboard;
        viewModel.SelectedTab = MainTab.Interfaces;
        await SettleAsync();

        Assert.Equal(1, _client.GetSnapshotSummaryCalls);
        Assert.Equal(0, _client.GetStatusCalls);
    }

    [Fact]
    public async Task SelectedTab_DiagnosticsSelectedTwice_LoadsSnapshotDiffAndEventsOnce()
    {
        var viewModel = Create();

        viewModel.SelectedTab = MainTab.Diagnostics;
        await WaitUntilAsync(() => viewModel.Diagnostics.RecentEvents.Count > 0);
        viewModel.SelectedTab = MainTab.Policy;
        viewModel.SelectedTab = MainTab.Diagnostics;
        await SettleAsync();

        Assert.Equal(1, _client.GetSnapshotSummaryCalls);
        Assert.Equal(1, _client.GetRecentEventsCalls);
    }

    [Theory]
    [InlineData(MainTab.Dashboard)]
    [InlineData(MainTab.Policy)]
    [InlineData(MainTab.Browser)]
    [InlineData(MainTab.Support)]
    public async Task SelectedTab_TabsThatNeedNoLoad_MakeNoServiceCall(MainTab tab)
    {
        var viewModel = Create();

        viewModel.SelectedTab = MainTab.Interfaces;
        await WaitUntilAsync(() => _client.GetSnapshotSummaryCalls == 1);
        var before = _client.Calls.Count;
        viewModel.SelectedTab = tab;
        await SettleAsync();

        Assert.Equal(before, _client.Calls.Count);
    }

    // a first load that fails (the service is not up yet) must not stay failed until the UI restarts

    [Fact]
    public async Task SelectedTab_InterfacesFirstLoadFails_NextActivationRetries()
    {
        _client.SnapshotException = new NtmServiceException(NtmClientFailure.NotRunning);
        var viewModel = Create();
        viewModel.SelectedTab = MainTab.Interfaces;
        await WaitUntilAsync(() => viewModel.Interfaces.Error is not null);
        Assert.Empty(viewModel.Interfaces.Items);

        _client.SnapshotException = null;
        viewModel.SelectedTab = MainTab.Dashboard;
        viewModel.SelectedTab = MainTab.Interfaces;
        await WaitUntilAsync(() => viewModel.Interfaces.Items.Count > 0);

        Assert.Equal(2, _client.GetSnapshotSummaryCalls);
        Assert.Null(viewModel.Interfaces.Error);
    }

    [Fact]
    public async Task SelectedTab_DiagnosticsFirstLoadFails_NextActivationRetries()
    {
        _client.SnapshotException = new NtmServiceException(NtmClientFailure.NotRunning);
        _client.EventsException = new NtmServiceException(NtmClientFailure.NotRunning);
        var viewModel = Create();
        viewModel.SelectedTab = MainTab.Diagnostics;
        await WaitUntilAsync(() => viewModel.Diagnostics.Error is not null);
        Assert.Empty(viewModel.Diagnostics.RecentEvents);

        _client.SnapshotException = null;
        _client.EventsException = null;
        viewModel.SelectedTab = MainTab.Policy;
        viewModel.SelectedTab = MainTab.Diagnostics;
        await WaitUntilAsync(() => viewModel.Diagnostics.RecentEvents.Count > 0);

        Assert.Equal(2, _client.GetSnapshotSummaryCalls);
        Assert.Equal(2, _client.GetRecentEventsCalls);
        Assert.Null(viewModel.Diagnostics.Error);
    }

    // the load's own verdict must not be read from state the dispatcher applies later: a service that fails before its
    // first await (not installed, not running) finishes the load before a real WPF dispatcher has run the posted work

    [Fact]
    public async Task SelectedTab_InterfacesFirstLoadFailsWhileUiWorkIsStillQueued_NextActivationRetries()
    {
        _client.SnapshotException = new NtmServiceException(NtmClientFailure.NotRunning);
        var ui = new QueuedUiDispatcher();
        var viewModel = Create(ui);
        viewModel.SelectedTab = MainTab.Interfaces;
        await WaitUntilAsync(() => ui.Pending == 1);
        await SettleAsync();
        Assert.Null(viewModel.Interfaces.Error);
        ui.Drain();
        Assert.NotNull(viewModel.Interfaces.Error);

        _client.SnapshotException = null;
        viewModel.SelectedTab = MainTab.Dashboard;
        viewModel.SelectedTab = MainTab.Interfaces;
        Assert.Equal(2, _client.GetSnapshotSummaryCalls);
        await WaitUntilAsync(() => ui.Pending == 1);
        ui.Drain();

        Assert.Null(viewModel.Interfaces.Error);
        Assert.NotEmpty(viewModel.Interfaces.Items);
    }

    [Fact]
    public async Task SelectedTab_InterfacesLoadsWhileUiWorkIsStillQueued_IsNotReloaded()
    {
        var ui = new QueuedUiDispatcher();
        var viewModel = Create(ui);
        viewModel.SelectedTab = MainTab.Interfaces;
        await WaitUntilAsync(() => ui.Pending == 1);
        await SettleAsync();
        ui.Drain();

        viewModel.SelectedTab = MainTab.Dashboard;
        viewModel.SelectedTab = MainTab.Interfaces;
        await SettleAsync();

        Assert.Equal(1, _client.GetSnapshotSummaryCalls);
        Assert.Equal(0, ui.Pending);
        Assert.NotEmpty(viewModel.Interfaces.Items);
    }

    // a diagnostics run starting while the tab loads clears the shared Error: the failed load still has to count as failed
    [Fact]
    public async Task SelectedTab_DiagnosticsSnapshotFailsWhileARunStarts_NextActivationRetries()
    {
        var gate = new TaskCompletionSource();
        _client.SnapshotException = new NtmServiceException(NtmClientFailure.NotRunning);
        _client.EventsGate = gate;
        var viewModel = Create();
        await viewModel.RefreshCommand.ExecuteAsync(null);
        viewModel.SelectedTab = MainTab.Diagnostics;
        await WaitUntilAsync(() => _client.GetRecentEventsCalls == 1);
        var run = viewModel.RunDiagnosticsCommand.ExecuteAsync(null);
        Assert.Null(viewModel.Diagnostics.Error);

        gate.SetResult();
        await WaitUntilAsync(() => viewModel.Diagnostics.RecentEvents.Count > 0);
        await SettleAsync();
        viewModel.RunDiagnosticsCommand.Cancel();
        await run;

        _client.SnapshotException = null;
        _client.EventsGate = null;
        viewModel.SelectedTab = MainTab.Policy;
        viewModel.SelectedTab = MainTab.Diagnostics;

        Assert.Equal(2, _client.GetSnapshotSummaryCalls);
        await WaitUntilAsync(() => viewModel.Diagnostics.VpnDiff.Count > 0);
    }

    [Fact]
    public async Task RefreshCommand_SelectedTabFailedToLoad_RetriesItOnceTheServiceAnswers()
    {
        _client.SnapshotException = new NtmServiceException(NtmClientFailure.NotRunning);
        _client.StatusException = new NtmServiceException(NtmClientFailure.NotRunning);
        var viewModel = Create();
        viewModel.SelectedTab = MainTab.Interfaces;
        await viewModel.RefreshCommand.ExecuteAsync(null);
        Assert.False(viewModel.IsConnected);
        Assert.Equal(1, _client.GetSnapshotSummaryCalls);

        _client.SnapshotException = null;
        _client.StatusException = null;
        await viewModel.RefreshCommand.ExecuteAsync(null);

        Assert.Equal(2, _client.GetSnapshotSummaryCalls);
        Assert.NotEmpty(viewModel.Interfaces.Items);
        Assert.Null(viewModel.Interfaces.Error);
    }

    [Fact]
    public async Task RefreshCommand_SelectedTabAlreadyLoaded_DoesNotReloadIt()
    {
        var viewModel = Create();
        viewModel.SelectedTab = MainTab.Diagnostics;
        await WaitUntilAsync(() => viewModel.Diagnostics.RecentEvents.Count > 0);

        await viewModel.RefreshCommand.ExecuteAsync(null);
        await viewModel.RefreshCommand.ExecuteAsync(null);

        Assert.Equal(1, _client.GetSnapshotSummaryCalls);
        Assert.Equal(1, _client.GetRecentEventsCalls);
    }

    [Fact]
    public async Task SelectedTab_LoadStillInFlight_ReselectingOrRefreshingDoesNotStartASecondLoad()
    {
        var gate = new TaskCompletionSource();
        _client.SnapshotGate = gate;
        var viewModel = Create();
        viewModel.SelectedTab = MainTab.Diagnostics;
        await WaitUntilAsync(() => _client.GetSnapshotSummaryCalls == 1);

        viewModel.SelectedTab = MainTab.Policy;
        viewModel.SelectedTab = MainTab.Diagnostics;
        await viewModel.RefreshCommand.ExecuteAsync(null);
        gate.SetResult();
        await WaitUntilAsync(() => viewModel.Diagnostics.RecentEvents.Count > 0);

        Assert.Equal(1, _client.GetSnapshotSummaryCalls);
        Assert.Equal(1, _client.GetRecentEventsCalls);
    }

    // ---- footer commands ---------------------------------------------------------------------------------------

    [Fact]
    public void FooterCommands_Always_AreTheScreenCommands()
    {
        var viewModel = Create();

        Assert.Same(viewModel.Diagnostics.RunCommand, viewModel.RunDiagnosticsCommand);
        Assert.Same(viewModel.Support.ExportCommand, viewModel.ExportReportCommand);
    }

    [Fact]
    public async Task RunDiagnosticsCommand_AfterRefresh_RunsTheApprovedProbesAndRefreshesTheHeader()
    {
        _client.StatusResponder = call => call == 1
            ? TestData.Status()
            : TestData.Status() with { ServiceState = ServiceState.Degraded, LastDiagnostics = TestData.Run() };
        var viewModel = Create();
        await viewModel.RefreshCommand.ExecuteAsync(null);
        Assert.True(viewModel.RunDiagnosticsCommand.CanExecute(null));

        var run = viewModel.RunDiagnosticsCommand.ExecuteAsync(null);
        using var timeout = new CancellationTokenSource(Wait);
        while (!run.IsCompleted)
        {
            _time.Advance(DiagnosticsViewModel.PollInterval);
            await Task.Delay(10, timeout.Token);
        }

        await run;

        Assert.Equal(["GetStatus", "RunApprovedDiagnostics", "GetStatus"], _client.Calls);
        Assert.Equal(StateLabels.Label(ServiceState.Degraded), viewModel.ServiceText);
    }

    [Fact]
    public async Task ExportReportCommand_PathPicked_ExportsTheReport()
    {
        var path = Path.Combine(_dir, "report.json");
        _dialog.PathToReturn = path;
        var viewModel = Create();

        await viewModel.ExportReportCommand.ExecuteAsync(null);

        Assert.Equal(["ExportDiagnosticReport"], _client.Calls);
        Assert.True(File.Exists(path));
    }

    [Fact]
    public async Task ExportReportCommand_DialogCancelled_MakesNoServiceCall()
    {
        _dialog.PathToReturn = null;
        var viewModel = Create();

        await viewModel.ExportReportCommand.ExecuteAsync(null);

        Assert.Empty(_client.Calls);
    }
}
