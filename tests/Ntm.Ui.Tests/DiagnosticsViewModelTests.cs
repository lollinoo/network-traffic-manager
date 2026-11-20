using Microsoft.Extensions.Time.Testing;
using Ntm.Contracts;
using Ntm.Contracts.Dto;
using Ntm.Ui.Ipc;
using Ntm.Ui.Presentation;
using Ntm.Ui.Tests.Fakes;
using Ntm.Ui.ViewModels;

namespace Ntm.Ui.Tests;

public sealed class DiagnosticsViewModelTests
{
    private static readonly TimeSpan Wait = TimeSpan.FromSeconds(5);

    private readonly FakeServiceClient _client = new();
    private readonly FakeTimeProvider _time = new(TestData.Now);

    private DiagnosticsViewModel CreateViewModel(StatusDto? status = null)
    {
        var viewModel = new DiagnosticsViewModel(_client, new InlineUiDispatcher(), _time);
        viewModel.Apply(status ?? TestData.Status());
        return viewModel;
    }

    private static async Task WaitUntilAsync(Func<bool> condition)
    {
        using var timeout = new CancellationTokenSource(Wait);
        while (!condition())
        {
            await Task.Delay(1, timeout.Token);
        }

        // let the continuation reach its next await (the next poll delay) before the test moves the clock again
        await Task.Delay(10, TestContext.Current.CancellationToken);
    }

    // moves the clock by one poll interval and waits until the view model has read the status `expectedStatusCalls` times
    private async Task PollAsync(int expectedStatusCalls)
    {
        _time.Advance(DiagnosticsViewModel.PollInterval);
        await WaitUntilAsync(() => _client.GetStatusCalls >= expectedStatusCalls);
    }

    private static StatusDto StatusWithRun(DiagnosticsRunDto? run) => TestData.Status() with { LastDiagnostics = run };

    // ---- Apply ------------------------------------------------------------------------------------------------

    [Fact]
    public void Apply_StatusWithPolicy_ReplacesApprovedProbesKeepingIdsExactly()
    {
        var viewModel = CreateViewModel();
        IReadOnlyList<ApprovedProbeDto> probes =
        [
            new() { Id = "Dns_X.01-b", Kind = ProbeKind.Dns },
            new() { Id = "z-last", Kind = ProbeKind.Https },
        ];

        viewModel.Apply(TestData.Status() with { Policy = TestData.Policy(probes: probes) });

        Assert.Equal(["Dns_X.01-b", "z-last"], viewModel.ApprovedProbes.Select(probe => probe.Id));
        Assert.All(viewModel.ApprovedProbes, probe => Assert.False(string.IsNullOrWhiteSpace(probe.KindLabel)));
    }

    [Fact]
    public void Apply_SecondStatus_ReplacesTheFirstList()
    {
        var viewModel = CreateViewModel();

        viewModel.Apply(TestData.Status() with { Policy = TestData.Policy(probes: [new ApprovedProbeDto { Id = "only", Kind = ProbeKind.Tcp }]) });

        Assert.Equal(["only"], viewModel.ApprovedProbes.Select(probe => probe.Id));
    }

    [Fact]
    public void Apply_NullStatus_ClearsProbes()
    {
        var viewModel = CreateViewModel();

        viewModel.Apply(null);

        Assert.Empty(viewModel.ApprovedProbes);
    }

    [Fact]
    public void Apply_StatusWithoutPolicy_ClearsProbes()
    {
        var viewModel = CreateViewModel();

        viewModel.Apply(TestData.StatusPolicyMissing());

        Assert.Empty(viewModel.ApprovedProbes);
    }

    // ---- RunCommand: CanExecute ---------------------------------------------------------------------------------

    [Fact]
    public void RunCommand_NoApprovedProbes_CannotExecute()
    {
        var viewModel = CreateViewModel(TestData.StatusPolicyMissing());

        Assert.False(viewModel.RunCommand.CanExecute(null));
    }

    [Fact]
    public void RunCommand_ApprovedProbes_CanExecute()
    {
        var viewModel = CreateViewModel();

        Assert.True(viewModel.RunCommand.CanExecute(null));
    }

    [Fact]
    public void Apply_ProbesAppear_RaisesCanExecuteChanged()
    {
        var viewModel = CreateViewModel(TestData.StatusPolicyMissing());
        var raised = 0;
        viewModel.RunCommand.CanExecuteChanged += (_, _) => raised++;

        viewModel.Apply(TestData.Status());

        Assert.True(raised > 0);
        Assert.True(viewModel.RunCommand.CanExecute(null));
    }

    // ---- RunCommand: request ------------------------------------------------------------------------------------

    [Fact]
    public async Task RunCommand_Executed_SendsProbeIdsVerbatimInOrder()
    {
        IReadOnlyList<ApprovedProbeDto> probes =
        [
            new() { Id = "zeta-9", Kind = ProbeKind.Https },
            new() { Id = "Alpha_1.x", Kind = ProbeKind.Dns },
            new() { Id = "mid", Kind = ProbeKind.Tcp },
        ];
        var viewModel = CreateViewModel(TestData.Status() with { Policy = TestData.Policy(probes: probes) });
        _client.RunAccepted = TestData.RunAccepted("run-ids");
        _client.Status = StatusWithRun(TestData.Run("run-ids"));

        Task run = viewModel.RunCommand.ExecuteAsync(null);
        await PollAsync(1);
        await run;

        Assert.Equal(1, _client.RunApprovedDiagnosticsCalls);
        Assert.Equal(["zeta-9", "Alpha_1.x", "mid"], _client.RunProbeIds[0]);
    }

    // ---- RunCommand: polling ------------------------------------------------------------------------------------

    [Fact]
    public async Task RunCommand_AcceptedThenCompletedAfterPolls_FillsResultsWithContext()
    {
        var viewModel = CreateViewModel();
        DiagnosticsRunDto completed = TestData.Run() with
        {
            Results =
            [
                TestData.ProbeResult("dns-x", ProbeKind.Dns, context: ProbeContext.Service),
                TestData.ProbeResult("https-x", ProbeKind.Https, ProbeOutcome.Failed, ProbeContext.User, "TLS_VALIDATION_FAILED", 250),
            ],
        };
        _client.StatusResponder = call => StatusWithRun(call < 3 ? TestData.RunInProgress() : completed);

        Task run = viewModel.RunCommand.ExecuteAsync(null);

        Assert.True(viewModel.IsRunning);
        Assert.Equal(0, _client.GetStatusCalls);
        await PollAsync(1);
        await PollAsync(2);
        Assert.Empty(viewModel.Results);
        Assert.True(viewModel.IsRunning);
        await PollAsync(3);
        await run;

        Assert.False(viewModel.IsRunning);
        Assert.Null(viewModel.Error);
        Assert.Equal(3, _client.GetStatusCalls);
        Assert.Equal(["dns-x", "https-x"], viewModel.Results.Select(row => row.ProbeId));
        Assert.Equal(StateLabels.Label(ProbeContext.Service), viewModel.Results[0].ContextLabel);
        Assert.Equal(StateLabels.Label(ProbeContext.User), viewModel.Results[1].ContextLabel);
        Assert.NotEqual(viewModel.Results[0].ContextLabel, viewModel.Results[1].ContextLabel);
        Assert.Equal(StateLabels.Label(ProbeOutcome.Failed), viewModel.Results[1].OutcomeLabel);
        Assert.Contains("250", viewModel.Results[1].DurationText, StringComparison.Ordinal);
        Assert.Equal(string.Empty, viewModel.Results[0].CodeMessage);
        Assert.Equal(MessageCatalog.For("TLS_VALIDATION_FAILED").Text, viewModel.Results[1].CodeMessage);
    }

    [Fact]
    public async Task RunCommand_StatusShowsOtherRun_KeepsPollingUntilRunIdMatches()
    {
        var viewModel = CreateViewModel();
        _client.RunAccepted = TestData.RunAccepted("run-mine");
        _client.StatusResponder = call => StatusWithRun(call < 2 ? TestData.Run("run-older") : TestData.Run("run-mine"));

        Task run = viewModel.RunCommand.ExecuteAsync(null);
        await PollAsync(1);
        Assert.Empty(viewModel.Results);
        Assert.True(viewModel.IsRunning);
        await PollAsync(2);
        await run;

        Assert.Equal(3, viewModel.Results.Count);
        Assert.Equal(2, _client.GetStatusCalls);
    }

    [Fact]
    public async Task RunCommand_JoinedRunningRun_PollsTheReturnedRunId()
    {
        var viewModel = CreateViewModel();
        _client.RunAccepted = TestData.RunAccepted("run-joined", joinedRunningRun: true);
        _client.Status = StatusWithRun(TestData.Run("run-joined"));

        Task run = viewModel.RunCommand.ExecuteAsync(null);
        await PollAsync(1);
        await run;

        Assert.Equal(3, viewModel.Results.Count);
    }

    [Fact]
    public async Task RunCommand_NeverCompletes_TimesOutAfter60Seconds()
    {
        var viewModel = CreateViewModel();
        _client.Status = StatusWithRun(TestData.RunInProgress());

        Task run = viewModel.RunCommand.ExecuteAsync(null);
        for (var poll = 1; poll <= 29; poll++)
        {
            await PollAsync(poll);
        }

        Assert.True(viewModel.IsRunning);
        Assert.Null(viewModel.Error);
        await PollAsync(30);
        await run;

        Assert.False(viewModel.IsRunning);
        Assert.Equal(30, _client.GetStatusCalls);
        Assert.NotNull(viewModel.Error);
        Assert.Equal(MessageSeverity.Warning, viewModel.Error.Severity);
        Assert.Empty(viewModel.Results);
        Assert.True(viewModel.RunCommand.CanExecute(null));
    }

    [Fact]
    public async Task RunCommand_EachPoll_RaisesStatusPolledWithTheStatus()
    {
        var viewModel = CreateViewModel();
        _client.Status = StatusWithRun(TestData.Run());
        var polled = new List<StatusDto>();
        viewModel.StatusPolled += (_, status) => polled.Add(status);

        Task run = viewModel.RunCommand.ExecuteAsync(null);
        await PollAsync(1);
        await run;

        Assert.Same(_client.Status, Assert.Single(polled));
    }

    // ---- RunCommand: failures and cancel -------------------------------------------------------------------------

    [Fact]
    public async Task RunCommand_RateLimited_ShowsMessageWithRetrySeconds()
    {
        var viewModel = CreateViewModel();
        _client.RunException = new NtmServiceException(NtmClientFailure.ServerError, IpcErrorCode.RateLimited, TimeSpan.FromSeconds(17));

        await viewModel.RunCommand.ExecuteAsync(null);

        Assert.NotNull(viewModel.Error);
        Assert.Equal("RATE_LIMITED", viewModel.Error.Code);
        Assert.Equal(MessageSeverity.Info, viewModel.Error.Severity);
        Assert.Contains("17", viewModel.Error.Text, StringComparison.Ordinal);
        Assert.False(viewModel.IsRunning);
        Assert.Equal(0, _client.GetStatusCalls);
        Assert.True(viewModel.RunCommand.CanExecute(null));
    }

    [Fact]
    public async Task RunCommand_RateLimitedWithoutRetryHint_ShowsRateLimitedMessage()
    {
        var viewModel = CreateViewModel();
        _client.RunException = new NtmServiceException(NtmClientFailure.ServerError, IpcErrorCode.RateLimited);

        await viewModel.RunCommand.ExecuteAsync(null);

        Assert.Equal("RATE_LIMITED", viewModel.Error?.Code);
    }

    [Fact]
    public async Task RunCommand_ServiceNotRunning_ShowsMappedError()
    {
        var viewModel = CreateViewModel();
        _client.RunException = new NtmServiceException(NtmClientFailure.NotRunning);

        await viewModel.RunCommand.ExecuteAsync(null);

        Assert.Equal(ServiceErrorMapper.Map(new NtmServiceException(NtmClientFailure.NotRunning)).Code, viewModel.Error?.Code);
        Assert.False(viewModel.IsRunning);
        Assert.Empty(viewModel.Results);
    }

    [Fact]
    public async Task RunCommand_StatusPollFails_ShowsMappedErrorAndStops()
    {
        var viewModel = CreateViewModel();
        _client.StatusException = new NtmServiceException(NtmClientFailure.Timeout);

        Task run = viewModel.RunCommand.ExecuteAsync(null);
        await PollAsync(1);
        await run;

        Assert.Equal(ServiceErrorMapper.Map(new NtmServiceException(NtmClientFailure.Timeout)).Code, viewModel.Error?.Code);
        Assert.False(viewModel.IsRunning);
    }

    [Fact]
    public async Task RunCommand_WhileRunning_CannotExecuteAndCancelIsAvailable()
    {
        var viewModel = CreateViewModel();
        _client.RunGate = new TaskCompletionSource();

        Task run = viewModel.RunCommand.ExecuteAsync(null);

        Assert.True(viewModel.IsRunning);
        Assert.False(viewModel.RunCommand.CanExecute(null));
        Assert.True(viewModel.RunCancelCommand.CanExecute(null));

        viewModel.RunCancelCommand.Execute(null);
        await run;
    }

    [Fact]
    public async Task RunCommand_CancelledWhilePolling_StopsWithoutErrorAndAllowsRerun()
    {
        var viewModel = CreateViewModel();
        _client.Status = StatusWithRun(TestData.RunInProgress());

        Task run = viewModel.RunCommand.ExecuteAsync(null);
        await PollAsync(1);
        viewModel.RunCancelCommand.Execute(null);
        await run;

        Assert.False(viewModel.IsRunning);
        Assert.Null(viewModel.Error);
        Assert.Empty(viewModel.Results);
        Assert.True(viewModel.RunCommand.CanExecute(null));

        // no further polling after the cancel
        _time.Advance(TimeSpan.FromSeconds(10));
        await Task.Delay(50, TestContext.Current.CancellationToken);
        Assert.Equal(1, _client.GetStatusCalls);
    }

    [Fact]
    public async Task RunCommand_CancelledBeforeAccepted_LeavesNotRunning()
    {
        var viewModel = CreateViewModel();
        _client.RunGate = new TaskCompletionSource();

        Task run = viewModel.RunCommand.ExecuteAsync(null);
        viewModel.RunCancelCommand.Execute(null);
        await run;

        Assert.False(viewModel.IsRunning);
        Assert.Null(viewModel.Error);
        Assert.Equal(0, _client.GetStatusCalls);
    }

    [Fact]
    public async Task RunCommand_NewRun_ClearsPreviousError()
    {
        var viewModel = CreateViewModel();
        _client.RunException = new NtmServiceException(NtmClientFailure.NotRunning);
        await viewModel.RunCommand.ExecuteAsync(null);
        Assert.NotNull(viewModel.Error);

        _client.RunException = null;
        _client.Status = StatusWithRun(TestData.Run());
        Task run = viewModel.RunCommand.ExecuteAsync(null);
        Assert.Null(viewModel.Error);
        await PollAsync(1);
        await run;

        Assert.Null(viewModel.Error);
    }

    // ---- LoadCommand: VPN diff and first events page ---------------------------------------------------------------

    [Fact]
    public async Task LoadCommand_Executed_FillsVpnDiffFromSnapshotSummary()
    {
        var viewModel = CreateViewModel();

        await viewModel.LoadCommand.ExecuteAsync(null);

        Assert.Equal(1, _client.GetSnapshotSummaryCalls);
        Assert.Equal(
            ["Corporate VPN added", "10.30.x.x/24 via 172.16.x.x added", "Ethernet DNS 10.20.x.x changed"],
            viewModel.VpnDiff.Select(row => row.Summary));
        Assert.Equal(StateLabels.Label(DiffChange.Added), viewModel.VpnDiff[0].ChangeLabel);
        Assert.Equal(StateLabels.Label(DiffSubject.Route), viewModel.VpnDiff[1].SubjectLabel);
        Assert.Equal(StateLabels.Label(DiffChange.Changed), viewModel.VpnDiff[2].ChangeLabel);
        Assert.Equal(
            [StateLabels.Label(DiffAttribution.ExpectedVpnChange), StateLabels.Label(DiffAttribution.Unattributed), StateLabels.Label(DiffAttribution.PhysicalChanged)],
            viewModel.VpnDiff.Select(row => row.AttributionLabel));
        Assert.Null(viewModel.Error);
    }

    [Fact]
    public async Task LoadCommand_SnapshotWithoutDiff_LeavesVpnDiffEmpty()
    {
        var viewModel = CreateViewModel();
        await viewModel.LoadCommand.ExecuteAsync(null);
        Assert.NotEmpty(viewModel.VpnDiff);

        _client.Snapshot = TestData.SnapshotWithoutDiff();
        await viewModel.LoadCommand.ExecuteAsync(null);

        Assert.Empty(viewModel.VpnDiff);
    }

    [Fact]
    public async Task LoadCommand_Executed_RequestsFirstEventsPageOf50()
    {
        var viewModel = CreateViewModel();

        await viewModel.LoadCommand.ExecuteAsync(null);

        (long? cursor, int pageSize) = Assert.Single(_client.EventRequests);
        Assert.Null(cursor);
        Assert.Equal(50, pageSize);
    }

    [Fact]
    public async Task LoadCommand_EventsPage_MapsRowsNewestFirst()
    {
        var viewModel = CreateViewModel();
        _client.EventsPage = TestData.EventsPage(2, 7);

        await viewModel.LoadCommand.ExecuteAsync(null);

        Assert.Equal(2, viewModel.RecentEvents.Count);
        EventRow first = viewModel.RecentEvents[0];
        Assert.Equal("15/01/2026 09:59", first.TimeText);
        Assert.Equal("1000", first.EventId);
        Assert.Equal(StateLabels.Label(EventSeverity.Information), first.SeverityLabel);
        Assert.Equal("POLICY_ACCEPTED", first.Code);
        Assert.Equal("Event 7", first.Summary);
        Assert.Equal("Event 6", viewModel.RecentEvents[1].Summary);
    }

    [Fact]
    public async Task LoadCommand_EventTimes_UseTheLocalTimeZone()
    {
        var time = new FakeTimeProvider(TestData.Now);
        time.SetLocalTimeZone(TimeZoneInfo.CreateCustomTimeZone("test+2", TimeSpan.FromHours(2), "test+2", "test+2"));
        var viewModel = new DiagnosticsViewModel(_client, new InlineUiDispatcher(), time);
        _client.EventsPage = TestData.EventsPage(1, 7);

        await viewModel.LoadCommand.ExecuteAsync(null);

        Assert.Equal("15/01/2026 11:59", viewModel.RecentEvents[0].TimeText);
    }

    [Fact]
    public async Task LoadCommand_NextCursorPresent_HasMoreEvents()
    {
        var viewModel = CreateViewModel();
        _client.EventsPage = TestData.EventsPage(3, 3, nextCursor: 1);

        await viewModel.LoadCommand.ExecuteAsync(null);

        Assert.True(viewModel.HasMoreEvents);
        Assert.True(viewModel.LoadMoreEventsCommand.CanExecute(null));
    }

    [Fact]
    public async Task LoadCommand_NoNextCursor_NoMoreEvents()
    {
        var viewModel = CreateViewModel();

        await viewModel.LoadCommand.ExecuteAsync(null);

        Assert.False(viewModel.HasMoreEvents);
        Assert.False(viewModel.LoadMoreEventsCommand.CanExecute(null));
    }

    [Fact]
    public async Task LoadCommand_ExecutedAgain_ReplacesEventsAndResetsCursor()
    {
        var viewModel = CreateViewModel();
        _client.EventsPage = TestData.EventsPage(3, 3, nextCursor: 1);
        await viewModel.LoadCommand.ExecuteAsync(null);

        _client.EventsPage = TestData.EventsPage(1, 9);
        await viewModel.LoadCommand.ExecuteAsync(null);

        Assert.Equal(["Event 9"], viewModel.RecentEvents.Select(row => row.Summary));
        Assert.False(viewModel.HasMoreEvents);
        Assert.Null(_client.EventRequests[1].Cursor);
    }

    [Fact]
    public async Task LoadCommand_SnapshotFails_ShowsErrorButStillLoadsEvents()
    {
        var viewModel = CreateViewModel();
        _client.SnapshotException = new NtmServiceException(NtmClientFailure.NotRunning);

        await viewModel.LoadCommand.ExecuteAsync(null);

        Assert.Equal(ServiceErrorMapper.Map(new NtmServiceException(NtmClientFailure.NotRunning)).Code, viewModel.Error?.Code);
        Assert.Empty(viewModel.VpnDiff);
        Assert.Equal(3, viewModel.RecentEvents.Count);
    }

    [Fact]
    public async Task LoadCommand_EventsFail_ShowsErrorButKeepsVpnDiff()
    {
        var viewModel = CreateViewModel();
        _client.EventsException = new NtmServiceException(NtmClientFailure.Timeout);

        await viewModel.LoadCommand.ExecuteAsync(null);

        Assert.Equal(ServiceErrorMapper.Map(new NtmServiceException(NtmClientFailure.Timeout)).Code, viewModel.Error?.Code);
        Assert.Equal(3, viewModel.VpnDiff.Count);
        Assert.Empty(viewModel.RecentEvents);
    }

    [Fact]
    public async Task LoadCommand_EitherPartFailsOrBothSucceed_ReportsTheLastLoadThroughLastLoadSucceeded()
    {
        var viewModel = CreateViewModel();
        Assert.False(viewModel.LastLoadSucceeded);

        await viewModel.LoadCommand.ExecuteAsync(null);
        Assert.True(viewModel.LastLoadSucceeded);

        _client.SnapshotException = new NtmServiceException(NtmClientFailure.NotRunning);
        await viewModel.LoadCommand.ExecuteAsync(null);
        Assert.False(viewModel.LastLoadSucceeded);

        _client.SnapshotException = null;
        _client.EventsException = new NtmServiceException(NtmClientFailure.Timeout);
        await viewModel.LoadCommand.ExecuteAsync(null);
        Assert.False(viewModel.LastLoadSucceeded);

        _client.EventsException = null;
        await viewModel.LoadCommand.ExecuteAsync(null);
        Assert.True(viewModel.LastLoadSucceeded);
    }

    // ---- LoadMoreEventsCommand -----------------------------------------------------------------------------------

    [Fact]
    public async Task LoadMoreEventsCommand_Executed_PassesCursorAppendsAndStopsWhenCursorIsNull()
    {
        var viewModel = CreateViewModel();
        IReadOnlyList<EventsPageDto> pages = TestData.EventsPages(total: 120, pageSize: 50);
        _client.EventsResponder = (cursor, _) => cursor is null ? pages[0] : pages.First(page => page.Items[0].Sequence == cursor - 1);

        await viewModel.LoadCommand.ExecuteAsync(null);
        Assert.Equal(50, viewModel.RecentEvents.Count);
        Assert.True(viewModel.HasMoreEvents);

        await viewModel.LoadMoreEventsCommand.ExecuteAsync(null);
        Assert.Equal(100, viewModel.RecentEvents.Count);
        Assert.True(viewModel.HasMoreEvents);

        await viewModel.LoadMoreEventsCommand.ExecuteAsync(null);
        Assert.Equal(120, viewModel.RecentEvents.Count);
        Assert.False(viewModel.HasMoreEvents);
        Assert.False(viewModel.LoadMoreEventsCommand.CanExecute(null));

        Assert.Equal(
            [null, pages[0].NextCursor, pages[1].NextCursor],
            _client.EventRequests.Select(request => request.Cursor));
        Assert.All(_client.EventRequests, request => Assert.Equal(50, request.PageSize));
        Assert.Equal(120, viewModel.RecentEvents.Select(row => row.Summary).Distinct().Count());
    }

    [Fact]
    public async Task LoadMoreEventsCommand_Fails_ShowsErrorAndKeepsExistingEvents()
    {
        var viewModel = CreateViewModel();
        _client.EventsPage = TestData.EventsPage(3, 3, nextCursor: 1);
        await viewModel.LoadCommand.ExecuteAsync(null);
        _client.EventsException = new NtmServiceException(NtmClientFailure.Timeout);

        await viewModel.LoadMoreEventsCommand.ExecuteAsync(null);

        Assert.NotNull(viewModel.Error);
        Assert.Equal(3, viewModel.RecentEvents.Count);
        Assert.True(viewModel.HasMoreEvents);
    }
}
