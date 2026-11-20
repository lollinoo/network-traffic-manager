using System.Collections.ObjectModel;
using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Ntm.Contracts;
using Ntm.Contracts.Dto;
using Ntm.Ui.Infrastructure;
using Ntm.Ui.Ipc;
using Ntm.Ui.Presentation;
using Ntm.Ui.Resources;

namespace Ntm.Ui.ViewModels;

// Diagnostica tab: approved probes, the asynchronous diagnostics run, the VPN before/after diff and recent events
// (FR-03, FR-05, FR-13, T21). Probe ids are opaque: they are sent back exactly as the service delivered them.
public sealed partial class DiagnosticsViewModel : ObservableObject
{
    internal const int EventsPageSize = 50;

    internal static readonly TimeSpan PollInterval = TimeSpan.FromSeconds(2);

    internal static readonly TimeSpan PollTimeout = TimeSpan.FromSeconds(60);

    private readonly INtmServiceClient _client;
    private readonly IUiDispatcher _ui;
    private readonly TimeProvider _time;
    private long? _eventsCursor;

    public DiagnosticsViewModel(INtmServiceClient client, IUiDispatcher ui, TimeProvider time)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(ui);
        ArgumentNullException.ThrowIfNull(time);
        _client = client;
        _ui = ui;
        _time = time;
        ApprovedProbes = [];
    }

    public ObservableCollection<ProbeResultRow> Results { get; } = [];

    public ObservableCollection<DiffRow> VpnDiff { get; } = [];

    public ObservableCollection<EventRow> RecentEvents { get; } = [];

    // Id + kind label, from the last status only
    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(RunCommand))]
    public partial IReadOnlyList<ProbeRow> ApprovedProbes { get; private set; }

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(RunCommand))]
    public partial bool IsRunning { get; private set; }

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(LoadMoreEventsCommand))]
    public partial bool HasMoreEvents { get; private set; }

    [ObservableProperty]
    public partial StatusMessage? Error { get; private set; }

    // raised with every status read while waiting for a run, so the shell can refresh the header (UI thread)
    internal event EventHandler<StatusDto>? StatusPolled;

    // null = service not reachable: no probes are offered and the previous list is never shown as current
    internal void Apply(StatusDto? status) =>
        ApprovedProbes = status?.Policy is { } policy
            ? [.. policy.Probes.Select(probe => new ProbeRow(probe.Id, StateLabels.Label(probe.Kind)))]
            : [];

    private bool CanRun() => ApprovedProbes.Count > 0 && !IsRunning;

    [RelayCommand(CanExecute = nameof(CanRun), IncludeCancelCommand = true)]
    private async Task RunAsync(CancellationToken cancellationToken)
    {
        IsRunning = true;
        Error = null;
        try
        {
            string[] probeIds = [.. ApprovedProbes.Select(probe => probe.Id)];
            DiagnosticsRunAcceptedDto accepted = await _client.RunApprovedDiagnosticsAsync(probeIds, cancellationToken);
            DiagnosticsRunDto? run = await WaitForRunAsync(accepted.RunId, cancellationToken);
            if (run is null)
            {
                Error = new StatusMessage("DIAGNOSTICS_TIMEOUT", MessageSeverity.Warning, $"{Strings.Severity_Warning} {Strings.Diagnostics_ResultsPending}");
                return;
            }

            _ui.Post(() => Replace(Results, run.Results.Select(ToRow)));
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // cancelled by the user: nothing to report
        }
        catch (NtmServiceException ex) when (ex is { Failure: NtmClientFailure.ServerError, ServerError: IpcErrorCode.RateLimited } && ex.RetryAfter > TimeSpan.Zero)
        {
            string seconds = Math.Ceiling(ex.RetryAfter!.Value.TotalSeconds).ToString("0", CultureInfo.InvariantCulture);
            Error = new StatusMessage("RATE_LIMITED", MessageSeverity.Info, MessageCatalog.Format("Diagnostics_RateLimitedRetry", seconds));
        }
        catch (Exception ex)
        {
            Error = ServiceErrorMapper.Map(ex);
        }
        finally
        {
            IsRunning = false;
        }
    }

    // polls GetStatus every PollInterval until the run with this id is completed; null when PollTimeout elapses first
    private async Task<DiagnosticsRunDto?> WaitForRunAsync(string runId, CancellationToken cancellationToken)
    {
        long started = _time.GetTimestamp();
        while (_time.GetElapsedTime(started) < PollTimeout)
        {
            await Task.Delay(PollInterval, _time, cancellationToken);
            StatusDto status = await _client.GetStatusAsync(cancellationToken);
            StatusPolled?.Invoke(this, status);
            if (status.LastDiagnostics is { CompletedUtc: not null } run && string.Equals(run.RunId, runId, StringComparison.Ordinal))
            {
                return run;
            }
        }

        return null;
    }

    // whether the last load got both parts from the service. The load sets it itself: Error is shared with the run and the
    // events paging, so a caller that awaits LoadCommand cannot tell from it whether this load failed
    internal bool LastLoadSucceeded { get; private set; }

    // snapshot diff (FR-03) + first events page; each part reports its own failure
    [RelayCommand]
    private async Task LoadAsync(CancellationToken cancellationToken)
    {
        LastLoadSucceeded = false;
        bool failed = false;
        Error = null;
        try
        {
            SnapshotSummaryDto snapshot = await _client.GetSnapshotSummaryAsync(cancellationToken);
            _ui.Post(() => Replace(VpnDiff, (snapshot.DiffSinceBaseline?.Entries ?? []).Select(ToRow)));
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            failed = true;
            Error = ServiceErrorMapper.Map(ex);
        }

        try
        {
            EventsPageDto page = await _client.GetRecentEventsAsync(null, EventsPageSize, cancellationToken);
            _ui.Post(() =>
            {
                Replace(RecentEvents, page.Items.Select(ToRow));
                SetCursor(page);
            });
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            failed = true;
            Error = ServiceErrorMapper.Map(ex);
        }

        LastLoadSucceeded = !failed;
    }

    private bool CanLoadMore() => HasMoreEvents;

    [RelayCommand(CanExecute = nameof(CanLoadMore))]
    private async Task LoadMoreEventsAsync(CancellationToken cancellationToken)
    {
        try
        {
            EventsPageDto page = await _client.GetRecentEventsAsync(_eventsCursor, EventsPageSize, cancellationToken);
            _ui.Post(() =>
            {
                foreach (EventDto item in page.Items)
                {
                    RecentEvents.Add(ToRow(item));
                }

                SetCursor(page);
            });
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Error = ServiceErrorMapper.Map(ex);
        }
    }

    private void SetCursor(EventsPageDto page)
    {
        _eventsCursor = page.NextCursor;
        HasMoreEvents = page.NextCursor is not null;
    }

    private static void Replace<T>(ObservableCollection<T> target, IEnumerable<T> items)
    {
        target.Clear();
        foreach (T item in items)
        {
            target.Add(item);
        }
    }

    private static ProbeResultRow ToRow(ProbeResultDto result) => new(
        result.ProbeId,
        StateLabels.Label(result.Context),
        StateLabels.Label(result.Outcome),
        result.DurationMs is { } ms ? string.Create(CultureInfo.CurrentCulture, $"{ms} ms") : string.Empty,
        result.Code is { } code ? MessageCatalog.For(code).Text : string.Empty);

    private static DiffRow ToRow(DiffEntryDto entry) =>
        new(StateLabels.Label(entry.Change), StateLabels.Label(entry.Subject), StateLabels.Label(entry.Attribution), entry.Summary);

    private EventRow ToRow(EventDto item) => new(
        TimeZoneInfo.ConvertTime(item.TimestampUtc, _time.LocalTimeZone).ToString(Strings.Common_DateTimeFormat, CultureInfo.InvariantCulture),
        item.EventId.ToString(CultureInfo.InvariantCulture),
        StateLabels.Label(item.Severity),
        item.Code,
        item.Message);
}
