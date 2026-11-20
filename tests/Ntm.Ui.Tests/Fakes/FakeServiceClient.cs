using Ntm.Contracts.Dto;
using Ntm.Ui.Ipc;

namespace Ntm.Ui.Tests.Fakes;

// Records every call and argument; each operation returns a settable response, throws a settable exception,
// and can be held open with a TaskCompletionSource gate (set the gate, start the call, then complete the gate).
internal sealed class FakeServiceClient : INtmServiceClient
{
    private readonly Lock _sync = new();
    private readonly List<string> _calls = [];
    private readonly List<IReadOnlyList<string>?> _runProbeIds = [];
    private readonly List<(long? Cursor, int PageSize)> _eventRequests = [];
    private int _statusCalls;
    private int _snapshotCalls;
    private int _runCalls;
    private int _eventsCalls;
    private int _exportCalls;

    // fixed responses
    public StatusDto Status { get; set; } = TestData.Status();

    public SnapshotSummaryDto Snapshot { get; set; } = TestData.Snapshot();

    public DiagnosticsRunAcceptedDto RunAccepted { get; set; } = TestData.RunAccepted();

    public EventsPageDto EventsPage { get; set; } = TestData.EventsPage();

    public DiagnosticReportDto Report { get; set; } = TestData.Report();

    // optional per-call responders (override the fixed responses): status gets the 1-based call number
    public Func<int, StatusDto>? StatusResponder { get; set; }

    public Func<long?, int, EventsPageDto>? EventsResponder { get; set; }

    // when set, the operation throws it instead of returning
    public Exception? StatusException { get; set; }

    public Exception? SnapshotException { get; set; }

    public Exception? RunException { get; set; }

    public Exception? EventsException { get; set; }

    public Exception? ExportException { get; set; }

    // when set, the operation records the call and then waits for the gate (or cancellation) before answering
    public TaskCompletionSource? StatusGate { get; set; }

    public TaskCompletionSource? SnapshotGate { get; set; }

    public TaskCompletionSource? RunGate { get; set; }

    public TaskCompletionSource? EventsGate { get; set; }

    public TaskCompletionSource? ExportGate { get; set; }

    public int GetStatusCalls => Volatile.Read(ref _statusCalls);

    public int GetSnapshotSummaryCalls => Volatile.Read(ref _snapshotCalls);

    public int RunApprovedDiagnosticsCalls => Volatile.Read(ref _runCalls);

    public int GetRecentEventsCalls => Volatile.Read(ref _eventsCalls);

    public int ExportDiagnosticReportCalls => Volatile.Read(ref _exportCalls);

    // operation names in call order: GetStatus, GetSnapshotSummary, RunApprovedDiagnostics, GetRecentEvents, ExportDiagnosticReport
    public IReadOnlyList<string> Calls
    {
        get
        {
            lock (_sync)
            {
                return [.. _calls];
            }
        }
    }

    // probe ids passed to each RunApprovedDiagnosticsAsync call (null = all approved probes)
    public IReadOnlyList<IReadOnlyList<string>?> RunProbeIds
    {
        get
        {
            lock (_sync)
            {
                return [.. _runProbeIds];
            }
        }
    }

    public IReadOnlyList<(long? Cursor, int PageSize)> EventRequests
    {
        get
        {
            lock (_sync)
            {
                return [.. _eventRequests];
            }
        }
    }

    public async Task<StatusDto> GetStatusAsync(CancellationToken ct)
    {
        var call = Interlocked.Increment(ref _statusCalls);
        Record("GetStatus");
        await WaitAsync(StatusGate, ct).ConfigureAwait(false);
        if (StatusException is { } error)
        {
            throw error;
        }

        return StatusResponder is { } responder ? responder(call) : Status;
    }

    public async Task<SnapshotSummaryDto> GetSnapshotSummaryAsync(CancellationToken ct)
    {
        Interlocked.Increment(ref _snapshotCalls);
        Record("GetSnapshotSummary");
        await WaitAsync(SnapshotGate, ct).ConfigureAwait(false);
        return SnapshotException is { } error ? throw error : Snapshot;
    }

    public async Task<DiagnosticsRunAcceptedDto> RunApprovedDiagnosticsAsync(IReadOnlyList<string>? probeIds, CancellationToken ct)
    {
        Interlocked.Increment(ref _runCalls);
        lock (_sync)
        {
            _calls.Add("RunApprovedDiagnostics");
            _runProbeIds.Add(probeIds is null ? null : [.. probeIds]);
        }

        await WaitAsync(RunGate, ct).ConfigureAwait(false);
        return RunException is { } error ? throw error : RunAccepted;
    }

    public async Task<EventsPageDto> GetRecentEventsAsync(long? cursor, int pageSize, CancellationToken ct)
    {
        Interlocked.Increment(ref _eventsCalls);
        lock (_sync)
        {
            _calls.Add("GetRecentEvents");
            _eventRequests.Add((cursor, pageSize));
        }

        await WaitAsync(EventsGate, ct).ConfigureAwait(false);
        if (EventsException is { } error)
        {
            throw error;
        }

        return EventsResponder is { } responder ? responder(cursor, pageSize) : EventsPage;
    }

    public async Task<DiagnosticReportDto> ExportDiagnosticReportAsync(CancellationToken ct)
    {
        Interlocked.Increment(ref _exportCalls);
        Record("ExportDiagnosticReport");
        await WaitAsync(ExportGate, ct).ConfigureAwait(false);
        return ExportException is { } error ? throw error : Report;
    }

    private void Record(string operation)
    {
        lock (_sync)
        {
            _calls.Add(operation);
        }
    }

    private static async Task WaitAsync(TaskCompletionSource? gate, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        if (gate is not null)
        {
            await gate.Task.WaitAsync(ct).ConfigureAwait(false);
        }
    }
}
