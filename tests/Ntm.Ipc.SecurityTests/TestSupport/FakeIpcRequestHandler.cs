using Ntm.Contracts;
using Ntm.Contracts.Dto;
using Ntm.Service.Ipc;

namespace Ntm.Ipc.SecurityTests.TestSupport;

// Records every call with its IpcCaller and answers with a settable result, a per-operation exception,
// an optional delay and an optional gate (a task the handler awaits, observing the request deadline).
internal sealed class FakeIpcRequestHandler : IIpcRequestHandler
{
    private readonly object _sync = new();
    private readonly List<Call> _calls = [];
    private readonly Dictionary<IpcOperation, Exception> _failures = [];
    private readonly TimeProvider _time;
    private int _cancelled;

    public FakeIpcRequestHandler(TimeProvider? time = null)
    {
        _time = time ?? TimeProvider.System;
    }

    internal sealed record Call(IpcOperation Operation, IpcCaller Caller, IReadOnlyList<string>? ProbeIds, long? Cursor, int? PageSize);

    public StatusDto Status { get; set; } = new()
    {
        ServiceState = ServiceState.Monitoring,
        VpnState = VpnState.Connected,
        Mode = OperatingMode.DiagnosticsOnly,
        PolicyRevision = 1,
        Code = NtmStatusCode.Ok,
    };

    public SnapshotSummaryDto Snapshot { get; set; } = new()
    {
        CapturedUtc = DateTimeOffset.UnixEpoch,
        Ipv4RouteCount = 0,
        Ipv6RouteCount = 0,
    };

    public DiagnosticsRunAcceptedDto Accepted { get; set; } = new() { RunId = "run-1", JoinedRunningRun = false };

    public EventsPageDto Events { get; set; } = new();

    public DiagnosticReportDto Report { get; set; } = new()
    {
        GeneratedUtc = DateTimeOffset.UnixEpoch,
        Status = new StatusDto
        {
            ServiceState = ServiceState.Monitoring,
            VpnState = VpnState.Connected,
            Mode = OperatingMode.DiagnosticsOnly,
            PolicyRevision = 1,
            Code = NtmStatusCode.Ok,
        },
    };

    public ReloadPolicyResultDto Reload { get; set; } = new() { Accepted = true, Code = NtmStatusCode.Ok, PolicyRevision = 1 };

    // applied before every operation, awaited with the request ct
    public TimeSpan Delay { get; set; }

    // when set, every operation awaits it (with the request ct) before answering
    public Task? Gate { get; set; }

    public IReadOnlyList<Call> Calls
    {
        get
        {
            lock (_sync)
            {
                return [.. _calls];
            }
        }
    }

    // calls whose ct was cancelled while waiting on Delay/Gate (server deadline or disconnect)
    public int CancelledCalls => Volatile.Read(ref _cancelled);

    public void ThrowOn(IpcOperation operation, Exception exception)
    {
        lock (_sync)
        {
            _failures[operation] = exception;
        }
    }

    public async Task WaitForCallsAsync(int count, TimeSpan timeout)
    {
        using var cts = new CancellationTokenSource(timeout);
        while (Calls.Count < count)
        {
            await Task.Delay(10, cts.Token).ConfigureAwait(false);
        }
    }

    public ValueTask<StatusDto> GetStatusAsync(IpcCaller caller, CancellationToken ct) =>
        RunAsync(new Call(IpcOperation.GetStatus, caller, null, null, null), Status, ct);

    public ValueTask<SnapshotSummaryDto> GetSnapshotSummaryAsync(IpcCaller caller, CancellationToken ct) =>
        RunAsync(new Call(IpcOperation.GetSnapshotSummary, caller, null, null, null), Snapshot, ct);

    public ValueTask<DiagnosticsRunAcceptedDto> RunApprovedDiagnosticsAsync(IpcCaller caller, IReadOnlyList<string>? probeIds, CancellationToken ct) =>
        RunAsync(new Call(IpcOperation.RunApprovedDiagnostics, caller, probeIds, null, null), Accepted, ct);

    public ValueTask<EventsPageDto> GetRecentEventsAsync(IpcCaller caller, long? cursor, int pageSize, CancellationToken ct) =>
        RunAsync(new Call(IpcOperation.GetRecentEvents, caller, null, cursor, pageSize), Events, ct);

    public ValueTask<DiagnosticReportDto> ExportDiagnosticReportAsync(IpcCaller caller, CancellationToken ct) =>
        RunAsync(new Call(IpcOperation.ExportDiagnosticReport, caller, null, null, null), Report, ct);

    public ValueTask<ReloadPolicyResultDto> ReloadPolicyAsync(IpcCaller caller, CancellationToken ct) =>
        RunAsync(new Call(IpcOperation.ReloadPolicy, caller, null, null, null), Reload, ct);

    private async ValueTask<T> RunAsync<T>(Call call, T result, CancellationToken ct)
    {
        Exception? failure;
        lock (_sync)
        {
            _calls.Add(call);
            _failures.TryGetValue(call.Operation, out failure);
        }

        try
        {
            if (Delay > TimeSpan.Zero)
            {
                await Task.Delay(Delay, _time, ct).ConfigureAwait(false);
            }

            if (Gate is { } gate)
            {
                await gate.WaitAsync(ct).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
            Interlocked.Increment(ref _cancelled);
            throw;
        }

        return failure is null ? result : throw failure;
    }
}
