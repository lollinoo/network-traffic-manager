using Ntm.Core.Codes;

namespace Ntm.Service.Orchestration;

internal sealed record PolicyReloadOutcome(bool Accepted, string? PolicyId, long? Revision, NtmStatusCode Code);

// The orchestrator completes ReloadWaiters with TrySetResult: a caller that cancelled may have cancelled its waiter already.
internal sealed record TriggerBatch(
    TriggerKind Kinds,
    long NetworkGeneration,
    IReadOnlyList<TaskCompletionSource<PolicyReloadOutcome>> ReloadWaiters);

// Coalescing trigger inbox: any thread posts, exactly one reader (the orchestrator) drains.
internal sealed class TriggerInbox
{
    private readonly Lock _gate = new();
    private readonly List<TaskCompletionSource<PolicyReloadOutcome>> _waiters = [];
    private TriggerKind _pending;
    private long _networkGeneration;
    private TaskCompletionSource? _reader;

    public void Post(TriggerKind kind)
    {
        lock (_gate)
        {
            Add(kind);
        }
    }

    public void Post(TriggerKind kind, long networkGeneration)
    {
        lock (_gate)
        {
            _networkGeneration = Math.Max(_networkGeneration, networkGeneration);
            Add(kind);
        }
    }

    public async Task<PolicyReloadOutcome> RequestReloadAsync(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var waiter = new TaskCompletionSource<PolicyReloadOutcome>(TaskCreationOptions.RunContinuationsAsynchronously);
        lock (_gate)
        {
            _waiters.Add(waiter);
            Add(TriggerKind.PolicyReload);
        }

        await using var registration = ct.Register(() =>
        {
            lock (_gate)
            {
                _waiters.Remove(waiter);
            }

            waiter.TrySetCanceled(ct);
        });
        return await waiter.Task.ConfigureAwait(false);
    }

    public async ValueTask<TriggerBatch> WaitAsync(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        Task signal;
        lock (_gate)
        {
            if (_reader is not null)
            {
                throw new InvalidOperationException("TriggerInbox supports a single concurrent reader.");
            }

            if (_pending != TriggerKind.None)
            {
                return Take();
            }

            _reader = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            signal = _reader.Task;
        }

        try
        {
            await signal.WaitAsync(ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            lock (_gate)
            {
                _reader = null;
            }

            throw;
        }

        lock (_gate)
        {
            _reader = null;
            return Take();
        }
    }

    // Caller holds _gate.
    private void Add(TriggerKind kind)
    {
        if (kind == TriggerKind.None)
        {
            return;
        }

        _pending |= kind;
        _reader?.TrySetResult();
    }

    // Caller holds _gate.
    private TriggerBatch Take()
    {
        var batch = new TriggerBatch(_pending, _networkGeneration, _waiters.ToArray());
        _pending = TriggerKind.None;
        _waiters.Clear();
        return batch;
    }
}
