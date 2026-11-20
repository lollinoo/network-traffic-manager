using Ntm.Service.Ipc;

namespace Ntm.Ipc.SecurityTests.TestSupport;

// Thread-safe, non-blocking audit sink that keeps every event for assertions.
internal sealed class RecordingAuditSink : IIpcAuditSink
{
    private readonly object _sync = new();
    private readonly List<IpcAuditEvent> _events = [];
    private readonly List<(IpcAuditKind Kind, TaskCompletionSource<IpcAuditEvent> Waiter)> _waiters = [];

    public IReadOnlyList<IpcAuditEvent> Events
    {
        get
        {
            lock (_sync)
            {
                return [.. _events];
            }
        }
    }

    public void Record(IpcAuditEvent auditEvent)
    {
        ArgumentNullException.ThrowIfNull(auditEvent);
        lock (_sync)
        {
            _events.Add(auditEvent);
            for (var i = _waiters.Count - 1; i >= 0; i--)
            {
                if (_waiters[i].Kind == auditEvent.Kind)
                {
                    _waiters[i].Waiter.TrySetResult(auditEvent);
                    _waiters.RemoveAt(i);
                }
            }
        }
    }

    // First event of the kind (already recorded or arriving within the timeout); TimeoutException otherwise.
    public Task<IpcAuditEvent> WaitFor(IpcAuditKind kind, TimeSpan timeout)
    {
        TaskCompletionSource<IpcAuditEvent> waiter;
        lock (_sync)
        {
            var existing = _events.Find(e => e.Kind == kind);
            if (existing is not null)
            {
                return Task.FromResult(existing);
            }

            waiter = new TaskCompletionSource<IpcAuditEvent>(TaskCreationOptions.RunContinuationsAsynchronously);
            _waiters.Add((kind, waiter));
        }

        return waiter.Task.WaitAsync(timeout);
    }
}
