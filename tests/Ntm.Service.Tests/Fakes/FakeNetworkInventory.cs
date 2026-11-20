using Ntm.Core.Inventory;
using Ntm.Core.Ports;
using Ntm.Service.Tests.Builders;

namespace Ntm.Service.Tests.Fakes;

// Scripted network capture. Enqueued results (Enqueue, EnqueueFailure) are served first, one per capture; then the steady
// result set with Returns (default: the healthy SnapshotBuilder picture). An incomplete result is a SnapshotBuilder.Incomplete(...)
// snapshot; a failing capture is a thrown exception, delivered through the returned task like the real adapter.
// With a time provider every snapshot is stamped with the current time; with a FakeRouteTable its routes are overlaid on the
// interfaces that are in the snapshot, so route writes become visible to the next capture.
public sealed class FakeNetworkInventory(TimeProvider? time = null, FakeRouteTable? routes = null) : INetworkInventory
{
    private readonly Lock _gate = new();
    private readonly Queue<Func<CaptureOptions, NetworkSnapshot>> _queue = new();
    private readonly List<CaptureOptions> _calls = [];
    private Func<CaptureOptions, NetworkSnapshot> _steady = _ => new SnapshotBuilder().Build();

    public IReadOnlyList<CaptureOptions> Calls
    {
        get
        {
            lock (_gate)
            {
                return [.. _calls];
            }
        }
    }

    public int CaptureCount => Calls.Count;

    public void Returns(NetworkSnapshot snapshot) => Returns(_ => snapshot);

    public void Returns(Func<CaptureOptions, NetworkSnapshot> snapshot)
    {
        lock (_gate)
        {
            _steady = snapshot;
        }
    }

    // One-shot results, consumed in order before the steady result.
    public void Enqueue(params NetworkSnapshot[] snapshots)
    {
        lock (_gate)
        {
            foreach (var snapshot in snapshots)
            {
                _queue.Enqueue(_ => snapshot);
            }
        }
    }

    public void EnqueueFailure(Exception exception)
    {
        lock (_gate)
        {
            _queue.Enqueue(_ => throw exception);
        }
    }

    public Task<NetworkSnapshot> CaptureAsync(CaptureOptions options, CancellationToken ct)
    {
        if (ct.IsCancellationRequested)
        {
            return Task.FromCanceled<NetworkSnapshot>(ct);
        }

        Func<CaptureOptions, NetworkSnapshot> next;
        lock (_gate)
        {
            _calls.Add(options);
            next = _queue.Count > 0 ? _queue.Dequeue() : _steady;
        }

        try
        {
            return Task.FromResult(Decorate(next(options)));
        }
        catch (Exception ex)
        {
            return Task.FromException<NetworkSnapshot>(ex);
        }
    }

    private NetworkSnapshot Decorate(NetworkSnapshot snapshot)
    {
        if (time is not null)
        {
            snapshot = snapshot with { CapturedUtc = time.GetUtcNow() };
        }

        return routes is null ? snapshot : snapshot with { Routes = routes.Overlay(snapshot) };
    }
}
