using System.Runtime.CompilerServices;
using System.Threading.Channels;
using Ntm.Core.Inventory;

namespace Ntm.Windows.Notifications;

// Coalesces bursts of native network-change callbacks into numbered signals (FR-09, NFR-04):
// a signal is emitted after `quiet` without callbacks, or `maxDelay` after the burst started.
// Notify is lock-free and safe from native callback threads; there is one reader at a time.
public sealed class ChangeDebouncer(TimeProvider time, TimeSpan quiet, TimeSpan maxDelay)
{
    private readonly Channel<byte> _doorbell = Channel.CreateBounded<byte>(
        new BoundedChannelOptions(1) { FullMode = BoundedChannelFullMode.DropWrite, SingleReader = true });

    private int _pendingKinds;
    private long _burstStart;
    private long _lastNotify;
    private long _generation;

    public void Notify(NetworkChangeKinds kinds)
    {
        if (kinds == NetworkChangeKinds.None)
        {
            return;
        }

        var now = time.GetTimestamp();
        if (Interlocked.Or(ref _pendingKinds, (int)kinds) == 0)
        {
            Volatile.Write(ref _burstStart, now);
        }

        Volatile.Write(ref _lastNotify, now);
        _doorbell.Writer.TryWrite(0);
    }

    public async IAsyncEnumerable<NetworkChangeSignal> ReadAllAsync([EnumeratorCancellation] CancellationToken ct)
    {
        while (true)
        {
            var kinds = await NextBurstAsync(ct).ConfigureAwait(false);
            if (kinds == NetworkChangeKinds.None)
            {
                yield break;
            }

            yield return new NetworkChangeSignal(++_generation, kinds, time.GetUtcNow());
        }
    }

    // Returns None only when cancelled.
    private async Task<NetworkChangeKinds> NextBurstAsync(CancellationToken ct)
    {
        try
        {
            while (true)
            {
                await _doorbell.Reader.ReadAsync(ct).ConfigureAwait(false);
                while (true)
                {
                    var now = time.GetTimestamp();
                    var remaining = Min(
                        quiet - time.GetElapsedTime(Volatile.Read(ref _lastNotify), now),
                        maxDelay - time.GetElapsedTime(Volatile.Read(ref _burstStart), now));
                    if (remaining <= TimeSpan.Zero)
                    {
                        break;
                    }

                    await Task.Delay(remaining, time, ct).ConfigureAwait(false);
                }

                // A stale doorbell ring (its callbacks were already folded into an earlier signal) yields None here.
                var kinds = (NetworkChangeKinds)Interlocked.Exchange(ref _pendingKinds, 0);
                if (kinds != NetworkChangeKinds.None)
                {
                    return kinds;
                }
            }
        }
        catch (OperationCanceledException)
        {
            return NetworkChangeKinds.None;
        }
    }

    private static TimeSpan Min(TimeSpan a, TimeSpan b) => a < b ? a : b;
}
