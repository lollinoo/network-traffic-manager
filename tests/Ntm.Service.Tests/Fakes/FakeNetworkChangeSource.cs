using System.Threading.Channels;
using Ntm.Core.Inventory;
using Ntm.Core.Ports;

namespace Ntm.Service.Tests.Fakes;

// Channel-backed change feed: Push(kinds) increments the generation and queues a signal for WatchAsync.
public sealed class FakeNetworkChangeSource(TimeProvider time) : INetworkChangeSource
{
    private readonly Channel<NetworkChangeSignal> _channel = Channel.CreateUnbounded<NetworkChangeSignal>();
    private long _generation;

    public long Generation => Interlocked.Read(ref _generation);

    public NetworkChangeSignal Push(NetworkChangeKinds kinds)
    {
        var signal = new NetworkChangeSignal(Interlocked.Increment(ref _generation), kinds, time.GetUtcNow());
        _channel.Writer.TryWrite(signal);
        return signal;
    }

    // Ends the stream: WatchAsync completes after the queued signals.
    public void Complete() => _channel.Writer.TryComplete();

    public IAsyncEnumerable<NetworkChangeSignal> WatchAsync(CancellationToken ct) => _channel.Reader.ReadAllAsync(ct);
}
