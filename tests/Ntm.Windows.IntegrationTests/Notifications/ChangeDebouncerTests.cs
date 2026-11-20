using Microsoft.Extensions.Time.Testing;
using Ntm.Core.Inventory;
using Ntm.Windows.Notifications;

namespace Ntm.Windows.IntegrationTests.Notifications;

public class ChangeDebouncerTests
{
    private static readonly TimeSpan Quiet = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan Max = TimeSpan.FromSeconds(4);

    private static (FakeTimeProvider Time, ChangeDebouncer Debouncer) Create()
    {
        var time = new FakeTimeProvider(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero));
        return (time, new ChangeDebouncer(time, Quiet, Max));
    }

    // Reads signals on a background task; yields to the thread pool so the reader reaches its timer.
    private static Task<List<NetworkChangeSignal>> ReadAsync(ChangeDebouncer debouncer, int count, CancellationToken ct) =>
        Task.Run(async () =>
        {
            var signals = new List<NetworkChangeSignal>();
            await foreach (var signal in debouncer.ReadAllAsync(ct))
            {
                signals.Add(signal);
                if (signals.Count == count)
                {
                    break;
                }
            }

            return signals;
        });

    private static async Task SettleAsync()
    {
        // Gives the reader task time to observe the notification and arm its timer.
        await Task.Delay(100);
    }

    [Fact]
    public async Task ReadAllAsync_TenNotifiesInOneSecond_OneSignalTwoSecondsAfterLast()
    {
        var (time, debouncer) = Create();
        var reader = ReadAsync(debouncer, 1, TestContext.Current.CancellationToken);

        for (var i = 0; i < 10; i++)
        {
            debouncer.Notify(NetworkChangeKinds.Route);
            time.Advance(TimeSpan.FromMilliseconds(100));
        }

        var lastNotify = time.GetUtcNow() - TimeSpan.FromMilliseconds(100);
        await SettleAsync();
        time.Advance(TimeSpan.FromMilliseconds(1899));
        await SettleAsync();
        Assert.False(reader.IsCompleted);

        time.Advance(TimeSpan.FromMilliseconds(1));
        var signals = await reader.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);

        var signal = Assert.Single(signals);
        Assert.Equal(lastNotify + Quiet, signal.AtUtc);
    }

    [Fact]
    public async Task ReadAllAsync_NotifyEverySecond_SignalAtFirstPlusMaxDelay()
    {
        var (time, debouncer) = Create();
        var start = time.GetUtcNow();
        var reader = ReadAsync(debouncer, 1, TestContext.Current.CancellationToken);

        debouncer.Notify(NetworkChangeKinds.Route);
        for (var i = 1; i <= 3; i++)
        {
            await SettleAsync();
            time.Advance(TimeSpan.FromSeconds(1));
            debouncer.Notify(NetworkChangeKinds.Route);
        }

        // t = 3 s: the quiet window would end at 5 s but the cap ends it at 4 s.
        await SettleAsync();
        time.Advance(TimeSpan.FromMilliseconds(999));
        await SettleAsync();
        Assert.False(reader.IsCompleted);

        time.Advance(TimeSpan.FromMilliseconds(1));
        var signals = await reader.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);

        Assert.Equal(start + Max, Assert.Single(signals).AtUtc);
    }

    [Fact]
    public async Task ReadAllAsync_MixedKinds_AreOrTogether()
    {
        var (time, debouncer) = Create();
        var reader = ReadAsync(debouncer, 1, TestContext.Current.CancellationToken);

        debouncer.Notify(NetworkChangeKinds.Route);
        debouncer.Notify(NetworkChangeKinds.Address);
        debouncer.Notify(NetworkChangeKinds.Route | NetworkChangeKinds.Interface);
        await SettleAsync();
        time.Advance(Quiet);
        var signals = await reader.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);

        Assert.Equal(
            NetworkChangeKinds.Route | NetworkChangeKinds.Address | NetworkChangeKinds.Interface,
            Assert.Single(signals).Kinds);
    }

    [Fact]
    public async Task ReadAllAsync_ConsecutiveBursts_GenerationIncrementsByOne()
    {
        var (time, debouncer) = Create();
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        var signals = new List<NetworkChangeSignal>();
        var reader = Task.Run(async () =>
        {
            await foreach (var s in debouncer.ReadAllAsync(cts.Token))
            {
                signals.Add(s);
            }
        }, TestContext.Current.CancellationToken);

        for (var i = 0; i < 3; i++)
        {
            debouncer.Notify(NetworkChangeKinds.Interface);
            await SettleAsync();
            time.Advance(Quiet);
            await SettleAsync();
        }

        await cts.CancelAsync();
        await reader.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);

        Assert.Equal(new long[] { 1, 2, 3 }, signals.Select(s => s.Generation));
    }

    [Fact]
    public async Task ReadAllAsync_NotifyWhileConsumerBusy_ExactlyOneFollowUpSignal()
    {
        var (time, debouncer) = Create();
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        var signals = new List<NetworkChangeSignal>();
        var firstSeen = new TaskCompletionSource();
        var release = new TaskCompletionSource();
        var reader = Task.Run(async () =>
        {
            await foreach (var s in debouncer.ReadAllAsync(cts.Token))
            {
                signals.Add(s);
                if (signals.Count == 1)
                {
                    firstSeen.SetResult();
                    await release.Task;
                }
            }
        }, TestContext.Current.CancellationToken);

        debouncer.Notify(NetworkChangeKinds.Route);
        await SettleAsync();
        time.Advance(Quiet);
        await firstSeen.Task.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);

        // The consumer is busy: these callbacks must collapse into a single follow-up.
        debouncer.Notify(NetworkChangeKinds.Address);
        debouncer.Notify(NetworkChangeKinds.Interface);
        release.SetResult();
        await SettleAsync();
        time.Advance(Quiet);
        await SettleAsync();
        time.Advance(TimeSpan.FromSeconds(10));
        await SettleAsync();
        await cts.CancelAsync();
        await reader.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);

        Assert.Equal(2, signals.Count);
        Assert.Equal(NetworkChangeKinds.Route, signals[0].Kinds);
        Assert.Equal(2, signals[1].Generation);
        Assert.Equal(NetworkChangeKinds.Address | NetworkChangeKinds.Interface, signals[1].Kinds);
    }

    [Fact]
    public async Task ReadAllAsync_CancelledWhileWaiting_EndsEnumeration()
    {
        var (_, debouncer) = Create();
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        var reader = ReadAsync(debouncer, 1, cts.Token);
        await SettleAsync();

        await cts.CancelAsync();
        var signals = await reader.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);

        Assert.Empty(signals);
    }

    [Fact]
    public async Task ReadAllAsync_CancelledDuringQuietWindow_EndsEnumerationWithoutSignal()
    {
        var (_, debouncer) = Create();
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        var reader = ReadAsync(debouncer, 1, cts.Token);

        debouncer.Notify(NetworkChangeKinds.Route);
        await SettleAsync();
        await cts.CancelAsync();
        var signals = await reader.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);

        Assert.Empty(signals);
    }

    [Fact]
    public async Task Notify_EightThreadsConcurrently_NeverThrowsAndSignalCarriesAllKinds()
    {
        var (time, debouncer) = Create();
        var reader = ReadAsync(debouncer, 1, TestContext.Current.CancellationToken);
        NetworkChangeKinds[] kinds =
        [
            NetworkChangeKinds.Route, NetworkChangeKinds.Interface, NetworkChangeKinds.Address, NetworkChangeKinds.Resume,
            NetworkChangeKinds.Route, NetworkChangeKinds.Interface, NetworkChangeKinds.Address, NetworkChangeKinds.Resume,
        ];

        var workers = kinds.Select(k => Task.Run(() =>
        {
            for (var i = 0; i < 5000; i++)
            {
                debouncer.Notify(k);
            }
        }, TestContext.Current.CancellationToken)).ToArray();
        await Task.WhenAll(workers);

        await SettleAsync();
        time.Advance(Quiet);
        var signals = await reader.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);

        Assert.Equal(
            NetworkChangeKinds.Route | NetworkChangeKinds.Interface | NetworkChangeKinds.Address | NetworkChangeKinds.Resume,
            Assert.Single(signals).Kinds);
    }

    [Fact]
    public async Task Notify_NoneKinds_ProducesNoSignal()
    {
        var (time, debouncer) = Create();
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        var reader = ReadAsync(debouncer, 1, cts.Token);

        debouncer.Notify(NetworkChangeKinds.None);
        await SettleAsync();
        time.Advance(TimeSpan.FromSeconds(10));
        await SettleAsync();
        await cts.CancelAsync();

        Assert.Empty(await reader.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));
    }
}
