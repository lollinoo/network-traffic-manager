using System.Collections.Concurrent;
using Microsoft.Extensions.Time.Testing;
using Ntm.Core.Inventory;
using Ntm.Windows.Notifications;

namespace Ntm.Windows.IntegrationTests.Qa;

// Tests that register in the process-wide NotificationDispatch table run alone (after the parallel collections), so the
// existing live tests that assert on NotificationDispatch.Count are never disturbed by these registrations.
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class ChangeMonitorSerialGroup
{
    public const string Name = "NotificationDispatch serial";
}

internal static class ChangeQa
{
    internal static readonly TimeSpan Quiet = TimeSpan.FromSeconds(2);
    internal static readonly TimeSpan Max = TimeSpan.FromSeconds(4);
    internal static readonly TimeSpan Budget = TimeSpan.FromSeconds(10);
    internal static readonly DateTimeOffset Start = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    // Gives a reader task time to observe a notification and arm its timer.
    internal static Task SettleAsync(CancellationToken ct) => Task.Delay(150, ct);

    internal static async Task<T> WithinBudget<T>(Task<T> task, CancellationToken ct) => await task.WaitAsync(Budget, ct);
}

// Collects signals from a debouncer on a background task.
internal sealed class SignalPump : IAsyncDisposable
{
    private readonly CancellationTokenSource _cts;
    private readonly Task _reader;

    internal SignalPump(ChangeDebouncer debouncer, CancellationToken ct)
    {
        _cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var token = _cts.Token;
        _reader = Task.Run(async () =>
        {
            await foreach (var s in debouncer.ReadAllAsync(token))
            {
                Signals.Enqueue(s);
            }
        }, CancellationToken.None);
    }

    internal ConcurrentQueue<NetworkChangeSignal> Signals { get; } = new();

    internal async Task WaitForCountAsync(int count, CancellationToken ct)
    {
        var deadline = DateTime.UtcNow + ChangeQa.Budget;
        while (Signals.Count < count)
        {
            Assert.True(DateTime.UtcNow < deadline, $"expected {count} signal(s), got {Signals.Count}");
            await Task.Delay(10, ct);
        }
    }

    internal async Task StopAsync()
    {
        await _cts.CancelAsync();
        await _reader.WaitAsync(ChangeQa.Budget);
    }

    public async ValueTask DisposeAsync()
    {
        await StopAsync();
        _cts.Dispose();
    }
}

public sealed class ChangeDebouncerEdgeTests
{
    private static (FakeTimeProvider Time, ChangeDebouncer Debouncer) Create(TimeSpan? quiet = null, TimeSpan? max = null)
    {
        var time = new FakeTimeProvider(ChangeQa.Start);
        return (time, new ChangeDebouncer(time, quiet ?? ChangeQa.Quiet, max ?? ChangeQa.Max));
    }

    [Fact]
    public async Task ReadAllAsync_SingleNotify_NoSignalOneMillisecondBeforeQuietThenSignalAtQuiet()
    {
        var ct = TestContext.Current.CancellationToken;
        var (time, debouncer) = Create();
        await using var pump = new SignalPump(debouncer, ct);

        debouncer.Notify(NetworkChangeKinds.Address);
        await ChangeQa.SettleAsync(ct);
        time.Advance(ChangeQa.Quiet - TimeSpan.FromMilliseconds(1));
        await ChangeQa.SettleAsync(ct);
        Assert.Empty(pump.Signals);

        time.Advance(TimeSpan.FromMilliseconds(1));
        await pump.WaitForCountAsync(1, ct);

        var signal = Assert.Single(pump.Signals);
        Assert.Equal(1, signal.Generation);
        Assert.Equal(ChangeQa.Start + ChangeQa.Quiet, signal.AtUtc);
    }

    [Fact]
    public async Task ReadAllAsync_BurstWithRedundantDoorbellRings_EmitsExactlyOneSignalAndNoStaleFollowUp()
    {
        var ct = TestContext.Current.CancellationToken;
        var (time, debouncer) = Create();
        await using var pump = new SignalPump(debouncer, ct);

        debouncer.Notify(NetworkChangeKinds.Route);
        await ChangeQa.SettleAsync(ct);
        debouncer.Notify(NetworkChangeKinds.Route);
        debouncer.Notify(NetworkChangeKinds.Route);
        await ChangeQa.SettleAsync(ct);
        time.Advance(ChangeQa.Quiet);
        await pump.WaitForCountAsync(1, ct);

        // A leftover doorbell ring must not turn into a phantom second signal.
        time.Advance(TimeSpan.FromSeconds(60));
        await ChangeQa.SettleAsync(ct);
        time.Advance(TimeSpan.FromSeconds(60));
        await ChangeQa.SettleAsync(ct);

        Assert.Single(pump.Signals);
    }

    [Fact]
    public async Task ReadAllAsync_NotifyEverySecondForTwelveSeconds_SignalsAtFourEightAndTwelveSeconds()
    {
        var ct = TestContext.Current.CancellationToken;
        var (time, debouncer) = Create();
        await using var pump = new SignalPump(debouncer, ct);

        for (var second = 0; second < 12; second++)
        {
            debouncer.Notify(NetworkChangeKinds.Route);
            await ChangeQa.SettleAsync(ct);
            time.Advance(TimeSpan.FromSeconds(1));
            await ChangeQa.SettleAsync(ct);
        }

        await pump.WaitForCountAsync(3, ct);
        var signals = pump.Signals.ToArray();

        Assert.Equal(new long[] { 1, 2, 3 }, signals.Select(s => s.Generation));
        Assert.Equal(
            new[] { ChangeQa.Start.AddSeconds(4), ChangeQa.Start.AddSeconds(8), ChangeQa.Start.AddSeconds(12) },
            signals.Select(s => s.AtUtc));
    }

    [Fact]
    public async Task ReadAllAsync_KindsOfOneSignal_DoNotLeakIntoTheNext()
    {
        var ct = TestContext.Current.CancellationToken;
        var (time, debouncer) = Create();
        await using var pump = new SignalPump(debouncer, ct);

        debouncer.Notify(NetworkChangeKinds.Route | NetworkChangeKinds.Interface);
        await ChangeQa.SettleAsync(ct);
        time.Advance(ChangeQa.Quiet);
        await pump.WaitForCountAsync(1, ct);

        debouncer.Notify(NetworkChangeKinds.Resume);
        await ChangeQa.SettleAsync(ct);
        time.Advance(ChangeQa.Quiet);
        await pump.WaitForCountAsync(2, ct);

        var signals = pump.Signals.ToArray();
        Assert.Equal(NetworkChangeKinds.Route | NetworkChangeKinds.Interface, signals[0].Kinds);
        Assert.Equal(NetworkChangeKinds.Resume, signals[1].Kinds);
    }

    [Fact]
    public async Task ReadAllAsync_TenSeparateBursts_GenerationsAreStrictlyMonotonicByOne()
    {
        var ct = TestContext.Current.CancellationToken;
        var (time, debouncer) = Create();
        await using var pump = new SignalPump(debouncer, ct);

        for (var i = 1; i <= 10; i++)
        {
            debouncer.Notify(NetworkChangeKinds.Interface);
            await ChangeQa.SettleAsync(ct);
            time.Advance(ChangeQa.Quiet);
            await pump.WaitForCountAsync(i, ct);
        }

        Assert.Equal(Enumerable.Range(1, 10).Select(i => (long)i), pump.Signals.Select(s => s.Generation));
    }

    [Fact]
    public async Task ReadAllAsync_NotifyBeforeReaderStarts_QuietMeasuredFromTheNotify()
    {
        var ct = TestContext.Current.CancellationToken;
        var (time, debouncer) = Create();

        debouncer.Notify(NetworkChangeKinds.Route);
        time.Advance(TimeSpan.FromSeconds(1));
        await using var pump = new SignalPump(debouncer, ct);
        await ChangeQa.SettleAsync(ct);
        time.Advance(TimeSpan.FromMilliseconds(999));
        await ChangeQa.SettleAsync(ct);
        Assert.Empty(pump.Signals);

        time.Advance(TimeSpan.FromMilliseconds(1));
        await pump.WaitForCountAsync(1, ct);

        Assert.Equal(ChangeQa.Start + ChangeQa.Quiet, Assert.Single(pump.Signals).AtUtc);
    }

    [Fact]
    public async Task ReadAllAsync_NotifyLongBeforeReaderStarts_SignalsImmediately()
    {
        var ct = TestContext.Current.CancellationToken;
        var (time, debouncer) = Create();

        debouncer.Notify(NetworkChangeKinds.Address);
        time.Advance(TimeSpan.FromSeconds(10));
        await using var pump = new SignalPump(debouncer, ct);
        await pump.WaitForCountAsync(1, ct);

        var signal = Assert.Single(pump.Signals);
        Assert.Equal(NetworkChangeKinds.Address, signal.Kinds);
        Assert.Equal(ChangeQa.Start.AddSeconds(10), signal.AtUtc);
    }

    [Fact]
    public async Task ReadAllAsync_ZeroQuietAndZeroCap_SignalsWithoutAdvancingTime()
    {
        var ct = TestContext.Current.CancellationToken;
        var (_, debouncer) = Create(TimeSpan.Zero, TimeSpan.Zero);
        await using var pump = new SignalPump(debouncer, ct);

        debouncer.Notify(NetworkChangeKinds.Route);
        await pump.WaitForCountAsync(1, ct);

        Assert.Equal(1, Assert.Single(pump.Signals).Generation);
    }

    [Fact]
    public async Task ReadAllAsync_CapShorterThanQuiet_CapWins()
    {
        var ct = TestContext.Current.CancellationToken;
        var (time, debouncer) = Create(TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(1));
        await using var pump = new SignalPump(debouncer, ct);

        debouncer.Notify(NetworkChangeKinds.Route);
        await ChangeQa.SettleAsync(ct);
        time.Advance(TimeSpan.FromMilliseconds(999));
        await ChangeQa.SettleAsync(ct);
        Assert.Empty(pump.Signals);

        time.Advance(TimeSpan.FromMilliseconds(1));
        await pump.WaitForCountAsync(1, ct);

        Assert.Equal(ChangeQa.Start.AddSeconds(1), Assert.Single(pump.Signals).AtUtc);
    }

    [Fact]
    public async Task ReadAllAsync_AlreadyCancelledToken_EndsWithoutThrowingOrSignalling()
    {
        var ct = TestContext.Current.CancellationToken;
        var (_, debouncer) = Create();
        debouncer.Notify(NetworkChangeKinds.Route);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var signals = new List<NetworkChangeSignal>();
        var ex = await Record.ExceptionAsync(async () =>
        {
            await foreach (var s in debouncer.ReadAllAsync(cts.Token))
            {
                signals.Add(s);
            }
        });

        Assert.Null(ex);
        Assert.Empty(signals);
        Assert.False(ct.IsCancellationRequested);
    }

    [Fact]
    public async Task Notify_AfterEnumerationCancelled_LateCallbacksAreHarmless()
    {
        var ct = TestContext.Current.CancellationToken;
        var (time, debouncer) = Create();
        var pump = new SignalPump(debouncer, ct);
        await ChangeQa.SettleAsync(ct);
        await pump.StopAsync();

        var ex = Record.Exception(() =>
        {
            for (var i = 0; i < 100_000; i++)
            {
                debouncer.Notify(NetworkChangeKinds.Route | NetworkChangeKinds.Address);
            }

            time.Advance(TimeSpan.FromMinutes(5));
        });

        Assert.Null(ex);
        Assert.Empty(pump.Signals);
    }

    [Fact]
    public async Task ReadAllAsync_ConsumerThrows_DebouncerServesNextEnumerationWithNextGeneration()
    {
        var ct = TestContext.Current.CancellationToken;
        var (time, debouncer) = Create();
        var firstGotSignal = new TaskCompletionSource<NetworkChangeSignal>(TaskCreationOptions.RunContinuationsAsynchronously);
        var failing = Task.Run(async () =>
        {
            await foreach (var s in debouncer.ReadAllAsync(ct))
            {
                firstGotSignal.SetResult(s);
                throw new InvalidOperationException("consumer failure");
            }
        }, CancellationToken.None);

        debouncer.Notify(NetworkChangeKinds.Route);
        await ChangeQa.SettleAsync(ct);
        time.Advance(ChangeQa.Quiet);
        var first = await ChangeQa.WithinBudget(firstGotSignal.Task, ct);
        await Assert.ThrowsAsync<InvalidOperationException>(() => failing.WaitAsync(ChangeQa.Budget, ct));

        await using var pump = new SignalPump(debouncer, ct);
        debouncer.Notify(NetworkChangeKinds.Interface);
        await ChangeQa.SettleAsync(ct);
        time.Advance(ChangeQa.Quiet);
        await pump.WaitForCountAsync(1, ct);

        Assert.Equal(1, first.Generation);
        var second = Assert.Single(pump.Signals);
        Assert.Equal(2, second.Generation);
        Assert.Equal(NetworkChangeKinds.Interface, second.Kinds);
    }

    [Fact]
    public async Task ReadAllAsync_CancelThenReenumerate_GenerationContinuesWithoutReset()
    {
        var ct = TestContext.Current.CancellationToken;
        var (time, debouncer) = Create();
        var firstPump = new SignalPump(debouncer, ct);
        debouncer.Notify(NetworkChangeKinds.Route);
        await ChangeQa.SettleAsync(ct);
        time.Advance(ChangeQa.Quiet);
        await firstPump.WaitForCountAsync(1, ct);
        await firstPump.StopAsync();

        await using var secondPump = new SignalPump(debouncer, ct);
        debouncer.Notify(NetworkChangeKinds.Route);
        await ChangeQa.SettleAsync(ct);
        time.Advance(ChangeQa.Quiet);
        await secondPump.WaitForCountAsync(1, ct);

        Assert.Equal(2, Assert.Single(secondPump.Signals).Generation);
    }

    [Fact]
    public async Task Notify_NoneInterleavedWithRealKinds_DoesNotExtendTheQuietWindow()
    {
        var ct = TestContext.Current.CancellationToken;
        var (time, debouncer) = Create();
        await using var pump = new SignalPump(debouncer, ct);

        debouncer.Notify(NetworkChangeKinds.Route);
        await ChangeQa.SettleAsync(ct);
        time.Advance(TimeSpan.FromMilliseconds(1500));
        debouncer.Notify(NetworkChangeKinds.None);
        await ChangeQa.SettleAsync(ct);
        time.Advance(TimeSpan.FromMilliseconds(500));
        await pump.WaitForCountAsync(1, ct);

        Assert.Equal(ChangeQa.Start + ChangeQa.Quiet, Assert.Single(pump.Signals).AtUtc);
    }
}

[Collection(ChangeMonitorSerialGroup.Name)]
[Trait("Category", "Integration")]
public sealed class ChangeMonitorEdgeTests
{
    // Read-only: the monitor registers OS change notifications (no elevation, no state change) and cancels them again.
    // The native callbacks are simulated through NotificationDispatch.Dispatch with the monitor's own context id.
    private static nint NextContextId()
    {
        var probe = NotificationDispatch.Register(new ChangeDebouncer(TimeProvider.System, ChangeQa.Quiet, ChangeQa.Max));
        NotificationDispatch.Unregister(probe);
        return probe + 1;
    }

    private static async Task<IAsyncEnumerator<NetworkChangeSignal>> StartAsync(NetworkChangeMonitor monitor, CancellationToken watch, CancellationToken test)
    {
        var e = monitor.WatchAsync(watch).GetAsyncEnumerator(watch);
        Assert.True(await ChangeQa.WithinBudget(e.MoveNextAsync().AsTask(), test));
        return e;
    }

    private static async Task EndAsync(IAsyncEnumerator<NetworkChangeSignal> e, CancellationTokenSource cts, CancellationToken test)
    {
        await cts.CancelAsync();
        var ended = await Record.ExceptionAsync(async () =>
        {
            while (await ChangeQa.WithinBudget(e.MoveNextAsync().AsTask(), test))
            {
            }
        });
        Assert.True(ended is null or OperationCanceledException, $"unexpected: {ended}");
        await e.DisposeAsync();
    }

    [Fact]
    public async Task WatchAsync_InitialSignal_CarriesGenerationZeroAndFakeNowAndNeverRepeats()
    {
        var ct = TestContext.Current.CancellationToken;
        var time = new FakeTimeProvider(ChangeQa.Start);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var monitor = new NetworkChangeMonitor(time);
        var e = monitor.WatchAsync(cts.Token).GetAsyncEnumerator(cts.Token);

        Assert.True(await ChangeQa.WithinBudget(e.MoveNextAsync().AsTask(), ct));
        var initial = e.Current;
        var rest = new List<NetworkChangeSignal>();
        var pending = e.MoveNextAsync().AsTask();
        time.Advance(TimeSpan.FromMinutes(1));
        await ChangeQa.SettleAsync(ct);
        await cts.CancelAsync();
        if (await ChangeQa.WithinBudget(pending, ct))
        {
            rest.Add(e.Current);
        }

        while (await ChangeQa.WithinBudget(e.MoveNextAsync().AsTask(), ct))
        {
            rest.Add(e.Current);
        }

        await e.DisposeAsync();

        Assert.Equal(new NetworkChangeSignal(0, NetworkChangeKinds.Initial, ChangeQa.Start), initial);
        // Anything after the Initial signal comes from real OS activity: numbered from 1, strictly increasing, never Initial.
        Assert.All(rest, s => Assert.False(s.Kinds.HasFlag(NetworkChangeKinds.Initial)));
        Assert.Equal(Enumerable.Range(1, rest.Count).Select(i => (long)i), rest.Select(s => s.Generation));
    }

    [Fact]
    public async Task WatchAsync_BurstOfSimulatedCallbacks_CoalescesIntoOneSignalAfterTwoSeconds()
    {
        var ct = TestContext.Current.CancellationToken;
        var time = new FakeTimeProvider(ChangeQa.Start);
        var ctx = NextContextId();
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var e = await StartAsync(new NetworkChangeMonitor(time), cts.Token, ct);
        var pending = e.MoveNextAsync().AsTask();

        NotificationDispatch.Dispatch(ctx, NetworkChangeKinds.Route);
        await ChangeQa.SettleAsync(ct);
        time.Advance(TimeSpan.FromMilliseconds(500));
        NotificationDispatch.Dispatch(ctx, NetworkChangeKinds.Interface);
        await ChangeQa.SettleAsync(ct);
        time.Advance(TimeSpan.FromMilliseconds(1999));
        await ChangeQa.SettleAsync(ct);
        Assert.False(pending.IsCompleted);

        time.Advance(ChangeQa.Max);
        Assert.True(await ChangeQa.WithinBudget(pending, ct));
        var signal = e.Current;

        Assert.Equal(1, signal.Generation);
        Assert.True(signal.Kinds.HasFlag(NetworkChangeKinds.Route | NetworkChangeKinds.Interface), signal.Kinds.ToString());
        Assert.False(signal.Kinds.HasFlag(NetworkChangeKinds.Initial));
        await EndAsync(e, cts, ct);
    }

    [Fact]
    public async Task WatchAsync_SimulatedCallbacksEverySecond_SignalIsCappedAtFourSeconds()
    {
        var ct = TestContext.Current.CancellationToken;
        var time = new FakeTimeProvider(ChangeQa.Start);
        var ctx = NextContextId();
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var e = await StartAsync(new NetworkChangeMonitor(time), cts.Token, ct);
        var pending = e.MoveNextAsync().AsTask();

        for (var i = 0; i < 3; i++)
        {
            NotificationDispatch.Dispatch(ctx, NetworkChangeKinds.Address);
            await ChangeQa.SettleAsync(ct);
            time.Advance(TimeSpan.FromSeconds(1));
            await ChangeQa.SettleAsync(ct);
        }

        Assert.False(pending.IsCompleted);
        NotificationDispatch.Dispatch(ctx, NetworkChangeKinds.Address);
        await ChangeQa.SettleAsync(ct);
        time.Advance(TimeSpan.FromSeconds(1));

        Assert.True(await ChangeQa.WithinBudget(pending, ct));
        Assert.Equal(1, e.Current.Generation);
        Assert.Equal(ChangeQa.Start.AddSeconds(4), e.Current.AtUtc);
        await EndAsync(e, cts, ct);
    }

    [Fact]
    public async Task WatchAsync_Cancelled_DeregistersAndLateCallbacksAreHarmless()
    {
        var ct = TestContext.Current.CancellationToken;
        var baseline = NotificationDispatch.Count;
        var time = new FakeTimeProvider(ChangeQa.Start);
        var ctx = NextContextId();
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var e = await StartAsync(new NetworkChangeMonitor(time), cts.Token, ct);
        Assert.Equal(baseline + 1, NotificationDispatch.Count);

        await EndAsync(e, cts, ct);
        var ex = Record.Exception(() =>
        {
            for (var i = 0; i < 1000; i++)
            {
                NotificationDispatch.Dispatch(ctx, NetworkChangeKinds.Route);
            }

            time.Advance(TimeSpan.FromMinutes(1));
        });

        Assert.Null(ex);
        Assert.Equal(baseline, NotificationDispatch.Count);
    }

    [Fact]
    public async Task WatchAsync_ConsumerThrows_DeregistersAndMonitorCanBeWatchedAgain()
    {
        var ct = TestContext.Current.CancellationToken;
        var baseline = NotificationDispatch.Count;
        var time = new FakeTimeProvider(ChangeQa.Start);
        var monitor = new NetworkChangeMonitor(time);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
        {
            await foreach (var s in monitor.WatchAsync(cts.Token))
            {
                Assert.Equal(0, s.Generation);
                throw new InvalidOperationException("consumer failure");
            }
        });
        Assert.Equal(baseline, NotificationDispatch.Count);

        var ctx = NextContextId();
        var e = await StartAsync(monitor, cts.Token, ct);
        var pending = e.MoveNextAsync().AsTask();
        NotificationDispatch.Dispatch(ctx, NetworkChangeKinds.Route);
        await ChangeQa.SettleAsync(ct);
        time.Advance(ChangeQa.Max);

        Assert.True(await ChangeQa.WithinBudget(pending, ct));
        Assert.Equal(1, e.Current.Generation);
        await EndAsync(e, cts, ct);
        Assert.Equal(baseline, NotificationDispatch.Count);
    }

    [Fact]
    public async Task WatchAsync_FailedSecondEnumeration_DoesNotReleaseTheActiveFlagOfTheFirst()
    {
        var ct = TestContext.Current.CancellationToken;
        var baseline = NotificationDispatch.Count;
        var monitor = new NetworkChangeMonitor(new FakeTimeProvider(ChangeQa.Start));
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var first = await StartAsync(monitor, cts.Token, ct);

        for (var attempt = 0; attempt < 2; attempt++)
        {
            await using var rejected = monitor.WatchAsync(cts.Token).GetAsyncEnumerator(cts.Token);
            await Assert.ThrowsAsync<InvalidOperationException>(async () => await rejected.MoveNextAsync());
        }

        Assert.Equal(baseline + 1, NotificationDispatch.Count);
        await EndAsync(first, cts, ct);
        Assert.Equal(baseline, NotificationDispatch.Count);

        using var cts2 = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var again = await StartAsync(monitor, cts2.Token, ct);
        await EndAsync(again, cts2, ct);
    }

    [Fact]
    public async Task WatchAsync_DisposedBeforeFirstMove_RegistersNothingAndMonitorStaysUsable()
    {
        var ct = TestContext.Current.CancellationToken;
        var baseline = NotificationDispatch.Count;
        var monitor = new NetworkChangeMonitor(new FakeTimeProvider(ChangeQa.Start));
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);

        await monitor.WatchAsync(cts.Token).GetAsyncEnumerator(cts.Token).DisposeAsync();
        Assert.Equal(baseline, NotificationDispatch.Count);

        var e = await StartAsync(monitor, cts.Token, ct);
        await EndAsync(e, cts, ct);
        Assert.Equal(baseline, NotificationDispatch.Count);
    }

    [Fact]
    public async Task WatchAsync_ConsumerDisposesEarlyWithoutCancelling_DeregistersAndFreesTheMonitor()
    {
        var ct = TestContext.Current.CancellationToken;
        var baseline = NotificationDispatch.Count;
        var monitor = new NetworkChangeMonitor(new FakeTimeProvider(ChangeQa.Start));
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);

        var e = await StartAsync(monitor, cts.Token, ct);
        await e.DisposeAsync();
        Assert.Equal(baseline, NotificationDispatch.Count);

        var again = await StartAsync(monitor, cts.Token, ct);
        await EndAsync(again, cts, ct);
    }

    [Fact]
    public async Task WatchAsync_AlreadyCancelledToken_YieldsOnlyTheInitialSignalThenEndsAndDeregisters()
    {
        var ct = TestContext.Current.CancellationToken;
        var baseline = NotificationDispatch.Count;
        var monitor = new NetworkChangeMonitor(new FakeTimeProvider(ChangeQa.Start));
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var signals = new List<NetworkChangeSignal>();
        var ex = await Record.ExceptionAsync(async () =>
        {
            await foreach (var s in monitor.WatchAsync(cts.Token))
            {
                signals.Add(s);
            }
        });

        Assert.True(ex is null or OperationCanceledException, $"unexpected: {ex}");
        Assert.All(signals, s => Assert.Equal(NetworkChangeKinds.Initial, s.Kinds));
        Assert.True(signals.Count <= 1);
        Assert.Equal(baseline, NotificationDispatch.Count);
        Assert.False(ct.IsCancellationRequested);
    }

    [Fact]
    public async Task WatchAsync_FifteenStartStopCycles_LeaveNoRegistrationBehind()
    {
        var ct = TestContext.Current.CancellationToken;
        var baseline = NotificationDispatch.Count;
        var monitor = new NetworkChangeMonitor(new FakeTimeProvider(ChangeQa.Start));

        for (var i = 0; i < 15; i++)
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            var e = await StartAsync(monitor, cts.Token, ct);
            Assert.Equal(baseline + 1, NotificationDispatch.Count);
            await EndAsync(e, cts, ct);
        }

        Assert.Equal(baseline, NotificationDispatch.Count);
    }

    [Fact]
    public async Task Dispatch_RegisteredDebouncer_ReceivesKindsUntilUnregistered()
    {
        var ct = TestContext.Current.CancellationToken;
        var time = new FakeTimeProvider(ChangeQa.Start);
        var debouncer = new ChangeDebouncer(time, ChangeQa.Quiet, ChangeQa.Max);
        await using var pump = new SignalPump(debouncer, ct);
        var id = NotificationDispatch.Register(debouncer);

        NotificationDispatch.Dispatch(id, NetworkChangeKinds.Address);
        await ChangeQa.SettleAsync(ct);
        time.Advance(ChangeQa.Quiet);
        await pump.WaitForCountAsync(1, ct);

        NotificationDispatch.Unregister(id);
        NotificationDispatch.Dispatch(id, NetworkChangeKinds.Route);
        await ChangeQa.SettleAsync(ct);
        time.Advance(TimeSpan.FromMinutes(1));
        await ChangeQa.SettleAsync(ct);

        Assert.Equal(NetworkChangeKinds.Address, Assert.Single(pump.Signals).Kinds);
    }

    [Fact]
    public void Register_Repeatedly_YieldsUniqueIncreasingIdsAndUnregisterIsIdempotent()
    {
        var baseline = NotificationDispatch.Count;
        var debouncer = new ChangeDebouncer(TimeProvider.System, ChangeQa.Quiet, ChangeQa.Max);
        var ids = Enumerable.Range(0, 50).Select(_ => NotificationDispatch.Register(debouncer)).ToArray();

        Assert.Equal(baseline + 50, NotificationDispatch.Count);
        Assert.Equal(ids.Length, ids.Distinct().Count());
        Assert.Equal(ids.OrderBy(i => i), ids);
        Assert.All(ids, id => Assert.True(id > 0));

        var ex = Record.Exception(() =>
        {
            foreach (var id in ids)
            {
                NotificationDispatch.Unregister(id);
                NotificationDispatch.Unregister(id);
            }

            NotificationDispatch.Unregister(0);
            NotificationDispatch.Unregister(-5);
        });

        Assert.Null(ex);
        Assert.Equal(baseline, NotificationDispatch.Count);
    }

    [Fact]
    public async Task Dispatch_ConcurrentRegisterUnregisterAndDispatch_NeverThrowsAndLeavesNoEntries()
    {
        var ct = TestContext.Current.CancellationToken;
        var baseline = NotificationDispatch.Count;
        var debouncer = new ChangeDebouncer(TimeProvider.System, ChangeQa.Quiet, ChangeQa.Max);
        var shared = NotificationDispatch.Register(debouncer);

        var workers = Enumerable.Range(0, 8).Select(w => Task.Run(() =>
        {
            for (var i = 0; i < 5000; i++)
            {
                var id = NotificationDispatch.Register(debouncer);
                NotificationDispatch.Dispatch(id, NetworkChangeKinds.Route);
                NotificationDispatch.Dispatch(shared, (NetworkChangeKinds)(1 << (w % 5)));
                NotificationDispatch.Unregister(id);
                NotificationDispatch.Dispatch(id, NetworkChangeKinds.Interface);
            }
        }, ct)).ToArray();

        var ex = await Record.ExceptionAsync(() => Task.WhenAll(workers).WaitAsync(ChangeQa.Budget, ct));
        NotificationDispatch.Unregister(shared);

        Assert.Null(ex);
        Assert.Equal(baseline, NotificationDispatch.Count);
    }
}
