using Microsoft.Extensions.Time.Testing;
using Ntm.Ui.Infrastructure;

namespace Ntm.Ui.Tests;

public sealed class RefreshSchedulerTests
{
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan Wait = TimeSpan.FromSeconds(5);

    // Counts invocations and lets a test wait for the next one.
    private sealed class Probe : IDisposable
    {
        private readonly SemaphoreSlim _signal = new(0);
        private int _count;

        public int Count => Volatile.Read(ref _count);

        public void Dispose() => _signal.Dispose();

        public Task Refresh(CancellationToken ct)
        {
            Interlocked.Increment(ref _count);
            _signal.Release();
            return Task.CompletedTask;
        }

        public Task<bool> WaitOneAsync() => _signal.WaitAsync(Wait, TestContext.Current.CancellationToken);
    }

    // Lets the scheduler loop run and drain pending ticks after a time advance.
    private static Task SettleAsync() => Task.Delay(100);

    [Fact]
    public async Task Start_NoTimeElapsed_DoesNotRefresh()
    {
        var time = new FakeTimeProvider();
        using var probe = new Probe();
        var scheduler = new RefreshScheduler(time, Interval);

        scheduler.Start(probe.Refresh);
        time.Advance(Interval - TimeSpan.FromSeconds(1));
        await SettleAsync();

        Assert.Equal(0, probe.Count);
        scheduler.Stop();
    }

    [Fact]
    public async Task Start_IntervalElapsed_RefreshesOncePerInterval()
    {
        var time = new FakeTimeProvider();
        using var probe = new Probe();
        var scheduler = new RefreshScheduler(time, Interval);
        scheduler.Start(probe.Refresh);

        time.Advance(Interval);
        Assert.True(await probe.WaitOneAsync());
        time.Advance(Interval);
        Assert.True(await probe.WaitOneAsync());
        await SettleAsync();

        Assert.Equal(2, probe.Count);
        scheduler.Stop();
    }

    [Fact]
    public async Task Stop_AfterStart_NoMoreRefreshes()
    {
        var time = new FakeTimeProvider();
        using var probe = new Probe();
        var scheduler = new RefreshScheduler(time, Interval);
        scheduler.Start(probe.Refresh);
        time.Advance(Interval);
        Assert.True(await probe.WaitOneAsync());

        scheduler.Stop();
        time.Advance(Interval);
        time.Advance(Interval);
        await SettleAsync();

        Assert.Equal(1, probe.Count);
    }

    [Fact]
    public async Task Stop_WithoutStart_IsNoOp()
    {
        var scheduler = new RefreshScheduler(new FakeTimeProvider(), Interval);

        scheduler.Stop();
        scheduler.Stop();

        await SettleAsync();
    }

    [Fact]
    public async Task Stop_WhileRefreshRunning_CancelsToken()
    {
        var time = new FakeTimeProvider();
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var cancelled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var scheduler = new RefreshScheduler(time, Interval);
        scheduler.Start(async ct =>
        {
            started.SetResult();
            try
            {
                await Task.Delay(Timeout.Infinite, ct);
            }
            catch (OperationCanceledException)
            {
                cancelled.SetResult();
            }
        });
        time.Advance(Interval);
        await started.Task.WaitAsync(Wait, TestContext.Current.CancellationToken);

        scheduler.Stop();

        await cancelled.Task.WaitAsync(Wait, TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task Start_PreviousRefreshStillRunning_SkipsTick()
    {
        var time = new FakeTimeProvider();
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var entered = new SemaphoreSlim(0);
        var calls = 0;
        var scheduler = new RefreshScheduler(time, Interval);
        scheduler.Start(async _ =>
        {
            Interlocked.Increment(ref calls);
            entered.Release();
            await release.Task;
        });

        time.Advance(Interval);
        Assert.True(await entered.WaitAsync(Wait, TestContext.Current.CancellationToken));
        time.Advance(Interval);
        time.Advance(Interval);
        await SettleAsync();

        Assert.Equal(1, Volatile.Read(ref calls));

        release.SetResult();
        await SettleAsync();
        time.Advance(Interval);
        Assert.True(await entered.WaitAsync(Wait, TestContext.Current.CancellationToken));
        Assert.Equal(2, Volatile.Read(ref calls));
        scheduler.Stop();
    }

    [Fact]
    public async Task Start_RefreshThrows_KeepsTicking()
    {
        var time = new FakeTimeProvider();
        using var probe = new Probe();
        var scheduler = new RefreshScheduler(time, Interval);
        scheduler.Start(ct =>
        {
            _ = probe.Refresh(ct);
            throw new InvalidOperationException("boom");
        });

        time.Advance(Interval);
        Assert.True(await probe.WaitOneAsync());
        await SettleAsync();
        time.Advance(Interval);
        Assert.True(await probe.WaitOneAsync());

        scheduler.Stop();
    }

    [Fact]
    public async Task Start_CalledAgain_ReplacesPreviousSchedule()
    {
        var time = new FakeTimeProvider();
        using var first = new Probe();
        using var second = new Probe();
        var scheduler = new RefreshScheduler(time, Interval);
        scheduler.Start(first.Refresh);
        scheduler.Start(second.Refresh);

        time.Advance(Interval);
        Assert.True(await second.WaitOneAsync());
        await SettleAsync();

        Assert.Equal(0, first.Count);
        Assert.Equal(1, second.Count);
        scheduler.Stop();
    }

    [Fact]
    public void Constructor_NonPositiveInterval_Throws()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new RefreshScheduler(new FakeTimeProvider(), TimeSpan.Zero));
    }
}
