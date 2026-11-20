using Ntm.Core.Inventory;
using Ntm.Windows.Notifications;

namespace Ntm.Windows.IntegrationTests.Notifications;

// Read-only: registers the OS change notifications (no elevation, no state change) and cancels them again.
[Trait("Category", "Integration")]
public sealed class NetworkChangeMonitorLiveTests
{
    private static readonly TimeSpan FirstItemBudget = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan CancelBudget = TimeSpan.FromSeconds(2);

    [Fact]
    public async Task WatchAsync_FirstItem_IsInitialGenerationZeroWithinOneSecond()
    {
        var monitor = new NetworkChangeMonitor(TimeProvider.System);
        using var cts = new CancellationTokenSource();
        await using var e = monitor.WatchAsync(cts.Token).GetAsyncEnumerator(cts.Token);

        var moved = await e.MoveNextAsync().AsTask().WaitAsync(FirstItemBudget, TestContext.Current.CancellationToken);

        Assert.True(moved);
        Assert.Equal(0, e.Current.Generation);
        Assert.Equal(NetworkChangeKinds.Initial, e.Current.Kinds);
        await cts.CancelAsync();
    }

    [Fact]
    public async Task WatchAsync_Cancelled_CompletesWithinTwoSecondsAndRemovesDispatchEntry()
    {
        var monitor = new NetworkChangeMonitor(TimeProvider.System);
        using var cts = new CancellationTokenSource();
        await using var e = monitor.WatchAsync(cts.Token).GetAsyncEnumerator(cts.Token);
        Assert.True(await e.MoveNextAsync().AsTask().WaitAsync(FirstItemBudget, TestContext.Current.CancellationToken));
        Assert.True(NotificationDispatch.Count > 0);

        var pending = e.MoveNextAsync().AsTask();
        await cts.CancelAsync();
        var ended = await Record.ExceptionAsync(() => pending.WaitAsync(CancelBudget, TestContext.Current.CancellationToken));

        Assert.True(ended is null or OperationCanceledException, $"unexpected: {ended}");
        Assert.Equal(0, NotificationDispatch.Count);
    }

    [Fact]
    public void Dispatch_UnknownContext_DoesNotThrow()
    {
        var ex = Record.Exception(() =>
        {
            NotificationDispatch.Dispatch(nint.MaxValue, NetworkChangeKinds.Route);
            NotificationDispatch.Dispatch(0, NetworkChangeKinds.Interface);
            NotificationDispatch.Dispatch(-1, NetworkChangeKinds.Address);
        });

        Assert.Null(ex);
    }

    [Fact]
    public async Task WatchAsync_SecondConcurrentEnumeration_ThrowsInvalidOperation()
    {
        var monitor = new NetworkChangeMonitor(TimeProvider.System);
        using var cts = new CancellationTokenSource();
        await using var first = monitor.WatchAsync(cts.Token).GetAsyncEnumerator(cts.Token);
        Assert.True(await first.MoveNextAsync().AsTask().WaitAsync(FirstItemBudget, TestContext.Current.CancellationToken));

        await using var second = monitor.WatchAsync(cts.Token).GetAsyncEnumerator(cts.Token);
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await second.MoveNextAsync());

        await cts.CancelAsync();
    }

    [Fact]
    public async Task WatchAsync_AfterPreviousEnumerationEnded_CanWatchAgain()
    {
        var monitor = new NetworkChangeMonitor(TimeProvider.System);
        for (var i = 0; i < 2; i++)
        {
            using var cts = new CancellationTokenSource();
            await using var e = monitor.WatchAsync(cts.Token).GetAsyncEnumerator(cts.Token);
            Assert.True(await e.MoveNextAsync().AsTask().WaitAsync(FirstItemBudget, TestContext.Current.CancellationToken));
            await cts.CancelAsync();
        }

        Assert.Equal(0, NotificationDispatch.Count);
    }
}
