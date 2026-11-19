using Ntm.Core.Codes;
using Ntm.Service.Orchestration;

namespace Ntm.Service.Tests.Orchestration;

public class TriggerInboxTests
{
    private static readonly TimeSpan Short = TimeSpan.FromMilliseconds(100);

    [Fact]
    public async Task WaitAsync_PostedBeforeWait_ReturnsImmediately()
    {
        var inbox = new TriggerInbox();
        inbox.Post(TriggerKind.Start);

        var batch = await inbox.WaitAsync(TestContext.Current.CancellationToken);

        Assert.Equal(TriggerKind.Start, batch.Kinds);
        Assert.Empty(batch.ReloadWaiters);
    }

    [Fact]
    public async Task WaitAsync_RepeatedPosts_CoalesceIntoOneBatchAndClear()
    {
        var inbox = new TriggerInbox();
        inbox.Post(TriggerKind.PolicyPoll);
        inbox.Post(TriggerKind.PolicyPoll);
        inbox.Post(TriggerKind.PolicyPoll);

        var first = await inbox.WaitAsync(TestContext.Current.CancellationToken);
        Assert.Equal(TriggerKind.PolicyPoll, first.Kinds);

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        cts.CancelAfter(Short);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await inbox.WaitAsync(cts.Token));
    }

    [Fact]
    public async Task WaitAsync_DifferentKinds_AreOredTogether()
    {
        var inbox = new TriggerInbox();
        inbox.Post(TriggerKind.Resumed);
        inbox.Post(TriggerKind.Expiry);
        inbox.Post(TriggerKind.VpnConfirm);

        var batch = await inbox.WaitAsync(TestContext.Current.CancellationToken);

        Assert.Equal(TriggerKind.Resumed | TriggerKind.Expiry | TriggerKind.VpnConfirm, batch.Kinds);
    }

    [Fact]
    public async Task Post_NoneKind_DoesNotWakeReader()
    {
        var inbox = new TriggerInbox();
        var wait = inbox.WaitAsync(TestContext.Current.CancellationToken).AsTask();

        inbox.Post(TriggerKind.None);
        await Task.Delay(Short, TestContext.Current.CancellationToken);
        Assert.False(wait.IsCompleted);

        inbox.Post(TriggerKind.Start);
        var batch = await wait;
        Assert.Equal(TriggerKind.Start, batch.Kinds);
    }

    [Fact]
    public async Task WaitAsync_PendingReader_IsWokenByPost()
    {
        var inbox = new TriggerInbox();
        var wait = inbox.WaitAsync(TestContext.Current.CancellationToken).AsTask();
        Assert.False(wait.IsCompleted);

        inbox.Post(TriggerKind.Suspended);

        var batch = await wait.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
        Assert.Equal(TriggerKind.Suspended, batch.Kinds);
    }

    [Fact]
    public async Task Post_NetworkChangedWithGenerations_KeepsMaxGeneration()
    {
        var inbox = new TriggerInbox();
        inbox.Post(TriggerKind.NetworkChanged, 5);
        inbox.Post(TriggerKind.NetworkChanged, 9);
        inbox.Post(TriggerKind.NetworkChanged, 7);

        var batch = await inbox.WaitAsync(TestContext.Current.CancellationToken);

        Assert.Equal(TriggerKind.NetworkChanged, batch.Kinds);
        Assert.Equal(9, batch.NetworkGeneration);
    }

    [Fact]
    public async Task WaitAsync_GenerationIsNotResetBetweenBatches()
    {
        var inbox = new TriggerInbox();
        inbox.Post(TriggerKind.NetworkChanged, 12);
        await inbox.WaitAsync(TestContext.Current.CancellationToken);

        inbox.Post(TriggerKind.Resumed);
        var batch = await inbox.WaitAsync(TestContext.Current.CancellationToken);

        Assert.Equal(TriggerKind.Resumed, batch.Kinds);
        Assert.Equal(12, batch.NetworkGeneration);
    }

    [Fact]
    public async Task RequestReloadAsync_AddsPolicyReloadAndDeliversWaiterInBatch()
    {
        var inbox = new TriggerInbox();
        var request = inbox.RequestReloadAsync(TestContext.Current.CancellationToken);

        var batch = await inbox.WaitAsync(TestContext.Current.CancellationToken);

        Assert.Equal(TriggerKind.PolicyReload, batch.Kinds);
        var waiter = Assert.Single(batch.ReloadWaiters);
        Assert.False(request.IsCompleted);

        var outcome = new PolicyReloadOutcome(true, "corp-policy", 7, NtmStatusCode.Ok);
        waiter.SetResult(outcome);
        Assert.Equal(outcome, await request);
    }

    [Fact]
    public async Task RequestReloadAsync_ConcurrentRequests_AllWaitersShareOneBatch()
    {
        var inbox = new TriggerInbox();
        var a = inbox.RequestReloadAsync(TestContext.Current.CancellationToken);
        var b = inbox.RequestReloadAsync(TestContext.Current.CancellationToken);
        inbox.Post(TriggerKind.PolicyPoll);

        var batch = await inbox.WaitAsync(TestContext.Current.CancellationToken);

        Assert.Equal(TriggerKind.PolicyReload | TriggerKind.PolicyPoll, batch.Kinds);
        Assert.Equal(2, batch.ReloadWaiters.Count);
        var outcome = new PolicyReloadOutcome(false, null, null, NtmStatusCode.PolicyInvalid);
        foreach (var w in batch.ReloadWaiters)
        {
            w.SetResult(outcome);
        }

        Assert.Equal(outcome, await a);
        Assert.Equal(outcome, await b);
    }

    [Fact]
    public async Task RequestReloadAsync_WaitersAreClearedAfterDelivery()
    {
        var inbox = new TriggerInbox();
        _ = inbox.RequestReloadAsync(TestContext.Current.CancellationToken);
        await inbox.WaitAsync(TestContext.Current.CancellationToken);

        inbox.Post(TriggerKind.PolicyReload);
        var batch = await inbox.WaitAsync(TestContext.Current.CancellationToken);

        Assert.Empty(batch.ReloadWaiters);
    }

    [Fact]
    public async Task RequestReloadAsync_CancelledWhileWaiting_CancelsTaskAndDropsWaiter()
    {
        var inbox = new TriggerInbox();
        using var cts = new CancellationTokenSource();
        var request = inbox.RequestReloadAsync(cts.Token);
        var survivor = inbox.RequestReloadAsync(TestContext.Current.CancellationToken);

        await cts.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => request);

        var batch = await inbox.WaitAsync(TestContext.Current.CancellationToken);
        var waiter = Assert.Single(batch.ReloadWaiters);
        var outcome = new PolicyReloadOutcome(true, "p", 1, NtmStatusCode.Ok);
        waiter.SetResult(outcome);
        Assert.Equal(outcome, await survivor);
    }

    [Fact]
    public async Task RequestReloadAsync_AlreadyCancelled_ThrowsAndPostsNothing()
    {
        var inbox = new TriggerInbox();
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => inbox.RequestReloadAsync(cts.Token));

        inbox.Post(TriggerKind.Start);
        var batch = await inbox.WaitAsync(TestContext.Current.CancellationToken);
        Assert.Equal(TriggerKind.Start, batch.Kinds);
        Assert.Empty(batch.ReloadWaiters);
    }

    [Fact]
    public async Task WaitAsync_Cancelled_ThrowsAndInboxStaysUsable()
    {
        var inbox = new TriggerInbox();
        using var cts = new CancellationTokenSource();
        var wait = inbox.WaitAsync(cts.Token).AsTask();

        await cts.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => wait);

        inbox.Post(TriggerKind.Start);
        var batch = await inbox.WaitAsync(TestContext.Current.CancellationToken);
        Assert.Equal(TriggerKind.Start, batch.Kinds);
    }

    [Fact]
    public async Task WaitAsync_AlreadyCancelledWithPending_ThrowsAndKeepsPending()
    {
        var inbox = new TriggerInbox();
        inbox.Post(TriggerKind.Start);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await inbox.WaitAsync(cts.Token));

        var batch = await inbox.WaitAsync(TestContext.Current.CancellationToken);
        Assert.Equal(TriggerKind.Start, batch.Kinds);
    }

    [Fact]
    public async Task WaitAsync_SecondConcurrentReader_Throws()
    {
        var inbox = new TriggerInbox();
        var first = inbox.WaitAsync(TestContext.Current.CancellationToken).AsTask();

        await Assert.ThrowsAsync<InvalidOperationException>(async () => await inbox.WaitAsync(TestContext.Current.CancellationToken));

        inbox.Post(TriggerKind.Start);
        Assert.Equal(TriggerKind.Start, (await first).Kinds);
    }

    [Fact]
    public async Task Post_ConcurrentPosters_NothingIsLost()
    {
        var inbox = new TriggerInbox();
        var kinds = new[]
        {
            TriggerKind.Start, TriggerKind.PolicyReload, TriggerKind.PolicyPoll, TriggerKind.NetworkChanged,
            TriggerKind.Resumed, TriggerKind.Suspended, TriggerKind.VpnConfirm, TriggerKind.Expiry,
        };
        var expected = kinds.Aggregate(TriggerKind.None, (acc, k) => acc | k);
        const int generations = 500;
        var maxGeneration = (long)kinds.Length * generations;

        var posters = kinds.Select((k, i) => Task.Run(() =>
        {
            for (var g = 1; g <= generations; g++)
            {
                inbox.Post(k);
                inbox.Post(TriggerKind.NetworkChanged, ((long)i * generations) + g);
            }
        }, TestContext.Current.CancellationToken)).ToArray();

        var seen = TriggerKind.None;
        long generation = 0;
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        cts.CancelAfter(TimeSpan.FromSeconds(30));
        var all = Task.WhenAll(posters);
        while (seen != expected || generation < maxGeneration)
        {
            var batch = await inbox.WaitAsync(cts.Token);
            seen |= batch.Kinds;
            generation = Math.Max(generation, batch.NetworkGeneration);
        }

        await all;
        Assert.Equal(expected, seen);
        Assert.Equal(maxGeneration, generation);
    }
}
