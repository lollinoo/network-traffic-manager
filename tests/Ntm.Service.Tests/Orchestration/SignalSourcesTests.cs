using System.Globalization;
using System.Runtime.CompilerServices;
using System.ServiceProcess;
using System.Text;
using System.Threading.Channels;
using Microsoft.Extensions.Time.Testing;
using Ntm.Core.Inventory;
using Ntm.Core.Policy;
using Ntm.Core.Ports;
using Ntm.Service.Orchestration;

namespace Ntm.Service.Tests.Orchestration;

public class SignalSourcesTests
{
    private static readonly TimeSpan Debounce = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan PollInterval = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan RestartDelay = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(10);
    private static readonly DateTimeOffset Now = new(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);

    // ---- PowerSignalSource ----

    [Theory]
    [InlineData(PowerBroadcastStatus.QuerySuspend)]
    [InlineData(PowerBroadcastStatus.Suspend)]
    public async Task Post_Suspend_PostsSuspendedImmediately(PowerBroadcastStatus status)
    {
        var (inbox, time) = Start();
        using var power = new PowerSignalSource(inbox, time, Debounce);

        power.Post(status);

        Assert.Equal(TriggerKind.Suspended, (await Drain(inbox))?.Kinds);
    }

    [Theory]
    [InlineData(PowerBroadcastStatus.ResumeSuspend)]
    [InlineData(PowerBroadcastStatus.ResumeAutomatic)]
    public async Task Post_Resume_PostsResumedOnlyAfterDebounce(PowerBroadcastStatus status)
    {
        var (inbox, time) = Start();
        using var power = new PowerSignalSource(inbox, time, Debounce);

        power.Post(status);
        time.Advance(Debounce - TimeSpan.FromMilliseconds(1));
        Assert.Null(await Drain(inbox));

        time.Advance(TimeSpan.FromMilliseconds(1));
        Assert.Equal(TriggerKind.Resumed, (await Drain(inbox))?.Kinds);
    }

    [Fact]
    public async Task Post_ResumeBurst_CoalescesIntoOneResumed()
    {
        var (inbox, time) = Start();
        using var power = new PowerSignalSource(inbox, time, Debounce);

        power.Post(PowerBroadcastStatus.ResumeAutomatic);
        time.Advance(TimeSpan.FromSeconds(1.5));
        power.Post(PowerBroadcastStatus.ResumeSuspend);
        time.Advance(TimeSpan.FromSeconds(1.5));
        Assert.Null(await Drain(inbox));

        time.Advance(TimeSpan.FromSeconds(0.5));
        Assert.Equal(TriggerKind.Resumed, (await Drain(inbox))?.Kinds);
        time.Advance(TimeSpan.FromMinutes(1));
        Assert.Null(await Drain(inbox));
    }

    [Fact]
    public async Task Post_SuspendWhileResumeDebouncing_CancelsTheResume()
    {
        var (inbox, time) = Start();
        using var power = new PowerSignalSource(inbox, time, Debounce);

        power.Post(PowerBroadcastStatus.ResumeSuspend);
        time.Advance(TimeSpan.FromSeconds(1));
        power.Post(PowerBroadcastStatus.Suspend);
        time.Advance(TimeSpan.FromMinutes(1));

        Assert.Equal(TriggerKind.Suspended, (await Drain(inbox))?.Kinds);
    }

    [Theory]
    [InlineData(PowerBroadcastStatus.PowerStatusChange)]
    [InlineData(PowerBroadcastStatus.BatteryLow)]
    [InlineData(PowerBroadcastStatus.QuerySuspendFailed)]
    [InlineData((PowerBroadcastStatus)12345)]
    public async Task Post_UnrelatedStatus_PostsNothing(PowerBroadcastStatus status)
    {
        var (inbox, time) = Start();
        using var power = new PowerSignalSource(inbox, time, Debounce);

        power.Post(status);
        time.Advance(TimeSpan.FromMinutes(1));

        Assert.Null(await Drain(inbox));
    }

    [Fact]
    public async Task Post_AfterDispose_DoesNotThrowAndPostsNothing()
    {
        var (inbox, time) = Start();
        var power = new PowerSignalSource(inbox, time, Debounce);
        power.Post(PowerBroadcastStatus.ResumeSuspend);
        power.Dispose();

        power.Post(PowerBroadcastStatus.Suspend);
        time.Advance(TimeSpan.FromMinutes(1));

        Assert.Null(await Drain(inbox));
    }

    // ---- ExpiryScheduler ----

    [Fact]
    public async Task Rearm_MultipleDeadlines_FiresAtTheEarliestFutureOne()
    {
        var (inbox, time) = Start();
        using var scheduler = new ExpiryScheduler(inbox, time);
        var policy = Policy(Now.AddHours(10), Exception("r1", "192.0.2.0/26", Now.AddHours(-1), Now.AddHours(5)),
            Exception("r2", "192.0.2.64/26", Now.AddHours(2), Now.AddHours(8)));

        scheduler.Rearm(policy, Now);
        time.Advance(TimeSpan.FromHours(2) - TimeSpan.FromSeconds(1));
        Assert.Null(await Drain(inbox));

        time.Advance(TimeSpan.FromSeconds(1));
        Assert.Equal(TriggerKind.Expiry, (await Drain(inbox))?.Kinds);
    }

    [Fact]
    public async Task Rearm_PastDeadlinesAreIgnored()
    {
        var (inbox, time) = Start();
        using var scheduler = new ExpiryScheduler(inbox, time);
        var policy = Policy(Now.AddHours(10), Exception("r1", "192.0.2.0/26", Now.AddHours(-3), Now.AddHours(4)));

        scheduler.Rearm(policy, Now);
        time.Advance(TimeSpan.FromHours(4) - TimeSpan.FromSeconds(1));
        Assert.Null(await Drain(inbox));

        time.Advance(TimeSpan.FromSeconds(1));
        Assert.Equal(TriggerKind.Expiry, (await Drain(inbox))?.Kinds);
    }

    [Fact]
    public async Task Rearm_AfterFiring_ArmsTheNextDeadline()
    {
        var (inbox, time) = Start();
        using var scheduler = new ExpiryScheduler(inbox, time);
        var policy = Policy(Now.AddHours(10), Exception("r1", "192.0.2.0/26", Now.AddHours(-1), Now.AddHours(3)));

        scheduler.Rearm(policy, Now);
        time.Advance(TimeSpan.FromHours(3));
        Assert.Equal(TriggerKind.Expiry, (await Drain(inbox))?.Kinds);

        // The timer is one-shot: nothing fires again until the orchestrator rearms.
        time.Advance(TimeSpan.FromHours(1));
        Assert.Null(await Drain(inbox));

        scheduler.Rearm(policy, time.GetUtcNow());
        time.Advance(TimeSpan.FromHours(6) + TimeSpan.FromSeconds(1));
        Assert.Equal(TriggerKind.Expiry, (await Drain(inbox))?.Kinds);
    }

    [Fact]
    public async Task Rearm_NewPolicy_ReplacesThePreviousDeadline()
    {
        var (inbox, time) = Start();
        using var scheduler = new ExpiryScheduler(inbox, time);
        scheduler.Rearm(Policy(Now.AddHours(1)), Now);

        scheduler.Rearm(Policy(Now.AddHours(5)), Now);
        time.Advance(TimeSpan.FromHours(4));
        Assert.Null(await Drain(inbox));

        time.Advance(TimeSpan.FromHours(1));
        Assert.Equal(TriggerKind.Expiry, (await Drain(inbox))?.Kinds);
    }

    [Fact]
    public async Task Rearm_NullPolicy_Disarms()
    {
        var (inbox, time) = Start();
        using var scheduler = new ExpiryScheduler(inbox, time);
        scheduler.Rearm(Policy(Now.AddHours(1)), Now);

        scheduler.Rearm(null, Now);
        time.Advance(TimeSpan.FromDays(1));

        Assert.Null(await Drain(inbox));
    }

    [Fact]
    public async Task Rearm_NoFutureDeadline_Disarms()
    {
        var (inbox, time) = Start();
        using var scheduler = new ExpiryScheduler(inbox, time);
        scheduler.Rearm(Policy(Now.AddHours(1)), Now);

        scheduler.Rearm(Policy(Now.AddHours(1)), Now.AddHours(2));
        time.Advance(TimeSpan.FromDays(1));

        Assert.Null(await Drain(inbox));
    }

    [Fact]
    public async Task Rearm_DeadlineBeyondTimerLimit_StillWakesUpWithinTheLimit()
    {
        var (inbox, time) = Start();
        using var scheduler = new ExpiryScheduler(inbox, time);

        scheduler.Rearm(Policy(Now.AddDays(400)), Now);
        time.Advance(TimeSpan.FromDays(30));

        Assert.Equal(TriggerKind.Expiry, (await Drain(inbox))?.Kinds);
    }

    [Fact]
    public async Task Rearm_AfterDispose_DoesNotThrowAndPostsNothing()
    {
        var (inbox, time) = Start();
        var scheduler = new ExpiryScheduler(inbox, time);
        scheduler.Dispose();

        scheduler.Rearm(Policy(Now.AddHours(1)), Now);
        time.Advance(TimeSpan.FromDays(1));

        Assert.Null(await Drain(inbox));
    }

    // ---- NetworkChangePump ----

    [Fact]
    public async Task Pump_Signals_AreForwardedWithTheirGeneration()
    {
        var (inbox, time) = Start();
        var source = new ScriptedChangeSource();
        using var pump = new NetworkChangePump(source, inbox, time, RestartDelay);
        await pump.StartAsync(TestContext.Current.CancellationToken);

        source.Signal(3);
        var first = await Next(inbox);
        source.Signal(7);
        var second = await Next(inbox);

        Assert.Equal(TriggerKind.NetworkChanged, first.Kinds);
        Assert.Equal(3, first.NetworkGeneration);
        Assert.Equal(TriggerKind.NetworkChanged, second.Kinds);
        Assert.Equal(7, second.NetworkGeneration);
        await pump.StopAsync(TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task Pump_SourceFails_RestartsAfterTheDelayWithoutFaultingTheHost()
    {
        var (inbox, time) = Start();
        var source = new ScriptedChangeSource { FailFirstWatch = true };
        using var pump = new NetworkChangePump(source, inbox, time, RestartDelay);
        await pump.StartAsync(TestContext.Current.CancellationToken);

        await AdvanceUntil(time, RestartDelay, () => source.WatchCalls >= 2);
        source.Signal(11);
        var batch = await Next(inbox);

        Assert.Equal(11, batch.NetworkGeneration);
        Assert.Equal(2, source.WatchCalls);
        Assert.False(pump.ExecuteTask!.IsCompleted);
        await pump.StopAsync(TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task Pump_SourceCompletes_RestartsAfterTheDelay()
    {
        var (inbox, time) = Start();
        var source = new ScriptedChangeSource();
        using var pump = new NetworkChangePump(source, inbox, time, RestartDelay);
        await pump.StartAsync(TestContext.Current.CancellationToken);

        source.Complete();
        await AdvanceUntil(time, RestartDelay, () => source.WatchCalls >= 2);

        Assert.False(pump.ExecuteTask!.IsCompleted);
        await pump.StopAsync(TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task Pump_StopAsync_CompletesWhileWatching()
    {
        var (inbox, time) = Start();
        var source = new ScriptedChangeSource();
        using var pump = new NetworkChangePump(source, inbox, time, RestartDelay);
        await pump.StartAsync(TestContext.Current.CancellationToken);
        await WaitUntil(() => source.WatchCalls >= 1);

        await pump.StopAsync(TestContext.Current.CancellationToken).WaitAsync(Patience, TestContext.Current.CancellationToken);

        Assert.Equal(TaskStatus.RanToCompletion, pump.ExecuteTask!.Status);
    }

    [Fact]
    public async Task Pump_StopAsync_CompletesWhileWaitingToRestart()
    {
        var (inbox, time) = Start();
        var source = new ScriptedChangeSource { FailFirstWatch = true };
        using var pump = new NetworkChangePump(source, inbox, time, RestartDelay);
        await pump.StartAsync(TestContext.Current.CancellationToken);
        await WaitUntil(() => source.WatchCalls >= 1);

        await pump.StopAsync(TestContext.Current.CancellationToken).WaitAsync(Patience, TestContext.Current.CancellationToken);

        Assert.Equal(TaskStatus.RanToCompletion, pump.ExecuteTask!.Status);
    }

    // ---- PolicyPoller ----

    [Fact]
    public async Task Poller_PostsPolicyPollEveryInterval()
    {
        var (inbox, time) = Start();
        using var poller = new PolicyPoller(inbox, time, PollInterval);
        await poller.StartAsync(TestContext.Current.CancellationToken);

        time.Advance(PollInterval - TimeSpan.FromSeconds(1));
        Assert.Null(await Drain(inbox));

        time.Advance(TimeSpan.FromSeconds(1));
        Assert.Equal(TriggerKind.PolicyPoll, (await Next(inbox)).Kinds);

        time.Advance(PollInterval);
        Assert.Equal(TriggerKind.PolicyPoll, (await Next(inbox)).Kinds);
        await poller.StopAsync(TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task Poller_StopAsync_StopsPosting()
    {
        var (inbox, time) = Start();
        using var poller = new PolicyPoller(inbox, time, PollInterval);
        await poller.StartAsync(TestContext.Current.CancellationToken);
        time.Advance(PollInterval);
        await Next(inbox);

        await poller.StopAsync(TestContext.Current.CancellationToken).WaitAsync(Patience, TestContext.Current.CancellationToken);
        time.Advance(PollInterval * 3);

        Assert.Equal(TaskStatus.RanToCompletion, poller.ExecuteTask!.Status);
        Assert.Null(await Drain(inbox));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void Poller_NonPositiveInterval_Throws(int seconds)
    {
        var (inbox, time) = Start();

        Assert.Throws<ArgumentOutOfRangeException>(() => new PolicyPoller(inbox, time, TimeSpan.FromSeconds(seconds)));
    }

    // ---- helpers ----

    private static (TriggerInbox Inbox, FakeTimeProvider Time) Start() => (new TriggerInbox(), new FakeTimeProvider(Now));

    // Takes the pending batch if one is already there, otherwise null. Never blocks.
    private static async Task<TriggerBatch?> Drain(TriggerInbox inbox)
    {
        using var cts = new CancellationTokenSource();
        var wait = inbox.WaitAsync(cts.Token).AsTask();
        if (wait.IsCompleted)
        {
            return await wait;
        }

        await cts.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => wait);
        return null;
    }

    private static async Task<TriggerBatch> Next(TriggerInbox inbox)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        cts.CancelAfter(Patience);
        return await inbox.WaitAsync(cts.Token);
    }

    private static async Task WaitUntil(Func<bool> condition)
    {
        var deadline = DateTime.UtcNow + Patience;
        while (!condition())
        {
            Assert.True(DateTime.UtcNow < deadline, "condition not reached in time");
            await Task.Delay(5, TestContext.Current.CancellationToken);
        }
    }

    // The service under test registers its timer asynchronously, so keep advancing until the effect shows up.
    private static async Task AdvanceUntil(FakeTimeProvider time, TimeSpan step, Func<bool> condition)
    {
        var deadline = DateTime.UtcNow + Patience;
        while (!condition())
        {
            Assert.True(DateTime.UtcNow < deadline, "condition not reached in time");
            time.Advance(step);
            await Task.Delay(5, TestContext.Current.CancellationToken);
        }
    }

    private static ValidatedPolicy Policy(DateTimeOffset authorizationValidUntil, params string[] exceptionJson)
    {
        var json = $$"""
            {
              "schemaVersion": 1, "policyId": "ntm-x-pilot", "revision": 1, "mode": "ApprovedRoutes", "killSwitch": false,
              "authorization": { "reference": "APPR-0001", "validUntilUtc": "{{Utc(authorizationValidUntil)}}", "approvedCapabilities": ["ApprovedRoutes"] },
              "network": {
                "requireAuthenticatedDomainNetwork": true,
                "allowedNetworkProfiles": ["DomainAuthenticated"],
                "approvedInterfaceIds": ["a1b2c3d4-0000-4000-8000-000000000001"],
                "protectedPrefixes": [
                  { "cidr": "198.51.100.0/24", "owner": "Y" },
                  { "cidr": "203.0.113.0/24", "owner": "X" }
                ],
                "routeExceptions": [{{string.Join(",", exceptionJson)}}],
                "expectedDnsSuffixes": ["corp.example.invalid"],
                "expectedGatewayPrefixes": ["203.0.113.0/24"]
              },
              "vpn": { "vendor": "Ivanti", "requireKnownStateForChanges": true, "stopOnConflict": true,
                       "adapterIds": ["a1b2c3d4-0000-4000-8000-000000000002"] },
              "browser": { "managedByGpo": true, "proxyExpected": false, "approvedProxyEndpoint": null },
              "health": { "probeIntervalSeconds": 60, "probeTimeoutSeconds": 5, "targets": [] },
              "logging": { "level": "Information", "retentionDays": 30, "maxLocalLogMiB": 50 }
            }
            """;
        var data = new PolicySourceData(PolicySourceStatus.Ok, Encoding.UTF8.GetBytes(json), SignatureStatus.NotPresent);
        var result = PolicyLoader.Load(data, null, Now);
        return result.Policy ?? throw new InvalidOperationException(
            "test policy rejected: " + string.Join(", ", result.Issues.Select(i => $"{i.Code}@{i.Path}")));
    }

    private static string Exception(string id, string cidr, DateTimeOffset from, DateTimeOffset until) => $$"""
        {
          "id": "{{id}}", "cidr": "{{cidr}}", "scope": "ActiveStore",
          "interfaceId": "a1b2c3d4-0000-4000-8000-000000000001", "nextHop": "203.0.113.1",
          "validFromUtc": "{{Utc(from)}}", "validUntilUtc": "{{Utc(until)}}", "approvalReference": "APPR-0001"
        }
        """;

    private static string Utc(DateTimeOffset value) => value.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);

    // Minimal controllable INetworkChangeSource: each WatchAsync call reads one channel until it completes.
    private sealed class ScriptedChangeSource : INetworkChangeSource
    {
        private Channel<NetworkChangeSignal> _channel = Channel.CreateUnbounded<NetworkChangeSignal>();
        private int _watchCalls;

        public bool FailFirstWatch { get; init; }

        public int WatchCalls => Volatile.Read(ref _watchCalls);

        public void Signal(long generation) =>
            Volatile.Read(ref _channel).Writer.TryWrite(new NetworkChangeSignal(generation, NetworkChangeKinds.Route, Now));

        public void Complete() => Volatile.Read(ref _channel).Writer.TryComplete();

        public async IAsyncEnumerable<NetworkChangeSignal> WatchAsync([EnumeratorCancellation] CancellationToken ct)
        {
            var call = Interlocked.Increment(ref _watchCalls);
            if (FailFirstWatch && call == 1)
            {
                await Task.Yield();
                throw new InvalidOperationException("watcher failed");
            }

            // A restarted watch gets a fresh channel so a completed one is not replayed.
            var channel = call == 1 ? Volatile.Read(ref _channel) : Replace();
            await foreach (var signal in channel.Reader.ReadAllAsync(ct))
            {
                yield return signal;
            }
        }

        private Channel<NetworkChangeSignal> Replace()
        {
            var fresh = Channel.CreateUnbounded<NetworkChangeSignal>();
            Volatile.Write(ref _channel, fresh);
            return fresh;
        }
    }
}
