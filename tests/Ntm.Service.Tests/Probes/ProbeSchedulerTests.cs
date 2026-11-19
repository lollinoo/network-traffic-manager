using System.Text.Json.Nodes;
using Microsoft.Extensions.Time.Testing;
using Ntm.Contracts;
using Ntm.Core.Policy;
using Ntm.Core.Ports;
using Ntm.Core.Probes;
using Ntm.Service.Audit;
using Ntm.Service.Hosting;
using Ntm.Service.Ipc;
using Ntm.Service.Probes;
using Ntm.Service.Tests.Builders;
using Ntm.Service.Tests.Fakes;

namespace Ntm.Service.Tests.Probes;

public class ProbeSchedulerTests
{
    private static readonly DateTimeOffset Now = new(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);

    // The default policy (PolicyJsonBuilder.Active): probe-x (Https) and probe-y (Tcp), Service context, 60 s interval, 5 s timeout.
    [Fact]
    public async Task Start_WithPolicy_ProbesAtOnceThenEveryInterval()
    {
        await using var rig = new Rig();
        rig.Scheduler.SetPolicy(Policy());

        await rig.StartAsync();
        await EventuallyAsync(() => rig.Runner.Calls.Count == 2);
        rig.Time.Advance(TimeSpan.FromSeconds(59));
        await SettleAsync();
        Assert.Equal(2, rig.Runner.Calls.Count);
        rig.Time.Advance(TimeSpan.FromSeconds(1));
        await EventuallyAsync(() => rig.Runner.Calls.Count == 4);

        Assert.Equal(TimeSpan.FromSeconds(60), rig.Runner.Calls[2].StartedUtc - rig.Runner.Calls[0].StartedUtc);
        Assert.Equal(["probe-x", "probe-y"], rig.Runner.Calls.Take(2).Select(c => c.Request.Target.Id));
        Assert.All(rig.Runner.Calls, c => Assert.Equal(TimeSpan.FromSeconds(5), c.Request.Timeout));
    }

    [Fact]
    public async Task Start_WithoutPolicy_ProbesNothing()
    {
        await using var rig = new Rig();

        await rig.StartAsync();
        rig.Time.Advance(TimeSpan.FromMinutes(5));
        await SettleAsync();

        Assert.Empty(rig.Runner.Calls);
        Assert.Null(rig.Store.Last);
    }

    [Fact]
    public async Task SetPolicy_AfterStart_StartsProbing()
    {
        await using var rig = new Rig();
        await rig.StartAsync();

        rig.Scheduler.SetPolicy(Policy());

        await EventuallyAsync(() => rig.Runner.Calls.Count == 2);
    }

    [Fact]
    public async Task SetPolicy_SameProbeSet_DoesNotRestartTheCadence()
    {
        await using var rig = new Rig();
        rig.Scheduler.SetPolicy(Policy());
        await rig.StartAsync();
        await EventuallyAsync(() => rig.Runner.Calls.Count == 2);

        rig.Scheduler.SetPolicy(Policy(revision: 2));
        await SettleAsync();

        Assert.Equal(2, rig.Runner.Calls.Count);
    }

    [Fact]
    public async Task SetPolicy_ChangedInterval_RestartsWithTheNewInterval()
    {
        await using var rig = new Rig();
        rig.Scheduler.SetPolicy(Policy());
        await rig.StartAsync();
        await EventuallyAsync(() => rig.Runner.Calls.Count == 2);

        rig.Scheduler.SetPolicy(Policy(edit: json => json.With("/health/probeIntervalSeconds", 10)));
        await EventuallyAsync(() => rig.Runner.Calls.Count == 4);
        rig.Time.Advance(TimeSpan.FromSeconds(10));
        await EventuallyAsync(() => rig.Runner.Calls.Count == 6);
    }

    [Fact]
    public async Task SetPolicy_Null_StopsProbingAndDropsLatestResults()
    {
        await using var rig = new Rig();
        rig.Scheduler.SetPolicy(Policy());
        await rig.StartAsync();
        await EventuallyAsync(() => rig.Store.Latest.Count == 2);

        rig.Scheduler.SetPolicy(null);
        rig.Time.Advance(TimeSpan.FromMinutes(5));
        await SettleAsync();

        Assert.Equal(2, rig.Runner.Calls.Count);
        Assert.Empty(rig.Store.Latest);
    }

    [Fact]
    public async Task Tick_TargetThatOutlastsItsTimeout_RecordsProbeTimeoutAndAudits()
    {
        await using var rig = new Rig();
        rig.Runner.SetDelay("probe-x", TimeSpan.FromSeconds(30));
        rig.Scheduler.SetPolicy(Policy());
        await rig.StartAsync();
        await EventuallyAsync(() => rig.Runner.Calls.Count == 2);

        rig.Time.Advance(TimeSpan.FromSeconds(5));

        await EventuallyAsync(() => rig.Store.Latest.Count == 2);
        Assert.Equal(ProbeOutcome.ProbeTimeout, rig.Store.Latest.Single(r => r.TargetId == "probe-x").Outcome);
        Assert.Equal(ProbeOutcome.ProbeOk, rig.Store.Latest.Single(r => r.TargetId == "probe-y").Outcome);
        var failure = Assert.Single(rig.Audit.Entries);
        Assert.Equal(AuditEventId.ProbeFailed, failure.EventId);
        Assert.Equal("PROBE_TIMEOUT", failure.Code);
        Assert.Equal("probe-x", failure.Context!["probeId"]);
        Assert.Equal("probe:probe-x", failure.RateKey);
    }

    [Fact]
    public async Task Tick_RunnerThatIgnoresItsTimeoutAndHangs_IsCutOffByTheSchedulerDeadline()
    {
        var hanging = new DelegateRunner(async (_, ct) =>
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, ct);
            throw new InvalidOperationException("unreachable");
        });
        await using var rig = new Rig(hanging);
        rig.Scheduler.SetPolicy(Policy());
        await rig.StartAsync();
        await EventuallyAsync(() => hanging.Calls == 2);

        rig.Time.Advance(TimeSpan.FromSeconds(5));

        await EventuallyAsync(() => rig.Store.Latest.Count == 2);
        Assert.All(rig.Store.Latest, r => Assert.Equal(ProbeOutcome.ProbeTimeout, r.Outcome));
        Assert.All(rig.Store.Latest, r => Assert.Equal(Ntm.Core.Inventory.ExecutionContextKind.Service, r.Context));
    }

    [Fact]
    public async Task Tick_RunnerThatThrows_RecordsProbeErrorAndKeepsRunning()
    {
        var throwing = new DelegateRunner((_, _) => throw new InvalidOperationException("boom"));
        await using var rig = new Rig(throwing);
        rig.Scheduler.SetPolicy(Policy());
        await rig.StartAsync();

        await EventuallyAsync(() => rig.Store.Latest.Count == 2);
        Assert.All(rig.Store.Latest, r => Assert.Equal(ProbeOutcome.ProbeError, r.Outcome));
        // Both targets failed, so the next tick (60 s) is skipped by the backoff and the one after (120 s) probes again.
        rig.Time.Advance(TimeSpan.FromSeconds(60));
        await SettleAsync();
        Assert.Equal(2, throwing.Calls);
        rig.Time.Advance(TimeSpan.FromSeconds(60));
        await EventuallyAsync(() => throwing.Calls == 4);
    }

    [Fact]
    public async Task Tick_ManyTargets_NeverRunsMoreThanTwoAtOnce()
    {
        await using var rig = new Rig();
        rig.Runner.DefaultDelay = TimeSpan.FromSeconds(10);
        rig.Scheduler.SetPolicy(Policy(edit: json => json
            .With("/health/probeTimeoutSeconds", 15)
            .With("/health/targets", Targets(Tcp("t1"), Tcp("t2"), Tcp("t3"), Tcp("t4")))));
        await rig.StartAsync();

        await EventuallyAsync(() => rig.Runner.Calls.Count == 2);
        await SettleAsync();
        Assert.Equal(2, rig.Runner.Calls.Count);
        rig.Time.Advance(TimeSpan.FromSeconds(10));
        await EventuallyAsync(() => rig.Runner.Calls.Count == 4);
        rig.Time.Advance(TimeSpan.FromSeconds(10));
        await EventuallyAsync(() => rig.Store.Latest.Count == 4);

        Assert.Equal(2, rig.Runner.MaxConcurrency);
    }

    [Fact]
    public async Task Tick_FailingTarget_BacksOffByDoublingAndOthersKeepTheInterval()
    {
        await using var rig = new Rig();
        rig.Runner.SetOutcome("probe-x", ProbeOutcome.DnsFailure);
        rig.Scheduler.SetPolicy(Policy(edit: json => json.With("/health/probeIntervalSeconds", 10)));
        await rig.StartAsync();
        await EventuallyAsync(() => CallsFor(rig, "probe-y").Count == 1);

        // Failures: x fails at 0 s (next after 2 intervals), 20 s (4 intervals), 60 s (8 intervals).
        for (var tick = 1; tick <= 8; tick++)
        {
            rig.Time.Advance(TimeSpan.FromSeconds(10));
            var expected = tick + 1;
            await EventuallyAsync(() => CallsFor(rig, "probe-y").Count == expected);
        }

        var offsets = CallsFor(rig, "probe-x").Select(c => (c.StartedUtc - Now).TotalSeconds).ToArray();
        Assert.Equal([0d, 20d, 60d], offsets);
    }

    [Fact]
    public async Task Tick_TargetRecoversAfterBackoff_ResetsToTheNormalInterval()
    {
        await using var rig = new Rig();
        rig.Runner.SetOutcome("probe-x", ProbeOutcome.DnsFailure);
        rig.Scheduler.SetPolicy(Policy(edit: json => json.With("/health/probeIntervalSeconds", 10)));
        await rig.StartAsync();
        await EventuallyAsync(() => CallsFor(rig, "probe-y").Count == 1);
        rig.Runner.SetOutcome("probe-x", ProbeOutcome.ProbeOk);

        for (var tick = 1; tick <= 4; tick++)
        {
            rig.Time.Advance(TimeSpan.FromSeconds(10));
            var expected = tick + 1;
            await EventuallyAsync(() => CallsFor(rig, "probe-y").Count == expected);
        }

        var offsets = CallsFor(rig, "probe-x").Select(c => (c.StartedUtc - Now).TotalSeconds).ToArray();
        Assert.Equal([0d, 20d, 30d, 40d], offsets);
    }

    [Fact]
    public async Task Tick_Failure_IsAuditedWithTheProbeFailedEventAndRateKey()
    {
        await using var rig = new Rig();
        rig.Runner.SetOutcome("probe-y", ProbeOutcome.TcpRefused);
        rig.Scheduler.SetPolicy(Policy());

        await rig.StartAsync();

        await EventuallyAsync(() => rig.Audit.Entries.Count == 1);
        var entry = rig.Audit.Entries[0];
        Assert.Equal(AuditEventId.ProbeFailed, entry.EventId);
        Assert.Equal(AuditSeverity.Warning, entry.Severity);
        Assert.Equal("TCP_REFUSED", entry.Code);
        Assert.Equal("probe-y", entry.Context!["probeId"]);
        Assert.Equal("TCP_REFUSED", entry.Context["result"]);
        Assert.Equal("probe:probe-y", entry.RateKey);
    }

    [Fact]
    public async Task Tick_UnreachableExpectationMetByFailure_IsNotAFailure()
    {
        await using var rig = new Rig();
        rig.Runner.SetOutcome("blocked", ProbeOutcome.TcpTimeout);
        rig.Scheduler.SetPolicy(Policy(edit: json => json.With("/health/targets", Targets(Tcp("blocked", expect: "Unreachable")))));

        await rig.StartAsync();

        await EventuallyAsync(() => rig.Store.Latest.Count == 1);
        Assert.Empty(rig.Audit.Entries);
    }

    [Fact]
    public async Task Tick_OnlyServiceContextTargetsAreProbed()
    {
        await using var rig = new Rig();
        rig.Scheduler.SetPolicy(Policy(edit: json => json.With(
            "/health/targets", Targets(Tcp("svc"), Tcp("usr", context: "User")))));

        await rig.StartAsync();
        await EventuallyAsync(() => rig.Runner.Calls.Count == 1);
        rig.Time.Advance(TimeSpan.FromSeconds(60));
        await EventuallyAsync(() => rig.Runner.Calls.Count == 2);

        Assert.All(rig.Runner.Calls, c => Assert.Equal("svc", c.Request.Target.Id));
    }

    [Fact]
    public async Task Tick_ProxyTarget_GetsTheApprovedProxyAndOthersNone()
    {
        await using var rig = new Rig();
        rig.Scheduler.SetPolicy(Policy(edit: json => json
            .With("/browser/proxyExpected", true)
            .With("/browser/approvedProxyEndpoint", "proxy.corp.example.invalid:8080")
            .With("/health/targets", Targets(Https("viaproxy", viaProxy: true), Tcp("direct")))));

        await rig.StartAsync();

        await EventuallyAsync(() => rig.Runner.Calls.Count == 2);
        Assert.Equal(new ProxyEndpoint("proxy.corp.example.invalid", 8080), rig.Runner.Calls.Single(c => c.Request.Target.Id == "viaproxy").Request.Proxy);
        Assert.Null(rig.Runner.Calls.Single(c => c.Request.Target.Id == "direct").Request.Proxy);
    }

    [Fact]
    public async Task Pause_WhileSuspended_SkipsTicksUntilResume()
    {
        await using var rig = new Rig();
        rig.Scheduler.SetPolicy(Policy());
        await rig.StartAsync();
        await EventuallyAsync(() => rig.Runner.Calls.Count == 2);

        rig.Scheduler.Pause();
        rig.Time.Advance(TimeSpan.FromSeconds(60));
        await SettleAsync();
        rig.Time.Advance(TimeSpan.FromSeconds(60));
        await SettleAsync();
        Assert.Equal(2, rig.Runner.Calls.Count);

        rig.Scheduler.Resume();
        rig.Time.Advance(TimeSpan.FromSeconds(60));
        await EventuallyAsync(() => rig.Runner.Calls.Count == 4);
    }

    [Fact]
    public async Task Start_WhilePaused_DoesNotProbeUntilTheNextTickAfterResume()
    {
        await using var rig = new Rig();
        rig.Scheduler.SetPolicy(Policy());
        rig.Scheduler.Pause();

        await rig.StartAsync();
        await SettleAsync();
        Assert.Empty(rig.Runner.Calls);
        rig.Scheduler.Resume();
        rig.Time.Advance(TimeSpan.FromSeconds(60));

        await EventuallyAsync(() => rig.Runner.Calls.Count == 2);
    }

    [Fact]
    public async Task Tick_PeriodicRun_IsTheLastDiagnosticsWhenNoManualRunExists()
    {
        await using var rig = new Rig();
        rig.Scheduler.SetPolicy(Policy());

        await rig.StartAsync();

        await EventuallyAsync(() => rig.Store.Last?.CompletedUtc is not null);
        Assert.Equal(["probe-x", "probe-y"], rig.Store.Last!.Results.Select(r => r.TargetId).Order());
        Assert.False(rig.Store.Last.JoinedRunningRun);
    }

    [Fact]
    public async Task RequestManualAsync_NullIds_RunsEveryPolicyProbeAsynchronously()
    {
        await using var rig = new Rig();
        rig.Runner.DefaultDelay = TimeSpan.FromSeconds(3);
        rig.Scheduler.SetPolicy(Policy());

        var ticket = await rig.Scheduler.RequestManualAsync(null, TestContext.Current.CancellationToken);

        Assert.True(ticket.Accepted);
        Assert.False(ticket.JoinedRunningRun);
        Assert.Null(ticket.Code);
        Assert.Null(ticket.RetryAfter);
        Assert.Equal(["probe-x", "probe-y"], ticket.ProbeIds);
        Assert.Equal(ticket.RunId, rig.Store.Last!.RunId);
        Assert.Null(rig.Store.Last.CompletedUtc);
        await EventuallyAsync(() => rig.Runner.Calls.Count == 2);
        rig.Time.Advance(TimeSpan.FromSeconds(3));
        await EventuallyAsync(() => rig.Store.Last!.CompletedUtc is not null);
        Assert.Equal(2, rig.Store.Last!.Results.Count);
    }

    [Fact]
    public async Task RequestManualAsync_SubsetOfIds_RunsOnlyThose()
    {
        await using var rig = new Rig();
        rig.Scheduler.SetPolicy(Policy());

        var ticket = await rig.Scheduler.RequestManualAsync(["probe-y"], TestContext.Current.CancellationToken);

        await EventuallyAsync(() => rig.Store.Last!.CompletedUtc is not null);
        Assert.Equal(["probe-y"], ticket.ProbeIds);
        Assert.Equal("probe-y", Assert.Single(rig.Runner.Calls).Request.Target.Id);
        Assert.Equal("probe-y", Assert.Single(rig.Store.Last!.Results).TargetId);
    }

    [Fact]
    public async Task RequestManualAsync_ManualResultsStayLastAfterAPeriodicTick()
    {
        await using var rig = new Rig();
        rig.Scheduler.SetPolicy(Policy());
        await rig.StartAsync();
        await EventuallyAsync(() => rig.Store.Last?.CompletedUtc is not null);
        var ticket = await rig.Scheduler.RequestManualAsync(["probe-x"], TestContext.Current.CancellationToken);
        await EventuallyAsync(() => rig.Store.Last!.RunId == ticket.RunId && rig.Store.Last.CompletedUtc is not null);

        rig.Time.Advance(TimeSpan.FromSeconds(60));
        await EventuallyAsync(() => rig.Runner.Calls.Count == 5);
        await SettleAsync();

        Assert.Equal(ticket.RunId, rig.Store.Last!.RunId);
    }

    [Fact]
    public async Task RequestManualAsync_UnknownId_ThrowsBadRequestAndRunsNothing()
    {
        await using var rig = new Rig();
        rig.Scheduler.SetPolicy(Policy());

        var ex = await Assert.ThrowsAsync<IpcRequestException>(async () =>
            await rig.Scheduler.RequestManualAsync(["probe-x", "nope"], TestContext.Current.CancellationToken));

        Assert.Equal(IpcErrorCode.BadRequest, ex.Code);
        await SettleAsync();
        Assert.Empty(rig.Runner.Calls);
        Assert.Null(rig.Store.Last);
    }

    [Fact]
    public async Task RequestManualAsync_UnknownId_DoesNotConsumeTheRateLimitWindow()
    {
        await using var rig = new Rig();
        rig.Scheduler.SetPolicy(Policy());
        await Assert.ThrowsAsync<IpcRequestException>(async () =>
            await rig.Scheduler.RequestManualAsync(["nope"], TestContext.Current.CancellationToken));

        var ticket = await rig.Scheduler.RequestManualAsync(null, TestContext.Current.CancellationToken);

        Assert.True(ticket.Accepted);
    }

    [Fact]
    public async Task RequestManualAsync_IdOfAUserContextTarget_IsBadRequest()
    {
        await using var rig = new Rig();
        rig.Scheduler.SetPolicy(Policy(edit: json => json.With("/health/targets", Targets(Tcp("svc"), Tcp("usr", context: "User")))));

        var ex = await Assert.ThrowsAsync<IpcRequestException>(async () =>
            await rig.Scheduler.RequestManualAsync(["usr"], TestContext.Current.CancellationToken));

        Assert.Equal(IpcErrorCode.BadRequest, ex.Code);
    }

    [Fact]
    public async Task RequestManualAsync_WithoutPolicy_IsBadRequest()
    {
        await using var rig = new Rig();

        var ex = await Assert.ThrowsAsync<IpcRequestException>(async () =>
            await rig.Scheduler.RequestManualAsync(null, TestContext.Current.CancellationToken));

        Assert.Equal(IpcErrorCode.BadRequest, ex.Code);
    }

    [Fact]
    public async Task RequestManualAsync_EmptyIds_IsBadRequest()
    {
        await using var rig = new Rig();
        rig.Scheduler.SetPolicy(Policy());

        var ex = await Assert.ThrowsAsync<IpcRequestException>(async () =>
            await rig.Scheduler.RequestManualAsync([], TestContext.Current.CancellationToken));

        Assert.Equal(IpcErrorCode.BadRequest, ex.Code);
    }

    [Fact]
    public async Task RequestManualAsync_InsideTheWindow_IsRateLimitedWithRetryAfter()
    {
        await using var rig = new Rig();
        rig.Scheduler.SetPolicy(Policy());
        await rig.Scheduler.RequestManualAsync(null, TestContext.Current.CancellationToken);
        await EventuallyAsync(() => rig.Store.Last!.CompletedUtc is not null);
        rig.Time.Advance(TimeSpan.FromSeconds(10));

        var ticket = await rig.Scheduler.RequestManualAsync(null, TestContext.Current.CancellationToken);

        Assert.False(ticket.Accepted);
        Assert.Null(ticket.RunId);
        Assert.Equal(IpcErrorCode.RateLimited, ticket.Code);
        Assert.Equal(TimeSpan.FromSeconds(20), ticket.RetryAfter);
        Assert.Equal(2, rig.Runner.Calls.Count);
    }

    [Fact]
    public async Task RequestManualAsync_AfterTheWindow_StartsANewRun()
    {
        await using var rig = new Rig();
        rig.Scheduler.SetPolicy(Policy());
        var first = await rig.Scheduler.RequestManualAsync(null, TestContext.Current.CancellationToken);
        await EventuallyAsync(() => rig.Store.Last!.CompletedUtc is not null);
        rig.Time.Advance(TimeSpan.FromSeconds(30));

        var second = await rig.Scheduler.RequestManualAsync(null, TestContext.Current.CancellationToken);

        Assert.True(second.Accepted);
        Assert.NotEqual(first.RunId, second.RunId);
    }

    [Fact]
    public async Task RequestManualAsync_WhileARunIsInFlight_JoinsItWithTheSameRunId()
    {
        await using var rig = new Rig();
        rig.Runner.DefaultDelay = TimeSpan.FromSeconds(3);
        rig.Scheduler.SetPolicy(Policy());
        var first = await rig.Scheduler.RequestManualAsync(["probe-x"], TestContext.Current.CancellationToken);
        await EventuallyAsync(() => rig.Runner.InFlight == 1);

        var second = await rig.Scheduler.RequestManualAsync(null, TestContext.Current.CancellationToken);

        Assert.True(second.Accepted);
        Assert.True(second.JoinedRunningRun);
        Assert.Equal(first.RunId, second.RunId);
        Assert.Equal(["probe-x"], second.ProbeIds);
        rig.Time.Advance(TimeSpan.FromSeconds(3));
        await EventuallyAsync(() => rig.Store.Last!.CompletedUtc is not null);
        Assert.Single(rig.Runner.Calls);
    }

    [Fact]
    public async Task RequestManualAsync_ManyTargets_CountsAgainstTheConcurrencyLimit()
    {
        await using var rig = new Rig();
        rig.Runner.DefaultDelay = TimeSpan.FromSeconds(3);
        rig.Scheduler.SetPolicy(Policy(edit: json => json.With("/health/targets", Targets(Tcp("t1"), Tcp("t2"), Tcp("t3")))));

        await rig.Scheduler.RequestManualAsync(null, TestContext.Current.CancellationToken);
        await EventuallyAsync(() => rig.Runner.Calls.Count == 2);
        rig.Time.Advance(TimeSpan.FromSeconds(3));
        await EventuallyAsync(() => rig.Runner.Calls.Count == 3);
        rig.Time.Advance(TimeSpan.FromSeconds(3));
        await EventuallyAsync(() => rig.Store.Last!.CompletedUtc is not null);

        Assert.Equal(3, rig.Store.Last!.Results.Count);
        Assert.Equal(2, rig.Runner.MaxConcurrency);
    }

    [Fact]
    public async Task RequestManualAsync_TargetInBackoff_IsProbedAnyway()
    {
        await using var rig = new Rig();
        rig.Runner.SetOutcome("probe-x", ProbeOutcome.DnsFailure);
        rig.Scheduler.SetPolicy(Policy());
        await rig.StartAsync();
        await EventuallyAsync(() => rig.Store.Last?.CompletedUtc is not null);

        await rig.Scheduler.RequestManualAsync(["probe-x"], TestContext.Current.CancellationToken);

        await EventuallyAsync(() => CallsFor(rig, "probe-x").Count == 2);
    }

    [Fact]
    public async Task RequestManualAsync_CancelledToken_Throws()
    {
        await using var rig = new Rig();
        rig.Scheduler.SetPolicy(Policy());
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await rig.Scheduler.RequestManualAsync(null, cts.Token));
    }

    [Fact]
    public async Task StopAsync_WithHangingProbes_CompletesPromptly()
    {
        var hanging = new DelegateRunner(async (_, ct) =>
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, ct);
            throw new InvalidOperationException("unreachable");
        });
        var rig = new Rig(hanging);
        rig.Scheduler.SetPolicy(Policy(edit: json => json.With("/health/probeTimeoutSeconds", 30)));
        await rig.StartAsync();
        await rig.Scheduler.RequestManualAsync(null, TestContext.Current.CancellationToken);
        await EventuallyAsync(() => hanging.Calls >= 2);

        using var stopTimeout = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        stopTimeout.CancelAfter(TimeSpan.FromSeconds(10));
        await rig.Scheduler.StopAsync(stopTimeout.Token);

        Assert.Empty(rig.Audit.Entries);
        await rig.DisposeAsync();
    }

    private static List<ProbeCall> CallsFor(Rig rig, string targetId) =>
        [.. rig.Runner.Calls.Where(c => c.Request.Target.Id == targetId)];

    // Real-time polling: the scheduler runs on thread-pool continuations while the FakeTimeProvider is advanced by the test.
    private static async Task EventuallyAsync(Func<bool> condition)
    {
        var ct = TestContext.Current.CancellationToken;
        for (var i = 0; i < 500 && !condition(); i++)
        {
            await Task.Delay(10, ct);
        }

        Assert.True(condition(), "condition not reached");
    }

    private static Task SettleAsync() => Task.Delay(150, TestContext.Current.CancellationToken);

    private static ValidatedPolicy Policy(long revision = 1, Func<byte[], byte[]>? edit = null)
    {
        var json = PolicyJsonBuilder.Active(Now, revision);
        if (edit is not null)
        {
            json = edit(json);
        }

        var parsed = PolicyParser.Parse(json);
        var result = PolicyValidator.Validate(parsed.Document!, parsed.ContentSha256, null, Now);
        return result.Policy ?? throw new InvalidOperationException(
            "test policy rejected: " + string.Join("; ", result.Issues.Select(i => $"{i.Code} {i.Path}")));
    }

    private static JsonArray Targets(params JsonObject[] targets) => new([.. targets]);

    private static JsonObject Tcp(string id, string context = "Service", string expect = "Reachable") => new()
    {
        ["id"] = id,
        ["owner"] = "X",
        ["protocol"] = "Tcp",
        ["host"] = "198.51.100.10",
        ["port"] = 443,
        ["context"] = context,
        ["expect"] = expect,
    };

    private static JsonObject Https(string id, bool viaProxy) => new()
    {
        ["id"] = id,
        ["owner"] = "X",
        ["protocol"] = "Https",
        ["host"] = "x.corp.example.invalid",
        ["port"] = 443,
        ["path"] = "/health",
        ["context"] = "Service",
        ["expect"] = "Reachable",
        ["viaProxy"] = viaProxy,
    };

    private sealed class Rig : IAsyncDisposable
    {
        public Rig(IProbeRunner? runner = null)
        {
            Time = new FakeTimeProvider(Now);
            Runner = new FakeProbeRunner(Time);
            Audit = new RecordingAuditLog();
            Scheduler = new ProbeScheduler(runner ?? Runner, Store, new ManualProbeGate(Time, TimeSpan.FromSeconds(30)), Audit, Time, new ServiceOptions());
        }

        public FakeTimeProvider Time { get; }

        public FakeProbeRunner Runner { get; }

        public ProbeResultStore Store { get; } = new();

        public RecordingAuditLog Audit { get; }

        public ProbeScheduler Scheduler { get; }

        public Task StartAsync() => Scheduler.StartAsync(TestContext.Current.CancellationToken);

        public async ValueTask DisposeAsync()
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            await Scheduler.StopAsync(cts.Token);
            Scheduler.Dispose();
        }
    }

    private sealed class DelegateRunner(Func<ProbeRequest, CancellationToken, Task<ProbeResult>> run) : IProbeRunner
    {
        private int _calls;

        public int Calls => Volatile.Read(ref _calls);

        public Task<ProbeResult> RunAsync(ProbeRequest request, CancellationToken ct)
        {
            Interlocked.Increment(ref _calls);
            return run(request, ct);
        }
    }

    private sealed class RecordingAuditLog : IAuditLog
    {
        private readonly Lock _gate = new();
        private readonly List<AuditEntry> _entries = [];

        public IReadOnlyList<AuditEntry> Entries
        {
            get
            {
                lock (_gate)
                {
                    return [.. _entries];
                }
            }
        }

        public void Write(AuditEntry entry)
        {
            lock (_gate)
            {
                _entries.Add(entry);
            }
        }
    }
}
