using System.Text.Json.Nodes;
using Microsoft.Extensions.Time.Testing;
using Ntm.Contracts;
using Ntm.Core.Inventory;
using Ntm.Core.Policy;
using Ntm.Core.Ports;
using Ntm.Core.Probes;
using Ntm.Service.Audit;
using Ntm.Service.Hosting;
using Ntm.Service.Ipc;
using Ntm.Service.Probes;
using Ntm.Service.Tests.Builders;
using Ntm.Service.Tests.Fakes;

namespace Ntm.Service.Tests.Qa;

// Cycle-2 QA for the probe subsystem (NFR-05: 60 s interval, 5 s timeout, bounded concurrency, backoff for diagnostics only).
// Edge cases the cycle-1 tests do not cover: ProbeBackoff, ManualProbeGate and ProbeResultStore in isolation, and ProbeScheduler
// timing under a FakeTimeProvider (cadence, overlap, per-probe timeout, cap options, backoff reset, manual-run hostile input, stop).
public class ProbeSchedulerEdgeTests
{
    private static readonly DateTimeOffset Now = new(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
    private static readonly TimeSpan Window = TimeSpan.FromSeconds(30);

    // ---------------------------------------------------------------- ProbeBackoff

    [Fact]
    public void NextDelay_EveryStepBelowTheCap_DoublesTheLastAndNeverShrinks()
    {
        var interval = TimeSpan.FromSeconds(60);
        var previous = ProbeBackoff.NextDelay(interval, 0, 6);

        Assert.Equal(interval, previous);
        for (var failures = 1; failures <= 20; failures++)
        {
            var delay = ProbeBackoff.NextDelay(interval, failures, 6);
            Assert.True(delay >= previous, $"delay shrank at {failures} failures");
            Assert.Equal(failures <= 6 ? previous * 2 : previous, delay);
            previous = delay;
        }
    }

    [Fact]
    public void NextDelay_ShortestPolicyInterval_IsSixteenTimesAtTheDefaultCap()
    {
        Assert.Equal(TimeSpan.FromSeconds(160), ProbeBackoff.NextDelay(TimeSpan.FromSeconds(10), 4, 4));
    }

    [Fact]
    public void NextDelay_MaxExponentAboveTheHardCap_EqualsTheHardCap()
    {
        var interval = TimeSpan.FromSeconds(10);

        Assert.Equal(ProbeBackoff.NextDelay(interval, 99, 16), ProbeBackoff.NextDelay(interval, 99, 17));
        Assert.Equal(ProbeBackoff.NextDelay(interval, 99, 16), ProbeBackoff.NextDelay(interval, 99, int.MaxValue));
        Assert.Equal(TimeSpan.FromSeconds(10L * 65536), ProbeBackoff.NextDelay(interval, 16, 16));
    }

    [Fact]
    public void NextDelay_ZeroInterval_IsZero()
    {
        Assert.Equal(TimeSpan.Zero, ProbeBackoff.NextDelay(TimeSpan.Zero, 5, 4));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(4)]
    [InlineData(16)]
    public void NextDelay_AnyFailureCount_IsAWholeMultipleOfTheInterval(int failures)
    {
        var interval = TimeSpan.FromSeconds(10);

        var delay = ProbeBackoff.NextDelay(interval, failures, 4);

        Assert.Equal(0, delay.Ticks % interval.Ticks);
        Assert.True(delay >= interval);
    }

    // ---------------------------------------------------------------- ManualProbeGate

    [Fact]
    public void Gate_OneTickBeforeTheWindowEnd_IsRateLimitedWithAOneTickRetry()
    {
        var (gate, time) = CreateGate();
        gate.Complete(gate.Enter().RunId!);
        time.Advance(Window - TimeSpan.FromTicks(1));

        var decision = gate.Enter();

        Assert.Equal(ManualGateOutcome.RateLimited, decision.Outcome);
        Assert.Equal(TimeSpan.FromTicks(1), decision.RetryAfter);
    }

    [Fact]
    public void Gate_RetryAfterCountsDownAsTimePasses()
    {
        var (gate, time) = CreateGate();
        gate.Complete(gate.Enter().RunId!);
        time.Advance(TimeSpan.FromSeconds(10));
        Assert.Equal(TimeSpan.FromSeconds(20), gate.Enter().RetryAfter);

        time.Advance(TimeSpan.FromSeconds(15));

        Assert.Equal(TimeSpan.FromSeconds(5), gate.Enter().RetryAfter);
    }

    [Fact]
    public void Gate_WindowIsMeasuredFromTheStartOfTheRunNotItsCompletion()
    {
        var (gate, time) = CreateGate();
        var first = gate.Enter();
        time.Advance(TimeSpan.FromSeconds(25));
        gate.Complete(first.RunId!);
        time.Advance(TimeSpan.FromSeconds(5));

        var second = gate.Enter();

        Assert.Equal(ManualGateOutcome.Started, second.Outcome);
    }

    [Fact]
    public void Gate_CompletingAnEarlierRun_DoesNotEndTheRunThatReplacedIt()
    {
        var (gate, time) = CreateGate();
        var first = gate.Enter();
        gate.Complete(first.RunId!);
        time.Advance(Window);
        var second = gate.Enter();

        gate.Complete(first.RunId!);

        var third = gate.Enter();
        Assert.Equal(ManualGateOutcome.Joined, third.Outcome);
        Assert.Equal(second.RunId, third.RunId);
    }

    [Fact]
    public void Gate_CompletingTheSameRunTwice_IsHarmlessAndKeepsTheWindow()
    {
        var (gate, _) = CreateGate();
        var first = gate.Enter();

        gate.Complete(first.RunId!);
        gate.Complete(first.RunId!);

        Assert.Equal(ManualGateOutcome.RateLimited, gate.Enter().Outcome);
    }

    [Fact]
    public void Gate_JoinedDecision_HasNoRetryAfter()
    {
        var (gate, _) = CreateGate();
        gate.Enter();

        var joined = gate.Enter();

        Assert.Equal(ManualGateOutcome.Joined, joined.Outcome);
        Assert.Equal(TimeSpan.Zero, joined.RetryAfter);
    }

    [Fact]
    public void Gate_ZeroMinInterval_StartsAgainRightAfterCompletionButStillJoinsWhileRunning()
    {
        var time = new FakeTimeProvider(Now);
        var gate = new ManualProbeGate(time, TimeSpan.Zero);
        var first = gate.Enter();
        Assert.Equal(ManualGateOutcome.Joined, gate.Enter().Outcome);

        gate.Complete(first.RunId!);
        var second = gate.Enter();

        Assert.Equal(ManualGateOutcome.Started, second.Outcome);
        Assert.NotEqual(first.RunId, second.RunId);
    }

    [Fact]
    public void Gate_RunsOneWindowApart_EachGetAFreshRunId()
    {
        var (gate, time) = CreateGate();
        var ids = new List<string>();

        for (var i = 0; i < 5; i++)
        {
            var decision = gate.Enter();
            Assert.Equal(ManualGateOutcome.Started, decision.Outcome);
            ids.Add(decision.RunId!);
            gate.Complete(decision.RunId!);
            time.Advance(Window);
        }

        Assert.Equal(5, ids.Distinct(StringComparer.Ordinal).Count());
    }

    [Fact]
    public async Task Gate_ManyConcurrentRequests_ExactlyOneStartsAndTheRestJoinIt()
    {
        var (gate, _) = CreateGate();
        using var barrier = new Barrier(32);

        var decisions = await Task.WhenAll(Enumerable.Range(0, 32).Select(_ => Task.Run(() =>
        {
            barrier.SignalAndWait();
            return gate.Enter();
        }, TestContext.Current.CancellationToken)));

        var started = Assert.Single(decisions, d => d.Outcome == ManualGateOutcome.Started);
        Assert.Equal(31, decisions.Count(d => d.Outcome == ManualGateOutcome.Joined));
        Assert.All(decisions, d => Assert.Equal(started.RunId, d.RunId));
    }

    [Fact]
    public async Task Gate_ManyConcurrentRequestsInsideTheWindow_AreAllRateLimited()
    {
        var (gate, time) = CreateGate();
        gate.Complete(gate.Enter().RunId!);
        time.Advance(TimeSpan.FromSeconds(1));
        using var barrier = new Barrier(16);

        var decisions = await Task.WhenAll(Enumerable.Range(0, 16).Select(_ => Task.Run(() =>
        {
            barrier.SignalAndWait();
            return gate.Enter();
        }, TestContext.Current.CancellationToken)));

        Assert.All(decisions, d => Assert.Equal(ManualGateOutcome.RateLimited, d.Outcome));
        Assert.All(decisions, d => Assert.Equal(TimeSpan.FromSeconds(29), d.RetryAfter));
    }

    // ---------------------------------------------------------------- ProbeResultStore

    [Fact]
    public void Store_Fresh_HasNoRunAndNoResults()
    {
        var store = new ProbeResultStore();

        Assert.Null(store.Last);
        Assert.Empty(store.Latest);
    }

    [Fact]
    public void Begin_Manual_OpensAnEmptyUncompletedSummary()
    {
        var store = new ProbeResultStore();

        store.Begin("m1", Now, true);

        var last = store.Last!;
        Assert.Equal("m1", last.RunId);
        Assert.Equal(Now, last.StartedUtc);
        Assert.Null(last.CompletedUtc);
        Assert.Empty(last.Results);
        Assert.False(last.JoinedRunningRun);
    }

    [Fact]
    public void Begin_PeriodicAfterManual_DoesNotDisplaceTheManualRun()
    {
        var store = new ProbeResultStore();
        store.Begin("m1", Now, true);

        store.Begin("p1", Now.AddSeconds(1), false);
        store.Record("p1", Result("probe-x"));

        Assert.Equal("m1", store.Last!.RunId);
        Assert.Empty(store.Last.Results);
        Assert.Single(store.Latest);
    }

    [Fact]
    public void Last_WithoutAManualRun_FallsBackToThePeriodicRun()
    {
        var store = new ProbeResultStore();

        store.Begin("p1", Now, false);
        store.Record("p1", Result("probe-x"));

        Assert.Equal("p1", store.Last!.RunId);
        Assert.Equal("probe-x", Assert.Single(store.Last.Results).TargetId);
    }

    [Fact]
    public void Begin_SecondManualRun_ReplacesTheFirstAndLateResultsOfTheFirstOnlyReachLatest()
    {
        var store = new ProbeResultStore();
        store.Begin("m1", Now, true);
        store.Begin("m2", Now.AddSeconds(30), true);

        store.Record("m1", Result("probe-x"));

        Assert.Equal("m2", store.Last!.RunId);
        Assert.Empty(store.Last.Results);
        Assert.Single(store.Latest);
    }

    [Fact]
    public void Record_ForAnUnknownRun_UpdatesLatestButNoSummary()
    {
        var store = new ProbeResultStore();
        store.Begin("m1", Now, true);

        store.Record("ghost", Result("probe-y"));

        Assert.Empty(store.Last!.Results);
        Assert.Equal("probe-y", Assert.Single(store.Latest).TargetId);
    }

    [Fact]
    public void Record_SameTargetTwice_LatestKeepsTheNewestAndTheRunKeepsBoth()
    {
        var store = new ProbeResultStore();
        store.Begin("m1", Now, true);

        store.Record("m1", Result("probe-x", ProbeOutcome.DnsFailure));
        store.Record("m1", Result("probe-x", ProbeOutcome.ProbeOk));

        Assert.Equal(ProbeOutcome.ProbeOk, Assert.Single(store.Latest).Outcome);
        Assert.Equal([ProbeOutcome.DnsFailure, ProbeOutcome.ProbeOk], store.Last!.Results.Select(r => r.Outcome));
    }

    // ARCHITECTURE: latest result per target. The validator makes target ids unique across contexts, so one slot per id suffices.
    [Fact]
    public void Record_SameIdInAnotherContext_ReplacesTheEarlierLatestEntry()
    {
        var store = new ProbeResultStore();

        store.Record("r", Result("probe-x", context: ExecutionContextKind.Service));
        store.Record("r", Result("probe-x", context: ExecutionContextKind.User));

        Assert.Equal(ExecutionContextKind.User, Assert.Single(store.Latest).Context);
    }

    [Fact]
    public void Record_Null_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => new ProbeResultStore().Record("r", null!));
    }

    [Fact]
    public void Retain_Null_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => new ProbeResultStore().Retain(null!));
    }

    [Fact]
    public void Complete_OnlyClosesTheMatchingRun()
    {
        var store = new ProbeResultStore();
        store.Begin("m1", Now, true);
        store.Begin("p1", Now, false);

        store.Complete("p1", Now.AddSeconds(2));
        Assert.Null(store.Last!.CompletedUtc);
        store.Complete("m1", Now.AddSeconds(3));

        Assert.Equal(Now.AddSeconds(3), store.Last.CompletedUtc);
    }

    [Fact]
    public void Complete_UnknownRun_ChangesNothing()
    {
        var store = new ProbeResultStore();
        store.Begin("m1", Now, true);

        store.Complete("ghost", Now.AddSeconds(2));

        Assert.Null(store.Last!.CompletedUtc);
    }

    [Fact]
    public void Retain_DropsTargetsThatLeftThePolicyButNotTheRunSummary()
    {
        var store = new ProbeResultStore();
        store.Begin("m1", Now, true);
        store.Record("m1", Result("probe-x"));
        store.Record("m1", Result("probe-y"));

        store.Retain(new HashSet<string>(["probe-x"], StringComparer.Ordinal));

        Assert.Equal("probe-x", Assert.Single(store.Latest).TargetId);
        Assert.Equal(2, store.Last!.Results.Count);
    }

    [Fact]
    public void Retain_EmptySet_ClearsEveryLatestResult()
    {
        var store = new ProbeResultStore();
        store.Record("r", Result("probe-x"));
        store.Record("r", Result("probe-y"));

        store.Retain(new HashSet<string>(StringComparer.Ordinal));

        Assert.Empty(store.Latest);
    }

    [Fact]
    public void Retain_ComparesIdsOrdinally()
    {
        var store = new ProbeResultStore();
        store.Record("r", Result("Probe-X"));

        store.Retain(new HashSet<string>(["probe-x"], StringComparer.Ordinal));

        Assert.Empty(store.Latest);
    }

    [Fact]
    public void Latest_IsOrderedByOrdinalTargetId()
    {
        var store = new ProbeResultStore();
        foreach (var id in new[] { "b", "B", "a", "_z", "10", "9" })
        {
            store.Record("r", Result(id));
        }

        Assert.Equal(["10", "9", "B", "_z", "a", "b"], store.Latest.Select(r => r.TargetId));
    }

    [Fact]
    public void Latest_AndLast_AreSnapshotsThatLaterRecordsDoNotMutate()
    {
        var store = new ProbeResultStore();
        store.Begin("m1", Now, true);
        store.Record("m1", Result("probe-x"));
        var latest = store.Latest;
        var last = store.Last!;

        store.Record("m1", Result("probe-y"));
        store.Complete("m1", Now.AddSeconds(1));

        Assert.Single(latest);
        Assert.Single(last.Results);
        Assert.Null(last.CompletedUtc);
    }

    [Fact]
    public async Task Store_ConcurrentRecords_LoseNothing()
    {
        var store = new ProbeResultStore();
        store.Begin("m1", Now, true);

        await Task.WhenAll(Enumerable.Range(0, 8).Select(worker => Task.Run(() =>
        {
            for (var i = 0; i < 50; i++)
            {
                store.Record("m1", Result($"t-{worker}-{i % 5}"));
                _ = store.Latest;
                _ = store.Last;
            }
        }, TestContext.Current.CancellationToken)));

        Assert.Equal(400, store.Last!.Results.Count);
        Assert.Equal(40, store.Latest.Count);
    }

    // ---------------------------------------------------------------- ProbeScheduler: cadence, overlap, timeouts

    [Fact]
    public async Task Tick_CadenceFollowsTheScheduleNotTheProbeDuration()
    {
        await using var rig = new Rig();
        rig.Runner.DefaultDelay = TimeSpan.FromSeconds(4);
        rig.Scheduler.SetPolicy(Policy(edit: json => json.With("/health/probeIntervalSeconds", 10)));
        await rig.StartAsync();
        await EventuallyAsync(() => rig.Runner.Calls.Count == 2);

        rig.Time.Advance(TimeSpan.FromSeconds(4));
        await EventuallyAsync(() => rig.Store.Last?.CompletedUtc is not null);
        rig.Time.Advance(TimeSpan.FromSeconds(6));
        await EventuallyAsync(() => rig.Runner.Calls.Count == 4);

        Assert.Equal([0d, 0d, 10d, 10d], rig.Runner.Calls.Select(c => (c.StartedUtc - Now).TotalSeconds));
    }

    [Fact]
    public async Task Tick_PreviousTickStillRunning_NeverOverlapsAndMissedTicksCoalesce()
    {
        var release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var stuck = new DelegateRunner(async (request, _) =>
        {
            // Deliberately ignores cancellation: a non-cooperative probe.
            await release.Task;
            return new ProbeResult(request.Target.Id, request.Target.Context, ProbeOutcome.ProbeOk, null, null, TimeSpan.Zero, Now);
        });
        var rig = new Rig(stuck, edit: json => json.With("/health/probeIntervalSeconds", 10));
        try
        {
            rig.Scheduler.SetPolicy(rig.Policy);
            await rig.StartAsync();
            await EventuallyAsync(() => stuck.Calls == 2);

            rig.Time.Advance(TimeSpan.FromSeconds(35));
            await SettleAsync();
            Assert.Equal(2, stuck.Calls);

            release.SetResult(true);
            await EventuallyAsync(() => stuck.Calls == 4);
            await SettleAsync();
            Assert.Equal(4, stuck.Calls);
        }
        finally
        {
            release.TrySetResult(true);
            await rig.DisposeAsync();
        }
    }

    [Fact]
    public async Task Tick_EveryTargetBackedOff_StartsNoRunAndKeepsTheLastOne()
    {
        await using var rig = new Rig();
        rig.Runner.SetOutcome("only", ProbeOutcome.TcpRefused);
        rig.Scheduler.SetPolicy(Policy(edit: json => json
            .With("/health/probeIntervalSeconds", 10)
            .With("/health/targets", Targets(Tcp("only")))));
        await rig.StartAsync();
        await EventuallyAsync(() => rig.Store.Last?.CompletedUtc is not null);
        var firstRun = rig.Store.Last!;

        rig.Time.Advance(TimeSpan.FromSeconds(10));
        await SettleAsync();

        Assert.Single(rig.Runner.Calls);
        Assert.Equal(firstRun.RunId, rig.Store.Last!.RunId);
        rig.Time.Advance(TimeSpan.FromSeconds(10));
        await EventuallyAsync(() => rig.Runner.Calls.Count == 2);
        Assert.NotEqual(firstRun.RunId, rig.Store.Last.RunId);
    }

    [Theory]
    [InlineData(0, 1)]
    [InlineData(-3, 1)]
    [InlineData(1, 1)]
    [InlineData(3, 3)]
    [InlineData(4, 4)]
    [InlineData(9, 4)]
    public async Task Tick_ConcurrencyOption_IsHonouredAndQueuedProbesDoNotTimeOutWhileWaiting(int cap, int expectedMax)
    {
        await using var rig = new Rig(options: new ServiceOptions { ProbeMaxConcurrency = cap });
        rig.Runner.DefaultDelay = TimeSpan.FromSeconds(3);
        rig.Scheduler.SetPolicy(Policy(edit: json => json
            .With("/health/targets", Targets(Tcp("t1"), Tcp("t2"), Tcp("t3"), Tcp("t4")))));
        await rig.StartAsync();

        await DrainAsync(rig, expectedResults: 4, step: TimeSpan.FromSeconds(3));

        Assert.Equal(expectedMax, rig.Runner.MaxConcurrency);
        Assert.All(rig.Store.Latest, r => Assert.Equal(ProbeOutcome.ProbeOk, r.Outcome));
        Assert.Empty(rig.Audit.Entries);
    }

    [Fact]
    public async Task Tick_ProbeJustInsideItsTimeout_IsNotATimeout()
    {
        await using var rig = new Rig();
        rig.Runner.DefaultDelay = TimeSpan.FromMilliseconds(4900);
        rig.Scheduler.SetPolicy(Policy());
        await rig.StartAsync();
        await EventuallyAsync(() => rig.Runner.Calls.Count == 2);

        rig.Time.Advance(TimeSpan.FromMilliseconds(4900));

        await EventuallyAsync(() => rig.Store.Latest.Count == 2);
        Assert.All(rig.Store.Latest, r => Assert.Equal(ProbeOutcome.ProbeOk, r.Outcome));
        Assert.Empty(rig.Audit.Entries);
    }

    [Fact]
    public async Task Tick_RunnerReturnsCancelledAfterTheDeadline_IsRecordedAsATimeoutWithTheFullElapsedTime()
    {
        var cooperative = new DelegateRunner(async (request, ct) =>
        {
            try
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, ct);
            }
            catch (OperationCanceledException)
            {
            }

            return new ProbeResult(request.Target.Id, request.Target.Context, ProbeOutcome.ProbeCancelled, null, null, TimeSpan.Zero, Now);
        });
        await using var rig = new Rig(cooperative);
        rig.Scheduler.SetPolicy(Policy());
        await rig.StartAsync();
        await EventuallyAsync(() => cooperative.Calls == 2);

        rig.Time.Advance(TimeSpan.FromSeconds(5));

        await EventuallyAsync(() => rig.Store.Latest.Count == 2);
        Assert.All(rig.Store.Latest, r => Assert.Equal(ProbeOutcome.ProbeTimeout, r.Outcome));
        Assert.Equal(2, rig.Audit.Entries.Count(e => e.Code == "PROBE_TIMEOUT"));
    }

    [Fact]
    public async Task Tick_RunnerThrowsItsOwnCancellation_IsATimeoutNotAnError()
    {
        var cancelling = new DelegateRunner((_, _) => throw new OperationCanceledException());
        await using var rig = new Rig(cancelling);
        rig.Scheduler.SetPolicy(Policy());

        await rig.StartAsync();

        await EventuallyAsync(() => rig.Store.Latest.Count == 2);
        Assert.All(rig.Store.Latest, r => Assert.Equal(ProbeOutcome.ProbeTimeout, r.Outcome));
        Assert.All(rig.Audit.Entries, e => Assert.Equal("PROBE_TIMEOUT", e.Code));
    }

    [Fact]
    public async Task Tick_RunnerThatFailsAfterAWhile_RecordsTheElapsedTimeFromTheTimeProvider()
    {
        var time = new FakeTimeProvider(Now);
        var delayArmed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var failing = new DelegateRunner(async (_, ct) =>
        {
            var delay = Task.Delay(TimeSpan.FromSeconds(2), time, ct);
            delayArmed.TrySetResult();
            await delay;
            throw new InvalidOperationException("boom");
        });
        await using var rig = new Rig(failing, time: time);
        rig.Scheduler.SetPolicy(Policy(edit: json => json.With("/health/targets", Targets(Tcp("only")))));
        await rig.StartAsync();
        // The fake timer must exist before the clock moves, else the advance misses it and the test hangs under load.
        await delayArmed.Task.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);

        rig.Time.Advance(TimeSpan.FromSeconds(2));

        await EventuallyAsync(() => rig.Store.Latest.Count == 1);
        var result = Assert.Single(rig.Store.Latest);
        Assert.Equal(ProbeOutcome.ProbeError, result.Outcome);
        Assert.Equal(TimeSpan.FromSeconds(2), result.Elapsed);
        Assert.Equal(Now, result.StartedUtc);
        Assert.Equal(ExecutionContextKind.Service, result.Context);
    }

    [Fact]
    public async Task Tick_RunnerReportsCancelledOnItsOwn_IsKeptAsCancelledAndAudited()
    {
        await using var rig = new Rig();
        rig.Runner.SetOutcome("probe-x", ProbeOutcome.ProbeCancelled);
        rig.Scheduler.SetPolicy(Policy());

        await rig.StartAsync();

        await EventuallyAsync(() => rig.Store.Latest.Count == 2);
        Assert.Equal(ProbeOutcome.ProbeCancelled, rig.Store.Latest.Single(r => r.TargetId == "probe-x").Outcome);
        Assert.Equal("probe-x", Assert.Single(rig.Audit.Entries).Context!["probeId"]);
    }

    // ---------------------------------------------------------------- ProbeScheduler: backoff

    [Theory]
    [InlineData(0, new[] { 0, 10, 20, 30 })]
    [InlineData(1, new[] { 0, 20, 40 })]
    public async Task Tick_BackoffMaxExponentOption_CapsTheDelay(int maxExponent, int[] expectedOffsets)
    {
        await using var rig = new Rig(options: new ServiceOptions { ProbeBackoffMaxExponent = maxExponent });
        rig.Runner.SetOutcome("probe-x", ProbeOutcome.DnsFailure);
        rig.Scheduler.SetPolicy(Policy(edit: json => json.With("/health/probeIntervalSeconds", 10)));
        await rig.StartAsync();
        await EventuallyAsync(() => CallsFor(rig, "probe-y").Count == 1);

        var ticks = expectedOffsets[^1] / 10 + 1;
        for (var tick = 1; tick < ticks; tick++)
        {
            rig.Time.Advance(TimeSpan.FromSeconds(10));
            var expected = tick + 1;
            await EventuallyAsync(() => CallsFor(rig, "probe-y").Count == expected);
        }

        await SettleAsync();
        Assert.Equal(expectedOffsets.Select(o => (double)o), CallsFor(rig, "probe-x").Select(c => (c.StartedUtc - Now).TotalSeconds));
    }

    [Fact]
    public async Task Tick_SuccessResetsTheFailureCount_SoTheNextFailureBacksOffOnlyOneStep()
    {
        await using var rig = new Rig();
        rig.Runner.SetOutcome("probe-x", ProbeOutcome.DnsFailure);
        rig.Scheduler.SetPolicy(Policy(edit: json => json.With("/health/probeIntervalSeconds", 10)));
        await rig.StartAsync();
        await EventuallyAsync(() => CallsFor(rig, "probe-y").Count == 1);

        rig.Runner.SetOutcome("probe-x", ProbeOutcome.ProbeOk);
        await TickAsync(rig, 1);
        await TickAsync(rig, 2);
        rig.Runner.SetOutcome("probe-x", ProbeOutcome.DnsFailure);
        await TickAsync(rig, 3);
        await TickAsync(rig, 4);
        await TickAsync(rig, 5);

        await SettleAsync();
        Assert.Equal([0d, 20d, 30d, 50d], CallsFor(rig, "probe-x").Select(c => (c.StartedUtc - Now).TotalSeconds));
    }

    [Fact]
    public async Task SetPolicy_ChangedPolicy_ForgetsTheBackoffAndProbesTheFailingTargetAtOnce()
    {
        await using var rig = new Rig();
        rig.Runner.SetOutcome("probe-x", ProbeOutcome.DnsFailure);
        rig.Scheduler.SetPolicy(Policy(edit: json => json.With("/health/probeIntervalSeconds", 10)));
        await rig.StartAsync();
        await EventuallyAsync(() => CallsFor(rig, "probe-x").Count == 1);
        await TickAsync(rig, 1);
        Assert.Single(CallsFor(rig, "probe-x"));

        rig.Scheduler.SetPolicy(Policy(edit: json => json.With("/health/probeIntervalSeconds", 20)));

        await EventuallyAsync(() => CallsFor(rig, "probe-x").Count == 2);
    }

    // ---------------------------------------------------------------- ProbeScheduler: policy shape

    [Fact]
    public async Task SetPolicy_TargetRemoved_DropsItsLatestResultAndStopsProbingIt()
    {
        await using var rig = new Rig();
        rig.Scheduler.SetPolicy(Policy());
        await rig.StartAsync();
        await EventuallyAsync(() => rig.Store.Latest.Count == 2);

        rig.Scheduler.SetPolicy(Policy(edit: json => json.With("/health/targets", Targets(Tcp("probe-y")))));

        Assert.Equal("probe-y", Assert.Single(rig.Store.Latest).TargetId);
        await EventuallyAsync(() => rig.Runner.Calls.Count == 3);
        Assert.Equal("probe-y", rig.Runner.Calls[2].Request.Target.Id);
    }

    [Fact]
    public async Task SetPolicy_OnlyUserContextTargets_ProbesNothingAndRefusesManualRuns()
    {
        await using var rig = new Rig();
        rig.Scheduler.SetPolicy(Policy(edit: json => json.With("/health/targets", Targets(Tcp("usr", context: "User")))));

        await rig.StartAsync();
        rig.Time.Advance(TimeSpan.FromMinutes(5));
        await SettleAsync();

        Assert.Empty(rig.Runner.Calls);
        var ex = await Assert.ThrowsAsync<IpcRequestException>(async () =>
            await rig.Scheduler.RequestManualAsync(null, TestContext.Current.CancellationToken));
        Assert.Equal(IpcErrorCode.BadRequest, ex.Code);
    }

    // ---------------------------------------------------------------- ProbeScheduler: manual runs

    [Fact]
    public async Task RequestManualAsync_DuplicateIds_ProbesEachTargetOnce()
    {
        await using var rig = new Rig();
        rig.Scheduler.SetPolicy(Policy());

        var ticket = await rig.Scheduler.RequestManualAsync(["probe-x", "probe-x", "probe-x"], TestContext.Current.CancellationToken);

        await EventuallyAsync(() => rig.Store.Last!.CompletedUtc is not null);
        Assert.Equal(["probe-x"], ticket.ProbeIds);
        Assert.Single(rig.Runner.Calls);
    }

    [Theory]
    [InlineData("PROBE-X")]
    [InlineData("probe-x ")]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("probe-x\0")]
    public async Task RequestManualAsync_IdThatIsNotAnExactPolicyId_IsBadRequest(string id)
    {
        await using var rig = new Rig();
        rig.Scheduler.SetPolicy(Policy());

        var ex = await Assert.ThrowsAsync<IpcRequestException>(async () =>
            await rig.Scheduler.RequestManualAsync([id], TestContext.Current.CancellationToken));

        Assert.Equal(IpcErrorCode.BadRequest, ex.Code);
        Assert.Empty(rig.Runner.Calls);
    }

    [Fact]
    public async Task RequestManualAsync_NullElementInTheIdList_IsBadRequest()
    {
        await using var rig = new Rig();
        rig.Scheduler.SetPolicy(Policy());

        var ex = await Assert.ThrowsAsync<IpcRequestException>(async () =>
            await rig.Scheduler.RequestManualAsync(["probe-x", null!], TestContext.Current.CancellationToken));

        Assert.Equal(IpcErrorCode.BadRequest, ex.Code);
        await SettleAsync();
        Assert.Empty(rig.Runner.Calls);
    }

    [Fact]
    public async Task RequestManualAsync_UnknownIdWhileARunIsInFlight_IsBadRequestAndDoesNotJoin()
    {
        await using var rig = new Rig();
        rig.Runner.DefaultDelay = TimeSpan.FromSeconds(3);
        rig.Scheduler.SetPolicy(Policy());
        var first = await rig.Scheduler.RequestManualAsync(["probe-x"], TestContext.Current.CancellationToken);
        await EventuallyAsync(() => rig.Runner.InFlight == 1);

        var ex = await Assert.ThrowsAsync<IpcRequestException>(async () =>
            await rig.Scheduler.RequestManualAsync(["nope"], TestContext.Current.CancellationToken));

        Assert.Equal(IpcErrorCode.BadRequest, ex.Code);
        Assert.Equal(first.RunId, rig.Store.Last!.RunId);
        rig.Time.Advance(TimeSpan.FromSeconds(3));
        await EventuallyAsync(() => rig.Store.Last!.CompletedUtc is not null);
    }

    [Fact]
    public async Task RequestManualAsync_RateLimited_LeavesTheLastRunAndTheRunnerUntouched()
    {
        await using var rig = new Rig();
        rig.Scheduler.SetPolicy(Policy());
        var first = await rig.Scheduler.RequestManualAsync(null, TestContext.Current.CancellationToken);
        await EventuallyAsync(() => rig.Store.Last!.CompletedUtc is not null);
        var completed = rig.Store.Last!.CompletedUtc;
        rig.Time.Advance(TimeSpan.FromSeconds(29));

        var limited = await rig.Scheduler.RequestManualAsync(["probe-x"], TestContext.Current.CancellationToken);

        Assert.False(limited.Accepted);
        Assert.False(limited.JoinedRunningRun);
        Assert.Empty(limited.ProbeIds);
        Assert.Equal(TimeSpan.FromSeconds(1), limited.RetryAfter);
        await SettleAsync();
        Assert.Equal(first.RunId, rig.Store.Last.RunId);
        Assert.Equal(completed, rig.Store.Last.CompletedUtc);
        Assert.Equal(2, rig.Runner.Calls.Count);
    }

    [Fact]
    public async Task RequestManualAsync_ProxyTarget_GetsTheApprovedProxyOthersNone()
    {
        await using var rig = new Rig();
        rig.Scheduler.SetPolicy(Policy(edit: json => json
            .With("/browser/proxyExpected", true)
            .With("/browser/approvedProxyEndpoint", "proxy.corp.example.invalid:8080")
            .With("/health/targets", Targets(Https("viaproxy", viaProxy: true), Tcp("direct")))));

        await rig.Scheduler.RequestManualAsync(null, TestContext.Current.CancellationToken);

        await EventuallyAsync(() => rig.Runner.Calls.Count == 2);
        Assert.Equal(new ProxyEndpoint("proxy.corp.example.invalid", 8080), rig.Runner.Calls.Single(c => c.Request.Target.Id == "viaproxy").Request.Proxy);
        Assert.Null(rig.Runner.Calls.Single(c => c.Request.Target.Id == "direct").Request.Proxy);
    }

    [Fact]
    public async Task RequestManualAsync_HangingProbes_AreCutOffAtTheTimeoutAndTheRunCompletes()
    {
        var hanging = new DelegateRunner(async (_, ct) =>
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, ct);
            throw new InvalidOperationException("unreachable");
        });
        await using var rig = new Rig(hanging);
        rig.Scheduler.SetPolicy(Policy());
        await rig.Scheduler.RequestManualAsync(null, TestContext.Current.CancellationToken);
        await EventuallyAsync(() => hanging.Calls == 2);

        rig.Time.Advance(TimeSpan.FromSeconds(5));

        await EventuallyAsync(() => rig.Store.Last!.CompletedUtc is not null);
        Assert.All(rig.Store.Last!.Results, r => Assert.Equal(ProbeOutcome.ProbeTimeout, r.Outcome));
        Assert.Equal(2, rig.Store.Last.Results.Count);
        var again = await rig.Scheduler.RequestManualAsync(null, TestContext.Current.CancellationToken);
        Assert.False(again.Accepted);
        Assert.Equal(IpcErrorCode.RateLimited, again.Code);
    }

    [Fact]
    public async Task RequestManualAsync_Subset_OnlyOverwritesThoseTargetsLatestResults()
    {
        await using var rig = new Rig();
        rig.Scheduler.SetPolicy(Policy());
        await rig.StartAsync();
        await EventuallyAsync(() => rig.Store.Last?.CompletedUtc is not null);
        rig.Runner.SetOutcome("probe-x", ProbeOutcome.TcpRefused);

        await rig.Scheduler.RequestManualAsync(["probe-x"], TestContext.Current.CancellationToken);

        await EventuallyAsync(() => rig.Store.Latest.Single(r => r.TargetId == "probe-x").Outcome == ProbeOutcome.TcpRefused);
        Assert.Equal(ProbeOutcome.ProbeOk, rig.Store.Latest.Single(r => r.TargetId == "probe-y").Outcome);
        await EventuallyAsync(() => rig.Store.Last!.CompletedUtc is not null && rig.Store.Last.Results.Count == 1);
        Assert.Equal(["probe-x"], rig.Store.Last!.Results.Select(r => r.TargetId));
    }

    [Fact]
    public async Task RequestManualAsync_WhilePeriodicProbesHoldEverySlot_WaitsForOneAndNeverExceedsTheCap()
    {
        await using var rig = new Rig();
        rig.Runner.DefaultDelay = TimeSpan.FromSeconds(3);
        rig.Scheduler.SetPolicy(Policy());
        await rig.StartAsync();
        await EventuallyAsync(() => rig.Runner.Calls.Count == 2);

        await rig.Scheduler.RequestManualAsync(["probe-x"], TestContext.Current.CancellationToken);
        await SettleAsync();
        Assert.Equal(2, rig.Runner.Calls.Count);
        rig.Time.Advance(TimeSpan.FromSeconds(3));
        await EventuallyAsync(() => rig.Runner.Calls.Count == 3);
        rig.Time.Advance(TimeSpan.FromSeconds(3));

        await EventuallyAsync(() => rig.Store.Last!.CompletedUtc is not null && rig.Store.Last.Results.Count == 1);
        Assert.Equal(2, rig.Runner.MaxConcurrency);
    }

    // ---------------------------------------------------------------- ProbeScheduler: stop

    [Fact]
    public async Task StopAsync_ManualRunInFlight_IsAbandonedWithoutResultsOrAudit()
    {
        var rig = new Rig();
        rig.Runner.DefaultDelay = TimeSpan.FromSeconds(3);
        rig.Scheduler.SetPolicy(Policy());
        await rig.StartAsync();
        await rig.Scheduler.RequestManualAsync(null, TestContext.Current.CancellationToken);
        await EventuallyAsync(() => rig.Runner.InFlight == 2);

        await StopWithinAsync(rig.Scheduler);

        Assert.Equal(0, rig.Runner.InFlight);
        Assert.Null(rig.Store.Last!.CompletedUtc);
        Assert.Empty(rig.Store.Latest);
        Assert.Empty(rig.Audit.Entries);
        await rig.DisposeAsync();
    }

    [Fact]
    public async Task StopAsync_PeriodicTickInFlight_IsAbandonedAndNoLaterTickRuns()
    {
        var rig = new Rig();
        rig.Runner.DefaultDelay = TimeSpan.FromSeconds(3);
        rig.Scheduler.SetPolicy(Policy());
        await rig.StartAsync();
        await EventuallyAsync(() => rig.Runner.InFlight == 2);

        await StopWithinAsync(rig.Scheduler);
        rig.Time.Advance(TimeSpan.FromMinutes(5));
        await SettleAsync();

        Assert.Equal(2, rig.Runner.Calls.Count);
        Assert.Null(rig.Store.Last!.CompletedUtc);
        Assert.Empty(rig.Store.Latest);
        Assert.Empty(rig.Audit.Entries);
        await rig.DisposeAsync();
    }

    [Fact]
    public async Task StopAsync_NeverStartedAndCalledTwice_CompletesWithoutThrowing()
    {
        var rig = new Rig();
        rig.Scheduler.SetPolicy(Policy());

        await StopWithinAsync(rig.Scheduler);
        await StopWithinAsync(rig.Scheduler);

        Assert.Empty(rig.Runner.Calls);
        await rig.DisposeAsync();
    }

    [Fact]
    public async Task RequestManualAsync_AfterStop_RunsNoProbe()
    {
        var rig = new Rig();
        rig.Scheduler.SetPolicy(Policy());
        await rig.StartAsync();
        await EventuallyAsync(() => rig.Store.Last?.CompletedUtc is not null);
        await StopWithinAsync(rig.Scheduler);
        var callsBefore = rig.Runner.Calls.Count;

        await rig.Scheduler.RequestManualAsync(null, TestContext.Current.CancellationToken);
        await SettleAsync();

        Assert.Equal(callsBefore, rig.Runner.Calls.Count);
        await rig.DisposeAsync();
    }

    // ---------------------------------------------------------------- helpers

    private static (ManualProbeGate Gate, FakeTimeProvider Time) CreateGate()
    {
        var time = new FakeTimeProvider(Now);
        return (new ManualProbeGate(time, Window), time);
    }

    private static ProbeResult Result(
        string id, ProbeOutcome outcome = ProbeOutcome.ProbeOk, ExecutionContextKind context = ExecutionContextKind.Service) =>
        new(id, context, outcome, null, null, TimeSpan.FromMilliseconds(5), Now);

    private static List<ProbeCall> CallsFor(Rig rig, string targetId) =>
        [.. rig.Runner.Calls.Where(c => c.Request.Target.Id == targetId)];

    // Advances one 10 s tick of the default test cadence and waits until probe-y (never backed off) has run for that tick.
    private static async Task TickAsync(Rig rig, int tick)
    {
        rig.Time.Advance(TimeSpan.FromSeconds(10));
        await EventuallyAsync(() => CallsFor(rig, "probe-y").Count == tick + 1);
    }

    // Steps fake time until the expected number of latest results exists; real-time pauses let the scheduler start the next wave.
    private static async Task DrainAsync(Rig rig, int expectedResults, TimeSpan step)
    {
        for (var i = 0; i < 12 && rig.Store.Latest.Count < expectedResults; i++)
        {
            await Task.Delay(100, TestContext.Current.CancellationToken);
            rig.Time.Advance(step);
        }

        await EventuallyAsync(() => rig.Store.Latest.Count == expectedResults);
    }

    private static async Task StopWithinAsync(ProbeScheduler scheduler)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        cts.CancelAfter(TimeSpan.FromSeconds(10));
        await scheduler.StopAsync(cts.Token);
    }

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
        public Rig(
            IProbeRunner? runner = null, ServiceOptions? options = null, Func<byte[], byte[]>? edit = null, FakeTimeProvider? time = null)
        {
            var settings = options ?? new ServiceOptions();
            Time = time ?? new FakeTimeProvider(Now);
            Runner = new FakeProbeRunner(Time);
            Audit = new RecordingAuditLog();
            Policy = ProbeSchedulerEdgeTests.Policy(edit: edit);
            Scheduler = new ProbeScheduler(runner ?? Runner, Store, new ManualProbeGate(Time, settings.ManualProbeMinInterval), Audit, Time, settings);
        }

        public FakeTimeProvider Time { get; }

        public FakeProbeRunner Runner { get; }

        public ProbeResultStore Store { get; } = new();

        public RecordingAuditLog Audit { get; }

        public ProbeScheduler Scheduler { get; }

        public ValidatedPolicy Policy { get; }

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
