using Microsoft.Extensions.Time.Testing;
using Ntm.Service.Probes;

namespace Ntm.Service.Tests.Probes;

public class ManualProbeGateTests
{
    private static readonly TimeSpan Window = TimeSpan.FromSeconds(30);

    private static (ManualProbeGate Gate, FakeTimeProvider Time) Create()
    {
        var time = new FakeTimeProvider(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
        return (new ManualProbeGate(time, Window), time);
    }

    [Fact]
    public void Enter_FirstRequest_StartsARun()
    {
        var (gate, _) = Create();

        var decision = gate.Enter();

        Assert.Equal(ManualGateOutcome.Started, decision.Outcome);
        Assert.False(string.IsNullOrEmpty(decision.RunId));
    }

    [Fact]
    public void Enter_WhileARunIsInFlight_JoinsWithTheSameRunId()
    {
        var (gate, time) = Create();
        var first = gate.Enter();
        time.Advance(TimeSpan.FromSeconds(5));

        var second = gate.Enter();

        Assert.Equal(ManualGateOutcome.Joined, second.Outcome);
        Assert.Equal(first.RunId, second.RunId);
    }

    [Fact]
    public void Enter_RunLongerThanTheWindow_StillJoinsInsteadOfStartingAnother()
    {
        var (gate, time) = Create();
        var first = gate.Enter();
        time.Advance(TimeSpan.FromSeconds(45));

        var second = gate.Enter();

        Assert.Equal(ManualGateOutcome.Joined, second.Outcome);
        Assert.Equal(first.RunId, second.RunId);
    }

    [Fact]
    public void Enter_CompletedRunInsideTheWindow_IsRateLimitedWithTheRemainingTime()
    {
        var (gate, time) = Create();
        var first = gate.Enter();
        gate.Complete(first.RunId!);
        time.Advance(TimeSpan.FromSeconds(10));

        var second = gate.Enter();

        Assert.Equal(ManualGateOutcome.RateLimited, second.Outcome);
        Assert.Null(second.RunId);
        Assert.Equal(TimeSpan.FromSeconds(20), second.RetryAfter);
    }

    [Fact]
    public void Enter_RepeatedRateLimitedRequests_DoNotExtendTheWindow()
    {
        var (gate, time) = Create();
        gate.Complete(gate.Enter().RunId!);
        time.Advance(TimeSpan.FromSeconds(10));
        gate.Enter();
        time.Advance(TimeSpan.FromSeconds(10));
        gate.Enter();
        time.Advance(TimeSpan.FromSeconds(10));

        var decision = gate.Enter();

        Assert.Equal(ManualGateOutcome.Started, decision.Outcome);
    }

    [Fact]
    public void Enter_ExactlyAtTheWindowEnd_StartsANewRunWithADifferentId()
    {
        var (gate, time) = Create();
        var first = gate.Enter();
        gate.Complete(first.RunId!);
        time.Advance(Window);

        var second = gate.Enter();

        Assert.Equal(ManualGateOutcome.Started, second.Outcome);
        Assert.NotEqual(first.RunId, second.RunId);
    }

    [Fact]
    public void Complete_UnknownRunId_KeepsTheRunInFlight()
    {
        var (gate, _) = Create();
        var first = gate.Enter();

        gate.Complete("not-the-run");

        var second = gate.Enter();
        Assert.Equal(ManualGateOutcome.Joined, second.Outcome);
        Assert.Equal(first.RunId, second.RunId);
    }
}
