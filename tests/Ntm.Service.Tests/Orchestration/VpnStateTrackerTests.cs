using Microsoft.Extensions.Time.Testing;
using Ntm.Core.Vpn;
using Ntm.Service.Orchestration;

namespace Ntm.Service.Tests.Orchestration;

public class VpnStateTrackerTests
{
    private static readonly TimeSpan Delay = TimeSpan.FromSeconds(2);

    private readonly FakeTimeProvider _time = new();

    private VpnStateTracker NewTracker() => new(_time, Delay);

    private static VpnAssessment Raw(VpnState state) => new(state, Confidence.High, [], []);

    [Fact]
    public void Observe_FirstSample_IsPendingAndStableStaysUnknown()
    {
        var tracker = NewTracker();

        var obs = tracker.Observe(Raw(VpnState.Connected));

        Assert.Equal(VpnState.Connected, obs.Raw.State);
        Assert.Equal(VpnState.Unknown, obs.Stable);
        Assert.True(obs.PendingConfirm);
        Assert.False(obs.Changed);
        Assert.Equal(VpnState.Unknown, tracker.Stable);
        Assert.True(tracker.PendingConfirm);
        Assert.Equal(0, tracker.SessionGeneration);
    }

    [Fact]
    public void Observe_TwoEqualSamplesTwoSecondsApart_BecomesStable()
    {
        var tracker = NewTracker();
        tracker.Observe(Raw(VpnState.Connected));
        _time.Advance(Delay);

        var obs = tracker.Observe(Raw(VpnState.Connected));

        Assert.Equal(VpnState.Connected, obs.Stable);
        Assert.False(obs.PendingConfirm);
        Assert.True(obs.Changed);
        Assert.Equal(VpnState.Connected, tracker.Stable);
        Assert.False(tracker.PendingConfirm);
    }

    [Fact]
    public void Observe_SecondSampleBeforeDelay_StaysPendingAndKeepsOriginalDeadline()
    {
        var tracker = NewTracker();
        tracker.Observe(Raw(VpnState.Connected));
        _time.Advance(TimeSpan.FromMilliseconds(1999));

        var early = tracker.Observe(Raw(VpnState.Connected));
        _time.Advance(TimeSpan.FromMilliseconds(1));
        var onTime = tracker.Observe(Raw(VpnState.Connected));

        Assert.True(early.PendingConfirm);
        Assert.Equal(VpnState.Unknown, early.Stable);
        Assert.False(early.Changed);
        Assert.Equal(VpnState.Connected, onTime.Stable);
        Assert.True(onTime.Changed);
    }

    [Fact]
    public void Observe_FlappingEverySecond_NeverStabilises()
    {
        var tracker = NewTracker();

        for (var i = 0; i < 10; i++)
        {
            var obs = tracker.Observe(Raw(i % 2 == 0 ? VpnState.Connected : VpnState.Disconnected));
            Assert.Equal(VpnState.Unknown, obs.Stable);
            Assert.True(obs.PendingConfirm);
            _time.Advance(TimeSpan.FromSeconds(1));
        }

        Assert.Equal(VpnState.Unknown, tracker.Stable);
        Assert.Equal(0, tracker.SessionGeneration);
    }

    [Fact]
    public void Observe_DifferentRawAfterDelay_RestartsConfirmation()
    {
        var tracker = NewTracker();
        tracker.Observe(Raw(VpnState.Connected));
        _time.Advance(Delay);

        var obs = tracker.Observe(Raw(VpnState.Disconnected));

        Assert.Equal(VpnState.Unknown, obs.Stable);
        Assert.True(obs.PendingConfirm);
        Assert.False(obs.Changed);
    }

    [Fact]
    public void Observe_StableConnectedThenDifferentRaw_KeepsStableUntilConfirmed()
    {
        var tracker = StableConnected();

        var first = tracker.Observe(Raw(VpnState.Disconnected));
        _time.Advance(Delay);
        var second = tracker.Observe(Raw(VpnState.Disconnected));

        Assert.Equal(VpnState.Connected, first.Stable);
        Assert.True(first.PendingConfirm);
        Assert.False(first.Changed);
        Assert.Equal(VpnState.Disconnected, second.Stable);
        Assert.False(second.PendingConfirm);
        Assert.True(second.Changed);
    }

    [Fact]
    public void Observe_RawMatchesStable_ClearsPendingChange()
    {
        var tracker = StableConnected();
        tracker.Observe(Raw(VpnState.Disconnected));
        _time.Advance(TimeSpan.FromSeconds(1));

        var back = tracker.Observe(Raw(VpnState.Connected));
        _time.Advance(Delay);
        var later = tracker.Observe(Raw(VpnState.Disconnected));

        Assert.False(back.PendingConfirm);
        Assert.False(back.Changed);
        Assert.Equal(VpnState.Connected, back.Stable);
        Assert.True(later.PendingConfirm);
        Assert.Equal(VpnState.Connected, later.Stable);
    }

    [Fact]
    public void Observe_StableDisconnectedConfirmed_DoesNotIncrementGeneration()
    {
        var tracker = NewTracker();
        tracker.Observe(Raw(VpnState.Disconnected));
        _time.Advance(Delay);

        var obs = tracker.Observe(Raw(VpnState.Disconnected));

        Assert.Equal(VpnState.Disconnected, obs.Stable);
        Assert.Equal(0, tracker.SessionGeneration);
    }

    [Fact]
    public void Observe_EachStableConnected_IncrementsSessionGeneration()
    {
        var tracker = StableConnected();
        Assert.Equal(1, tracker.SessionGeneration);

        Confirm(tracker, VpnState.Disconnected);
        Assert.Equal(1, tracker.SessionGeneration);

        Confirm(tracker, VpnState.Connected);
        Assert.Equal(2, tracker.SessionGeneration);

        // Further Connected samples within the same session do not bump the generation.
        _time.Advance(Delay);
        tracker.Observe(Raw(VpnState.Connected));
        Assert.Equal(2, tracker.SessionGeneration);
    }

    [Fact]
    public void Observe_UnknownRawWhileStableConnected_FailsSafeToUnknownImmediately()
    {
        var tracker = StableConnected();

        var obs = tracker.Observe(VpnAssessment.Unknown(VpnEvidence.SnapshotIncomplete));

        Assert.Equal(VpnState.Unknown, obs.Stable);
        Assert.False(obs.PendingConfirm);
        Assert.True(obs.Changed);
        Assert.Equal(VpnState.Unknown, tracker.Stable);
    }

    [Fact]
    public void Observe_UnknownRaw_ResetsPendingConfirmation()
    {
        var tracker = NewTracker();
        tracker.Observe(Raw(VpnState.Connected));
        _time.Advance(TimeSpan.FromSeconds(1));
        var unknown = tracker.Observe(VpnAssessment.Unknown());
        _time.Advance(TimeSpan.FromSeconds(1));

        var next = tracker.Observe(Raw(VpnState.Connected));

        Assert.False(unknown.PendingConfirm);
        Assert.False(unknown.Changed);
        Assert.Equal(VpnState.Unknown, unknown.Stable);
        Assert.True(next.PendingConfirm);
        Assert.Equal(VpnState.Unknown, next.Stable);
        Assert.Equal(0, tracker.SessionGeneration);
    }

    [Fact]
    public void Observe_ReconnectAfterUnknown_NeedsTwoSamplesAndBumpsGeneration()
    {
        var tracker = StableConnected();
        tracker.Observe(VpnAssessment.Unknown());

        Confirm(tracker, VpnState.Connected);

        Assert.Equal(VpnState.Connected, tracker.Stable);
        Assert.Equal(2, tracker.SessionGeneration);
    }

    [Fact]
    public void Observe_NullRaw_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => NewTracker().Observe(null!));
    }

    private VpnStateTracker StableConnected()
    {
        var tracker = NewTracker();
        Confirm(tracker, VpnState.Connected);
        return tracker;
    }

    private void Confirm(VpnStateTracker tracker, VpnState state)
    {
        tracker.Observe(Raw(state));
        _time.Advance(Delay);
        tracker.Observe(Raw(state));
    }
}
