using Microsoft.Extensions.Time.Testing;
using Ntm.Core.State;
using static Ntm.Core.State.ServiceState;
using static Ntm.Core.State.ServiceTrigger;

namespace Ntm.Core.Tests.Qa;

// QA hardening of ServiceStateMachine (SPEC 4.1, ARCHITECTURE 5.1, D21). Complements ServiceStateMachineTests with
// graph-level invariants (who may enter/leave a state), exhaustive bounded trigger sequences and hostile enum values.
public sealed class StateMachineMatrixTests
{
    private static readonly ServiceState[] AllStates = Enum.GetValues<ServiceState>();
    private static readonly ServiceTrigger[] AllTriggers = Enum.GetValues<ServiceTrigger>();

    public static TheoryData<ServiceState> EveryState()
    {
        var data = new TheoryData<ServiceState>();
        foreach (var state in AllStates)
        {
            data.Add(state);
        }

        return data;
    }

    public static TheoryData<ServiceState> EveryNonStoppedState()
    {
        var data = new TheoryData<ServiceState>();
        foreach (var state in AllStates.Where(s => s != Stopped))
        {
            data.Add(state);
        }

        return data;
    }

    private static List<(ServiceState From, ServiceTrigger Trigger, ServiceState To)> AllowedEdges()
    {
        var edges = new List<(ServiceState, ServiceTrigger, ServiceState)>();
        foreach (var state in AllStates)
        {
            foreach (var trigger in AllTriggers)
            {
                if (ServiceStateMachine.IsAllowed(state, trigger, out var to))
                {
                    edges.Add((state, trigger, to));
                }
            }
        }

        return edges;
    }

    // Breadth-first search over the allowed edges; `forbidden` states may not be visited (the start is exempt).
    private static HashSet<ServiceState> Reachable(ServiceState start, params ServiceState[] forbidden)
    {
        var edges = AllowedEdges();
        var seen = new HashSet<ServiceState> { start };
        var queue = new Queue<ServiceState>();
        queue.Enqueue(start);
        while (queue.Count > 0)
        {
            var current = queue.Dequeue();
            foreach (var edge in edges.Where(e => e.From == current && !forbidden.Contains(e.To)))
            {
                if (seen.Add(edge.To))
                {
                    queue.Enqueue(edge.To);
                }
            }
        }

        return seen;
    }

    private static ServiceStateMachine MachineIn(ServiceState target, TimeProvider time)
    {
        ServiceTrigger[] path = target switch
        {
            Starting => [],
            Monitoring => [Initialized],
            AwaitingApproval => [Initialized, ActivePolicyReady],
            Applying => [Initialized, ActivePolicyReady, GateOpened],
            Healthy => [Initialized, ActivePolicyReady, GateOpened, ApplySucceeded],
            Degraded => [AmbiguityDetected],
            Blocked => [ConflictDetected],
            RollingBack => [RevocationRequired],
            Stopped => [StopRequested],
            _ => throw new ArgumentOutOfRangeException(nameof(target)),
        };

        var machine = new ServiceStateMachine(time);
        foreach (var trigger in path)
        {
            Assert.True(machine.Fire(trigger).Allowed);
        }

        Assert.Equal(target, machine.Current);
        return machine;
    }

    // ---- Applying / Blocked gating (SPEC 4.1: no change while Blocked until IT acknowledges) -----------------

    [Fact]
    public void AllowedEdges_IntoApplying_AreOnlyGateOpenedFromAwaitingApprovalOrHealthy()
    {
        var entries = AllowedEdges().Where(e => e.To == Applying).ToList();

        Assert.Equal(2, entries.Count);
        Assert.All(entries, e => Assert.Equal(GateOpened, e.Trigger));
        Assert.Equal(new[] { AwaitingApproval, Healthy }.Order(), entries.Select(e => e.From).Order());
    }

    [Fact]
    public void Reachable_FromBlockedWithoutVisitingMonitoring_NeverIncludesApplying()
    {
        var reachable = Reachable(Blocked, Monitoring);

        Assert.DoesNotContain(Applying, reachable);
        Assert.DoesNotContain(Healthy, reachable);
        Assert.DoesNotContain(AwaitingApproval, reachable);
    }

    [Fact]
    public void Reachable_FromDegradedAndRollingBackWithoutMonitoring_NeverIncludesApplying()
    {
        Assert.DoesNotContain(Applying, Reachable(Degraded, Monitoring));
        Assert.DoesNotContain(Applying, Reachable(RollingBack, Monitoring));
    }

    [Fact]
    public void Fire_BlockedThenApplyingPath_RequiresAcknowledgementThenPolicyThenGate()
    {
        var machine = MachineIn(Blocked, new FakeTimeProvider());

        // Nothing but the documented clearing trigger moves a Blocked service out of Blocked towards Applying.
        foreach (var trigger in new[] { Initialized, ActivePolicyReady, ActivePolicyWithdrawn, GateOpened, ApplySucceeded, ApplyRolledBack,
                     RollbackCompleted, RollbackIncomplete, AmbiguityDetected })
        {
            Assert.False(machine.Fire(trigger).Allowed);
            Assert.Equal(Blocked, machine.Current);
        }

        Assert.Equal(Monitoring, machine.Fire(ItAcknowledged).To);
        Assert.False(machine.Fire(GateOpened).Allowed);
        Assert.Equal(AwaitingApproval, machine.Fire(ActivePolicyReady).To);
        Assert.Equal(Applying, machine.Fire(GateOpened).To);
    }

    [Fact]
    public void Fire_BlockedRepeatedGateOpened_NeverLeavesBlocked()
    {
        var machine = MachineIn(Blocked, new FakeTimeProvider());

        for (var i = 0; i < 1000; i++)
        {
            var transition = machine.Fire(GateOpened);

            Assert.False(transition.Allowed);
            Assert.Equal(Blocked, transition.To);
        }

        Assert.Equal(Blocked, machine.Current);
    }

    [Fact]
    public void Fire_ConflictWhileApplying_BlocksAndGateCannotReopenIt()
    {
        var machine = MachineIn(Applying, new FakeTimeProvider());

        Assert.Equal(Blocked, machine.Fire(ConflictDetected).To);
        Assert.False(machine.Fire(ApplySucceeded).Allowed);
        Assert.False(machine.Fire(GateOpened).Allowed);
        Assert.Equal(Blocked, machine.Current);
    }

    [Fact]
    public void Fire_ConflictDetectedWhileBlocked_IsAllowedSelfTransition()
    {
        var machine = MachineIn(Blocked, new FakeTimeProvider());

        var transition = machine.Fire(ConflictDetected);

        Assert.True(transition.Allowed);
        Assert.Equal(Blocked, transition.From);
        Assert.Equal(Blocked, transition.To);
    }

    // ---- D21: revocation while latched ------------------------------------------------------------------------

    [Fact]
    public void Fire_BlockedRevocationRequired_GoesToRollingBack()
    {
        var machine = MachineIn(Blocked, new FakeTimeProvider());

        var transition = machine.Fire(RevocationRequired);

        Assert.True(transition.Allowed);
        Assert.Equal(Blocked, transition.From);
        Assert.Equal(RollingBack, transition.To);
        Assert.Equal(RollingBack, machine.Current);
    }

    [Fact]
    public void Fire_BlockedRevocationThenRollbackCompleted_ReturnsToMonitoring()
    {
        var machine = MachineIn(Blocked, new FakeTimeProvider());

        Assert.Equal(RollingBack, machine.Fire(RevocationRequired).To);
        Assert.Equal(Monitoring, machine.Fire(RollbackCompleted).To);
    }

    [Fact]
    public void Fire_BlockedRevocationThenRollbackIncomplete_ReportsDegradedNotHealthy()
    {
        var machine = MachineIn(Blocked, new FakeTimeProvider());

        Assert.Equal(RollingBack, machine.Fire(RevocationRequired).To);
        Assert.Equal(Degraded, machine.Fire(RollbackIncomplete).To);
        Assert.False(machine.Fire(ApplySucceeded).Allowed);
        Assert.Equal(Degraded, machine.Current);
    }

    [Fact]
    public void Fire_RevocationRequiredTwice_SecondIsDeniedWhileRollingBack()
    {
        var machine = MachineIn(Blocked, new FakeTimeProvider());
        machine.Fire(RevocationRequired);

        var second = machine.Fire(RevocationRequired);

        Assert.False(second.Allowed);
        Assert.Equal(RollingBack, machine.Current);
    }

    [Fact]
    public void Fire_ConflictWhileRollingBack_BlocksThenRevocationRestartsRollback()
    {
        var machine = MachineIn(RollingBack, new FakeTimeProvider());

        Assert.Equal(Blocked, machine.Fire(ConflictDetected).To);
        Assert.Equal(RollingBack, machine.Fire(RevocationRequired).To);
    }

    [Theory]
    [MemberData(nameof(EveryState))]
    public void IsAllowed_RevocationRequired_ReachesRollingBackExactlyFromTheSourceSet(ServiceState from)
    {
        var allowed = ServiceStateMachine.IsAllowed(from, RevocationRequired, out var to);

        var isSource = from is Starting or Monitoring or AwaitingApproval or Healthy or Degraded or Blocked;
        Assert.Equal(isSource, allowed);
        Assert.Equal(isSource ? RollingBack : from, to);
    }

    // T19: Monitoring can hold owned routes (Blocked/Degraded keep them, then ItAcknowledged; or crash + restart), so the
    // kill switch / invalid-policy rollback must be able to leave Monitoring.
    [Theory]
    [InlineData(ConflictDetected)]
    [InlineData(AmbiguityDetected)]
    public void Fire_MonitoringAfterAcknowledgedLatch_RevocationRequiredRollsBack(ServiceTrigger latch)
    {
        var machine = new ServiceStateMachine(new FakeTimeProvider());
        Assert.True(machine.Fire(latch).Allowed);
        Assert.Equal(Monitoring, machine.Fire(ItAcknowledged).To);

        var transition = machine.Fire(RevocationRequired);

        Assert.True(transition.Allowed);
        Assert.Equal(Monitoring, transition.From);
        Assert.Equal(RollingBack, machine.Current);
        Assert.Equal(Monitoring, machine.Fire(RollbackCompleted).To);
    }

    [Fact]
    public void Fire_MonitoringAfterRestart_RevocationRequiredRollsBack()
    {
        var machine = MachineIn(Monitoring, new FakeTimeProvider());

        Assert.Equal(RollingBack, machine.Fire(RevocationRequired).To);
    }

    // ---- Graph invariants -------------------------------------------------------------------------------------

    [Fact]
    public void AllowedEdges_NeverReenterStarting()
    {
        Assert.DoesNotContain(AllowedEdges(), e => e.To == Starting);
    }

    [Fact]
    public void AllowedEdges_FromStopped_DoNotExist()
    {
        Assert.DoesNotContain(AllowedEdges(), e => e.From == Stopped);
    }

    [Fact]
    public void AllowedEdges_ToStopped_AreOnlyStopRequestedFromEveryOtherState()
    {
        var entries = AllowedEdges().Where(e => e.To == Stopped).ToList();

        Assert.All(entries, e => Assert.Equal(StopRequested, e.Trigger));
        Assert.Equal(AllStates.Where(s => s != Stopped).Order(), entries.Select(e => e.From).Order());
    }

    [Fact]
    public void AllowedEdges_SelfTransitions_AreOnlyConflictWhileBlocked()
    {
        var selfLoops = AllowedEdges().Where(e => e.From == e.To).ToList();

        var loop = Assert.Single(selfLoops);
        Assert.Equal((Blocked, ConflictDetected, Blocked), loop);
    }

    [Fact]
    public void AllowedEdges_IntoHealthy_AreOnlyApplySucceededFromApplying()
    {
        var entries = AllowedEdges().Where(e => e.To == Healthy).ToList();

        Assert.Equal((Applying, ApplySucceeded, Healthy), Assert.Single(entries));
    }

    [Fact]
    public void AllowedEdges_IntoMonitoring_AreTheFourDocumentedTriggers()
    {
        var entries = AllowedEdges().Where(e => e.To == Monitoring).ToList();

        Assert.Equal(
            new[]
            {
                (Starting, Initialized), (AwaitingApproval, ActivePolicyWithdrawn), (RollingBack, RollbackCompleted),
                (Blocked, ItAcknowledged), (Degraded, ItAcknowledged),
            }.Order(),
            entries.Select(e => (e.From, e.Trigger)).Order());
    }

    [Fact]
    public void AllowedEdges_OutOfDegraded_NeverReachHealthyOrApplyingDirectly()
    {
        var targets = AllowedEdges().Where(e => e.From == Degraded).Select(e => e.To).ToHashSet();

        Assert.Equal(new HashSet<ServiceState> { Monitoring, RollingBack, Blocked, Stopped }, targets);
    }

    [Fact]
    public void Reachable_FromStarting_CoversEveryState()
    {
        Assert.Equal(AllStates.Order(), Reachable(Starting).Order());
    }

    [Theory]
    [MemberData(nameof(EveryNonStoppedState))]
    public void Reachable_FromAnyNonStoppedState_IncludesStoppedAndNeverReturnsToStarting(ServiceState from)
    {
        var reachable = Reachable(from);

        Assert.Contains(Stopped, reachable);
        Assert.Equal(from == Starting, reachable.Contains(Starting));
    }

    [Fact]
    public void Reachable_FromStopped_IsOnlyStopped()
    {
        Assert.Equal(new HashSet<ServiceState> { Stopped }, Reachable(Stopped));
    }

    // ---- Exhaustive bounded sequences -------------------------------------------------------------------------

    [Fact]
    public void Fire_EveryTriggerSequenceUpToLengthFour_HonoursAllInvariants()
    {
        var visited = 0;
        Walk(new List<ServiceTrigger>(), 4);

        // 13 + 13^2 + 13^3 + 13^4 sequences were exercised.
        Assert.Equal(13 + 169 + 2197 + 28561, visited);

        void Walk(List<ServiceTrigger> prefix, int depth)
        {
            if (depth == 0)
            {
                return;
            }

            foreach (var trigger in AllTriggers)
            {
                prefix.Add(trigger);
                visited++;
                Replay(prefix);
                Walk(prefix, depth - 1);
                prefix.RemoveAt(prefix.Count - 1);
            }
        }
    }

    private static void Replay(IReadOnlyList<ServiceTrigger> triggers)
    {
        var machine = new ServiceStateMachine(new FakeTimeProvider());
        foreach (var trigger in triggers)
        {
            var previous = machine.Current;
            var transition = machine.Fire(trigger);

            Assert.Equal(previous, transition.From);
            Assert.Equal(trigger, transition.Trigger);
            Assert.Equal(transition.To, machine.Current);

            if (!transition.Allowed)
            {
                Assert.Equal(previous, transition.To);
            }

            if (previous == Stopped)
            {
                Assert.False(transition.Allowed);
                Assert.Equal(Stopped, machine.Current);
            }

            if (transition.Allowed)
            {
                Assert.NotEqual(Starting, transition.To);

                if (transition.To == Applying)
                {
                    Assert.Equal(GateOpened, trigger);
                    Assert.True(previous is AwaitingApproval or Healthy);
                }

                if (previous == Blocked && transition.To != Blocked)
                {
                    Assert.True(trigger is ItAcknowledged or RevocationRequired or StopRequested);
                }
            }
        }
    }

    // ---- Hostile enum values ----------------------------------------------------------------------------------

    [Theory]
    [MemberData(nameof(EveryState))]
    public void IsAllowed_UndefinedTrigger_IsDeniedFromEveryState(ServiceState from)
    {
        foreach (var bogus in new[] { (ServiceTrigger)999, (ServiceTrigger)(-1), (ServiceTrigger)AllTriggers.Length })
        {
            Assert.False(ServiceStateMachine.IsAllowed(from, bogus, out var to));
            Assert.Equal(from, to);
        }
    }

    [Theory]
    [MemberData(nameof(EveryState))]
    public void Fire_UndefinedTrigger_LeavesStateUnchangedAndReportsDenied(ServiceState from)
    {
        var machine = MachineIn(from, new FakeTimeProvider());

        var transition = machine.Fire((ServiceTrigger)999);

        Assert.False(transition.Allowed);
        Assert.Equal(from, transition.To);
        Assert.Equal(from, machine.Current);
    }

    [Fact]
    public void IsAllowed_UndefinedState_DoesNotThrowAndRejectsEntryTriggers()
    {
        var bogus = (ServiceState)99;

        foreach (var trigger in new[] { Initialized, ActivePolicyReady, ActivePolicyWithdrawn, GateOpened, ApplySucceeded, ApplyRolledBack,
                     RevocationRequired, RollbackCompleted, RollbackIncomplete, AmbiguityDetected, ItAcknowledged })
        {
            Assert.False(ServiceStateMachine.IsAllowed(bogus, trigger, out var to));
            Assert.Equal(bogus, to);
        }
    }

    // ---- Transition record / time -----------------------------------------------------------------------------

    [Fact]
    public void Fire_DeniedTransition_EchoesTriggerAndKeepsFromEqualToTo()
    {
        var machine = MachineIn(Healthy, new FakeTimeProvider());

        var transition = machine.Fire(ApplySucceeded);

        Assert.False(transition.Allowed);
        Assert.Equal(new StateTransition(Healthy, Healthy, ApplySucceeded, false, transition.Utc), transition);
    }

    [Fact]
    public void Fire_SequenceWithAdvancingClock_StampsEachCallWithItsOwnUtcInstant()
    {
        var time = new FakeTimeProvider(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
        time.SetLocalTimeZone(TimeZoneInfo.CreateCustomTimeZone("QA+5", TimeSpan.FromHours(5), "QA+5", "QA+5"));
        var machine = new ServiceStateMachine(time);

        var first = machine.Fire(Initialized);
        time.Advance(TimeSpan.FromSeconds(7));
        var second = machine.Fire(GateOpened);
        time.Advance(TimeSpan.FromSeconds(3));
        var third = machine.Fire(ActivePolicyReady);

        Assert.Equal(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero), first.Utc);
        Assert.Equal(new DateTimeOffset(2026, 6, 1, 12, 0, 7, TimeSpan.Zero), second.Utc);
        Assert.Equal(new DateTimeOffset(2026, 6, 1, 12, 0, 10, TimeSpan.Zero), third.Utc);
        Assert.All(new[] { first, second, third }, t => Assert.Equal(TimeSpan.Zero, t.Utc.Offset));
    }

    [Fact]
    public void Fire_TwoMachines_DoNotShareState()
    {
        var a = new ServiceStateMachine(new FakeTimeProvider());
        var b = new ServiceStateMachine(new FakeTimeProvider());

        a.Fire(ConflictDetected);

        Assert.Equal(Blocked, a.Current);
        Assert.Equal(Starting, b.Current);
    }
}
