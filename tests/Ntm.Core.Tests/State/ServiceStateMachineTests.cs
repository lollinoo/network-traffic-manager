using Microsoft.Extensions.Time.Testing;
using Ntm.Core.State;
using static Ntm.Core.State.ServiceState;
using static Ntm.Core.State.ServiceTrigger;

namespace Ntm.Core.Tests.State;

public sealed class ServiceStateMachineTests
{
    private static readonly ServiceState[] AllStates = Enum.GetValues<ServiceState>();
    private static readonly ServiceTrigger[] AllTriggers = Enum.GetValues<ServiceTrigger>();

    // ARCHITECTURE.md 5.1 transition table, spelled out independently of the implementation.
    private static readonly Dictionary<(ServiceState From, ServiceTrigger Trigger), ServiceState> Table = BuildTable();

    public static TheoryData<ServiceState, ServiceTrigger> EveryPair()
    {
        var data = new TheoryData<ServiceState, ServiceTrigger>();
        foreach (var state in AllStates)
        {
            foreach (var trigger in AllTriggers)
            {
                data.Add(state, trigger);
            }
        }

        return data;
    }

    public static TheoryData<ServiceState, ServiceTrigger> DeniedPairs()
    {
        var data = new TheoryData<ServiceState, ServiceTrigger>();
        foreach (var state in AllStates)
        {
            foreach (var trigger in AllTriggers.Where(t => !Table.ContainsKey((state, t))))
            {
                data.Add(state, trigger);
            }
        }

        return data;
    }

    public static TheoryData<ServiceTrigger> EveryTrigger()
    {
        var data = new TheoryData<ServiceTrigger>();
        foreach (var trigger in AllTriggers)
        {
            data.Add(trigger);
        }

        return data;
    }

    private static Dictionary<(ServiceState, ServiceTrigger), ServiceState> BuildTable()
    {
        var table = new Dictionary<(ServiceState, ServiceTrigger), ServiceState>();

        void Add(ServiceTrigger trigger, ServiceState to, params ServiceState[] from)
        {
            foreach (var state in from)
            {
                table.Add((state, trigger), to);
            }
        }

        Add(Initialized, Monitoring, Starting);
        Add(RevocationRequired, RollingBack, Starting, Monitoring, AwaitingApproval, Healthy, Degraded, Blocked);
        Add(AmbiguityDetected, Degraded, Starting, Applying, Healthy, AwaitingApproval, RollingBack);
        Add(ConflictDetected, Blocked, Starting, Monitoring, AwaitingApproval, Applying, Healthy, Degraded, Blocked, RollingBack);
        Add(ActivePolicyReady, AwaitingApproval, Monitoring);
        Add(ActivePolicyWithdrawn, Monitoring, AwaitingApproval);
        Add(GateOpened, Applying, AwaitingApproval, Healthy);
        Add(ApplySucceeded, Healthy, Applying);
        Add(ApplyRolledBack, AwaitingApproval, Applying);
        Add(RollbackIncomplete, Degraded, Applying, RollingBack);
        Add(RollbackCompleted, Monitoring, RollingBack);
        Add(ItAcknowledged, Monitoring, Blocked, Degraded);
        Add(StopRequested, Stopped, Starting, Monitoring, AwaitingApproval, Applying, Healthy, Degraded, Blocked, RollingBack);
        return table;
    }

    // Drives a fresh machine into the requested state through allowed triggers only.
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

    [Fact]
    public void Current_NewMachine_IsStarting()
    {
        var machine = new ServiceStateMachine(new FakeTimeProvider());

        Assert.Equal(Starting, machine.Current);
    }

    [Theory]
    [MemberData(nameof(EveryPair))]
    public void IsAllowed_EveryStateTriggerPair_MatchesTable(ServiceState from, ServiceTrigger trigger)
    {
        var expectedAllowed = Table.TryGetValue((from, trigger), out var expectedTo);

        var allowed = ServiceStateMachine.IsAllowed(from, trigger, out var to);

        Assert.Equal(expectedAllowed, allowed);
        Assert.Equal(expectedAllowed ? expectedTo : from, to);
    }

    [Theory]
    [MemberData(nameof(EveryPair))]
    public void Fire_EveryStateTriggerPair_MatchesTableAndTransitions(ServiceState from, ServiceTrigger trigger)
    {
        var machine = MachineIn(from, new FakeTimeProvider());
        var expectedAllowed = Table.TryGetValue((from, trigger), out var expectedTo);

        var transition = machine.Fire(trigger);

        Assert.Equal(from, transition.From);
        Assert.Equal(trigger, transition.Trigger);
        Assert.Equal(expectedAllowed, transition.Allowed);
        Assert.Equal(expectedAllowed ? expectedTo : from, transition.To);
        Assert.Equal(transition.To, machine.Current);
    }

    [Theory]
    [MemberData(nameof(EveryTrigger))]
    public void IsAllowed_FromStopped_IsDeniedForEveryTrigger(ServiceTrigger trigger)
    {
        Assert.False(ServiceStateMachine.IsAllowed(Stopped, trigger, out _));
    }

    [Theory]
    [MemberData(nameof(EveryTrigger))]
    public void Fire_FromStopped_StaysStopped(ServiceTrigger trigger)
    {
        var machine = MachineIn(Stopped, new FakeTimeProvider());

        var transition = machine.Fire(trigger);

        Assert.False(transition.Allowed);
        Assert.Equal(Stopped, transition.To);
        Assert.Equal(Stopped, machine.Current);
    }

    [Theory]
    [MemberData(nameof(EveryTrigger))]
    public void IsAllowed_FromBlocked_LeavesOnlyViaAcknowledgeRevocationOrStop(ServiceTrigger trigger)
    {
        var allowed = ServiceStateMachine.IsAllowed(Blocked, trigger, out var to);

        var leaves = allowed && to != Blocked;

        Assert.Equal(trigger is ItAcknowledged or RevocationRequired or StopRequested, leaves);
    }

    [Theory]
    [MemberData(nameof(DeniedPairs))]
    public void Fire_DeniedTrigger_LeavesStateUnchanged(ServiceState from, ServiceTrigger trigger)
    {
        var machine = MachineIn(from, new FakeTimeProvider());

        var transition = machine.Fire(trigger);

        Assert.False(transition.Allowed);
        Assert.Equal(from, transition.To);
        Assert.Equal(from, machine.Current);
    }

    [Fact]
    public void Fire_Allowed_StampsInjectedUtcTime()
    {
        var time = new FakeTimeProvider(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
        var machine = new ServiceStateMachine(time);
        time.Advance(TimeSpan.FromMinutes(5));

        var transition = machine.Fire(Initialized);

        Assert.Equal(new DateTimeOffset(2026, 6, 1, 12, 5, 0, TimeSpan.Zero), transition.Utc);
        Assert.Equal(TimeSpan.Zero, transition.Utc.Offset);
    }

    [Fact]
    public void Fire_Denied_StampsInjectedUtcTime()
    {
        var time = new FakeTimeProvider(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
        var machine = new ServiceStateMachine(time);
        time.Advance(TimeSpan.FromSeconds(30));

        var transition = machine.Fire(GateOpened);

        Assert.False(transition.Allowed);
        Assert.Equal(new DateTimeOffset(2026, 6, 1, 12, 0, 30, TimeSpan.Zero), transition.Utc);
    }

    [Fact]
    public void Fire_FullHappyPath_WalksThroughTheStates()
    {
        var machine = new ServiceStateMachine(new FakeTimeProvider());

        ServiceTrigger[] triggers = [Initialized, ActivePolicyReady, GateOpened, ApplySucceeded, RevocationRequired, RollbackCompleted];
        ServiceState[] expected = [Monitoring, AwaitingApproval, Applying, Healthy, RollingBack, Monitoring];

        for (var i = 0; i < triggers.Length; i++)
        {
            var transition = machine.Fire(triggers[i]);

            Assert.True(transition.Allowed);
            Assert.Equal(expected[i], machine.Current);
        }
    }
}
