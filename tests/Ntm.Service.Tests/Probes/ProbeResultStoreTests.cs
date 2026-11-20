using Ntm.Service.Probes;

namespace Ntm.Service.Tests.Probes;

// RunCompleted tells the orchestrator that ServiceStatus.LastDiagnostics and the latest results changed, so it publishes them.
public class ProbeResultStoreTests
{
    private static readonly DateTimeOffset Now = new(2026, 11, 20, 12, 0, 0, TimeSpan.Zero);

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Complete_CurrentRun_RaisesRunCompletedOnce(bool manual)
    {
        var store = new ProbeResultStore();
        var raised = 0;
        store.RunCompleted += () => raised++;
        store.Begin("run-1", Now, manual);

        store.Complete("run-1", Now.AddSeconds(1));

        Assert.Equal(1, raised);
    }

    [Fact]
    public void Complete_RunInNeitherSlot_DoesNotRaise()
    {
        var store = new ProbeResultStore();
        var raised = 0;
        store.RunCompleted += () => raised++;
        store.Begin("run-1", Now, manual: true);

        store.Complete("other", Now.AddSeconds(1));

        Assert.Equal(0, raised);
    }

    [Fact]
    public void Complete_RaisesAfterTheSummaryIsClosed()
    {
        var store = new ProbeResultStore();
        DateTimeOffset? seen = null;
        store.RunCompleted += () => seen = store.Last?.CompletedUtc;
        store.Begin("run-1", Now, manual: true);

        store.Complete("run-1", Now.AddSeconds(1));

        Assert.Equal(Now.AddSeconds(1), seen);
    }
}
