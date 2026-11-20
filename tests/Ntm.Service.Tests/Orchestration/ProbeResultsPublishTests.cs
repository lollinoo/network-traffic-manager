using Ntm.Core.Codes;
using Ntm.Core.Probes;
using Ntm.Service.Orchestration;
using Ntm.Service.Tests.Builders;
using Ntm.Service.Tests.Harness;

namespace Ntm.Service.Tests.Orchestration;

// A probe run that ends between two evaluations reaches the published status (what GetStatus and the report read) on its own:
// before, its results waited for the next network, VPN or policy trigger, so the UI gave up after 60 s with "results pending".
public class ProbeResultsPublishTests
{
    private static readonly TimeSpan WaitLimit = TimeSpan.FromSeconds(10);

    private static async Task<ServiceHarness> StartedAsync()
    {
        var h = new ServiceHarness();
        h.UseActivePolicy();
        await h.StartStableAsync();
        return h;
    }

    // The manual run and the publish it triggers run on other threads: poll the published status in real time.
    private static async Task<bool> PublishedAsync(ServiceHarness h, string runId)
    {
        var deadline = DateTime.UtcNow + WaitLimit;
        while (DateTime.UtcNow < deadline)
        {
            if (h.Status.LastDiagnostics is { CompletedUtc: not null } run && run.RunId == runId)
            {
                return true;
            }

            await Task.Delay(10, TestContext.Current.CancellationToken);
        }

        return false;
    }

    [Fact]
    public async Task ManualRun_CompletedWithoutAnotherTrigger_IsInThePublishedStatus()
    {
        await using var h = await StartedAsync();

        var ticket = await h.ProbeScheduler.RequestManualAsync(null, TestContext.Current.CancellationToken);

        Assert.True(await PublishedAsync(h, ticket.RunId!), "the completed manual run never reached the published status");
        Assert.Equal(
            [PolicyJsonBuilder.ProbeXId, PolicyJsonBuilder.ProbeYId],
            h.Status.LastDiagnostics!.Results.Select(r => r.TargetId).Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task ManualRun_FailedProbe_StatusCodeFollowsWithoutAnotherTrigger()
    {
        await using var h = await StartedAsync();
        Assert.Equal(NtmStatusCode.Ok, h.Status.Code);
        h.Probes.SetOutcome(PolicyJsonBuilder.ProbeXId, ProbeOutcome.DnsFailure);

        var ticket = await h.ProbeScheduler.RequestManualAsync(null, TestContext.Current.CancellationToken);

        Assert.True(await PublishedAsync(h, ticket.RunId!));
        Assert.Equal(NtmStatusCode.DnsFailure, h.Status.Code);
    }

    [Fact]
    public async Task ManualRun_Published_DoesNotCaptureOrTouchRoutes()
    {
        await using var h = await StartedAsync();
        var captures = h.Inventory.CaptureCount;
        var routeCalls = h.Table.Calls.Count;
        var state = h.Status.State;

        var ticket = await h.ProbeScheduler.RequestManualAsync(null, TestContext.Current.CancellationToken);

        Assert.True(await PublishedAsync(h, ticket.RunId!));
        await h.PostAsync(TriggerKind.None);
        Assert.Equal(captures, h.Inventory.CaptureCount);
        Assert.Equal(routeCalls, h.Table.Calls.Count);
        Assert.Equal(state, h.Status.State);
    }
}
