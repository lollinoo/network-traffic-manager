using Ntm.Core.Ports;
using Ntm.Core.Probes;

namespace Ntm.Core.Tests.TestKit;

// Scripted probe outcomes per target id (default ProbeOk). Gate holds every probe until the test completes it.
internal sealed class FakeProbeRunner : IProbeRunner
{
    private readonly Dictionary<string, ProbeOutcome> _outcomes = [];

    public List<ProbeRequest> Requests { get; } = [];

    public TaskCompletionSource? Gate { get; set; }

    // Completed when the first probe starts.
    public TaskCompletionSource Entered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public FakeProbeRunner Script(string targetId, ProbeOutcome outcome)
    {
        _outcomes[targetId] = outcome;
        return this;
    }

    public async Task<ProbeResult> RunAsync(ProbeRequest request, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        Requests.Add(request);
        Entered.TrySetResult();
        if (Gate is { } gate)
        {
            await gate.Task.WaitAsync(ct);
        }

        var outcome = _outcomes.GetValueOrDefault(request.Target.Id, ProbeOutcome.ProbeOk);
        return new ProbeResult(request.Target.Id, request.Target.Context, outcome, null, null, TimeSpan.FromMilliseconds(10),
            PolicyFactory.DefaultNowUtc);
    }
}
