using Ntm.Core.Inventory;
using Ntm.Core.Policy;
using Ntm.Core.Ports;
using Ntm.Core.Probes;

namespace Ntm.Windows.Probes;

// Runs one approved probe in a single execution context. Never throws for a probe failure; only caller cancellation propagates.
public sealed class ProbeRunner(ExecutionContextKind context, TimeProvider time) : IProbeRunner
{
    public async Task<ProbeResult> RunAsync(ProbeRequest request, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        ct.ThrowIfCancellationRequested();
        var target = request.Target;
        var startedUtc = time.GetUtcNow();
        var started = time.GetTimestamp();
        ProbeResult Result(ProbeOutcome outcome, int? status = null, int? native = null) =>
            new(target.Id, context, outcome, status, native, time.GetElapsedTime(started), startedUtc);

        // A target for the other context is never probed here (T21: a User-context path must not be judged from the service).
        if (target.Context != context || (target.ViaProxy && request.Proxy is null))
        {
            return Result(ProbeOutcome.ProbeError);
        }

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(request.Timeout);
        try
        {
            switch (target.Protocol)
            {
                case ProbeProtocol.Dns:
                    await DnsProbe.ResolveAsync(target.Host, cts.Token).ConfigureAwait(false);
                    return Result(ProbeOutcome.ProbeOk);
                case ProbeProtocol.Tcp:
                    await TcpProbe.ConnectAsync(target.Host, target.Port, cts.Token).ConfigureAwait(false);
                    return Result(ProbeOutcome.ProbeOk);
                case ProbeProtocol.Https:
                    var (outcome, status) = await HttpsProbe.GetAsync(target, target.ViaProxy ? request.Proxy : null, cts.Token).ConfigureAwait(false);
                    return Result(outcome, status);
                default:
                    return Result(ProbeOutcome.ProbeError);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            ct.ThrowIfCancellationRequested();
            if (cts.IsCancellationRequested)
            {
                return Result(target.Protocol == ProbeProtocol.Tcp ? ProbeOutcome.TcpTimeout : ProbeOutcome.ProbeTimeout);
            }

            var (outcome, native) = ProbeFailureClassifier.Classify(ex, target.Protocol, target.ViaProxy, timedOut: false);
            return Result(outcome, null, native);
        }
    }
}
