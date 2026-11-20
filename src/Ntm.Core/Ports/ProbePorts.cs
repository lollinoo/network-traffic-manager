using Ntm.Core.Probes;

namespace Ntm.Core.Ports;

// Implemented by Ntm.Windows.
public interface IProbeRunner
{
    Task<ProbeResult> RunAsync(ProbeRequest request, CancellationToken ct);
}
