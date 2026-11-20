using Microsoft.Extensions.Hosting;
using Ntm.Core.Ports;

namespace Ntm.Service.Orchestration;

// Forwards every network-change signal to the orchestrator inbox; a failing source is restarted, never fatal.
internal sealed class NetworkChangePump : BackgroundService
{
    internal static readonly TimeSpan DefaultRestartDelay = TimeSpan.FromSeconds(5);

    private readonly INetworkChangeSource _source;
    private readonly TriggerInbox _inbox;
    private readonly TimeProvider _time;
    private readonly TimeSpan _restartDelay;

    public NetworkChangePump(INetworkChangeSource source, TriggerInbox inbox, TimeProvider time, TimeSpan? restartDelay = null)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(inbox);
        ArgumentNullException.ThrowIfNull(time);
        _source = source;
        _inbox = inbox;
        _time = time;
        _restartDelay = restartDelay ?? DefaultRestartDelay;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await foreach (var signal in _source.WatchAsync(stoppingToken).ConfigureAwait(false))
                {
                    _inbox.Post(TriggerKind.NetworkChanged, signal.Generation);
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                // A faulting watcher must not stop the host: fall through to the delayed restart.
            }

            try
            {
                await Task.Delay(_restartDelay, _time, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }
        }
    }
}
