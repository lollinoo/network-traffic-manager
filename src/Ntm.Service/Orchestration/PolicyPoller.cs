using Microsoft.Extensions.Hosting;

namespace Ntm.Service.Orchestration;

// Posts PolicyPoll every interval (default 5 minutes) so a new policy file is picked up without a reload request.
internal sealed class PolicyPoller : BackgroundService
{
    private readonly TriggerInbox _inbox;
    // Created eagerly so the cadence is anchored at construction and does not depend on when the host schedules ExecuteAsync.
    private readonly PeriodicTimer _timer;

    public PolicyPoller(TriggerInbox inbox, TimeProvider time, TimeSpan interval)
    {
        ArgumentNullException.ThrowIfNull(inbox);
        ArgumentNullException.ThrowIfNull(time);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(interval, TimeSpan.Zero);
        _inbox = inbox;
        _timer = new PeriodicTimer(interval, time);
    }

    public override void Dispose()
    {
        _timer.Dispose();
        base.Dispose();
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            while (await _timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
            {
                _inbox.Post(TriggerKind.PolicyPoll);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Normal stop.
        }
    }
}
