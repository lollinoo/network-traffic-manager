using System.ServiceProcess;

namespace Ntm.Service.Orchestration;

// Callback target of NtmServiceLifetime.OnPowerEvent. Never throws: it runs on the SCM control thread.
internal sealed class PowerSignalSource : IDisposable
{
    private readonly TriggerInbox _inbox;
    private readonly TimeSpan _resumeDebounce;
    private readonly ITimer _resumeTimer;
    private readonly object _gate = new();
    private bool _disposed;

    public PowerSignalSource(TriggerInbox inbox, TimeProvider time, TimeSpan resumeDebounce)
    {
        ArgumentNullException.ThrowIfNull(inbox);
        ArgumentNullException.ThrowIfNull(time);
        _inbox = inbox;
        _resumeDebounce = resumeDebounce;
        _resumeTimer = time.CreateTimer(OnResumeElapsed, null, Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
    }

    public void Post(PowerBroadcastStatus status)
    {
        try
        {
            lock (_gate)
            {
                if (_disposed)
                {
                    return;
                }

                switch (status)
                {
                    case PowerBroadcastStatus.QuerySuspend:
                    case PowerBroadcastStatus.Suspend:
                        // A suspend cancels a resume that is still debouncing.
                        _resumeTimer.Change(Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
                        _inbox.Post(TriggerKind.Suspended);
                        break;
                    case PowerBroadcastStatus.ResumeSuspend:
                    case PowerBroadcastStatus.ResumeAutomatic:
                        // Each resume restarts the window, so a burst yields one Resumed.
                        _resumeTimer.Change(_resumeDebounce, Timeout.InfiniteTimeSpan);
                        break;
                    default:
                        break;
                }
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Dropping a power signal is safer than faulting the service control thread.
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            _disposed = true;
        }

        _resumeTimer.Dispose();
    }

    private void OnResumeElapsed(object? state)
    {
        try
        {
            lock (_gate)
            {
                if (!_disposed)
                {
                    _inbox.Post(TriggerKind.Resumed);
                }
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Timer callbacks must not throw.
        }
    }
}
