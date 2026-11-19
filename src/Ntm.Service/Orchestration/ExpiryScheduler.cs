using Ntm.Core.Policy;

namespace Ntm.Service.Orchestration;

// One timer armed to the earliest future policy deadline (authorization end, exception start or end).
internal sealed class ExpiryScheduler : IDisposable
{
    // Timer due times are limited to about 49 days; a clamped wake-up only causes a harmless re-evaluation.
    private static readonly TimeSpan MaxDelay = TimeSpan.FromDays(30);

    private readonly TriggerInbox _inbox;
    private readonly ITimer _timer;
    private readonly object _gate = new();
    private bool _disposed;

    public ExpiryScheduler(TriggerInbox inbox, TimeProvider time)
    {
        ArgumentNullException.ThrowIfNull(inbox);
        ArgumentNullException.ThrowIfNull(time);
        _inbox = inbox;
        _timer = time.CreateTimer(OnElapsed, null, Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
    }

    public void Rearm(ValidatedPolicy? policy, DateTimeOffset now)
    {
        var earliest = policy is null ? null : EarliestDeadline(policy, now);
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            var due = earliest is { } deadline ? Min(deadline - now, MaxDelay) : Timeout.InfiniteTimeSpan;
            _timer.Change(due, Timeout.InfiniteTimeSpan);
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            _disposed = true;
        }

        _timer.Dispose();
    }

    private static DateTimeOffset? EarliestDeadline(ValidatedPolicy policy, DateTimeOffset now)
    {
        DateTimeOffset? earliest = null;
        Consider(policy.Authorization.ValidUntilUtc);
        foreach (var exception in policy.Network.RouteExceptions)
        {
            Consider(exception.ValidFromUtc);
            Consider(exception.ValidUntilUtc);
        }

        return earliest;

        void Consider(DateTimeOffset? candidate)
        {
            if (candidate is { } value && value > now && (earliest is null || value < earliest))
            {
                earliest = value;
            }
        }
    }

    private static TimeSpan Min(TimeSpan a, TimeSpan b) => a < b ? a : b;

    private void OnElapsed(object? state)
    {
        try
        {
            lock (_gate)
            {
                if (!_disposed)
                {
                    _inbox.Post(TriggerKind.Expiry);
                }
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Timer callbacks must not throw.
        }
    }
}
