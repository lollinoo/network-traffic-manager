using Ntm.Contracts;

namespace Ntm.Service.Ipc;

// Defaults (null = default): diagnostics 30 s, export 10 s, reload 30 s, idle eviction 10 min.
internal sealed record IpcRateLimits(
    int RequestBurst = 20,
    double RequestsPerSecond = 2,
    TimeSpan? DiagnosticsInterval = null,
    TimeSpan? ExportInterval = null,
    TimeSpan? ReloadInterval = null,
    int MaxTrackedSids = 1024,
    TimeSpan? IdleEviction = null);

// Per-SID token bucket, per-operation minimum intervals and concurrent-session caps (T14).
// The SID table is bounded: idle entries (no session, no activity for IdleEviction) are evicted
// only when the table is full; when nothing can be evicted a new SID is refused (BUSY upstream).
internal sealed class IpcRateLimiter(TimeProvider time, IpcRateLimits limits, int maxSessionsPerSid)
{
    // Retry hint for a SID refused because the table is full of active SIDs.
    private static readonly TimeSpan TableFullRetryAfter = TimeSpan.FromSeconds(1);

    private readonly Lock _gate = new();
    private readonly Dictionary<string, Entry> _entries = new(StringComparer.OrdinalIgnoreCase);
    private readonly TimeSpan _diagnosticsInterval = limits.DiagnosticsInterval ?? TimeSpan.FromSeconds(30);
    private readonly TimeSpan _exportInterval = limits.ExportInterval ?? TimeSpan.FromSeconds(10);
    private readonly TimeSpan _reloadInterval = limits.ReloadInterval ?? TimeSpan.FromSeconds(30);
    private readonly TimeSpan _idleEviction = limits.IdleEviction ?? TimeSpan.FromMinutes(10);

    internal int TrackedSidCount
    {
        get
        {
            lock (_gate)
            {
                return _entries.Count;
            }
        }
    }

    // false => BUSY (per-SID session cap reached, or no room to track a new SID).
    public bool TryEnterSession(string sid)
    {
        ArgumentException.ThrowIfNullOrEmpty(sid);
        lock (_gate)
        {
            var now = time.GetTimestamp();
            var entry = GetOrAdd(sid, now);
            if (entry is null || entry.Sessions >= maxSessionsPerSid)
            {
                return false;
            }

            entry.Sessions++;
            entry.LastActivity = now;
            return true;
        }
    }

    public void ExitSession(string sid)
    {
        ArgumentException.ThrowIfNullOrEmpty(sid);
        lock (_gate)
        {
            if (_entries.TryGetValue(sid, out var entry) && entry.Sessions > 0)
            {
                entry.Sessions--;
                entry.LastActivity = time.GetTimestamp();
            }
        }
    }

    // null => allowed; otherwise the time to wait before a token is available.
    public TimeSpan? TryAcquireRequest(string sid)
    {
        ArgumentException.ThrowIfNullOrEmpty(sid);
        lock (_gate)
        {
            var now = time.GetTimestamp();
            var entry = GetOrAdd(sid, now);
            if (entry is null)
            {
                return TableFullRetryAfter;
            }

            var elapsed = time.GetElapsedTime(entry.Refilled, now).TotalSeconds;
            entry.Tokens = Math.Min(limits.RequestBurst, entry.Tokens + (elapsed * limits.RequestsPerSecond));
            entry.Refilled = now;
            entry.LastActivity = now;
            if (entry.Tokens >= 1)
            {
                entry.Tokens -= 1;
                return null;
            }

            // rounded to 1 microsecond first so floating-point noise never adds a spurious millisecond
            var waitMs = Math.Round((1 - entry.Tokens) / limits.RequestsPerSecond * 1000, 6);
            return TimeSpan.FromMilliseconds(Math.Ceiling(waitMs));
        }
    }

    // null => allowed (and the interval starts now); otherwise the remaining wait.
    // Operations without a minimum interval are never limited here.
    public TimeSpan? TryAcquireOperation(string sid, IpcOperation op)
    {
        ArgumentException.ThrowIfNullOrEmpty(sid);
        var interval = op switch
        {
            IpcOperation.RunApprovedDiagnostics => _diagnosticsInterval,
            IpcOperation.ExportDiagnosticReport => _exportInterval,
            IpcOperation.ReloadPolicy => _reloadInterval,
            _ => TimeSpan.Zero,
        };
        if (interval <= TimeSpan.Zero)
        {
            return null;
        }

        lock (_gate)
        {
            var now = time.GetTimestamp();
            var entry = GetOrAdd(sid, now);
            if (entry is null)
            {
                return TableFullRetryAfter;
            }

            entry.LastActivity = now;
            if (entry.LastGranted.TryGetValue(op, out var last))
            {
                var remaining = interval - time.GetElapsedTime(last, now);
                if (remaining > TimeSpan.Zero)
                {
                    return remaining;
                }
            }

            entry.LastGranted[op] = now;
            return null;
        }
    }

    // Caller holds _gate. Null => the table is full of entries that cannot be evicted.
    private Entry? GetOrAdd(string sid, long now)
    {
        if (_entries.TryGetValue(sid, out var existing))
        {
            return existing;
        }

        if (_entries.Count >= limits.MaxTrackedSids)
        {
            EvictIdle(now);
            if (_entries.Count >= limits.MaxTrackedSids)
            {
                return null;
            }
        }

        var entry = new Entry { Tokens = limits.RequestBurst, Refilled = now, LastActivity = now };
        _entries.Add(sid, entry);
        return entry;
    }

    private void EvictIdle(long now)
    {
        List<string>? stale = null;
        foreach (var (sid, entry) in _entries)
        {
            if (entry.Sessions == 0 && time.GetElapsedTime(entry.LastActivity, now) >= _idleEviction)
            {
                (stale ??= []).Add(sid);
            }
        }

        if (stale is null)
        {
            return;
        }

        foreach (var sid in stale)
        {
            _entries.Remove(sid);
        }
    }

    private sealed class Entry
    {
        public int Sessions { get; set; }

        public double Tokens { get; set; }

        public long Refilled { get; set; }

        public long LastActivity { get; set; }

        public Dictionary<IpcOperation, long> LastGranted { get; } = [];
    }
}
