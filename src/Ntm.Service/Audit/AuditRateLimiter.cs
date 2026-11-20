using System.Diagnostics.CodeAnalysis;

namespace Ntm.Service.Audit;

// The bucket a rate-limited entry belongs to.
internal readonly record struct AuditRateKey(AuditEventId? EventId, string Code, string RateKey)
{
    public static AuditRateKey Of(AuditEntry entry) =>
        new(entry.EventId, entry.Code, entry.RateKey ?? throw new ArgumentException("The entry has no rate key.", nameof(entry)));
}

// The latest entry suppressed in a window, released when the window ends. Suppressed counts the others dropped in that window.
internal sealed record PendingAudit(AuditEntry Entry, DateTimeOffset Utc, AuditScope? Scope, int Suppressed);

// Limits repetitive events (SPEC 15.1): one record per (EventId, Code, RateKey) per fixed window; the number of
// records dropped meanwhile is reported on the next one that passes. Entries without a RateKey are never limited.
// Trailing edge: the latest suppressed entry is kept, and TryTakeDue releases it once the window has ended when no later entry
// passed first. A burst therefore always ends with its final state on record, at most one window late.
internal sealed class AuditRateLimiter
{
    // Bounds memory when RateKey is attacker-influenced (for example one key per IPC caller).
    internal const int MaxTrackedKeys = 1024;

    private static readonly TimeSpan DefaultWindow = TimeSpan.FromMinutes(15);

    private readonly Dictionary<AuditRateKey, Bucket> _buckets = [];
    private readonly Lock _gate = new();

    // True when the entry may be written; suppressed is the number of records dropped since the previous pass.
    public bool TryPass(AuditEntry entry, DateTimeOffset now, out int suppressed) => TryPass(entry, now, null, out suppressed, out _);

    // flushAt is set on the first suppression of a window: the time TryTakeDue can release the pending entry.
    public bool TryPass(AuditEntry entry, DateTimeOffset now, AuditScope? scope, out int suppressed, out DateTimeOffset? flushAt)
    {
        suppressed = 0;
        flushAt = null;
        if (entry.RateKey is null)
        {
            return true;
        }

        var key = AuditRateKey.Of(entry);
        var window = WindowFor(entry.EventId);
        lock (_gate)
        {
            if (_buckets.TryGetValue(key, out var bucket))
            {
                if (now - bucket.WindowStart < window)
                {
                    bucket.Suppressed++;
                    if (bucket.Pending is null)
                    {
                        flushAt = bucket.WindowStart + window;
                    }

                    bucket.Pending = new PendingAudit(entry, now, scope, 0);
                    return false;
                }

                suppressed = bucket.Suppressed;
                bucket.Restart(now);
                return true;
            }

            if (_buckets.Count >= MaxTrackedKeys)
            {
                Purge(now);
            }

            // Still full: let the record through untracked rather than lose audit data.
            if (_buckets.Count < MaxTrackedKeys)
            {
                _buckets[key] = new Bucket { WindowStart = now };
            }

            return true;
        }
    }

    // Releases the pending entry of a window that has ended and restarts the window at now (the released record is its pass).
    // Not due yet: false with the remaining time. Nothing pending: false with retryIn null.
    public bool TryTakeDue(AuditRateKey key, DateTimeOffset now, [NotNullWhen(true)] out PendingAudit? pending, out TimeSpan? retryIn)
    {
        pending = null;
        retryIn = null;
        lock (_gate)
        {
            if (!_buckets.TryGetValue(key, out var bucket) || bucket.Pending is not { } latest)
            {
                return false;
            }

            var remaining = bucket.WindowStart + WindowFor(key.EventId) - now;
            if (remaining > TimeSpan.Zero)
            {
                retryIn = remaining;
                return false;
            }

            pending = latest with { Suppressed = bucket.Suppressed - 1 };
            bucket.Restart(now);
            return true;
        }
    }

    // SPEC B.4: SERVICE_FAULT 1 / 5 min; VPN/network 1 / 60 s; IPC denied 1 / 60 s; everything else 1 / 15 min.
    private static TimeSpan WindowFor(AuditEventId? id) => id switch
    {
        AuditEventId.ServiceLifecycle => TimeSpan.FromMinutes(5),
        AuditEventId.NetworkOrVpnChanged or AuditEventId.IpcAccessDenied => TimeSpan.FromSeconds(60),
        _ => DefaultWindow,
    };

    // A bucket still holding a pending entry is kept: dropping it would lose the record its flush is due to write.
    private void Purge(DateTimeOffset now)
    {
        foreach (var (key, bucket) in _buckets.ToArray())
        {
            if (bucket.Pending is null && now - bucket.WindowStart >= WindowFor(key.EventId))
            {
                _buckets.Remove(key);
            }
        }
    }

    private sealed class Bucket
    {
        public DateTimeOffset WindowStart { get; set; }

        public int Suppressed { get; set; }

        public PendingAudit? Pending { get; set; }

        public void Restart(DateTimeOffset now)
        {
            WindowStart = now;
            Suppressed = 0;
            Pending = null;
        }
    }
}
