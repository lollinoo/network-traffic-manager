namespace Ntm.Service.Audit;

// Limits repetitive events (SPEC 15.1): one record per (EventId, Code, RateKey) per fixed window; the number of
// records dropped meanwhile is reported on the next one that passes. Entries without a RateKey are never limited.
internal sealed class AuditRateLimiter
{
    // Bounds memory when RateKey is attacker-influenced (for example one key per IPC caller).
    internal const int MaxTrackedKeys = 1024;

    private static readonly TimeSpan DefaultWindow = TimeSpan.FromMinutes(15);

    private readonly Dictionary<(AuditEventId? EventId, string Code, string RateKey), Bucket> _buckets = [];
    private readonly Lock _gate = new();

    // True when the entry may be written; suppressed is the number of records dropped since the previous pass.
    public bool TryPass(AuditEntry entry, DateTimeOffset now, out int suppressed)
    {
        suppressed = 0;
        if (entry.RateKey is null)
        {
            return true;
        }

        var key = (entry.EventId, entry.Code, entry.RateKey);
        var window = WindowFor(entry.EventId);
        lock (_gate)
        {
            if (_buckets.TryGetValue(key, out var bucket))
            {
                if (now - bucket.WindowStart < window)
                {
                    bucket.Suppressed++;
                    return false;
                }

                suppressed = bucket.Suppressed;
                bucket.WindowStart = now;
                bucket.Suppressed = 0;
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

    // SPEC B.4: SERVICE_FAULT 1 / 5 min; VPN/network 1 / 60 s; IPC denied 1 / 60 s; everything else 1 / 15 min.
    private static TimeSpan WindowFor(AuditEventId? id) => id switch
    {
        AuditEventId.ServiceLifecycle => TimeSpan.FromMinutes(5),
        AuditEventId.NetworkOrVpnChanged or AuditEventId.IpcAccessDenied => TimeSpan.FromSeconds(60),
        _ => DefaultWindow,
    };

    private void Purge(DateTimeOffset now)
    {
        foreach (var (key, bucket) in _buckets.ToArray())
        {
            if (now - bucket.WindowStart >= WindowFor(key.EventId))
            {
                _buckets.Remove(key);
            }
        }
    }

    private sealed class Bucket
    {
        public DateTimeOffset WindowStart { get; set; }

        public int Suppressed { get; set; }
    }
}
