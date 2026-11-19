using Ntm.Service.Audit;

namespace Ntm.Service.Tests.Fakes;

// Captures every AuditRecord an AuditLog hands to its sinks. Thread-safe; Records is a copy.
internal sealed class MemoryAuditSink : IAuditSink
{
    private readonly Lock _gate = new();
    private readonly List<AuditRecord> _records = [];

    public IReadOnlyList<AuditRecord> Records
    {
        get
        {
            lock (_gate)
            {
                return [.. _records];
            }
        }
    }

    public IReadOnlyList<AuditRecord> WithCode(string code) => [.. Records.Where(r => r.Code == code)];

    public void Write(AuditRecord record)
    {
        lock (_gate)
        {
            _records.Add(record);
        }
    }

    public void Clear()
    {
        lock (_gate)
        {
            _records.Clear();
        }
    }
}
