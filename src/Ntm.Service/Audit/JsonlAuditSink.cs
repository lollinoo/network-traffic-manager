using System.Text.Json;

namespace Ntm.Service.Audit;

// AuditRecord -> one compact JSON line -> RotatingJsonlWriter. The writer is owned (and disposed) by the composition root.
internal sealed class JsonlAuditSink(RotatingJsonlWriter writer) : IAuditSink
{
    public void Write(AuditRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        writer.Append(JsonSerializer.SerializeToUtf8Bytes(record, AuditJsonContext.Default.AuditRecord));
    }
}
