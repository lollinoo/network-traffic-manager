namespace Ntm.Service.Audit;

internal interface IAuditLog
{
    // Synchronous, cheap, never throws.
    void Write(AuditEntry entry);
}

internal interface IAuditSink
{
    void Write(AuditRecord record);
}
