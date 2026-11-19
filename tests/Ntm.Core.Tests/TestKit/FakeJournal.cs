using Ntm.Core.Codes;
using Ntm.Core.Execution;
using Ntm.Core.Ports;
using Ntm.Core.Routing;

namespace Ntm.Core.Tests.TestKit;

// In-memory route journal. Records holds what a restarted service would read back; Appended only what the executor wrote.
internal sealed class FakeJournal : IRouteJournal
{
    public List<JournalRecord> Records { get; } = [];

    public List<JournalRecord> Appended { get; } = [];

    // Every AppendAsync call, failed ones included.
    public int AppendAttempts { get; private set; }

    public JournalIssue Issue { get; set; } = JournalIssue.None;

    public bool ThrowOnRead { get; set; }

    // Records for which the append throws (and is not stored).
    public Func<JournalRecord, bool>? FailAppendWhen { get; set; }

    public Task<JournalReadResult> ReadAllAsync(CancellationToken ct) =>
        ThrowOnRead ? throw new IOException("journal unreadable") : Task.FromResult(new JournalReadResult([.. Records], Issue));

    public Task AppendAsync(JournalRecord record, CancellationToken ct)
    {
        AppendAttempts++;
        if (FailAppendWhen?.Invoke(record) == true)
        {
            throw new IOException("injected append failure");
        }

        Records.Add(record);
        Appended.Add(record);
        return Task.CompletedTask;
    }

    // Adds a record as if an earlier service run had written it (Seq continues the journal). Intents carry the exception, policy and
    // key the ledger needs to own the route.
    public JournalRecord Seed(JournalRecordKind kind, DateTimeOffset utc, Guid batchId, Guid operationId = default, RouteKey? key = null,
        ulong luid = 0, uint metric = 0, RouteWriteStatus? status = null, NtmStatusCode? latch = null, long policyRevision = 1,
        string exceptionId = PolicyFactory.RouteExceptionId)
    {
        var record = new JournalRecord(Records.Count == 0 ? 1 : Records[^1].Seq + 1, kind, utc, batchId, operationId,
            PolicyFactory.DefaultPolicyId, policyRevision, 7, exceptionId, key?.InterfaceId ?? Guid.Empty, luid, key?.Destination,
            key?.NextHop, metric, null, status, 0, null, latch);
        Records.Add(record);
        return record;
    }

    public void AssertSeqContiguous() =>
        Assert.Equal(Enumerable.Range(1, Records.Count).Select(i => (long)i), Records.Select(r => r.Seq));
}
