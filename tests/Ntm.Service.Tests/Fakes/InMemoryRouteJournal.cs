using System.Net;
using Ntm.Core.Execution;
using Ntm.Core.Net;
using Ntm.Core.Ports;
using Ntm.Core.Routing;
using Ntm.Service.Tests.Builders;

namespace Ntm.Service.Tests.Fakes;

// IRouteJournal over a list. Issue is what ReadAllAsync reports (Corrupt() sets CorruptLine); FailAppends makes every append throw
// like a disk error, before anything is stored.
public sealed class InMemoryRouteJournal : IRouteJournal
{
    private readonly Lock _gate = new();
    private readonly List<JournalRecord> _records = [];
    private JournalIssue _issue = JournalIssue.None;
    private bool _failAppends;
    private int _appendAttempts;

    public IReadOnlyList<JournalRecord> Records
    {
        get
        {
            lock (_gate)
            {
                return [.. _records];
            }
        }
    }

    public int AppendAttempts => Volatile.Read(ref _appendAttempts);

    public JournalIssue Issue
    {
        get
        {
            lock (_gate)
            {
                return _issue;
            }
        }
        set
        {
            lock (_gate)
            {
                _issue = value;
            }
        }
    }

    public bool FailAppends
    {
        get
        {
            lock (_gate)
            {
                return _failAppends;
            }
        }
        set
        {
            lock (_gate)
            {
                _failAppends = value;
            }
        }
    }

    public void Corrupt() => Issue = JournalIssue.CorruptLine;

    // A journal left by a crash mid-apply (T10): BatchStarted, AddIntent and (default) a successful AddResult for the default
    // route exception on the physical adapter, with no BatchCommitted. With withAddResult false the crash came before the write
    // answered: a pending AddIntent only. Returns the batch id.
    public Guid SeedIncompleteBatch(DateTimeOffset utc, string policyId = PolicyJsonBuilder.PolicyId, long policyRevision = 1,
        bool withAddResult = true)
    {
        var batchId = Guid.NewGuid();
        var operationId = Guid.NewGuid();
        var destination = Cidr.Parse(PolicyJsonBuilder.RouteDestination);
        var nextHop = IPAddress.Parse(SnapshotBuilder.PhysicalGateway);

        JournalRecord Record(JournalRecordKind kind, string? exceptionId, bool route) => new(
            NextSeq(), kind, utc, batchId, operationId, policyId, policyRevision, 1, exceptionId,
            route ? SnapshotBuilder.PhysicalId : Guid.Empty, route ? SnapshotBuilder.PhysicalLuid : 0,
            route ? destination : null, route ? nextHop : null, route ? RoutePlanner.AgentRouteMetric : 0,
            kind == JournalRecordKind.AddIntent ? PriorRouteState.Absent : null,
            kind == JournalRecordKind.AddResult ? RouteWriteStatus.Ok : null, 0, null, null);

        lock (_gate)
        {
            _records.Add(Record(JournalRecordKind.BatchStarted, null, false));
            _records.Add(Record(JournalRecordKind.AddIntent, PolicyJsonBuilder.RouteExceptionId, true));
            if (withAddResult)
            {
                _records.Add(Record(JournalRecordKind.AddResult, PolicyJsonBuilder.RouteExceptionId, true));
            }
        }

        return batchId;
    }

    public Task<JournalReadResult> ReadAllAsync(CancellationToken ct)
    {
        lock (_gate)
        {
            return Task.FromResult(new JournalReadResult([.. _records], _issue));
        }
    }

    public Task AppendAsync(JournalRecord record, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(record);
        Interlocked.Increment(ref _appendAttempts);
        lock (_gate)
        {
            if (_failAppends)
            {
                return Task.FromException(new IOException("The journal append failed (fake)."));
            }

            _records.Add(record);
        }

        return Task.CompletedTask;
    }

    // Called with _gate held: the next sequence number after the stored records.
    private long NextSeq() => _records.Count == 0 ? 1 : _records[^1].Seq + 1;
}
