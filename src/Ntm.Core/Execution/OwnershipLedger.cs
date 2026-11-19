using Ntm.Core.Codes;
using Ntm.Core.Routing;

namespace Ntm.Core.Execution;

public static class OwnershipLedger
{
    // Pure, deterministic replay of the route journal. Intents and results are paired by OperationId. A delete removes the
    // owned route with the same OperationId or the same RouteKey (the intent may carry a fresh OperationId).
    public static LedgerState Replay(JournalReadResult journal)
    {
        ArgumentNullException.ThrowIfNull(journal);

        var healthy = journal.Issue is JournalIssue.None or JournalIssue.TornTail;
        var owned = new List<OwnedRoute>();
        var pendingAdds = new Dictionary<Guid, JournalRecord>();
        var pendingDeletes = new Dictionary<Guid, JournalRecord>();
        var committedBatches = new HashSet<Guid>();
        ConflictLatch? latch = null;
        long lastSeq = 0;
        long previousSeq = 0;

        foreach (var record in journal.Records)
        {
            // Seq starts at 1: a first record with another Seq means the head of the journal is gone.
            if (record.Seq != previousSeq + 1)
            {
                healthy = false;
            }

            previousSeq = record.Seq;
            lastSeq = Math.Max(lastSeq, record.Seq);

            switch (record.Kind)
            {
                case JournalRecordKind.AddIntent:
                    pendingAdds[record.OperationId] = record;
                    break;
                case JournalRecordKind.AddResult:
                    if (!pendingAdds.Remove(record.OperationId, out var addIntent))
                    {
                        healthy = false;
                    }
                    else if (record.Status == RouteWriteStatus.Ok)
                    {
                        // A malformed intent, or a second owner of the same operation or route, is ambiguous: keep the first
                        // owner only (a route is deleted once) and distrust the journal.
                        if (TryOwn(addIntent, record, out var route)
                            && !owned.Exists(o => o.OperationId == route.OperationId || o.Key == route.Key))
                        {
                            owned.Add(route);
                        }
                        else
                        {
                            healthy = false;
                        }
                    }

                    break;
                case JournalRecordKind.DeleteIntent:
                    pendingDeletes[record.OperationId] = record;
                    break;
                case JournalRecordKind.DeleteResult:
                    if (!pendingDeletes.Remove(record.OperationId, out var deleteIntent))
                    {
                        healthy = false;
                    }
                    else if (record.Status is RouteWriteStatus.Ok or RouteWriteStatus.NotFound)
                    {
                        Release(owned, deleteIntent);
                    }

                    break;
                case JournalRecordKind.OwnershipReleased:
                    pendingAdds.Remove(record.OperationId);
                    pendingDeletes.Remove(record.OperationId);
                    Release(owned, record);
                    break;
                case JournalRecordKind.BatchCommitted:
                    committedBatches.Add(record.BatchId);
                    break;
                case JournalRecordKind.ConflictLatched:
                    latch = new ConflictLatch(record.Utc, record.LatchCode ?? NtmStatusCode.RouteConflict, record.PolicyId,
                        record.PolicyRevision);
                    break;
                case JournalRecordKind.LatchCleared:
                    latch = null;
                    break;
            }
        }

        var pending = pendingAdds.Values.Concat(pendingDeletes.Values).OrderBy(r => r.Seq).ToArray();
        var ownedRoutes = owned.Select(o => o with { BatchCommitted = committedBatches.Contains(o.BatchId) }).ToArray();
        return new LedgerState(ownedRoutes, pending, latch, lastSeq, healthy);
    }

    private static bool TryOwn(JournalRecord intent, JournalRecord result, out OwnedRoute route)
    {
        if (intent.Destination is not { } destination || intent.NextHop is null || intent.ExceptionId is null || intent.PolicyId is null)
        {
            route = null!;
            return false;
        }

        route = new OwnedRoute(intent.OperationId, intent.BatchId, intent.ExceptionId,
            new RouteKey(intent.InterfaceId, destination, intent.NextHop), intent.InterfaceLuid, intent.Metric, result.Utc,
            intent.PolicyId, intent.PolicyRevision, false);
        return true;
    }

    private static void Release(List<OwnedRoute> owned, JournalRecord record) =>
        owned.RemoveAll(o => o.OperationId == record.OperationId
            || (record.Destination is { } destination && record.NextHop is { } nextHop
                && o.Key == new RouteKey(record.InterfaceId, destination, nextHop)));
}
