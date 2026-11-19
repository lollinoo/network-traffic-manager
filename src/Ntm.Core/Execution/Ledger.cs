using Ntm.Core.Codes;
using Ntm.Core.Routing;

namespace Ntm.Core.Execution;

public sealed record OwnedRoute(Guid OperationId, Guid BatchId, string ExceptionId, RouteKey Key, ulong InterfaceLuidAtApply,
    uint Metric, DateTimeOffset AppliedUtc, string PolicyId, long PolicyRevision, bool BatchCommitted);

public sealed record ConflictLatch(DateTimeOffset Utc, NtmStatusCode Code, string? PolicyId, long PolicyRevision);

public sealed record LedgerState(IReadOnlyList<OwnedRoute> Owned, IReadOnlyList<JournalRecord> PendingIntents, ConflictLatch? Latch,
    long LastSeq, bool Healthy)
{
    public static LedgerState Empty { get; } = new([], [], null, 0, true);
}
