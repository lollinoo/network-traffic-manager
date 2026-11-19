using System.Net;
using Ntm.Core.Codes;
using Ntm.Core.Net;

namespace Ntm.Core.Execution;

public enum JournalRecordKind
{
    BatchStarted, AddIntent, AddResult, DeleteIntent, DeleteResult, BatchCommitted, BatchRolledBack,
    OwnershipReleased, ConflictLatched, LatchCleared
}

public enum PriorRouteState { Absent, PresentForeign }

public enum ReleaseReason { RemovedWithInterface, GoneAfterReboot, RemovedExternal, AbandonedIntent }

// None/TornTail = healthy.
public enum JournalIssue { None, TornTail, CorruptLine, Insecure, Unavailable }

public sealed record JournalRecord(long Seq, JournalRecordKind Kind, DateTimeOffset Utc, Guid BatchId, Guid OperationId,
    string? PolicyId, long PolicyRevision, long NetworkGeneration, string? ExceptionId,
    Guid InterfaceId, ulong InterfaceLuid, Cidr? Destination, IPAddress? NextHop, uint Metric,
    PriorRouteState? PriorState, RouteWriteStatus? Status, int NativeCode, ReleaseReason? Release, NtmStatusCode? LatchCode);

public sealed record JournalReadResult(IReadOnlyList<JournalRecord> Records, JournalIssue Issue);
