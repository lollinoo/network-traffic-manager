using System.Net;
using Ntm.Core.Codes;
using Ntm.Core.Execution;
using Ntm.Core.Net;
using Ntm.Core.Routing;
using Ntm.Core.Tests.TestKit;

namespace Ntm.Core.Tests.Execution;

public class OwnershipLedgerTests
{
    private static readonly DateTimeOffset T0 = PolicyFactory.DefaultNowUtc;
    private static readonly Guid Batch = Guid.Parse("00000000-0000-0000-0000-0000000000b1");
    private static readonly Guid OpA = Guid.Parse("00000000-0000-0000-0000-0000000000a1");
    private static readonly Guid OpB = Guid.Parse("00000000-0000-0000-0000-0000000000a2");
    private static readonly ulong Luid = SnapshotBuilder.LuidOf(1);
    private static readonly RouteKey KeyA = new(SnapshotBuilder.IdOf(1), Cidr.Parse("10.20.0.0/16"), IPAddress.Parse("203.0.113.1"));

    private static JournalRecord Rec(long seq, JournalRecordKind kind, Guid? op = null, string? exceptionId = null,
        string destination = "10.20.0.0/16", RouteWriteStatus? status = null, ReleaseReason? release = null,
        NtmStatusCode? latch = null, string? policyId = PolicyFactory.DefaultPolicyId, long revision = 1, uint metric = 0) =>
        new(seq, kind, T0.AddSeconds(seq), Batch, op ?? Guid.Empty, policyId, revision, 7, exceptionId,
            SnapshotBuilder.IdOf(1), Luid, Cidr.Parse(destination), IPAddress.Parse("203.0.113.1"), metric,
            null, status, 0, release, latch);

    private static JournalRecord AddIntent(long seq, Guid op, string exceptionId = "ex-a", string destination = "10.20.0.0/16") =>
        Rec(seq, JournalRecordKind.AddIntent, op, exceptionId, destination, metric: 5);

    private static JournalRecord AddResult(long seq, Guid op, RouteWriteStatus status = RouteWriteStatus.Ok) =>
        Rec(seq, JournalRecordKind.AddResult, op, status: status);

    private static JournalReadResult Journal(JournalIssue issue, params JournalRecord[] records) => new(records, issue);

    private static JournalReadResult Journal(params JournalRecord[] records) => Journal(JournalIssue.None, records);

    [Fact]
    public void Replay_EmptyJournal_IsEmptyAndHealthy()
    {
        var ledger = OwnershipLedger.Replay(Journal());

        Assert.Empty(ledger.Owned);
        Assert.Empty(ledger.PendingIntents);
        Assert.Null(ledger.Latch);
        Assert.Equal(0, ledger.LastSeq);
        Assert.True(ledger.Healthy);
    }

    [Fact]
    public void AddIntentWithoutResult_Pending()
    {
        var intent = AddIntent(2, OpA);

        var ledger = OwnershipLedger.Replay(Journal(Rec(1, JournalRecordKind.BatchStarted), intent));

        Assert.Empty(ledger.Owned);
        Assert.Equal(intent, Assert.Single(ledger.PendingIntents));
        Assert.Equal(2, ledger.LastSeq);
        Assert.True(ledger.Healthy);
    }

    [Fact]
    public void AddResultOk_Owned()
    {
        var ledger = OwnershipLedger.Replay(Journal(
            Rec(1, JournalRecordKind.BatchStarted), AddIntent(2, OpA), AddResult(3, OpA)));

        var owned = Assert.Single(ledger.Owned);
        Assert.Equal(OpA, owned.OperationId);
        Assert.Equal(Batch, owned.BatchId);
        Assert.Equal("ex-a", owned.ExceptionId);
        Assert.Equal(KeyA, owned.Key);
        Assert.Equal(Luid, owned.InterfaceLuidAtApply);
        Assert.Equal(5u, owned.Metric);
        Assert.Equal(T0.AddSeconds(3), owned.AppliedUtc);
        Assert.Equal(PolicyFactory.DefaultPolicyId, owned.PolicyId);
        Assert.Equal(1, owned.PolicyRevision);
        Assert.False(owned.BatchCommitted);
        Assert.Empty(ledger.PendingIntents);
        Assert.True(ledger.Healthy);
    }

    [Fact]
    public void BatchCommitted_MarksOwnedRoutesCommitted()
    {
        var ledger = OwnershipLedger.Replay(Journal(
            Rec(1, JournalRecordKind.BatchStarted), AddIntent(2, OpA), AddResult(3, OpA),
            Rec(4, JournalRecordKind.BatchCommitted)));

        Assert.True(Assert.Single(ledger.Owned).BatchCommitted);
    }

    [Theory]
    [InlineData(RouteWriteStatus.AlreadyExists)]
    [InlineData(RouteWriteStatus.AccessDenied)]
    [InlineData(RouteWriteStatus.InvalidParameter)]
    [InlineData(RouteWriteStatus.NotFound)]
    [InlineData(RouteWriteStatus.Failed)]
    public void AddResultFailure_NotOwnedAndNotPending(RouteWriteStatus status)
    {
        var ledger = OwnershipLedger.Replay(Journal(AddIntent(1, OpA), AddResult(2, OpA, status)));

        Assert.Empty(ledger.Owned);
        Assert.Empty(ledger.PendingIntents);
        Assert.True(ledger.Healthy);
    }

    [Theory]
    [InlineData(RouteWriteStatus.Ok)]
    [InlineData(RouteWriteStatus.NotFound)]
    public void DeleteResult_RemovesOwnership(RouteWriteStatus status)
    {
        var ledger = OwnershipLedger.Replay(Journal(
            AddIntent(1, OpA), AddResult(2, OpA),
            Rec(3, JournalRecordKind.DeleteIntent, OpA), Rec(4, JournalRecordKind.DeleteResult, OpA, status: status)));

        Assert.Empty(ledger.Owned);
        Assert.Empty(ledger.PendingIntents);
        Assert.True(ledger.Healthy);
    }

    [Fact]
    public void DeleteResult_FreshOperationIdSameKey_RemovesOwnership()
    {
        var ledger = OwnershipLedger.Replay(Journal(
            AddIntent(1, OpA), AddResult(2, OpA),
            Rec(3, JournalRecordKind.DeleteIntent, OpB), Rec(4, JournalRecordKind.DeleteResult, OpB, status: RouteWriteStatus.Ok)));

        Assert.Empty(ledger.Owned);
        Assert.True(ledger.Healthy);
    }

    [Fact]
    public void DeleteResult_OtherRoute_KeepsOwnership()
    {
        var ledger = OwnershipLedger.Replay(Journal(
            AddIntent(1, OpA), AddResult(2, OpA),
            AddIntent(3, OpB, "ex-b", "10.30.0.0/16"), AddResult(4, OpB),
            Rec(5, JournalRecordKind.DeleteIntent, OpA), Rec(6, JournalRecordKind.DeleteResult, OpA, status: RouteWriteStatus.Ok)));

        Assert.Equal(OpB, Assert.Single(ledger.Owned).OperationId);
    }

    [Fact]
    public void DeleteResultFailure_KeepsOwnership()
    {
        var ledger = OwnershipLedger.Replay(Journal(
            AddIntent(1, OpA), AddResult(2, OpA),
            Rec(3, JournalRecordKind.DeleteIntent, OpA), Rec(4, JournalRecordKind.DeleteResult, OpA, status: RouteWriteStatus.AccessDenied)));

        Assert.Single(ledger.Owned);
        Assert.Empty(ledger.PendingIntents);
        Assert.True(ledger.Healthy);
    }

    [Fact]
    public void DeleteIntentWithoutResult_StaysOwnedAndPending()
    {
        var delete = Rec(3, JournalRecordKind.DeleteIntent, OpA);

        var ledger = OwnershipLedger.Replay(Journal(AddIntent(1, OpA), AddResult(2, OpA), delete));

        Assert.Single(ledger.Owned);
        Assert.Equal(delete, Assert.Single(ledger.PendingIntents));
    }

    [Fact]
    public void OwnershipReleased_RemovesOwnership()
    {
        var ledger = OwnershipLedger.Replay(Journal(
            AddIntent(1, OpA), AddResult(2, OpA),
            Rec(3, JournalRecordKind.OwnershipReleased, OpA, release: ReleaseReason.GoneAfterReboot)));

        Assert.Empty(ledger.Owned);
        Assert.True(ledger.Healthy);
    }

    [Fact]
    public void OwnershipReleasedAbandonedIntent_ClearsPendingAddIntent()
    {
        var ledger = OwnershipLedger.Replay(Journal(
            AddIntent(1, OpA), Rec(2, JournalRecordKind.OwnershipReleased, OpA, release: ReleaseReason.AbandonedIntent)));

        Assert.Empty(ledger.Owned);
        Assert.Empty(ledger.PendingIntents);
        Assert.True(ledger.Healthy);
    }

    [Fact]
    public void SeqGap_Unhealthy()
    {
        var ledger = OwnershipLedger.Replay(Journal(AddIntent(1, OpA), AddResult(3, OpA)));

        Assert.False(ledger.Healthy);
        Assert.Equal(3, ledger.LastSeq);
    }

    [Fact]
    public void SeqOutOfOrder_Unhealthy()
    {
        var ledger = OwnershipLedger.Replay(Journal(AddIntent(2, OpA), AddResult(1, OpA)));

        Assert.False(ledger.Healthy);
        Assert.Equal(2, ledger.LastSeq);
    }

    [Fact]
    public void SeqDuplicate_Unhealthy()
    {
        var ledger = OwnershipLedger.Replay(Journal(AddIntent(1, OpA), AddResult(1, OpA)));

        Assert.False(ledger.Healthy);
    }

    [Theory]
    [InlineData(2)]
    [InlineData(5)]
    public void FirstSeqNotOne_Unhealthy(long firstSeq)
    {
        // The head of the journal is gone: whatever it owned would be silently forgotten.
        var ledger = OwnershipLedger.Replay(Journal(AddIntent(firstSeq, OpA), AddResult(firstSeq + 1, OpA)));

        Assert.False(ledger.Healthy);
        Assert.Single(ledger.Owned);
    }

    [Fact]
    public void SameOperationAddedTwice_OwnedOnceAndUnhealthy()
    {
        var ledger = OwnershipLedger.Replay(Journal(AddIntent(1, OpA), AddResult(2, OpA), AddIntent(3, OpA), AddResult(4, OpA)));

        Assert.Equal(OpA, Assert.Single(ledger.Owned).OperationId);
        Assert.False(ledger.Healthy);
    }

    [Fact]
    public void TwoOperationsSameKey_FirstOwnedAndUnhealthy()
    {
        var ledger = OwnershipLedger.Replay(Journal(AddIntent(1, OpA), AddResult(2, OpA), AddIntent(3, OpB), AddResult(4, OpB)));

        var owned = Assert.Single(ledger.Owned);
        Assert.Equal(OpA, owned.OperationId);
        Assert.Equal(KeyA, owned.Key);
        Assert.False(ledger.Healthy);
    }

    [Fact]
    public void SameKeyAddedAgainAfterDelete_OwnedOnceAndHealthy()
    {
        var ledger = OwnershipLedger.Replay(Journal(
            AddIntent(1, OpA), AddResult(2, OpA),
            Rec(3, JournalRecordKind.DeleteIntent, OpA), Rec(4, JournalRecordKind.DeleteResult, OpA, status: RouteWriteStatus.Ok),
            AddIntent(5, OpB), AddResult(6, OpB)));

        Assert.Equal(OpB, Assert.Single(ledger.Owned).OperationId);
        Assert.True(ledger.Healthy);
    }

    [Fact]
    public void ResultWithoutIntent_Unhealthy()
    {
        var ledger = OwnershipLedger.Replay(Journal(AddResult(1, OpA)));

        Assert.False(ledger.Healthy);
        Assert.Empty(ledger.Owned);
    }

    [Fact]
    public void DeleteResultWithoutIntent_Unhealthy()
    {
        var ledger = OwnershipLedger.Replay(Journal(
            AddIntent(1, OpA), AddResult(2, OpA), Rec(3, JournalRecordKind.DeleteResult, OpA, status: RouteWriteStatus.Ok)));

        Assert.False(ledger.Healthy);
    }

    [Fact]
    public void TornTail_Healthy()
    {
        var intent = AddIntent(2, OpA);

        var ledger = OwnershipLedger.Replay(Journal(JournalIssue.TornTail, Rec(1, JournalRecordKind.BatchStarted), intent));

        Assert.True(ledger.Healthy);
        Assert.Equal(intent, Assert.Single(ledger.PendingIntents));
    }

    [Theory]
    [InlineData(JournalIssue.CorruptLine)]
    [InlineData(JournalIssue.Insecure)]
    [InlineData(JournalIssue.Unavailable)]
    public void UnhealthyIssue_Unhealthy(JournalIssue issue)
    {
        var ledger = OwnershipLedger.Replay(Journal(issue, AddIntent(1, OpA), AddResult(2, OpA)));

        Assert.False(ledger.Healthy);
    }

    [Fact]
    public void LatchThenClear_NoLatch()
    {
        var latched = OwnershipLedger.Replay(Journal(
            Rec(1, JournalRecordKind.ConflictLatched, latch: NtmStatusCode.RouteConflict, policyId: "p1", revision: 4)));
        var cleared = OwnershipLedger.Replay(Journal(
            Rec(1, JournalRecordKind.ConflictLatched, latch: NtmStatusCode.RouteConflict, policyId: "p1", revision: 4),
            Rec(2, JournalRecordKind.LatchCleared)));

        var latch = Assert.IsType<ConflictLatch>(latched.Latch);
        Assert.Equal(T0.AddSeconds(1), latch.Utc);
        Assert.Equal(NtmStatusCode.RouteConflict, latch.Code);
        Assert.Equal("p1", latch.PolicyId);
        Assert.Equal(4, latch.PolicyRevision);
        Assert.Null(cleared.Latch);
        Assert.Equal(2, cleared.LastSeq);
    }

    [Fact]
    public void LatchClearedThenLatchedAgain_LastLatchWins()
    {
        var ledger = OwnershipLedger.Replay(Journal(
            Rec(1, JournalRecordKind.ConflictLatched, latch: NtmStatusCode.RouteConflict, revision: 1),
            Rec(2, JournalRecordKind.LatchCleared),
            Rec(3, JournalRecordKind.ConflictLatched, latch: NtmStatusCode.EnforcementSuspected, revision: 2)));

        var latch = Assert.IsType<ConflictLatch>(ledger.Latch);
        Assert.Equal(NtmStatusCode.EnforcementSuspected, latch.Code);
        Assert.Equal(2, latch.PolicyRevision);
    }

    [Fact]
    public void Replay_SameJournal_IsDeterministic()
    {
        var journal = Journal(AddIntent(1, OpA), AddResult(2, OpA), AddIntent(3, OpB, "ex-b", "10.30.0.0/16"));

        var first = OwnershipLedger.Replay(journal);
        var second = OwnershipLedger.Replay(journal);

        Assert.Equal(first.Owned, second.Owned);
        Assert.Equal(first.PendingIntents, second.PendingIntents);
        Assert.Equal(first.LastSeq, second.LastSeq);
    }
}
