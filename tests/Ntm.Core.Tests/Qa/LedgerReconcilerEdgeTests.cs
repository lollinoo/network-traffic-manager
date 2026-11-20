using System.Net;
using System.Text.Json.Nodes;
using Ntm.Core.Codes;
using Ntm.Core.Execution;
using Ntm.Core.Inventory;
using Ntm.Core.Net;
using Ntm.Core.Routing;
using Ntm.Core.Tests.TestKit;

namespace Ntm.Core.Tests.Qa;

// QA edge cases for OwnershipLedger, OwnedRouteReconciler and JournalCodec (T05, T08, T09, T10). Complements the module tests in
// Execution/; no duplicates of them.
public class LedgerReconcilerEdgeTests
{
    private const string Dest = "10.20.0.0/16";
    private const string Hop = "203.0.113.1";
    private const uint OwnedMetric = 5;

    private static readonly DateTimeOffset T0 = PolicyFactory.DefaultNowUtc;
    private static readonly Guid Batch1 = Guid.Parse("00000000-0000-0000-0000-0000000000b1");
    private static readonly Guid Batch2 = Guid.Parse("00000000-0000-0000-0000-0000000000b2");
    private static readonly Guid OpA = Guid.Parse("00000000-0000-0000-0000-0000000000a1");
    private static readonly Guid OpB = Guid.Parse("00000000-0000-0000-0000-0000000000a2");
    private static readonly Guid OpC = Guid.Parse("00000000-0000-0000-0000-0000000000a3");
    private static readonly ulong Luid1 = SnapshotBuilder.LuidOf(1);

    // ---------------------------------------------------------------- ledger helpers

    private static JournalRecord Rec(long seq, JournalRecordKind kind, Guid? op = null, Guid? batch = null, string? exceptionId = null,
        string? destination = Dest, string? nextHop = Hop, Guid? iface = null, ulong? luid = null,
        RouteWriteStatus? status = null, ReleaseReason? release = null, NtmStatusCode? latch = null,
        string? policyId = "p1", long revision = 1, uint metric = OwnedMetric) =>
        new(seq, kind, T0.AddSeconds(seq), batch ?? Batch1, op ?? Guid.Empty, policyId, revision, 7, exceptionId,
            iface ?? SnapshotBuilder.IdOf(1), luid ?? Luid1, destination is null ? null : Cidr.Parse(destination),
            nextHop is null ? null : IPAddress.Parse(nextHop), metric, null, status, 0, release, latch);

    private static JournalRecord Add(long seq, Guid op, string destination = Dest, Guid? batch = null, string exceptionId = "ex-a",
        Guid? iface = null) =>
        Rec(seq, JournalRecordKind.AddIntent, op, batch, exceptionId, destination, iface: iface);

    private static JournalRecord AddOk(long seq, Guid op, RouteWriteStatus? status = RouteWriteStatus.Ok) =>
        Rec(seq, JournalRecordKind.AddResult, op, status: status);

    private static JournalReadResult Journal(JournalIssue issue, params JournalRecord[] records) => new(records, issue);

    private static JournalReadResult Journal(params JournalRecord[] records) => Journal(JournalIssue.None, records);

    private static LedgerState Replay(params JournalRecord[] records) => OwnershipLedger.Replay(Journal(records));

    // ---------------------------------------------------------------- ledger: duplicates, orphans

    [Fact]
    public void Replay_NullJournal_Throws() =>
        Assert.Throws<ArgumentNullException>(() => OwnershipLedger.Replay(null!));

    [Fact]
    public void Replay_DuplicateAddIntentSameOperation_LaterIntentReplacesEarlier()
    {
        var later = Add(2, OpA, "10.30.0.0/16");

        var ledger = Replay(Add(1, OpA), later);

        Assert.Equal(later, Assert.Single(ledger.PendingIntents));
    }

    [Fact]
    public void Replay_DuplicateAddIntentThenResult_OwnsTheLaterIntent()
    {
        var ledger = Replay(Add(1, OpA), Add(2, OpA, "10.30.0.0/16"), AddOk(3, OpA));

        var owned = Assert.Single(ledger.Owned);
        Assert.Equal(Cidr.Parse("10.30.0.0/16"), owned.Key.Destination);
        Assert.Empty(ledger.PendingIntents);
    }

    [Fact]
    public void Replay_DuplicateAddResultSameOperation_SecondIsAnOrphanAndUnhealthy()
    {
        var ledger = Replay(Add(1, OpA), AddOk(2, OpA), AddOk(3, OpA));

        Assert.Single(ledger.Owned);
        Assert.False(ledger.Healthy);
    }

    [Fact]
    public void Replay_SameOperationAddedTwice_NeverReportsTheSameRouteOwnedTwiceWhileHealthy()
    {
        var ledger = Replay(Add(1, OpA), AddOk(2, OpA), Add(3, OpA), AddOk(4, OpA));

        AssertNoDuplicateOwnershipWhileHealthy(ledger);
    }

    [Fact]
    public void Replay_TwoOperationsSameKeyBothOk_NeverReportsTheSameRouteOwnedTwiceWhileHealthy()
    {
        var ledger = Replay(Add(1, OpA), AddOk(2, OpA), Add(3, OpB), AddOk(4, OpB));

        AssertNoDuplicateOwnershipWhileHealthy(ledger);
    }

    private static void AssertNoDuplicateOwnershipWhileHealthy(LedgerState ledger)
    {
        // A route key can be owned once: either the journal is flagged unhealthy or the replay collapses the duplicate.
        var distinctKeys = ledger.Owned.Select(o => o.Key).Distinct().Count();
        var distinctOps = ledger.Owned.Select(o => o.OperationId).Distinct().Count();
        Assert.True(!ledger.Healthy || (distinctKeys == ledger.Owned.Count && distinctOps == ledger.Owned.Count),
            $"healthy ledger owns {ledger.Owned.Count} entries for {distinctKeys} keys / {distinctOps} operations");
    }

    [Fact]
    public void Replay_AddResultWithNullStatus_IsNotOwnedAndNotPending()
    {
        var ledger = Replay(Add(1, OpA), AddOk(2, OpA, status: null));

        Assert.Empty(ledger.Owned);
        Assert.Empty(ledger.PendingIntents);
    }

    [Theory]
    [InlineData("destination")]
    [InlineData("nextHop")]
    [InlineData("exceptionId")]
    [InlineData("policyId")]
    public void Replay_OkResultForIntentMissingAField_IsNotOwnedAndUnhealthy(string missing)
    {
        var intent = Rec(1, JournalRecordKind.AddIntent, OpA, exceptionId: missing == "exceptionId" ? null : "ex-a",
            destination: missing == "destination" ? null : Dest, nextHop: missing == "nextHop" ? null : Hop,
            policyId: missing == "policyId" ? null : "p1");

        var ledger = Replay(intent, AddOk(2, OpA));

        Assert.Empty(ledger.Owned);
        Assert.Empty(ledger.PendingIntents);
        Assert.False(ledger.Healthy);
    }

    [Fact]
    public void Replay_OwnedRoute_TakesFieldsFromIntentAndTimestampFromResult()
    {
        var intent = Rec(1, JournalRecordKind.AddIntent, OpA, Batch2, "ex-a", luid: 111, metric: 9, revision: 3);
        var result = Rec(2, JournalRecordKind.AddResult, OpA, status: RouteWriteStatus.Ok, luid: 222, metric: 77,
            destination: "10.99.0.0/16", revision: 8);

        var owned = Assert.Single(Replay(intent, result).Owned);

        Assert.Equal(111UL, owned.InterfaceLuidAtApply);
        Assert.Equal(9u, owned.Metric);
        Assert.Equal(3, owned.PolicyRevision);
        Assert.Equal(Batch2, owned.BatchId);
        Assert.Equal(Cidr.Parse(Dest), owned.Key.Destination);
        Assert.Equal(result.Utc, owned.AppliedUtc);
    }

    // ---------------------------------------------------------------- ledger: delete / release classification

    [Fact]
    public void Replay_DeleteForOtherInterfaceSameDestinationAndHop_KeepsOwnership()
    {
        var ledger = Replay(Add(1, OpA), AddOk(2, OpA),
            Rec(3, JournalRecordKind.DeleteIntent, OpB, iface: SnapshotBuilder.IdOf(2)),
            Rec(4, JournalRecordKind.DeleteResult, OpB, iface: SnapshotBuilder.IdOf(2), status: RouteWriteStatus.Ok));

        Assert.Single(ledger.Owned);
        Assert.True(ledger.Healthy);
    }

    [Fact]
    public void Replay_DeleteForOtherNextHopSameDestination_KeepsOwnership()
    {
        var ledger = Replay(Add(1, OpA), AddOk(2, OpA),
            Rec(3, JournalRecordKind.DeleteIntent, OpB, nextHop: "203.0.113.2"),
            Rec(4, JournalRecordKind.DeleteResult, OpB, nextHop: "203.0.113.2", status: RouteWriteStatus.Ok));

        Assert.Single(ledger.Owned);
    }

    [Fact]
    public void Replay_DeleteOfNeverOwnedRoute_IsHealthyAndChangesNothing()
    {
        var ledger = Replay(Rec(1, JournalRecordKind.DeleteIntent, OpA), Rec(2, JournalRecordKind.DeleteResult, OpA, status: RouteWriteStatus.Ok));

        Assert.Empty(ledger.Owned);
        Assert.Empty(ledger.PendingIntents);
        Assert.True(ledger.Healthy);
    }

    [Fact]
    public void Replay_DeleteIntentWithoutKeyAndFreshOperation_CannotReleaseAnything()
    {
        var ledger = Replay(Add(1, OpA), AddOk(2, OpA),
            Rec(3, JournalRecordKind.DeleteIntent, OpB, destination: null, nextHop: null),
            Rec(4, JournalRecordKind.DeleteResult, OpB, status: RouteWriteStatus.Ok));

        Assert.Single(ledger.Owned);
    }

    [Fact]
    public void Replay_DeleteDeniedThenRetriedOk_ReleasesOwnership()
    {
        var ledger = Replay(Add(1, OpA), AddOk(2, OpA),
            Rec(3, JournalRecordKind.DeleteIntent, OpB), Rec(4, JournalRecordKind.DeleteResult, OpB, status: RouteWriteStatus.AccessDenied),
            Rec(5, JournalRecordKind.DeleteIntent, OpC), Rec(6, JournalRecordKind.DeleteResult, OpC, status: RouteWriteStatus.Ok));

        Assert.Empty(ledger.Owned);
        Assert.Empty(ledger.PendingIntents);
        Assert.True(ledger.Healthy);
    }

    [Fact]
    public void Replay_DeleteResultWithNullStatus_KeepsOwnership()
    {
        var ledger = Replay(Add(1, OpA), AddOk(2, OpA),
            Rec(3, JournalRecordKind.DeleteIntent, OpA), Rec(4, JournalRecordKind.DeleteResult, OpA, status: null));

        Assert.Single(ledger.Owned);
        Assert.Empty(ledger.PendingIntents);
    }

    [Fact]
    public void Replay_ReAddAfterDelete_OwnsOnlyTheNewOperation()
    {
        var ledger = Replay(Add(1, OpA), AddOk(2, OpA),
            Rec(3, JournalRecordKind.DeleteIntent, OpA), Rec(4, JournalRecordKind.DeleteResult, OpA, status: RouteWriteStatus.Ok),
            Add(5, OpB), AddOk(6, OpB));

        var owned = Assert.Single(ledger.Owned);
        Assert.Equal(OpB, owned.OperationId);
        Assert.True(ledger.Healthy);
    }

    [Theory]
    [InlineData(ReleaseReason.RemovedWithInterface)]
    [InlineData(ReleaseReason.GoneAfterReboot)]
    [InlineData(ReleaseReason.RemovedExternal)]
    [InlineData(ReleaseReason.AbandonedIntent)]
    [InlineData(null)]
    public void Replay_OwnershipReleased_AnyReasonReleases(ReleaseReason? reason)
    {
        var ledger = Replay(Add(1, OpA), AddOk(2, OpA), Rec(3, JournalRecordKind.OwnershipReleased, OpA, release: reason));

        Assert.Empty(ledger.Owned);
        Assert.True(ledger.Healthy);
    }

    [Fact]
    public void Replay_OwnershipReleasedWithFreshOperationSameKey_ReleasesByKey()
    {
        var ledger = Replay(Add(1, OpA), AddOk(2, OpA),
            Rec(3, JournalRecordKind.OwnershipReleased, OpB, release: ReleaseReason.RemovedExternal));

        Assert.Empty(ledger.Owned);
    }

    [Fact]
    public void Replay_OwnershipReleasedForUnknownOperationWithoutKey_ChangesNothing()
    {
        var ledger = Replay(Add(1, OpA), AddOk(2, OpA),
            Rec(3, JournalRecordKind.OwnershipReleased, OpB, destination: null, nextHop: null, release: ReleaseReason.RemovedExternal));

        Assert.Single(ledger.Owned);
        Assert.True(ledger.Healthy);
    }

    [Fact]
    public void Replay_OwnershipReleasedWhileDeletePending_ClearsThePendingDelete()
    {
        var ledger = Replay(Add(1, OpA), AddOk(2, OpA), Rec(3, JournalRecordKind.DeleteIntent, OpA),
            Rec(4, JournalRecordKind.OwnershipReleased, OpA, release: ReleaseReason.RemovedExternal));

        Assert.Empty(ledger.Owned);
        Assert.Empty(ledger.PendingIntents);
    }

    [Fact]
    public void Replay_OurDeleteVersusExternalRemoval_OnlyTheExternalOneStaysOwnedForTheReconciler()
    {
        // Removed by us: DeleteIntent+DeleteResult(Ok) releases the route, so nothing is left to classify as external.
        // Removed by someone else: the ledger still owns it, and the reconciler reports RemovedExternal.
        var ledger = Replay(
            Add(1, OpA, "10.20.0.0/16"), AddOk(2, OpA), Add(3, OpB, "10.30.0.0/16"), AddOk(4, OpB),
            Rec(5, JournalRecordKind.DeleteIntent, OpA), Rec(6, JournalRecordKind.DeleteResult, OpA, status: RouteWriteStatus.Ok));
        var live = Ethernet().Build();

        var findings = OwnedRouteReconciler.Classify(ledger.Owned, live, T0.AddDays(-1));

        var finding = Assert.Single(findings);
        Assert.Equal(OpB, finding.Route.OperationId);
        Assert.Equal(OwnedRouteStatus.RemovedExternal, finding.Status);
    }

    // ---------------------------------------------------------------- ledger: batches, pending order, latch

    [Fact]
    public void Replay_BatchCommitted_OnlyMarksItsOwnBatch()
    {
        var ledger = Replay(
            Add(1, OpA, batch: Batch1), AddOk(2, OpA), Add(3, OpB, "10.30.0.0/16", Batch2), AddOk(4, OpB),
            Rec(5, JournalRecordKind.BatchCommitted, batch: Batch1));

        Assert.True(ledger.Owned.Single(o => o.OperationId == OpA).BatchCommitted);
        Assert.False(ledger.Owned.Single(o => o.OperationId == OpB).BatchCommitted);
    }

    [Fact]
    public void Replay_BatchRolledBackRecord_DoesNotEndOwnership()
    {
        // A rollback that skipped an ambiguous route leaves it owned; only a delete or a release ends ownership.
        var ledger = Replay(Add(1, OpA), AddOk(2, OpA), Rec(3, JournalRecordKind.BatchRolledBack));

        var owned = Assert.Single(ledger.Owned);
        Assert.False(owned.BatchCommitted);
    }

    [Fact]
    public void Replay_PendingAddAndDelete_AreOrderedBySeqWhicheverKindCameFirst()
    {
        var deleteFirst = Replay(Add(1, OpA), AddOk(2, OpA),
            Rec(3, JournalRecordKind.DeleteIntent, OpA), Add(4, OpB, "10.30.0.0/16"));
        var addFirst = Replay(Add(1, OpA), AddOk(2, OpA),
            Add(3, OpB, "10.30.0.0/16"), Rec(4, JournalRecordKind.DeleteIntent, OpA));

        Assert.Equal([3L, 4L], deleteFirst.PendingIntents.Select(r => r.Seq));
        Assert.Equal([3L, 4L], addFirst.PendingIntents.Select(r => r.Seq));
        Assert.Equal(JournalRecordKind.DeleteIntent, deleteFirst.PendingIntents[0].Kind);
        Assert.Equal(JournalRecordKind.AddIntent, addFirst.PendingIntents[0].Kind);
    }

    [Fact]
    public void Replay_ConflictLatchedWithoutCode_DefaultsToRouteConflict()
    {
        var ledger = Replay(Rec(1, JournalRecordKind.ConflictLatched, latch: null, policyId: null, revision: 0));

        var latch = Assert.IsType<ConflictLatch>(ledger.Latch);
        Assert.Equal(NtmStatusCode.RouteConflict, latch.Code);
        Assert.Null(latch.PolicyId);
        Assert.Equal(0, latch.PolicyRevision);
    }

    [Fact]
    public void Replay_LatchClearedWithoutLatch_IsHarmless()
    {
        var ledger = Replay(Rec(1, JournalRecordKind.LatchCleared));

        Assert.Null(ledger.Latch);
        Assert.True(ledger.Healthy);
        Assert.Equal(1, ledger.LastSeq);
    }

    [Fact]
    public void Replay_TwoLatchesOneClear_ClearsBoth()
    {
        var ledger = Replay(
            Rec(1, JournalRecordKind.ConflictLatched, latch: NtmStatusCode.RouteConflict, revision: 1),
            Rec(2, JournalRecordKind.ConflictLatched, latch: NtmStatusCode.EnforcementSuspected, revision: 2),
            Rec(3, JournalRecordKind.LatchCleared));

        Assert.Null(ledger.Latch);
    }

    [Fact]
    public void Replay_SecondLatch_ReplacesTimestampCodeAndRevision()
    {
        var ledger = Replay(
            Rec(1, JournalRecordKind.ConflictLatched, latch: NtmStatusCode.RouteConflict, policyId: "p1", revision: 1),
            Rec(2, JournalRecordKind.ConflictLatched, latch: NtmStatusCode.EnforcementSuspected, policyId: "p2", revision: 9));

        var latch = Assert.IsType<ConflictLatch>(ledger.Latch);
        Assert.Equal(T0.AddSeconds(2), latch.Utc);
        Assert.Equal(NtmStatusCode.EnforcementSuspected, latch.Code);
        Assert.Equal("p2", latch.PolicyId);
        Assert.Equal(9, latch.PolicyRevision);
    }

    [Fact]
    public void Replay_LatchSurvivesOwnershipReleaseAndDelete()
    {
        var ledger = Replay(
            Add(1, OpA), AddOk(2, OpA),
            Rec(3, JournalRecordKind.ConflictLatched, latch: NtmStatusCode.RouteConflict),
            Rec(4, JournalRecordKind.DeleteIntent, OpA), Rec(5, JournalRecordKind.DeleteResult, OpA, status: RouteWriteStatus.Ok),
            Rec(6, JournalRecordKind.OwnershipReleased, OpB, release: ReleaseReason.GoneAfterReboot));

        Assert.NotNull(ledger.Latch);
        Assert.Empty(ledger.Owned);
    }

    [Fact]
    public void Replay_ClearBeforeLatch_LeavesTheLaterLatch()
    {
        var ledger = Replay(
            Rec(1, JournalRecordKind.LatchCleared),
            Rec(2, JournalRecordKind.ConflictLatched, latch: NtmStatusCode.RouteConflict));

        Assert.NotNull(ledger.Latch);
    }

    [Theory]
    [InlineData(JournalIssue.CorruptLine)]
    [InlineData(JournalIssue.Insecure)]
    [InlineData(JournalIssue.Unavailable)]
    public void Replay_UnhealthyJournal_StillReportsLatchOwnedAndPending(JournalIssue issue)
    {
        var ledger = OwnershipLedger.Replay(Journal(issue,
            Add(1, OpA), AddOk(2, OpA), Add(3, OpB, "10.30.0.0/16"),
            Rec(4, JournalRecordKind.ConflictLatched, latch: NtmStatusCode.RouteConflict)));

        Assert.False(ledger.Healthy);
        Assert.Single(ledger.Owned);
        Assert.Single(ledger.PendingIntents);
        Assert.NotNull(ledger.Latch);
    }

    [Fact]
    public void Replay_SeqGapInsideLatchSequence_IsUnhealthyButKeepsLatch()
    {
        var ledger = Replay(
            Rec(1, JournalRecordKind.ConflictLatched, latch: NtmStatusCode.RouteConflict),
            Rec(5, JournalRecordKind.LatchCleared));

        Assert.False(ledger.Healthy);
        Assert.Null(ledger.Latch);
        Assert.Equal(5, ledger.LastSeq);
    }

    [Fact]
    public void Replay_ManyAddDeleteCycles_EndsEmptyAndHealthy()
    {
        var records = new List<JournalRecord>();
        long seq = 1;
        for (var i = 0; i < 1000; i++)
        {
            var op = Guid.NewGuid();
            var destination = $"10.{i / 256}.{i % 256}.0/24";
            records.Add(Add(seq++, op, destination));
            records.Add(AddOk(seq++, op));
            records.Add(Rec(seq++, JournalRecordKind.DeleteIntent, op, destination: destination));
            records.Add(Rec(seq++, JournalRecordKind.DeleteResult, op, destination: destination, status: RouteWriteStatus.Ok));
        }

        var ledger = OwnershipLedger.Replay(Journal(records.ToArray()));

        Assert.Empty(ledger.Owned);
        Assert.Empty(ledger.PendingIntents);
        Assert.True(ledger.Healthy);
        Assert.Equal(4000, ledger.LastSeq);
    }

    [Fact]
    public void Replay_InsecureJournal_StillReportsOwnedRoutesSoTheyCanBeRolledBack()
    {
        var ledger = OwnershipLedger.Replay(Journal(JournalIssue.Insecure, Add(1, OpA), AddOk(2, OpA)));

        Assert.False(ledger.Healthy);
        Assert.Single(ledger.Owned);
    }

    [Fact]
    public void Replay_RecordsEncodedAndDecodedThroughTheCodec_ReplayIdenticallyToTheOriginals()
    {
        JournalRecord[] records =
        [
            Rec(1, JournalRecordKind.BatchStarted), Add(2, OpA), AddOk(3, OpA), Add(4, OpB, "10.30.0.0/16"),
            Rec(5, JournalRecordKind.BatchCommitted), Rec(6, JournalRecordKind.ConflictLatched, latch: NtmStatusCode.EnforcementSuspected),
            Rec(7, JournalRecordKind.DeleteIntent, OpA),
        ];
        var decoded = records.Select(r =>
        {
            Assert.True(JournalCodec.TryDecode(JournalCodec.Encode(r), out var d));
            return d;
        }).ToArray();

        var direct = OwnershipLedger.Replay(Journal(records));
        var viaCodec = OwnershipLedger.Replay(Journal(decoded));

        Assert.Equal(direct.Owned, viaCodec.Owned);
        Assert.Equal(direct.PendingIntents, viaCodec.PendingIntents);
        Assert.Equal(direct.Latch, viaCodec.Latch);
        Assert.Equal(direct.LastSeq, viaCodec.LastSeq);
        Assert.Equal(direct.Healthy, viaCodec.Healthy);
    }

    // ---------------------------------------------------------------- reconciler helpers

    private static readonly DateTimeOffset Captured = SnapshotBuilder.DefaultCapturedUtc;
    private static readonly DateTimeOffset Applied = Captured.AddMinutes(-10);
    private static readonly DateTimeOffset Boot = Captured.AddDays(-1);

    private static OwnedRoute Owned(DateTimeOffset? appliedUtc = null, ulong? luid = null, string nextHop = Hop, string destination = Dest,
        uint metric = OwnedMetric) => new(
        Guid.NewGuid(), Guid.NewGuid(), "ex-1",
        new RouteKey(SnapshotBuilder.IdOf(1), Cidr.Parse(destination), IPAddress.Parse(nextHop)),
        luid ?? Luid1, metric, appliedUtc ?? Applied, "policy-1", 1, true);

    private static SnapshotBuilder Ethernet() =>
        new SnapshotBuilder().Interface("Ethernet").Address("203.0.113.10/24").Gateway(Hop);

    private static OwnedRouteStatus ClassifyOne(OwnedRoute route, NetworkSnapshot live) =>
        Assert.Single(OwnedRouteReconciler.Classify([route], live, Boot)).Status;

    // ---------------------------------------------------------------- reconciler: identity (LUID vs GUID)

    [Fact]
    public void Classify_NullArguments_Throw()
    {
        Assert.Throws<ArgumentNullException>(() => OwnedRouteReconciler.Classify(null!, Ethernet().Build(), Boot));
        Assert.Throws<ArgumentNullException>(() => OwnedRouteReconciler.Classify([], null!, Boot));
    }

    [Fact]
    public void Classify_LuidNowBelongsToAnotherInterfaceButGuidIsStillLive_ResolvesByGuid()
    {
        // The interface GUID is the durable identity (LUID is re-resolved from it): GUID 1 now has LUID 7, while the
        // apply-time LUID is carried by an unrelated adapter. The route lives on the GUID-1 interface.
        var newLuid = SnapshotBuilder.LuidOf(7);
        var live = new SnapshotBuilder()
            .Interface("Renumbered", SnapshotBuilder.IdOf(1), newLuid).Address("203.0.113.10/24")
            .Route(Dest, Hop, OwnedMetric, ageSeconds: 600)
            .Interface("Other", SnapshotBuilder.IdOf(9), Luid1).Address("198.51.100.5/24")
            .Build();

        Assert.Equal(OwnedRouteStatus.Present, ClassifyOne(Owned(), live));
    }

    [Fact]
    public void Classify_LuidChangedAndRouteOnlyUnderOldLuid_RemovedExternal()
    {
        // Re-resolved interface is up and covers the next hop, but the route is not on it: an orphan route under the old
        // LUID is not ours any more.
        var live = new SnapshotBuilder()
            .Interface("Ethernet", SnapshotBuilder.IdOf(1), SnapshotBuilder.LuidOf(7)).Address("203.0.113.10/24")
            .Route(Dest, Hop, OwnedMetric, ageSeconds: 600, luid: Luid1)
            .Build();

        Assert.Equal(OwnedRouteStatus.RemovedExternal, ClassifyOne(Owned(), live));
    }

    [Fact]
    public void Classify_LuidChangedAndRouteAgeReset_ReplacedOrModified()
    {
        var live = new SnapshotBuilder()
            .Interface("Ethernet", SnapshotBuilder.IdOf(1), SnapshotBuilder.LuidOf(7)).Address("203.0.113.10/24")
            .Route(Dest, Hop, OwnedMetric, ageSeconds: 3)
            .Build();

        Assert.Equal(OwnedRouteStatus.ReplacedOrModified, ClassifyOne(Owned(), live));
    }

    [Fact]
    public void Classify_RouteOnUnknownLuidOnly_RemovedExternal()
    {
        var live = Ethernet().Route(Dest, Hop, OwnedMetric, ageSeconds: 600, luid: SnapshotBuilder.LuidOf(42)).Build();

        Assert.Equal(OwnedRouteStatus.RemovedExternal, ClassifyOne(Owned(), live));
    }

    // ---------------------------------------------------------------- reconciler: interface gone vs route gone

    [Theory]
    [InlineData(OperStatus.Unknown)]
    [InlineData(OperStatus.Testing)]
    [InlineData(OperStatus.Dormant)]
    [InlineData(OperStatus.Down)]
    public void Classify_InterfaceNotUpAndRouteAbsent_RemovedWithInterfaceNotExternal(OperStatus status)
    {
        var live = Ethernet().Status(status).Build();

        Assert.Equal(OwnedRouteStatus.RemovedWithInterface, ClassifyOne(Owned(), live));
    }

    [Theory]
    [InlineData(OperStatus.Unknown)]
    [InlineData(OperStatus.Testing)]
    [InlineData(OperStatus.Dormant)]
    public void Classify_InterfaceNotUpButRouteStillListed_RemovedWithInterface(OperStatus status)
    {
        var live = Ethernet().Status(status).Route(Dest, Hop, OwnedMetric, ageSeconds: 600).Build();

        Assert.Equal(OwnedRouteStatus.RemovedWithInterface, ClassifyOne(Owned(), live));
    }

    [Fact]
    public void Classify_InterfaceUpWithoutAnyAddress_RemovedWithInterface()
    {
        var live = new SnapshotBuilder().Interface("Ethernet").Route(Dest, Hop, OwnedMetric, ageSeconds: 600).Build();

        Assert.Equal(OwnedRouteStatus.RemovedWithInterface, ClassifyOne(Owned(), live));
    }

    [Fact]
    public void Classify_AddressRemovedAfterApply_RemovedWithInterfaceEvenIfRouteListed()
    {
        var live = new SnapshotBuilder().Interface("Ethernet").Address("192.0.2.10/24")
            .Route(Dest, Hop, OwnedMetric, ageSeconds: 600).Build();

        Assert.Equal(OwnedRouteStatus.RemovedWithInterface, ClassifyOne(Owned(), live));
    }

    [Theory]
    [InlineData("203.0.113.11", true)]
    [InlineData("203.0.113.12", false)]
    [InlineData("203.0.113.4", false)]
    public void Classify_NextHopAgainstSlash30Subnet_CoveredOnlyInsideThePrefix(string nextHop, bool covered)
    {
        var live = new SnapshotBuilder().Interface("Ethernet").Address("203.0.113.10/30")
            .Route(Dest, nextHop, OwnedMetric, ageSeconds: 600).Build();

        var status = ClassifyOne(Owned(nextHop: nextHop), live);

        Assert.Equal(covered ? OwnedRouteStatus.Present : OwnedRouteStatus.RemovedWithInterface, status);
    }

    [Fact]
    public void Classify_OnLinkRouteOnUpInterfaceWithoutAddresses_PresentWhenListed()
    {
        var live = new SnapshotBuilder().Interface("Ethernet").Route(Dest, null, OwnedMetric, ageSeconds: 600).Build();

        Assert.Equal(OwnedRouteStatus.Present, ClassifyOne(Owned(nextHop: "0.0.0.0"), live));
    }

    [Fact]
    public void Classify_OnLinkRouteOnUpInterfaceWithoutAddresses_RemovedExternalWhenAbsent()
    {
        var live = new SnapshotBuilder().Interface("Ethernet").Build();

        Assert.Equal(OwnedRouteStatus.RemovedExternal, ClassifyOne(Owned(nextHop: "0.0.0.0"), live));
    }

    [Fact]
    public void Classify_Ipv6NextHopOnIpv4Interface_DoesNotThrowAndIsNotCovered()
    {
        var live = Ethernet().Build();
        var route = Owned() with { Key = new RouteKey(SnapshotBuilder.IdOf(1), Cidr.Parse(Dest), IPAddress.Parse("2001:db8::1")) };

        Assert.Equal(OwnedRouteStatus.RemovedWithInterface, ClassifyOne(route, live));
    }

    [Fact]
    public void Classify_SameDestinationDifferentPrefixLength_RemovedExternal()
    {
        var live = Ethernet().Route("10.20.0.0/24", Hop, OwnedMetric, ageSeconds: 600).Build();

        Assert.Equal(OwnedRouteStatus.RemovedExternal, ClassifyOne(Owned(), live));
    }

    // ---------------------------------------------------------------- reconciler: age reset / metric / boot boundaries

    [Fact]
    public void Classify_AgeExactlyAtToleranceBoundary_Present()
    {
        // Applied 600 s before the capture: expected age 595 s; 595 is not younger than that.
        var live = Ethernet().Route(Dest, Hop, OwnedMetric, ageSeconds: 595).Build();

        Assert.Equal(OwnedRouteStatus.Present, ClassifyOne(Owned(), live));
    }

    [Fact]
    public void Classify_AgeZeroRightAfterApply_Present()
    {
        var live = Ethernet().Route(Dest, Hop, OwnedMetric, ageSeconds: 0).Build();

        Assert.Equal(OwnedRouteStatus.Present, ClassifyOne(Owned(appliedUtc: Captured), live));
    }

    [Fact]
    public void Classify_AgeZeroJustBeyondToleranceAfterApply_ReplacedOrModified()
    {
        var live = Ethernet().Route(Dest, Hop, OwnedMetric, ageSeconds: 0).Build();

        Assert.Equal(OwnedRouteStatus.ReplacedOrModified, ClassifyOne(Owned(appliedUtc: Captured.AddSeconds(-6)), live));
    }

    [Fact]
    public void Classify_CaptureOlderThanApply_ClockSkewIsTolerated()
    {
        var live = Ethernet().Route(Dest, Hop, OwnedMetric, ageSeconds: 0).Build();

        Assert.Equal(OwnedRouteStatus.Present, ClassifyOne(Owned(appliedUtc: Captured.AddMinutes(3)), live));
    }

    [Fact]
    public void Classify_MaximumAge_Present()
    {
        var live = Ethernet().Route(Dest, Hop, OwnedMetric, ageSeconds: uint.MaxValue).Build();

        Assert.Equal(OwnedRouteStatus.Present, ClassifyOne(Owned(), live));
    }

    [Theory]
    [InlineData(0u)]
    [InlineData(4u)]
    [InlineData(6u)]
    [InlineData(uint.MaxValue)]
    public void Classify_MetricDiffersWithHealthyAge_ReplacedOrModified(uint metric)
    {
        var live = Ethernet().Route(Dest, Hop, metric, ageSeconds: 600).Build();

        Assert.Equal(OwnedRouteStatus.ReplacedOrModified, ClassifyOne(Owned(), live));
    }

    [Fact]
    public void Classify_MetricZeroOwnedAndMatching_Present()
    {
        var live = Ethernet().Route(Dest, Hop, 0, ageSeconds: 600).Build();

        Assert.Equal(OwnedRouteStatus.Present, ClassifyOne(Owned(metric: 0), live));
    }

    [Fact]
    public void Classify_AppliedOneTickBeforeBootAndRouteAbsent_GoneAfterReboot()
    {
        var live = Ethernet().Build();

        Assert.Equal(OwnedRouteStatus.GoneAfterReboot, ClassifyOne(Owned(appliedUtc: Boot.AddTicks(-1)), live));
    }

    [Theory]
    [InlineData(OperStatus.Up)]
    [InlineData(OperStatus.Down)]
    public void Classify_AppliedBeforeBootButRouteStillListed_IsNeverGoneAfterReboot(OperStatus status)
    {
        // A route in the live table is not released by the boot heuristic whatever the clock says (a backward clock step moves BootUtc
        // past the apply): the age or the metric alone may call it replaced, the interface state alone may call it gone with its
        // interface, never "gone after reboot".
        var live = Ethernet().Status(status).Route(Dest, Hop, OwnedMetric, ageSeconds: 600).Build();

        Assert.NotEqual(OwnedRouteStatus.GoneAfterReboot, ClassifyOne(Owned(appliedUtc: Boot.AddTicks(-1)), live));
        Assert.NotEqual(OwnedRouteStatus.GoneAfterReboot, ClassifyOne(Owned(appliedUtc: Boot.AddDays(-30)), live));
    }

    [Fact]
    public void Classify_AppliedOneTickAfterBoot_ClassifiedAgainstTheLiveTable()
    {
        var live = new SnapshotBuilder().Build();

        Assert.Equal(OwnedRouteStatus.RemovedWithInterface, ClassifyOne(Owned(appliedUtc: Boot.AddTicks(1)), live));
    }

    [Fact]
    public void Classify_DuplicateOwnedEntries_EachGetsItsOwnFinding()
    {
        var live = Ethernet().Route(Dest, Hop, OwnedMetric, ageSeconds: 600).Build();
        var route = Owned();

        var findings = OwnedRouteReconciler.Classify([route, route], live, Boot);

        Assert.Equal(2, findings.Count);
        Assert.All(findings, f => Assert.Equal(OwnedRouteStatus.Present, f.Status));
    }

    [Fact]
    public void Classify_ReplayedLedgerOwnedRoutes_FlowThroughUnchanged()
    {
        // Ledger -> reconciler: the applied time is the AddResult time, so a route re-created right after it is "replaced".
        var ledger = Replay(Add(1, OpA), AddOk(2, OpA));
        var owned = Assert.Single(ledger.Owned);
        var capture = owned.AppliedUtc.AddSeconds(600);
        var fresh = Ethernet().CapturedAt(capture).Route(Dest, Hop, OwnedMetric, ageSeconds: 600).Build();
        var recreated = Ethernet().CapturedAt(capture).Route(Dest, Hop, OwnedMetric, ageSeconds: 10).Build();

        Assert.Equal(OwnedRouteStatus.Present, Assert.Single(OwnedRouteReconciler.Classify(ledger.Owned, fresh, T0.AddDays(-1))).Status);
        Assert.Equal(OwnedRouteStatus.ReplacedOrModified,
            Assert.Single(OwnedRouteReconciler.Classify(ledger.Owned, recreated, T0.AddDays(-1))).Status);
    }

    // ---------------------------------------------------------------- codec helpers

    private static readonly DateTimeOffset Utc = new(2026, 1, 15, 8, 0, 0, TimeSpan.Zero);

    private static JournalRecord Full() => new(
        42, JournalRecordKind.AddIntent, Utc, Guid.Parse("11111111-1111-1111-1111-111111111111"),
        Guid.Parse("22222222-2222-2222-2222-222222222222"), "policy-1", 7, 9, "exc-1",
        Guid.Parse("33333333-3333-3333-3333-333333333333"), 0x0006_0000_0000_0001UL, Cidr.Parse("203.0.113.0/24"),
        IPAddress.Parse("198.51.100.1"), 25, PriorRouteState.PresentForeign, RouteWriteStatus.AlreadyExists, -5,
        ReleaseReason.GoneAfterReboot, NtmStatusCode.VpnStateUnknown);

    private static JsonObject Json(JournalRecord record) => JsonNode.Parse(JournalCodec.Encode(record))!.AsObject();

    private static readonly string[] AllMembers =
    [
        "seq", "kind", "utc", "batchId", "operationId", "policyId", "policyRevision", "networkGeneration", "exceptionId",
        "interfaceId", "interfaceLuid", "destination", "nextHop", "metric", "priorState", "status", "nativeCode", "release", "latchCode",
    ];

    // ---------------------------------------------------------------- codec: shape and round trip

    [Fact]
    public void Encode_WritesExactlyTheNineteenCamelCaseMembers()
    {
        var names = Json(Full()).Select(p => p.Key).Order(StringComparer.Ordinal).ToArray();

        Assert.Equal(AllMembers.Order(StringComparer.Ordinal), names);
    }

    [Fact]
    public void Encode_DecodeEncode_IsAFixedPoint()
    {
        var first = JournalCodec.Encode(Full());

        Assert.True(JournalCodec.TryDecode(first, out var decoded));
        Assert.Equal(first, JournalCodec.Encode(decoded));
    }

    [Fact]
    public void Encode_NonUtcOffset_RoundTripsToTheSameInstant()
    {
        var record = Full() with { Utc = new DateTimeOffset(2026, 3, 1, 10, 30, 0, TimeSpan.FromHours(2)) };

        Assert.True(JournalCodec.TryDecode(JournalCodec.Encode(record), out var decoded));
        Assert.Equal(record.Utc.UtcDateTime, decoded.Utc.UtcDateTime);
    }

    [Fact]
    public void Encode_TickPrecisionTimestamp_RoundTripsExactly()
    {
        var record = Full() with { Utc = Utc.AddTicks(1234567) };

        Assert.True(JournalCodec.TryDecode(JournalCodec.Encode(record), out var decoded));
        Assert.Equal(record.Utc, decoded.Utc);
    }

    [Fact]
    public void Encode_HostileText_RoundTripsAsOneLine()
    {
        var text = "q\"u\\o</script>\0\t\u001f\uD83D\uDE00\u00e9 \u2028\u2029";
        var record = Full() with { PolicyId = text, ExceptionId = text };

        var line = JournalCodec.Encode(record);

        Assert.DoesNotContain('\n', line);
        Assert.DoesNotContain('\r', line);
        Assert.DoesNotContain('\0', line);
        Assert.True(JournalCodec.TryDecode(line, out var decoded));
        Assert.Equal(record, decoded);
    }

    [Fact]
    public void Encode_HugeText_RoundTrips()
    {
        var record = Full() with { PolicyId = new string('x', 1_000_000) };

        Assert.True(JournalCodec.TryDecode(JournalCodec.Encode(record), out var decoded));
        Assert.Equal(record, decoded);
    }

    [Fact]
    public void TryDecode_MembersInAnyOrder_Decodes()
    {
        var record = Full();
        var json = Json(record);
        var reversed = new JsonObject();
        foreach (var name in AllMembers.Reverse())
        {
            reversed[name] = json[name]!.DeepClone();
        }

        Assert.True(JournalCodec.TryDecode(reversed.ToJsonString(), out var decoded));
        Assert.Equal(record, decoded);
    }

    [Fact]
    public void TryDecode_NegativeSeqAndNativeCode_RoundTrip()
    {
        var record = Full() with { Seq = -1, NativeCode = int.MinValue };

        Assert.True(JournalCodec.TryDecode(JournalCodec.Encode(record), out var decoded));
        Assert.Equal(record, decoded);
    }

    // ---------------------------------------------------------------- codec: strict rejection

    [Theory]
    [InlineData("kind")]
    [InlineData("priorState")]
    [InlineData("status")]
    [InlineData("release")]
    [InlineData("latchCode")]
    public void TryDecode_NumericEnumToken_ReturnsFalseForEveryEnumMember(string member)
    {
        var json = Json(Full());
        json[member] = 0;

        Assert.False(JournalCodec.TryDecode(json.ToJsonString(), out _));
    }

    [Theory]
    [InlineData("kind", "1")]
    [InlineData("kind", "ADDINTENT")]
    [InlineData("kind", " AddIntent")]
    [InlineData("kind", "AddIntent ")]
    [InlineData("kind", "AddIntent,AddResult")]
    [InlineData("kind", "")]
    [InlineData("priorState", "absent")]
    [InlineData("status", "ok")]
    [InlineData("status", "99")]
    [InlineData("release", "-1")]
    [InlineData("latchCode", "routeConflict")]
    public void TryDecode_EnumTextVariants_ReturnsFalse(string member, string text)
    {
        var json = Json(Full());
        json[member] = text;

        Assert.False(JournalCodec.TryDecode(json.ToJsonString(), out _));
    }

    [Theory]
    [InlineData("seq")]
    [InlineData("kind")]
    [InlineData("utc")]
    [InlineData("batchId")]
    [InlineData("operationId")]
    [InlineData("policyRevision")]
    [InlineData("networkGeneration")]
    [InlineData("interfaceId")]
    [InlineData("interfaceLuid")]
    [InlineData("metric")]
    [InlineData("nativeCode")]
    public void TryDecode_NullInNonNullableMember_ReturnsFalse(string member)
    {
        var json = Json(Full());
        json[member] = null;

        Assert.False(JournalCodec.TryDecode(json.ToJsonString(), out _));
    }

    [Theory]
    [InlineData("policyId")]
    [InlineData("exceptionId")]
    [InlineData("destination")]
    [InlineData("nextHop")]
    [InlineData("priorState")]
    [InlineData("status")]
    [InlineData("release")]
    [InlineData("latchCode")]
    public void TryDecode_ExplicitNullInNullableMember_Decodes(string member)
    {
        var json = Json(Full());
        json[member] = null;

        Assert.True(JournalCodec.TryDecode(json.ToJsonString(), out var decoded));
        Assert.NotNull(decoded);
    }

    [Theory]
    [InlineData("Seq")]
    [InlineData("SEQ")]
    [InlineData("Kind")]
    public void TryDecode_WrongCaseMemberName_ReturnsFalse(string wrongName)
    {
        var line = JournalCodec.Encode(Full());
        var lower = wrongName.ToLowerInvariant();
        var renamed = line.Replace($"\"{lower}\":", $"\"{wrongName}\":", StringComparison.Ordinal);

        Assert.NotEqual(line, renamed);
        Assert.False(JournalCodec.TryDecode(renamed, out _));
    }

    [Fact]
    public void TryDecode_CaseVariantDuplicateMember_ReturnsFalse()
    {
        var line = JournalCodec.Encode(Full());
        var withExtra = line.Replace("\"seq\":42", "\"seq\":42,\"SEQ\":43", StringComparison.Ordinal);

        Assert.NotEqual(line, withExtra);
        Assert.False(JournalCodec.TryDecode(withExtra, out _));
    }

    [Fact]
    public void TryDecode_DuplicateMemberHiddenByUnicodeEscape_ReturnsFalse()
    {
        var line = JournalCodec.Encode(Full());
        var withEscaped = line.Replace("\"seq\":42", "\"seq\":42,\"\\u0073eq\":43", StringComparison.Ordinal);

        Assert.NotEqual(line, withEscaped);
        Assert.False(JournalCodec.TryDecode(withEscaped, out _));
    }

    [Fact]
    public void TryDecode_EscapedMemberNameWithSameMeaning_Decodes()
    {
        var record = Full();
        var line = JournalCodec.Encode(record).Replace("\"seq\":", "\"\\u0073eq\":", StringComparison.Ordinal);

        Assert.True(JournalCodec.TryDecode(line, out var decoded));
        Assert.Equal(record, decoded);
    }

    [Theory]
    [InlineData("seq", "[42]")]
    [InlineData("seq", "{\"v\":42}")]
    [InlineData("seq", "true")]
    [InlineData("seq", "1e2")]
    [InlineData("seq", "42.0")]
    [InlineData("seq", "9223372036854775808")]
    [InlineData("seq", "NaN")]
    [InlineData("metric", "4294967296")]
    [InlineData("nativeCode", "2147483648")]
    [InlineData("interfaceLuid", "18446744073709551616")]
    [InlineData("policyRevision", "\"7\"")]
    [InlineData("policyId", "7")]
    [InlineData("policyId", "[\"a\"]")]
    [InlineData("policyId", "{}")]
    [InlineData("destination", "{\"ip\":\"203.0.113.0\"}")]
    [InlineData("nextHop", "[198,51,100,1]")]
    [InlineData("utc", "1768464000")]
    public void TryDecode_WrongJsonTypeOrRange_ReturnsFalse(string member, string raw)
    {
        var json = Json(Full());
        json[member] = "@@";
        var replaced = json.ToJsonString().Replace("\"@@\"", raw, StringComparison.Ordinal);

        Assert.False(JournalCodec.TryDecode(replaced, out _));
    }

    [Theory]
    [InlineData("batchId", "11111111111111111111111111111111")]
    [InlineData("batchId", "{11111111-1111-1111-1111-111111111111}")]
    [InlineData("batchId", "(11111111-1111-1111-1111-111111111111)")]
    [InlineData("operationId", "")]
    [InlineData("interfaceId", "33333333-3333-3333-3333")]
    [InlineData("utc", "")]
    [InlineData("destination", "")]
    [InlineData("destination", "203.0.113.0/24 ")]
    [InlineData("destination", "203.0.113.0/-1")]
    [InlineData("destination", "203.0.113.0/33")]
    [InlineData("destination", "fe80::%5/64")]
    [InlineData("nextHop", "")]
    [InlineData("nextHop", "198.51.100.1 ")]
    [InlineData("nextHop", "198.51.100.256")]
    public void TryDecode_MalformedScalarText_ReturnsFalse(string member, string value)
    {
        var json = Json(Full());
        json[member] = value;

        Assert.False(JournalCodec.TryDecode(json.ToJsonString(), out _));
    }

    [Fact]
    public void TryDecode_LoneSurrogateEscapeInText_ReturnsFalseWithoutThrowing()
    {
        var line = JournalCodec.Encode(Full()).Replace("\"policy-1\"", "\"\\ud800\"", StringComparison.Ordinal);

        var ok = JournalCodec.TryDecode(line, out var record);

        Assert.False(ok);
        Assert.Null(record);
    }

    [Theory]
    [InlineData('\uD800')]
    [InlineData('\uDFFF')]
    public void TryDecode_RawLoneSurrogateCharacterInText_ReturnsFalseWithoutThrowing(char surrogate)
    {
        // TryDecode is documented to never throw; an unpaired surrogate in the string (not a JSON escape) must be just false.
        var line = JournalCodec.Encode(Full()).Replace("policy-1", "policy-" + surrogate, StringComparison.Ordinal);

        var ok = JournalCodec.TryDecode(line, out var record);

        Assert.False(ok);
        Assert.Null(record);
    }

    [Fact]
    public void TryDecode_ExcessiveNesting_ReturnsFalseWithoutThrowing()
    {
        var deep = new string('[', 5000) + new string(']', 5000);
        var line = JournalCodec.Encode(Full()).Replace("\"policy-1\"", deep, StringComparison.Ordinal);

        Assert.False(JournalCodec.TryDecode(line, out _));
    }

    [Theory]
    [InlineData("\uFEFF")]
    [InlineData("\0")]
    [InlineData("\u0001")]
    public void TryDecode_StrayCharacterBeforeJson_ReturnsFalse(string prefix)
    {
        Assert.False(JournalCodec.TryDecode(prefix + JournalCodec.Encode(Full()), out _));
    }

    [Fact]
    public void TryDecode_NulAfterJson_ReturnsFalse()
    {
        Assert.False(JournalCodec.TryDecode(JournalCodec.Encode(Full()) + "\0", out _));
    }

    [Fact]
    public void TryDecode_TrailingComma_ReturnsFalse()
    {
        var line = JournalCodec.Encode(Full());

        Assert.False(JournalCodec.TryDecode(line[..^1] + ",}", out _));
    }

    [Theory]
    [InlineData("/* c */")]
    [InlineData("// c\n")]
    public void TryDecode_CommentInsideJson_ReturnsFalse(string comment)
    {
        var line = JournalCodec.Encode(Full());

        Assert.False(JournalCodec.TryDecode(line.Insert(1, comment), out _));
    }

    [Fact]
    public void TryDecode_UnknownMemberWithNullValue_ReturnsFalse()
    {
        var line = JournalCodec.Encode(Full());

        Assert.False(JournalCodec.TryDecode(line[..^1] + ",\"extra\":null}", out _));
    }

    [Fact]
    public void TryDecode_TwoRecordsOnOneLine_ReturnsFalse()
    {
        var line = JournalCodec.Encode(Full());

        Assert.False(JournalCodec.TryDecode(line + "\n" + line, out _));
    }

    [Fact]
    public void TryDecode_TabsAndNewlinesOnly_ReturnsFalse()
    {
        Assert.False(JournalCodec.TryDecode("\t\r\n \t", out var record));
        Assert.Null(record);
    }

    [Fact]
    public void TryDecode_ArrayWrappingARecord_ReturnsFalse()
    {
        var line = JournalCodec.Encode(Full());

        Assert.False(JournalCodec.TryDecode("[" + line + "]", out _));
        Assert.False(JournalCodec.TryDecode("[null]", out _));
        Assert.False(JournalCodec.TryDecode("[" + line + ",null]", out _));
    }

    [Fact]
    public void TryDecode_RandomMutations_NeverThrow()
    {
        var line = JournalCodec.Encode(Full());
        var random = new Random(20260115);
        const string junk = "{}[]\",:\\ 0-9atrunfe\0\u00e9";

        for (var i = 0; i < 2000; i++)
        {
            var chars = line.ToCharArray();
            var edits = random.Next(1, 4);
            for (var e = 0; e < edits; e++)
            {
                chars[random.Next(chars.Length)] = junk[random.Next(junk.Length)];
            }

            var mutated = new string(chars);
            var ok = JournalCodec.TryDecode(mutated, out var record);

            Assert.Equal(ok, record is not null);
        }
    }

    [Fact]
    public void TryDecode_ItalianCulture_RoundTripUnaffected()
    {
        var record = Full() with { Metric = 1234567 };
        var previous = Thread.CurrentThread.CurrentCulture;
        try
        {
            Thread.CurrentThread.CurrentCulture = System.Globalization.CultureInfo.GetCultureInfo("it-IT");

            Assert.True(JournalCodec.TryDecode(JournalCodec.Encode(record), out var decoded));
            Assert.Equal(record, decoded);
        }
        finally
        {
            Thread.CurrentThread.CurrentCulture = previous;
        }
    }
}
