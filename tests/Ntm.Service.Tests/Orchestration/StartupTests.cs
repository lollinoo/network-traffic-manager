using System.Globalization;
using System.Net;
using System.Text.Json.Nodes;
using Ntm.Core.Codes;
using Ntm.Core.Execution;
using Ntm.Core.Inventory;
using Ntm.Core.Net;
using Ntm.Core.Policy;
using Ntm.Core.State;
using Ntm.Core.Vpn;
using Ntm.Service.Audit;
using Ntm.Service.Hosting;
using Ntm.Service.Ipc;
using Ntm.Service.Tests.Builders;
using Ntm.Service.Tests.Fakes;
using Ntm.Service.Tests.Harness;

namespace Ntm.Service.Tests.Orchestration;

// Starting phase (T03, T10, T22): state file, policy, snapshot and journal recovery decide the first state. Whatever goes wrong, a
// start never deletes a route it cannot prove it owns.
public class StartupTests
{
    private static int Deletes(ServiceHarness h) => h.Table.Calls.Count(c => c.Kind == RouteCallKind.Delete);

    // The crashed process had created the agent's route; the table knows it, so a later delete is a delete of an owned key.
    private static void CreateRouteLikeTheCrashedProcess(ServiceHarness h) => h.Table.Create(new RouteWriteRequest(
        SnapshotBuilder.PhysicalLuid, Cidr.Parse(PolicyJsonBuilder.RouteDestination), IPAddress.Parse(SnapshotBuilder.PhysicalGateway), 0));

    // A log file of the given age that the writer's retention may delete.
    private static string PlantLogFile(ServiceHarness h, int daysAgo)
    {
        Directory.CreateDirectory(h.LogDirectory);
        var day = DateOnly.FromDateTime(h.Time.GetUtcNow().UtcDateTime).AddDays(-daysAgo);
        var path = Path.Combine(h.LogDirectory, string.Create(CultureInfo.InvariantCulture, $"ntm-{day:yyyyMMdd}.jsonl"));
        File.WriteAllText(path, "{}\n");
        return path;
    }

    [Fact]
    public async Task Start_NoPolicyFile_MonitoringNoApprovalAndNoWrites()
    {
        await using var h = new ServiceHarness();

        await h.StartAsync();

        Assert.Equal(ServiceState.Monitoring, h.Status.State);
        Assert.Equal(NtmStatusCode.NoApproval, h.Status.Code);
        Assert.Null(h.Status.Policy);
        var rejected = Assert.Single(h.Events(1201));
        Assert.Equal("NO_APPROVAL", rejected.Code);
        Assert.Empty(h.Table.Calls);
        Assert.Empty(h.Journal.Records);
    }

    [Fact]
    public async Task Start_InvalidPolicy_MonitoringPolicyInvalidWithAuditAndNoWrites()
    {
        await using var h = new ServiceHarness();
        h.Admin.AllowApprovedRoutes();
        h.Policy.Set(PolicyJsonBuilder.Invalid(h.Time.GetUtcNow()));

        await h.StartAsync();

        Assert.Equal(ServiceState.Monitoring, h.Status.State);
        Assert.Equal(NtmStatusCode.PolicyInvalid, h.Status.Code);
        var rejected = Assert.Single(h.Events(1201));
        Assert.Equal("POLICY_INVALID", rejected.Code);
        Assert.Contains("RouteCatchAll", rejected.Context["errors"], StringComparison.Ordinal);
        Assert.Empty(h.Events(1200));
        Assert.Empty(h.Table.Calls);
    }

    [Fact]
    public async Task Start_UntrustedPolicySource_MonitoringPolicyInvalid()
    {
        await using var h = new ServiceHarness();
        h.Policy.Set(PolicySourceStatus.Untrusted);

        await h.StartAsync();

        Assert.Equal(ServiceState.Monitoring, h.Status.State);
        Assert.Equal(NtmStatusCode.PolicyInvalid, h.Status.Code);
        Assert.Equal("POLICY_INVALID", Assert.Single(h.Events(1201)).Code);
        Assert.Empty(h.Table.Calls);
    }

    [Fact]
    public async Task Start_ExpiredAuthorization_MonitoringNoApprovalAndDiagnosticsOnlyMode()
    {
        await using var h = new ServiceHarness();
        h.Admin.AllowApprovedRoutes();
        h.Policy.Set(PolicyJsonBuilder.Expired(h.Time.GetUtcNow()));

        await h.StartAsync();

        Assert.Equal(ServiceState.Monitoring, h.Status.State);
        Assert.Equal(NtmStatusCode.NoApproval, h.Status.Code);
        Assert.True(h.Status.Policy!.IsValid);
        Assert.Equal(PolicyMode.DiagnosticsOnly, h.Status.Policy.Mode);
        Assert.Equal("POLICY_EXPIRED", Assert.Single(h.Events(1201)).Code);
        Assert.Empty(h.Table.Calls);
        Assert.Empty(h.Journal.Records);
    }

    [Fact]
    public async Task Start_CapturesInServiceContextWithVendorServiceAndEvents()
    {
        await using var h = new ServiceHarness();
        h.UseActivePolicy();

        await h.StartAsync();

        var options = h.Inventory.Calls[0];
        Assert.Equal(ExecutionContextKind.Service, options.Context);
        Assert.Contains(SnapshotBuilder.VpnServiceName, options.VendorServiceNames);
        Assert.True(options.IncludeVendorEvents);
    }

    [Fact]
    public async Task Start_CaptureThrows_VpnUnknownAndNoWrites()
    {
        await using var h = new ServiceHarness();
        h.UseActivePolicy();
        h.Inventory.EnqueueFailure(new InvalidOperationException("capture failed (fake)"));

        await h.StartAsync();

        Assert.Equal(VpnState.Unknown, h.Status.StableVpn);
        Assert.Equal(ServiceState.AwaitingApproval, h.Status.State);
        Assert.Equal("SERVICE_FAULT", Assert.Single(h.Events(1000), r => r.Code == "SERVICE_FAULT").Code);
        Assert.Empty(h.Table.Calls);
    }

    [Fact]
    public async Task Start_UncommittedBatchInJournal_RollsBackTheOwnedRoute()
    {
        await using var h = new ServiceHarness();
        h.UseActivePolicy();
        CreateRouteLikeTheCrashedProcess(h);
        h.Journal.SeedIncompleteBatch(h.Time.GetUtcNow());

        await h.StartAsync();

        var delete = Assert.Single(h.Table.Calls, c => c.Kind == RouteCallKind.Delete);
        Assert.Equal(Cidr.Parse(PolicyJsonBuilder.RouteDestination), delete.Request.Destination);
        Assert.DoesNotContain(h.Table.Routes, r => r.Destination == Cidr.Parse(PolicyJsonBuilder.RouteDestination));
        Assert.Empty(h.Coordinator.Ledger.Owned);
        var recovery = Assert.Single(h.Events(1400));
        Assert.Equal("RECOVERY_ROLLBACK", recovery.Code);
        Assert.NotEqual(ServiceState.Degraded, h.Status.State);
    }

    [Fact]
    public async Task Start_PendingAddWithoutRoute_AbandonsTheIntentAndWritesNothing()
    {
        await using var h = new ServiceHarness();
        h.UseActivePolicy();
        h.Journal.SeedIncompleteBatch(h.Time.GetUtcNow(), withAddResult: false);

        await h.StartAsync();

        Assert.Empty(h.Table.Calls);
        Assert.Empty(h.Coordinator.Ledger.PendingIntents);
        Assert.NotEqual(ServiceState.Degraded, h.Status.State);
        Assert.Contains(h.Journal.Records, r => r.Kind == JournalRecordKind.OwnershipReleased && r.Release == ReleaseReason.AbandonedIntent);
    }

    [Fact]
    public async Task Start_PendingAddWhoseRouteExists_DegradedAndNeverDeletesIt()
    {
        await using var h = new ServiceHarness();
        h.UseActivePolicy();
        h.Table.SeedForeign(SnapshotBuilder.PhysicalLuid, PolicyJsonBuilder.RouteDestination, SnapshotBuilder.PhysicalGateway);
        h.Journal.SeedIncompleteBatch(h.Time.GetUtcNow(), withAddResult: false);

        await h.StartAsync();

        Assert.Equal(ServiceState.Degraded, h.Status.State);
        Assert.Equal(NtmStatusCode.RollbackIncomplete, h.Status.Code);
        Assert.Equal("OWNERSHIP_AMBIGUOUS", Assert.Single(h.Events(1401)).Code);
        Assert.Empty(h.Table.Calls);
    }

    [Fact]
    public async Task Start_CorruptJournal_DegradedStateCorruptAndNoDeletesEvenWhenRevoked()
    {
        await using var h = new ServiceHarness();
        // The GPO cap stays DiagnosticsOnly, so the policy is revoked: a revoked, Degraded service still deletes nothing it cannot trust.
        h.Policy.Set(PolicyJsonBuilder.Active(h.Time.GetUtcNow()));
        CreateRouteLikeTheCrashedProcess(h);
        h.Journal.SeedIncompleteBatch(h.Time.GetUtcNow());
        h.Journal.Corrupt();

        await h.StartAsync();

        Assert.Equal(ServiceState.Degraded, h.Status.State);
        Assert.Equal(NtmStatusCode.RollbackIncomplete, h.Status.Code);
        Assert.Equal("STATE_CORRUPT", Assert.Single(h.Events(1401), r => r.Code == "STATE_CORRUPT").Code);
        Assert.Equal(0, Deletes(h));
    }

    [Fact]
    public async Task Start_CorruptStateFile_DegradedWithoutDeletes()
    {
        await using var h = new ServiceHarness();
        h.UseActivePolicy();
        await File.WriteAllTextAsync(h.StateFilePath, "{ not json", TestContext.Current.CancellationToken);

        await h.StartAsync();

        Assert.Equal(ServiceState.Degraded, h.Status.State);
        Assert.Equal(NtmStatusCode.RollbackIncomplete, h.Status.Code);
        var corrupt = Assert.Single(h.Events(1401));
        Assert.Equal("STATE_CORRUPT", corrupt.Code);
        Assert.Empty(h.Table.Calls);
    }

    // T22 / ARCHITECTURE 5.5: an untrusted state\ or logs\ is reported (1302) and the service is Degraded from the first status on,
    // not only after the first apply fails. A newer revision cannot clear it: the directory stays untrusted until the ACLs are fixed.
    [Theory]
    [InlineData(DataDirectoryReport.Logs)]
    [InlineData(DataDirectoryReport.State)]
    public async Task Start_InsecureDataDirectory_DegradedWith1302AndNoWritesAndANewerRevisionDoesNotClearIt(string kind)
    {
        await using var h = new ServiceHarness(kind);
        h.UseActivePolicy();

        await h.StartStableAsync();

        Assert.Equal(ServiceState.Degraded, h.Status.State);
        Assert.Equal(NtmStatusCode.RollbackIncomplete, h.Status.Code);
        var insecure = Assert.Single(h.Events(1302));
        Assert.Equal("DATA_DIR_INSECURE", insecure.Code);
        Assert.Equal(AuditSeverity.Error, insecure.Severity);
        Assert.Equal(kind, insecure.Context["kind"]);
        Assert.Empty(h.Table.Calls);

        h.UseActivePolicy(revision: 2);
        await h.PollAsync();

        Assert.Equal(2, h.Status.Policy!.Revision);
        Assert.Equal(ServiceState.Degraded, h.Status.State);
        Assert.Empty(h.Table.Calls);
    }

    [Fact]
    public async Task Start_SecureDataDirectories_NothingReportedAndNotDegraded()
    {
        await using var h = new ServiceHarness();
        h.UseActivePolicy();

        await h.StartStableAsync();

        Assert.Empty(h.Events(1302));
        Assert.Equal(ServiceState.Healthy, h.Status.State);
    }

    // NFR-09: policy.logging is applied by the log writer whenever a policy is accepted (retention in days, per-file cap in MiB).
    [Fact]
    public async Task PolicyAccepted_LoggingRetentionAndFileCapAreAppliedToTheLogWriter()
    {
        await using var h = new ServiceHarness();
        var old = PlantLogFile(h, daysAgo: 10);
        h.LogWriter.Append("{}"u8);
        Assert.True(File.Exists(old));
        h.Policy.Set(PolicyJsonBuilder.Active(h.Time.GetUtcNow())
            .With("/logging/retentionDays", JsonValue.Create(7))
            .With("/logging/maxLocalLogMiB", JsonValue.Create(1)));
        h.Admin.AllowApprovedRoutes();

        await h.StartAsync();

        Assert.False(File.Exists(old));
        Assert.Equal(0, h.LogWriter.DroppedCount);
        h.LogWriter.Append(new byte[(1024 * 1024) + 1]);
        Assert.Equal(1, h.LogWriter.DroppedCount);
    }

    [Fact]
    public async Task PolicyReloaded_NewRevisionWithAnotherRetention_IsAppliedAgain()
    {
        await using var h = new ServiceHarness();
        var old = PlantLogFile(h, daysAgo: 10);
        h.LogWriter.Append("{}"u8);
        h.Policy.Set(PolicyJsonBuilder.Active(h.Time.GetUtcNow()).With("/logging/retentionDays", JsonValue.Create(365)));
        h.Admin.AllowApprovedRoutes();
        await h.StartAsync();
        Assert.True(File.Exists(old));

        h.Policy.Set(PolicyJsonBuilder.Active(h.Time.GetUtcNow(), revision: 2).With("/logging/retentionDays", JsonValue.Create(7)));
        await h.PollAsync();

        Assert.Equal(2, h.Status.Policy!.Revision);
        Assert.False(File.Exists(old));
    }

    [Fact]
    public async Task Degraded_NewerRevisionAcceptedAndRecoveryClean_ReturnsToNormalOperation()
    {
        await using var h = new ServiceHarness();
        h.UseActivePolicy();
        await File.WriteAllTextAsync(h.StateFilePath, "{ not json", TestContext.Current.CancellationToken);
        await h.StartAsync();
        Assert.Equal(ServiceState.Degraded, h.Status.State);

        // Rewriting the same revision is not a newer one.
        await h.PollAsync();
        Assert.Equal(ServiceState.Degraded, h.Status.State);

        h.UseActivePolicy(revision: 2);
        await h.PollAsync();

        Assert.NotEqual(ServiceState.Degraded, h.Status.State);
        Assert.NotEqual(NtmStatusCode.RollbackIncomplete, h.Status.Code);
        Assert.Equal(2, h.Status.Policy!.Revision);
    }

    [Fact]
    public async Task PipeListenerSquatted_DegradedWithoutRemovingAnything()
    {
        await using var h = new ServiceHarness();
        h.UseActivePolicy();
        await h.StartStableAsync();
        Assert.Equal(ServiceState.Healthy, h.Status.State);

        h.IpcAudit.Record(new IpcAuditEvent(IpcAuditKind.ListenerSquatted, null, null, null, null, null));
        await h.NetworkChangedAsync();

        Assert.Equal(ServiceState.Degraded, h.Status.State);
        Assert.Equal(NtmStatusCode.RollbackIncomplete, h.Status.Code);
        Assert.Equal(1, h.Status.OwnedRouteCount);
        Assert.Single(h.Events(1600));
        Assert.DoesNotContain(h.Table.Calls, c => c.Kind == RouteCallKind.Delete);
    }

    [Fact]
    public async Task Start_PublishesLifecycleEventsWithPolicyAndCorrelation()
    {
        await using var h = new ServiceHarness();
        h.UseActivePolicy();

        await h.StartAsync();

        var started = Assert.Single(h.Events(1000), r => r.Code == "SERVICE_STARTED");
        Assert.Equal(AuditSeverity.Information, started.Severity);
        var accepted = Assert.Single(h.Events(1200));
        Assert.Equal("POLICY_ACCEPTED", accepted.Code);
        Assert.Equal(PolicyJsonBuilder.PolicyId, accepted.PolicyId);
        Assert.Equal(1, accepted.PolicyRevision);
        Assert.All(h.Sink.Records, r => Assert.False(string.IsNullOrEmpty(r.CorrelationId)));
    }
}
