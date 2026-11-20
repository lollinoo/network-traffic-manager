using System.Net;
using System.Reflection;
using System.Text;
using System.Text.Json;
using Ntm.Contracts;
using Ntm.Contracts.Dto;
using Ntm.Core.Inventory;
using Ntm.Core.Browser;
using Ntm.Core.Policy;
using Ntm.Service.Audit;
using Ntm.Service.Handling;
using Ntm.Service.Ipc;
using Ntm.Service.Orchestration;
using Ntm.Service.Tests.Builders;
using Ntm.Service.Tests.Harness;
using CoreCode = Ntm.Core.Codes.NtmStatusCode;
using CoreState = Ntm.Core.State.ServiceState;
using Rig = Ntm.Service.Tests.Handling.IpcRequestHandlerTests.Rig;

namespace Ntm.Service.Tests.Qa;

// Edge cases for the IPC request handler, its mappers and the diagnostic report (SPEC 10.2, FR-13, T14, T21, T23): hostile inputs,
// boundaries, failure paths and the serialised wire forms. The cases the existing Handling tests already pin are not repeated.
public class HandlerEdgeTests
{
    private static readonly DateTimeOffset Now = Handling.IpcRequestHandlerTests.Now;
    private static readonly IpcCaller User = Handling.IpcRequestHandlerTests.User;
    private static readonly IpcCaller Admin = Handling.IpcRequestHandlerTests.Admin;

    private const string HostileText =
        @"login CONTOSO\jdoe failed for jdoe@contoso.example.com at https://svc.corp.example.com/api?token=abc123&u=jdoe from 10.20.30.40 "
        + "and fe80::1ff:fe23:4567:890a password=hunter2 Authorization: Bearer eyJhbGciOi.payload.sig srv01.hq.example.invalid";

    private static readonly string[] ForbiddenFragments =
    [
        "jdoe", "CONTOSO", "hunter2", "eyJhbGci", "abc123", "svc.corp", "hq.example", "contoso.example", "10.20.30", "fe80::1ff", "890a",
    ];

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // ---------------------------------------------------------------- GetStatus

    [Fact]
    public async Task GetStatus_MonitoringWithoutAnyPolicy_IsDiagnosticsOnlyWithNullPolicyAndNothingVerified()
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring() with { Code = CoreCode.NoApproval });

        var dto = await rig.Handler.GetStatusAsync(User, Ct);

        Assert.Equal(OperatingMode.DiagnosticsOnly, dto.Mode);
        Assert.Null(dto.Policy);
        Assert.Null(dto.PolicyRevision);
        Assert.Null(dto.LastDiagnostics);
        Assert.Empty(dto.Anomalies);
        Assert.Equal(HealthState.NotVerified, dto.ServiceXHealth);
        Assert.Equal(HealthState.NotVerified, dto.ServiceYHealth);
        Assert.Equal(Contracts.Dto.NtmStatusCode.NoApproval, dto.Code);
    }

    [Theory]
    [InlineData(CoreState.Blocked)]
    [InlineData(CoreState.Degraded)]
    [InlineData(CoreState.RollingBack)]
    [InlineData(CoreState.Stopped)]
    [InlineData(CoreState.Healthy)]
    public async Task GetStatus_EveryStateOtherThanStarting_IsServedWithItsOwnStateName(CoreState state)
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring() with { State = state, Code = CoreCode.RouteConflict });

        var dto = await rig.Handler.GetStatusAsync(User, Ct);

        Assert.Equal(state.ToString(), dto.ServiceState.ToString());
        Assert.Equal(Contracts.Dto.NtmStatusCode.RouteConflict, dto.Code);
    }

    [Fact]
    public async Task GetStatus_BlockedWithRepeatedReasons_ListsEachAnomalyOnceInPriorityOrder()
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring() with
        {
            State = CoreState.Blocked,
            Code = CoreCode.RouteConflict,
            Reasons = [CoreCode.RollbackIncomplete, CoreCode.RollbackIncomplete, CoreCode.DnsFailure, CoreCode.RollbackIncomplete],
        });

        var dto = await rig.Handler.GetStatusAsync(User, Ct);

        Assert.Equal([Contracts.Dto.NtmStatusCode.RollbackIncomplete, Contracts.Dto.NtmStatusCode.DnsFailure], dto.Anomalies);
    }

    [Fact]
    public async Task GetStatus_PublishedPolicyThatFailedValidation_IsNeverReportedAsApprovedRoutes()
    {
        await using var rig = new Rig();
        var rejected = new PolicySummary(
            "ntm-x-pilot", 9, PolicyMode.ApprovedRoutes, false, Now.AddDays(5), false, [Capability.ApprovedRoutes], [], ["route-1"]);
        rig.Status.Publish(Rig.Monitoring() with { Code = CoreCode.PolicyInvalid, Policy = rejected });

        var dto = await rig.Handler.GetStatusAsync(User, Ct);

        Assert.Equal(OperatingMode.DiagnosticsOnly, dto.Mode);
        Assert.False(dto.Policy!.IsValid);
        Assert.Equal(Contracts.Dto.NtmStatusCode.PolicyInvalid, dto.Code);
    }

    [Theory]
    [InlineData(Core.Inventory.ExecutionContextKind.Service, ProbeContext.Service)]
    [InlineData(Core.Inventory.ExecutionContextKind.User, ProbeContext.User)]
    public async Task GetStatus_ProbeResultContext_IsLabelledServiceOrUser(Core.Inventory.ExecutionContextKind context, ProbeContext expected)
    {
        await using var rig = new Rig();
        rig.Status.Publish(RunStatus(Result("probe-x", context)));

        var dto = await rig.Handler.GetStatusAsync(User, Ct);

        Assert.Equal(expected, Assert.Single(dto.LastDiagnostics!.Results).Context);
    }

    [Fact]
    public async Task GetStatus_MixedContextRun_KeepsTheContextOfEveryResult()
    {
        await using var rig = new Rig();
        rig.Status.Publish(RunStatus(
            Result("probe-x", Core.Inventory.ExecutionContextKind.Service), Result("probe-y", Core.Inventory.ExecutionContextKind.User)));

        var results = (await rig.Handler.GetStatusAsync(User, Ct)).LastDiagnostics!.Results;

        Assert.Equal(ProbeContext.Service, results.Single(r => r.ProbeId == "probe-x").Context);
        Assert.Equal(ProbeContext.User, results.Single(r => r.ProbeId == "probe-y").Context);
    }

    [Fact]
    public async Task GetStatus_NoPolicyFileOnDisk_EndToEndIsMonitoringNoApprovalAndRunDiagnosticsIsBadRequest()
    {
        await using var h = new ServiceHarness();
        await h.StartAsync();
        var handler = HandlerOver(h);

        var dto = await handler.GetStatusAsync(User, Ct);

        Assert.Equal(Contracts.Dto.ServiceState.Monitoring, dto.ServiceState);
        Assert.Equal(Contracts.Dto.NtmStatusCode.NoApproval, dto.Code);
        Assert.Equal(OperatingMode.DiagnosticsOnly, dto.Mode);
        Assert.Null(dto.Policy);
        var ex = await Assert.ThrowsAsync<IpcRequestException>(async () => await handler.RunApprovedDiagnosticsAsync(User, null, Ct));
        Assert.Equal(IpcErrorCode.BadRequest, ex.Code);
        Assert.Empty(h.Probes.Calls);
    }

    [Fact]
    public async Task GetStatus_InvalidPolicyOnDisk_EndToEndIsPolicyInvalidDiagnosticsOnlyAndNoProbeMayRun()
    {
        await using var h = new ServiceHarness();
        h.Admin.AllowApprovedRoutes();
        h.Policy.Set(PolicyJsonBuilder.Invalid(h.Time.GetUtcNow()));
        await h.StartAsync();
        var handler = HandlerOver(h);

        var dto = await handler.GetStatusAsync(User, Ct);

        Assert.Equal(Contracts.Dto.NtmStatusCode.PolicyInvalid, dto.Code);
        Assert.Equal(OperatingMode.DiagnosticsOnly, dto.Mode);
        Assert.True(dto.Policy is null || !dto.Policy.IsValid);
        var ex = await Assert.ThrowsAsync<IpcRequestException>(
            async () => await handler.RunApprovedDiagnosticsAsync(User, [PolicyJsonBuilder.ProbeXId], Ct));
        Assert.Equal(IpcErrorCode.BadRequest, ex.Code);
        Assert.Empty(h.Probes.Calls);
    }

    // ------------------------------------------------------------- GetSnapshotSummary

    [Fact]
    public async Task GetSnapshotSummary_HostileInterfaceNameAndAddressForms_AreMaskedInTheSerializedResponse()
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring());
        var hostile = Interface(1, @"CORP\jdoe 10.1.2.3 srv01.corp.example.invalid password=hunter2 bob@contoso.example.com",
            addresses: ["::ffff:10.1.2.3", "2001:db8:abcd:1234::7"], gateways: ["169.254.7.9"], dns: ["fe80::1ff:fe23:4567:890a"]);
        rig.Snapshots.Update(Snapshot(hostile), Core.Vpn.VpnState.Disconnected);

        var dto = await rig.Handler.GetSnapshotSummaryAsync(User, Ct);
        var wire = Encoding.UTF8.GetString(IpcJson.SerializeResponse(Ok(dto)));

        var item = Assert.Single(dto.Interfaces);
        Assert.Equal("10.1.x.x", item.Addresses[0]);
        Assert.InRange(item.DisplayName.Length, 1, 128);
        foreach (var forbidden in new[] { "jdoe", "hunter2", "10.1.2", "srv01.corp", "contoso", "abcd", "1234", "169.254.7", "1ff", "890a", "CORP\\" })
        {
            Assert.DoesNotContain(forbidden, wire, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task GetSnapshotSummary_InterfaceNameWithSurrogatePairAtTheCut_StillSerializesAsAValidResponse()
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring());
        // an emoji whose two UTF-16 units straddle the 128-character cut of the display name
        rig.Snapshots.Update(Snapshot(Interface(1, new string('w', 127) + "\U0001F600tail")), Core.Vpn.VpnState.Disconnected);
        var wire = new Wire(rig);

        using var doc = await wire.SendAsync(User, Request("GetSnapshotSummary"));

        Assert.True(doc.RootElement.GetProperty("ok").GetBoolean(), doc.RootElement.ToString());
        Assert.InRange(doc.RootElement.GetProperty("data").GetProperty("interfaces")[0].GetProperty("displayName").GetString()!.Length, 127, 128);
    }

    [Fact]
    public async Task GetSnapshotSummary_WorstCaseSnapshotAndDiff_IsCutWithFlagsAndFitsTheResponseCap()
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring());
        var longName = new string('n', 300);
        var wide = Enumerable.Range(1, 40).Select(i => $"2001:db8:{i:x}::1").ToArray();
        var before = Snapshot([.. Enumerable.Range(1, 100).Select(i => Interface(i, longName, addresses: wide, gateways: wide, dns: wide))]);
        var after = Snapshot([.. Enumerable.Range(1, 400).Select(i => Interface(i, longName, addresses: wide, gateways: wide, dns: wide))]);
        rig.Snapshots.Update(before, Core.Vpn.VpnState.Disconnected);
        rig.Snapshots.Update(after, Core.Vpn.VpnState.Connected);
        var wire = new Wire(rig);

        using var doc = await wire.SendAsync(User, Request("GetSnapshotSummary"));
        var dto = await rig.Handler.GetSnapshotSummaryAsync(User, Ct);

        Assert.True(doc.RootElement.GetProperty("ok").GetBoolean(), doc.RootElement.ToString());
        Assert.Equal(64, dto.Interfaces.Count);
        Assert.All(dto.Interfaces, i =>
        {
            Assert.Equal(16, i.Addresses.Count);
            Assert.Equal(16, i.Gateways.Count);
            Assert.Equal(16, i.DnsServers.Count);
            Assert.InRange(i.DisplayName.Length, 1, 128);
        });
        Assert.Equal(256, dto.DiffSinceBaseline!.Entries.Count);
        Assert.True(dto.DiffSinceBaseline.Truncated);
        Assert.True(dto.Truncated);
        Assert.All(dto.DiffSinceBaseline.Entries, e => Assert.InRange(e.Summary.Length, 1, 256));
        Assert.InRange(IpcJson.SerializeResponse(Ok(dto)).Length, 1, IpcProtocol.MaxResponseBytes);
    }

    // ----------------------------------------------------------- RunApprovedDiagnostics

    [Fact]
    public async Task RunApprovedDiagnostics_RunInFlight_ReturnsAcceptedWithAWireRunIdBeforeTheProbesFinish()
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring());
        rig.Runner.SetDelay(PolicyJsonBuilder.ProbeXId, TimeSpan.FromSeconds(3));

        var dto = await rig.Handler.RunApprovedDiagnosticsAsync(User, [PolicyJsonBuilder.ProbeXId], Ct);

        Assert.Matches("^[0-9a-f]{32}$", dto.RunId);
        Assert.False(dto.JoinedRunningRun);
        await WaitUntilAsync(() => rig.Runner.InFlight == 1);
        rig.Time.Advance(TimeSpan.FromSeconds(10));
        await WaitUntilAsync(() => rig.Runner.InFlight == 0);
    }

    [Fact]
    public async Task RunApprovedDiagnostics_SecondRequestWhileInFlight_JoinsTheSameRunAndIsNotAuditedAgain()
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring());
        rig.Runner.SetDelay(PolicyJsonBuilder.ProbeXId, TimeSpan.FromSeconds(3));
        var first = await rig.Handler.RunApprovedDiagnosticsAsync(User, [PolicyJsonBuilder.ProbeXId], Ct);

        var second = await rig.Handler.RunApprovedDiagnosticsAsync(Admin, null, Ct);

        Assert.Equal(first.RunId, second.RunId);
        Assert.True(second.JoinedRunningRun);
        Assert.Equal([PolicyJsonBuilder.ProbeXId], second.ProbeIds);
        Assert.Single(rig.Audit.Entries, e => e.Code == "DIAGNOSTICS_STARTED");
        rig.Time.Advance(TimeSpan.FromSeconds(10));
        await WaitUntilAsync(() => rig.Runner.InFlight == 0);
    }

    [Fact]
    public async Task RunApprovedDiagnostics_RateLimited_RetryAfterShrinksWithTimeAndTheWindowThenReopens()
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring());
        var first = await rig.Handler.RunApprovedDiagnosticsAsync(User, null, Ct);
        rig.Time.Advance(TimeSpan.FromSeconds(12));

        var limited = await ThrowUntilLimitedAsync(rig, null);
        Assert.Equal(IpcErrorCode.RateLimited, limited.Code);
        Assert.Equal(TimeSpan.FromSeconds(18), limited.RetryAfter);

        rig.Time.Advance(TimeSpan.FromSeconds(18));
        var next = await rig.Handler.RunApprovedDiagnosticsAsync(User, null, Ct);

        Assert.NotEqual(first.RunId, next.RunId);
        Assert.False(next.JoinedRunningRun);
        await WaitUntilAsync(() => rig.Runner.InFlight == 0);
    }

    [Fact]
    public async Task RunApprovedDiagnostics_UnknownProbeId_DoesNotConsumeTheRateLimitWindow()
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring());
        await Assert.ThrowsAsync<IpcRequestException>(async () => await rig.Handler.RunApprovedDiagnosticsAsync(User, ["nope"], Ct));

        var accepted = await rig.Handler.RunApprovedDiagnosticsAsync(User, [PolicyJsonBuilder.ProbeXId], Ct);

        Assert.False(accepted.JoinedRunningRun);
        Assert.DoesNotContain(rig.Audit.Entries, e => e.Code == "DIAGNOSTICS_STARTED" && e.Context!["runId"] != accepted.RunId);
    }

    public static TheoryData<string[]> RejectedProbeLists => new()
    {
        { [] },
        { ["PROBE-X"] },
        { ["probe-x", "nope"] },
        { ["nope", "probe-x"] },
        { [""] },
        { ["probe-x\n"] },
        { [@"..\..\policy.json"] },
        { ["probe-x ", "probe-y"] },
    };

    [Theory]
    [MemberData(nameof(RejectedProbeLists))]
    public async Task RunApprovedDiagnostics_ListWithAnythingButExactPolicyIds_IsBadRequestAndNothingRuns(string[] probeIds)
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring());

        var ex = await Assert.ThrowsAsync<IpcRequestException>(async () => await rig.Handler.RunApprovedDiagnosticsAsync(User, probeIds, Ct));

        Assert.Equal(IpcErrorCode.BadRequest, ex.Code);
        Assert.Empty(rig.Runner.Calls);
        Assert.DoesNotContain(rig.Audit.Entries, e => e.Code == "DIAGNOSTICS_STARTED");
    }

    [Fact]
    public async Task RunApprovedDiagnostics_DuplicateIds_AreRunOnce()
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring());

        var dto = await rig.Handler.RunApprovedDiagnosticsAsync(User, [PolicyJsonBuilder.ProbeXId, PolicyJsonBuilder.ProbeXId], Ct);

        Assert.Equal([PolicyJsonBuilder.ProbeXId], dto.ProbeIds);
        await WaitUntilAsync(() => rig.Runner.Calls.Count == 1 && rig.Runner.InFlight == 0);
        Assert.Single(rig.Runner.Calls);
    }

    [Fact]
    public async Task RunApprovedDiagnostics_PolicyWithdrawn_IsBadRequestForAnyIdList()
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring());
        rig.Scheduler.SetPolicy(null);

        var all = await Assert.ThrowsAsync<IpcRequestException>(async () => await rig.Handler.RunApprovedDiagnosticsAsync(User, null, Ct));
        var named = await Assert.ThrowsAsync<IpcRequestException>(
            async () => await rig.Handler.RunApprovedDiagnosticsAsync(User, [PolicyJsonBuilder.ProbeXId], Ct));

        Assert.Equal(IpcErrorCode.BadRequest, all.Code);
        Assert.Equal(IpcErrorCode.BadRequest, named.Code);
        Assert.Empty(rig.Runner.Calls);
    }

    [Fact]
    public async Task RunApprovedDiagnostics_OnTheWire_SecondRequestIsRateLimitedWithRetryAfterMs()
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring());
        var wire = new Wire(rig);

        using var first = await wire.SendAsync(User, Request("RunApprovedDiagnostics"));
        using var second = await wire.SendAsync(User, Request("RunApprovedDiagnostics", requestId: "r2"));

        Assert.True(first.RootElement.GetProperty("ok").GetBoolean());
        Assert.Matches("^[0-9a-f]{32}$", first.RootElement.GetProperty("data").GetProperty("runId").GetString()!);
        // the first run may still be in flight; then the second request joins it instead of being limited
        if (!second.RootElement.GetProperty("ok").GetBoolean())
        {
            var error = second.RootElement.GetProperty("error");
            Assert.Equal("RATE_LIMITED", error.GetProperty("code").GetString());
            Assert.InRange(error.GetProperty("retryAfterMs").GetInt32(), 1, 30_000);
            Assert.Equal("r2", second.RootElement.GetProperty("requestId").GetString());
        }

        await WaitUntilAsync(() => rig.Runner.InFlight == 0);
    }

    [Theory]
    [InlineData("""{"version":1,"requestId":"r1","operation":"RunApprovedDiagnostics","probeIds":["not-a-probe"]}""")]
    [InlineData("""{"version":1,"requestId":"r1","operation":"RunApprovedDiagnostics","probeIds":[]}""")]
    [InlineData("""{"version":1,"requestId":"r1","operation":"RunApprovedDiagnostics","probeIds":["probe-x","probe-x"]}""")]
    [InlineData("""{"version":1,"requestId":"r1","operation":"RunApprovedDiagnostics","probeIds":[null]}""")]
    [InlineData("""{"version":1,"requestId":"r1","operation":"RunApprovedDiagnostics","probeIds":["1probe"]}""")]
    [InlineData("""{"version":1,"requestId":"r1","operation":"RunApprovedDiagnostics","probeIds":"probe-x"}""")]
    [InlineData("""{"version":1,"requestId":"r1","operation":"GetStatus","probeIds":["probe-x"]}""")]
    public async Task RunApprovedDiagnostics_MalformedProbeIdsOnTheWire_AreBadRequestAndNeverRunAProbe(string json)
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring());
        var wire = new Wire(rig);

        using var doc = await wire.SendAsync(User, json);

        Assert.False(doc.RootElement.GetProperty("ok").GetBoolean());
        Assert.Equal("BAD_REQUEST", doc.RootElement.GetProperty("error").GetProperty("code").GetString());
        Assert.Empty(rig.Runner.Calls);
    }

    [Fact]
    public async Task RunApprovedDiagnostics_SeventeenProbeIds_AreRejectedByTheWireValidator()
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring());
        var ids = string.Join(",", Enumerable.Range(1, IpcProtocol.MaxProbeIdsPerRequest + 1).Select(i => $"\"p{i}\""));

        using var doc = await new Wire(rig).SendAsync(User, $$"""{"version":1,"requestId":"r1","operation":"RunApprovedDiagnostics","probeIds":[{{ids}}]}""");

        Assert.Equal("BAD_REQUEST", doc.RootElement.GetProperty("error").GetProperty("code").GetString());
        Assert.Empty(rig.Runner.Calls);
    }

    // ------------------------------------------------------------- GetRecentEvents

    [Theory]
    [InlineData(1, 1)]
    [InlineData(0, 1)]
    [InlineData(-7, 1)]
    [InlineData(int.MinValue, 1)]
    [InlineData(100, 100)]
    [InlineData(101, 100)]
    [InlineData(1000, 100)]
    [InlineData(int.MaxValue, 100)]
    public async Task GetRecentEvents_PageSizeOutsideOneToHundred_IsClampedAndNewestFirst(int pageSize, int expected)
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring());
        WriteEvents(rig, 150);

        var page = await rig.Handler.GetRecentEventsAsync(User, null, pageSize, Ct);

        Assert.Equal(expected, page.Items.Count);
        Assert.Equal(150, page.Items[0].Sequence);
        Assert.Equal(150 - expected + 1, page.Items[^1].Sequence);
        Assert.Equal(page.Items[^1].Sequence, page.NextCursor);
    }

    [Theory]
    [InlineData(0L)]
    [InlineData(-1L)]
    [InlineData(long.MinValue)]
    [InlineData(long.MaxValue)]
    [InlineData(151L)]
    public async Task GetRecentEvents_CursorThatExcludesNothing_ReturnsTheFirstPage(long cursor)
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring());
        WriteEvents(rig, 150);

        var page = await rig.Handler.GetRecentEventsAsync(User, cursor, 3, Ct);

        Assert.Equal([150L, 149L, 148L], page.Items.Select(e => e.Sequence));
        Assert.Equal(148L, page.NextCursor);
    }

    [Theory]
    [InlineData(1L)]
    public async Task GetRecentEvents_CursorAtTheOldestEvent_IsAnEmptyPageWithNoNextCursor(long cursor)
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring());
        WriteEvents(rig, 20);

        var page = await rig.Handler.GetRecentEventsAsync(User, cursor, 10, Ct);

        Assert.Empty(page.Items);
        Assert.Null(page.NextCursor);
    }

    [Fact]
    public async Task GetRecentEvents_RingThatWrapped_NeverReturnsOverwrittenEventsAndEndsCleanly()
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring());
        var small = new RecentEventsRing(5);
        var handler = new IpcRequestHandler(rig.Status, rig.Snapshots, rig.Scheduler, small, rig.Inbox, rig.Audit, rig.Time, rig.Options);
        for (var i = 1; i <= 12; i++)
        {
            small.Write(Rig.Record(i));
        }

        var all = await handler.GetRecentEventsAsync(User, null, 100, Ct);
        var overwritten = await handler.GetRecentEventsAsync(User, 4, 100, Ct);
        var boundary = await handler.GetRecentEventsAsync(User, 8, 100, Ct);

        Assert.Equal([12L, 11L, 10L, 9L, 8L], all.Items.Select(e => e.Sequence));
        Assert.Null(all.NextCursor);
        Assert.Empty(overwritten.Items);
        Assert.Null(overwritten.NextCursor);
        Assert.Empty(boundary.Items);
    }

    [Fact]
    public async Task GetRecentEvents_WalkingEveryPage_VisitsEachEventOnceEvenWhenNewEventsArriveMeanwhile()
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring());
        WriteEvents(rig, 15);
        var seen = new List<long>();

        var page = await rig.Handler.GetRecentEventsAsync(User, null, 7, Ct);
        seen.AddRange(page.Items.Select(e => e.Sequence));
        WriteEvents(rig, 5, firstSequence: 16);
        while (page.NextCursor is { } cursor)
        {
            page = await rig.Handler.GetRecentEventsAsync(User, cursor, 7, Ct);
            seen.AddRange(page.Items.Select(e => e.Sequence));
        }

        Assert.Equal(Enumerable.Range(1, 15).Select(i => (long)i).Reverse(), seen);
    }

    [Theory]
    [InlineData(14, false)]
    [InlineData(15, true)]
    public async Task GetRecentEvents_SecondPageExactlyFull_HasNextCursorOnlyWhenOlderEventsRemain(int total, bool more)
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring());
        WriteEvents(rig, total);
        var first = await rig.Handler.GetRecentEventsAsync(User, null, 7, Ct);

        var second = await rig.Handler.GetRecentEventsAsync(User, first.NextCursor, 7, Ct);

        Assert.Equal(7, second.Items.Count);
        Assert.Equal(more, second.NextCursor is not null);
    }

    [Fact]
    public async Task GetRecentEvents_HostileContextValues_AreMaskedAndKeyedFieldsOutsideTheAllowlistAreDropped()
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring());
        rig.Ring.Write(Rec(1, "NETWORK_CHANGED", new Dictionary<string, string>
        {
            ["reason"] = HostileText,
            ["probeId"] = HostileText,
            ["exceptionId"] = HostileText,
            ["callerSid"] = "S-1-5-21-111-222-333-1001",
            ["interfaceGuid"] = "a1b2c3d4-0000-4000-8000-000000000001",
            ["prefix"] = "203.0.113.0/24",
            ["errors"] = "token=zzz",
        }));

        var page = await rig.Handler.GetRecentEventsAsync(User, null, 10, Ct);
        var message = Assert.Single(page.Items).Message;

        foreach (var forbidden in ForbiddenFragments.Concat(["S-1-5-21", "a1b2c3d4", "203.0.113", "zzz", "callerSid", "interfaceGuid", "errors="]))
        {
            Assert.DoesNotContain(forbidden, message, StringComparison.Ordinal);
        }

        Assert.StartsWith("NETWORK_CHANGED ", message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("A", "A")]
    [InlineData("a_lowercase", "UNKNOWN")]
    [InlineData("1STARTS_WITH_DIGIT", "UNKNOWN")]
    [InlineData("HAS SPACE", "UNKNOWN")]
    [InlineData("NEW\nLINE", "UNKNOWN")]
    [InlineData("", "UNKNOWN")]
    public async Task GetRecentEvents_CodeOutsideTheWirePattern_IsReplacedByUnknown(string code, string expected)
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring());
        rig.Ring.Write(Rec(1, code, []));

        var item = Assert.Single((await rig.Handler.GetRecentEventsAsync(User, null, 10, Ct)).Items);

        Assert.Equal(expected, item.Code);
    }

    [Fact]
    public async Task GetRecentEvents_CodeLengthBoundary_Is64CharactersAtMost()
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring());
        var ok = "E" + new string('X', 63);
        rig.Ring.Write(Rec(1, ok, []));
        rig.Ring.Write(Rec(2, ok + "X", []));

        var items = (await rig.Handler.GetRecentEventsAsync(User, null, 10, Ct)).Items;

        Assert.Equal("UNKNOWN", items[0].Code);
        Assert.Equal(ok, items[1].Code);
    }

    [Fact]
    public async Task GetRecentEvents_MessageCutInsideASurrogatePair_StillSerializesAsAValidResponse()
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring());
        // "NETWORK_CHANGED reason=" is 23 characters: the emoji's two UTF-16 units straddle the 512-character cut
        rig.Ring.Write(Rec(1, "NETWORK_CHANGED", new Dictionary<string, string> { ["reason"] = new string('a', 511 - 23) + "\U0001F600tail" }));
        var message = Assert.Single((await rig.Handler.GetRecentEventsAsync(User, null, 10, Ct)).Items).Message;
        Assert.InRange(message.Length, 511, 512);

        using var doc = await new Wire(rig).SendAsync(User, Request("GetRecentEvents"));

        Assert.True(doc.RootElement.GetProperty("ok").GetBoolean(), doc.RootElement.ToString());
    }

    [Theory]
    [InlineData("""{"version":1,"requestId":"r1","operation":"GetRecentEvents","cursor":0}""")]
    [InlineData("""{"version":1,"requestId":"r1","operation":"GetRecentEvents","cursor":-1}""")]
    [InlineData("""{"version":1,"requestId":"r1","operation":"GetRecentEvents","cursor":"5"}""")]
    [InlineData("""{"version":1,"requestId":"r1","operation":"GetRecentEvents","cursor":1.5}""")]
    [InlineData("""{"version":1,"requestId":"r1","operation":"GetRecentEvents","cursor":9223372036854775808}""")]
    [InlineData("""{"version":1,"requestId":"r1","operation":"GetRecentEvents","cursor":1e400}""")]
    [InlineData("""{"version":1,"requestId":"r1","operation":"GetRecentEvents","pageSize":0}""")]
    [InlineData("""{"version":1,"requestId":"r1","operation":"GetRecentEvents","pageSize":101}""")]
    [InlineData("""{"version":1,"requestId":"r1","operation":"GetRecentEvents","pageSize":-3}""")]
    [InlineData("""{"version":1,"requestId":"r1","operation":"GetRecentEvents","pageSize":2147483648}""")]
    [InlineData("""{"version":1,"requestId":"r1","operation":"GetRecentEvents","pageSize":null,"cursor":null,"extra":1}""")]
    [InlineData("""{"version":1,"requestId":"r1","operation":"GetStatus","cursor":5}""")]
    [InlineData("""{"version":1,"requestId":"r1","operation":"ExportDiagnosticReport","pageSize":5}""")]
    public async Task GetRecentEvents_TamperedPagingOnTheWire_IsBadRequestEchoingTheValidRequestId(string json)
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring());
        WriteEvents(rig, 5);
        var wire = new Wire(rig);

        using var doc = await wire.SendAsync(User, json);

        Assert.False(doc.RootElement.GetProperty("ok").GetBoolean());
        Assert.Equal("BAD_REQUEST", doc.RootElement.GetProperty("error").GetProperty("code").GetString());
        Assert.False(doc.RootElement.GetProperty("error").TryGetProperty("retryAfterMs", out _));
        Assert.Contains(wire.Audit.Events, e => e.Kind == IpcAuditKind.BadRequest);
    }

    [Fact]
    public async Task GetRecentEvents_CursorFromTheWireResponse_ContinuesWithoutOverlap()
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring());
        WriteEvents(rig, 12);
        var wire = new Wire(rig);

        using var first = await wire.SendAsync(User, """{"version":1,"requestId":"r1","operation":"GetRecentEvents","pageSize":5}""");
        var cursor = first.RootElement.GetProperty("data").GetProperty("nextCursor").GetInt64();
        using var second = await wire.SendAsync(User, $$"""{"version":1,"requestId":"r2","operation":"GetRecentEvents","pageSize":100,"cursor":{{cursor}}}""");

        var firstSeq = first.RootElement.GetProperty("data").GetProperty("items").EnumerateArray().Select(e => e.GetProperty("sequence").GetInt64()).ToList();
        var secondSeq = second.RootElement.GetProperty("data").GetProperty("items").EnumerateArray().Select(e => e.GetProperty("sequence").GetInt64()).ToList();
        Assert.Equal([12L, 11L, 10L, 9L, 8L], firstSeq);
        Assert.Equal([7L, 6L, 5L, 4L, 3L, 2L, 1L], secondSeq);
        Assert.False(second.RootElement.GetProperty("data").TryGetProperty("nextCursor", out _));
    }

    // ------------------------------------------------------ ExportDiagnosticReport

    [Fact]
    public async Task ExportDiagnosticReport_HostileStatusSnapshotAndEvents_ContainsNoAddressHostUserOrSecretInAnySerialization()
    {
        await using var rig = new Rig();
        rig.Status.Publish(HostileStatus());
        var hostile = Interface(1, @"CORP\jdoe " + HostileText, addresses: ["10.20.30.40", "fe80::1ff:fe23:4567:890a"], gateways: ["10.20.30.1"], dns: ["10.20.30.53"]);
        rig.Snapshots.Update(Snapshot(hostile), Core.Vpn.VpnState.Disconnected);
        rig.Snapshots.Update(Snapshot(hostile, Interface(2, "vpn.hq.example.invalid", ifType: 131, addresses: ["10.99.1.2"])), Core.Vpn.VpnState.Connected);
        rig.Ring.Write(Rec(1, "NETWORK_CHANGED", new Dictionary<string, string> { ["reason"] = HostileText, ["callerSid"] = HostileText }));
        var wire = new Wire(rig);

        using var doc = await wire.SendAsync(Admin, Request("ExportDiagnosticReport"));
        var report = await rig.Handler.ExportDiagnosticReportAsync(Admin, Ct);
        var texts = new[]
        {
            doc.RootElement.GetRawText(),
            Encoding.UTF8.GetString(IpcJson.SerializeReport(report)),
            Encoding.UTF8.GetString(IpcJson.SerializeResponse(Ok(report))),
        };

        Assert.True(doc.RootElement.GetProperty("ok").GetBoolean(), doc.RootElement.ToString());
        Assert.NotEmpty(report.Snapshot!.Interfaces);
        Assert.NotEmpty(report.RecentEvents);
        foreach (var text in texts)
        {
            foreach (var forbidden in ForbiddenFragments.Concat(["10.99.1", "10.20.30", "vpn.hq", "callerSid"]))
            {
                Assert.DoesNotContain(forbidden, text, StringComparison.Ordinal);
            }
        }
    }

    [Fact]
    public async Task ExportDiagnosticReport_IsBuiltFreshOnEveryCall_NeverCached()
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring() with { Code = CoreCode.NoApproval });
        rig.Ring.Write(Rig.Record(1));
        var first = await rig.Handler.ExportDiagnosticReportAsync(User, Ct);

        rig.Time.Advance(TimeSpan.FromMinutes(1));
        rig.Status.Publish(Rig.Monitoring() with { State = CoreState.Blocked, Code = CoreCode.RouteConflict });
        rig.Ring.Write(Rig.Record(2));
        var second = await rig.Handler.ExportDiagnosticReportAsync(User, Ct);

        Assert.NotSame(first, second);
        Assert.Equal(Contracts.Dto.ServiceState.Monitoring, first.Status.ServiceState);
        Assert.Equal(Contracts.Dto.ServiceState.Blocked, second.Status.ServiceState);
        Assert.Equal(Contracts.Dto.NtmStatusCode.RouteConflict, second.Status.Code);
        Assert.Equal(first.GeneratedUtc.AddMinutes(1), second.GeneratedUtc);
        Assert.Single(first.RecentEvents);
        Assert.Equal(2, second.RecentEvents.Count);
        Assert.Equal(2, rig.Audit.Entries.Count(e => e.Code == "REPORT_EXPORTED"));
    }

    [Fact]
    public async Task ExportDiagnosticReport_FullRingOfLongEvents_KeepsTheNewest200IsTruncatedAndFitsTheResponseCap()
    {
        await using var rig = new Rig();
        rig.Status.Publish(HostileStatus());
        var wide = Enumerable.Range(1, 40).Select(i => $"2001:db8:{i:x}::1").ToArray();
        rig.Snapshots.Update(
            Snapshot([.. Enumerable.Range(1, 100).Select(i => Interface(i, new string('n', 300), addresses: wide, gateways: wide, dns: wide))]),
            Core.Vpn.VpnState.Disconnected);
        for (var i = 1; i <= 500; i++)
        {
            rig.Ring.Write(Rec(i, "NETWORK_CHANGED", new Dictionary<string, string> { ["reason"] = new string('r', 2000) }));
        }

        using var doc = await new Wire(rig).SendAsync(Admin, Request("ExportDiagnosticReport"));
        var report = await rig.Handler.ExportDiagnosticReportAsync(Admin, Ct);

        Assert.True(doc.RootElement.GetProperty("ok").GetBoolean(), doc.RootElement.ToString());
        Assert.Equal(200, report.RecentEvents.Count);
        Assert.Equal(500, report.RecentEvents[0].Sequence);
        Assert.Equal(301, report.RecentEvents[^1].Sequence);
        Assert.All(report.RecentEvents, e => Assert.InRange(e.Message.Length, 1, 512));
        Assert.True(report.Truncated);
        Assert.True(report.Snapshot!.Truncated);
        Assert.InRange(IpcJson.SerializeResponse(Ok(report)).Length, 1, IpcProtocol.MaxResponseBytes);
    }

    [Fact]
    public async Task ExportDiagnosticReport_AuditEntryCarriesTheCallerSidOnlyInTheJsonlContext()
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring());

        var report = await rig.Handler.ExportDiagnosticReportAsync(User, Ct);

        var entry = Assert.Single(rig.Audit.Entries, e => e.Code == "REPORT_EXPORTED");
        Assert.Equal(User.UserSid, entry.Context!["callerSid"]);
        Assert.DoesNotContain(User.UserSid, Encoding.UTF8.GetString(IpcJson.SerializeReport(report)), StringComparison.Ordinal);
    }

    // ------------------------------------------------------------- ReloadPolicy

    public static TheoryData<IpcCaller> NonAdminCallers => new()
    {
        { User },
        { new IpcCaller(Admin.UserSid, 1, false, 1) },
        { new IpcCaller("S-1-5-18", 0, false, 4) },
        { new IpcCaller("S-1-5-21-111-222-333-1002", 7, false, 99) },
    };

    [Theory]
    [MemberData(nameof(NonAdminCallers))]
    public async Task ReloadPolicy_CallerWithoutThePolicyAdminToken_IsDeniedAuditedWithItsSidAndNothingIsQueued(IpcCaller caller)
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring());

        var ex = await Assert.ThrowsAsync<IpcRequestException>(async () => await rig.Handler.ReloadPolicyAsync(caller, Ct));

        Assert.Equal(IpcErrorCode.AccessDenied, ex.Code);
        Assert.Null(ex.RetryAfter);
        var entry = Assert.Single(rig.Audit.Entries);
        Assert.Equal(AuditEventId.IpcAccessDenied, entry.EventId);
        Assert.Equal(caller.UserSid, entry.Context!["callerSid"]);
        Assert.Equal("ReloadPolicy", entry.Context["operation"]);
        await AssertInboxEmptyAsync(rig);
    }

    [Fact]
    public async Task ReloadPolicy_NonAdminOnTheWire_IsAccessDeniedWithoutRetryHintAndTheDispatcherAuditsIt()
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring());
        var wire = new Wire(rig);

        using var doc = await wire.SendAsync(User, Request("ReloadPolicy"));

        Assert.False(doc.RootElement.GetProperty("ok").GetBoolean());
        Assert.Equal("ACCESS_DENIED", doc.RootElement.GetProperty("error").GetProperty("code").GetString());
        Assert.False(doc.RootElement.GetProperty("error").TryGetProperty("retryAfterMs", out _));
        var denied = Assert.Single(wire.Audit.Events, e => e.Kind == IpcAuditKind.AccessDenied);
        Assert.Equal(User.UserSid, denied.UserSid);
        Assert.Equal(IpcOperation.ReloadPolicy, denied.Operation);
        await AssertInboxEmptyAsync(rig);
    }

    [Theory]
    [InlineData("""{"version":1,"requestId":"r1","operation":"ReloadPolicy","path":"C:\\evil\\policy.json"}""")]
    [InlineData("""{"version":1,"requestId":"r1","operation":"ReloadPolicy","policyPath":"\\\\evil\\share\\policy.json"}""")]
    [InlineData("""{"version":1,"requestId":"r1","operation":"ReloadPolicy","policy":{"mode":"ApprovedRoutes"}}""")]
    [InlineData("""{"version":1,"requestId":"r1","operation":"ReloadPolicy","probeIds":["probe-x"]}""")]
    public async Task ReloadPolicy_RequestCarryingAPathOrPolicyBody_IsRejectedForAdminsTooAndNothingIsQueued(string json)
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring());
        var wire = new Wire(rig);

        using var doc = await wire.SendAsync(Admin, json);

        Assert.Equal("BAD_REQUEST", doc.RootElement.GetProperty("error").GetProperty("code").GetString());
        await AssertInboxEmptyAsync(rig);
    }

    [Fact]
    public void IpcRequest_HasNoMemberThatCouldNameAPolicyFile_SoReloadCanOnlyReadTheFixedPath()
    {
        var members = typeof(IpcRequest).GetProperties(BindingFlags.Public | BindingFlags.Instance).Select(p => p.Name).Order(StringComparer.Ordinal);

        Assert.Equal(["Cursor", "Operation", "PageSize", "ProbeIds", "RequestId", "Version"], members);
        Assert.Equal(typeof(IReadOnlyList<string>), typeof(IpcRequest).GetProperty(nameof(IpcRequest.ProbeIds))!.PropertyType);
        Assert.Equal(
            [typeof(IpcCaller), typeof(CancellationToken)],
            typeof(IIpcRequestHandler).GetMethod(nameof(IIpcRequestHandler.ReloadPolicyAsync))!.GetParameters().Select(p => p.ParameterType));
    }

    [Fact]
    public async Task ReloadPolicy_TwoAdminRequests_ShareOneReloadBatchAndBothGetTheOutcome()
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring());

        var a = rig.Handler.ReloadPolicyAsync(Admin, Ct).AsTask();
        var b = rig.Handler.ReloadPolicyAsync(Admin, Ct).AsTask();
        var batch = await rig.Inbox.WaitAsync(Ct);

        Assert.Equal(TriggerKind.PolicyReload, batch.Kinds);
        Assert.Equal(2, batch.ReloadWaiters.Count);
        foreach (var waiter in batch.ReloadWaiters)
        {
            waiter.TrySetResult(new PolicyReloadOutcome(true, "ntm-x-pilot", 3, CoreCode.Ok));
        }

        Assert.Equal(3, (await a).PolicyRevision);
        Assert.Equal(3, (await b).PolicyRevision);
    }

    [Fact]
    public async Task ReloadPolicy_AdminWithAnAlreadyCancelledToken_ThrowsAndQueuesNothing()
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring());
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await rig.Handler.ReloadPolicyAsync(Admin, cts.Token));

        await AssertInboxEmptyAsync(rig);
    }

    [Fact]
    public async Task ReloadPolicy_EndToEnd_ReadsTheFixedPolicySourceExactlyOnceAndPublishesTheNewRevision()
    {
        await using var h = new ServiceHarness();
        h.UseVpnDisconnected();
        h.UseActivePolicy(1);
        await h.StartStableAsync();
        var handler = HandlerOver(h);
        h.Policy.Set(PolicyJsonBuilder.Active(h.Time.GetUtcNow(), 2));
        var reads = h.Policy.ReadCount;

        var result = await handler.ReloadPolicyAsync(Admin, Ct).AsTask().WaitAsync(TimeSpan.FromSeconds(30), Ct);

        Assert.True(result.Accepted);
        Assert.Equal(Contracts.Dto.NtmStatusCode.Ok, result.Code);
        Assert.Equal(2, result.PolicyRevision);
        Assert.Equal(reads + 1, h.Policy.ReadCount);
        Assert.Equal(2, (await handler.GetStatusAsync(User, Ct)).PolicyRevision);
    }

    [Fact]
    public async Task ReloadPolicy_EndToEndWithAnInvalidReplacement_IsNotAcceptedAndCarriesPolicyInvalid()
    {
        await using var h = new ServiceHarness();
        h.UseVpnDisconnected();
        h.UseActivePolicy(1);
        await h.StartStableAsync();
        var handler = HandlerOver(h);
        h.Policy.Set(PolicyJsonBuilder.Invalid(h.Time.GetUtcNow(), 2));

        var result = await handler.ReloadPolicyAsync(Admin, Ct).AsTask().WaitAsync(TimeSpan.FromSeconds(30), Ct);

        Assert.False(result.Accepted);
        Assert.Equal(Contracts.Dto.NtmStatusCode.PolicyInvalid, result.Code);
        Assert.Null(result.PolicyRevision);
    }

    // ------------------------------------------------------------------ helpers

    private static async Task<IpcRequestException> ThrowUntilLimitedAsync(Rig rig, IReadOnlyList<string>? ids)
    {
        // the first run ends asynchronously; until then a request joins it instead of being limited
        for (var attempt = 0; attempt < 200; attempt++)
        {
            try
            {
                await rig.Handler.RunApprovedDiagnosticsAsync(User, ids, Ct);
                await Task.Delay(20, Ct);
            }
            catch (IpcRequestException ex)
            {
                return ex;
            }
        }

        throw new TimeoutException("The run never ended, so no request was rate limited.");
    }

    private static async Task WaitUntilAsync(Func<bool> condition)
    {
        for (var attempt = 0; attempt < 500 && !condition(); attempt++)
        {
            await Task.Delay(10, Ct);
        }

        Assert.True(condition());
    }

    private static async Task AssertInboxEmptyAsync(Rig rig)
    {
        using var probe = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        probe.CancelAfter(TimeSpan.FromMilliseconds(50));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await rig.Inbox.WaitAsync(probe.Token));
    }

    private static AuditRecord Rec(long sequence, string code, Dictionary<string, string> context) => new(
        sequence, Now.AddSeconds(sequence), 1100, AuditSeverity.Information, code, "1.0.0", null, null, "CORR" + sequence, null, context, 0);

    private static void WriteEvents(Rig rig, int count, int firstSequence = 1)
    {
        for (var i = 0; i < count; i++)
        {
            rig.Ring.Write(Rig.Record(firstSequence + i));
        }
    }

    private static IpcRequestHandler HandlerOver(ServiceHarness h) => new(
        h.StatusStore, h.Snapshots, h.ProbeScheduler, new RecentEventsRing(500), h.Inbox, new Handling.IpcRequestHandlerTests.RecordingAuditLog(), h.Time, h.Options);

    private static string Request(string operation, string requestId = "r1") =>
        $$"""{"version":1,"requestId":"{{requestId}}","operation":"{{operation}}"}""";

    private static IpcResponse<TData> Ok<TData>(TData data)
        where TData : class => new() { Version = IpcProtocol.Version, Ok = true, Data = data };

    private static ServiceStatus RunStatus(params Core.Probes.ProbeResult[] results) =>
        Rig.Monitoring() with
        {
            Policy = new PolicySummary(
                "ntm-x-pilot", 7, PolicyMode.DiagnosticsOnly, false, null, true, [],
                [
                    new ProbeRef("probe-x", ProbeProtocol.Https, Core.Inventory.ExecutionContextKind.Service, PrefixOwner.X, ProbeExpectation.Reachable, false),
                    new ProbeRef("probe-y", ProbeProtocol.Tcp, Core.Inventory.ExecutionContextKind.User, PrefixOwner.Y, ProbeExpectation.Reachable, false),
                ],
                []),
            LastDiagnostics = new DiagnosticsSummary("run-1", Now, Now, results, false),
        };

    private static ServiceStatus HostileStatus() => RunStatus(
        Result("probe-x", Core.Inventory.ExecutionContextKind.Service), Result("probe-y", Core.Inventory.ExecutionContextKind.User)) with
    {
        State = CoreState.Degraded,
        Code = CoreCode.DnsFailure,
        Reasons = [CoreCode.ProxyUnavailable],
        Edge = new EdgePolicyReport(PolicyHive.Machine, true, true, "fixed_servers", "10.20.30.40:8080", false, null, null, null, []),
    };

    private static Core.Probes.ProbeResult Result(string id, Core.Inventory.ExecutionContextKind context) =>
        new(id, context, Core.Probes.ProbeOutcome.ProbeOk, 200, null, TimeSpan.FromMilliseconds(40), Now);

    private static NetworkSnapshot Snapshot(params NetworkInterfaceInfo[] interfaces) =>
        new(NetworkSnapshot.CurrentSchemaVersion, Now, Core.Inventory.ExecutionContextKind.Service, true, [], interfaces, [], [], [], null, null);

    private static NetworkInterfaceInfo Interface(
        int index, string name, uint ifType = 6, string[]? addresses = null, string[]? gateways = null, string[]? dns = null) =>
        new(new Guid(index, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0), (ulong)index << 24, (uint)index, name, name, ifType, 0, OperStatus.Up,
            new IpFamilyState(true, 25, false), null,
            [.. (addresses ?? []).Select(a => new InterfaceAddress(IPAddress.Parse(a), a.Contains(':', StringComparison.Ordinal) ? 64 : 24))],
            [.. (gateways ?? []).Select(IPAddress.Parse)], [.. (dns ?? []).Select(IPAddress.Parse)], string.Empty, null);

    // The real dispatcher over the real handler: what a pipe session would run, minus the pipe.
    private sealed class Wire
    {
        private readonly IpcDispatcher _dispatcher;

        public Wire(Rig rig)
        {
            Audit = new RecordingIpcAudit();
            _dispatcher = new IpcDispatcher(rig.Handler, new IpcRateLimiter(rig.Time, new IpcRateLimits(), 4), Audit);
        }

        public RecordingIpcAudit Audit { get; }

        public async Task<JsonDocument> SendAsync(IpcCaller caller, string requestJson) =>
            JsonDocument.Parse(await _dispatcher.DispatchAsync(Encoding.UTF8.GetBytes(requestJson), caller, Ct));
    }

    private sealed class RecordingIpcAudit : IIpcAuditSink
    {
        private readonly Lock _gate = new();
        private readonly List<IpcAuditEvent> _events = [];

        public IReadOnlyList<IpcAuditEvent> Events
        {
            get
            {
                lock (_gate)
                {
                    return [.. _events];
                }
            }
        }

        public void Record(IpcAuditEvent auditEvent)
        {
            lock (_gate)
            {
                _events.Add(auditEvent);
            }
        }
    }
}
