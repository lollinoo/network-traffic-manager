using Ntm.Contracts.Dto;
using Ntm.Service.Audit;
using Ntm.Service.Handling;
using Ntm.Service.Orchestration;

namespace Ntm.Service.Tests.Handling;

public class DiagnosticReportBuilderTests
{
    private static readonly DateTimeOffset Now = new(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void Build_FewEvents_ListsThemNewestFirstWithoutTruncation()
    {
        var ring = Ring(3);

        var report = DiagnosticReportBuilder.Build(Status(), null, ring, Now);

        Assert.Equal(Now, report.GeneratedUtc);
        Assert.Equal([3L, 2L, 1L], report.RecentEvents.Select(e => e.Sequence));
        Assert.Null(report.Snapshot);
        Assert.False(report.Truncated);
    }

    [Fact]
    public void Build_MoreThan200Events_KeepsTheNewest200AndIsTruncated()
    {
        var report = DiagnosticReportBuilder.Build(Status(), null, Ring(250), Now);

        Assert.Equal(200, report.RecentEvents.Count);
        Assert.Equal(250, report.RecentEvents[0].Sequence);
        Assert.Equal(51, report.RecentEvents[^1].Sequence);
        Assert.True(report.Truncated);
    }

    [Fact]
    public void Build_Exactly200Events_IsNotTruncated()
    {
        var report = DiagnosticReportBuilder.Build(Status(), null, Ring(200), Now);

        Assert.Equal(200, report.RecentEvents.Count);
        Assert.False(report.Truncated);
    }

    [Fact]
    public void Build_TruncatedSnapshot_MarksTheReportTruncated()
    {
        var snapshot = new SnapshotSummaryDto { CapturedUtc = Now, Interfaces = [], Ipv4RouteCount = 0, Ipv6RouteCount = 0, Truncated = true };

        var report = DiagnosticReportBuilder.Build(Status(), snapshot, Ring(1), Now);

        Assert.Same(snapshot, report.Snapshot);
        Assert.True(report.Truncated);
    }

    [Fact]
    public void ToEventDto_ContextValues_AreMaskedInTheMessage()
    {
        var item = Event(context: new Dictionary<string, string> { ["reason"] = "dns 10.20.30.40 for host.sub.corp.example.com" });

        var message = DiagnosticReportBuilder.ToEventDto(item).Message;

        Assert.DoesNotContain("10.20.30.40", message, StringComparison.Ordinal);
        Assert.DoesNotContain("host.sub.corp.example.com", message, StringComparison.Ordinal);
        Assert.StartsWith("NETWORK_CHANGED", message, StringComparison.Ordinal);
    }

    [Fact]
    public void ToEventDto_LongContext_IsCappedAt512Characters()
    {
        var item = Event(context: new Dictionary<string, string> { ["reason"] = new string('a', 2000) });

        Assert.Equal(512, DiagnosticReportBuilder.ToEventDto(item).Message.Length);
    }

    [Fact]
    public void ToEventDto_JsonlOnlyRecordAndBadCode_BecomeIdZeroAndUnknown()
    {
        var dto = DiagnosticReportBuilder.ToEventDto(Event(eventId: null, code: "not a wire code"));

        Assert.Equal(0, dto.EventId);
        Assert.Equal("UNKNOWN", dto.Code);
    }

    [Fact]
    public void ToEventDto_Severity_Maps()
    {
        Assert.Equal(EventSeverity.Information, DiagnosticReportBuilder.ToEventDto(Event(severity: AuditSeverity.Information)).Severity);
        Assert.Equal(EventSeverity.Warning, DiagnosticReportBuilder.ToEventDto(Event(severity: AuditSeverity.Warning)).Severity);
        Assert.Equal(EventSeverity.Error, DiagnosticReportBuilder.ToEventDto(Event(severity: AuditSeverity.Error)).Severity);
    }

    [Fact]
    public void ToEventDto_UndefinedSeverity_Throws() =>
        Assert.Throws<ArgumentOutOfRangeException>(() => DiagnosticReportBuilder.ToEventDto(Event(severity: (AuditSeverity)99)));

    private static StatusDto Status() => StatusMapper.ToDto(ServiceStatus.Starting(Now), "1.0.0", Now);

    private static RecentEventsRing Ring(int count)
    {
        var ring = new RecentEventsRing(500);
        for (var i = 1; i <= count; i++)
        {
            ring.Write(new AuditRecord(i, Now, 1100, AuditSeverity.Information, "NETWORK_CHANGED", "1.0.0", null, null, "C" + i, null, new Dictionary<string, string>(), 0));
        }

        return ring;
    }

    private static RecentEvent Event(
        int? eventId = 1100, string code = "NETWORK_CHANGED", AuditSeverity severity = AuditSeverity.Information, Dictionary<string, string>? context = null) =>
        new(1, Now, eventId, severity, code, "CORR1", context ?? []);
}
