using System.Text;
using System.Text.RegularExpressions;
using Ntm.Contracts;
using Ntm.Core.Browser;
using Ntm.Core.Inventory;
using Ntm.Core.Policy;
using Ntm.Service.Audit;
using Ntm.Service.Hosting;
using Ntm.Service.Orchestration;
using Ntm.Service.Tests.Builders;

namespace Ntm.Service.Tests.Handling;

// T23: every IPC response the handler can produce, serialised exactly as the wire does, from inputs that are full of sensitive data.
public partial class OutboundLeakTests
{
    private static readonly DateTimeOffset Now = IpcRequestHandlerTests.Now;

    [Fact]
    public async Task EveryResponse_BuiltFromSensitiveState_ContainsNoRawAddressHostSidGuidPathOrExceptionType()
    {
        await using var rig = new IpcRequestHandlerTests.Rig();
        rig.Status.Publish(Status());
        rig.Snapshots.Update(new SnapshotBuilder().WithoutVpn().Build(), Core.Vpn.VpnState.Disconnected);
        rig.Snapshots.Update(new SnapshotBuilder().Build(), Core.Vpn.VpnState.Connected, new HashSet<Guid> { SnapshotBuilder.VpnId });
        foreach (var record in Records())
        {
            rig.Ring.Write(record);
        }

        var ct = TestContext.Current.CancellationToken;
        var caller = IpcRequestHandlerTests.Admin;
        var run = await rig.Handler.RunApprovedDiagnosticsAsync(caller, null, ct);
        var report = await rig.Handler.ExportDiagnosticReportAsync(caller, ct);
        var responses = new List<byte[]>
        {
            Response(await rig.Handler.GetStatusAsync(caller, ct)),
            Response(await rig.Handler.GetSnapshotSummaryAsync(caller, ct)),
            Response(run),
            Response(await rig.Handler.GetRecentEventsAsync(caller, null, 100, ct)),
            Response(report),
            IpcJson.SerializeReport(report),
        };

        // the fixture really holds data the scan below would catch, and the masked output is still informative
        Assert.NotEmpty(report.Snapshot!.Interfaces);
        Assert.NotNull(report.Snapshot.DiffSinceBaseline);
        Assert.NotEmpty(report.RecentEvents);
        foreach (var payload in responses)
        {
            AssertNoLeak(Encoding.UTF8.GetString(payload));
        }
    }

    [Theory]
    [InlineData("203.0.113.10")]
    [InlineData("2001:db8:85a3::8a2e:370:7334")]
    [InlineData("srv01.corp.example.invalid")]
    [InlineData("S-1-5-21-111-222-333-1001")]
    [InlineData("a1b2c3d4-0000-4000-8000-000000000001")]
    [InlineData(@"C:\\Windows\\System32\\x.dll")]
    [InlineData("System.InvalidOperationException")]
    public void AssertNoLeak_KnownLeak_IsDetected(string leak) =>
        Assert.ThrowsAny<Xunit.Sdk.XunitException>(() => AssertNoLeak("{\"message\":\"" + leak + "\"}"));

    [Fact]
    public void AssertNoLeak_MaskedForms_AreAccepted() =>
        AssertNoLeak("{\"a\":\"10.20.x.x\",\"b\":\"2001:db8:x::\",\"c\":\"*.x.example\",\"t\":\"2026-06-01T12:00:00+00:00\",\"s\":\"S-1-5-18\"}");

    private static ServiceStatus Status()
    {
        var policy = new PolicySummary(
            "ntm-x-pilot", 7, PolicyMode.DiagnosticsOnly, false, Now.AddDays(30), true, [],
            [
                new ProbeRef("probe-x", ProbeProtocol.Https, ExecutionContextKind.Service, PrefixOwner.X, ProbeExpectation.Reachable, false),
                new ProbeRef("probe-y", ProbeProtocol.Tcp, ExecutionContextKind.Service, PrefixOwner.Y, ProbeExpectation.Reachable, false),
            ],
            ["route-1"]);
        var results = new[]
        {
            new Core.Probes.ProbeResult("probe-x", ExecutionContextKind.Service, Core.Probes.ProbeOutcome.ProbeOk, 200, null, TimeSpan.FromMilliseconds(40), Now),
            new Core.Probes.ProbeResult("probe-y", ExecutionContextKind.Service, Core.Probes.ProbeOutcome.TcpTimeout, null, null, TimeSpan.FromSeconds(5), Now),
        };
        return ServiceStatus.Starting(Now) with
        {
            State = Core.State.ServiceState.Monitoring,
            Code = Core.Codes.NtmStatusCode.NoApproval,
            Reasons = [Core.Codes.NtmStatusCode.DnsFailure],
            Policy = policy,
            Edge = new EdgePolicyReport(PolicyHive.Machine, true, true, null, null, false, null, null, null, []),
            Browser = BrowserCheck.Ok,
            LastDiagnostics = new DiagnosticsSummary("run-1", Now, Now, results, false),
        };
    }

    // Visible keys carry text that must be masked; the other keys are the ones the ring must drop.
    private static IEnumerable<AuditRecord> Records()
    {
        yield return new AuditRecord(
            1, Now, 1100, AuditSeverity.Warning, "NETWORK_CHANGED", "1.0.0", "ntm-x-pilot", 7, "CORR1", "Monitoring",
            new Dictionary<string, string>
            {
                ["reason"] = "dns 203.0.113.10 and 2001:db8:85a3::8a2e:370:7334 via srv01.corp.example.invalid for S-1-5-21-111-222-333-1001",
                ["probeId"] = "probe-x",
                ["callerSid"] = "S-1-5-21-111-222-333-1001",
                ["interfaceGuid"] = "a1b2c3d4-0000-4000-8000-000000000001",
                ["prefix"] = "203.0.113.0/24",
                ["exceptionType"] = "System.InvalidOperationException",
            },
            0);
        yield return new AuditRecord(
            2, Now, null, AuditSeverity.Error, "HANDLER_FAULT", "1.0.0", null, null, "CORR2", null,
            new Dictionary<string, string> { ["exceptionType"] = "System.IO.IOException", ["result"] = "ProbeTimeout" }, 0);
    }

    private static byte[] Response<TData>(TData data)
        where TData : class =>
        IpcJson.SerializeResponse(new IpcResponse<TData> { Version = IpcProtocol.Version, RequestId = null, Ok = true, Data = data });

    private static void AssertNoLeak(string json)
    {
        // timestamps and the agent version are not addresses
        var text = Timestamp().Replace(json, "T").Replace(AgentVersion.Value, "V", StringComparison.Ordinal);
        Assert.DoesNotMatch(Ipv4(), text);
        Assert.DoesNotMatch(Ipv6(), text);
        Assert.DoesNotMatch(Host(), text);
        Assert.DoesNotMatch(Sid(), text);
        Assert.DoesNotMatch(GuidText(), text);
        Assert.DoesNotMatch(Path(), text);
        Assert.DoesNotMatch(ExceptionType(), text);
        Assert.DoesNotContain("System.", text, StringComparison.Ordinal);
    }

    [GeneratedRegex(@"\d{4}-\d{2}-\d{2}T[\d:.]+(?:Z|[+-]\d{2}:\d{2})", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex Timestamp();

    [GeneratedRegex(@"\b\d{1,3}(?:\.\d{1,3}){3}\b", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex Ipv4();

    [GeneratedRegex(@"(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b|(?:[0-9a-fA-F]{1,4}:)+:[0-9a-fA-F]{1,4}\b", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex Ipv6();

    // three or more labels that start with a letter: a masked IPv4 ("10.20.x.x") and "*.x.example" do not qualify
    [GeneratedRegex(@"\b(?:[A-Za-z][A-Za-z0-9-]*\.){2,}[A-Za-z]{2,}\b", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex Host();

    [GeneratedRegex(@"S-1-5-21-\d+", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex Sid();

    [GeneratedRegex(@"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex GuidText();

    [GeneratedRegex(@"[A-Za-z]:\\|\\\\\\\\|/Users/|/etc/", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex Path();

    // a type name ends in "Exception" ("routeExceptionIds" is a field name, not a leak)
    [GeneratedRegex(@"\w+Exception\b", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex ExceptionType();
}
