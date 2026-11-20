using System.Text;
using System.Text.Json;
using Ntm.Contracts.Dto;

namespace Ntm.Contracts.Tests;

public class RoundTripTests
{
    private static readonly DateTimeOffset T0 = new(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);

    public static TheoryData<IpcOperation> Operations =>
        new(Enum.GetValues<IpcOperation>().Where(o => o != IpcOperation.Unknown));

    private static IpcRequest RequestFor(IpcOperation operation) => operation switch
    {
        IpcOperation.RunApprovedDiagnostics => Request(operation) with { ProbeIds = ["dns-primary", "tcp-service-x"] },
        IpcOperation.GetRecentEvents => Request(operation) with { Cursor = 42, PageSize = 50 },
        _ => Request(operation),
    };

    private static IpcRequest Request(IpcOperation operation) =>
        new() { Version = IpcProtocol.Version, RequestId = "demo-001", Operation = operation };

    private static IpcResponse<TData> Success<TData>(TData data)
        where TData : class =>
        new() { Version = IpcProtocol.Version, RequestId = "demo-001", Ok = true, Data = data };

    // equality on records does not cover lists: compare the re-serialized bytes
    private static void AssertRoundTrips<TData>(IpcResponse<TData> response)
        where TData : class
    {
        var first = IpcJson.SerializeResponse(response);
        var parsed = IpcJson.DeserializeResponse<TData>(first);
        var second = IpcJson.SerializeResponse(parsed);

        Assert.Equal(response.Ok, parsed.Ok);
        Assert.Equal(response.RequestId, parsed.RequestId);
        Assert.Equal(response.Ok, parsed.Data is not null);
        Assert.Equal(first, second);
    }

    private static StatusDto FullStatus() => new()
    {
        ServiceState = ServiceState.Healthy,
        VpnState = VpnState.Connected,
        Mode = OperatingMode.ApprovedRoutes,
        PolicyRevision = 7,
        Code = NtmStatusCode.EnforcementSuspected,
        VpnConfidence = Confidence.High,
        Anomalies = [NtmStatusCode.RouteConflict, NtmStatusCode.DnsFailure],
        CorporateNetwork = NetworkIdentityState.Confirmed,
        ServiceXHealth = HealthState.Reachable,
        ServiceYHealth = HealthState.Unreachable,
        EdgePolicy = EdgePolicyState.Configured,
        Proxy = ProxyState.Reachable,
        Policy = new PolicySummaryDto
        {
            PolicyId = "pol-1",
            IsValid = true,
            KillSwitch = false,
            ValidUntilUtc = T0.AddDays(30),
            ApprovedCapabilities = ["ApprovedRoutes"],
            Probes = [new ApprovedProbeDto { Id = "dns-primary", Kind = ProbeKind.Dns }],
            RouteExceptionIds = ["rx-1"],
        },
        LastDiagnostics = new DiagnosticsRunDto
        {
            RunId = "run-1",
            StartedUtc = T0,
            CompletedUtc = T0.AddSeconds(3),
            Results =
            [
                new ProbeResultDto
                {
                    ProbeId = "https-service-x",
                    Kind = ProbeKind.Https,
                    Outcome = ProbeOutcome.Failed,
                    Context = ProbeContext.User,
                    Code = "TLS_VALIDATION_FAILED",
                    DurationMs = 120,
                },
            ],
        },
        AgentVersion = "1.0.0",
        GeneratedUtc = T0,
    };

    private static SnapshotSummaryDto FullSnapshot() => new()
    {
        CapturedUtc = T0,
        Interfaces =
        [
            new InterfaceSummaryDto
            {
                DisplayName = "Ethernet",
                Kind = InterfaceKind.Ethernet,
                IsUp = true,
                IsVpnCandidate = true,
                HasDefaultRoute = true,
                Ipv4Metric = 25,
                Addresses = ["192.0.2.10"],
                Gateways = ["192.0.2.1"],
                DnsServers = ["192.0.2.53"],
            },
        ],
        Ipv4RouteCount = 12,
        Ipv6RouteCount = 4,
        DiffSinceBaseline = new SnapshotDiffDto
        {
            BaselineUtc = T0.AddHours(-1),
            Entries =
            [
                new DiffEntryDto { Change = DiffChange.Added, Subject = DiffSubject.Route, Attribution = DiffAttribution.ExpectedVpnChange, Summary = "route added" },
                new DiffEntryDto { Change = DiffChange.Changed, Subject = DiffSubject.Interface, Attribution = DiffAttribution.PhysicalChanged, Summary = "wi-fi changed" },
                new DiffEntryDto { Change = DiffChange.Removed, Subject = DiffSubject.Address, Attribution = DiffAttribution.Unattributed, Summary = "address removed" },
            ],
            Truncated = true,
        },
        Truncated = true,
    };

    private static EventDto FullEvent() => new()
    {
        Sequence = 9,
        TimestampUtc = T0,
        EventId = 1001,
        Severity = EventSeverity.Warning,
        Code = "POLICY_ACCEPTED",
        Message = "policy accepted",
        CorrelationId = "corr-1",
    };

    [Fact]
    public void SerializeRequest_SpecExample_IsByteExact()
    {
        var request = Request(IpcOperation.GetStatus);

        var bytes = IpcJson.SerializeRequest(request);

        Assert.Equal("""{"version":1,"requestId":"demo-001","operation":"GetStatus"}""", Encoding.UTF8.GetString(bytes));
    }

    [Fact]
    public void DeserializeResponse_SpecExample_YieldsStatusDto()
    {
        const string spec = """
            {
              "version":1,
              "requestId":"demo-001",
              "ok":true,
              "data":{
                "serviceState":"Monitoring",
                "vpnState":"Unknown",
                "mode":"DiagnosticsOnly",
                "policyRevision":1,
                "code":"NO_APPROVAL"
              }
            }
            """;

        var response = IpcJson.DeserializeResponse<StatusDto>(Encoding.UTF8.GetBytes(spec));

        Assert.Equal(1, response.Version);
        Assert.Equal("demo-001", response.RequestId);
        Assert.True(response.Ok);
        Assert.Null(response.Error);
        var data = Assert.IsType<StatusDto>(response.Data);
        Assert.Equal(ServiceState.Monitoring, data.ServiceState);
        Assert.Equal(VpnState.Unknown, data.VpnState);
        Assert.Equal(OperatingMode.DiagnosticsOnly, data.Mode);
        Assert.Equal(1, data.PolicyRevision);
        Assert.Equal(NtmStatusCode.NoApproval, data.Code);
    }

    [Fact]
    public void SerializeResponse_ErrorWithoutRequestId_OmitsNullMembers()
    {
        var response = new IpcResponse<NoData>
        {
            Version = IpcProtocol.Version,
            Ok = false,
            Error = new IpcError { Code = IpcErrorCode.RateLimited, RetryAfterMs = 30000 },
        };

        var bytes = IpcJson.SerializeResponse(response);

        Assert.Equal(
            """{"version":1,"ok":false,"error":{"code":"RATE_LIMITED","retryAfterMs":30000}}""",
            Encoding.UTF8.GetString(bytes));
    }

    [Theory]
    [MemberData(nameof(Operations))]
    public void EveryOperation_RequestRoundTrips(IpcOperation operation)
    {
        var request = RequestFor(operation);

        var first = IpcJson.SerializeRequest(request);
        var parsed = IpcJson.DeserializeRequest(first);
        var second = IpcJson.SerializeRequest(parsed);

        Assert.Equal(operation, parsed.Operation);
        Assert.Equal(request.RequestId, parsed.RequestId);
        Assert.Equal(request.ProbeIds, parsed.ProbeIds);
        Assert.Equal(request.Cursor, parsed.Cursor);
        Assert.Equal(request.PageSize, parsed.PageSize);
        Assert.Equal(first, second);
    }

    [Fact]
    public void ErrorResponse_RoundTrips() =>
        AssertRoundTrips(new IpcResponse<NoData>
        {
            Version = IpcProtocol.Version,
            RequestId = "demo-001",
            Ok = false,
            Error = new IpcError { Code = IpcErrorCode.Busy, RetryAfterMs = 1500 },
        });

    [Fact]
    public void StatusResponse_RoundTrips() => AssertRoundTrips(Success(FullStatus()));

    // policy Missing/Invalid: no revision exists, and GetStatus must still work
    private static StatusDto NoPolicyStatus() => FullStatus() with
    {
        PolicyRevision = null,
        Policy = null,
        Code = NtmStatusCode.PolicyInvalid,
    };

    [Fact]
    public void StatusResponse_NullPolicyRevision_RoundTripsAndIsWrittenExplicitly()
    {
        var response = Success(NoPolicyStatus());

        AssertRoundTrips(response);

        Assert.Contains("\"policyRevision\":null", Encoding.UTF8.GetString(IpcJson.SerializeResponse(response)), StringComparison.Ordinal);
        Assert.Null(IpcJson.DeserializeResponse<StatusDto>(IpcJson.SerializeResponse(response)).Data!.PolicyRevision);
    }

    [Fact]
    public void DiagnosticReportResponse_NullPolicyRevision_RoundTrips() =>
        AssertRoundTrips(Success(new DiagnosticReportDto { GeneratedUtc = T0, Status = NoPolicyStatus() }));

    [Fact]
    public void DeserializeResponse_StatusWithoutPolicyRevisionMember_Throws() =>
        Assert.Throws<JsonException>(() => IpcJson.DeserializeResponse<StatusDto>(Encoding.UTF8.GetBytes(
            """{"version":1,"ok":true,"data":{"serviceState":"Monitoring","vpnState":"Unknown","mode":"DiagnosticsOnly","code":"POLICY_INVALID"}}""")));

    [Fact]
    public void SnapshotSummaryResponse_RoundTrips() => AssertRoundTrips(Success(FullSnapshot()));

    [Fact]
    public void SerializeResponse_DiffEntry_WritesTheAttributionAsItsName()
    {
        var json = Encoding.UTF8.GetString(IpcJson.SerializeResponse(Success(FullSnapshot())));

        Assert.Contains("\"attribution\":\"ExpectedVpnChange\"", json, StringComparison.Ordinal);
    }

    [Fact]
    public void DeserializeResponse_DiffEntryWithoutAttribution_Throws() =>
        Assert.Throws<JsonException>(() => IpcJson.DeserializeResponse<SnapshotSummaryDto>(Encoding.UTF8.GetBytes(
            """{"version":1,"ok":true,"data":{"capturedUtc":"2026-06-01T12:00:00+00:00","ipv4RouteCount":0,"ipv6RouteCount":0,"diffSinceBaseline":{"baselineUtc":"2026-06-01T11:00:00+00:00","entries":[{"change":"Added","subject":"Route","summary":"s"}]}}}""")));

    [Fact]
    public void DiagnosticsRunAcceptedResponse_RoundTrips() =>
        AssertRoundTrips(Success(new DiagnosticsRunAcceptedDto
        {
            RunId = "run-1",
            JoinedRunningRun = true,
            ProbeIds = ["dns-primary", "tcp-service-x"],
        }));

    [Fact]
    public void EventsPageResponse_RoundTrips() =>
        AssertRoundTrips(Success(new EventsPageDto { Items = [FullEvent()], NextCursor = 9 }));

    [Fact]
    public void DiagnosticReportResponse_RoundTrips() =>
        AssertRoundTrips(Success(new DiagnosticReportDto
        {
            GeneratedUtc = T0,
            Status = FullStatus(),
            Snapshot = FullSnapshot(),
            RecentEvents = [FullEvent()],
            Truncated = true,
        }));

    [Fact]
    public void ReloadPolicyResponse_RoundTrips() =>
        AssertRoundTrips(Success(new ReloadPolicyResultDto
        {
            Accepted = false,
            Code = NtmStatusCode.PolicyInvalid,
            PolicyRevision = 3,
        }));

    [Fact]
    public void SerializeReport_Report_IsIndentedUtf8WithoutBom()
    {
        var report = new DiagnosticReportDto { GeneratedUtc = T0, Status = FullStatus() };

        var bytes = IpcJson.SerializeReport(report);

        Assert.Equal((byte)'{', bytes[0]);
        var text = Encoding.UTF8.GetString(bytes);
        Assert.Contains("\n  \"generatedUtc\": \"2026-06-01T12:00:00+00:00\"", text, StringComparison.Ordinal);
        using var document = JsonDocument.Parse(bytes);
        Assert.Equal("Healthy", document.RootElement.GetProperty("status").GetProperty("serviceState").GetString());
    }
}
