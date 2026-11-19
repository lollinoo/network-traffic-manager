namespace Ntm.Contracts.Tests;

public class RequestValidatorTests
{
    public static TheoryData<IpcOperation> NonDiagnosticsOperations => new()
    {
        IpcOperation.GetStatus,
        IpcOperation.GetSnapshotSummary,
        IpcOperation.GetRecentEvents,
        IpcOperation.ExportDiagnosticReport,
        IpcOperation.ReloadPolicy,
    };

    public static TheoryData<IpcOperation> NonEventsOperations => new()
    {
        IpcOperation.GetStatus,
        IpcOperation.GetSnapshotSummary,
        IpcOperation.RunApprovedDiagnostics,
        IpcOperation.ExportDiagnosticReport,
        IpcOperation.ReloadPolicy,
    };

    public static TheoryData<IpcOperation> NoParameterOperations => new()
    {
        IpcOperation.GetStatus,
        IpcOperation.GetSnapshotSummary,
        IpcOperation.RunApprovedDiagnostics,
        IpcOperation.GetRecentEvents,
        IpcOperation.ExportDiagnosticReport,
        IpcOperation.ReloadPolicy,
    };

    [Theory]
    [InlineData(0)]
    [InlineData(2)]
    [InlineData(-1)]
    public void Validate_UnsupportedVersion_ReturnsUnsupportedVersion(int version)
    {
        Assert.Equal(IpcErrorCode.UnsupportedVersion, IpcRequestValidator.Validate(Request(version: version)));
    }

    [Fact]
    public void Validate_VersionAndRequestIdBothInvalid_VersionWins()
    {
        Assert.Equal(IpcErrorCode.UnsupportedVersion, IpcRequestValidator.Validate(Request(version: 2, requestId: "")));
    }

    [Theory]
    [InlineData("")]
    [InlineData("a b")]
    [InlineData(" ")]
    [InlineData("caff\u00e8")]
    [InlineData("req-\u0661")]
    [InlineData("req-1\n")]
    [InlineData("req_1")]
    [InlineData("req.1")]
    public void Validate_InvalidRequestId_ReturnsBadRequest(string requestId)
    {
        Assert.Equal(IpcErrorCode.BadRequest, IpcRequestValidator.Validate(Request(requestId: requestId)));
    }

    [Fact]
    public void Validate_RequestId65Chars_ReturnsBadRequest()
    {
        Assert.Equal(IpcErrorCode.BadRequest, IpcRequestValidator.Validate(Request(requestId: new string('a', 65))));
    }

    [Fact]
    public void Validate_RequestId64Chars_IsValid()
    {
        Assert.Null(IpcRequestValidator.Validate(Request(requestId: new string('a', 64))));
    }

    [Fact]
    public void Validate_RequestIdAndOperationBothInvalid_RequestIdWins()
    {
        Assert.Equal(IpcErrorCode.BadRequest, IpcRequestValidator.Validate(Request(requestId: "a b", operation: IpcOperation.Unknown)));
    }

    [Fact]
    public void Validate_UnknownOperation_ReturnsUnknownOperation()
    {
        Assert.Equal(IpcErrorCode.UnknownOperation, IpcRequestValidator.Validate(Request(operation: IpcOperation.Unknown)));
    }

    [Fact]
    public void Validate_UndefinedOperationValue_ReturnsUnknownOperation()
    {
        Assert.Equal(IpcErrorCode.UnknownOperation, IpcRequestValidator.Validate(Request(operation: (IpcOperation)99)));
    }

    [Fact]
    public void Validate_UnknownOperationWithParameters_OperationWins()
    {
        Assert.Equal(
            IpcErrorCode.UnknownOperation,
            IpcRequestValidator.Validate(Request(operation: IpcOperation.Unknown, probeIds: ["a"], cursor: 0, pageSize: 0)));
    }

    [Theory]
    [MemberData(nameof(NonDiagnosticsOperations))]
    public void Validate_ProbeIdsOnWrongOperation_ReturnsBadRequest(IpcOperation operation)
    {
        Assert.Equal(IpcErrorCode.BadRequest, IpcRequestValidator.Validate(Request(operation: operation, probeIds: ["dns-1"])));
    }

    [Theory]
    [MemberData(nameof(NonDiagnosticsOperations))]
    public void Validate_EmptyProbeIdsOnWrongOperation_ReturnsBadRequest(IpcOperation operation)
    {
        Assert.Equal(IpcErrorCode.BadRequest, IpcRequestValidator.Validate(Request(operation: operation, probeIds: [])));
    }

    [Theory]
    [InlineData("10.0.0.1")]
    [InlineData("::1")]
    [InlineData("https://x")]
    [InlineData(@"C:\x")]
    [InlineData(@"..\x")]
    [InlineData("host.corp")]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("1abc")]
    [InlineData("-abc")]
    [InlineData("_abc")]
    [InlineData("a b")]
    [InlineData("probe\n")]
    [InlineData("pr\u00f2be")]
    public void Validate_ProbeIdNotAnIdentifier_ReturnsBadRequest(string probeId)
    {
        Assert.Equal(IpcErrorCode.BadRequest, IpcRequestValidator.Validate(Request(probeIds: [probeId])));
    }

    [Fact]
    public void Validate_ProbeIdsContainNull_ReturnsBadRequest()
    {
        Assert.Equal(IpcErrorCode.BadRequest, IpcRequestValidator.Validate(Request(probeIds: ["dns-1", null!])));
    }

    [Fact]
    public void Validate_ProbeIdsEmptyList_ReturnsBadRequest()
    {
        Assert.Equal(IpcErrorCode.BadRequest, IpcRequestValidator.Validate(Request(probeIds: [])));
    }

    [Fact]
    public void Validate_ProbeIds17Items_ReturnsBadRequest()
    {
        var probeIds = Enumerable.Range(1, 17).Select(i => $"probe{i}").ToArray();

        Assert.Equal(IpcErrorCode.BadRequest, IpcRequestValidator.Validate(Request(probeIds: probeIds)));
    }

    [Fact]
    public void Validate_ProbeIds16Items_IsValid()
    {
        var probeIds = Enumerable.Range(1, 16).Select(i => $"probe{i}").ToArray();

        Assert.Null(IpcRequestValidator.Validate(Request(probeIds: probeIds)));
    }

    [Fact]
    public void Validate_ProbeIdsDuplicates_ReturnsBadRequest()
    {
        Assert.Equal(IpcErrorCode.BadRequest, IpcRequestValidator.Validate(Request(probeIds: ["dns-1", "tcp-1", "dns-1"])));
    }

    [Fact]
    public void Validate_ProbeIdsDifferingOnlyByCase_AreDistinct()
    {
        Assert.Null(IpcRequestValidator.Validate(Request(probeIds: ["dns-1", "DNS-1"])));
    }

    [Fact]
    public void Validate_ProbeId65Chars_ReturnsBadRequest()
    {
        Assert.Equal(IpcErrorCode.BadRequest, IpcRequestValidator.Validate(Request(probeIds: [new string('a', 65)])));
    }

    [Fact]
    public void Validate_ProbeId64Chars_IsValid()
    {
        Assert.Null(IpcRequestValidator.Validate(Request(probeIds: [new string('a', 64)])));
    }

    [Theory]
    [MemberData(nameof(NonEventsOperations))]
    public void Validate_CursorOnWrongOperation_ReturnsBadRequest(IpcOperation operation)
    {
        Assert.Equal(IpcErrorCode.BadRequest, IpcRequestValidator.Validate(Request(operation: operation, cursor: 1)));
    }

    [Theory]
    [MemberData(nameof(NonEventsOperations))]
    public void Validate_PageSizeOnWrongOperation_ReturnsBadRequest(IpcOperation operation)
    {
        Assert.Equal(IpcErrorCode.BadRequest, IpcRequestValidator.Validate(Request(operation: operation, pageSize: 10)));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(101)]
    [InlineData(int.MinValue)]
    [InlineData(int.MaxValue)]
    public void Validate_PageSizeOutOfRange_ReturnsBadRequest(int pageSize)
    {
        Assert.Equal(IpcErrorCode.BadRequest, IpcRequestValidator.Validate(Request(operation: IpcOperation.GetRecentEvents, pageSize: pageSize)));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(50)]
    [InlineData(100)]
    public void Validate_PageSizeInRange_IsValid(int pageSize)
    {
        Assert.Null(IpcRequestValidator.Validate(Request(operation: IpcOperation.GetRecentEvents, pageSize: pageSize)));
    }

    [Theory]
    [InlineData(0L)]
    [InlineData(-1L)]
    [InlineData(long.MinValue)]
    public void Validate_CursorNonPositive_ReturnsBadRequest(long cursor)
    {
        Assert.Equal(IpcErrorCode.BadRequest, IpcRequestValidator.Validate(Request(operation: IpcOperation.GetRecentEvents, cursor: cursor)));
    }

    [Theory]
    [InlineData(1L)]
    [InlineData(long.MaxValue)]
    public void Validate_CursorPositive_IsValid(long cursor)
    {
        Assert.Null(IpcRequestValidator.Validate(Request(operation: IpcOperation.GetRecentEvents, cursor: cursor)));
    }

    [Fact]
    public void Validate_ProbeIdsOnGetRecentEvents_ReturnsBadRequest()
    {
        Assert.Equal(
            IpcErrorCode.BadRequest,
            IpcRequestValidator.Validate(Request(operation: IpcOperation.GetRecentEvents, probeIds: ["dns-1"], cursor: 1, pageSize: 10)));
    }

    [Fact]
    public void Validate_PagingOnRunApprovedDiagnostics_ReturnsBadRequest()
    {
        Assert.Equal(
            IpcErrorCode.BadRequest,
            IpcRequestValidator.Validate(Request(operation: IpcOperation.RunApprovedDiagnostics, probeIds: ["dns-1"], cursor: 1, pageSize: 10)));
    }

    [Theory]
    [MemberData(nameof(NoParameterOperations))]
    public void Validate_OperationWithoutParameters_IsValid(IpcOperation operation)
    {
        Assert.Null(IpcRequestValidator.Validate(Request(operation: operation)));
    }

    [Fact]
    public void Validate_RunApprovedDiagnosticsWithProbeIds_IsValid()
    {
        Assert.Null(IpcRequestValidator.Validate(Request(operation: IpcOperation.RunApprovedDiagnostics, probeIds: ["dns-1", "tcp_2", "A"])));
    }

    [Fact]
    public void Validate_GetRecentEventsWithCursorAndPageSize_IsValid()
    {
        Assert.Null(IpcRequestValidator.Validate(Request(operation: IpcOperation.GetRecentEvents, cursor: 7, pageSize: 25)));
    }

    [Fact]
    public void Validate_SpecExampleRequest_IsValid()
    {
        Assert.Null(IpcRequestValidator.Validate(Request(requestId: "demo-001", operation: IpcOperation.GetStatus)));
    }

    [Theory]
    [InlineData("a")]
    [InlineData("Demo-001")]
    [InlineData("-")]
    [InlineData("0")]
    public void IsValidRequestId_ValidValue_ReturnsTrue(string value)
    {
        Assert.True(IpcRequestValidator.IsValidRequestId(value));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("a b")]
    [InlineData("abc\n")]
    public void IsValidRequestId_InvalidValue_ReturnsFalse(string? value)
    {
        Assert.False(IpcRequestValidator.IsValidRequestId(value));
    }

    [Theory]
    [InlineData("a")]
    [InlineData("dns-1")]
    [InlineData("Tcp_Probe-2")]
    public void IsValidProbeId_ValidValue_ReturnsTrue(string value)
    {
        Assert.True(IpcRequestValidator.IsValidProbeId(value));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("1a")]
    [InlineData("host.corp")]
    [InlineData("abc\n")]
    public void IsValidProbeId_InvalidValue_ReturnsFalse(string? value)
    {
        Assert.False(IpcRequestValidator.IsValidProbeId(value));
    }

    private static IpcRequest Request(
        int version = IpcProtocol.Version,
        string requestId = "req-1",
        IpcOperation operation = IpcOperation.RunApprovedDiagnostics,
        IReadOnlyList<string>? probeIds = null,
        long? cursor = null,
        int? pageSize = null) =>
        new()
        {
            Version = version,
            RequestId = requestId,
            Operation = operation,
            ProbeIds = probeIds,
            Cursor = cursor,
            PageSize = pageSize,
        };
}
