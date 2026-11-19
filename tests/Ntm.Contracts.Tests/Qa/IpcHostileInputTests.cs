using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using System.Text.Json;

namespace Ntm.Contracts.Tests.Qa;

// Hostile-input hardening for IpcFrameCodec, IpcJson and IpcRequestValidator (SPEC 10.2 / 10.3, T14).
// "Screen" runs the server pipeline: strict deserialize, then the authoritative validator.
public class IpcHostileInputTests
{
    private const int Max = IpcProtocol.MaxRequestBytes;
    private const string Rejected = "REJECTED_BY_JSON";
    private const string Accepted = "ACCEPTED";

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static byte[] Utf8(string json) => Encoding.UTF8.GetBytes(json);

    private static byte[] Header(int length)
    {
        var header = new byte[IpcFrameCodec.HeaderSize];
        BinaryPrimitives.WriteInt32LittleEndian(header, length);
        return header;
    }

    private static string Screen(byte[] utf8)
    {
        IpcRequest request;
        try
        {
            request = IpcJson.DeserializeRequest(utf8);
        }
        catch (JsonException)
        {
            return Rejected;
        }

        var code = IpcRequestValidator.Validate(request);
        return code is null ? Accepted : code.Value.ToString();
    }

    private static string Screen(string json) => Screen(Utf8(json));

    private static string Req(string operation = "GetStatus", string requestId = "demo-001", string version = "1", string extra = "") =>
        $$"""{"version":{{version}},"requestId":"{{requestId}}","operation":"{{operation}}"{{extra}}}""";

    private static string Diag(string probeIdsJson) =>
        $$"""{"version":1,"requestId":"demo-001","operation":"RunApprovedDiagnostics","probeIds":{{probeIdsJson}}}""";

    private static async Task<IpcFrameError> ReadFailureAsync(Stream stream, int max = Max)
    {
        var ex = await Assert.ThrowsAsync<IpcFrameException>(
            async () => await IpcFrameCodec.ReadFrameAsync(stream, max, Ct));
        return ex.Error;
    }

    // ---------------------------------------------------------------- frame codec

    [Fact]
    public async Task Read_ExactlyMaxPlusOneDeclared_TooLargeBeforeBodyIsConsumed()
    {
        using var stream = new MemoryStream([.. Header(Max + 1), .. new byte[Max + 1]]);

        Assert.Equal(IpcFrameError.TooLarge, await ReadFailureAsync(stream));
        Assert.Equal(IpcFrameCodec.HeaderSize, stream.Position);
    }

    [Fact]
    public async Task Read_BigEndianLengthPrefix_IsNotMisreadAsSmallFrame()
    {
        // 00 00 00 04 is 4 big-endian but 0x04000000 little-endian: must be rejected, not read as a 4-byte frame
        using var stream = new MemoryStream([0, 0, 0, 4, 1, 2, 3, 4]);

        Assert.Equal(IpcFrameError.TooLarge, await ReadFailureAsync(stream));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(0x7FFFFFFF)]
    public async Task Read_LengthOneAboveCustomMax_TooLarge(int length)
    {
        using var stream = new MemoryStream([.. Header(length), 1, 2]);

        Assert.Equal(IpcFrameError.TooLarge, await ReadFailureAsync(stream, max: length - 1));
    }

    [Fact]
    public async Task Read_HeaderDeclaresMaxButBodyIsOneByteShort_Truncated()
    {
        using var stream = new MemoryStream([.. Header(Max), .. new byte[Max - 1]]);

        Assert.Equal(IpcFrameError.Truncated, await ReadFailureAsync(stream));
    }

    [Fact]
    public async Task Read_SecondFrameTruncatedAfterValidFirst_FirstReturnedThenTruncated()
    {
        byte[] first = [9, 8, 7];
        using var stream = new MemoryStream([.. Header(3), .. first, .. Header(10), 1, 2]);

        Assert.Equal(first, await IpcFrameCodec.ReadFrameAsync(stream, Max, Ct));
        Assert.Equal(IpcFrameError.Truncated, await ReadFailureAsync(stream));
    }

    [Fact]
    public async Task Read_SecondFrameHeaderTruncatedAfterValidFirst_Truncated()
    {
        using var stream = new MemoryStream([.. Header(1), 0x41, 0x05, 0x00]);

        Assert.NotNull(await IpcFrameCodec.ReadFrameAsync(stream, Max, Ct));
        Assert.Equal(IpcFrameError.Truncated, await ReadFailureAsync(stream));
    }

    [Fact]
    public async Task Read_TrailingBytesBeyondDeclaredLength_AreNotConsumed()
    {
        using var stream = new MemoryStream([.. Header(2), 1, 2, 0xAA, 0xBB, 0xCC]);

        var frame = await IpcFrameCodec.ReadFrameAsync(stream, Max, Ct);

        Assert.Equal(new byte[] { 1, 2 }, frame);
        Assert.Equal(IpcFrameCodec.HeaderSize + 2, stream.Position);
    }

    [Fact]
    public async Task Read_OneByteAtATime_ReassemblesFrame()
    {
        var payload = Utf8(Req());
        using var stream = new TricklingStream([.. Header(payload.Length), .. payload], chunk: 1);

        var read = await IpcFrameCodec.ReadFrameAsync(stream, Max, Ct);

        Assert.Equal(payload, read);
        Assert.True(stream.ReadCalls > payload.Length);
    }

    [Theory]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(5)]
    public async Task Read_ChunkBoundaryInsideHeader_ReassemblesFrame(int chunk)
    {
        byte[] payload = [10, 20, 30, 40, 50, 60, 70];
        using var stream = new TricklingStream([.. Header(payload.Length), .. payload], chunk);

        Assert.Equal(payload, await IpcFrameCodec.ReadFrameAsync(stream, Max, Ct));
    }

    [Fact]
    public async Task Read_TricklingStreamThatEndsMidBody_Truncated()
    {
        using var stream = new TricklingStream([.. Header(100), .. new byte[40]], chunk: 7);

        Assert.Equal(IpcFrameError.Truncated, await ReadFailureAsync(stream));
    }

    [Fact]
    public async Task Read_TricklingStreamThatEndsMidHeader_Truncated()
    {
        using var stream = new TricklingStream([0x10, 0x00], chunk: 1);

        Assert.Equal(IpcFrameError.Truncated, await ReadFailureAsync(stream));
    }

    [Fact]
    public async Task Read_PreCancelledToken_ThrowsOperationCanceled()
    {
        using var stream = new MemoryStream([.. Header(1), 1]);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            async () => await IpcFrameCodec.ReadFrameAsync(stream, Max, cts.Token));
    }

    [Fact]
    public async Task Read_StreamFaultsMidBody_IoExceptionPropagatesAndIsNotMaskedAsEof()
    {
        using var stream = new FaultingStream([.. Header(10), 1, 2, 3]);

        await Assert.ThrowsAsync<IOException>(
            async () => await IpcFrameCodec.ReadFrameAsync(stream, Max, Ct));
    }

    [Fact]
    public async Task Read_ZeroLengthFrameFollowedByValidFrame_ZeroLengthStillRejected()
    {
        using var stream = new MemoryStream([.. Header(0), .. Header(1), 0x41]);

        Assert.Equal(IpcFrameError.InvalidLength, await ReadFailureAsync(stream));
    }

    [Fact]
    public async Task Read_HostileFrameErrors_DoNotEchoPayloadInMessage()
    {
        var secret = Utf8("SECRET-MARKER-12345");
        using var stream = new MemoryStream([.. Header(Max + 1), .. secret]);

        var ex = await Assert.ThrowsAsync<IpcFrameException>(
            async () => await IpcFrameCodec.ReadFrameAsync(stream, Max, Ct));

        Assert.DoesNotContain("SECRET", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Write_ExactlyMaxResponse_SucceedsAndOnePastFails()
    {
        using var ok = new MemoryStream();
        await IpcFrameCodec.WriteFrameAsync(ok, new byte[IpcProtocol.MaxResponseBytes], IpcProtocol.MaxResponseBytes, Ct);
        Assert.Equal(IpcFrameCodec.HeaderSize + IpcProtocol.MaxResponseBytes, ok.Length);

        using var bad = new MemoryStream();
        var ex = await Assert.ThrowsAsync<IpcFrameException>(
            async () => await IpcFrameCodec.WriteFrameAsync(bad, new byte[IpcProtocol.MaxResponseBytes + 1], IpcProtocol.MaxResponseBytes, Ct));
        Assert.Equal(IpcFrameError.TooLarge, ex.Error);
        Assert.Equal(0, bad.Length);
    }

    [Fact]
    public async Task Write_RequestSizedPayload_HeaderEncodes65536AsLittleEndian()
    {
        using var stream = new MemoryStream();

        await IpcFrameCodec.WriteFrameAsync(stream, new byte[Max], Max, Ct);

        Assert.Equal(new byte[] { 0x00, 0x00, 0x01, 0x00 }, stream.ToArray()[..4]);
    }

    // ---------------------------------------------------------------- JSON encoding / structure

    [Theory]
    [InlineData(new byte[] { 0xC0, 0xAF })] // overlong '/'
    [InlineData(new byte[] { 0xED, 0xA0, 0x80 })] // UTF-8 encoded lone surrogate
    [InlineData(new byte[] { 0xF8, 0x88, 0x80, 0x80, 0x80 })] // 5-byte form
    [InlineData(new byte[] { 0xE2, 0x82 })] // truncated 3-byte sequence
    [InlineData(new byte[] { 0x80 })] // lone continuation byte
    public void Screen_MalformedUtf8InRequestId_NeverAccepted(byte[] bad)
    {
        byte[] json = [.. Utf8("{\"version\":1,\"requestId\":\"a"), .. bad, .. Utf8("\",\"operation\":\"GetStatus\"}")];

        Assert.NotEqual(Accepted, Screen(json));
    }

    [Fact]
    public void DeserializeRequest_MalformedUtf8InOperation_ThrowsJsonException()
    {
        byte[] json = [.. Utf8("{\"version\":1,\"requestId\":\"demo-001\",\"operation\":\"Get"), 0xFF, .. Utf8("Status\"}")];

        Assert.Throws<JsonException>(() => IpcJson.DeserializeRequest(json));
    }

    [Fact]
    public void DeserializeRequest_MalformedUtf8InPropertyName_ThrowsJsonException()
    {
        byte[] json = [.. Utf8("{\"vers"), 0xFF, .. Utf8("ion\":1,\"requestId\":\"demo-001\",\"operation\":\"GetStatus\"}")];

        Assert.Throws<JsonException>(() => IpcJson.DeserializeRequest(json));
    }

    [Theory]
    [InlineData("\\ud800")] // lone high surrogate escape
    [InlineData("\\udc00")] // lone low surrogate escape
    public void Screen_LoneSurrogateEscapeInRequestId_NeverAccepted(string escape)
    {
        Assert.NotEqual(Accepted, Screen(Req(requestId: "a" + escape)));
    }

    [Fact]
    public void DeserializeRequest_LoneSurrogateEscapeInOperation_ThrowsJsonException()
    {
        Assert.Throws<JsonException>(() => IpcJson.DeserializeRequest(Utf8(Req(operation: "Get\\ud800Status"))));
    }

    [Fact]
    public void DeserializeRequest_BomOnly_Throws() =>
        Assert.Throws<JsonException>(() => IpcJson.DeserializeRequest(Encoding.UTF8.GetPreamble()));

    [Fact]
    public void DeserializeRequest_Utf16Bom_Throws() =>
        Assert.Throws<JsonException>(() => IpcJson.DeserializeRequest([0xFF, 0xFE, .. Encoding.Unicode.GetBytes(Req())]));

    [Fact]
    public void DeserializeRequest_Utf16EncodedPayloadWithoutBom_Throws() =>
        Assert.Throws<JsonException>(() => IpcJson.DeserializeRequest(Encoding.Unicode.GetBytes(Req())));

    [Fact]
    public void Screen_BomInsideStringValue_RequestIdRejectedByValidator()
    {
        Assert.Equal("BadRequest", Screen(Req(requestId: "\\ufeffabc")));
    }

    [Fact]
    public void DeserializeRequest_EmptySpan_Throws() =>
        Assert.Throws<JsonException>(() => IpcJson.DeserializeRequest(ReadOnlySpan<byte>.Empty));

    [Theory]
    [InlineData("   ")]
    [InlineData("\n\n")]
    [InlineData("\0")]
    public void DeserializeRequest_WhitespaceOrNulOnly_Throws(string json) =>
        Assert.Throws<JsonException>(() => IpcJson.DeserializeRequest(Utf8(json)));

    [Fact]
    public void DeserializeRequest_NulByteAfterObject_Throws() =>
        Assert.Throws<JsonException>(() => IpcJson.DeserializeRequest([.. Utf8(Req()), 0x00]));

    [Fact]
    public void DeserializeRequest_RawControlCharacterInString_Throws() =>
        Assert.Throws<JsonException>(() => IpcJson.DeserializeRequest(Utf8("{\"version\":1,\"requestId\":\"a\nb\",\"operation\":\"GetStatus\"}")));

    [Fact]
    public void Screen_EscapedControlCharactersInRequestId_AllRejected()
    {
        for (var c = 0; c < 0x20; c++)
        {
            var id = "a\\u" + c.ToString("x4", CultureInfo.InvariantCulture) + "b";
            Assert.NotEqual(Accepted, Screen(Req(requestId: id)));
        }
    }

    [Theory]
    [InlineData("a\\u007fb")]
    [InlineData("a\\u0085b")]
    [InlineData("a\\u2028b")]
    [InlineData("a\\u00a0b")]
    [InlineData("a\\u200bb")]
    [InlineData("a\\u202eb")]
    [InlineData("\\uff21bc")] // fullwidth A
    [InlineData("\\u212Aabc")] // Kelvin sign
    [InlineData("a\\r\\n")]
    [InlineData("a\\n")]
    [InlineData("a\\u0000")]
    public void Screen_RequestIdWithUnicodeOrControlCharacters_BadRequest(string requestId)
    {
        Assert.Equal("BadRequest", Screen(Req(requestId: requestId)));
    }

    [Fact]
    public void Screen_HugeRequestId_BadRequest()
    {
        Assert.Equal("BadRequest", Screen(Req(requestId: new string('a', 50_000))));
    }

    [Fact]
    public void Screen_HugeUnknownString_RejectedByJson()
    {
        Assert.Equal(Rejected, Screen(Req(extra: ",\"x\":\"" + new string('a', 60_000) + "\"")));
    }

    [Fact]
    public void Screen_ValidRequestPaddedWithWhitespaceToLimit_Accepted()
    {
        var json = new string(' ', Max - Req().Length) + Req();

        Assert.Equal(Max, Utf8(json).Length);
        Assert.Equal(Accepted, Screen(json));
    }

    // ---------------------------------------------------------------- duplicates / unknown fields / $type

    [Fact]
    public void Screen_DuplicateKeyViaUnicodeEscape_RejectedByJson()
    {
        Assert.Equal(Rejected, Screen("""{"version":1,"\u0076ersion":2,"requestId":"demo-001","operation":"GetStatus"}"""));
    }

    [Fact]
    public void Screen_DuplicateOperationKey_RejectedByJson()
    {
        Assert.Equal(Rejected, Screen("""{"version":1,"requestId":"demo-001","operation":"GetStatus","operation":"ReloadPolicy"}"""));
    }

    [Fact]
    public void Screen_DuplicateOptionalKey_RejectedByJson()
    {
        Assert.Equal(Rejected, Screen("""{"version":1,"requestId":"demo-001","operation":"GetRecentEvents","cursor":1,"cursor":2}"""));
    }

    [Fact]
    public void Screen_DuplicateUnknownKey_RejectedByJson()
    {
        Assert.Equal(Rejected, Screen("""{"version":1,"requestId":"demo-001","operation":"GetStatus","zz":1,"zz":2}"""));
    }

    [Fact]
    public void Screen_EscapedPropertyNameEqualToKnownName_IsTreatedAsThatName()
    {
        Assert.Equal(Accepted, Screen("""{"\u0076ersion":1,"requestId":"demo-001","operation":"GetStatus"}"""));
    }

    [Theory]
    [InlineData("$type", "\"Ntm.Contracts.IpcRequest, Ntm.Contracts\"")]
    [InlineData("$id", "\"1\"")]
    [InlineData("$ref", "\"#/\"")]
    [InlineData("$values", "[]")]
    [InlineData("__proto__", "{}")]
    [InlineData("constructor", "{}")]
    [InlineData("", "1")]
    public void Screen_MetadataOrPrototypeStyleMember_RejectedByJson(string name, string value)
    {
        Assert.Equal(Rejected, Screen(Req(extra: $",\"{name}\":{value}")));
    }

    [Fact]
    public void Screen_TypeMetadataAsFirstProperty_RejectedByJson()
    {
        Assert.Equal(Rejected, Screen("""{"$type":"IpcRequest","version":1,"requestId":"demo-001","operation":"GetStatus"}"""));
    }

    [Theory]
    [InlineData("""[{"id":"a"}]""")]
    [InlineData("""[{"$type":"X"}]""")]
    [InlineData("""{"a":1}""")]
    [InlineData("\"dns-1\"")]
    [InlineData("[1]")]
    [InlineData("[true]")]
    [InlineData("[[]]")]
    public void Screen_ProbeIdsWithWrongShape_RejectedByJson(string probeIdsJson)
    {
        Assert.Equal(Rejected, Screen(Diag(probeIdsJson)));
    }

    [Fact]
    public void Screen_ProbeIdsNullElement_NeverAccepted()
    {
        Assert.NotEqual(Accepted, Screen(Diag("""["a",null]""")));
    }

    [Fact]
    public void Screen_ProbeIdsExplicitNull_TreatedAsAbsentAndAccepted()
    {
        Assert.Equal(Accepted, Screen(Diag("null")));
    }

    [Fact]
    public void Screen_ParametersExplicitNullOnOtherOperation_TreatedAsAbsentAndAccepted()
    {
        Assert.Equal(Accepted, Screen(Req(extra: ",\"probeIds\":null,\"cursor\":null,\"pageSize\":null")));
    }

    [Fact]
    public void Screen_ExtraTopLevelObjectWithNestedUnknownMembers_RejectedByJson()
    {
        Assert.Equal(Rejected, Screen(Req(extra: ",\"meta\":{\"a\":{\"b\":[1,2,{\"c\":null}]}}")));
    }

    // ---------------------------------------------------------------- depth

    [Theory]
    [InlineData(16)]
    [InlineData(17)]
    [InlineData(64)]
    [InlineData(5_000)]
    [InlineData(200_000)]
    public void Screen_DeeplyNestedArrayInUnknownMember_RejectedByJsonWithoutCrash(int depth)
    {
        var nested = new string('[', depth) + new string(']', depth);

        Assert.Equal(Rejected, Screen(Req(extra: ",\"x\":" + nested)));
    }

    [Theory]
    [InlineData(16)]
    [InlineData(17)]
    [InlineData(5_000)]
    public void Screen_DeeplyNestedArrayInProbeIds_RejectedByJson(int depth)
    {
        var nested = new string('[', depth) + new string(']', depth);

        Assert.Equal(Rejected, Screen(Diag(nested)));
    }

    [Fact]
    public void Screen_DeeplyNestedObjectsInUnknownMember_RejectedByJson()
    {
        const int depth = 10_000;
        var nested = string.Concat(Enumerable.Repeat("{\"a\":", depth)) + "1" + new string('}', depth);

        Assert.Equal(Rejected, Screen(Req(extra: ",\"x\":" + nested)));
    }

    [Fact]
    public void Screen_UnclosedDeepNesting_RejectedByJson()
    {
        Assert.Equal(Rejected, Screen(Req(extra: ",\"x\":" + new string('[', 1_000))));
    }

    // ---------------------------------------------------------------- wrong types / numbers

    [Theory]
    [InlineData("\"1\"")]
    [InlineData("1.0")]
    [InlineData("1.5")]
    [InlineData("1e0")]
    [InlineData("true")]
    [InlineData("[]")]
    [InlineData("{}")]
    [InlineData("null")]
    [InlineData("99999999999")]
    [InlineData("-99999999999")]
    [InlineData("NaN")]
    [InlineData("Infinity")]
    [InlineData("01")]
    [InlineData("+1")]
    [InlineData(".5")]
    [InlineData("0x1")]
    public void Screen_VersionWithWrongTypeOrMalformedNumber_RejectedByJson(string version)
    {
        Assert.Equal(Rejected, Screen(Req(version: version)));
    }

    [Theory]
    [InlineData("0", "UnsupportedVersion")]
    [InlineData("-1", "UnsupportedVersion")]
    [InlineData("2", "UnsupportedVersion")]
    [InlineData("3", "UnsupportedVersion")]
    [InlineData("2147483647", "UnsupportedVersion")]
    [InlineData("-2147483648", "UnsupportedVersion")]
    [InlineData("1", "ACCEPTED")]
    public void Screen_VersionValue_MapsToExpectedOutcome(string version, string expected)
    {
        Assert.Equal(expected, Screen(Req(version: version)));
    }

    [Fact]
    public void Screen_VersionMissing_RejectedByJson()
    {
        Assert.Equal(Rejected, Screen("""{"requestId":"demo-001","operation":"GetStatus"}"""));
    }

    [Theory]
    [InlineData("12345")]
    [InlineData("true")]
    [InlineData("null")]
    [InlineData("[\"a\"]")]
    [InlineData("{}")]
    public void Screen_RequestIdWithWrongType_RejectedByJson(string value)
    {
        Assert.Equal(Rejected, Screen($$"""{"version":1,"requestId":{{value}},"operation":"GetStatus"}"""));
    }

    [Theory]
    [InlineData("\"1\"")]
    [InlineData("1.5")]
    [InlineData("1e2")]
    [InlineData("true")]
    [InlineData("[]")]
    [InlineData("{}")]
    [InlineData("9223372036854775808")]
    [InlineData("-9223372036854775809")]
    public void Screen_CursorWithWrongTypeOrOverflow_RejectedByJson(string cursor)
    {
        Assert.Equal(Rejected, Screen(Req("GetRecentEvents", extra: $",\"cursor\":{cursor}")));
    }

    [Theory]
    [InlineData("\"10\"")]
    [InlineData("10.5")]
    [InlineData("1e1")]
    [InlineData("false")]
    [InlineData("[]")]
    [InlineData("2147483648")]
    [InlineData("-2147483649")]
    [InlineData("9223372036854775807")]
    public void Screen_PageSizeWithWrongTypeOrOverflow_RejectedByJson(string pageSize)
    {
        Assert.Equal(Rejected, Screen(Req("GetRecentEvents", extra: $",\"pageSize\":{pageSize}")));
    }

    [Theory]
    [InlineData("0", "BadRequest")]
    [InlineData("1", "ACCEPTED")]
    [InlineData("100", "ACCEPTED")]
    [InlineData("101", "BadRequest")]
    [InlineData("-1", "BadRequest")]
    [InlineData("2147483647", "BadRequest")]
    public void Screen_PageSizeBoundariesOverTheWire_MapToExpectedOutcome(string pageSize, string expected)
    {
        Assert.Equal(expected, Screen(Req("GetRecentEvents", extra: $",\"pageSize\":{pageSize}")));
    }

    [Theory]
    [InlineData("0", "BadRequest")]
    [InlineData("1", "ACCEPTED")]
    [InlineData("9223372036854775807", "ACCEPTED")]
    [InlineData("-1", "BadRequest")]
    [InlineData("-9223372036854775808", "BadRequest")]
    public void Screen_CursorBoundariesOverTheWire_MapToExpectedOutcome(string cursor, string expected)
    {
        Assert.Equal(expected, Screen(Req("GetRecentEvents", extra: $",\"cursor\":{cursor}")));
    }

    [Theory]
    [InlineData("GetStatus")]
    [InlineData("GetSnapshotSummary")]
    [InlineData("ExportDiagnosticReport")]
    [InlineData("ReloadPolicy")]
    [InlineData("RunApprovedDiagnostics")]
    public void Screen_PagingParametersOnNonEventsOperation_BadRequest(string operation)
    {
        Assert.Equal("BadRequest", Screen(Req(operation, extra: ",\"cursor\":1,\"pageSize\":10")));
    }

    [Fact]
    public void Screen_ExplicitZeroCursorOnNonEventsOperation_BadRequestNotIgnored()
    {
        Assert.Equal("BadRequest", Screen(Req("GetStatus", extra: ",\"cursor\":0")));
    }

    // ---------------------------------------------------------------- operation variants

    [Theory]
    [InlineData("getstatus")]
    [InlineData("GETSTATUS")]
    [InlineData("getStatus")]
    [InlineData("Getstatus")]
    [InlineData("GetStatus ")]
    [InlineData(" GetStatus")]
    [InlineData("GetStatus\\n")]
    [InlineData("GetStatus\\u0000")]
    [InlineData("Get\\u0000Status")]
    [InlineData("GetStatus\\u200b")]
    [InlineData("G\\u0435tStatus")] // Cyrillic e
    [InlineData("GetStatus;")]
    [InlineData("GetStatus,ReloadPolicy")]
    [InlineData("GetStatus|ReloadPolicy")]
    [InlineData("Ntm.Contracts.IpcOperation.GetStatus")]
    [InlineData("IpcOperation.GetStatus")]
    [InlineData("1")]
    [InlineData("0")]
    [InlineData("-1")]
    [InlineData("Unknown")]
    [InlineData("")]
    [InlineData("DeletePolicy")]
    [InlineData("SetMode")]
    [InlineData("Shutdown")]
    [InlineData("RunDiagnostics")]
    [InlineData("reloadpolicy")]
    [InlineData("EXPORTDIAGNOSTICREPORT")]
    [InlineData("\\u0130")] // dotted capital I
    public void Screen_OperationVariantsAndUnknownNames_UnknownOperation(string operation)
    {
        Assert.Equal("UnknownOperation", Screen(Req(operation)));
    }

    [Fact]
    public void Screen_HugeOperationString_UnknownOperation()
    {
        Assert.Equal("UnknownOperation", Screen(Req(new string('x', 50_000))));
    }

    [Fact]
    public void Screen_OperationWithEscapedExactName_IsAccepted()
    {
        Assert.Equal(Accepted, Screen(Req("\\u0047etStatus")));
    }

    [Fact]
    public void Screen_UnknownOperationWithInvalidRequestId_BadRequestWinsOverUnknownOperation()
    {
        Assert.Equal("BadRequest", Screen(Req("Bogus", requestId: "a b")));
    }

    [Fact]
    public void Screen_UnknownOperationWithFutureVersion_UnsupportedVersionWins()
    {
        Assert.Equal("UnsupportedVersion", Screen(Req("Bogus", version: "2")));
    }

    [Fact]
    public void Screen_UnknownOperationWithHostileParameters_UnknownOperation()
    {
        Assert.Equal("UnknownOperation", Screen(Req("Bogus", extra: ",\"probeIds\":[\"10.0.0.1\"],\"cursor\":-1,\"pageSize\":0")));
    }

    // ---------------------------------------------------------------- probe ids

    [Theory]
    [InlineData("10.0.0.1")]
    [InlineData("192.168.1.1")]
    [InlineData("0.0.0.0")]
    [InlineData("::1")]
    [InlineData("fe80::1%12")]
    [InlineData("2001:db8::1")]
    [InlineData("[::1]")]
    [InlineData("example.com")]
    [InlineData("a.b")]
    [InlineData("host:443")]
    [InlineData("user@host")]
    [InlineData("http://example.com")]
    [InlineData("https://example.com/a?b=c#d")]
    [InlineData("ftp://x")]
    [InlineData("file:///etc/passwd")]
    [InlineData("\\\\\\\\server\\\\share")]
    [InlineData("C:\\\\Windows\\\\System32")]
    [InlineData("c:/windows")]
    [InlineData("../../etc/passwd")]
    [InlineData("..\\\\..\\\\x")]
    [InlineData("/etc/passwd")]
    [InlineData("~/x")]
    [InlineData("%TEMP%")]
    [InlineData("%2e%2e%2f")]
    [InlineData("$env:USERNAME")]
    [InlineData("$(whoami)")]
    [InlineData("`whoami`")]
    [InlineData("a;b")]
    [InlineData("a&b")]
    [InlineData("a&&b")]
    [InlineData("a|b")]
    [InlineData("a||b")]
    [InlineData("a>b")]
    [InlineData("a<b")]
    [InlineData("a b")]
    [InlineData("a\\tb")]
    [InlineData("a,b")]
    [InlineData("a'b")]
    [InlineData("a\\\"b")]
    [InlineData("a(b)")]
    [InlineData("a{b}")]
    [InlineData("a*")]
    [InlineData("a?")]
    [InlineData("a!")]
    [InlineData("a=b")]
    [InlineData("a+b")]
    [InlineData("a/b")]
    [InlineData("a\\\\b")]
    [InlineData("a#b")]
    [InlineData("a:b")]
    [InlineData("a@b")]
    [InlineData("Get-Process;calc")]
    [InlineData("Invoke-Expression 'x'")]
    [InlineData("powershell -enc AAAA")]
    [InlineData("cmd /c dir")]
    [InlineData("a;rm -rf /")]
    [InlineData("a\\u0000")]
    [InlineData("a\\r\\n")]
    [InlineData("\\u0000")]
    [InlineData("a\\u202e")]
    [InlineData("\\u00e0bc")] // letter with diacritic
    [InlineData("\\uff41bc")] // fullwidth a
    [InlineData("\\u212Aabc")] // Kelvin sign
    [InlineData("a\\u0661")] // Arabic-Indic digit
    [InlineData("\\u0661abc")]
    [InlineData("1probe")]
    [InlineData("_probe")]
    [InlineData("-probe")]
    public void Screen_ProbeIdLookingLikeTargetOrCommand_BadRequest(string probeIdJsonEscaped)
    {
        Assert.Equal("BadRequest", Screen(Diag($"[\"{probeIdJsonEscaped}\"]")));
    }

    [Fact]
    public void Screen_PlainHostnameLikeIdentifier_IsOnlyAnIdentifier()
    {
        // syntactically a valid id: the service resolves ids against the policy list only
        Assert.Equal(Accepted, Screen(Diag("""["localhost","Get-Process"]""")));
    }

    [Fact]
    public void Screen_HostileIdHiddenAmongValidOnes_BadRequest()
    {
        Assert.Equal("BadRequest", Screen(Diag("""["dns-1","tcp-2","10.0.0.1","https-3"]""")));
    }

    [Fact]
    public void Screen_ProbeIdsWithHugeElement_BadRequest()
    {
        Assert.Equal("BadRequest", Screen(Diag($"[\"{new string('a', 50_000)}\"]")));
    }

    [Fact]
    public void Screen_ProbeIdsHugeCount_BadRequest()
    {
        var ids = string.Join(",", Enumerable.Range(0, 5_000).Select(i => $"\"p{i}\""));

        Assert.Equal("BadRequest", Screen(Diag($"[{ids}]")));
    }

    [Fact]
    public void Screen_ProbeIdsEmptyArrayOverTheWire_BadRequest()
    {
        Assert.Equal("BadRequest", Screen(Diag("[]")));
    }

    [Fact]
    public void Screen_ProbeIdsDuplicateViaEscapedForm_BadRequest()
    {
        Assert.Equal("BadRequest", Screen(Diag("""["dns-1","dns\u002d1"]""")));
    }

    [Theory]
    [InlineData("a")]
    [InlineData("Z")]
    [InlineData("a_")]
    [InlineData("a-")]
    [InlineData("a0")]
    [InlineData("A_b-C_9")]
    public void IsValidProbeId_BoundaryIdentifiers_ReturnsTrue(string id)
    {
        Assert.True(IpcRequestValidator.IsValidProbeId(id));
    }

    [Theory]
    [InlineData("a\n")]
    [InlineData("a\r")]
    [InlineData("a\r\n")]
    [InlineData("a\0")]
    [InlineData("\na")]
    [InlineData(" a")]
    [InlineData("a ")]
    [InlineData("a\u2028")]
    [InlineData("\u0130a")]
    public void IsValidProbeId_LineBreaksAndSpaces_ReturnsFalse(string id)
    {
        Assert.False(IpcRequestValidator.IsValidProbeId(id));
    }

    [Theory]
    [InlineData("a\0")]
    [InlineData("a\r\n")]
    [InlineData("a\u007f")]
    [InlineData("a_b")]
    [InlineData("a:b")]
    [InlineData("\u0661")]
    public void IsValidRequestId_Hostile_ReturnsFalse(string id)
    {
        Assert.False(IpcRequestValidator.IsValidRequestId(id));
    }

    [Fact]
    public void IsValidProbeId_VeryLongInput_ReturnsFalseQuicklyWithoutBacktracking()
    {
        var hostile = new string('a', 5_000_000) + "!";

        var sw = System.Diagnostics.Stopwatch.StartNew();
        var result = IpcRequestValidator.IsValidProbeId(hostile);
        sw.Stop();

        Assert.False(result);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(2), $"took {sw.Elapsed}");
    }

    // ---------------------------------------------------------------- responses never echo raw input

    [Theory]
    [InlineData(IpcErrorCode.BadRequest, "BAD_REQUEST")]
    [InlineData(IpcErrorCode.UnsupportedVersion, "UNSUPPORTED_VERSION")]
    [InlineData(IpcErrorCode.UnknownOperation, "UNKNOWN_OPERATION")]
    [InlineData(IpcErrorCode.RequestTooLarge, "REQUEST_TOO_LARGE")]
    [InlineData(IpcErrorCode.InternalError, "INTERNAL_ERROR")]
    public void SerializeResponse_ErrorResponse_ContainsOnlyVersionOkAndCode(IpcErrorCode code, string wire)
    {
        var response = new IpcResponse<NoData>
        {
            Version = IpcProtocol.Version,
            Ok = false,
            Error = new IpcError { Code = code },
        };

        var json = Encoding.UTF8.GetString(IpcJson.SerializeResponse(response));

        Assert.Equal($$$"""{"version":1,"ok":false,"error":{"code":"{{{wire}}}"}}""", json);
    }

    [Fact]
    public void SerializeResponse_ErrorForRejectedRequest_NeverContainsHostileInput()
    {
        // JSON-valid request whose requestId (not a valid id) and operation are hostile
        var raw = Utf8(Req("OP-SECRET-Shutdown", "ID<script>SECRET", extra: ",\"probeIds\":[\"SECRET-PROBE;calc\"]"));

        var request = IpcJson.DeserializeRequest(raw);
        var code = IpcRequestValidator.Validate(request);
        Assert.NotNull(code);

        // an invalid requestId must not be echoed back: the server omits it
        var response = new IpcResponse<NoData>
        {
            Version = IpcProtocol.Version,
            RequestId = IpcRequestValidator.IsValidRequestId(request.RequestId) ? request.RequestId : null,
            Ok = false,
            Error = new IpcError { Code = code.Value },
        };
        var json = Encoding.UTF8.GetString(IpcJson.SerializeResponse(response));

        Assert.DoesNotContain("SECRET", json, StringComparison.Ordinal);
        Assert.DoesNotContain("script", json, StringComparison.Ordinal);
        Assert.DoesNotContain("requestId", json, StringComparison.Ordinal);
        Assert.DoesNotContain("data", json, StringComparison.Ordinal);
    }

    [Fact]
    public void SerializeResponse_EveryErrorCode_HasNoMessageOrDetailMember()
    {
        foreach (var code in Enum.GetValues<IpcErrorCode>())
        {
            var response = new IpcResponse<NoData>
            {
                Version = IpcProtocol.Version,
                Ok = false,
                Error = new IpcError { Code = code },
            };
            using var doc = JsonDocument.Parse(IpcJson.SerializeResponse(response));
            var members = doc.RootElement.GetProperty("error").EnumerateObject().Select(p => p.Name).ToArray();

            Assert.Equal(["code"], members);
        }
    }

    [Fact]
    public void DeserializeResponse_ErrorWithMessageMember_RejectedAsUnknown()
    {
        Assert.Throws<JsonException>(() => IpcJson.DeserializeResponse<NoData>(
            Utf8("""{"version":1,"ok":false,"error":{"code":"BAD_REQUEST","message":"System.NullReferenceException at C:\\x"}}""")));
    }

    [Fact]
    public void DeserializeResponse_LowercaseErrorCode_Throws()
    {
        Assert.Throws<JsonException>(() => IpcJson.DeserializeResponse<NoData>(
            Utf8("""{"version":1,"ok":false,"error":{"code":"bad_request"}}""")));
    }

    [Theory]
    [InlineData("1")]
    [InlineData("99")]
    [InlineData("0")]
    public void DeserializeResponse_NumericErrorCode_Throws(string code)
    {
        // IpcJson is documented as strict in both directions; the operation converter already rejects integers
        Assert.Throws<JsonException>(() => IpcJson.DeserializeResponse<NoData>(
            Utf8($$$"""{"version":1,"ok":false,"error":{"code":{{{code}}}}}""")));
    }

    [Fact]
    public void DeserializeResponse_TypeMetadata_Throws()
    {
        Assert.Throws<JsonException>(() => IpcJson.DeserializeResponse<NoData>(
            Utf8("""{"$type":"X","version":1,"ok":false,"error":{"code":"BUSY"}}""")));
    }

    [Fact]
    public void DeserializeResponse_DuplicateOkKey_Throws()
    {
        Assert.Throws<JsonException>(() => IpcJson.DeserializeResponse<NoData>(
            Utf8("""{"version":1,"ok":true,"ok":false,"error":{"code":"BUSY"}}""")));
    }

    // ---------------------------------------------------------------- end to end

    [Fact]
    public async Task Pipeline_FrameThenJsonThenValidator_HostilePayloadsAreNeverAccepted()
    {
        byte[][] payloads =
        [
            Utf8("{}"),
            Utf8("null"),
            Utf8(Req("Bogus")),
            Utf8(Req(version: "9")),
            Utf8(Req(requestId: "a b")),
            [.. Encoding.UTF8.GetPreamble(), .. Utf8(Req())],
            [0xFF, 0xFE, 0xFD],
        ];

        foreach (var payload in payloads)
        {
            using var stream = new MemoryStream();
            await IpcFrameCodec.WriteFrameAsync(stream, payload, Max, Ct);
            stream.Position = 0;
            var read = await IpcFrameCodec.ReadFrameAsync(stream, Max, Ct);

            Assert.NotNull(read);
            Assert.NotEqual(Accepted, Screen(read));
        }
    }

    // ---------------------------------------------------------------- helpers

    private sealed class TricklingStream(byte[] data, int chunk) : MemoryStream(data)
    {
        public int ReadCalls { get; private set; }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            ReadCalls++;
            return base.ReadAsync(buffer[..Math.Min(buffer.Length, chunk)], cancellationToken);
        }
    }

    private sealed class FaultingStream(byte[] data) : MemoryStream(data)
    {
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (Position >= 7)
            {
                throw new IOException("pipe broken");
            }

            return base.ReadAsync(buffer[..Math.Min(buffer.Length, 1)], cancellationToken);
        }
    }
}
