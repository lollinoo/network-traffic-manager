using System.Text;
using System.Text.Json;
using Ntm.Contracts.Dto;

namespace Ntm.Contracts.Tests;

public class JsonStrictnessTests
{
    private const string Valid = """{"version":1,"requestId":"demo-001","operation":"GetStatus"}""";

    private static byte[] Utf8(string json) => Encoding.UTF8.GetBytes(json);

    private static void AssertRejected(byte[] utf8) =>
        Assert.Throws<JsonException>(() => IpcJson.DeserializeRequest(utf8));

    [Fact]
    public void DeserializeRequest_ValidRequest_Succeeds()
    {
        var request = IpcJson.DeserializeRequest(Utf8(Valid));

        Assert.Equal(1, request.Version);
        Assert.Equal("demo-001", request.RequestId);
        Assert.Equal(IpcOperation.GetStatus, request.Operation);
        Assert.Null(request.ProbeIds);
    }

    [Theory]
    [InlineData("host", "\"example.com\"")]
    [InlineData("hostname", "\"example.com\"")]
    [InlineData("path", "\"C:\\\\Windows\"")]
    [InlineData("url", "\"https://example.com\"")]
    [InlineData("script", "\"Get-Process\"")]
    [InlineData("command", "\"cmd\"")]
    [InlineData("username", "\"alice\"")]
    [InlineData("pid", "1234")]
    [InlineData("role", "\"admin\"")]
    [InlineData("$type", "\"Evil\"")]
    public void DeserializeRequest_UnknownMember_Throws(string name, string value) =>
        AssertRejected(Utf8($$"""{"version":1,"requestId":"demo-001","operation":"GetStatus","{{name}}":{{value}}}"""));

    [Theory]
    [InlineData("""{"version":1,"version":1,"requestId":"demo-001","operation":"GetStatus"}""")]
    [InlineData("""{"version":1,"requestId":"demo-001","requestId":"demo-002","operation":"GetStatus"}""")]
    public void DeserializeRequest_DuplicateProperty_Throws(string json) => AssertRejected(Utf8(json));

    [Theory]
    [InlineData("""{"version":1,"requestId":"demo-001","operation":1}""")]
    [InlineData("""{"version":1,"requestId":"demo-001","operation":0}""")]
    [InlineData("""{"version":1,"requestId":"demo-001","operation":true}""")]
    [InlineData("""{"version":1,"requestId":"demo-001","operation":null}""")]
    public void DeserializeRequest_NonStringOperation_Throws(string json) => AssertRejected(Utf8(json));

    [Theory]
    [InlineData("""{"Version":1,"requestId":"demo-001","operation":"GetStatus"}""")]
    [InlineData("""{"version":1,"RequestId":"demo-001","operation":"GetStatus"}""")]
    [InlineData("""{"version":1,"requestId":"demo-001","operation":"GetStatus","Cursor":1}""")]
    [InlineData("""{"version":1,"requestId":"demo-001","operation":"GetStatus","PROBEIDS":["a"]}""")]
    public void DeserializeRequest_WrongCasePropertyName_Throws(string json) => AssertRejected(Utf8(json));

    [Theory]
    [InlineData("""{"version":null,"requestId":"demo-001","operation":"GetStatus"}""")]
    [InlineData("""{"version":1,"requestId":null,"operation":"GetStatus"}""")]
    public void DeserializeRequest_NullRequiredField_Throws(string json) => AssertRejected(Utf8(json));

    [Theory]
    [InlineData("""{"requestId":"demo-001","operation":"GetStatus"}""")]
    [InlineData("""{"version":1,"operation":"GetStatus"}""")]
    [InlineData("""{"version":1,"requestId":"demo-001"}""")]
    [InlineData("{}")]
    public void DeserializeRequest_MissingRequiredMember_Throws(string json) => AssertRejected(Utf8(json));

    [Theory]
    [InlineData("""{"version":1,/* note */"requestId":"demo-001","operation":"GetStatus"}""")]
    [InlineData("{\"version\":1,\"requestId\":\"demo-001\",\"operation\":\"GetStatus\"} // note")]
    [InlineData("// note\n{\"version\":1,\"requestId\":\"demo-001\",\"operation\":\"GetStatus\"}")]
    public void DeserializeRequest_Comments_Throws(string json) => AssertRejected(Utf8(json));

    [Theory]
    [InlineData("""{"version":1,"requestId":"demo-001","operation":"GetStatus",}""")]
    [InlineData("""{"version":1,"requestId":"demo-001","operation":"GetStatus"}x""")]
    [InlineData("""{"version":1,"requestId":"demo-001","operation":"GetStatus"}{}""")]
    [InlineData("""{"version":1,"requestId":"demo-001","operation":"GetStatus"},""")]
    public void DeserializeRequest_TrailingData_Throws(string json) => AssertRejected(Utf8(json));

    [Fact]
    public void DeserializeRequest_LeadingUtf8Bom_Throws() =>
        AssertRejected([.. Encoding.UTF8.GetPreamble(), .. Utf8(Valid)]);

    [Fact]
    public void DeserializeRequest_InvalidUtf8InsideString_Throws() =>
        AssertRejected([.. Utf8("{\"version\":1,\"requestId\":\"demo-"), 0xFF, .. Utf8("\",\"operation\":\"GetStatus\"}")]);

    [Fact]
    public void DeserializeRequest_InvalidUtf8OutsideString_Throws() =>
        AssertRejected([.. Utf8("""{"version":1,"requestId":"demo-001","operation":"GetStatus"}"""), 0xC3]);

    [Fact]
    public void DeserializeRequest_NestedArrayInProbeIds_Throws() =>
        AssertRejected(Utf8("""{"version":1,"requestId":"demo-001","operation":"RunApprovedDiagnostics","probeIds":[["a"]]}"""));

    [Theory]
    [InlineData("null")]
    [InlineData("")]
    [InlineData("[]")]
    [InlineData("\"GetStatus\"")]
    public void DeserializeRequest_NotAnObject_Throws(string json) => AssertRejected(Utf8(json));

    [Theory]
    [InlineData("Bogus")]
    [InlineData("getstatus")]
    [InlineData("GETSTATUS")]
    [InlineData("Unknown")]
    [InlineData("")]
    public void DeserializeRequest_UnrecognisedOperationString_MapsToUnknown(string operation)
    {
        var request = IpcJson.DeserializeRequest(Utf8($$"""{"version":1,"requestId":"demo-001","operation":"{{operation}}"}"""));

        Assert.Equal(IpcOperation.Unknown, request.Operation);
    }

    [Theory]
    [InlineData(IpcOperation.Unknown)]
    [InlineData((IpcOperation)99)]
    public void SerializeRequest_UnknownOrUndefinedOperation_Throws(IpcOperation operation)
    {
        var request = new IpcRequest { Version = 1, RequestId = "demo-001", Operation = operation };

        Assert.Throws<JsonException>(() => IpcJson.SerializeRequest(request));
    }

    [Fact]
    public void DeserializeResponse_UnknownMember_Throws() =>
        Assert.Throws<JsonException>(() => IpcJson.DeserializeResponse<NoData>(
            Utf8("""{"version":1,"requestId":"demo-001","ok":false,"error":{"code":"BUSY"},"host":"x"}""")));

    // responses are strict too: an enum is a defined member name or nothing
    [Theory]
    [InlineData("42")]
    [InlineData("0")]
    [InlineData("\"Bogus\"")]
    [InlineData("\"1\"")]
    public void DeserializeResponse_InvalidServiceState_Throws(string serviceState) =>
        Assert.Throws<JsonException>(() => IpcJson.DeserializeResponse<StatusDto>(Utf8(
            $$$"""{"version":1,"ok":true,"data":{"serviceState":{{{serviceState}}},"vpnState":"Unknown","mode":"DiagnosticsOnly","policyRevision":1,"code":"OK"}}""")));

    [Theory]
    [InlineData("0")]
    [InlineData("\"ok\"")]
    [InlineData("\"Ok\"")]
    public void DeserializeResponse_InvalidStatusCode_Throws(string code) =>
        Assert.Throws<JsonException>(() => IpcJson.DeserializeResponse<StatusDto>(Utf8(
            $$$"""{"version":1,"ok":true,"data":{"serviceState":"Monitoring","vpnState":"Unknown","mode":"DiagnosticsOnly","policyRevision":1,"code":{{{code}}}}}""")));

    [Theory]
    [InlineData(0)]
    [InlineData(999)]
    public void SerializeResponse_UndefinedErrorCode_Throws(int code)
    {
        var response = new IpcResponse<NoData>
        {
            Version = IpcProtocol.Version,
            Ok = false,
            Error = new IpcError { Code = (IpcErrorCode)code },
        };

        Assert.Throws<JsonException>(() => IpcJson.SerializeResponse(response));
    }

    [Fact]
    public void DeserializeResponse_UnregisteredDataType_Throws() =>
        Assert.Throws<NotSupportedException>(() => IpcJson.DeserializeResponse<string>(
            Utf8("""{"version":1,"ok":true}""")));
}
