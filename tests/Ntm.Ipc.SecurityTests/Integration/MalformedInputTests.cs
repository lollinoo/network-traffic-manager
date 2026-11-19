using System.Text;
using Ntm.Contracts;
using Ntm.Contracts.Dto;
using Ntm.Ipc.SecurityTests.TestSupport;
using Ntm.Service.Ipc;

namespace Ntm.Ipc.SecurityTests.Integration;

[Trait("Category", "Integration")]
public class MalformedInputTests
{
    private static readonly TimeSpan Wait = TimeSpan.FromSeconds(3);

    [Theory]
    [InlineData(IpcProtocol.MaxRequestBytes + 1)]
    [InlineData(int.MaxValue)]
    public async Task OversizedHeader_RequestTooLarge_HandlerNotCalled(int length)
    {
        await using var server = await TestPipeServer.StartAsync();
        await using var client = await server.ConnectAsync();

        // only the header is sent: the answer proves the body is never awaited (the deadline is 500 ms)
        await client.SendLengthHeaderAsync(length);
        var response = await client.ReadResponseAsync<NoData>(Wait);

        Assert.False(response.Ok);
        Assert.Equal(IpcErrorCode.RequestTooLarge, response.Error!.Code);
        Assert.Empty(server.Handler.Calls);
        Assert.Contains(server.Audit.Events, e => e.Kind == IpcAuditKind.BadRequest && e.Code == IpcErrorCode.RequestTooLarge);
    }

    [Fact]
    public async Task ExactlyMaxRequestBytes_IsReadNotRejectedAsTooLarge()
    {
        await using var server = await TestPipeServer.StartAsync();
        await using var client = await server.ConnectAsync();

        // a full 64 KiB frame that is not a valid request is BAD_REQUEST, never REQUEST_TOO_LARGE
        var json = "{\"x\":\"" + new string('a', IpcProtocol.MaxRequestBytes - 8) + "\"}";
        Assert.Equal(IpcProtocol.MaxRequestBytes, json.Length);
        await client.SendFrameAsync(Encoding.UTF8.GetBytes(json));
        var response = await client.ReadResponseAsync<NoData>(Wait);

        Assert.Equal(IpcErrorCode.BadRequest, response.Error!.Code);
        Assert.Empty(server.Handler.Calls);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(int.MinValue)]
    public async Task NonPositiveLength_ClosedWithoutAnswer_Audited(int length)
    {
        await using var server = await TestPipeServer.StartAsync();
        await using var client = await server.ConnectAsync();

        await client.SendLengthHeaderAsync(length);

        Assert.Null(await client.ReadFrameAsync(Wait));
        await server.Audit.WaitFor(IpcAuditKind.BadRequest, Wait);
        Assert.Empty(server.Handler.Calls);
    }

    [Theory]
    [InlineData("{not json")]
    [InlineData("[]")]
    [InlineData("null")]
    [InlineData("{}")]
    [InlineData("{\"version\":1,\"requestId\":\"r1\",\"operation\":\"GetStatus\"} trailing")]
    [InlineData("{\"version\":1,\"requestId\":\"r1\",\"operation\":\"GetStatus\",\"operation\":\"GetStatus\"}")]
    public async Task MalformedJson_BadRequest_HandlerNotCalled(string json)
    {
        await using var server = await TestPipeServer.StartAsync();
        await using var client = await server.ConnectAsync();

        await client.SendFrameAsync(Encoding.UTF8.GetBytes(json));
        var response = await client.ReadResponseAsync<NoData>(Wait);

        Assert.False(response.Ok);
        Assert.Equal(IpcErrorCode.BadRequest, response.Error!.Code);
        Assert.Null(response.RequestId);
        Assert.Empty(server.Handler.Calls);
    }

    [Theory]
    [InlineData("host")]
    [InlineData("hostname")]
    [InlineData("path")]
    [InlineData("url")]
    [InlineData("script")]
    [InlineData("command")]
    [InlineData("username")]
    [InlineData("pid")]
    [InlineData("role")]
    [InlineData("$type")]
    public async Task HostPathUrlFields_BadRequest_HandlerNotCalled(string member)
    {
        await using var server = await TestPipeServer.StartAsync();
        await using var client = await server.ConnectAsync();

        await client.SendFrameAsync(Encoding.UTF8.GetBytes($"{{\"version\":1,\"requestId\":\"r1\",\"operation\":\"GetStatus\",\"{member}\":\"evil\"}}"));
        var response = await client.ReadResponseAsync<NoData>(Wait);

        Assert.Equal(IpcErrorCode.BadRequest, response.Error!.Code);
        Assert.Empty(server.Handler.Calls);
    }

    [Fact]
    public async Task IntegerOperation_BadRequest()
    {
        await using var server = await TestPipeServer.StartAsync();
        await using var client = await server.ConnectAsync();

        await client.SendFrameAsync(Encoding.UTF8.GetBytes("{\"version\":1,\"requestId\":\"r1\",\"operation\":1}"));
        var response = await client.ReadResponseAsync<NoData>(Wait);

        Assert.Equal(IpcErrorCode.BadRequest, response.Error!.Code);
        Assert.Empty(server.Handler.Calls);
    }

    [Theory]
    [InlineData("Frobnicate")]
    [InlineData("getstatus")]
    [InlineData("Unknown")]
    public async Task UnknownOperation_UnknownOperation_RequestIdEchoed(string operation)
    {
        await using var server = await TestPipeServer.StartAsync();
        await using var client = await server.ConnectAsync();

        await client.SendFrameAsync(Encoding.UTF8.GetBytes($"{{\"version\":1,\"requestId\":\"r-77\",\"operation\":\"{operation}\"}}"));
        var response = await client.ReadResponseAsync<NoData>(Wait);

        Assert.Equal(IpcErrorCode.UnknownOperation, response.Error!.Code);
        Assert.Equal("r-77", response.RequestId);
        Assert.Empty(server.Handler.Calls);
    }

    [Fact]
    public async Task UnsupportedVersion_UnsupportedVersion()
    {
        await using var server = await TestPipeServer.StartAsync();
        await using var client = await server.ConnectAsync();

        await client.SendRequestAsync(TestPipeServer.Request(IpcOperation.GetStatus) with { Version = 2 });
        var response = await client.ReadResponseAsync<NoData>(Wait);

        Assert.Equal(IpcErrorCode.UnsupportedVersion, response.Error!.Code);
        Assert.Empty(server.Handler.Calls);
    }

    [Theory]
    [InlineData("10.0.0.1")]
    [InlineData("https://example.test/x")]
    [InlineData("C:\\Windows\\System32\\calc.exe")]
    [InlineData("host.corp")]
    public async Task ProbeIdThatIsAHostPathOrUrl_BadRequest_HandlerNotCalled(string probeId)
    {
        await using var server = await TestPipeServer.StartAsync();

        var response = await server.CallAsync<NoData>(TestPipeServer.Request(IpcOperation.RunApprovedDiagnostics) with { ProbeIds = [probeId] });

        Assert.Equal(IpcErrorCode.BadRequest, response.Error!.Code);
        Assert.Empty(server.Handler.Calls);
    }

    [Fact]
    public async Task ParametersOnWrongOperation_BadRequest_HandlerNotCalled()
    {
        await using var server = await TestPipeServer.StartAsync();

        var response = await server.CallAsync<NoData>(TestPipeServer.Request(IpcOperation.GetStatus) with { Cursor = 5 });

        Assert.Equal(IpcErrorCode.BadRequest, response.Error!.Code);
        Assert.Empty(server.Handler.Calls);
    }

    [Fact]
    public async Task MidFrameDisconnect_ServerKeepsServing()
    {
        await using var server = await TestPipeServer.StartAsync();
        var dropped = await server.ConnectAsync();
        await dropped.SendLengthHeaderAsync(100);
        await dropped.SendRawAsync(new byte[10]);
        await dropped.DisposeAsync();

        await server.Audit.WaitFor(IpcAuditKind.BadRequest, Wait);
        var response = await server.CallAsync<StatusDto>(TestPipeServer.Request(IpcOperation.GetStatus));

        Assert.True(response.Ok);
        Assert.Single(server.Handler.Calls);
    }

    [Fact]
    public async Task ClientClosesWithoutSendingAnything_ServerKeepsServing()
    {
        await using var server = await TestPipeServer.StartAsync();
        var silent = await server.ConnectAsync();
        await silent.DisposeAsync();

        var response = await server.CallAsync<StatusDto>(TestPipeServer.Request(IpcOperation.GetStatus));

        Assert.True(response.Ok);
        Assert.Empty(server.Audit.Events);
    }

    [Fact]
    public async Task HandlerThrows_InternalError_NoExceptionTextOnTheWire()
    {
        await using var server = await TestPipeServer.StartAsync();
        server.Handler.ThrowOn(IpcOperation.GetStatus, new InvalidOperationException("secret-detail C:\\private\\path"));
        await using var client = await server.ConnectAsync();

        await client.SendRequestAsync(TestPipeServer.Request(IpcOperation.GetStatus));
        var payload = await client.ReadFrameAsync(Wait);

        var json = Encoding.UTF8.GetString(payload!);
        Assert.Contains("INTERNAL_ERROR", json, StringComparison.Ordinal);
        Assert.DoesNotContain("secret-detail", json, StringComparison.Ordinal);
        Assert.Contains(server.Audit.Events, e => e.Kind == IpcAuditKind.HandlerFault);
    }
}
