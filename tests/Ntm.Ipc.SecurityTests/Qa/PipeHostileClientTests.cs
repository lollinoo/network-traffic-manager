using System.IO.Pipes;
using System.Security.Principal;
using System.Text;
using Microsoft.Extensions.Time.Testing;
using Ntm.Contracts;
using Ntm.Contracts.Dto;
using Ntm.Ipc.SecurityTests.TestSupport;
using Ntm.Service.Ipc;

namespace Ntm.Ipc.SecurityTests.Qa;

// QA cycle 2: hostile and badly behaved clients against the production NamedPipeIpcServer on a test pipe name
// (SPEC 10.3, T14, T15, NFR-07). Complements Integration/*: partial length prefixes, deadline boundaries on a fake clock,
// pipelined frames, instance-cap floods, concurrent single-SID floods, impersonation levels and remote names.
// Every test ends by proving the server still serves a well-behaved client.
[Trait("Category", "Integration")]
public class PipeHostileClientTests
{
    private static readonly TimeSpan Wait = TimeSpan.FromSeconds(4);

    // ---- slowloris / partial frames -------------------------------------------------------------------------------------

    [Fact]
    public void ProductionDeadline_IsFiveSeconds()
    {
        Assert.Equal(TimeSpan.FromSeconds(5), IpcProtocol.Timeout);
        Assert.Equal(IpcProtocol.Timeout, new PipeServerOptions().IoTimeout);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public async Task PartialLengthPrefixThenSilence_ClosedWithoutAnswer_ServerKeepsServing(int prefixBytes)
    {
        await using var server = await TestPipeServer.StartAsync();
        await using var client = await server.ConnectAsync();

        await client.SendRawAsync(new byte[prefixBytes]);

        Assert.True(await client.WaitForServerCloseAsync(Wait));
        Assert.Empty(server.Handler.Calls);
        await AssertServesAsync(server);
    }

    // The 5 s deadline is exact: still open at 4 s of silence, closed once 5 s have elapsed (fake clock, no real waiting).
    [Fact]
    public async Task PartialLengthPrefix_FiveSecondDeadline_OpenAtFourSecondsClosedAtFive()
    {
        var time = new FakeTimeProvider();
        await using var server = await TestPipeServer.StartAsync(time: time, ioTimeout: IpcProtocol.Timeout, maxSessionsPerSid: 8);
        await using var client = await server.ConnectAsync();
        await client.SendRawAsync(new byte[2]);

        // let the session reach its read before the fake clock moves
        await Task.Delay(300, TestContext.Current.CancellationToken);
        time.Advance(TimeSpan.FromSeconds(4));
        Assert.False(await client.WaitForServerCloseAsync(TimeSpan.FromMilliseconds(400)), "closed before the 5 s deadline");

        var closed = false;
        for (var attempt = 0; attempt < 20 && !closed; attempt++)
        {
            time.Advance(TimeSpan.FromSeconds(1.1));
            closed = await client.WaitForServerCloseAsync(TimeSpan.FromMilliseconds(250));
        }

        Assert.True(closed, "still open after more than 5 s of silence");
        Assert.Empty(server.Handler.Calls);
    }

    [Fact]
    public async Task ValidPrefixThenDripFeedBody_ClosedAtDeadline_HandlerNeverCalled()
    {
        var time = new FakeTimeProvider();
        await using var server = await TestPipeServer.StartAsync(time: time, ioTimeout: IpcProtocol.Timeout, maxSessionsPerSid: 8);
        await using var client = await server.ConnectAsync();
        var json = Encoding.UTF8.GetBytes("{\"version\":1,\"requestId\":\"r1\",\"operation\":\"GetStatus\"}");
        await client.SendLengthHeaderAsync(json.Length);
        await client.SendRawAsync(json.AsMemory(0, json.Length - 1));

        // one byte short: the request never completes, so the read deadline ends the session
        await Task.Delay(300, TestContext.Current.CancellationToken);
        var closed = false;
        for (var attempt = 0; attempt < 20 && !closed; attempt++)
        {
            time.Advance(TimeSpan.FromSeconds(2));
            closed = await client.WaitForServerCloseAsync(TimeSpan.FromMilliseconds(250));
        }

        Assert.True(closed);
        Assert.Empty(server.Handler.Calls);
    }

    [Fact]
    public async Task ValidPrefixThenCloseMidBody_AuditedBadRequest_ServerKeepsServing()
    {
        await using var server = await TestPipeServer.StartAsync();
        var json = Encoding.UTF8.GetBytes("{\"version\":1,\"requestId\":\"r1\",\"operation\":\"GetStatus\"}");
        var dropped = await server.ConnectAsync();
        await dropped.SendLengthHeaderAsync(json.Length);
        await dropped.SendRawAsync(json.AsMemory(0, json.Length / 2));
        await dropped.DisposeAsync();

        var audited = await server.Audit.WaitFor(IpcAuditKind.BadRequest, Wait);

        Assert.Equal(IpcErrorCode.BadRequest, audited.Code);
        Assert.Empty(server.Handler.Calls);
        await AssertServesAsync(server);
    }

    // ---- length prefix boundaries ---------------------------------------------------------------------------------------

    // a big-endian 64 sent where little-endian is expected reads as 0x40000000: far above the cap
    [Fact]
    public async Task BigEndianLengthPrefix_ReadAsHugeLittleEndian_RequestTooLarge()
    {
        await using var server = await TestPipeServer.StartAsync();
        await using var client = await server.ConnectAsync();

        await client.SendRawAsync(new byte[] { 0x00, 0x00, 0x00, 0x40 });
        var response = await client.ReadResponseAsync<NoData>(Wait);

        Assert.Equal(IpcErrorCode.RequestTooLarge, response.Error!.Code);
        Assert.Empty(server.Handler.Calls);
        await AssertServesAsync(server);
    }

    [Fact]
    public async Task ExactlyMaxRequestBytesHeader_BodyNeverSent_ClosedAtDeadline_NotTooLarge()
    {
        await using var server = await TestPipeServer.StartAsync();
        await using var client = await server.ConnectAsync();

        await client.SendLengthHeaderAsync(IpcProtocol.MaxRequestBytes);

        // within the cap the server waits for the body, so no REQUEST_TOO_LARGE is ever sent
        Assert.Null(await client.ReadFrameAsync(Wait));
        Assert.DoesNotContain(server.Audit.Events, e => e.Code == IpcErrorCode.RequestTooLarge);
        Assert.Empty(server.Handler.Calls);
    }

    [Fact]
    public async Task LengthOneBody_NotJson_BadRequest()
    {
        await using var server = await TestPipeServer.StartAsync();
        await using var client = await server.ConnectAsync();

        await client.SendFrameAsync(new byte[] { (byte)'{' });
        var response = await client.ReadResponseAsync<NoData>(Wait);

        Assert.Equal(IpcErrorCode.BadRequest, response.Error!.Code);
        Assert.Empty(server.Handler.Calls);
    }

    [Fact]
    public async Task InvalidUtf8Body_BadRequest_NoExceptionTextOnTheWire()
    {
        await using var server = await TestPipeServer.StartAsync();
        await using var client = await server.ConnectAsync();

        await client.SendFrameAsync(new byte[] { 0xFF, 0xFE, 0xC0, 0xAF, 0x80 });
        var payload = await client.ReadFrameAsync(Wait);

        var json = Encoding.UTF8.GetString(payload!);
        Assert.Contains("BAD_REQUEST", json, StringComparison.Ordinal);
        Assert.DoesNotContain("Exception", json, StringComparison.Ordinal);
        Assert.DoesNotContain("   at ", json, StringComparison.Ordinal);
        Assert.Empty(server.Handler.Calls);
    }

    // One connection carries exactly one request: a pipelined second frame is never dispatched.
    [Fact]
    public async Task PipelinedSecondFrame_OnlyFirstRequestDispatched()
    {
        await using var server = await TestPipeServer.StartAsync();
        await using var client = await server.ConnectAsync();

        await client.SendRequestAsync(TestPipeServer.Request(IpcOperation.GetStatus, "first"));
        await client.SendRequestAsync(TestPipeServer.Request(IpcOperation.GetSnapshotSummary, "second"));
        var response = await client.ReadResponseAsync<StatusDto>(Wait);
        var secondAnswer = await client.ReadFrameAsync(TimeSpan.FromMilliseconds(600));

        Assert.True(response.Ok);
        Assert.Equal("first", response.RequestId);
        Assert.Null(secondAnswer);
        var call = Assert.Single(server.Handler.Calls);
        Assert.Equal(IpcOperation.GetStatus, call.Operation);
        await AssertServesAsync(server);
    }

    [Fact]
    public async Task GarbageAfterAnsweredRequest_ConnectionClosedAtDeadline_ServerKeepsServing()
    {
        await using var server = await TestPipeServer.StartAsync();
        await using var client = await server.ConnectAsync();

        await client.SendRequestAsync(TestPipeServer.Request(IpcOperation.GetStatus));
        Assert.True((await client.ReadResponseAsync<StatusDto>(Wait)).Ok);
        await client.SendRawAsync(new byte[2048]);

        Assert.True(await client.WaitForServerCloseAsync(Wait));
        Assert.Single(server.Handler.Calls);
        await AssertServesAsync(server);
    }

    // ---- unknown operations ---------------------------------------------------------------------------------------------

    [Theory]
    [InlineData("999")]
    [InlineData("GetStatus ")]
    [InlineData(" GetStatus")]
    [InlineData("GETSTATUS")]
    [InlineData("GetStatus\\u0000")]
    [InlineData("Get Status")]
    [InlineData("ReloadPolicyAll")]
    [InlineData("")]
    public async Task OperationNameNotExact_UnknownOperation_HandlerNotCalled(string operation)
    {
        await using var server = await TestPipeServer.StartAsync();
        await using var client = await server.ConnectAsync();

        await client.SendFrameAsync(Encoding.UTF8.GetBytes($"{{\"version\":1,\"requestId\":\"r-9\",\"operation\":\"{operation}\"}}"));
        var response = await client.ReadResponseAsync<NoData>(Wait);

        Assert.False(response.Ok);
        Assert.Equal(IpcErrorCode.UnknownOperation, response.Error!.Code);
        Assert.Empty(server.Handler.Calls);
    }

    [Fact]
    public async Task VeryLongOperationName_UnknownOperation_RequestIdNotEchoedIfInvalid()
    {
        await using var server = await TestPipeServer.StartAsync();
        await using var client = await server.ConnectAsync();
        var hugeId = new string('x', 5000);

        await client.SendFrameAsync(Encoding.UTF8.GetBytes($"{{\"version\":1,\"requestId\":\"{hugeId}\",\"operation\":\"{new string('Z', 4000)}\"}}"));
        var payload = await client.ReadFrameAsync(Wait);

        var json = Encoding.UTF8.GetString(payload!);
        Assert.DoesNotContain(hugeId, json, StringComparison.Ordinal);
        Assert.Empty(server.Handler.Calls);
        await AssertServesAsync(server);
    }

    // ---- ReloadPolicy from a non-admin token ----------------------------------------------------------------------------

    // Deterministic whatever the elevation of the test process: the configured policy-admin set does not contain the caller.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ReloadPolicy_CallerNotInPolicyAdminSet_AccessDenied_HandlerNeverCalled(bool emptySet)
    {
        IReadOnlyList<SecurityIdentifier> admins = emptySet
            ? []
            : [new SecurityIdentifier("S-1-5-21-1111111111-2222222222-3333333333-9999")];
        await using var server = await TestPipeServer.StartAsync(policyAdminSids: admins);

        var response = await server.CallAsync<NoData>(TestPipeServer.Request(IpcOperation.ReloadPolicy, "reload-1"));

        Assert.False(response.Ok);
        Assert.Equal(IpcErrorCode.AccessDenied, response.Error!.Code);
        Assert.Null(response.Error.RetryAfterMs);
        Assert.Equal("reload-1", response.RequestId);
        Assert.Empty(server.Handler.Calls);
        await AssertServesAsync(server);
    }

    // Retrying a denied ReloadPolicy never starts the reload interval and never reaches the handler.
    [Fact]
    public async Task ReloadPolicy_DeniedRepeatedly_EachAuditedAndNeverReachesHandler()
    {
        var time = new FakeTimeProvider();
        await using var server = await TestPipeServer.StartAsync(time: time, ioTimeout: IpcProtocol.Timeout, maxSessionsPerSid: 8, policyAdminSids: []);

        for (var i = 0; i < 5; i++)
        {
            var response = await server.CallAsync<NoData>(TestPipeServer.Request(IpcOperation.ReloadPolicy, $"r{i}"));
            Assert.Equal(IpcErrorCode.AccessDenied, response.Error!.Code);
            time.Advance(TimeSpan.FromSeconds(31));
        }

        Assert.Empty(server.Handler.Calls);
        Assert.Equal(5, server.Audit.Events.Count(e => e.Kind == IpcAuditKind.AccessDenied && e.Operation == IpcOperation.ReloadPolicy));
        Assert.True((await server.CallAsync<StatusDto>(TestPipeServer.Request(IpcOperation.GetStatus))).Ok);
    }

    // A forged payload cannot grant what the token denies, even next to a valid operation.
    [Fact]
    public async Task ReloadPolicy_ForgedAdminFlagsInPayload_BadRequest_NotElevated()
    {
        await using var server = await TestPipeServer.StartAsync(policyAdminSids: []);
        await using var client = await server.ConnectAsync();

        await client.SendFrameAsync(Encoding.UTF8.GetBytes("{\"version\":1,\"requestId\":\"r1\",\"operation\":\"ReloadPolicy\",\"userSid\":\"S-1-5-18\",\"sessionId\":0}"));
        var response = await client.ReadResponseAsync<NoData>(Wait);

        Assert.False(response.Ok);
        Assert.Equal(IpcErrorCode.BadRequest, response.Error!.Code);
        Assert.Empty(server.Handler.Calls);
    }

    // ---- flood from one SID ---------------------------------------------------------------------------------------------

    // Sixty concurrent GetStatus from one SID on the real clock: the handler sees at most the 20-token burst plus what the
    // 2/s refill grants while the flood lasts; everything else is RATE_LIMITED, BUSY or never got an instance.
    [Fact]
    public async Task ConcurrentFlood_SingleSid_HandlerCallsBoundedByBurstPlusRefill_ServerHealthyAfter()
    {
        await using var server = await TestPipeServer.StartAsync(ioTimeout: IpcProtocol.Timeout, maxConcurrentSessions: 8, maxSessionsPerSid: 8);

        var clock = System.Diagnostics.Stopwatch.StartNew();
        var calls = Enumerable.Range(0, 60).Select(i => Task.Run(async () =>
        {
            try
            {
                var response = await server.CallAsync<StatusDto>(TestPipeServer.Request(IpcOperation.GetStatus, $"f{i}"));
                return response.Ok ? "ok" : response.Error!.Code.ToString();
            }
            catch (Exception ex) when (ex is TimeoutException or IOException or OperationCanceledException)
            {
                return "connect-failed";
            }
        }, TestContext.Current.CancellationToken)).ToArray();
        var results = await Task.WhenAll(calls);
        clock.Stop();

        var summary = string.Join(", ", results.GroupBy(r => r).Select(g => $"{g.Key}={g.Count()}"));
        var ok = results.Count(r => r == "ok");
        var allowed = 20 + (int)Math.Ceiling(clock.Elapsed.TotalSeconds * 2) + 1;
        Assert.True(ok <= allowed, $"{ok} requests reached the handler, at most {allowed} expected ({summary})");
        Assert.Equal(ok, server.Handler.Calls.Count);
        Assert.All(results, r => Assert.True(r is "ok" or "connect-failed" or nameof(IpcErrorCode.RateLimited) or nameof(IpcErrorCode.Busy), $"unexpected outcome {r} ({summary})"));

        // after the bucket refills the flood has left the server healthy
        await Task.Delay(TimeSpan.FromSeconds(1.5), TestContext.Current.CancellationToken);
        await AssertServesAsync(server);
    }

    // A burst of twelve quick, well-behaved requests (above MaxConcurrentSessions + 2 pipe instances) must not leave
    // the listener unavailable: every caller gets an answer (OK or BUSY) within the connect timeout.
    [Fact]
    public async Task ConcurrentBurstSlightlyAboveSessionCap_AllCallersAnswered_ServerHealthyAfter()
    {
        await using var server = await TestPipeServer.StartAsync(ioTimeout: IpcProtocol.Timeout, maxConcurrentSessions: 8, maxSessionsPerSid: 8);

        var calls = Enumerable.Range(0, 12).Select(i => Task.Run(async () =>
        {
            var response = await server.CallAsync<StatusDto>(TestPipeServer.Request(IpcOperation.GetStatus, $"b{i}"));
            return response.Ok ? "ok" : response.Error!.Code.ToString();
        }, TestContext.Current.CancellationToken)).ToArray();
        var outcomes = await Record.ExceptionAsync(() => Task.WhenAll(calls));

        Assert.Null(outcomes);
        Assert.All(calls.Select(c => c.Result), r => Assert.True(r is "ok" or nameof(IpcErrorCode.Busy), $"unexpected outcome {r}"));
        await AssertServesAsync(server);
    }

    // The 30 s diagnostics interval is per operation: a diagnostics flood does not block GetStatus.
    [Fact]
    public async Task DiagnosticsFlood_DoesNotStarveGetStatus()
    {
        var time = new FakeTimeProvider();
        await using var server = await TestPipeServer.StartAsync(time: time, ioTimeout: IpcProtocol.Timeout, maxSessionsPerSid: 8);

        var accepted = 0;
        var limited = 0;
        for (var i = 0; i < 10; i++)
        {
            var response = await server.CallAsync<DiagnosticsRunAcceptedDto>(TestPipeServer.Request(IpcOperation.RunApprovedDiagnostics));
            if (response.Ok)
            {
                accepted++;
            }
            else if (response.Error!.Code == IpcErrorCode.RateLimited)
            {
                limited++;
                Assert.InRange(response.Error.RetryAfterMs!.Value, 1, 30_000);
            }
        }

        Assert.Equal(1, accepted);
        Assert.Equal(9, limited);
        Assert.Equal(1, server.Handler.Calls.Count(c => c.Operation == IpcOperation.RunApprovedDiagnostics));
        Assert.True((await server.CallAsync<StatusDto>(TestPipeServer.Request(IpcOperation.GetStatus))).Ok);
    }

    // Malformed requests do not draw tokens from the bucket (they are rejected before it), so a hostile malformed stream
    // cannot burn the legitimate user's rate budget.
    [Fact]
    public async Task MalformedFlood_DoesNotConsumeRateBudget()
    {
        var time = new FakeTimeProvider();
        await using var server = await TestPipeServer.StartAsync(time: time, ioTimeout: IpcProtocol.Timeout, maxSessionsPerSid: 8);

        for (var i = 0; i < 40; i++)
        {
            await using var client = await server.ConnectAsync();
            await client.SendFrameAsync(Encoding.UTF8.GetBytes("{not json"));
            Assert.Equal(IpcErrorCode.BadRequest, (await client.ReadResponseAsync<NoData>(Wait)).Error!.Code);
        }

        for (var i = 0; i < 20; i++)
        {
            Assert.True((await server.CallAsync<StatusDto>(TestPipeServer.Request(IpcOperation.GetStatus))).Ok, $"request {i + 1} of the burst");
        }

        Assert.Equal(20, server.Handler.Calls.Count);
    }

    // ---- connections beyond the instance cap ----------------------------------------------------------------------------

    // Far more silent connections than the pipe's instance limit (MaxConcurrentSessions + 2): the excess cannot connect or
    // is answered BUSY, nothing reaches the handler, and once the hostile clients go the pipe serves again within a bounded time.
    [Fact]
    public async Task ConnectionFlood_BeyondInstanceCap_ServerRecoversAfterFlood()
    {
        await using var server = await TestPipeServer.StartAsync(ioTimeout: TimeSpan.FromSeconds(2), maxConcurrentSessions: 2, maxSessionsPerSid: 2);
        var holders = new List<RawPipeClient>();
        var rejectedAtConnect = 0;
        try
        {
            for (var i = 0; i < 12; i++)
            {
                try
                {
                    holders.Add(await RawPipeClient.ConnectAsync(server.PipeName, TimeSpan.FromMilliseconds(150)));
                }
                catch (Exception ex) when (ex is TimeoutException or IOException or UnauthorizedAccessException)
                {
                    rejectedAtConnect++;
                }
            }

            // 2 sessions + 2 spare instances (including the listener) is the hard ceiling of the pipe
            Assert.InRange(holders.Count, 1, 4);
            Assert.True(rejectedAtConnect >= 8, $"only {rejectedAtConnect} of 12 connections were refused");
            Assert.Empty(server.Handler.Calls);
        }
        finally
        {
            foreach (var holder in holders)
            {
                await holder.DisposeAsync();
            }
        }

        // the hostile clients are gone: the listener must be back promptly (a creation backoff of seconds is a stall)
        var recovery = System.Diagnostics.Stopwatch.StartNew();
        var served = false;
        while (!served && recovery.Elapsed < TimeSpan.FromSeconds(20))
        {
            try
            {
                served = (await server.CallAsync<StatusDto>(TestPipeServer.Request(IpcOperation.GetStatus))).Ok;
            }
            catch (Exception ex) when (ex is TimeoutException or IOException)
            {
                await Task.Delay(100, TestContext.Current.CancellationToken);
            }
        }

        Assert.True(served, "the server did not serve a well-behaved client within 20 s after a connection flood");
        Assert.True(recovery.Elapsed < TimeSpan.FromSeconds(3), $"listener unavailable for {recovery.Elapsed} after the flood ended (audit: {string.Join(", ", server.Audit.Events.Select(e => e.Kind))})");
        Assert.DoesNotContain(server.Audit.Events, e => e.Kind == IpcAuditKind.ListenerSquatted);
    }

    // Silent clients that fill every session are closed by the deadline, one after the other, so a legitimate client is
    // served as soon as a slot frees.
    [Fact]
    public async Task SilentHoldersFillAllSessions_LegitimateClientServedAfterDeadline()
    {
        await using var server = await TestPipeServer.StartAsync(ioTimeout: TimeSpan.FromSeconds(1), maxConcurrentSessions: 3, maxSessionsPerSid: 3);
        var holders = new List<RawPipeClient>();
        try
        {
            for (var i = 0; i < 3; i++)
            {
                holders.Add(await server.ConnectAsync());
            }

            var served = false;
            for (var attempt = 0; attempt < 40 && !served; attempt++)
            {
                try
                {
                    served = (await server.CallAsync<StatusDto>(TestPipeServer.Request(IpcOperation.GetStatus))).Ok;
                }
                catch (Exception ex) when (ex is TimeoutException or IOException)
                {
                    // no instance free yet
                }

                if (!served)
                {
                    await Task.Delay(250, TestContext.Current.CancellationToken);
                }
            }

            Assert.True(served);
            foreach (var holder in holders)
            {
                Assert.True(await holder.WaitForServerCloseAsync(Wait), "a silent holder was never closed by the deadline");
            }
        }
        finally
        {
            foreach (var holder in holders)
            {
                await holder.DisposeAsync();
            }
        }
    }

    // ---- impersonation levels -------------------------------------------------------------------------------------------

    // Identification (the UI client's level) is covered elsewhere; Impersonation and Delegation tokens are also accepted and
    // identify the same caller.
    [Theory]
    [InlineData(TokenImpersonationLevel.Impersonation)]
    [InlineData(TokenImpersonationLevel.Delegation)]
    public async Task ClientAtImpersonationOrDelegationLevel_Served_CallerIdentifiedFromToken(TokenImpersonationLevel level)
    {
        using var identity = WindowsIdentity.GetCurrent();
        await using var server = await TestPipeServer.StartAsync();
        await using var pipe = new NamedPipeClientStream(".", server.PipeName, PipeDirection.InOut, PipeOptions.Asynchronous, level);
        await pipe.ConnectAsync(3000, TestContext.Current.CancellationToken);

        await IpcFrameCodec.WriteFrameAsync(pipe, IpcJson.SerializeRequest(TestPipeServer.Request(IpcOperation.GetStatus)), int.MaxValue, TestContext.Current.CancellationToken);
        var payload = await IpcFrameCodec.ReadFrameAsync(pipe, IpcProtocol.MaxResponseBytes, TestContext.Current.CancellationToken);

        Assert.True(IpcJson.DeserializeResponse<StatusDto>(payload!).Ok);
        Assert.Equal(identity.User!.Value, Assert.Single(server.Handler.Calls).Caller.UserSid);
    }

    // An Anonymous-level client cannot be identified: the server refuses it (never serves it, never reaches the handler)
    // and keeps serving everyone else.
    [Fact]
    public async Task ClientAtAnonymousLevel_NeverReachesHandler_ServerKeepsServing()
    {
        await using var server = await TestPipeServer.StartAsync();

        await using (var pipe = new NamedPipeClientStream(".", server.PipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Anonymous))
        {
            await pipe.ConnectAsync(3000, TestContext.Current.CancellationToken);
            await IpcFrameCodec.WriteFrameAsync(pipe, IpcJson.SerializeRequest(TestPipeServer.Request(IpcOperation.GetStatus)), int.MaxValue, TestContext.Current.CancellationToken);
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
            cts.CancelAfter(Wait);
            byte[]? payload = null;
            try
            {
                payload = await IpcFrameCodec.ReadFrameAsync(pipe, IpcProtocol.MaxResponseBytes, cts.Token);
            }
            catch (IOException)
            {
                // closed without an answer is also a refusal
            }

            if (payload is not null)
            {
                Assert.Equal(IpcErrorCode.AccessDenied, IpcJson.DeserializeResponse<NoData>(payload).Error!.Code);
            }
        }

        Assert.Empty(server.Handler.Calls);
        await AssertServesAsync(server);
    }

    // ---- remote names ---------------------------------------------------------------------------------------------------

    // T15 through other names of this machine (the existing test covers "localhost"): the machine name and the IPv4 loopback
    // address reach the pipe only through SMB, which PIPE_REJECT_REMOTE_CLIENTS refuses.
    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("%MACHINE%")]
    public async Task RemoteName_NotLocalDot_Denied_LocalStillServed(string host)
    {
        var target = host == "%MACHINE%" ? Environment.MachineName : host;
        await AssertSmbToPlainPipeWorksOrSkipAsync(target);
        await using var server = await TestPipeServer.StartAsync();

        await using var remote = new NamedPipeClientStream(target, server.PipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
        var ex = await Record.ExceptionAsync(() => remote.ConnectAsync(3000, TestContext.Current.CancellationToken));

        Assert.True(ex is UnauthorizedAccessException or IOException or TimeoutException, $"unexpected outcome: {ex?.GetType().Name ?? "connected"}");
        Assert.False(remote.IsConnected);
        Assert.Empty(server.Handler.Calls);
        await AssertServesAsync(server);
    }

    // ---- helpers --------------------------------------------------------------------------------------------------------

    private static async Task AssertServesAsync(TestPipeServer server)
    {
        // the previous hostile session may still hold a slot for a moment: retry on BUSY only
        IpcResponse<StatusDto>? response = null;
        for (var attempt = 0; attempt < 30; attempt++)
        {
            response = await server.CallAsync<StatusDto>(TestPipeServer.Request(IpcOperation.GetStatus, "control"));
            if (response.Ok || response.Error?.Code != IpcErrorCode.Busy)
            {
                break;
            }

            await Task.Delay(100, TestContext.Current.CancellationToken);
        }

        Assert.True(response!.Ok, $"well-behaved client was not served: {response.Error?.Code}");
        Assert.Equal(server.Handler.Status.ServiceState, response.Data!.ServiceState);
    }

    private static async Task AssertSmbToPlainPipeWorksOrSkipAsync(string host)
    {
        var name = $"CompanyX.NetworkTrafficManager.test.{Guid.NewGuid():N}";
        await using var plain = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        var accept = plain.WaitForConnectionAsync(TestContext.Current.CancellationToken);
        await using var client = new NamedPipeClientStream(host, name, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
        var ex = await Record.ExceptionAsync(() => client.ConnectAsync(3000, TestContext.Current.CancellationToken));
        if (ex is not null)
        {
            Assert.Skip($"SMB access to a plain pipe via '{host}' is unavailable on this machine ({ex.GetType().Name}); remote rejection cannot be demonstrated.");
        }

        await accept.WaitAsync(TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken);
    }
}
