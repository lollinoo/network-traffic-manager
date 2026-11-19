using System.Buffers.Binary;
using System.Diagnostics;
using System.IO.Pipes;
using System.Reflection;
using System.Text;
using Ntm.Contracts;
using Ntm.Ui.Ipc;

namespace Ntm.Ipc.SecurityTests.Unit;

// M5 / FR-11: the UI client has five operations, no admin path, and trusts the server only after verifying it (T14).
public sealed class ClientSurfaceTests
{
    private const string AcceptedJson = """{"runId":"r1","joinedRunningRun":false}""";
    private static readonly TimeSpan Short = TimeSpan.FromMilliseconds(400);
    private static readonly TimeSpan Long = TimeSpan.FromSeconds(10);

    [Fact]
    public void INtmServiceClient_HasExactlyFiveOperations_AndNoReloadPolicy()
    {
        var methods = typeof(INtmServiceClient).GetMethods().Select(m => m.Name).Order().ToArray();

        Assert.Equal(
            ["ExportDiagnosticReportAsync", "GetRecentEventsAsync", "GetSnapshotSummaryAsync", "GetStatusAsync", "RunApprovedDiagnosticsAsync"],
            methods);
        Assert.Empty(typeof(INtmServiceClient).GetProperties());
        Assert.Empty(typeof(INtmServiceClient).GetEvents());
        Assert.DoesNotContain(methods, n => n.Contains("Reload", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void NtmPipeClient_PublicSurface_IsTheInterfaceOnly_AndNothingNamedReload()
    {
        var publicMethods = typeof(NtmPipeClient).GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.DeclaredOnly)
            .Select(m => m.Name).Order().ToArray();
        var interfaceMethods = typeof(INtmServiceClient).GetMethods().Select(m => m.Name).Order().ToArray();
        Assert.Equal(interfaceMethods, publicMethods);

        // every member of the type, its nested types and the compiler state machines
        const BindingFlags All = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly;
        var names = new List<string>();
        void Collect(Type type)
        {
            names.Add(type.Name);
            names.AddRange(type.GetMembers(All).Select(m => m.Name));
            foreach (var nested in type.GetNestedTypes(BindingFlags.Public | BindingFlags.NonPublic))
            {
                Collect(nested);
            }
        }

        Collect(typeof(NtmPipeClient));
        Assert.DoesNotContain(names, n => n.Contains("Reload", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void NtmServiceException_CarriesFailureCodeAndRetryAfter_NoServerText()
    {
        var inner = new IOException("secret detail");
        var ex = new NtmServiceException(NtmClientFailure.Busy, IpcErrorCode.Busy, TimeSpan.FromSeconds(2), inner);

        Assert.Equal(NtmClientFailure.Busy, ex.Failure);
        Assert.Equal(IpcErrorCode.Busy, ex.ServerError);
        Assert.Equal(TimeSpan.FromSeconds(2), ex.RetryAfter);
        Assert.Same(inner, ex.InnerException);
        Assert.Equal("Busy", ex.Message);
        Assert.Null(new NtmServiceException(NtmClientFailure.NotRunning).ServerError);
    }

    [Fact]
    public async Task GetStatusAsync_UnknownPipeName_NotRunningWithinTimeout()
    {
        var verifier = new StubVerifier(AuthenticityVerdict.Authentic);
        var client = new NtmPipeClient($"CompanyX.NetworkTrafficManager.test.{Guid.NewGuid():N}", verifier, Short, Long);

        var clock = Stopwatch.StartNew();
        var ex = await Assert.ThrowsAsync<NtmServiceException>(() => client.GetStatusAsync(TestContext.Current.CancellationToken));

        Assert.Equal(NtmClientFailure.NotRunning, ex.Failure);
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(5), $"took {clock.Elapsed}");
        Assert.Equal(0, verifier.Calls);
    }

    [Theory]
    [InlineData("NotInstalled", NtmClientFailure.NotInstalled)]
    [InlineData("NotRunning", NtmClientFailure.NotRunning)]
    public async Task AnyCall_ServiceNotInstalledOrStopped_FailsFastWithoutConnecting(string availabilityName, NtmClientFailure expected)
    {
        // the availability enum is internal, so the public theory method carries its name
        var probe = new StubProbe(Enum.Parse<ServiceAvailability>(availabilityName));
        var verifier = new StubVerifier(AuthenticityVerdict.Authentic);
        // the pipe is absent and the connect budget is long: connecting would block for all of it
        var client = new NtmPipeClient($"CompanyX.NetworkTrafficManager.test.{Guid.NewGuid():N}", verifier, Long, Long, probe);

        var clock = Stopwatch.StartNew();
        var ex = await Assert.ThrowsAsync<NtmServiceException>(() => client.GetStatusAsync(TestContext.Current.CancellationToken));

        Assert.Equal(expected, ex.Failure);
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(2), $"took {clock.Elapsed}");
        Assert.Equal(1, probe.Calls);
        Assert.Equal(0, verifier.Calls);
    }

    [Fact]
    public async Task GetStatusAsync_ServiceRunningButPipeAbsent_WaitsTheConnectBudgetThenNotRunning()
    {
        var probe = new StubProbe(ServiceAvailability.Running);
        var verifier = new StubVerifier(AuthenticityVerdict.Authentic);
        var client = new NtmPipeClient($"CompanyX.NetworkTrafficManager.test.{Guid.NewGuid():N}", verifier, Short, Long, probe);

        var clock = Stopwatch.StartNew();
        var ex = await Assert.ThrowsAsync<NtmServiceException>(() => client.GetStatusAsync(TestContext.Current.CancellationToken));

        Assert.Equal(NtmClientFailure.NotRunning, ex.Failure);
        Assert.True(clock.Elapsed >= TimeSpan.FromMilliseconds(300), $"gave up after {clock.Elapsed}");
        Assert.Equal(0, verifier.Calls);
    }

    [Theory]
    [InlineData("Running")]
    [InlineData("Unknown")]
    public async Task Call_ServiceRunningOrStateUnknown_ConnectsAndLeavesTheVerdictToTheVerifier(string availabilityName)
    {
        var probe = new StubProbe(Enum.Parse<ServiceAvailability>(availabilityName));
        var verifier = new StubVerifier(AuthenticityVerdict.Authentic);
        await using var server = new FakeServer((r, s) => WriteRaw(s, Reply(r, AcceptedJson)));
        var client = new NtmPipeClient(server.Name, verifier, Long, Long, probe);

        var accepted = await client.RunApprovedDiagnosticsAsync(null, TestContext.Current.CancellationToken);
        await server.Session;

        Assert.Equal("r1", accepted.RunId);
        Assert.Equal(1, probe.Calls);
        Assert.Equal(1, verifier.Calls);
    }

    [Fact]
    public async Task GetRecentEventsAsync_InvalidArgumentsAreRefusedBeforeTheServiceIsQueried()
    {
        var probe = new StubProbe(ServiceAvailability.NotInstalled);
        var client = new NtmPipeClient(
            $"CompanyX.NetworkTrafficManager.test.{Guid.NewGuid():N}", new StubVerifier(AuthenticityVerdict.Authentic), Long, Long, probe);

        var ex = await Assert.ThrowsAsync<NtmServiceException>(() => client.GetRecentEventsAsync(0, 10, TestContext.Current.CancellationToken));

        Assert.Equal(IpcErrorCode.BadRequest, ex.ServerError);
        Assert.Equal(0, probe.Calls);
    }

    [Fact]
    public void ScmProbe_ServiceThatDoesNotExist_IsNotInstalled()
    {
        var probe = new ScmServiceAvailabilityProbe($"NtmNoSuchService{Guid.NewGuid():N}");

        Assert.Equal(ServiceAvailability.NotInstalled, probe.Query());
    }

    [Fact]
    public void ScmProbe_InstalledRunningService_IsRunning()
    {
        // the Windows Event Log service is always installed and running; the query is read-only
        Assert.Equal(ServiceAvailability.Running, new ScmServiceAvailabilityProbe("EventLog").Query());
    }

    [Fact]
    public async Task ProductionClient_ServiceNotInstalledOnThisMachine_FailsFastNotInstalled()
    {
        Assert.SkipUnless(
            new ScmServiceAvailabilityProbe(IpcProtocol.ServiceName).Query() == ServiceAvailability.NotInstalled,
            "The service is installed on this machine; the production client would talk to it.");

        var clock = Stopwatch.StartNew();
        var ex = await Assert.ThrowsAsync<NtmServiceException>(() => new NtmPipeClient().GetStatusAsync(TestContext.Current.CancellationToken));

        Assert.Equal(NtmClientFailure.NotInstalled, ex.Failure);
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(2), $"took {clock.Elapsed}");
    }

    [Theory]
    [InlineData("NotInstalled", NtmClientFailure.NotInstalled)]
    [InlineData("NotRunning", NtmClientFailure.NotRunning)]
    [InlineData("WrongSession", NtmClientFailure.NotAuthentic)]
    [InlineData("WrongProcess", NtmClientFailure.NotAuthentic)]
    [InlineData("UntrustedBinaryPath", NtmClientFailure.NotAuthentic)]
    [InlineData("UntrustedAccount", NtmClientFailure.NotAuthentic)]
    [InlineData("UntrustedOwner", NtmClientFailure.NotAuthentic)]
    [InlineData("QueryFailed", NtmClientFailure.NotAuthentic)]
    public async Task AnyCall_VerifierRejects_FailureMapped_AndNoByteIsWritten(string verdictName, NtmClientFailure expected)
    {
        // the verdict enum is internal, so the public theory method carries its name
        var verifier = new StubVerifier(Enum.Parse<AuthenticityVerdict>(verdictName));
        await using var server = new FakeServer((_, _) => Task.CompletedTask);
        var client = new NtmPipeClient(server.Name, verifier, Long, Long);

        var ex = await Assert.ThrowsAsync<NtmServiceException>(() => client.GetStatusAsync(TestContext.Current.CancellationToken));
        await server.Session;

        Assert.Equal(expected, ex.Failure);
        Assert.Equal(1, verifier.Calls);
        Assert.True(verifier.WasConnected);
        // the server saw a connection that closed without a single byte
        Assert.Equal(0, server.BytesReceived);
        Assert.Null(server.Request);
    }

    [Fact]
    public async Task EachOperation_SendsOnlyItsOwnOperationAndParameters()
    {
        var seen = new List<IpcRequest>();
        var verifier = new StubVerifier(AuthenticityVerdict.Authentic);

        async Task<T> Run<T>(string json, Func<NtmPipeClient, Task<T>> call)
        {
            await using var server = new FakeServer((r, s) => WriteRaw(s, Reply(r, json)));
            var result = await call(new NtmPipeClient(server.Name, verifier, Long, Long));
            await server.Session;
            seen.Add(server.Request!);
            return result;
        }

        var ct = TestContext.Current.CancellationToken;
        var accepted = await Run(AcceptedJson, c => c.RunApprovedDiagnosticsAsync(["dns_probe", "tcp-1"], ct));
        await Run("""{"items":[],"nextCursor":4}""", c => c.GetRecentEventsAsync(10, 25, ct));
        await Run("""{"capturedUtc":"2026-11-19T10:00:00+00:00","ipv4RouteCount":1,"ipv6RouteCount":2}""", c => c.GetSnapshotSummaryAsync(ct));

        Assert.Equal("r1", accepted.RunId);
        Assert.Collection(
            seen,
            r =>
            {
                Assert.Equal(IpcOperation.RunApprovedDiagnostics, r.Operation);
                Assert.Equal(["dns_probe", "tcp-1"], r.ProbeIds);
                Assert.Null(r.Cursor);
                Assert.Null(r.PageSize);
            },
            r =>
            {
                Assert.Equal(IpcOperation.GetRecentEvents, r.Operation);
                Assert.Equal(10, r.Cursor);
                Assert.Equal(25, r.PageSize);
                Assert.Null(r.ProbeIds);
            },
            r => Assert.Equal(IpcOperation.GetSnapshotSummary, r.Operation));
        Assert.All(seen, r =>
        {
            Assert.Equal(IpcProtocol.Version, r.Version);
            Assert.True(IpcRequestValidator.IsValidRequestId(r.RequestId));
            Assert.NotEqual(IpcOperation.ReloadPolicy, r.Operation);
        });
        Assert.Equal(seen.Count, seen.Select(r => r.RequestId).Distinct().Count());
    }

    [Fact]
    public async Task GetStatusAndExport_SendTheirOperations()
    {
        var seen = new List<IpcOperation>();
        var verifier = new StubVerifier(AuthenticityVerdict.Authentic);
        var ct = TestContext.Current.CancellationToken;

        foreach (var call in new Func<NtmPipeClient, Task>[] { c => c.GetStatusAsync(ct), c => c.ExportDiagnosticReportAsync(ct) })
        {
            // an error answer is enough: this test only records what was sent
            await using var server = new FakeServer((r, s) => WriteRaw(s, Reply(r, error: """{"code":"UNAVAILABLE"}""")));
            await Assert.ThrowsAsync<NtmServiceException>(() => call(new NtmPipeClient(server.Name, verifier, Long, Long)));
            await server.Session;
            seen.Add(server.Request!.Operation);
        }

        Assert.Equal([IpcOperation.GetStatus, IpcOperation.ExportDiagnosticReport], seen);
    }

    [Theory]
    [InlineData(0L, 10)]
    [InlineData(5L, 0)]
    [InlineData(5L, 101)]
    [InlineData(null, -1)]
    public async Task GetRecentEventsAsync_InvalidArguments_FailsFastWithoutConnecting(long? cursor, int pageSize)
    {
        var verifier = new StubVerifier(AuthenticityVerdict.Authentic);
        var client = new NtmPipeClient($"CompanyX.NetworkTrafficManager.test.{Guid.NewGuid():N}", verifier, Long, Long);

        var ex = await Assert.ThrowsAsync<NtmServiceException>(() => client.GetRecentEventsAsync(cursor, pageSize, TestContext.Current.CancellationToken));

        Assert.Equal(NtmClientFailure.ServerError, ex.Failure);
        Assert.Equal(IpcErrorCode.BadRequest, ex.ServerError);
        Assert.Equal(0, verifier.Calls);
    }

    [Theory]
    [InlineData("10.0.0.1")]
    [InlineData("a.b")]
    [InlineData("C:\\x")]
    public async Task RunApprovedDiagnosticsAsync_ProbeIdThatIsNotAnId_FailsFastWithoutConnecting(string probeId)
    {
        var verifier = new StubVerifier(AuthenticityVerdict.Authentic);
        var client = new NtmPipeClient($"CompanyX.NetworkTrafficManager.test.{Guid.NewGuid():N}", verifier, Long, Long);

        var ex = await Assert.ThrowsAsync<NtmServiceException>(() => client.RunApprovedDiagnosticsAsync([probeId], TestContext.Current.CancellationToken));

        Assert.Equal(IpcErrorCode.BadRequest, ex.ServerError);
        Assert.Equal(0, verifier.Calls);
    }

    [Theory]
    [InlineData("""{"version":2,"requestId":"{id}","ok":true,"data":{"runId":"r1","joinedRunningRun":false}}""")]
    [InlineData("""{"version":1,"requestId":"other","ok":true,"data":{"runId":"r1","joinedRunningRun":false}}""")]
    [InlineData("""{"version":1,"ok":true,"data":{"runId":"r1","joinedRunningRun":false}}""")]
    [InlineData("""{"version":1,"requestId":"{id}","ok":true}""")]
    [InlineData("""{"version":1,"requestId":"{id}","ok":true,"data":{"runId":"r1","joinedRunningRun":false},"error":{"code":"BUSY"}}""")]
    [InlineData("""{"version":1,"requestId":"{id}","ok":false}""")]
    [InlineData("""{"version":1,"requestId":"{id}","ok":false,"data":{"runId":"r1","joinedRunningRun":false}}""")]
    [InlineData("""{"version":1,"requestId":"other","ok":false,"error":{"code":"BUSY"}}""")]
    [InlineData("""{"version":1,"requestId":"{id}","ok":false,"error":{"code":"NOT_A_CODE"}}""")]
    [InlineData("""{"version":1,"requestId":"{id}","ok":true,"data":{"runId":"r1","joinedRunningRun":false,"host":"x"}}""")]
    [InlineData("not json")]
    public async Task Call_MalformedOrInconsistentResponse_ProtocolMismatch(string responseTemplate)
    {
        await using var server = new FakeServer((r, s) => WriteRaw(s, responseTemplate.Replace("{id}", r.RequestId, StringComparison.Ordinal)));
        var client = new NtmPipeClient(server.Name, new StubVerifier(AuthenticityVerdict.Authentic), Long, Long);

        var ex = await Assert.ThrowsAsync<NtmServiceException>(() => client.RunApprovedDiagnosticsAsync(null, TestContext.Current.CancellationToken));

        Assert.Equal(NtmClientFailure.ProtocolMismatch, ex.Failure);
    }

    [Fact]
    public async Task Call_ErrorResponseWithoutRequestId_IsAServerError()
    {
        await using var server = new FakeServer((_, s) => WriteRaw(s, """{"version":1,"ok":false,"error":{"code":"ACCESS_DENIED"}}"""));
        var client = new NtmPipeClient(server.Name, new StubVerifier(AuthenticityVerdict.Authentic), Long, Long);

        var ex = await Assert.ThrowsAsync<NtmServiceException>(() => client.GetStatusAsync(TestContext.Current.CancellationToken));

        Assert.Equal(NtmClientFailure.ServerError, ex.Failure);
        Assert.Equal(IpcErrorCode.AccessDenied, ex.ServerError);
        Assert.Null(ex.RetryAfter);
    }

    [Theory]
    [InlineData("BUSY", IpcErrorCode.Busy, NtmClientFailure.Busy, 1500)]
    [InlineData("RATE_LIMITED", IpcErrorCode.RateLimited, NtmClientFailure.ServerError, 2000)]
    [InlineData("UNAVAILABLE", IpcErrorCode.Unavailable, NtmClientFailure.ServerError, null)]
    [InlineData("INTERNAL_ERROR", IpcErrorCode.InternalError, NtmClientFailure.ServerError, null)]
    public async Task Call_OkFalse_MapsCodeAndKeepsRetryAfter(string wire, IpcErrorCode code, NtmClientFailure failure, int? retryMs)
    {
        var error = retryMs is null ? $$"""{"code":"{{wire}}"}""" : $$"""{"code":"{{wire}}","retryAfterMs":{{retryMs}}}""";
        await using var server = new FakeServer((r, s) => WriteRaw(s, Reply(r, error: error)));
        var client = new NtmPipeClient(server.Name, new StubVerifier(AuthenticityVerdict.Authentic), Long, Long);

        var ex = await Assert.ThrowsAsync<NtmServiceException>(() => client.GetStatusAsync(TestContext.Current.CancellationToken));

        Assert.Equal(failure, ex.Failure);
        Assert.Equal(code, ex.ServerError);
        Assert.Equal(retryMs is { } ms ? TimeSpan.FromMilliseconds(ms) : null, ex.RetryAfter);
    }

    [Fact]
    public async Task Call_ResponseFrameAboveOneMebibyte_ProtocolMismatch()
    {
        await using var server = new FakeServer(async (_, s) =>
        {
            var header = new byte[IpcFrameCodec.HeaderSize];
            BinaryPrimitives.WriteInt32LittleEndian(header, IpcProtocol.MaxResponseBytes + 1);
            await s.WriteAsync(header);
            await s.FlushAsync();
        });
        var client = new NtmPipeClient(server.Name, new StubVerifier(AuthenticityVerdict.Authentic), Long, Long);

        var ex = await Assert.ThrowsAsync<NtmServiceException>(() => client.GetStatusAsync(TestContext.Current.CancellationToken));

        Assert.Equal(NtmClientFailure.ProtocolMismatch, ex.Failure);
    }

    [Fact]
    public async Task Call_ServerClosesWithoutAnswering_ProtocolMismatch()
    {
        await using var server = new FakeServer((_, s) => s.DisposeAsync().AsTask());
        var client = new NtmPipeClient(server.Name, new StubVerifier(AuthenticityVerdict.Authentic), Long, Long);

        var ex = await Assert.ThrowsAsync<NtmServiceException>(() => client.GetStatusAsync(TestContext.Current.CancellationToken));

        Assert.Equal(NtmClientFailure.ProtocolMismatch, ex.Failure);
    }

    [Fact]
    public async Task Call_ServerNeverAnswers_TimeoutWithinCallDeadline()
    {
        await using var server = new FakeServer((_, _) => Task.Delay(Timeout.InfiniteTimeSpan, TestContext.Current.CancellationToken));
        var client = new NtmPipeClient(server.Name, new StubVerifier(AuthenticityVerdict.Authentic), Long, Short);

        var clock = Stopwatch.StartNew();
        var ex = await Assert.ThrowsAsync<NtmServiceException>(() => client.GetStatusAsync(TestContext.Current.CancellationToken));

        Assert.Equal(NtmClientFailure.Timeout, ex.Failure);
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(5), $"took {clock.Elapsed}");
    }

    [Fact]
    public async Task Call_CallerCancels_OperationCanceledNotTimeout()
    {
        await using var server = new FakeServer((_, _) => Task.Delay(Timeout.InfiniteTimeSpan, TestContext.Current.CancellationToken));
        var client = new NtmPipeClient(server.Name, new StubVerifier(AuthenticityVerdict.Authentic), Long, Long);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        cts.CancelAfter(Short);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.GetStatusAsync(cts.Token));
    }

    // {"version":1,"requestId":..,"ok":true,"data":..} or the error form, built as text so malformed shapes stay possible
    private static string Reply(IpcRequest request, string? data = null, string? error = null) =>
        error is null
            ? $$"""{"version":1,"requestId":"{{request.RequestId}}","ok":true,"data":{{data}}}"""
            : $$"""{"version":1,"requestId":"{{request.RequestId}}","ok":false,"error":{{error}}}""";

    private static async Task WriteRaw(Stream stream, string json)
    {
        await IpcFrameCodec.WriteFrameAsync(stream, Encoding.UTF8.GetBytes(json), IpcProtocol.MaxResponseBytes, CancellationToken.None);
    }

    private sealed class StubVerifier(AuthenticityVerdict verdict) : IServerAuthenticityVerifier
    {
        public int Calls { get; private set; }

        public bool WasConnected { get; private set; }

        public AuthenticityVerdict Verify(NamedPipeClientStream connectedPipe)
        {
            Calls++;
            WasConnected = connectedPipe.IsConnected;
            return verdict;
        }
    }

    private sealed class StubProbe(ServiceAvailability availability) : IServiceAvailabilityProbe
    {
        public int Calls { get; private set; }

        public ServiceAvailability Query()
        {
            Calls++;
            return availability;
        }
    }

    // one-shot raw server: accepts a single client, records the request frame (if any), runs the responder, then waits for the client to close
    private sealed class FakeServer : IAsyncDisposable
    {
        private readonly NamedPipeServerStream _pipe;
        private readonly CancellationTokenSource _stop = new(Long);

        public FakeServer(Func<IpcRequest, Stream, Task> respond)
        {
            Name = $"CompanyX.NetworkTrafficManager.test.{Guid.NewGuid():N}";
            _pipe = new NamedPipeServerStream(Name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
            Session = RunAsync(respond);
        }

        public string Name { get; }

        public Task Session { get; }

        public int BytesReceived { get; private set; }

        public IpcRequest? Request { get; private set; }

        public async ValueTask DisposeAsync()
        {
            await _stop.CancelAsync();
            try
            {
                await Session;
            }
            catch (OperationCanceledException)
            {
                // stopped on purpose
            }

            await _pipe.DisposeAsync();
            _stop.Dispose();
        }

        private async Task RunAsync(Func<IpcRequest, Stream, Task> respond)
        {
            try
            {
                await _pipe.WaitForConnectionAsync(_stop.Token);
                var frame = await IpcFrameCodec.ReadFrameAsync(_pipe, IpcProtocol.MaxRequestBytes, _stop.Token);
                if (frame is not null)
                {
                    BytesReceived = frame.Length + IpcFrameCodec.HeaderSize;
                    Request = IpcJson.DeserializeRequest(frame);
                    // a responder that never answers must not outlive the test
                    await respond(Request, _pipe).WaitAsync(_stop.Token);
                }

                // the client closes after its answer (or its refusal): wait for EOF so unread data is not lost
                _ = await _pipe.ReadAsync(new byte[1], _stop.Token);
            }
            catch (Exception ex) when (ex is IOException or OperationCanceledException or ObjectDisposedException)
            {
                // the client went away or the test is over
            }
        }
    }
}
