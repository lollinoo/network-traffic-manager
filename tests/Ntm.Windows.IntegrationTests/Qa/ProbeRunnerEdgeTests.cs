using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Ntm.Core.Inventory;
using Ntm.Core.Policy;
using Ntm.Core.Probes;
using Ntm.Windows.Probes;

namespace Ntm.Windows.IntegrationTests.Qa;

// Hostile-network edge cases for the probe stack. 127.0.0.1 listeners (and the reserved .invalid TLD) only: no real host is contacted.
[Trait("Category", "Integration")]
public class ProbeRunnerEdgeTests
{
    private static readonly TimeSpan Generous = TimeSpan.FromSeconds(15);

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static ProbeTarget Target(
        ProbeProtocol protocol, string host, int port, string id = "t1", bool viaProxy = false,
        ExecutionContextKind context = ExecutionContextKind.Service) =>
        new(id, PrefixOwner.X, protocol, host, port, protocol == ProbeProtocol.Https ? "/" : "", context,
            ProbeExpectation.Reachable, viaProxy);

    private static ProbeRunner Runner() => new(ExecutionContextKind.Service, TimeProvider.System);

    private static ProbeRequest Request(
        ProbeProtocol protocol, string host, int port, TimeSpan? timeout = null, ProxyEndpoint? proxy = null,
        string id = "t1") =>
        new(Target(protocol, host, port, id, viaProxy: proxy is not null), timeout ?? Generous, proxy);

    private static X509Certificate2 SelfSigned(string cn, string dnsName, DateTimeOffset from, DateTimeOffset to)
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest($"CN={cn}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(dnsName);
        san.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(san.Build());
        using var ephemeral = request.CreateSelfSigned(from, to);
        // Schannel needs an in-memory key; the certificate is never added to any store.
        return X509CertificateLoader.LoadPkcs12(ephemeral.Export(X509ContentType.Pfx), null);
    }

    private static async Task<string> ReadHeadAsync(Stream stream, CancellationToken ct)
    {
        var head = new StringBuilder();
        var one = new byte[1];
        while (!head.ToString().EndsWith("\r\n\r\n", StringComparison.Ordinal))
        {
            if (await stream.ReadAsync(one, ct) == 0)
            {
                break;
            }

            head.Append((char)one[0]);
            if (head.Length > 64 * 1024)
            {
                break;
            }
        }

        return head.ToString();
    }

    private static Task WriteAsync(Stream stream, string text, CancellationToken ct) =>
        stream.WriteAsync(Encoding.ASCII.GetBytes(text), ct).AsTask();

    private static string Response(int status, string reason, params string[] headers) =>
        $"HTTP/1.1 {status} {reason}\r\n{string.Concat(headers.Select(h => h + "\r\n"))}Content-Length: 0\r\nConnection: close\r\n\r\n";

    // Accepts connections on 127.0.0.1 and hands each to a script. Counts connections; never replies on its own.
    private sealed class ScriptedServer : IAsyncDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _stop = new();
        private readonly Func<TcpClient, CancellationToken, Task> _script;
        private readonly ConcurrentBag<Task> _handlers = [];
        private readonly Task _loop;
        private int _connections;

        public ScriptedServer(Func<TcpClient, CancellationToken, Task> script)
        {
            _script = script;
            _listener.Start();
            _loop = Task.Run(AcceptLoopAsync, CancellationToken.None);
        }

        public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

        public int Connections => Volatile.Read(ref _connections);

        private async Task AcceptLoopAsync()
        {
            try
            {
                while (!_stop.IsCancellationRequested)
                {
                    var client = await _listener.AcceptTcpClientAsync(_stop.Token);
                    Interlocked.Increment(ref _connections);
                    _handlers.Add(Task.Run(() => HandleAsync(client), CancellationToken.None));
                }
            }
            catch (Exception ex) when (ex is OperationCanceledException or SocketException or ObjectDisposedException)
            {
                // listener stopped
            }
        }

        private async Task HandleAsync(TcpClient client)
        {
            using (client)
            {
                try
                {
                    await _script(client, _stop.Token);
                }
                catch (Exception ex) when (ex is OperationCanceledException or IOException or SocketException
                    or ObjectDisposedException or AuthenticationException or InvalidOperationException)
                {
                    // the client aborted; expected for hostile scenarios
                }
            }
        }

        public async ValueTask DisposeAsync()
        {
            await _stop.CancelAsync();
            _listener.Stop();
            await _loop;
            await Task.WhenAll(_handlers.ToArray().Select(async t =>
            {
                try
                {
                    await t.WaitAsync(TimeSpan.FromSeconds(5));
                }
                catch (TimeoutException)
                {
                    // a stuck script must not hang the suite
                }
            }));
            _stop.Dispose();
        }
    }

    private static (TcpListener Listener, int Port) FreeClosedPort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return (listener, port);
    }

    private static async Task<HttpResponseMessage> SendPlainAsync(SocketsHttpHandler handler, Uri uri, CancellationToken ct)
    {
        using var invoker = new HttpMessageInvoker(handler, disposeHandler: true);
        using var request = new HttpRequestMessage(HttpMethod.Get, uri);
        return await invoker.SendAsync(request, ct);
    }

    // ---------- TLS failures (strict validation, no validation callback anywhere) ----------

    public static TheoryData<string> BadCertificates => new() { "expired", "not-yet-valid", "wrong-host", "self-signed" };

    [Theory]
    [MemberData(nameof(BadCertificates))]
    public async Task RunAsync_UntrustedOrInvalidCertificate_TlsValidationFailedAndNoRequestSent(string kind)
    {
        var now = DateTimeOffset.UtcNow;
        using var cert = kind switch
        {
            "expired" => SelfSigned("127.0.0.1", "127.0.0.1", now.AddDays(-30), now.AddDays(-1)),
            "not-yet-valid" => SelfSigned("127.0.0.1", "127.0.0.1", now.AddDays(1), now.AddDays(30)),
            "wrong-host" => SelfSigned("other.example", "other.example", now.AddMinutes(-5), now.AddDays(1)),
            _ => SelfSigned("127.0.0.1", "127.0.0.1", now.AddMinutes(-5), now.AddDays(1)),
        };
        var requestBytes = 0;
        await using var server = new ScriptedServer(async (client, ct) =>
        {
            await using var ssl = new SslStream(client.GetStream());
            await ssl.AuthenticateAsServerAsync(cert);
            var buffer = new byte[1];
            requestBytes += await ssl.ReadAsync(buffer, ct);
        });

        var result = await Runner().RunAsync(Request(ProbeProtocol.Https, "127.0.0.1", server.Port), Ct);

        Assert.Equal(ProbeOutcome.TlsValidationFailed, result.Outcome);
        Assert.Null(result.HttpStatus);
        Assert.Equal(0, requestBytes);
    }

    [Fact]
    public async Task RunAsync_PlainHttpServerOnTlsPort_TlsValidationFailed()
    {
        await using var server = new ScriptedServer(async (client, ct) =>
        {
            var stream = client.GetStream();
            var hello = new byte[5];
            _ = await stream.ReadAsync(hello, ct);
            await WriteAsync(stream, Response(400, "Bad Request"), ct);
        });

        var result = await Runner().RunAsync(Request(ProbeProtocol.Https, "127.0.0.1", server.Port), Ct);

        Assert.Equal(ProbeOutcome.TlsValidationFailed, result.Outcome);
        Assert.Null(result.HttpStatus);
    }

    [Fact]
    public async Task RunAsync_ServerResetsAfterClientHello_SymptomOutcomeNotAsserted2xx()
    {
        await using var server = new ScriptedServer(async (client, ct) =>
        {
            var hello = new byte[5];
            _ = await client.GetStream().ReadAsync(hello, ct);
            client.Client.LingerState = new LingerOption(true, 0);
            client.Close();
        });

        var result = await Runner().RunAsync(Request(ProbeProtocol.Https, "127.0.0.1", server.Port), Ct);

        // A RST mid-handshake is a transport symptom: never success, never a redirect/HTTP status, never a timeout.
        Assert.NotEqual(ProbeOutcome.ProbeOk, result.Outcome);
        Assert.Contains(
            result.Outcome,
            new[] { ProbeOutcome.TlsValidationFailed, ProbeOutcome.HttpProtocolAnomaly, ProbeOutcome.ProbeError });
        Assert.Null(result.HttpStatus);
    }

    [Fact]
    public async Task RunAsync_ServerClosesGracefullyBeforeHandshake_NotOkAndNotTimeout()
    {
        await using var server = new ScriptedServer((client, _) =>
        {
            client.Close();
            return Task.CompletedTask;
        });

        var result = await Runner().RunAsync(Request(ProbeProtocol.Https, "127.0.0.1", server.Port), Ct);

        Assert.Contains(
            result.Outcome,
            new[] { ProbeOutcome.TlsValidationFailed, ProbeOutcome.HttpProtocolAnomaly, ProbeOutcome.ProbeError });
        Assert.True(result.Elapsed < TimeSpan.FromSeconds(10));
    }

    // ---------- connection refused / DNS ----------

    [Fact]
    public async Task RunAsync_HttpsClosedPort_TcpRefusedWithNativeCode10061()
    {
        var (_, port) = FreeClosedPort();

        var result = await Runner().RunAsync(Request(ProbeProtocol.Https, "127.0.0.1", port), Ct);

        Assert.Equal(ProbeOutcome.TcpRefused, result.Outcome);
        Assert.Equal(10061, result.NativeCode);
        Assert.Null(result.HttpStatus);
    }

    [Fact]
    public async Task RunAsync_TcpClosedPortOnLocalhost_TcpRefused()
    {
        var (_, port) = FreeClosedPort();

        var result = await Runner().RunAsync(Request(ProbeProtocol.Tcp, "localhost", port), Ct);

        Assert.Equal(ProbeOutcome.TcpRefused, result.Outcome);
        Assert.Equal(10061, result.NativeCode);
    }

    [Fact]
    public async Task RunAsync_TcpLocalhostWithIpv4OnlyListener_ProbeOkAfterTryingEveryAddress()
    {
        await using var server = new ScriptedServer((client, ct) => Task.Delay(Timeout.Infinite, ct));

        var result = await Runner().RunAsync(Request(ProbeProtocol.Tcp, "localhost", server.Port), Ct);

        Assert.Equal(ProbeOutcome.ProbeOk, result.Outcome);
        Assert.Null(result.NativeCode);
    }

    [Theory]
    [InlineData(ProbeProtocol.Dns)]
    [InlineData(ProbeProtocol.Tcp)]
    [InlineData(ProbeProtocol.Https)]
    public async Task RunAsync_InvalidTldDirect_DnsFailure(ProbeProtocol protocol)
    {
        var result = await Runner().RunAsync(Request(protocol, "no-such-host.ntm-qa.invalid", 443), Ct);

        Assert.Equal(ProbeOutcome.DnsFailure, result.Outcome);
        Assert.Null(result.HttpStatus);
    }

    [Fact]
    public async Task RunAsync_ApprovedProxyHostDoesNotResolve_ProxyUnavailableNotDnsFailure()
    {
        var proxy = new ProxyEndpoint("no-such-proxy.ntm-qa.invalid", 3128);

        var result = await Runner().RunAsync(Request(ProbeProtocol.Https, "127.0.0.1", 443, proxy: proxy), Ct);

        Assert.Equal(ProbeOutcome.ProxyUnavailable, result.Outcome);
    }

    [Fact]
    public async Task RunAsync_ApprovedProxyRefusesConnection_ProxyUnavailable()
    {
        var (_, port) = FreeClosedPort();

        var result = await Runner().RunAsync(
            Request(ProbeProtocol.Https, "127.0.0.1", 443, proxy: new ProxyEndpoint("127.0.0.1", port)), Ct);

        Assert.Equal(ProbeOutcome.ProxyUnavailable, result.Outcome);
    }

    // ---------- timeouts ----------

    [Fact]
    public async Task RunAsync_SilentTlsServerOneSecondTimeout_HonoursConfiguredTimeoutAsProbeTimeout()
    {
        await using var server = new ScriptedServer((client, ct) => Task.Delay(Timeout.Infinite, ct));

        var result = await Runner().RunAsync(
            Request(ProbeProtocol.Https, "127.0.0.1", server.Port, TimeSpan.FromSeconds(1)), Ct);

        Assert.Equal(ProbeOutcome.ProbeTimeout, result.Outcome);
        Assert.InRange(result.Elapsed, TimeSpan.FromMilliseconds(900), TimeSpan.FromSeconds(4));
    }

    [Fact]
    public async Task RunAsync_ServerStallsAfterPartialTlsRecord_ProbeTimeoutNotTlsClaim()
    {
        await using var server = new ScriptedServer(async (client, ct) =>
        {
            var stream = client.GetStream();
            var hello = new byte[5];
            _ = await stream.ReadAsync(hello, ct);
            await stream.WriteAsync(new byte[] { 0x16, 0x03, 0x03 }, ct); // truncated record header, then silence
            await Task.Delay(Timeout.Infinite, ct);
        });

        var result = await Runner().RunAsync(
            Request(ProbeProtocol.Https, "127.0.0.1", server.Port, TimeSpan.FromMilliseconds(600)), Ct);

        Assert.Equal(ProbeOutcome.ProbeTimeout, result.Outcome);
        Assert.True(result.Elapsed < TimeSpan.FromSeconds(4));
    }

    [Fact]
    public async Task RunAsync_HttpsZeroTimeout_ProbeTimeoutAndNoException()
    {
        await using var server = new ScriptedServer((client, ct) => Task.Delay(Timeout.Infinite, ct));

        var result = await Runner().RunAsync(Request(ProbeProtocol.Https, "127.0.0.1", server.Port, TimeSpan.Zero), Ct);

        Assert.Equal(ProbeOutcome.ProbeTimeout, result.Outcome);
        Assert.Null(result.HttpStatus);
    }

    [Fact]
    public async Task RunAsync_TcpListenerThatNeverReads_ProbeOkBecauseOnlyConnectIsAttempted()
    {
        await using var server = new ScriptedServer((client, ct) => Task.Delay(Timeout.Infinite, ct));

        var result = await Runner().RunAsync(
            Request(ProbeProtocol.Tcp, "127.0.0.1", server.Port, TimeSpan.FromSeconds(2)), Ct);

        Assert.Equal(ProbeOutcome.ProbeOk, result.Outcome);
        Assert.True(result.Elapsed < TimeSpan.FromSeconds(2));
    }

    // ---------- approved proxy: CONNECT answered with an error status ----------

    private sealed class RecordingProxy : IAsyncDisposable
    {
        private readonly ScriptedServer _server;

        public RecordingProxy(int status, string reason, params string[] headers)
        {
            _server = new ScriptedServer(async (client, ct) =>
            {
                var stream = client.GetStream();
                var head = await ReadHeadAsync(stream, ct);
                if (head.Length == 0)
                {
                    return;
                }

                Heads.Enqueue(head);
                await WriteAsync(stream, Response(status, reason, headers), ct);
            });
        }

        public ConcurrentQueue<string> Heads { get; } = [];

        public int Port => _server.Port;

        public int Connections => _server.Connections;

        public ValueTask DisposeAsync() => _server.DisposeAsync();
    }

    [Theory]
    [InlineData(407, "Proxy Authentication Required", ProbeOutcome.ProxyAuthRequired)]
    [InlineData(403, "Forbidden", ProbeOutcome.ProxyTunnelFailed)]
    [InlineData(502, "Bad Gateway", ProbeOutcome.ProxyTunnelFailed)]
    [InlineData(503, "Service Unavailable", ProbeOutcome.ProxyTunnelFailed)]
    public async Task RunAsync_ProxyRejectsConnect_DistinctSymptomNeverProxyUnavailableOrTcpRefused(
        int status, string reason, ProbeOutcome expected)
    {
        await using var proxy = new RecordingProxy(status, reason, "Proxy-Authenticate: Basic realm=\"qa\"");

        var result = await Runner().RunAsync(
            Request(ProbeProtocol.Https, "127.0.0.1", 8443, proxy: new ProxyEndpoint("127.0.0.1", proxy.Port)), Ct);

        Assert.Equal(expected, result.Outcome);
        Assert.NotEqual(ProbeOutcome.ProxyUnavailable, result.Outcome);
        Assert.NotEqual(ProbeOutcome.TcpRefused, result.Outcome);
    }

    [Theory]
    [InlineData("Basic realm=\"qa\"")]
    [InlineData("NTLM")]
    [InlineData("Negotiate")]
    public async Task RunAsync_Proxy407Challenge_NoCredentialsSentAndNoRetry(string challenge)
    {
        await using var proxy = new RecordingProxy(407, "Proxy Authentication Required", $"Proxy-Authenticate: {challenge}");

        var result = await Runner().RunAsync(
            Request(ProbeProtocol.Https, "127.0.0.1", 8443, proxy: new ProxyEndpoint("127.0.0.1", proxy.Port)), Ct);
        await Task.Delay(300, Ct);

        Assert.NotEqual(ProbeOutcome.ProbeOk, result.Outcome);
        Assert.Single(proxy.Heads);
        var head = proxy.Heads.Single();
        Assert.StartsWith("CONNECT 127.0.0.1:8443 ", head, StringComparison.Ordinal);
        Assert.DoesNotContain("Authorization", head, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Cookie", head, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(1, proxy.Connections);
    }

    [Fact]
    public async Task RunAsync_ProxyTunnelThenCloses_NotOkAndNoCredentialHeaders()
    {
        var heads = new ConcurrentQueue<string>();
        await using var server = new ScriptedServer(async (client, ct) =>
        {
            var stream = client.GetStream();
            heads.Enqueue(await ReadHeadAsync(stream, ct));
            await WriteAsync(stream, "HTTP/1.1 200 Connection established\r\n\r\n", ct);
            client.Close();
        });

        var result = await Runner().RunAsync(
            Request(ProbeProtocol.Https, "127.0.0.1", 8443, proxy: new ProxyEndpoint("127.0.0.1", server.Port)), Ct);

        Assert.Contains(
            result.Outcome,
            new[] { ProbeOutcome.TlsValidationFailed, ProbeOutcome.HttpProtocolAnomaly, ProbeOutcome.ProbeError });
        Assert.DoesNotContain("Authorization", heads.Single(), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task RunAsync_TargetNotViaProxyEvenIfProxyProvided_ConnectsDirectly()
    {
        var (_, closedPort) = FreeClosedPort();
        await using var proxy = new RecordingProxy(200, "OK");
        var request = new ProbeRequest(
            Target(ProbeProtocol.Https, "127.0.0.1", closedPort, viaProxy: false), Generous,
            new ProxyEndpoint("127.0.0.1", proxy.Port));

        var result = await Runner().RunAsync(request, Ct);

        Assert.Equal(ProbeOutcome.TcpRefused, result.Outcome);
        Assert.Equal(0, proxy.Connections);
    }

    // ---------- StrictHttpHandlerFactory behaviour (plain http loopback: certificate trust is irrelevant) ----------

    [Fact]
    public void Create_NoProxy_StrictHandlerSettings()
    {
        using var handler = StrictHttpHandlerFactory.Create(null);

        Assert.False(handler.AllowAutoRedirect);
        Assert.False(handler.UseCookies);
        Assert.Null(handler.Credentials);
        Assert.Null(handler.DefaultProxyCredentials);
        Assert.False(handler.PreAuthenticate);
        Assert.False(handler.UseProxy);
        Assert.Null(handler.Proxy);
        Assert.Equal(DecompressionMethods.None, handler.AutomaticDecompression);
        Assert.Equal(X509RevocationMode.Online, handler.SslOptions.CertificateRevocationCheckMode);
        Assert.Null(handler.SslOptions.RemoteCertificateValidationCallback);
    }

    [Fact]
    public void Create_ApprovedProxy_ExplicitProxyWithoutCredentials()
    {
        using var handler = StrictHttpHandlerFactory.Create(new ProxyEndpoint("proxy.corp.example", 8080));

        Assert.True(handler.UseProxy);
        var web = Assert.IsType<WebProxy>(handler.Proxy);
        Assert.Equal(new Uri("http://proxy.corp.example:8080/"), web.Address);
        Assert.Null(web.Credentials);
        Assert.False(web.UseDefaultCredentials);
        Assert.False(handler.PreAuthenticate);
        Assert.Null(handler.Credentials);
    }

    [Theory]
    [InlineData(301)]
    [InlineData(302)]
    [InlineData(303)]
    [InlineData(307)]
    [InlineData(308)]
    public async Task Handler_RedirectResponse_NotFollowedAndSingleRequestSeen(int status)
    {
        await using var target = new ScriptedServer((client, ct) => Task.CompletedTask);
        var heads = new ConcurrentQueue<string>();
        await using var server = new ScriptedServer(async (client, ct) =>
        {
            var stream = client.GetStream();
            heads.Enqueue(await ReadHeadAsync(stream, ct));
            await WriteAsync(stream, Response(status, "Moved", $"Location: http://127.0.0.1:{target.Port}/next", "Set-Cookie: sid=1"), ct);
        });

        using var response = await SendPlainAsync(
            StrictHttpHandlerFactory.Create(null), new Uri($"http://127.0.0.1:{server.Port}/start"), Ct);
        await Task.Delay(200, Ct);

        Assert.Equal(status, (int)response.StatusCode);
        Assert.Single(heads);
        Assert.Equal(0, target.Connections);
    }

    [Theory]
    [InlineData("NTLM")]
    [InlineData("Negotiate")]
    [InlineData("Basic realm=\"qa\"")]
    public async Task Handler_401Challenge_NoAuthorizationHeaderEverSent(string challenge)
    {
        var heads = new ConcurrentQueue<string>();
        await using var server = new ScriptedServer(async (client, ct) =>
        {
            var stream = client.GetStream();
            heads.Enqueue(await ReadHeadAsync(stream, ct));
            await WriteAsync(stream, Response(401, "Unauthorized", $"WWW-Authenticate: {challenge}"), ct);
        });

        using var response = await SendPlainAsync(
            StrictHttpHandlerFactory.Create(null), new Uri($"http://127.0.0.1:{server.Port}/"), Ct);
        await Task.Delay(200, Ct);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Single(heads);
        Assert.DoesNotContain("Authorization", heads.Single(), StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(407)]
    [InlineData(403)]
    [InlineData(502)]
    public async Task Handler_ApprovedProxyErrorForPlainRequest_StatusSurfacedWithoutProxyCredentials(int status)
    {
        var heads = new ConcurrentQueue<string>();
        await using var proxy = new ScriptedServer(async (client, ct) =>
        {
            var stream = client.GetStream();
            heads.Enqueue(await ReadHeadAsync(stream, ct));
            await WriteAsync(stream, Response(status, "Denied", "Proxy-Authenticate: NTLM", "Proxy-Authenticate: Negotiate"), ct);
        });

        using var response = await SendPlainAsync(
            StrictHttpHandlerFactory.Create(new ProxyEndpoint("127.0.0.1", proxy.Port)),
            new Uri("http://target.ntm-qa.invalid/"), Ct);
        await Task.Delay(200, Ct);

        Assert.Equal(status, (int)response.StatusCode);
        Assert.Single(heads);
        Assert.DoesNotContain("Authorization", heads.Single(), StringComparison.OrdinalIgnoreCase);
        Assert.StartsWith("GET http://target.ntm-qa.invalid/", heads.Single(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Handler_OversizedResponseHeaders_ClassifiedAsNonCausalSymptom()
    {
        await using var server = new ScriptedServer(async (client, ct) =>
        {
            var stream = client.GetStream();
            _ = await ReadHeadAsync(stream, ct);
            await WriteAsync(stream, Response(200, "OK", "X-Pad: " + new string('a', 40 * 1024)), ct);
        });

        var ex = await Assert.ThrowsAnyAsync<Exception>(() => SendPlainAsync(
            StrictHttpHandlerFactory.Create(null), new Uri($"http://127.0.0.1:{server.Port}/"), Ct));

        var (outcome, _) = ProbeFailureClassifier.Classify(ex, ProbeProtocol.Https, viaProxy: false, timedOut: false);
        // The 16 KiB header cap trips ConfigurationLimitExceeded: a generic probe error is acceptable, a TLS/proxy/DNS claim is not.
        Assert.Contains(outcome, new[] { ProbeOutcome.HttpProtocolAnomaly, ProbeOutcome.ProbeError });
    }

    [Fact]
    public async Task Handler_NonHttpGarbageResponse_ClassifiedAsProtocolAnomaly()
    {
        await using var server = new ScriptedServer(async (client, ct) =>
        {
            var stream = client.GetStream();
            _ = await ReadHeadAsync(stream, ct);
            await WriteAsync(stream, "\u0001\u0002 this is not http\r\n\r\n", ct);
        });

        var ex = await Assert.ThrowsAnyAsync<Exception>(() => SendPlainAsync(
            StrictHttpHandlerFactory.Create(null), new Uri($"http://127.0.0.1:{server.Port}/"), Ct));

        var (outcome, _) = ProbeFailureClassifier.Classify(ex, ProbeProtocol.Https, viaProxy: false, timedOut: false);
        Assert.Equal(ProbeOutcome.HttpProtocolAnomaly, outcome);
    }

    [Fact]
    public async Task Handler_ResponseTruncatedMidHeaders_ClassifiedAsProtocolAnomaly()
    {
        await using var server = new ScriptedServer(async (client, ct) =>
        {
            var stream = client.GetStream();
            _ = await ReadHeadAsync(stream, ct);
            await WriteAsync(stream, "HTTP/1.1 200 OK\r\nContent-Le", ct);
            client.Close();
        });

        var ex = await Assert.ThrowsAnyAsync<Exception>(() => SendPlainAsync(
            StrictHttpHandlerFactory.Create(null), new Uri($"http://127.0.0.1:{server.Port}/"), Ct));

        var (outcome, _) = ProbeFailureClassifier.Classify(ex, ProbeProtocol.Https, viaProxy: false, timedOut: false);
        Assert.Equal(ProbeOutcome.HttpProtocolAnomaly, outcome);
    }

    // ---------- concurrency and cancellation ----------

    [Fact]
    public async Task RunAsync_ManyConcurrentMixedProbes_EachResultMatchesItsOwnTarget()
    {
        await using var server = new ScriptedServer((client, ct) => Task.Delay(Timeout.Infinite, ct));
        var (_, closedPort) = FreeClosedPort();
        var runner = Runner();

        var jobs = Enumerable.Range(0, 24).Select(i =>
        {
            var open = i % 2 == 0;
            var id = $"t{i}";
            return (Open: open, Id: id, Task: runner.RunAsync(
                Request(ProbeProtocol.Tcp, "127.0.0.1", open ? server.Port : closedPort, id: id), Ct));
        }).ToList();
        var results = await Task.WhenAll(jobs.Select(j => j.Task));

        for (var i = 0; i < jobs.Count; i++)
        {
            Assert.Equal(jobs[i].Id, results[i].TargetId);
            Assert.Equal(jobs[i].Open ? ProbeOutcome.ProbeOk : ProbeOutcome.TcpRefused, results[i].Outcome);
        }
    }

    [Fact]
    public async Task RunAsync_ConcurrentSilentServersWithShortTimeout_RunnerDoesNotSerialiseProbes()
    {
        await using var server = new ScriptedServer((client, ct) => Task.Delay(Timeout.Infinite, ct));
        var runner = Runner();
        var started = TimeProvider.System.GetTimestamp();

        var results = await Task.WhenAll(Enumerable.Range(0, 8).Select(i => runner.RunAsync(
            Request(ProbeProtocol.Https, "127.0.0.1", server.Port, TimeSpan.FromMilliseconds(700), id: $"t{i}"), Ct)));
        var wall = TimeProvider.System.GetElapsedTime(started);

        Assert.All(results, r => Assert.Equal(ProbeOutcome.ProbeTimeout, r.Outcome));
        Assert.True(wall < TimeSpan.FromSeconds(4), $"8 parallel 700 ms probes took {wall}");
    }

    [Fact]
    public async Task RunAsync_CancelledWhileServerSilent_ThrowsPromptlyAndNotReportedAsTimeout()
    {
        await using var server = new ScriptedServer((client, ct) => Task.Delay(Timeout.Infinite, ct));
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        var started = TimeProvider.System.GetTimestamp();

        var run = Runner().RunAsync(
            Request(ProbeProtocol.Https, "127.0.0.1", server.Port, TimeSpan.FromSeconds(30)), cts.Token);
        await Task.Delay(300, Ct);
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => run);
        Assert.True(TimeProvider.System.GetElapsedTime(started) < TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task RunAsync_CallerCancelsOneOfManyProbes_OthersStillComplete()
    {
        await using var server = new ScriptedServer((client, ct) => Task.Delay(Timeout.Infinite, ct));
        using var cancelled = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        var runner = Runner();

        var victim = runner.RunAsync(
            Request(ProbeProtocol.Https, "127.0.0.1", server.Port, TimeSpan.FromSeconds(30), id: "victim"), cancelled.Token);
        var survivor = runner.RunAsync(
            Request(ProbeProtocol.Https, "127.0.0.1", server.Port, TimeSpan.FromMilliseconds(500), id: "survivor"), Ct);
        await cancelled.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => victim);
        var result = await survivor;
        Assert.Equal("survivor", result.TargetId);
        Assert.Equal(ProbeOutcome.ProbeTimeout, result.Outcome);
    }

    // ---------- invariants ----------

    [Fact]
    public async Task RunAsync_UnknownProtocolValue_ProbeErrorWithoutThrowing()
    {
        var target = Target((ProbeProtocol)999, "127.0.0.1", 1);

        var result = await Runner().RunAsync(new ProbeRequest(target, Generous, null), Ct);

        Assert.Equal(ProbeOutcome.ProbeError, result.Outcome);
        Assert.Equal("t1", result.TargetId);
    }

    [Fact]
    public async Task RunAsync_AnyFailure_ResultCarriesContextTargetIdAndMonotonicTimes()
    {
        var (_, port) = FreeClosedPort();
        var before = DateTimeOffset.UtcNow;

        var result = await Runner().RunAsync(Request(ProbeProtocol.Tcp, "127.0.0.1", port, id: "edge-7"), Ct);

        Assert.Equal("edge-7", result.TargetId);
        Assert.Equal(ExecutionContextKind.Service, result.Context);
        Assert.True(result.Elapsed >= TimeSpan.Zero);
        Assert.InRange(result.StartedUtc, before.AddSeconds(-1), DateTimeOffset.UtcNow.AddSeconds(1));
    }

    [Fact]
    public void ProbeOutcome_Names_NeverAssertACause()
    {
        // SPEC FR-05: symptoms, not established causes. No outcome may name a blocker, vendor or attack.
        string[] causeWords = ["Block", "Firewall", "Vpn", "Ivanti", "Mitm", "Intercept", "Hijack", "Spoof", "Dpi", "Attack"];

        var offenders = Enum.GetNames<ProbeOutcome>()
            .Where(n => causeWords.Any(w => n.Contains(w, StringComparison.OrdinalIgnoreCase)))
            .ToList();

        Assert.Empty(offenders);
    }

    [Fact]
    public async Task RunAsync_ViaProxyTargetOnUserContextRunnerForServiceTarget_NoSocketOpened()
    {
        await using var proxy = new RecordingProxy(200, "OK");
        var request = new ProbeRequest(
            Target(ProbeProtocol.Https, "127.0.0.1", 8443, viaProxy: true, context: ExecutionContextKind.User), Generous,
            new ProxyEndpoint("127.0.0.1", proxy.Port));

        var result = await Runner().RunAsync(request, Ct);

        Assert.Equal(ProbeOutcome.ProbeError, result.Outcome);
        Assert.Equal(0, proxy.Connections);
    }
}
