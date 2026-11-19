using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Ntm.Core.Inventory;
using Ntm.Core.Policy;
using Ntm.Core.Probes;
using Ntm.Windows.Probes;

namespace Ntm.Windows.IntegrationTests.Probes;

// 127.0.0.1 only: no external host is ever contacted.
[Trait("Category", "Integration")]
public class LoopbackProbeTests
{
    private static readonly TimeSpan Generous = TimeSpan.FromSeconds(10);

    private static ProbeTarget Target(
        ProbeProtocol protocol, string host, int port, ExecutionContextKind context = ExecutionContextKind.Service,
        bool viaProxy = false) =>
        new("t1", PrefixOwner.X, protocol, host, port, protocol == ProbeProtocol.Https ? "/" : "", context,
            ProbeExpectation.Reachable, viaProxy);

    private static ProbeRunner Runner(ExecutionContextKind context = ExecutionContextKind.Service) =>
        new(context, TimeProvider.System);

    private static TcpListener StartListener()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return listener;
    }

    private static int PortOf(TcpListener listener) => ((IPEndPoint)listener.LocalEndpoint).Port;

    [Fact]
    public async Task RunAsync_TcpListener_ProbeOk()
    {
        using var cts = new CancellationTokenSource(Generous);
        var listener = StartListener();
        try
        {
            var result = await Runner().RunAsync(
                new ProbeRequest(Target(ProbeProtocol.Tcp, "127.0.0.1", PortOf(listener)), Generous, null), cts.Token);

            Assert.Equal(ProbeOutcome.ProbeOk, result.Outcome);
            Assert.Equal("t1", result.TargetId);
            Assert.Equal(ExecutionContextKind.Service, result.Context);
            Assert.Null(result.HttpStatus);
        }
        finally
        {
            listener.Stop();
        }
    }

    [Fact]
    public async Task RunAsync_ClosedPort_TcpRefused()
    {
        using var cts = new CancellationTokenSource(Generous);
        var listener = StartListener();
        var port = PortOf(listener);
        listener.Stop();

        var result = await Runner().RunAsync(
            new ProbeRequest(Target(ProbeProtocol.Tcp, "127.0.0.1", port), Generous, null), cts.Token);

        Assert.Equal(ProbeOutcome.TcpRefused, result.Outcome);
    }

    [Fact]
    public async Task RunAsync_SelfSignedTlsServer_TlsValidationFailed()
    {
        using var cts = new CancellationTokenSource(Generous);
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=127.0.0.1", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var ephemeral = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
        // Schannel needs an exportable in-memory key; the certificate is never added to any store.
        using var serverCert = X509CertificateLoader.LoadPkcs12(ephemeral.Export(X509ContentType.Pfx), null);
        var listener = StartListener();
        try
        {
            var server = Task.Run(
                async () =>
                {
                    using var client = await listener.AcceptTcpClientAsync(cts.Token);
                    await using var ssl = new SslStream(client.GetStream());
                    try
                    {
                        await ssl.AuthenticateAsServerAsync(serverCert);
                    }
                    catch (Exception ex) when (ex is AuthenticationException or IOException)
                    {
                        // expected: the strict client aborts the handshake
                    }
                },
                CancellationToken.None);

            var result = await Runner().RunAsync(
                new ProbeRequest(Target(ProbeProtocol.Https, "127.0.0.1", PortOf(listener)), Generous, null), cts.Token);
            await server;

            Assert.Equal(ProbeOutcome.TlsValidationFailed, result.Outcome);
            Assert.Null(result.HttpStatus);
        }
        finally
        {
            listener.Stop();
        }
    }

    [Fact]
    public async Task RunAsync_SilentListener_ProbeTimeout()
    {
        using var cts = new CancellationTokenSource(Generous);
        var listener = StartListener();
        try
        {
            var result = await Runner().RunAsync(
                new ProbeRequest(
                    Target(ProbeProtocol.Https, "127.0.0.1", PortOf(listener)), TimeSpan.FromMilliseconds(300), null),
                cts.Token);

            Assert.Equal(ProbeOutcome.ProbeTimeout, result.Outcome);
            Assert.True(result.Elapsed < TimeSpan.FromSeconds(5));
        }
        finally
        {
            listener.Stop();
        }
    }

    [Fact]
    public async Task RunAsync_DnsLocalhost_ProbeOk()
    {
        using var cts = new CancellationTokenSource(Generous);

        var result = await Runner().RunAsync(
            new ProbeRequest(Target(ProbeProtocol.Dns, "localhost", 0), Generous, null), cts.Token);

        Assert.Equal(ProbeOutcome.ProbeOk, result.Outcome);
    }

    [Fact]
    public async Task RunAsync_TargetForOtherContext_ProbeErrorWithoutIo()
    {
        using var cts = new CancellationTokenSource(Generous);
        var listener = StartListener();
        try
        {
            var result = await Runner(ExecutionContextKind.Service).RunAsync(
                new ProbeRequest(
                    Target(ProbeProtocol.Tcp, "127.0.0.1", PortOf(listener), ExecutionContextKind.User), Generous, null),
                cts.Token);

            Assert.Equal(ProbeOutcome.ProbeError, result.Outcome);
            Assert.Equal(ExecutionContextKind.Service, result.Context);
            Assert.False(listener.Pending());
        }
        finally
        {
            listener.Stop();
        }
    }

    [Fact]
    public async Task RunAsync_ViaProxyWithoutApprovedProxy_ProbeError()
    {
        using var cts = new CancellationTokenSource(Generous);

        var result = await Runner(ExecutionContextKind.User).RunAsync(
            new ProbeRequest(
                Target(ProbeProtocol.Https, "127.0.0.1", 1, ExecutionContextKind.User, viaProxy: true), Generous, null),
            cts.Token);

        Assert.Equal(ProbeOutcome.ProbeError, result.Outcome);
        Assert.Equal(ExecutionContextKind.User, result.Context);
    }

    [Fact]
    public async Task RunAsync_CallerAlreadyCancelled_Throws()
    {
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Runner().RunAsync(
            new ProbeRequest(Target(ProbeProtocol.Dns, "localhost", 0), Generous, null), cts.Token));
    }

    [Fact]
    public async Task RunAsync_CallerCancelsInFlight_Throws()
    {
        using var cts = new CancellationTokenSource();
        var listener = StartListener();
        try
        {
            var run = Runner().RunAsync(
                new ProbeRequest(Target(ProbeProtocol.Https, "127.0.0.1", PortOf(listener)), TimeSpan.FromSeconds(30), null),
                cts.Token);
            await cts.CancelAsync();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => run);
        }
        finally
        {
            listener.Stop();
        }
    }
}
