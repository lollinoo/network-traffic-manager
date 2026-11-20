using System.Net;
using System.Security.Cryptography.X509Certificates;
using Ntm.Core.Policy;

namespace Ntm.Windows.Probes;

// The ONLY place that builds a SocketsHttpHandler. Strict TLS: no validation callback of any kind, revocation checked online.
// No redirects, cookies or credentials; the proxy is the approved endpoint only (never the system proxy).
internal static class StrictHttpHandlerFactory
{
    public static SocketsHttpHandler Create(ProxyEndpoint? approvedProxy)
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            Credentials = null,
            DefaultProxyCredentials = null,
            PreAuthenticate = false,
            AutomaticDecompression = DecompressionMethods.None,
            MaxResponseHeadersLength = 16,
            PooledConnectionLifetime = TimeSpan.Zero,
            UseProxy = approvedProxy is not null,
            Proxy = approvedProxy is null
                ? null
                : new WebProxy(approvedProxy.Host, approvedProxy.Port) { UseDefaultCredentials = false },
        };
        handler.SslOptions.CertificateRevocationCheckMode = X509RevocationMode.Online;
        handler.SslOptions.AllowRenegotiation = false;
        return handler;
    }
}
