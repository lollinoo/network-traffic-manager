using System.Net;
using Ntm.Core.Policy;
using Ntm.Core.Probes;

namespace Ntm.Windows.Probes;

// Single GET, headers only; the status code decides the outcome. Credentials, URL and body never leave this method.
internal static class HttpsProbe
{
    public static async Task<(ProbeOutcome Outcome, int Status)> GetAsync(ProbeTarget target, ProxyEndpoint? proxy, CancellationToken ct)
    {
        var uri = new UriBuilder(Uri.UriSchemeHttps, target.Host, target.Port) { Path = target.Path }.Uri;
        using var invoker = new HttpMessageInvoker(StrictHttpHandlerFactory.Create(proxy), disposeHandler: true);
        using var request = new HttpRequestMessage(HttpMethod.Get, uri)
        {
            Version = HttpVersion.Version11,
            VersionPolicy = HttpVersionPolicy.RequestVersionOrLower,
        };
        request.Headers.ConnectionClose = true;
        request.Headers.UserAgent.ParseAdd("NetworkTrafficManager-Probe/1");

        using var response = await invoker.SendAsync(request, ct).ConfigureAwait(false);
        var status = (int)response.StatusCode;
        return (MapStatus(status), status);
    }

    private static ProbeOutcome MapStatus(int status) => status switch
    {
        >= 200 and < 300 => ProbeOutcome.ProbeOk,
        >= 300 and < 400 => ProbeOutcome.RedirectObserved,
        401 => ProbeOutcome.HttpAuthFailed,
        407 => ProbeOutcome.ProxyAuthRequired,
        502 or 503 or 504 => ProbeOutcome.HttpGatewayError,
        _ => ProbeOutcome.HttpUnexpectedStatus,
    };
}
