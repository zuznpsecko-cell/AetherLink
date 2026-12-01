// Egress proof: which IP the world sees (must equal the VPS when up).

using System.Net;
using System.Net.Http.Headers;

namespace AetherLink.Gui.Services;

internal static class EgressService
{
    // A system HTTP proxy would measure the proxy's IP, not the tunnel's.
    // These ordinary HTTPS requests still follow the OS tunnel routes/DNS.
    private static readonly HttpClient Http = new(new HttpClientHandler { UseProxy = false })
    {
        Timeout = Timeout.InfiniteTimeSpan
    };

    internal static readonly TimeSpan ProviderTimeout = TimeSpan.FromSeconds(7);

    public static Task<string> GetEgressIpAsync(CancellationToken token = default) =>
        GetEgressIpAsync(Http, token);

    // Injectable transport keeps regression tests offline.
    internal static async Task<string> GetEgressIpAsync(HttpClient http, CancellationToken token = default)
    {
        // Use plain-text endpoints, not the provider's HTML home page. A
        // provider outage/rate limit should not masquerade as a tunnel error.
        string[] providers = ["https://api.ipify.org", "https://ifconfig.me/ip"];
        var dnsFailed = false;
        foreach (var provider in providers)
        {
            token.ThrowIfCancellationRequested();
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(ProviderTimeout);
            try
            {
                GuiLog.Debug($"Egress: requesting {provider}");
                using var request = new HttpRequestMessage(HttpMethod.Get, provider);
                request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("text/plain"));
                // Do not reuse a socket opened before a tunnel/profile change.
                request.Headers.ConnectionClose = true;
                using var response = await http.SendAsync(request, timeout.Token).ConfigureAwait(false);
                response.EnsureSuccessStatusCode();
                var text = (await response.Content.ReadAsStringAsync(timeout.Token).ConfigureAwait(false)).Trim();
                if (IPAddress.TryParse(text, out var ip))
                {
                    GuiLog.Info($"Egress: {ip} (provider {provider})");
                    return ip.ToString();
                }

                // Do not dump arbitrary response bodies into the log.
                GuiLog.Warn($"Egress: {provider} returned a non-IP response (HTTP {(int)response.StatusCode})");
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                throw;
            }
            catch (OperationCanceledException ex)
            {
                GuiLog.Error($"Egress: {provider} timed out after {ProviderTimeout.TotalSeconds}s", ex);
            }
            catch (HttpRequestException ex)
            {
                // Includes status, TLS/DNS/socket details and inner exceptions.
                dnsFailed |= ex.HttpRequestError == HttpRequestError.NameResolutionError;
                GuiLog.Error($"Egress: request to {provider} failed ({ex.HttpRequestError})", ex);
            }
        }

        token.ThrowIfCancellationRequested();
        GuiLog.Warn("Egress: all providers failed; IP not verified (this does not change tunnel state)");
        if (dnsFailed)
        {
            GuiLog.Warn("Egress: name resolution failed. Check virtual DNS 10.255.0.1 on aether0, tunnel traffic and server DNS upstreams; no ISP DNS fallback was attempted.");
            return "unavailable — IP not verified (DNS resolution failed); see Logs";
        }

        return "unavailable — IP not verified; see Logs";
    }
}
