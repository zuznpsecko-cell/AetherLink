using System.Net;
using AetherLink.Gui.Services;
using Xunit;

namespace AetherLink.Gui.Tests;

public sealed class EgressServiceTests
{
    private sealed class Handler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send)
        : HttpMessageHandler
    {
        public List<string> Requests { get; } = new();

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            Requests.Add(request.RequestUri!.AbsoluteUri);
            Assert.Contains(request.Headers.Accept, h => h.MediaType == "text/plain");
            Assert.True(request.Headers.ConnectionClose == true);
            return send(request, token);
        }
    }

    private static HttpResponseMessage Reply(string text, HttpStatusCode status = HttpStatusCode.OK) =>
        new(status) { Content = new StringContent(text) };

    [Fact]
    public async Task ValidIp_IsTrimmed_AndDoesNotNeedFallback()
    {
        using var handler = new Handler((_, _) => Task.FromResult(Reply(" 203.0.113.9\n")));
        using var http = new HttpClient(handler);

        Assert.Equal("203.0.113.9", await EgressService.GetEgressIpAsync(http));
        Assert.Single(handler.Requests);
    }

    [Theory]
    [InlineData("request")]
    [InlineData("timeout")]
    [InlineData("html")]
    [InlineData("status")]
    public async Task ProviderFailure_FallsBackToPlainTextEndpoint(string failure)
    {
        var calls = 0;
        using var handler = new Handler((_, _) =>
        {
            if (++calls > 1)
            {
                return Task.FromResult(Reply("198.51.100.7"));
            }

            return failure switch
            {
                "request" => Task.FromException<HttpResponseMessage>(
                    new HttpRequestException("TLS failed", new IOException("socket closed"))),
                "timeout" => Task.FromException<HttpResponseMessage>(new TaskCanceledException("timed out")),
                "status" => Task.FromResult(Reply("rate limited", HttpStatusCode.TooManyRequests)),
                _ => Task.FromResult(Reply("<html>not an address</html>"))
            };
        });
        using var http = new HttpClient(handler);

        Assert.Equal("198.51.100.7", await EgressService.GetEgressIpAsync(http));
        Assert.Equal(2, handler.Requests.Count);
        Assert.Equal("https://ifconfig.me/ip", handler.Requests[1]);
    }

    [Fact]
    public async Task AllProvidersFail_ReturnsUnverified_NotExceptionType()
    {
        using var handler = new Handler((_, _) => Task.FromException<HttpResponseMessage>(
            new HttpRequestException("network unreachable")));
        using var http = new HttpClient(handler);

        var result = await EgressService.GetEgressIpAsync(http);

        Assert.Contains("IP not verified", result);
        Assert.Contains("Logs", result);
        Assert.DoesNotContain("HttpRequestException", result);
        Assert.Equal(2, handler.Requests.Count);
    }

    [Fact]
    public async Task CallerCancellation_DoesNotTryFallback()
    {
        using var cts = new CancellationTokenSource();
        using var handler = new Handler((_, token) =>
        {
            cts.Cancel();
            return Task.FromCanceled<HttpResponseMessage>(token);
        });
        using var http = new HttpClient(handler);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => EgressService.GetEgressIpAsync(http, cts.Token));
        Assert.Single(handler.Requests);
    }

    [Fact]
    public async Task NameResolutionFailure_IsReportedAsDnsFailure_NotProviderOutage()
    {
        using var handler = new Handler((_, _) => Task.FromException<HttpResponseMessage>(
            new HttpRequestException(HttpRequestError.NameResolutionError, "host not found")));
        using var http = new HttpClient(handler);

        var result = await EgressService.GetEgressIpAsync(http);

        Assert.Contains("DNS resolution failed", result);
        Assert.Contains("IP not verified", result);
        Assert.Equal(2, handler.Requests.Count);
    }

    [Fact]
    public async Task NameResolutionFailure_WithSuccessfulFallback_ReturnsIp()
    {
        var calls = 0;
        using var handler = new Handler((_, _) => ++calls == 1
            ? Task.FromException<HttpResponseMessage>(new HttpRequestException(
                HttpRequestError.NameResolutionError, "host not found"))
            : Task.FromResult(Reply("198.51.100.7")));
        using var http = new HttpClient(handler);

        Assert.Equal("198.51.100.7", await EgressService.GetEgressIpAsync(http));
    }

}
