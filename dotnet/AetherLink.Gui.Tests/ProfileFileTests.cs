using System.Text.Json;
using AetherLink.Gui.Models;
using AetherLink.Gui.Services;
using Xunit;

namespace AetherLink.Gui.Tests;

public sealed class ProfileFileTests : IDisposable
{
    private const string Pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----";

    private readonly string _dir = Path.Combine(
        Path.GetTempPath(), "aetherlink-profile-tests", Guid.NewGuid().ToString("N"));

    public ProfileFileTests()
    {
        Directory.CreateDirectory(_dir);
    }

    public void Dispose()
    {
        try
        {
            Directory.Delete(_dir, recursive: true);
        }
        catch
        {
            // Best effort: a leaked temp dir must not fail the test.
        }
    }

    private static EndpointProfile Endpoint(
        string name = "home",
        string server = "home.example.com:443",
        string sni = "cdn.example.com",
        string psk = "psk-home-0123456789")
        => new() { Name = name, ServerAddr = server, OuterSni = sni, Psk = psk };

    [Fact]
    public void RoundTrip_KeepsEveryField()
    {
        var source = Endpoint();

        var json = ProfileFile.ToJson(source);
        var parsed = ProfileFile.Parse(json);

        Assert.Equal("home", parsed.Name);
        Assert.Equal("home.example.com:443", parsed.ServerAddr);
        Assert.Equal("cdn.example.com", parsed.OuterSni);
        Assert.Equal("psk-home-0123456789", parsed.Psk);
        Assert.Null(parsed.CaPem);
    }

    [Fact]
    public void RoundTrip_KeepsTheCaWhenPresent()
    {
        var source = Endpoint();
        source.CaPem = Pem;

        var json = ProfileFile.ToJson(source);
        var parsed = ProfileFile.Parse(json);

        // The CA travels with the profile: dropping it on export would leave
        // the importer unable to reach a self-signed server.
        Assert.Equal(Pem, parsed.CaPem);
    }

    [Fact]
    public void Json_IsTheVersionedEnvelope()
    {
        using var doc = JsonDocument.Parse(ProfileFile.ToJson(Endpoint()));
        var root = doc.RootElement;

        Assert.Equal(1, root.GetProperty("aetherlink_profile").GetInt32());
        var profile = root.GetProperty("profile");
        Assert.Equal("home.example.com:443", profile.GetProperty("server_addr").GetString());
        Assert.Equal("psk-home-0123456789", profile.GetProperty("psk").GetString());
        Assert.False(profile.TryGetProperty("ca_pem", out _));
    }

    [Fact]
    public void Parse_AddsTheDefaultPortToAHostOnlyAddress()
    {
        var parsed = ProfileFile.Parse("""
            {"aetherlink_profile":1,"profile":{
              "name":"home","server_addr":"home.example.com","psk":"psk-home-0123456789"}}
            """);

        Assert.Equal("home.example.com:443", parsed.ServerAddr);
    }

    [Fact]
    public void Parse_DerivesANameFromTheHostWhenMissing()
    {
        var parsed = ProfileFile.Parse("""
            {"aetherlink_profile":1,"profile":{
              "server_addr":"home.example.com:8443","psk":"psk-home-0123456789"}}
            """);

        Assert.Equal("home.example.com", parsed.Name);
    }

    [Fact]
    public void Parse_KeepsAnOptionalCaAndDistinguishesAbsentFromEmpty()
    {
        var withCa = ProfileFile.Parse(JsonSerializer.Serialize(new
        {
            aetherlink_profile = 1,
            profile = new
            {
                server_addr = "home.example.com:443",
                psk = "psk-home-0123456789",
                ca_pem = Pem,
            },
        }));
        var emptyCa = ProfileFile.Parse("""
            {"aetherlink_profile":1,"profile":{
              "server_addr":"home.example.com:443","psk":"psk-home-0123456789","ca_pem":""}}
            """);
        var noCa = ProfileFile.Parse("""
            {"aetherlink_profile":1,"profile":{
              "server_addr":"home.example.com:443","psk":"psk-home-0123456789"}}
            """);

        Assert.Equal(Pem, withCa.CaPem);
        Assert.Equal("", emptyCa.CaPem);
        Assert.Null(noCa.CaPem);
    }

    [Theory]
    [InlineData("not json", "not a JSON profile file")]
    [InlineData("[]", "not a JSON profile file")]
    [InlineData("""{"profile":{"server_addr":"h:443","psk":"psk-0123456789abcdef"}}""",
        "missing aetherlink_profile version")]
    [InlineData("""{"aetherlink_profile":2,"profile":{"server_addr":"h:443","psk":"psk-0123456789abcdef"}}""",
        "unsupported profile version 2")]
    [InlineData("""{"aetherlink_profile":1}""", "missing profile object")]
    [InlineData("""{"aetherlink_profile":1,"profile":{"psk":"psk-0123456789abcdef"}}""",
        "missing 'server_addr'")]
    [InlineData("""{"aetherlink_profile":1,"profile":{"server_addr":"h:443"}}""",
        "missing 'psk'")]
    [InlineData("""{"aetherlink_profile":1,"profile":{"server_addr":"not an address","psk":"psk-0123456789abcdef"}}""",
        "server address must be host:port")]
    [InlineData("""{"aetherlink_profile":1,"profile":{"server_addr":"h:443","psk":"short"}}""",
        "PSK is too short")]
    [InlineData("""{"aetherlink_profile":1,"profile":{"server_addr":"h:443","psk":"psk-0123456789abcdef","ca_pem":"garbage"}}""",
        "ca_pem is not a PEM certificate")]
    public void Parse_RejectsInvalidDocuments(string json, string expected)
    {
        var error = Assert.Throws<ProfileFileException>(() => ProfileFile.Parse(json));

        Assert.Contains(expected, error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Parse_ErrorMessagesNeverEchoThePsk()
    {
        var secret = "hunter2-0123456789";
        var json = JsonSerializer.Serialize(new
        {
            aetherlink_profile = 1,
            profile = new { name = "home", server_addr = "bad address", psk = secret },
        });
        var error = Assert.Throws<ProfileFileException>(() => ProfileFile.Parse(json));

        Assert.DoesNotContain(secret, error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void WriteThenRead_RoundTripsThroughAFile()
    {
        var path = Path.Combine(_dir, "home.aether");

        ProfileFile.Write(path, Endpoint());
        var parsed = ProfileFile.Read(path);

        Assert.Equal("home", parsed.Name);
        Assert.Equal("psk-home-0123456789", parsed.Psk);
        // No BOM: Android's JSONObject rejects a leading U+FEFF.
        var bytes = File.ReadAllBytes(path);
        Assert.NotEqual(0xEF, bytes[0]);
    }

    [Fact]
    public void SuggestFileName_StripsUnsafeCharacters()
    {
        Assert.Equal("aetherlink-home.aether",
            ProfileFile.SuggestFileName(Endpoint(name: "home")));
        Assert.Equal("aetherlink-my-host-example.com.aether",
            ProfileFile.SuggestFileName(Endpoint(name: "my host/example.com")));
        Assert.Equal("aetherlink-home.example.com.aether",
            ProfileFile.SuggestFileName(Endpoint(name: "   ")));
    }
}
