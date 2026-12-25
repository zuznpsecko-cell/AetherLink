using AetherLink.Gui.Models;
using AetherLink.Gui.Services;
using Xunit;

namespace AetherLink.Gui.Tests;

public sealed class ConfigServiceTests : IDisposable
{
    private readonly string _dir = Path.Combine(
        Path.GetTempPath(), "aetherlink-gui-tests", Guid.NewGuid().ToString("N"));

    public ConfigServiceTests()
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

    private string Write(string yaml)
    {
        var path = Path.Combine(_dir, "client.yaml");
        File.WriteAllText(path, yaml);
        return path;
    }

    private static EndpointProfile Endpoint(
        string name, string addr, string sni = "", string psk = "psk-0123456789abcdef")
        => new() { Name = name, ServerAddr = addr, OuterSni = sni, Psk = psk };

    private const string Pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----";

    [Fact]
    public void Save_WritesTheActiveCaIntoTlsAndLoadReadsItBack()
    {
        var path = Path.Combine(_dir, "client.yaml");
        var cfg = new Models.GuiClientConfig();
        var home = Endpoint("home", "home.example.com:443");
        home.CaPem = Pem;
        cfg.Client.Endpoints.Add(home);
        cfg.Client.ActiveEndpoint = "home";

        ConfigService.Save(path, cfg);
        var text = File.ReadAllText(path);
        Assert.Contains("ca_pem", text, StringComparison.Ordinal);

        var loaded = ConfigService.Load(path);
        Assert.Equal(Pem, loaded.Client.Endpoints[0].CaPem);
    }

    [Fact]
    public void Load_PutsTlsCaPemOnTheActiveEndpoint()
    {
        var path = Write("""
            client:
              active_endpoint: home
              endpoints:
                - name: home
                  server_addr: home.example.com:443
                  psk: psk-home-0123456789
              tls:
                ca_pem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
            """);

        var cfg = ConfigService.Load(path);

        Assert.Equal(Pem, cfg.Client.Endpoints[0].CaPem);
    }

    [Fact]
    public void Load_ReadsEndpointsAndActive()
    {
        var path = Write("""
            client:
              active_endpoint: backup
              endpoints:
                - name: home
                  server_addr: home.example.com:443
                  outer_sni: home.example.com
                  psk: psk-home-0123456789
                - name: backup
                  server_addr: backup.example.com:8443
                  outer_sni: backup.example.com
                  psk: psk-backup-0123456789
              server_addr: home.example.com:443
              outer_sni: home.example.com
              psk: psk-home-0123456789
            full_tunnel:
              enabled: true
            routing:
              rules: []
            """);

        var cfg = ConfigService.Load(path);

        Assert.Equal(2, cfg.Client.Endpoints.Count);
        Assert.Equal("backup", cfg.Client.ActiveEndpoint);
        Assert.Equal("home", cfg.Client.Endpoints[0].Name);
        Assert.Equal("backup.example.com:8443", cfg.Client.Endpoints[1].ServerAddr);
        Assert.Equal("backup.example.com", cfg.Client.Endpoints[1].OuterSni);
        Assert.Equal("psk-backup-0123456789", cfg.Client.Endpoints[1].Psk);
    }

    [Fact]
    public void Load_LegacySingleServer_CreatesDefaultProfile()
    {
        var path = Write("""
            client:
              server_addr: legacy.example.com:443
              outer_sni: legacy.example.com
              psk: legacy-psk-0123456789
            """);

        var cfg = ConfigService.Load(path);

        var only = Assert.Single(cfg.Client.Endpoints);
        Assert.Equal("default", only.Name);
        Assert.Equal("legacy.example.com:443", only.ServerAddr);
        Assert.Equal("legacy.example.com", only.OuterSni);
        Assert.Equal("legacy-psk-0123456789", only.Psk);
        Assert.Equal("default", cfg.Client.ActiveEndpoint);
    }

    [Fact]
    public void Load_EmptyEndpointList_FallsBackToMirror()
    {
        var path = Write("""
            client:
              active_endpoint: ""
              endpoints: []
              server_addr: legacy.example.com:443
              outer_sni: legacy.example.com
              psk: legacy-psk-0123456789
            """);

        var cfg = ConfigService.Load(path);

        var only = Assert.Single(cfg.Client.Endpoints);
        Assert.Equal("default", only.Name);
        Assert.Equal("default", cfg.Client.ActiveEndpoint);
    }

    [Fact]
    public void Load_UnknownActive_UsesFirstProfile()
    {
        var path = Write("""
            client:
              active_endpoint: missing
              endpoints:
                - name: home
                  server_addr: home.example.com:443
                  psk: psk-home-0123456789
                - name: backup
                  server_addr: backup.example.com:443
                  psk: psk-backup-0123456789
            """);

        var cfg = ConfigService.Load(path);

        Assert.Equal("home", cfg.Client.ActiveEndpoint);
    }

    [Fact]
    public void Load_EndpointsWinOverMirror()
    {
        var path = Write("""
            client:
              active_endpoint: home
              endpoints:
                - name: home
                  server_addr: home.example.com:443
                  outer_sni: home-sni.example.com
                  psk: psk-home-0123456789
              server_addr: stale.example.com:443
              outer_sni: stale.example.com
              psk: stale-psk-0123456789
            """);

        var cfg = ConfigService.Load(path);

        var only = Assert.Single(cfg.Client.Endpoints);
        Assert.Equal("home.example.com:443", only.ServerAddr);
        Assert.Equal("home-sni.example.com", only.OuterSni);
        Assert.Equal("psk-home-0123456789", only.Psk);
        Assert.Equal("home", cfg.Client.ActiveEndpoint);
    }

    [Fact]
    public void Save_WritesEndpointsActiveAndLegacyMirror()
    {
        var cfg = new GuiClientConfig();
        cfg.Client.Endpoints = new List<EndpointProfile>
        {
            Endpoint("home", "home.example.com:443", "home.example.com", "psk-home-0123456789"),
            Endpoint("backup", "backup.example.com:8443", "", "psk-backup-0123456789"),
        };
        cfg.Client.ActiveEndpoint = "backup";
        cfg.Client.PadMultiple = 64;
        cfg.Client.KeepaliveS = 20;
        cfg.Client.WintunDllPath = "./custom.dll";
        cfg.FullTunnel.Mtu = 1300;
        cfg.FullTunnel.DnsMode = "tunnel";
        cfg.FullTunnel.ReuseAdapter = true;
        var path = Path.Combine(_dir, "saved.yaml");

        ConfigService.Save(path, cfg);
        var raw = File.ReadAllText(path);
        var reloaded = ConfigService.Load(path);

        Assert.Contains("endpoints:", raw);
        Assert.Contains("active_endpoint: backup", raw);
        Assert.Equal(2, reloaded.Client.Endpoints.Count);
        Assert.Equal("backup", reloaded.Client.ActiveEndpoint);
        Assert.Equal("backup.example.com:8443", reloaded.Client.ServerAddr);
        // Empty SNI is mirrored as the host so core reads a usable SNI.
        Assert.Equal("backup.example.com", reloaded.Client.OuterSni);
        Assert.Equal("psk-backup-0123456789", reloaded.Client.Psk);
        Assert.Equal(64, reloaded.Client.PadMultiple);
        Assert.Equal(20, reloaded.Client.KeepaliveS);
        Assert.Equal("./custom.dll", reloaded.Client.WintunDllPath);
        Assert.Equal(1300, reloaded.FullTunnel.Mtu);
        // File-only opt-in survives a GUI save (no toggle exposes it).
        Assert.Contains("reuse_adapter: true", raw);
        Assert.True(reloaded.FullTunnel.ReuseAdapter);
    }

    [Fact]
    public void Save_KeepsSharedRoutingSettings()
    {
        var cfg = new GuiClientConfig();
        cfg.Client.Endpoints = new List<EndpointProfile>
        {
            Endpoint("home", "home.example.com:443", psk: "psk-home-0123456789"),
        };
        cfg.Client.ActiveEndpoint = "home";
        cfg.Routing.Rules.Add(new RouteRule
        {
            Name = "lan",
            Action = "direct",
            WhenKind = "cidr",
            WhenValue = "192.168.0.0/16",
        });
        var path = Path.Combine(_dir, "routing.yaml");

        ConfigService.Save(path, cfg);
        var reloaded = ConfigService.Load(path);

        var rule = Assert.Single(reloaded.Routing.Rules);
        Assert.Equal("lan", rule.Name);
        Assert.Equal("direct", rule.Action);
        Assert.Equal("cidr", rule.WhenKind);
        Assert.Equal("192.168.0.0/16", rule.WhenValue);
    }

    [Fact]
    public void Save_KeepsRoutingPresets()
    {
        var cfg = new GuiClientConfig();
        cfg.Client.Endpoints = new List<EndpointProfile>
        {
            Endpoint("home", "home.example.com:443", psk: "psk-home-0123456789"),
        };
        cfg.Client.ActiveEndpoint = "home";
        cfg.Routing.Presets.Add("ru");
        var path = Path.Combine(_dir, "presets.yaml");

        ConfigService.Save(path, cfg);
        var raw = File.ReadAllText(path);
        var reloaded = ConfigService.Load(path);

        Assert.Contains("presets:", raw);
        Assert.Equal(new[] { "ru" }, reloaded.Routing.Presets);
    }

    [Fact]
    public void Save_WithoutEndpoints_WritesEmptyMirror()
    {
        var cfg = new GuiClientConfig();
        var path = Path.Combine(_dir, "empty.yaml");

        ConfigService.Save(path, cfg);
        var reloaded = ConfigService.Load(path);

        Assert.Empty(reloaded.Client.Endpoints);
        Assert.Equal("", reloaded.Client.ServerAddr);
        Assert.Equal("", reloaded.Client.ActiveEndpoint);
    }

    [Fact]
    public void Save_KeepsHotspotSection()
    {
        var cfg = new GuiClientConfig();
        cfg.Client.Endpoints = new List<EndpointProfile>
        {
            Endpoint("home", "home.example.com:443", psk: "psk-home-0123456789"),
        };
        cfg.Client.ActiveEndpoint = "home";
        cfg.Hotspot.Enabled = true;
        cfg.Hotspot.Ssid = "Cafe";
        cfg.Hotspot.Password = "coffee123";
        cfg.Hotspot.Iface = "wlp2s0";
        var path = Path.Combine(_dir, "hotspot.yaml");

        ConfigService.Save(path, cfg);
        var raw = File.ReadAllText(path);
        var reloaded = ConfigService.Load(path);

        Assert.Contains("hotspot:", raw);
        Assert.True(reloaded.Hotspot.Enabled);
        Assert.Equal("Cafe", reloaded.Hotspot.Ssid);
        Assert.Equal("coffee123", reloaded.Hotspot.Password);
        Assert.Equal("wlp2s0", reloaded.Hotspot.Iface);
    }

    [Theory]
    [InlineData("client:\n  endpoints: [")]
    [InlineData("just some text\n")]
    [InlineData("- home\n- backup\n")]
    public void Load_DamagedFile_ThrowsInsteadOfLookingEmpty(string text)
    {
        var path = Write(text);

        Assert.ThrowsAny<Exception>(() => ConfigService.Load(path));
    }

    [Fact]
    public void Load_FileOfNuls_Throws()
    {
        // What a power cut in the middle of a write can leave behind.
        var path = Write(new string('\0', 64));

        Assert.ThrowsAny<Exception>(() => ConfigService.Load(path));
    }

    [Theory]
    [InlineData("")]
    [InlineData("\r\n")]
    [InlineData("# nothing here yet\n")]
    public void Load_BlankFile_IsAnEmptyConfig(string text)
    {
        var path = Write(text);

        Assert.Empty(ConfigService.Load(path).Client.Endpoints);
    }

    [Fact]
    public void Save_ThatCannotFinish_KeepsTheOldFile()
    {
        var path = Write("client:\n  server_addr: home.example.com:443\n");
        var before = File.ReadAllText(path);
        // The new text has nowhere to go: a directory took its place.
        Directory.CreateDirectory(path + ".tmp");

        Assert.ThrowsAny<Exception>(() => ConfigService.Save(path, new GuiClientConfig()));

        Assert.Equal(before, File.ReadAllText(path));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Save_ReplacesTheFile_AndLeavesNoTempBehind(bool openElsewhere)
    {
        var path = Write("client: {}\n");
        var cfg = new GuiClientConfig();
        cfg.Client.Endpoints.Add(Endpoint("home", "home.example.com:443"));

        // An editor that keeps the file open must not turn saving into an error.
        using (openElsewhere
                   ? new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite)
                   : null)
        {
            ConfigService.Save(path, cfg);
        }

        Assert.Single(ConfigService.Load(path).Client.Endpoints);
        Assert.Equal(new[] { path }, Directory.GetFiles(_dir));
    }

    [Fact]
    public void Save_DropsUnsupportedFullTunnelFlags_LoadIgnoresThem()
    {
        // `enabled=false` / `kill_switch=true` / `restore_on_exit=false` are
        // refused by the core (unimplemented in v1.5); the GUI must neither
        // offer them nor round-trip them, or Up() fails on its own file.
        var path = Write("""
            client:
              server_addr: home.example.com:443
              psk: psk-home-0123456789
            full_tunnel:
              enabled: false
              mtu: 1300
              kill_switch: true
              restore_on_exit: false
            """);

        var cfg = ConfigService.Load(path);
        ConfigService.Save(path, cfg);
        var text = File.ReadAllText(path);

        var start = text.IndexOf("full_tunnel:", StringComparison.Ordinal);
        Assert.True(start >= 0, "full_tunnel section is missing after save");
        var end = text.IndexOf("routing:", start, StringComparison.Ordinal);
        Assert.True(end > start, "routing section not found after full_tunnel");
        var section = text[start..end];
        Assert.Contains("mtu: 1300", section, StringComparison.Ordinal);
        Assert.DoesNotContain("enabled", section, StringComparison.Ordinal);
        Assert.DoesNotContain("kill_switch", section, StringComparison.Ordinal);
        Assert.DoesNotContain("restore_on_exit", section, StringComparison.Ordinal);
        Assert.Equal(1300, ConfigService.Load(path).FullTunnel.Mtu);
    }
}
