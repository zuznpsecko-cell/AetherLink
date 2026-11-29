using AetherLink.Gui.Models;
using AetherLink.Gui.Services;
using AetherLink.Gui.ViewModels;
using Xunit;

namespace AetherLink.Gui.Tests;

internal sealed class FakeHotspotController : IHotspotController
{
    public bool IsSupported { get; set; } = true;
    public List<string> Calls { get; } = new();
    public HotspotStatus CurrentStatus { get; set; } = HotspotStatus.Stopped;
    public List<string> AvailableIfaces { get; set; } = new() { "auto", "wlan0" };
    public (bool Ok, string Message) NextStartResult { get; set; } = (true, "Hotspot started");
    public (bool Ok, string Message) NextStopResult { get; set; } = (true, "Hotspot stopped");

    public IReadOnlyList<string> ListInterfaces() => AvailableIfaces;

    public Task<HotspotStatus> GetStatusAsync(CancellationToken ct = default)
        => Task.FromResult(CurrentStatus);

    public Task<(bool Ok, string Message)> StartAsync(HotspotSection cfg, CancellationToken ct = default)
    {
        Calls.Add($"start:{cfg.Iface}:{cfg.Ssid}:{cfg.Band}:{cfg.Cidr}:{cfg.VpnOnly}");
        if (NextStartResult.Ok)
        {
            CurrentStatus = new HotspotStatus(
                true,
                "nmcli",
                cfg.Iface == "auto" ? "wlan0" : cfg.Iface,
                cfg.Ssid,
                cfg.Cidr.Split('/')[0],
                1,
                cfg.VpnOnly);
        }

        return Task.FromResult(NextStartResult);
    }

    public Task<(bool Ok, string Message)> StopAsync(CancellationToken ct = default)
    {
        Calls.Add("stop");
        if (NextStopResult.Ok)
        {
            CurrentStatus = HotspotStatus.Stopped;
        }

        return Task.FromResult(NextStopResult);
    }
}

public sealed class HotspotTests : IDisposable
{
    private readonly string _dir = Path.Combine(
        Path.GetTempPath(), "aetherlink-hotspot-tests", Guid.NewGuid().ToString("N"));

    public HotspotTests()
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
        }
    }

    [Fact]
    public void Validate_AcceptsValidConfig_AndRejectsInvalidFields()
    {
        var good = new HotspotSection
        {
            Iface = "wlan0",
            Ssid = "ThinClient-VPN",
            Password = "strong-wifi-password",
            Band = "bg",
            Cidr = "192.168.50.1/24",
            VpnOnly = true,
        };
        Assert.Null(HotspotRules.Validate(good));

        Assert.NotNull(HotspotRules.Validate(new HotspotSection
        {
            Ssid = "",
            Password = "strong-wifi-password",
        }));

        Assert.NotNull(HotspotRules.Validate(new HotspotSection
        {
            Ssid = "ValidSSID",
            Password = "short",
        }));

        Assert.NotNull(HotspotRules.Validate(new HotspotSection
        {
            Ssid = "ValidSSID",
            Password = "strong-wifi-password",
            Band = "6ghz",
        }));

        Assert.NotNull(HotspotRules.Validate(new HotspotSection
        {
            Ssid = "ValidSSID",
            Password = "strong-wifi-password",
            Cidr = "not-a-cidr",
        }));
    }

    [Fact]
    public void ParseStatusJson_ExtractsRunningHotspotFields()
    {
        const string json = """
            {"running":true,"backend":"nmcli","iface":"wlan0","ssid":"MyAP","gateway_ip":"192.168.50.1","clients":3,"vpn_only":true}
            """;
        var st = HotspotRules.ParseStatusJson(json);
        Assert.True(st.Running);
        Assert.Equal("nmcli", st.Backend);
        Assert.Equal("wlan0", st.Iface);
        Assert.Equal("MyAP", st.Ssid);
        Assert.Equal("192.168.50.1", st.GatewayIp);
        Assert.Equal(3, st.Clients);
        Assert.True(st.VpnOnly);
        Assert.Contains("3 client(s)", HotspotRules.FormatStatus(st, true));
    }

    [Fact]
    public void ConfigService_RoundTripsShareLanAndHotspotSettings()
    {
        var cfg = new GuiClientConfig();
        cfg.FullTunnel.ShareLan = true;
        cfg.FullTunnel.KillSwitch = true;
        cfg.Hotspot.Iface = "wlp2s0";
        cfg.Hotspot.Ssid = "Office-ThinAP";
        cfg.Hotspot.Password = "ap-secret-passphrase";
        cfg.Hotspot.Band = "a";
        cfg.Hotspot.Cidr = "10.50.0.1/24";
        cfg.Hotspot.VpnOnly = false;

        var path = Path.Combine(_dir, "hotspot.yaml");
        ConfigService.Save(path, cfg);
        var loaded = ConfigService.Load(path);

        Assert.True(loaded.FullTunnel.ShareLan);
        Assert.True(loaded.FullTunnel.KillSwitch);
        Assert.Equal("wlp2s0", loaded.Hotspot.Iface);
        Assert.Equal("Office-ThinAP", loaded.Hotspot.Ssid);
        Assert.Equal("ap-secret-passphrase", loaded.Hotspot.Password);
        Assert.Equal("a", loaded.Hotspot.Band);
        Assert.Equal("10.50.0.1/24", loaded.Hotspot.Cidr);
        Assert.False(loaded.Hotspot.VpnOnly);
    }

    [Fact]
    public async Task ToggleHotspot_EnablesShareLanStartsStopsAndCleansUpOnShutdown()
    {
        var path = Path.Combine(_dir, "vm.yaml");
        var tunnel = new FakeTunnelController();
        var hotspot = new FakeHotspotController();
        var vm = new MainViewModel(
            tunnel,
            path,
            uiPost: a => a(),
            egress: () => Task.FromResult("203.0.113.10"),
            hotspot: hotspot);

        vm.HotspotIface = "wlan0";
        vm.HotspotSsid = "ThinClient-AP";
        vm.HotspotPassword = "super-secret-wifi-pass";
        vm.HotspotBand = "bg";

        await vm.ToggleHotspotCommand.ExecuteAsync(null);

        Assert.True(vm.ShareLan);
        Assert.True(vm.HotspotRunning);
        Assert.Contains("Active (nmcli)", vm.HotspotStatusText);
        Assert.Single(hotspot.Calls);
        Assert.Contains("share_lan: true", File.ReadAllText(path));

        // Shutdown stops active hotspot once (idempotent across Closing + ProcessExit).
        vm.Shutdown(TimeSpan.FromSeconds(2));
        vm.Shutdown(TimeSpan.FromSeconds(2));
        Assert.Equal(2, hotspot.Calls.Count);
        Assert.Equal("stop", hotspot.Calls[1]);
    }

    [Fact]
    public void LinuxDesktopEntry_ContainsMinimizedExec()
    {
        var entry = AutostartService.BuildLinuxDesktopEntry("/opt/aetherlink/gui/AetherLink.Gui");
        Assert.Contains("[Desktop Entry]", entry);
        Assert.Contains("Exec=\"/opt/aetherlink/gui/AetherLink.Gui\" --minimized", entry);
    }
}
