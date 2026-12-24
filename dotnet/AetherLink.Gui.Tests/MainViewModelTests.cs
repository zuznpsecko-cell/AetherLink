using AetherLink.Gui.Models;
using AetherLink.Gui.Services;
using AetherLink.Gui.ViewModels;
using Xunit;

namespace AetherLink.Gui.Tests;

public sealed class MainViewModelTests : IDisposable
{
    private const string TwoEndpoints = """
        client:
          active_endpoint: home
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
        """;

    private readonly string _dir = Path.Combine(
        Path.GetTempPath(), "aetherlink-gui-vm-tests", Guid.NewGuid().ToString("N"));

    private readonly string _path;
    private readonly FakeTunnelController _tunnel = new();

    public MainViewModelTests()
    {
        Directory.CreateDirectory(_dir);
        _path = Path.Combine(_dir, "client.yaml");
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

    private MainViewModel Create(string? yaml = null, Func<Task<string>>? egress = null)
    {
        if (yaml is not null)
        {
            File.WriteAllText(_path, yaml);
        }

        return new MainViewModel(
            _tunnel,
            _path,
            uiPost: action => action(),
            egress: egress ?? (() => Task.FromResult("203.0.113.9")));
    }

    private static void Fill(EndpointProfile endpoint, string name, string addr, string psk = "psk-0123456789abcdef")
    {
        endpoint.Name = name;
        endpoint.ServerAddr = addr;
        endpoint.OuterSni = "sni.example.com";
        endpoint.Psk = psk;
    }

    [Fact]
    public void AddEndpoint_AddsAndSelects()
    {
        var vm = Create();

        vm.AddEndpointCommand.Execute(null);

        var only = Assert.Single(vm.Endpoints);
        Assert.Same(only, vm.SelectedEndpoint);
        Assert.True(vm.HasSelection);
    }

    [Fact]
    public async Task Connect_UsesSelectedEndpoint_AndSavesMirror()
    {
        var vm = Create();
        vm.AddEndpointCommand.Execute(null);
        Fill(vm.SelectedEndpoint!, "home", "home.example.com:443", "psk-home-0123456789");

        await vm.ConnectDisconnectCommand.ExecuteAsync(null);

        var call = Assert.Single(_tunnel.Calls);
        Assert.StartsWith("up:home:", call);
        var raw = call["up:home:".Length..];
        Assert.Contains("active_endpoint: home", raw);
        Assert.Contains("server_addr: home.example.com:443", raw);
        Assert.Contains("psk: psk-home-0123456789", raw);

        var saved = ConfigService.Load(_path);
        var endpoint = Assert.Single(saved.Client.Endpoints);
        Assert.Equal("home", endpoint.Name);
        Assert.Equal("home.example.com:443", saved.Client.ServerAddr);
        Assert.Equal("home", saved.Client.ActiveEndpoint);
        Assert.True(vm.IsUp);
        Assert.Equal("Up (home)", vm.StatusText);
    }

    [Fact]
    public async Task Connect_WithInvalidEndpoint_DoesNotCallNative()
    {
        var vm = Create();
        vm.AddEndpointCommand.Execute(null);
        Fill(vm.SelectedEndpoint!, "home", "not-an-address");
        _tunnel.Calls.Clear();

        await vm.ConnectDisconnectCommand.ExecuteAsync(null);

        Assert.Empty(_tunnel.Calls);
        Assert.Contains("server address must be host:port", vm.LastError);
    }

    [Fact]
    public async Task Connect_WithShortPsk_DoesNotCallNative()
    {
        var vm = Create();
        vm.AddEndpointCommand.Execute(null);
        Fill(vm.SelectedEndpoint!, "home", "home.example.com:443", "short-psk");
        _tunnel.Calls.Clear();

        await vm.ConnectDisconnectCommand.ExecuteAsync(null);

        Assert.Empty(_tunnel.Calls);
        Assert.Contains("PSK is too short", vm.LastError);
    }

    [Fact]
    public async Task Connect_WithNoEndpoints_DoesNotCallNative()
    {
        var vm = Create();

        await vm.ConnectDisconnectCommand.ExecuteAsync(null);

        Assert.Empty(_tunnel.Calls);
        Assert.Contains("add at least one endpoint", vm.LastError);
    }

    [Fact]
    public async Task Switch_WhenUp_ReconnectsWithSelectedProfile()
    {
        var vm = Create(TwoEndpoints);
        await vm.ConnectDisconnectCommand.ExecuteAsync(null);
        Assert.True(vm.IsUp);

        vm.SelectedEndpoint = vm.Endpoints[1];
        await vm.SwitchCompletion;

        Assert.Equal(3, _tunnel.Calls.Count);
        Assert.Equal("down", _tunnel.Calls[1]);
        Assert.StartsWith("up:backup:", _tunnel.Calls[2]);
        Assert.True(vm.IsUp);
        Assert.Equal("Up (backup)", vm.StatusText);
        Assert.Contains("active_endpoint: backup", File.ReadAllText(_path));
    }

    [Fact]
    public async Task Switch_WhenDown_OnlySelectsAndSaves()
    {
        var vm = Create(TwoEndpoints);

        vm.SelectedEndpoint = vm.Endpoints[1];
        await vm.SwitchCompletion;

        Assert.Empty(_tunnel.Calls);
        Assert.Contains("active_endpoint: backup", File.ReadAllText(_path));
    }

    [Fact]
    public void DeleteEndpoint_RemovesSelected_AndKeepsLast()
    {
        var vm = Create(TwoEndpoints);

        vm.DeleteEndpointCommand.Execute(null);

        var remaining = Assert.Single(vm.Endpoints);
        Assert.Equal("backup", remaining.Name);
        Assert.Same(remaining, vm.SelectedEndpoint);
        Assert.False(vm.CanDeleteEndpoint);

        vm.DeleteEndpointCommand.Execute(null);
        Assert.Single(vm.Endpoints);
    }

    [Fact]
    public async Task Switch_UpFailure_LeavesTunnelDown()
    {
        var vm = Create(TwoEndpoints);
        await vm.ConnectDisconnectCommand.ExecuteAsync(null);
        _tunnel.UpResult = false;

        vm.SelectedEndpoint = vm.Endpoints[1];
        await vm.SwitchCompletion;

        Assert.False(vm.IsUp);
        Assert.Equal("connect failed", vm.LastError);
        Assert.Equal("backup", vm.SelectedEndpoint!.Name);
    }

    [Fact]
    public async Task Connect_WithDuplicateNames_DoesNotCallNative()
    {
        var vm = Create("""
            client:
              active_endpoint: home
              endpoints:
                - name: home
                  server_addr: home.example.com:443
                  psk: psk-home-0123456789
                - name: HOME
                  server_addr: backup.example.com:443
                  psk: psk-backup-0123456789
            """);

        await vm.ConnectDisconnectCommand.ExecuteAsync(null);

        Assert.Empty(_tunnel.Calls);
        Assert.Contains("used twice", vm.LastError);
    }

    [Fact]
    public void DuplicateEndpoint_CopiesSelectedProfile()
    {
        var vm = Create(TwoEndpoints);

        vm.DuplicateEndpointCommand.Execute(null);

        Assert.Equal(3, vm.Endpoints.Count);
        Assert.Equal("home (copy)", vm.SelectedEndpoint!.Name);
        Assert.Equal("home.example.com:443", vm.SelectedEndpoint.ServerAddr);
        Assert.Equal("psk-home-0123456789", vm.SelectedEndpoint.Psk);
    }

    [Fact]
    public void ImportProfileFile_AddsSelectsAndSaves()
    {
        var vm = Create(TwoEndpoints);
        var file = Path.Combine(_dir, "import.aether");
        File.WriteAllText(file, ProfileFile.ToJson(new EndpointProfile
        {
            Name = "phone",
            ServerAddr = "phone.example.com:443",
            OuterSni = "sni.example.com",
            Psk = "psk-phone-0123456789",
        }));

        var error = vm.ImportProfileFrom(file);

        Assert.Null(error);
        Assert.Equal(3, vm.Endpoints.Count);
        Assert.Equal("phone", vm.SelectedEndpoint!.Name);
        var saved = ConfigService.Load(_path);
        Assert.Contains(saved.Client.Endpoints,
            e => e.Name == "phone" && e.ServerAddr == "phone.example.com:443");
        Assert.Equal("phone", saved.Client.ActiveEndpoint);
    }

    [Fact]
    public void ImportProfileFile_KeepsExistingNamesUnique()
    {
        var vm = Create(TwoEndpoints);
        var file = Path.Combine(_dir, "duplicate.aether");
        File.WriteAllText(file, ProfileFile.ToJson(new EndpointProfile
        {
            Name = "home",
            ServerAddr = "other.example.com:443",
            Psk = "psk-other-0123456789",
        }));

        var error = vm.ImportProfileFrom(file);

        Assert.Null(error);
        Assert.Equal(3, vm.Endpoints.Count);
        Assert.Equal("home 2", vm.SelectedEndpoint!.Name);
        Assert.Equal("other.example.com:443", vm.SelectedEndpoint.ServerAddr);
    }

    [Fact]
    public void ImportProfileFile_KeepsTheCaOnTheImportedProfile()
    {
        var vm = Create(TwoEndpoints);
        var file = Path.Combine(_dir, "with-ca.aether");
        const string pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----";
        File.WriteAllText(file, ProfileFile.ToJson(new EndpointProfile
        {
            Name = "phone",
            ServerAddr = "phone.example.com:443",
            Psk = "psk-phone-0123456789",
            CaPem = pem,
        }));

        var error = vm.ImportProfileFrom(file);

        Assert.Null(error);
        Assert.Equal(pem, vm.SelectedEndpoint!.CaPem);
        var saved = ConfigService.Load(_path);
        Assert.Contains(saved.Client.Endpoints,
            e => e.Name == "phone" && e.CaPem == pem);
    }

    [Fact]
    public void ImportProfileFile_RejectsMalformedFile()
    {
        var vm = Create(TwoEndpoints);
        var file = Path.Combine(_dir, "bad.aether");
        File.WriteAllText(file, """{"aetherlink_profile":9}""");

        var error = vm.ImportProfileFrom(file);

        Assert.NotNull(error);
        Assert.Contains("unsupported profile version 9", error);
        Assert.Equal(2, vm.Endpoints.Count);
    }

    [Fact]
    public void ExportProfileFile_WritesTheSelectedProfile()
    {
        var vm = Create(TwoEndpoints);
        var file = Path.Combine(_dir, "export.aether");

        var error = vm.ExportProfileTo(file);

        Assert.Null(error);
        var parsed = ProfileFile.Read(file);
        Assert.Equal("home", parsed.Name);
        Assert.Equal("home.example.com:443", parsed.ServerAddr);
        Assert.Equal("psk-home-0123456789", parsed.Psk);
    }

    [Fact]
    public void ExportProfileFile_WithoutSelectionFails()
    {
        var vm = Create();
        var file = Path.Combine(_dir, "none.aether");

        var error = vm.ExportProfileTo(file);

        Assert.Equal("select a profile to export", error);
        Assert.False(File.Exists(file));
    }

    [Fact]
    public void SaveConfig_DropsFullyEmptyRules()
    {
        var vm = Create(TwoEndpoints);
        vm.AddRuleCommand.Execute(null);

        vm.SaveConfig();

        Assert.Single(vm.Rules);
        Assert.Empty(ConfigService.Load(_path).Routing.Rules);
    }

    [Fact]
    public void RuPreset_RoundTripsThroughConfig()
    {
        // Given: a config that already enables the preset.
        var vm = Create("""
            client:
              server_addr: home.example.com:443
              psk: psk-home-0123456789
            routing:
              presets: [ru]
            """);
        Assert.True(vm.RuPreset);

        // When: the user turns it off and saves -> Then: the key is gone.
        vm.RuPreset = false;
        vm.SaveConfig();
        Assert.Empty(ConfigService.Load(_path).Routing.Presets);

        // And enabling it again persists `ru`.
        vm.RuPreset = true;
        vm.SaveConfig();
        Assert.Equal(new[] { "ru" }, ConfigService.Load(_path).Routing.Presets);
    }

    [Fact]
    public void Shutdown_PersistsProfileEdits()
    {
        var vm = Create();
        vm.AddEndpointCommand.Execute(null);
        Fill(vm.SelectedEndpoint!, "saved", "saved.example.com:443");

        vm.Shutdown(TimeSpan.FromSeconds(1));

        var saved = ConfigService.Load(_path);
        var endpoint = Assert.Single(saved.Client.Endpoints);
        Assert.Equal("saved", endpoint.Name);
        Assert.Equal("saved.example.com:443", saved.Client.ServerAddr);
    }

    [Fact]
    public void LoadConfig_MigratesLegacySingleServer()
    {
        var vm = Create("""
            client:
              server_addr: legacy.example.com:443
              outer_sni: legacy.example.com
              psk: legacy-psk-0123456789
            """);

        var only = Assert.Single(vm.Endpoints);
        Assert.Equal("default", only.Name);
        Assert.Same(only, vm.SelectedEndpoint);
    }

    [Fact]
    public async Task BrokenConfig_IsNeverOverwritten()
    {
        // A slip in a hand-edited file: the last bracket is gone.
        var broken = TwoEndpoints.Replace("rules: []", "rules: [");
        var vm = Create(broken);
        Assert.StartsWith("config load:", vm.LastError);
        Assert.Empty(vm.Endpoints);
        var profile = Path.Combine(_dir, "import.aether");
        File.WriteAllText(profile, ProfileFile.ToJson(new EndpointProfile
        {
            Name = "phone",
            ServerAddr = "phone.example.com:443",
            Psk = "psk-phone-0123456789",
        }));

        // Everything that saves: a new profile, an import, Connect and closing.
        vm.AddEndpointCommand.Execute(null);
        Fill(vm.SelectedEndpoint!, "home", "home.example.com:443");
        Assert.StartsWith("config load:", vm.ImportProfileFrom(profile));
        await vm.ConnectDisconnectCommand.ExecuteAsync(null);
        Assert.StartsWith("config load:", vm.LastError);
        vm.Shutdown(TimeSpan.FromSeconds(1));

        // The two profiles and their PSKs are still there for the user to fix.
        Assert.Equal(broken, File.ReadAllText(_path));
        Assert.DoesNotContain(_tunnel.Calls, call => call.StartsWith("up:"));
    }

    [Fact]
    public void RepairedConfig_CanBeSavedAgain()
    {
        var vm = Create("client: [");
        Assert.StartsWith("config load:", vm.LastError);

        File.WriteAllText(_path, TwoEndpoints);
        vm.LoadConfig();
        vm.SelectedEndpoint = vm.Endpoints[1];

        var saved = ConfigService.Load(_path);
        Assert.Equal(2, saved.Client.Endpoints.Count);
        Assert.Equal("backup", saved.Client.ActiveEndpoint);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Connect_ShowsProgressDuringNativeCall_AndClearsIt(bool succeeds)
    {
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var release = new ManualResetEventSlim();
        _tunnel.UpResult = succeeds;
        _tunnel.BeforeUp = () =>
        {
            entered.TrySetResult();
            if (!release.Wait(TimeSpan.FromSeconds(10)))
            {
                throw new TimeoutException("test did not release connect");
            }
        };
        var vm = Create(TwoEndpoints);
        var connect = vm.ConnectDisconnectCommand.ExecuteAsync(null);
        try
        {
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.True(vm.IsWorking);
            Assert.Contains("Connecting", vm.ProgressText);
            Assert.False(vm.CanEditEndpoints);
            // Cancel must remain clickable while the async command is running.
            Assert.True(vm.ConnectDisconnectCommand.CanExecute(null));
        }
        finally
        {
            release.Set();
            await connect;
        }

        Assert.False(vm.IsWorking);
        Assert.False(vm.IsCheckingEgress);
        Assert.True(vm.CanEditEndpoints);
        Assert.Equal(succeeds, vm.IsUp);
    }

    [Fact]
    public async Task Connect_NativeException_ClearsProgress()
    {
        _tunnel.BeforeUp = () => throw new InvalidOperationException("native load failed");
        var vm = Create(TwoEndpoints);

        await vm.ConnectDisconnectCommand.ExecuteAsync(null);

        Assert.False(vm.IsWorking);
        Assert.True(vm.CanEditEndpoints);
        Assert.Contains("native load failed", vm.LastError);
    }

    [Fact]
    public async Task Disconnect_DuringEgressCheck_DiscardsLateResult()
    {
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var reply = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        var vm = Create(TwoEndpoints, () =>
        {
            started.TrySetResult();
            return reply.Task; // Deliberately ignores cancellation: emulate a late reply.
        });
        var connect = vm.ConnectDisconnectCommand.ExecuteAsync(null);
        await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(vm.IsWorking);
        Assert.True(vm.IsCheckingEgress);
        Assert.Contains("egress", vm.ProgressText);
        Assert.True(vm.ConnectDisconnectCommand.CanExecute(null));

        await vm.ConnectDisconnectCommand.ExecuteAsync(null);
        reply.SetResult("203.0.113.100");
        await connect;

        Assert.False(vm.IsUp);
        Assert.False(vm.IsWorking);
        Assert.False(vm.IsCheckingEgress);
        Assert.Equal("-", vm.EgressIp);
    }

    [Fact]
    public async Task EgressException_DoesNotFailOrDisconnectTunnel()
    {
        var vm = Create(TwoEndpoints, () => Task.FromException<string>(new HttpRequestException("DNS failed")));

        await vm.ConnectDisconnectCommand.ExecuteAsync(null);

        Assert.True(vm.IsUp);
        Assert.False(vm.IsWorking);
        Assert.Contains("IP not verified", vm.EgressIp);
        Assert.Empty(vm.LastError);
    }


    [Fact]
    public async Task Cancel_DuringNativeConnect_DoesNotLeaveLateTunnelUp()
    {
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var release = new ManualResetEventSlim();
        _tunnel.BeforeUp = () =>
        {
            entered.TrySetResult();
            if (!release.Wait(TimeSpan.FromSeconds(10)))
            {
                throw new TimeoutException("test did not release connect");
            }
        };
        var vm = Create(TwoEndpoints);
        var connect = vm.ConnectDisconnectCommand.ExecuteAsync(null);
        try
        {
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.True(vm.ConnectDisconnectCommand.CanExecute(null));
            await vm.ConnectDisconnectCommand.ExecuteAsync(null);
            // Native Up has not returned yet; cancellation is still pending.
            Assert.True(vm.IsWorking);
        }
        finally
        {
            release.Set();
            await connect;
        }

        Assert.False(vm.IsUp);
        Assert.False(vm.IsWorking);
        Assert.Equal("-", vm.EgressIp);
    }

}
