// Typed subset of configs/client.example.yaml that the GUI edits.
// All scalar transport fields round-trip (Load+Save); anything truly
// unknown is still dropped on save, but the core re-validates at Up().

using YamlDotNet.Serialization;

namespace AetherLink.Gui.Models;

public sealed class ClientSection
{
    [YamlMember(Alias = "server_addr")]
    public string ServerAddr { get; set; } = "";

    [YamlMember(Alias = "outer_sni")]
    public string OuterSni { get; set; } = "";

    [YamlMember(Alias = "psk")]
    public string Psk { get; set; } = "";

    [YamlMember(Alias = "pad_multiple")]
    public int PadMultiple { get; set; } = 128;

    [YamlMember(Alias = "keepalive_s")]
    public int KeepaliveS { get; set; } = 15;

    [YamlMember(Alias = "wintun_dll_path")]
    public string WintunDllPath { get; set; } = "./wintun.dll";

    /// <summary>
    /// Connection profiles. The active one is mirrored into
    /// server_addr/outer_sni/psk so core and CLI keep reading one server.
    /// </summary>
    public List<EndpointProfile> Endpoints { get; set; } = new();

    public string ActiveEndpoint { get; set; } = "";
}

public sealed class FullTunnelSection
{
    [YamlMember(Alias = "enabled")]
    public bool Enabled { get; set; } = true;

    [YamlMember(Alias = "mtu")]
    public int Mtu { get; set; } = 1400;

    [YamlMember(Alias = "dns_mode")]
    public string DnsMode { get; set; } = "tunnel";

    [YamlMember(Alias = "kill_switch")]
    public bool KillSwitch { get; set; } = false;

    [YamlMember(Alias = "restore_on_exit")]
    public bool RestoreOnExit { get; set; } = true;

    [YamlMember(Alias = "include_private_lan_direct")]
    public bool IncludePrivateLanDirect { get; set; } = true;

    /// <summary>
    /// File-only opt-in: keep the Wintun adapter between sessions. There is
    /// deliberately no GUI control; the property exists so Save preserves it.
    /// </summary>
    [YamlMember(Alias = "reuse_adapter")]
    public bool ReuseAdapter { get; set; } = false;
}

public sealed class RouteRule
{
    // Flat UI shape; serialized as {name, action, priority?, when:{kind: value}}
    // to match the core schema (Rule::from_doc).
    [YamlMember(Alias = "name")]
    public string Name { get; set; } = "";

    [YamlMember(Alias = "action")]
    public string Action { get; set; } = "direct";

    [YamlMember(Alias = "priority")]
    public int Priority { get; set; } = 50;

    [YamlIgnore]
    public string WhenKind { get; set; } = "domain";

    [YamlIgnore]
    public string WhenValue { get; set; } = "";

    public string Display => string.IsNullOrEmpty(WhenValue) ? Name : $"{WhenKind}:{WhenValue}";

    public Dictionary<string, object> ToMapping() => new()
    {
        ["name"] = Name,
        ["action"] = Action,
        ["priority"] = Priority,
        ["when"] = new Dictionary<string, object> { [WhenKind] = WhenValue },
    };

    public static RouteRule FromMapping(IDictionary<object, object?> map)
    {
        static string Str(object? v) => v?.ToString() ?? "";
        var r = new RouteRule();
        foreach (var kv in map)
        {
            var k = Str(kv.Key);
            if (k == "name") r.Name = Str(kv.Value);
            else if (k == "action") r.Action = Str(kv.Value);
            else if (k == "priority" && int.TryParse(Str(kv.Value), out var p)) r.Priority = p;
            else if (k == "when" && kv.Value is IDictionary<object, object?> w)
            {
                foreach (var ww in w)
                {
                    r.WhenKind = Str(ww.Key);
                    r.WhenValue = Str(ww.Value);
                    break;
                }
            }
        }
        return r;
    }
}

public sealed class RoutingSection
{
    [YamlMember(Alias = "default_action")]
    public string DefaultAction { get; set; } = "tunnel";

    [YamlMember(Alias = "rules")]
    public List<RouteRule> Rules { get; set; } = new();

    [YamlMember(Alias = "presets")]
    public List<string> Presets { get; set; } = new();
}

/// <summary>
/// WiFi hotspot sharing the tunnelled traffic (Linux only at apply time;
/// the section round-trips on every OS so one config works everywhere).
/// </summary>
public sealed class HotspotSection
{
    [YamlMember(Alias = "enabled")]
    public bool Enabled { get; set; } = false;

    [YamlMember(Alias = "ssid")]
    public string Ssid { get; set; } = "AetherLink";

    [YamlMember(Alias = "password")]
    public string Password { get; set; } = "";

    [YamlMember(Alias = "iface")]
    public string Iface { get; set; } = "";
}

public sealed class GuiClientConfig
{
    [YamlMember(Alias = "client")]
    public ClientSection Client { get; set; } = new();

    [YamlMember(Alias = "full_tunnel")]
    public FullTunnelSection FullTunnel { get; set; } = new();

    [YamlMember(Alias = "routing")]
    public RoutingSection Routing { get; set; } = new();

    [YamlMember(Alias = "hotspot")]
    public HotspotSection Hotspot { get; set; } = new();
}
