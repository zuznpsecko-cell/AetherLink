// Thin Linux Wi-Fi Access Point (Hotspot) controller.
//
// Tunnel packet I/O, NAT, DNS redirect, and IPv6 protection live in Rust core;
// this service only invokes the OS host script (`hotspot_linux.sh`) to manage
// NetworkManager / hostapd + dnsmasq on Linux thin clients.
// Hotspot WPA2 password is passed via environment variable only and never logged.

using System.Diagnostics;
using System.Net;
using System.Text.Json;
using AetherLink.Gui.Models;

namespace AetherLink.Gui.Services;

internal sealed record HotspotStatus(
    bool Running,
    string Backend,
    string Iface,
    string Ssid,
    string GatewayIp,
    int Clients,
    bool VpnOnly)
{
    public static HotspotStatus Stopped { get; } =
        new(false, "", "", "", "", 0, true);
}

internal interface IHotspotController
{
    bool IsSupported { get; }
    IReadOnlyList<string> ListInterfaces();
    Task<HotspotStatus> GetStatusAsync(CancellationToken ct = default);
    Task<(bool Ok, string Message)> StartAsync(HotspotSection cfg, CancellationToken ct = default);
    Task<(bool Ok, string Message)> StopAsync(CancellationToken ct = default);
}

internal static class HotspotRules
{
    public static string? Validate(HotspotSection cfg)
    {
        var ssid = cfg.Ssid?.Trim() ?? "";
        if (ssid.Length == 0 || ssid.Length > 32 || ssid.Contains('\n') || ssid.Contains('\r'))
        {
            return "Hotspot SSID must be 1..32 characters.";
        }

        var pass = cfg.Password ?? "";
        if (pass.Length < 8 || pass.Length > 63 || pass.Contains('\n') || pass.Contains('\r'))
        {
            return "Hotspot WPA2 password must be 8..63 characters.";
        }

        var band = cfg.Band?.Trim() ?? "";
        if (band != "bg" && band != "a")
        {
            return "Hotspot band must be 'bg' (2.4 GHz) or 'a' (5 GHz).";
        }

        var cidr = cfg.Cidr?.Trim() ?? "";
        var slash = cidr.IndexOf('/');
        if (slash <= 0 || slash == cidr.Length - 1)
        {
            return "Hotspot CIDR must be IPv4/prefix (e.g. 192.168.50.1/24).";
        }

        if (!IPAddress.TryParse(cidr[..slash], out var ip)
            || ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork
            || !int.TryParse(cidr[(slash + 1)..], out var prefix)
            || prefix < 16
            || prefix > 30)
        {
            return "Hotspot CIDR must be a valid IPv4/16..30 subnet (e.g. 192.168.50.1/24).";
        }

        return null;
    }

    public static HotspotStatus ParseStatusJson(string json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return HotspotStatus.Stopped;
        }

        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            var running = root.TryGetProperty("running", out var r) && r.ValueKind == JsonValueKind.True;
            var backend = root.TryGetProperty("backend", out var b) ? b.GetString() ?? "" : "";
            var iface = root.TryGetProperty("iface", out var i) ? i.GetString() ?? "" : "";
            var ssid = root.TryGetProperty("ssid", out var s) ? s.GetString() ?? "" : "";
            var gw = root.TryGetProperty("gateway_ip", out var g) ? g.GetString() ?? "" : "";
            var clients = root.TryGetProperty("clients", out var c) && c.TryGetInt32(out var n) ? n : 0;
            var vpnOnly = !root.TryGetProperty("vpn_only", out var v) || v.ValueKind != JsonValueKind.False;
            return new HotspotStatus(running, backend, iface, ssid, gw, clients, vpnOnly);
        }
        catch
        {
            return HotspotStatus.Stopped;
        }
    }

    public static string FormatStatus(HotspotStatus st, bool supported)
    {
        if (!supported)
        {
            return "Unavailable (Linux host required)";
        }

        if (!st.Running)
        {
            return "Stopped";
        }

        var mode = st.VpnOnly ? "VPN-only" : "WAN-fallback";
        return $"Active ({st.Backend}) · {st.Iface} · '{st.Ssid}' · {st.GatewayIp} · {st.Clients} client(s) · {mode}";
    }
}

internal sealed class LinuxHotspotService : IHotspotController
{
    public bool IsSupported => OperatingSystem.IsLinux();

    private static string? FindScript()
    {
        var baseDir = AppContext.BaseDirectory;
        var candidates = new[]
        {
            Path.Combine(baseDir, "hotspot_linux.sh"),
            Path.Combine(baseDir, "scripts", "hotspot_linux.sh"),
            Path.GetFullPath(Path.Combine(baseDir, "..", "..", "..", "..", "..", "scripts", "hotspot_linux.sh")),
        };
        return candidates.FirstOrDefault(File.Exists);
    }

    public IReadOnlyList<string> ListInterfaces()
    {
        var list = new List<string> { "auto" };
        if (!IsSupported)
        {
            return list;
        }

        try
        {
            const string sysNet = "/sys/class/net";
            if (Directory.Exists(sysNet))
            {
                foreach (var dir in Directory.GetDirectories(sysNet))
                {
                    var name = Path.GetFileName(dir);
                    if (string.IsNullOrEmpty(name) || name == "lo" || name == "aether0" || name.StartsWith("p2p-", StringComparison.Ordinal))
                    {
                        continue;
                    }

                    if (Directory.Exists(Path.Combine(dir, "wireless"))
                        || Directory.Exists(Path.Combine(dir, "phy80211")))
                    {
                        list.Add(name);
                    }
                }
            }
        }
        catch
        {
        }

        return list;
    }

    public async Task<HotspotStatus> GetStatusAsync(CancellationToken ct = default)
    {
        if (!IsSupported)
        {
            return HotspotStatus.Stopped;
        }

        var script = FindScript();
        if (script is null)
        {
            return HotspotStatus.Stopped;
        }

        var (code, stdout, _) = await RunScriptAsync(script, new[] { "status", "--json" }, null, ct).ConfigureAwait(false);
        return code == 0 ? HotspotRules.ParseStatusJson(stdout) : HotspotStatus.Stopped;
    }

    public async Task<(bool Ok, string Message)> StartAsync(HotspotSection cfg, CancellationToken ct = default)
    {
        if (!IsSupported)
        {
            return (false, "Wi-Fi Hotspot mode is only supported on Linux.");
        }

        var err = HotspotRules.Validate(cfg);
        if (err is not null)
        {
            return (false, err);
        }

        var script = FindScript();
        if (script is null)
        {
            return (false, "hotspot_linux.sh not found next to the application.");
        }

        var args = new List<string>
        {
            "up",
            "--iface", string.IsNullOrWhiteSpace(cfg.Iface) ? "auto" : cfg.Iface.Trim(),
            "--ssid", cfg.Ssid.Trim(),
            "--band", cfg.Band.Trim(),
            "--cidr", cfg.Cidr.Trim(),
            cfg.VpnOnly ? "--vpn-only" : "--allow-wan",
        };
        var env = new Dictionary<string, string>
        {
            ["AETHERLINK_HOTSPOT_PASSWORD"] = cfg.Password,
        };

        var (code, stdout, stderr) = await RunScriptAsync(script, args, env, ct).ConfigureAwait(false);
        if (code == 0)
        {
            GuiLog.Info($"hotspot up: iface={cfg.Iface} ssid={cfg.Ssid} band={cfg.Band} vpnOnly={cfg.VpnOnly}");
            return (true, string.IsNullOrWhiteSpace(stdout) ? "Hotspot started." : stdout.Trim());
        }

        var msg = string.IsNullOrWhiteSpace(stderr) ? stdout.Trim() : stderr.Trim();
        GuiLog.Error($"hotspot start failed (exit {code}): {msg}");
        return (false, msg.Length > 0 ? msg : $"hotspot_linux.sh exited with code {code}");
    }

    public async Task<(bool Ok, string Message)> StopAsync(CancellationToken ct = default)
    {
        if (!IsSupported)
        {
            return (false, "Wi-Fi Hotspot mode is only supported on Linux.");
        }

        var script = FindScript();
        if (script is null)
        {
            return (false, "hotspot_linux.sh not found next to the application.");
        }

        var (code, stdout, stderr) = await RunScriptAsync(script, new[] { "down" }, null, ct).ConfigureAwait(false);
        if (code == 0)
        {
            GuiLog.Info("hotspot down");
            return (true, string.IsNullOrWhiteSpace(stdout) ? "Hotspot stopped." : stdout.Trim());
        }

        var msg = string.IsNullOrWhiteSpace(stderr) ? stdout.Trim() : stderr.Trim();
        GuiLog.Error($"hotspot stop failed (exit {code}): {msg}");
        return (false, msg.Length > 0 ? msg : $"hotspot_linux.sh exited with code {code}");
    }

    private static async Task<(int ExitCode, string Stdout, string Stderr)> RunScriptAsync(
        string scriptPath,
        IReadOnlyList<string> args,
        IDictionary<string, string>? env,
        CancellationToken ct)
    {
        var psi = new ProcessStartInfo("/usr/bin/env")
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        psi.ArgumentList.Add("bash");
        psi.ArgumentList.Add(scriptPath);
        foreach (var a in args)
        {
            psi.ArgumentList.Add(a);
        }

        if (env is not null)
        {
            foreach (var kv in env)
            {
                psi.Environment[kv.Key] = kv.Value;
            }
        }

        using var proc = Process.Start(psi);
        if (proc is null)
        {
            return (-1, "", "failed to launch bash");
        }

        var outTask = proc.StandardOutput.ReadToEndAsync(ct);
        var errTask = proc.StandardError.ReadToEndAsync(ct);
        await proc.WaitForExitAsync(ct).ConfigureAwait(false);
        return (proc.ExitCode, await outTask.ConfigureAwait(false), await errTask.ConfigureAwait(false));
    }
}
