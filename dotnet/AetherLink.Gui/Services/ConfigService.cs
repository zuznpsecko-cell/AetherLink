// Config file handling: explicit mapping between YAML documents and the
// UI model (nested `when:` needs manual translation; attributes alone
// cannot express the one-of shape). The core re-validates on Up().

using AetherLink.Gui.Models;
using YamlDotNet.Serialization;
using YamlDotNet.Serialization.NamingConventions;

namespace AetherLink.Gui.Services;

internal static class ConfigService
{
    public static string ResolvePath(string? overridePath = null)
    {
        if (!string.IsNullOrEmpty(overridePath) && File.Exists(overridePath))
        {
            return Path.GetFullPath(overridePath);
        }

        var exeDir = AppContext.BaseDirectory;
        foreach (var name in new[] { "client.local.yaml", "client.yaml" })
        {
            var p = Path.Combine(exeDir, name);
            if (File.Exists(p))
            {
                return p;
            }
        }

        return Path.Combine(exeDir, "client.local.yaml");
    }

    private static IDictionary<object, object?> AsMap(object? node)
        => node as IDictionary<object, object?> ?? new Dictionary<object, object?>();

    private static string Str(object? v) => v?.ToString() ?? "";

    /// Nothing but whitespace and comments. A file of NULs, which a power cut
    /// in the middle of a write can leave behind, is not blank but damaged.
    private static bool IsBlank(string text)
        => text.Split('\n').Select(line => line.Trim()).All(line => line.Length == 0 || line[0] == '#');

    /// A missing or blank file is an empty config. Anything else that is not a
    /// config throws: the caller must not take it for "no profiles yet" and
    /// save over it.
    public static Models.GuiClientConfig Load(string path)
    {
        var cfg = new Models.GuiClientConfig();
        if (!File.Exists(path))
        {
            return cfg;
        }

        var text = File.ReadAllText(path);
        var des = new DeserializerBuilder().Build();
        var parsed = des.Deserialize<object>(text);
        if (parsed is not IDictionary<object, object?> && !(parsed is null && IsBlank(text)))
        {
            throw new InvalidDataException("the file has no `key: value` sections");
        }

        var root = AsMap(parsed);
        // client.tls.ca_pem: the core's trust anchor for the active profile,
        // applied below once the active endpoint is resolved. Endpoint rows
        // may carry their own ca_pem, which wins over this key.
        var tlsCa = "";
        if (root.TryGetValue("client", out var c))
        {
            var m = AsMap(c);
            if (m.TryGetValue("server_addr", out var v)) cfg.Client.ServerAddr = Str(v);
            if (m.TryGetValue("outer_sni", out v)) cfg.Client.OuterSni = Str(v);
            if (m.TryGetValue("psk", out v)) cfg.Client.Psk = Str(v);
            if (m.TryGetValue("pad_multiple", out v) && int.TryParse(Str(v), out var pm))
            {
                cfg.Client.PadMultiple = pm;
            }
            if (m.TryGetValue("keepalive_s", out v) && int.TryParse(Str(v), out var ka))
            {
                cfg.Client.KeepaliveS = ka;
            }
            if (m.TryGetValue("wintun_dll_path", out v) && Str(v).Length > 0)
            {
                cfg.Client.WintunDllPath = Str(v);
            }

            if (m.TryGetValue("tls", out var tlsNode))
            {
                var tm = AsMap(tlsNode);
                if (tm.TryGetValue("ca_pem", out var cav)) tlsCa = Str(cav).Trim();
            }

            if (m.TryGetValue("endpoints", out var eps) && eps is IEnumerable<object> rows)
            {
                foreach (var row in rows)
                {
                    if (row is not IDictionary<object, object?> em)
                    {
                        continue;
                    }

                    var endpoint = new EndpointProfile();
                    if (em.TryGetValue("name", out var nv)) endpoint.Name = Str(nv);
                    if (em.TryGetValue("server_addr", out nv)) endpoint.ServerAddr = Str(nv);
                    if (em.TryGetValue("outer_sni", out nv)) endpoint.OuterSni = Str(nv);
                    if (em.TryGetValue("psk", out nv)) endpoint.Psk = Str(nv);
                    if (em.TryGetValue("ca_pem", out nv)) endpoint.CaPem = Str(nv);
                    if (endpoint.Name.Length == 0
                        && endpoint.ServerAddr.Length == 0
                        && endpoint.OuterSni.Length == 0
                        && endpoint.Psk.Length == 0)
                    {
                        continue;
                    }

                    cfg.Client.Endpoints.Add(endpoint);
                }
            }

            if (m.TryGetValue("active_endpoint", out var av))
            {
                cfg.Client.ActiveEndpoint = Str(av);
            }
        }

        // Migration: an old single-server file becomes one "default" profile.
        if (cfg.Client.Endpoints.Count == 0 && cfg.Client.ServerAddr.Length > 0)
        {
            cfg.Client.Endpoints.Add(new EndpointProfile
            {
                Name = "default",
                ServerAddr = cfg.Client.ServerAddr,
                OuterSni = cfg.Client.OuterSni,
                Psk = cfg.Client.Psk,
            });
            cfg.Client.ActiveEndpoint = "default";
        }

        if (cfg.Client.Endpoints.Count > 0)
        {
            var active = cfg.Client.Endpoints.FirstOrDefault(
                             e => string.Equals(
                                 e.Name.Trim(),
                                 cfg.Client.ActiveEndpoint.Trim(),
                                 StringComparison.OrdinalIgnoreCase))
                         ?? cfg.Client.Endpoints[0];
            cfg.Client.ActiveEndpoint = active.Name;
            // The list wins over the legacy mirror: keep the mirror consistent
            // for any reader that still looks at client.server_addr.
            cfg.Client.ServerAddr = active.ServerAddr;
            cfg.Client.OuterSni = EndpointRules.EffectiveSni(active);
            cfg.Client.Psk = active.Psk;
            if (active.CaPem.Length == 0 && tlsCa.Length > 0)
            {
                active.CaPem = tlsCa;
            }
        }

        if (root.TryGetValue("full_tunnel", out var f))
        {
            var m = AsMap(f);
            if (m.TryGetValue("enabled", out var v) && bool.TryParse(Str(v), out var en))
            {
                cfg.FullTunnel.Enabled = en;
            }
            if (m.TryGetValue("dns_mode", out v)) cfg.FullTunnel.DnsMode = Str(v);
            if (m.TryGetValue("mtu", out v) && int.TryParse(Str(v), out var mtu))
            {
                cfg.FullTunnel.Mtu = mtu;
            }
            if (m.TryGetValue("kill_switch", out v) && bool.TryParse(Str(v), out var ks))
            {
                cfg.FullTunnel.KillSwitch = ks;
            }
            if (m.TryGetValue("restore_on_exit", out v) && bool.TryParse(Str(v), out var ro))
            {
                cfg.FullTunnel.RestoreOnExit = ro;
            }
            if (m.TryGetValue("include_private_lan_direct", out v) && bool.TryParse(Str(v), out var lan))
            {
                cfg.FullTunnel.IncludePrivateLanDirect = lan;
            }
            if (m.TryGetValue("reuse_adapter", out v) && bool.TryParse(Str(v), out var ra))
            {
                cfg.FullTunnel.ReuseAdapter = ra;
            }
        }

        if (root.TryGetValue("routing", out var r))
        {
            var m = AsMap(r);
            if (m.TryGetValue("default_action", out var v)) cfg.Routing.DefaultAction = Str(v);
            if (m.TryGetValue("presets", out var ps) && ps is IEnumerable<object> presets)
            {
                foreach (var preset in presets)
                {
                    var name = Str(preset);
                    if (!string.IsNullOrWhiteSpace(name)) cfg.Routing.Presets.Add(name);
                }
            }
            if (m.TryGetValue("rules", out var rs) && rs is IEnumerable<object> list)
            {
                foreach (var item in list)
                {
                    cfg.Routing.Rules.Add(Models.RouteRule.FromMapping(AsMap(item)));
                }
            }
        }

        if (root.TryGetValue("hotspot", out var h))
        {
            var m = AsMap(h);
            if (m.TryGetValue("enabled", out var v) && bool.TryParse(Str(v), out var hen))
            {
                cfg.Hotspot.Enabled = hen;
            }
            if (m.TryGetValue("ssid", out v)) cfg.Hotspot.Ssid = Str(v);
            if (m.TryGetValue("password", out v)) cfg.Hotspot.Password = Str(v);
            if (m.TryGetValue("iface", out v)) cfg.Hotspot.Iface = Str(v);
        }

        return cfg;
    }

    public static void Save(string path, Models.GuiClientConfig cfg)
    {
        var rules = new List<object>();
        foreach (var r in cfg.Routing.Rules)
        {
            rules.Add(r.ToMapping());
        }

        var endpointRows = new List<object>();
        foreach (var endpoint in cfg.Client.Endpoints)
        {
            var row = new Dictionary<string, object>
            {
                ["name"] = endpoint.Name,
                ["server_addr"] = endpoint.ServerAddr,
                ["outer_sni"] = endpoint.OuterSni,
                ["psk"] = endpoint.Psk,
            };
            if (!string.IsNullOrWhiteSpace(endpoint.CaPem))
            {
                // Per-profile CA: kept next to the profile it belongs to.
                row["ca_pem"] = endpoint.CaPem;
            }
            endpointRows.Add(row);
        }

        var active = cfg.Client.Endpoints.FirstOrDefault(
                         e => string.Equals(
                             e.Name.Trim(),
                             cfg.Client.ActiveEndpoint.Trim(),
                             StringComparison.OrdinalIgnoreCase))
                     ?? cfg.Client.Endpoints.FirstOrDefault();

        var clientSection = new Dictionary<string, object>
        {
            ["active_endpoint"] = active?.Name ?? "",
            ["endpoints"] = endpointRows,
            // Legacy mirror: core and CLI read these three keys only.
            ["server_addr"] = active?.ServerAddr ?? "",
            ["outer_sni"] = active is null ? "" : EndpointRules.EffectiveSni(active),
            ["psk"] = active?.Psk ?? "",
            ["pad_multiple"] = cfg.Client.PadMultiple,
            ["keepalive_s"] = cfg.Client.KeepaliveS,
            ["wintun_dll_path"] = cfg.Client.WintunDllPath,
        };
        // What the core actually reads: client.tls.ca_pem for the active
        // profile (hand-written files may carry only this key).
        if (active is not null && !string.IsNullOrWhiteSpace(active.CaPem))
        {
            clientSection["tls"] = new Dictionary<string, object>
            {
                ["ca_pem"] = active.CaPem,
            };
        }

        var root = new Dictionary<string, object>
        {
            ["client"] = clientSection,
            ["full_tunnel"] = new Dictionary<string, object>
            {
                ["enabled"] = cfg.FullTunnel.Enabled,
                ["mtu"] = cfg.FullTunnel.Mtu,
                ["dns_mode"] = cfg.FullTunnel.DnsMode,
                ["kill_switch"] = cfg.FullTunnel.KillSwitch,
                ["restore_on_exit"] = cfg.FullTunnel.RestoreOnExit,
                ["include_private_lan_direct"] = cfg.FullTunnel.IncludePrivateLanDirect,
                // File-only switch: no GUI control, but Save must not drop it.
                ["reuse_adapter"] = cfg.FullTunnel.ReuseAdapter,
            },
            ["routing"] = new Dictionary<string, object>
            {
                ["default_action"] = cfg.Routing.DefaultAction,
                ["presets"] = cfg.Routing.Presets,
                ["rules"] = rules,
            },
            ["hotspot"] = new Dictionary<string, object>
            {
                ["enabled"] = cfg.Hotspot.Enabled,
                ["ssid"] = cfg.Hotspot.Ssid,
                ["password"] = cfg.Hotspot.Password,
                ["iface"] = cfg.Hotspot.Iface,
            },
        };
        var ser = new SerializerBuilder()
            .WithNamingConvention(NullNamingConvention.Instance)
            .Build();
        ReplaceFile(path, ser.Serialize(root));
    }

    /// Writes a complete temp file first and only then puts it in place of the
    /// old one: a crash, a power cut or a full disk in the middle leaves the
    /// previous profiles, not half of the new ones.
    private static void ReplaceFile(string path, string text)
    {
        // Through a symlink, not over it.
        var target = File.Exists(path)
            ? File.ResolveLinkTarget(path, returnFinalTarget: true)?.FullName ?? path
            : path;
        var temp = target + ".tmp";
        var options = new FileStreamOptions { Mode = FileMode.Create, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows() && File.Exists(target))
        {
            // The file holds PSKs: one closed to other users has to stay closed.
            options.UnixCreateMode = File.GetUnixFileMode(target);
        }

        using (var stream = new FileStream(temp, options))
        using (var writer = new StreamWriter(stream))
        {
            writer.Write(text);
            writer.Flush();
            stream.Flush(flushToDisk: true);
        }

        try
        {
            File.Move(temp, target, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Another program keeps the file open and does not let it be
            // replaced (Windows). The text is already safe in the temp file, so
            // overwrite in place, as every save did before.
            File.WriteAllText(target, text);
            File.Delete(temp);
        }
    }

    /// Raw text the core consumes (core parses YAML itself).
    public static string RawText(string path) => File.Exists(path) ? File.ReadAllText(path) : "";
}
