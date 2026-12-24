// Portable connection profile: a small versioned JSON document the desktop
// GUI exports and the Android client imports through the system file picker.
//
// The format is deliberately flat and JSON so the Android host needs no YAML
// parser. It carries only endpoint fields (name, server_addr, outer_sni, psk,
// optional ca_pem); device-local settings such as the app selection and the
// Windows transport knobs stay out. See docs/PROFILE_FILE.md.
//
// PSK is a secret: it is written to the chosen file only. Validation errors
// name a field, never echo its value, and nothing here logs the document.

using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using AetherLink.Gui.Models;

namespace AetherLink.Gui.Services;

/// <summary>A parsed profile document, validated and ready to import.</summary>
public sealed record ProfileFileData(
    string Name,
    string ServerAddr,
    string OuterSni,
    string Psk,
    string? CaPem);

/// <summary>Malformed profile file; the message is safe to show to the user.</summary>
public sealed class ProfileFileException(string message) : Exception(message);

public static class ProfileFile
{
    public const int Version = 1;
    public const string Extension = "aether";
    private const int DefaultPort = 443;

    private const string VersionKey = "aetherlink_profile";
    private const string ProfileKey = "profile";
    private const string CertBegin = "-----BEGIN CERTIFICATE-----";

    private static readonly JsonWriterOptions WriterOptions = new() { Indented = true };

    /// <summary>Serializes one profile as the version-1 envelope.</summary>
    public static string ToJson(EndpointProfile profile)
    {
        using var buffer = new MemoryStream();
        using (var writer = new Utf8JsonWriter(buffer, WriterOptions))
        {
            writer.WriteStartObject();
            writer.WriteNumber(VersionKey, Version);
            writer.WriteStartObject(ProfileKey);
            writer.WriteString("name", profile.Name.Trim());
            writer.WriteString("server_addr", profile.ServerAddr.Trim());
            writer.WriteString("outer_sni", profile.OuterSni.Trim());
            writer.WriteString("psk", profile.Psk);
            if (!string.IsNullOrWhiteSpace(profile.CaPem))
            {
                // Only when present: an empty ca_pem must not appear, the
                // parser distinguishes absent from empty.
                writer.WriteString("ca_pem", profile.CaPem.Trim());
            }
            writer.WriteEndObject();
            writer.WriteEndObject();
        }

        return Encoding.UTF8.GetString(buffer.ToArray());
    }

    /// <summary>Writes the profile without a UTF-8 BOM (Android reads plain JSON).</summary>
    public static void Write(string path, EndpointProfile profile)
        => File.WriteAllText(path, ToJson(profile), new UTF8Encoding(false));

    public static ProfileFileData Read(string path) => Parse(File.ReadAllText(path));

    /// <summary>
    /// Parses and validates a document. Throws <see cref="ProfileFileException"/>
    /// for anything the GUI should refuse to import.
    /// </summary>
    public static ProfileFileData Parse(string json)
    {
        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(json);
        }
        catch (JsonException)
        {
            throw new ProfileFileException("not a JSON profile file");
        }

        using (document)
        {
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                throw new ProfileFileException("not a JSON profile file");
            }

            if (!root.TryGetProperty(VersionKey, out var versionElement)
                || versionElement.ValueKind != JsonValueKind.Number
                || !versionElement.TryGetInt32(out var version))
            {
                throw new ProfileFileException($"missing {VersionKey} version");
            }

            if (version != Version)
            {
                throw new ProfileFileException($"unsupported profile version {version}");
            }

            if (!root.TryGetProperty(ProfileKey, out var body)
                || body.ValueKind != JsonValueKind.Object)
            {
                throw new ProfileFileException($"missing {ProfileKey} object");
            }

            var server = NormalizeServer(GetString(body, "server_addr"));
            var sni = OptionalString(body, "outer_sni").Trim();
            var psk = GetString(body, "psk");
            var caPem = body.TryGetProperty("ca_pem", out var ca)
                        && ca.ValueKind == JsonValueKind.String
                ? ca.GetString()?.Trim() ?? ""
                : null;

            var name = OptionalString(body, "name").Trim();
            if (name.Length == 0)
            {
                name = HostOf(server);
            }

            if (name.Length > EndpointRules.MaxNameLength)
            {
                name = name[..EndpointRules.MaxNameLength];
            }

            var profile = new EndpointProfile
            {
                Name = name,
                ServerAddr = server,
                OuterSni = sni,
                Psk = psk,
            };

            // Shared rules: name, host:port, PSK length (UTF-8 bytes).
            var error = EndpointRules.Validate(profile, Array.Empty<EndpointProfile>());
            if (error is not null)
            {
                throw new ProfileFileException(error);
            }

            // EndpointRules only checks that the host is non-empty; a file
            // from another tool may still carry something address-shaped but
            // unusable. Accept DNS names, IPv4 and bracketed IPv6 literals.
            if (!HasUsableHost(server))
            {
                throw new ProfileFileException("server address must be host:port");
            }

            if (caPem is { Length: > 0 } && !caPem.Contains(CertBegin, StringComparison.Ordinal))
            {
                throw new ProfileFileException("ca_pem is not a PEM certificate");
            }

            return new ProfileFileData(name, server, sni, psk, caPem);
        }
    }

    /// <summary>Safe file name for the save picker, e.g. aetherlink-home.aether.</summary>
    public static string SuggestFileName(EndpointProfile profile)
    {
        var source = profile.Name.Trim();
        if (source.Length == 0)
        {
            source = HostOf(profile.ServerAddr.Trim());
        }

        var cleaned = new string(source
            .Select(c => char.IsLetterOrDigit(c) || c is '.' or '-' or '_' ? c : '-')
            .ToArray())
            .Trim('-');
        return $"aetherlink-{(cleaned.Length == 0 ? "profile" : cleaned)}.{Extension}";
    }

    private static string GetString(JsonElement body, string name)
    {
        if (!body.TryGetProperty(name, out var value) || value.ValueKind != JsonValueKind.String)
        {
            throw new ProfileFileException($"profile is missing '{name}'");
        }

        return value.GetString() ?? "";
    }

    private static string OptionalString(JsonElement body, string name)
    {
        if (!body.TryGetProperty(name, out var value) || value.ValueKind == JsonValueKind.Null)
        {
            return "";
        }

        if (value.ValueKind != JsonValueKind.String)
        {
            throw new ProfileFileException($"profile field '{name}' must be a string");
        }

        return value.GetString() ?? "";
    }

    /// <summary>Android accepts host-only; the GUI needs host:port.</summary>
    private static string NormalizeServer(string raw)
    {
        var text = raw.Trim();
        return text.Contains(':') ? text : $"{text}:{DefaultPort}";
    }

    private static string HostOf(string server)
    {
        var text = server.Trim();
        var sep = text.LastIndexOf(':');
        return sep > 0 ? text[..sep] : text;
    }

    private static readonly Regex HostPattern =
        new(@"^[A-Za-z0-9._\-]+$", RegexOptions.Compiled);

    private static bool HasUsableHost(string server)
    {
        var sep = server.LastIndexOf(':');
        if (sep <= 0)
        {
            return false;
        }

        var host = server[..sep];
        return HostPattern.IsMatch(host)
               || (host.Length > 2 && host[0] == '[' && host[^1] == ']');
    }
}
