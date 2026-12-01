package link.aether.client

import org.json.JSONException
import org.json.JSONObject

/**
 * A connection profile read from, or written to, a portable JSON file.
 * The format is shared with the desktop GUI (docs/PROFILE_FILE.md).
 */
data class ProfileData(
    val name: String = "",
    val server: String = "",
    val sni: String = "",
    val psk: String = "",
    /**
     * `ca_pem` from the file: `null` when the file has no such key (the
     * current CA stays), `""` when the file explicitly clears it.
     */
    val caPem: String? = null,
) {
    // The PSK must never reach logs, crash reports or debugger dumps.
    override fun toString(): String =
        "ProfileData(name=$name, server=$server, sni=$sni, " +
            "psk=${if (psk.isEmpty()) "" else "***"}, caPem=${caPem?.length ?: "null"})"
}

/** Malformed profile file; the reason is safe to show to the user. */
class ProfileFormatException(val reason: Reason) : Exception(reason.name) {
    enum class Reason {
        NOT_JSON,
        VERSION,
        PROFILE,
        SERVER_INVALID,
        PSK_MISSING,
        PSK_TOO_SHORT,
        CA_INVALID,
    }
}

/**
 * Version-1 profile envelope:
 *
 * ```json
 * {"aetherlink_profile":1,
 *  "profile":{"name":"home","server_addr":"host:443","outer_sni":"",
 *             "psk":"...","ca_pem":"-----BEGIN CERTIFICATE-----..."} }
 * ```
 *
 * `name`, `outer_sni` and `ca_pem` are optional. Everything is validated
 * through [ConfigCodec] so the phone refuses a file the form would refuse.
 */
object ProfileFile {
    const val VERSION = 1

    private const val KEY_VERSION = "aetherlink_profile"
    private const val KEY_PROFILE = "profile"

    /** Serializes a profile; the caller must pass validated values. */
    fun encode(profile: ProfileData): String {
        val server = requireNotNull(ConfigCodec.normalizeServer(profile.server)) {
            "server address is invalid"
        }
        val body = JSONObject()
            .put("server_addr", server)
            .put("psk", profile.psk)
        if (profile.name.isNotBlank()) body.put("name", profile.name.trim())
        if (profile.sni.isNotBlank()) body.put("outer_sni", profile.sni.trim())
        // Always written: on import an empty value means "clear the CA",
        // while an absent key keeps whatever the phone already has.
        body.put("ca_pem", profile.caPem.orEmpty().trim())

        return JSONObject()
            .put(KEY_VERSION, VERSION)
            .put(KEY_PROFILE, body)
            .toString(2)
    }

    /** Parses and validates a document; never echoes the PSK in an error. */
    fun parse(text: String): ProfileData {
        val root = try {
            JSONObject(text)
        } catch (_: JSONException) {
            throw ProfileFormatException(ProfileFormatException.Reason.NOT_JSON)
        }

        val version = root.optInt(KEY_VERSION, Int.MIN_VALUE)
        if (version == Int.MIN_VALUE || version != VERSION) {
            throw ProfileFormatException(ProfileFormatException.Reason.VERSION)
        }

        val body = root.optJSONObject(KEY_PROFILE)
            ?: throw ProfileFormatException(ProfileFormatException.Reason.PROFILE)

        val server = body.optString("server_addr", "").trim()
        val sni = body.optString("outer_sni", "").trim()
        val psk = body.optString("psk", "")
        val name = body.optString("name", "").trim()
        val caPem = if (body.has("ca_pem")) body.optString("ca_pem", "").trim() else null

        val problems = ConfigCodec.validate(
            ClientSettings(server = server, sni = sni, psk = psk, caPem = caPem.orEmpty()),
        )
        if (problems.isNotEmpty()) {
            throw ProfileFormatException(problems.first().toReason())
        }

        return ProfileData(
            name = name,
            server = requireNotNull(ConfigCodec.normalizeServer(server)),
            sni = sni,
            psk = psk,
            caPem = caPem,
        )
    }

    /** Suggested name for the system save dialog. */
    fun suggestFileName(profile: ProfileData): String {
        val host = profile.server.trim().substringBeforeLast(':').ifBlank { "profile" }
        val cleaned = host
            .map { if (it.isLetterOrDigit() || it == '.' || it == '-' || it == '_') it else '-' }
            .joinToString("")
            .trim('-')
        return "aetherlink-${cleaned.ifEmpty { "profile" }}.aether"
    }

    private fun SettingsProblem.toReason(): ProfileFormatException.Reason = when (this) {
        SettingsProblem.SERVER_MISSING,
        SettingsProblem.SERVER_INVALID -> ProfileFormatException.Reason.SERVER_INVALID
        SettingsProblem.PSK_MISSING -> ProfileFormatException.Reason.PSK_MISSING
        SettingsProblem.PSK_TOO_SHORT -> ProfileFormatException.Reason.PSK_TOO_SHORT
        SettingsProblem.CA_INVALID -> ProfileFormatException.Reason.CA_INVALID
    }
}
