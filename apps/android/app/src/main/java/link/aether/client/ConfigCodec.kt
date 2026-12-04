package link.aether.client

import org.json.JSONArray
import org.json.JSONObject

/** What the user entered on the main screen plus the app picker selection. */
data class ClientSettings(
    val server: String = "",
    val sni: String = "",
    val psk: String = "",
    val caPem: String = "",
    /** Apps that go through the tunnel; empty = every app bypasses it. */
    val allowedApps: Set<String> = emptySet(),
) {
    // The PSK must never reach logs, crash reports or debugger dumps.
    override fun toString(): String =
        "ClientSettings(server=$server, sni=$sni, psk=${if (psk.isEmpty()) "" else "***"}, " +
            "caPem=${caPem.length} chars, allowedApps=$allowedApps)"
}

enum class SettingsProblem { SERVER_MISSING, SERVER_INVALID, PSK_MISSING, PSK_TOO_SHORT, CA_INVALID }

/**
 * Settings -> the JSON document `clientCreate` accepts (the §8 client
 * schema). Validation here only catches typos early; the core validates the
 * document again and stays the authority.
 */
object ConfigCodec {
    const val DEFAULT_PORT = 443

    /**
     * Shortest PSK the core accepts, in UTF-8 bytes — what HMAC/HKDF consume
     * (`aetherlink_crypto::MIN_PSK_LEN`, DEC-025). Checked here so the form
     * shows the problem instead of a failed connect.
     */
    const val MIN_PSK_BYTES = 16

    private val HOST_PORT = Regex("""^([A-Za-z0-9.\-]+):(\d{1,5})$""")
    private val HOST_ONLY = Regex("""^[A-Za-z0-9.\-]+$""")
    // IPv6 literals must be bracketed, as in the core and URI syntax.
    private val IPV6 = Regex("""^\[([0-9A-Fa-f:.]+)\](?::(\d{1,5}))?$""")
    private const val CERT_BEGIN = "-----BEGIN CERTIFICATE-----"

    /** `host[:port]` or `[ipv6][:port]` -> canonical; null if malformed. */
    fun normalizeServer(raw: String): String? {
        val text = raw.trim()
        if (text.isEmpty()) return null
        IPV6.matchEntire(text)?.let { match ->
            val port = match.groupValues[2].ifEmpty { DEFAULT_PORT.toString() }.toInt()
            return if (port in 1..65535) "[${match.groupValues[1]}]:$port" else null
        }
        val match = HOST_PORT.matchEntire(text)
        if (match != null) {
            val port = match.groupValues[2].toInt()
            return if (port in 1..65535) text else null
        }
        return if (HOST_ONLY.matches(text)) "$text:$DEFAULT_PORT" else null
    }

    fun validate(settings: ClientSettings): List<SettingsProblem> {
        val problems = mutableListOf<SettingsProblem>()
        when {
            settings.server.isBlank() -> problems += SettingsProblem.SERVER_MISSING
            normalizeServer(settings.server) == null -> problems += SettingsProblem.SERVER_INVALID
        }
        when {
            settings.psk.isEmpty() -> problems += SettingsProblem.PSK_MISSING
            // Counted as the core sees it: the value is sent verbatim.
            settings.psk.toByteArray(Charsets.UTF_8).size < MIN_PSK_BYTES ->
                problems += SettingsProblem.PSK_TOO_SHORT
        }
        if (settings.caPem.isNotBlank() && !settings.caPem.contains(CERT_BEGIN)) {
            problems += SettingsProblem.CA_INVALID
        }
        return problems
    }

    /** The `clientCreate` document. Call [validate] first. */
    fun toCoreJson(settings: ClientSettings): String {
        val server = requireNotNull(normalizeServer(settings.server)) { "server address is invalid" }
        require(settings.psk.isNotEmpty()) { "psk is empty" }

        val client = JSONObject()
            .put("server_addr", server)
            .put("psk", settings.psk)
        val sni = settings.sni.trim()
        if (sni.isNotEmpty()) client.put("outer_sni", sni)
        val ca = settings.caPem.trim()
        if (ca.isNotEmpty()) client.put("tls", JSONObject().put("ca_pem", ca))

        // Split default: an allow list. Empty means no app goes through the
        // tunnel; every app bypasses it. Only the checked apps are tunnelled.
        val apps = settings.allowedApps.filter { it.isNotBlank() }.sorted()
        val split = JSONObject()
            .put("mode", "allow")
            .put("apps", JSONArray(apps))
        client.put("android", JSONObject().put("split", split))

        return JSONObject().put("client", client).toString()
    }
}
