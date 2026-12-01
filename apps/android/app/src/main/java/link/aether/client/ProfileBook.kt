package link.aether.client

import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import java.util.UUID

/**
 * One named connection profile (DEC-013): the fields the main screen edits.
 * The app selection is shared across profiles and is not part of a profile.
 */
data class NamedProfile(
    val id: String,
    val name: String,
    val server: String,
    val sni: String,
    val psk: String,
    val caPem: String,
) {
    fun toClientSettings(): ClientSettings =
        ClientSettings(server = server, sni = sni, psk = psk, caPem = caPem)

    // The PSK must never reach logs, crash reports or debugger dumps.
    override fun toString(): String =
        "NamedProfile(id=$id, name=$name, server=$server, sni=$sni, " +
            "psk=${if (psk.isEmpty()) "" else "***"}, caPem=${caPem.length} chars)"

    companion object {
        /** DEC-013: a profile name is 1..64 characters. */
        const val MAX_NAME_LENGTH = 64
    }
}

/**
 * The list of named profiles plus the active one (DEC-013), as pure state:
 * no Android types, every mutation returns a new book and is unit-testable.
 *
 * Invariants:
 * - the list is never empty; the last profile cannot be removed;
 * - names are unique case-insensitively (enforced on every mutation);
 * - the active profile is mirrored into the legacy config keys by [ConfigStore].
 */
class ProfileBook private constructor(
    val profiles: List<NamedProfile>,
    val activeId: String,
) {
    /** The active profile, or the first one when the stored id went stale. */
    val active: NamedProfile?
        get() = profiles.firstOrNull { it.id == activeId } ?: profiles.firstOrNull()

    /** The last profile cannot be removed: Connect needs a target. */
    val canRemove: Boolean
        get() = profiles.size > 1

    fun select(id: String): ProfileBook =
        if (profiles.any { it.id == id }) ProfileBook(profiles, id) else this

    /** The main-screen fields replace the active profile's connection fields. */
    fun updateActive(settings: ClientSettings): ProfileBook {
        val current = active ?: return this
        return replace(
            current,
            current.copy(
                server = settings.server,
                sni = settings.sni,
                psk = settings.psk,
                caPem = settings.caPem,
            ),
        )
    }

    /** Saves the current fields as a new profile; the new one becomes active. */
    fun add(name: String, settings: ClientSettings): ProfileBook {
        val profile = NamedProfile(
            id = newId(),
            name = uniqueName(name),
            server = settings.server,
            sni = settings.sni,
            psk = settings.psk,
            caPem = settings.caPem,
        )
        return ProfileBook(profiles + profile, profile.id)
    }

    /**
     * Adds a profile from a portable file, keeping the name unique so an
     * import never overwrites a profile the user already has (DEC-013, same
     * as the desktop GUI). The imported profile becomes active.
     */
    fun import(data: ProfileData): ProfileBook {
        val base = data.name.ifBlank { hostOf(data.server) }
        return add(
            base,
            ClientSettings(
                server = data.server,
                sni = data.sni,
                psk = data.psk,
                // A new profile has no CA of its own: an absent key in the
                // file means "no internal CA", not "keep the previous one".
                caPem = data.caPem.orEmpty(),
            ),
        )
    }

    /** Blank names are ignored; a name taken by another profile gets a number. */
    fun rename(id: String, name: String): ProfileBook {
        val target = profiles.firstOrNull { it.id == id } ?: return this
        val cleaned = cleanName(name) ?: return this
        // Renaming to the same name in another case is a legal edit, not a clash.
        if (cleaned.equals(target.name, ignoreCase = true)) {
            return replace(target, target.copy(name = cleaned))
        }
        return replace(target, target.copy(name = uniqueName(cleaned)))
    }

    /** Removes a profile; the active selection moves to its neighbour. */
    fun remove(id: String): ProfileBook {
        if (!canRemove) return this
        val index = profiles.indexOfFirst { it.id == id }
        if (index < 0) return this
        val rest = profiles.filterNot { it.id == id }
        val nextActive = if (id == activeId) rest[Math.min(index, rest.size - 1)].id else activeId
        return ProfileBook(rest, nextActive)
    }

    /**
     * A unique display name: the base, then `base 2`, `base 3` … Names are
     * compared case-insensitively (DEC-013). Blank names fall back to
     * [FALLBACK_NAME].
     */
    fun uniqueName(base: String): String {
        val cleaned = cleanName(base) ?: FALLBACK_NAME
        val taken = profiles.mapTo(HashSet()) { it.name.trim().lowercase() }
        if (cleaned.lowercase() !in taken) return cleaned
        // Reserve room for the suffix so the result stays within the limit.
        val stem = cleaned.take(NamedProfile.MAX_NAME_LENGTH - 4)
        var n = 2
        while ("$stem $n".lowercase() in taken) n++
        return "$stem $n"
    }

    fun activeSettings(): ClientSettings =
        active?.toClientSettings() ?: ClientSettings()

    fun toJson(): String {
        val array = JSONArray()
        profiles.forEach { profile ->
            array.put(
                JSONObject()
                    .put(KEY_ID, profile.id)
                    .put(KEY_NAME, profile.name)
                    .put(KEY_SERVER, profile.server)
                    .put(KEY_SNI, profile.sni)
                    .put(KEY_PSK, profile.psk)
                    .put(KEY_CA, profile.caPem),
            )
        }
        return JSONObject()
            .put(KEY_ACTIVE, activeId)
            .put(KEY_PROFILES, array)
            .toString()
    }

    // The PSK must never reach logs, crash reports or debugger dumps.
    override fun toString(): String = "ProfileBook(active=$activeId, profiles=$profiles)"

    private fun replace(old: NamedProfile, new: NamedProfile): ProfileBook =
        ProfileBook(profiles.map { if (it.id == old.id) new else it }, activeId)

    companion object {
        private const val KEY_ACTIVE = "active"
        private const val KEY_PROFILES = "profiles"
        private const val KEY_ID = "id"
        private const val KEY_NAME = "name"
        private const val KEY_SERVER = "server"
        private const val KEY_SNI = "sni"
        private const val KEY_PSK = "psk"
        private const val KEY_CA = "ca_pem"
        private const val FALLBACK_NAME = "профиль"

        /** The first profile of a fresh (or migrated) store. */
        fun single(name: String, settings: ClientSettings): ProfileBook {
            val profile = NamedProfile(
                id = newId(),
                name = cleanName(name) ?: FALLBACK_NAME,
                server = settings.server,
                sni = settings.sni,
                psk = settings.psk,
                caPem = settings.caPem,
            )
            return ProfileBook(listOf(profile), profile.id)
        }

        /**
         * Reads a book written by [toJson]. Throws [IllegalArgumentException]
         * when the document is not a book, so the caller can fall back to the
         * legacy migration; entries without an id are skipped, an unknown
         * active id falls back to the first profile.
         */
        fun parse(text: String): ProfileBook {
            val root = try {
                JSONObject(text)
            } catch (_: JSONException) {
                throw IllegalArgumentException("profile book is not JSON")
            }
            val array = root.optJSONArray(KEY_PROFILES)
                ?: throw IllegalArgumentException("profile book has no profiles array")

            val items = buildList {
                for (i in 0 until array.length()) {
                    val body = array.optJSONObject(i) ?: continue
                    val id = body.optString(KEY_ID, "").trim()
                    if (id.isEmpty()) continue
                    val server = body.optString(KEY_SERVER, "").trim()
                    add(
                        NamedProfile(
                            id = id,
                            name = cleanName(body.optString(KEY_NAME, ""))
                                ?: hostOf(server).ifBlank { FALLBACK_NAME },
                            server = server,
                            sni = body.optString(KEY_SNI, "").trim(),
                            psk = body.optString(KEY_PSK, ""),
                            caPem = body.optString(KEY_CA, "").trim(),
                        ),
                    )
                }
            }
            if (items.isEmpty()) throw IllegalArgumentException("profile book is empty")

            val stored = root.optString(KEY_ACTIVE, "")
            return ProfileBook(items, if (items.any { it.id == stored }) stored else items.first().id)
        }

        /** The host part of `host[:port]` or `[ipv6][:port]`, for display names. */
        fun hostOf(server: String): String {
            val text = server.trim()
            if (text.startsWith("[")) return text.substringBefore(']').removePrefix("[")
            return text.substringBeforeLast(':')
        }

        /** Trims and clamps a name; null when nothing usable is left. */
        private fun cleanName(raw: String): String? =
            raw.trim().take(NamedProfile.MAX_NAME_LENGTH).ifEmpty { null }

        private fun newId(): String = UUID.randomUUID().toString()
    }
}
