package link.aether.client

import android.content.Context

/**
 * Settings in app-private SharedPreferences. The PSK is stored in private
 * mode but not encrypted at rest (same as the desktop YAML); the manifest
 * disables backup so it does not leave the device. The service reads the
 * config from here: no PSK travels through Intent extras.
 *
 * Source of truth is the [ProfileBook]: a named list plus the active profile
 * (DEC-013). The active profile is mirrored into the legacy single-server
 * keys on every save, so debugging and a downgrade keep seeing one server.
 * A pre-profiles install migrates into one profile named `default`.
 */
class ConfigStore(context: Context) {
    private val prefs = context.applicationContext.getSharedPreferences(FILE, Context.MODE_PRIVATE)

    /** The active profile's fields plus the shared app selection. */
    fun load(): ClientSettings {
        val profile = loadBook().active?.toClientSettings() ?: ClientSettings()
        return profile.copy(
            allowedApps = prefs.getStringSet(KEY_APPS, emptySet()).orEmpty().toSet(),
        )
    }

    /** Save the main-screen fields into the active profile; keeps the app selection. */
    fun saveConnection(server: String, sni: String, psk: String, caPem: String) {
        saveBook(loadBook().updateActive(ClientSettings(server, sni, psk, caPem)))
    }

    /** Save the app picker selection (empty = no app in the tunnel); shared by every profile. */
    fun setAllowedApps(apps: Set<String>) {
        // A fresh set: SharedPreferences must not keep a reference we mutate.
        prefs.edit().putStringSet(KEY_APPS, HashSet(apps)).apply()
    }

    /**
     * The stored book, or the legacy single-server settings migrated into one
     * profile named [DEFAULT_PROFILE_NAME] (DEC-013) on the first call. A
     * corrupt list falls back to the same migration from the mirror keys
     * rather than losing the last known settings.
     */
    fun loadBook(): ProfileBook {
        val stored = prefs.getString(KEY_PROFILES, null)
        if (stored != null) {
            try {
                return ProfileBook.parse(stored)
            } catch (_: IllegalArgumentException) {
                // Fall through: rebuild from the legacy mirror below.
            }
        }
        val legacy = ClientSettings(
            server = prefs.getString(KEY_SERVER, "").orEmpty(),
            sni = prefs.getString(KEY_SNI, "").orEmpty(),
            psk = prefs.getString(KEY_PSK, "").orEmpty(),
            caPem = prefs.getString(KEY_CA, "").orEmpty(),
        )
        val book = ProfileBook.single(DEFAULT_PROFILE_NAME, legacy)
        saveBook(book)
        return book
    }

    /** Persists the book and mirrors the active profile into the legacy keys. */
    fun saveBook(book: ProfileBook) {
        val editor = prefs.edit().putString(KEY_PROFILES, book.toJson())
        book.active?.let { profile ->
            editor
                .putString(KEY_SERVER, profile.server)
                .putString(KEY_SNI, profile.sni)
                .putString(KEY_PSK, profile.psk)
                .putString(KEY_CA, profile.caPem)
        }
        editor.apply()
    }

    companion object {
        const val DEFAULT_PROFILE_NAME = "default"

        private const val FILE = "aetherlink.config"
        private const val KEY_PROFILES = "profiles_json"
        private const val KEY_SERVER = "server"
        private const val KEY_SNI = "sni"
        private const val KEY_PSK = "psk"
        private const val KEY_CA = "ca_pem"
        private const val KEY_APPS = "allowed_apps"
    }
}
