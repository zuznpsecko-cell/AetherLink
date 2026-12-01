package link.aether.client

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * P1: the profile list storage (DEC-013): migration of a pre-profiles
 * install, the legacy mirror of the active profile and the shared app
 * selection.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class ConfigStoreTest {

    private val pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
    private val context = ApplicationProvider.getApplicationContext<Context>()

    @Before
    fun cleanPrefs() {
        // SharedPreferences survive between Robolectric tests in one JVM.
        context.getSharedPreferences("aetherlink.config", Context.MODE_PRIVATE)
            .edit().clear().commit()
    }

    private fun rawPrefs() = context.getSharedPreferences("aetherlink.config", Context.MODE_PRIVATE)

    @Test
    fun aFreshInstallGetsOneEmptyDefaultProfile() {
        val book = ConfigStore(context).loadBook()

        assertEquals(1, book.profiles.size)
        assertEquals("default", book.active?.name)
        assertEquals("", book.active?.server)
        assertTrue(book.profiles.all { it.psk.isEmpty() })
    }

    @Test
    fun legacySingleServerSettingsMigrateIntoADefaultProfile() {
        rawPrefs().edit()
            .putString("server", "vpn.example.com:443")
            .putString("sni", "cdn.example.com")
            .putString("psk", "secret-0123456789")
            .putString("ca_pem", pem)
            .commit()

        val store = ConfigStore(context)
        val book = store.loadBook()

        assertEquals(1, book.profiles.size)
        val profile = book.active!!
        assertEquals("default", profile.name)
        assertEquals("vpn.example.com:443", profile.server)
        assertEquals("cdn.example.com", profile.sni)
        assertEquals("secret-0123456789", profile.psk)
        assertEquals(pem, profile.caPem)
        assertEquals(profile, book.active)
        // Migration persists: the second load reads the stored book.
        assertEquals(book.profiles, store.loadBook().profiles)
    }

    @Test
    fun loadReturnsTheActiveProfilePlusTheSharedAppSelection() {
        val store = ConfigStore(context)
        val book = store.loadBook()
            .add("home", ClientSettings(server = "home.example.com", psk = "secret-0123456789"))
        store.saveBook(book) // add() selected the imported "home" profile
        store.setAllowedApps(setOf("org.a"))

        assertEquals(
            ClientSettings(
                server = "home.example.com",
                psk = "secret-0123456789",
                allowedApps = setOf("org.a"),
            ),
            ConfigStore(context).load(),
        )
    }

    @Test
    fun saveConnectionEditsOnlyTheActiveProfile() {
        val store = ConfigStore(context)
        store.saveBook(
            store.loadBook().add("home", ClientSettings(server = "home.example.com", psk = "secret-0123456789")),
        )
        val untouched = store.loadBook().profiles[0]

        store.saveConnection("office.example.com", "cdn.example.com", "changed-012345678", pem)

        val book = store.loadBook()
        assertEquals("office.example.com", book.active?.server)
        assertEquals("cdn.example.com", book.active?.sni)
        assertEquals("changed-012345678", book.active?.psk)
        assertEquals(pem, book.active?.caPem)
        // The other profile keeps its fields.
        val other = book.profiles.first { it.id == untouched.id }
        assertEquals("", other.server)
        assertEquals("", other.psk)
    }

    @Test
    fun saveBookMirrorsTheActiveProfileIntoTheLegacyKeys() {
        val store = ConfigStore(context)
        store.saveBook(store.loadBook().add("home", ClientSettings(server = "home.example.com", psk = "secret-0123456789")))

        val raw = rawPrefs()
        assertEquals("home.example.com", raw.getString("server", null))
        assertEquals("", raw.getString("sni", null))
        assertEquals("secret-0123456789", raw.getString("psk", null))
        assertEquals("", raw.getString("ca_pem", null))
    }

    @Test
    fun aCorruptListIsRebuiltFromTheLegacyMirror() {
        val store = ConfigStore(context)
        store.saveBook(store.loadBook().add("home", ClientSettings(server = "home.example.com", psk = "secret-0123456789")))
        rawPrefs().edit().putString("profiles_json", "{not json").commit()

        val book = store.loadBook()

        assertEquals(1, book.profiles.size)
        assertEquals("default", book.active?.name)
        assertEquals("home.example.com", book.active?.server)
    }

    @Test
    fun theStoredDocumentCarriesTheProfiles() {
        val store = ConfigStore(context)
        store.saveBook(store.loadBook().add("home", ClientSettings(server = "home.example.com", psk = "secret-0123456789")))

        val stored = JSONObject(rawPrefs().getString("profiles_json", "{}") ?: "{}")

        assertTrue(stored.has("active"))
        assertEquals(2, stored.getJSONArray("profiles").length())
    }
}
