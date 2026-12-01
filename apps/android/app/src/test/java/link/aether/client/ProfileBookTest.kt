package link.aether.client

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** P1: the named profile list on the phone (DEC-013). */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class ProfileBookTest {

    private val pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"

    private fun settings(
        server: String,
        psk: String = "psk-0123456789abcdef",
        sni: String = "",
        caPem: String = "",
    ) = ClientSettings(server = server, sni = sni, psk = psk, caPem = caPem)

    @Test
    fun singleStartsFromOneActiveProfile() {
        val book = ProfileBook.single("default", settings("vpn.example.com"))

        assertEquals(1, book.profiles.size)
        assertEquals("default", book.active?.name)
        assertEquals("vpn.example.com", book.active?.server)
        assertFalse(book.canRemove)
    }

    @Test
    fun addMakesTheNewProfileActiveWithAUniqueName() {
        val book = ProfileBook
            .single("default", settings("vpn.example.com"))
            .add("home", settings("home.example.com"))
            .add("home", settings("office.example.com"))

        assertEquals(listOf("default", "home", "home 2"), book.profiles.map { it.name })
        assertEquals("office.example.com", book.active?.server)
        assertTrue(book.canRemove)
    }

    @Test
    fun addKeepsTheNameWithinTheLimitEvenWithSuffixes() {
        val long = "x".repeat(NamedProfile.MAX_NAME_LENGTH)
        val book = ProfileBook
            .single("default", settings("vpn.example.com"))
            .add(long, settings("a.example.com"))
            .add(long, settings("b.example.com"))

        val second = book.profiles.last().name
        assertTrue(second, second.length <= NamedProfile.MAX_NAME_LENGTH)
        assertTrue(second, second.startsWith("x"))
    }

    @Test
    fun uniqueNamesCompareCaseInsensitively() {
        val book = ProfileBook
            .single("default", settings("vpn.example.com"))
            .add("HOME", settings("home.example.com"))
            .add("home", settings("office.example.com"))

        assertEquals("default", book.profiles[0].name)
        assertEquals("HOME", book.profiles[1].name)
        assertEquals("home 2", book.profiles[2].name)
    }

    @Test
    fun updateActiveEditsTheFieldsButKeepsIdentity() {
        val book = ProfileBook.single("default", settings("vpn.example.com"))
        val before = book.active!!

        val edited = book.updateActive(
            settings("office.example.com", sni = "cdn.example.com", caPem = pem),
        )

        assertEquals(before.id, edited.active?.id)
        assertEquals(before.name, edited.active?.name)
        assertEquals("office.example.com", edited.active?.server)
        assertEquals("cdn.example.com", edited.active?.sni)
        assertEquals(pem, edited.active?.caPem)
    }

    @Test
    fun importAddsTheFileAsANewProfileAndSelectsIt() {
        val book = ProfileBook
            .single("default", settings("vpn.example.com"))
            .import(
                ProfileData(
                    name = "home",
                    server = "home.example.com:8443",
                    sni = "cdn.example.com",
                    psk = "psk-home-0123456789",
                    caPem = pem,
                ),
            )

        assertEquals(2, book.profiles.size)
        assertEquals("home", book.active?.name)
        assertEquals("home.example.com:8443", book.active?.server)
        assertEquals(pem, book.active?.caPem)
    }

    @Test
    fun importNeverOverwritesAnExistingProfile() {
        val book = ProfileBook
            .single("default", settings("vpn.example.com"))
            .add("home", settings("home.example.com"))
            .import(
                ProfileData(
                    name = "home",
                    server = "other.example.com",
                    psk = "psk-home-0123456789",
                ),
            )

        assertEquals(3, book.profiles.size)
        assertEquals("home 2", book.active?.name)
        assertEquals("other.example.com", book.active?.server)
        assertEquals("home.example.com", book.profiles[1].server)
    }

    @Test
    fun importWithoutANameUsesTheHost() {
        val book = ProfileBook.single("default", settings("vpn.example.com")).import(
            ProfileData(server = "office.example.com:443", psk = "psk-home-0123456789"),
        )

        assertEquals("office.example.com", book.active?.name)
    }

    @Test
    fun importWithoutACaKeyStartsWithNoCa() {
        val book = ProfileBook.single("default", settings("vpn.example.com")).import(
            ProfileData(name = "home", server = "home.example.com", psk = "psk-home-0123456789"),
        )

        assertEquals("", book.active?.caPem)
    }

    @Test
    fun selectSwitchesAndIgnoresUnknownIds() {
        val book = ProfileBook
            .single("default", settings("vpn.example.com"))
            .add("home", settings("home.example.com"))
        val other = book.profiles[1]

        assertEquals("home", book.select(other.id).active?.name)
        // An unknown id is a no-op: the book keeps its current selection.
        assertEquals("home", book.select("no-such-id").active?.name)
        assertEquals(book, book.select("no-such-id"))
    }

    @Test
    fun removeMovesTheSelectionToTheNeighbour() {
        val book = ProfileBook
            .single("default", settings("vpn.example.com"))
            .add("home", settings("home.example.com"))
            .add("office", settings("office.example.com"))
        val middle = book.profiles[1]

        val removed = book.remove(middle.id)

        assertEquals(listOf("default", "office"), removed.profiles.map { it.name })
        assertEquals("office", removed.active?.name)
    }

    @Test
    fun removeKeepsTheSelectionWhenAnotherProfileGoes() {
        val book = ProfileBook
            .single("default", settings("vpn.example.com"))
            .add("home", settings("home.example.com"))
        val active = book.active!!
        val other = book.profiles.first { it.id != active.id }

        val removed = book.remove(other.id)

        assertEquals(active.id, removed.active?.id)
    }

    @Test
    fun theLastProfileCannotBeRemoved() {
        val book = ProfileBook.single("default", settings("vpn.example.com"))

        assertFalse(book.canRemove)
        assertEquals(book, book.remove(book.active!!.id))
        assertEquals(1, book.profiles.size)
    }

    @Test
    fun renameUniquesAgainstOtherProfilesButAcceptsItsOwnName() {
        val book = ProfileBook
            .single("default", settings("vpn.example.com"))
            .add("home", settings("home.example.com"))
        val first = book.profiles[0]
        val second = book.profiles[1]

        // "home" is taken by another profile -> numbered.
        val renamed = book.rename(first.id, "home")
        assertEquals("home 2", renamed.profiles.first { it.id == first.id }.name)
        // "HOME" vs own name "home" is the same name (case-insensitive).
        val recased = renamed.rename(second.id, "HOME")
        assertEquals("HOME", recased.profiles.first { it.id == second.id }.name)
        // Blank names are ignored.
        val blank = recased.rename(second.id, "   ")
        assertEquals("HOME", blank.profiles.first { it.id == second.id }.name)
    }

    @Test
    fun jsonRoundTripsEveryField() {
        val source = ProfileBook
            .single("default", settings("vpn.example.com"))
            .add("home", settings("home.example.com:8443", sni = "cdn.example.com", caPem = pem))
        val selected = source.select(source.profiles[0].id)

        val restored = ProfileBook.parse(selected.toJson())

        assertEquals(selected.profiles, restored.profiles)
        assertEquals(selected.activeId, restored.activeId)
    }

    @Test
    fun parseRejectsDocumentsThatAreNotABook() {
        assertRejected("{")
        assertRejected("""{"active":"x"}""")
        assertRejected("""{"profiles":[]}""")
        assertRejected("""{"profiles":[{"id":"","name":"a"}]}""")
    }

    @Test
    fun parseFallsBackToTheFirstProfileWhenTheStoredIdIsUnknown() {
        val restored = ProfileBook.parse(
            """{"active":"missing","profiles":[
                {"id":"a","name":"default","server":"vpn.example.com","sni":"","psk":"psk-0123456789abcdef","ca_pem":""},
                {"id":"b","name":"home","server":"home.example.com","sni":"","psk":"psk-0123456789abcdef","ca_pem":""}]}""",
        )

        assertEquals("default", restored.active?.name)
    }

    @Test
    fun parseSkipsEntriesWithoutAnIdAndFillsAnEmptyNameFromTheHost() {
        val restored = ProfileBook.parse(
            """{"profiles":[
                {"name":"broken"},
                {"id":"a","server":"home.example.com:443","psk":"psk-0123456789abcdef","ca_pem":""}]}""",
        )

        assertEquals(1, restored.profiles.size)
        assertEquals("home.example.com", restored.active?.name)
    }

    @Test
    fun parseIgnoresUnknownKeysForForwardCompatibility() {
        val restored = ProfileBook.parse(
            """{"aetherlink_profiles":2,"profiles":[
                {"id":"a","name":"default","server":"vpn.example.com","sni":"","psk":"psk-0123456789abcdef","ca_pem":"","mtu":1400}]}""",
        )

        assertEquals("default", restored.active?.name)
    }

    @Test
    fun logStringsNeverPrintThePsk() {
        val book = ProfileBook.single("default", settings("vpn.example.com", psk = "hunter2-0123456789"))
        // toJson() is storage, not a log: it must carry the PSK verbatim.
        val stored = JSONObject(book.toJson()).getJSONArray("profiles").getJSONObject(0)
        assertEquals("hunter2-0123456789", stored.getString("psk"))
        val texts = listOf(book.toString(), book.profiles[0].toString())

        texts.forEach { text ->
            assertFalse(text, text.contains("hunter2-0123456789"))
        }
    }

    @Test
    fun hostOfSplitsEveryServerShape() {
        assertEquals("vpn.example.com", ProfileBook.hostOf("vpn.example.com:443"))
        assertEquals("vpn.example.com", ProfileBook.hostOf("vpn.example.com"))
        assertEquals("203.0.113.10", ProfileBook.hostOf("203.0.113.10:8443"))
        assertEquals("2001:db8::1", ProfileBook.hostOf("[2001:db8::1]:443"))
        assertEquals("", ProfileBook.hostOf(" "))
    }

    private fun assertRejected(text: String) {
        try {
            ProfileBook.parse(text)
            fail("expected a rejection: $text")
        } catch (_: IllegalArgumentException) {
            // expected
        }
    }
}
