package link.aether.client

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** P1: the portable profile file shared with the desktop GUI. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class ProfileFileTest {

    private val pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"

    @Test
    fun roundTripKeepsEveryField() {
        val source = ProfileData(
            name = "home",
            server = "home.example.com:8443",
            sni = "cdn.example.com",
            psk = "psk-home-0123456789",
            caPem = pem,
        )

        assertEquals(source, ProfileFile.parse(ProfileFile.encode(source)))
    }

    @Test
    fun encodedDocumentHasTheVersionedEnvelope() {
        val root = JSONObject(
            ProfileFile.encode(ProfileData(server = "home.example.com", psk = "psk-home-0123456789")),
        )

        assertEquals(1, root.getInt("aetherlink_profile"))
        val body = root.getJSONObject("profile")
        assertEquals("home.example.com:443", body.getString("server_addr"))
        assertEquals("psk-home-0123456789", body.getString("psk"))
        // Always present: an empty value means "clear the CA" on import.
        assertTrue(body.has("ca_pem"))
        assertEquals("", body.getString("ca_pem"))
    }

    @Test
    fun parseAddsTheDefaultPortAndKeepsAnAbsentCaAbsent() {
        val parsed = ProfileFile.parse(
            """{"aetherlink_profile":1,"profile":{"server_addr":"home.example.com","psk":"psk-home-0123456789"}}""",
        )

        assertEquals("home.example.com:443", parsed.server)
        assertEquals("", parsed.name)
        assertNull(parsed.caPem)
    }

    @Test
    fun parseKeepsAnEmptyCaAsAnExplicitClear() {
        val parsed = ProfileFile.parse(
            """{"aetherlink_profile":1,"profile":{"server_addr":"home.example.com:443","psk":"psk-home-0123456789","ca_pem":""}}""",
        )

        assertEquals("", parsed.caPem)
    }

    @Test
    fun rejectsMalformedDocuments() {
        assertEquals(
            ProfileFormatException.Reason.NOT_JSON,
            reasonOf("not json"),
        )
        assertEquals(
            ProfileFormatException.Reason.VERSION,
            reasonOf("""{"profile":{"server_addr":"h:443","psk":"psk-0123456789abcdef"}}"""),
        )
        assertEquals(
            ProfileFormatException.Reason.VERSION,
            reasonOf("""{"aetherlink_profile":2,"profile":{"server_addr":"h:443","psk":"psk-0123456789abcdef"}}"""),
        )
        assertEquals(
            ProfileFormatException.Reason.PROFILE,
            reasonOf("""{"aetherlink_profile":1}"""),
        )
        assertEquals(
            ProfileFormatException.Reason.SERVER_INVALID,
            reasonOf("""{"aetherlink_profile":1,"profile":{"server_addr":"a b","psk":"psk-0123456789abcdef"}}"""),
        )
        assertEquals(
            ProfileFormatException.Reason.PSK_MISSING,
            reasonOf("""{"aetherlink_profile":1,"profile":{"server_addr":"h:443"}}"""),
        )
        assertEquals(
            ProfileFormatException.Reason.PSK_TOO_SHORT,
            reasonOf("""{"aetherlink_profile":1,"profile":{"server_addr":"h:443","psk":"short"}}"""),
        )
        assertEquals(
            ProfileFormatException.Reason.CA_INVALID,
            reasonOf(
                """{"aetherlink_profile":1,"profile":{"server_addr":"h:443","psk":"psk-0123456789abcdef","ca_pem":"garbage"}}""",
            ),
        )
    }

    @Test
    fun errorMessagesNeverEchoThePsk() {
        val secret = "hunter2-0123456789"
        val thrown = try {
            ProfileFile.parse(
                """{"aetherlink_profile":1,"profile":{"server_addr":"a b","psk":"$secret"}}""",
            )
            fail("expected a rejection")
            error("unreachable")
        } catch (e: ProfileFormatException) {
            e
        }

        assertFalse(thrown.message.orEmpty().contains(secret))
    }

    @Test
    fun toStringNeverPrintsThePsk() {
        val text = ProfileData(server = "s", psk = "hunter2-0123456789").toString()

        assertFalse(text, text.contains("hunter2-0123456789"))
    }

    @Test
    fun suggestedFileNameIsSafe() {
        assertEquals(
            "aetherlink-home.example.com.aether",
            ProfileFile.suggestFileName(ProfileData(server = "home.example.com:443")),
        )
        assertEquals(
            "aetherlink-a-b.aether",
            ProfileFile.suggestFileName(ProfileData(server = "a b:443")),
        )
    }

    private fun reasonOf(text: String): ProfileFormatException.Reason = try {
        ProfileFile.parse(text)
        fail("expected a rejection")
        error("unreachable")
    } catch (e: ProfileFormatException) {
        e.reason
    }
}
