package link.aether.client

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * P5: what the home-screen widget button does in each tunnel state — the
 * pure decision behind VpnWidgetProvider; consent and settings are inputs.
 */
class WidgetToggleTest {

    @Test
    fun downTunnelStartsWithTheActiveProfile() {
        assertEquals(
            WidgetToggle.Action.CONNECT,
            WidgetToggle.decide(Phase.IDLE, consentNeeded = false, problems = emptyList()).action,
        )
        assertEquals(
            WidgetToggle.Action.CONNECT,
            WidgetToggle.decide(Phase.FAILED, consentNeeded = false, problems = emptyList()).action,
        )
    }

    @Test
    fun liveTunnelStopsOnTheSamePressAndCancelsAConnect() {
        assertEquals(
            WidgetToggle.Action.DISCONNECT,
            WidgetToggle.decide(Phase.CONNECTED, consentNeeded = false, problems = emptyList()).action,
        )
        // The main screen's button says "Disconnect" while connecting too.
        assertEquals(
            WidgetToggle.Action.DISCONNECT,
            WidgetToggle.decide(Phase.CONNECTING, consentNeeded = false, problems = emptyList()).action,
        )
    }

    @Test
    fun pressWhileComingDownIsIgnored() {
        assertEquals(
            WidgetToggle.Action.NONE,
            WidgetToggle.decide(Phase.DISCONNECTING, consentNeeded = true, problems = emptyList()).action,
        )
    }

    @Test
    fun missingConsentOpensTheAppWithTheConsentReason() {
        val decision = WidgetToggle.decide(Phase.IDLE, consentNeeded = true, problems = emptyList())

        assertEquals(WidgetToggle.Action.OPEN_APP, decision.action)
        assertEquals(WidgetToggle.Blocked.CONSENT, decision.blocked)
    }

    @Test
    fun invalidSettingsWinOverConsentSoTheAppReportsTheFieldFirst() {
        val decision = WidgetToggle.decide(
            Phase.IDLE,
            consentNeeded = true,
            problems = listOf(SettingsProblem.SERVER_MISSING),
        )

        assertEquals(WidgetToggle.Action.OPEN_APP, decision.action)
        assertEquals(WidgetToggle.Blocked.SETTINGS, decision.blocked)
    }

    @Test
    fun consentAndSettingsAreNeverConsultedWhileTheTunnelIsUp() {
        // The provider short-circuits the inputs, but the decision must not
        // depend on them either way.
        val decision = WidgetToggle.decide(Phase.CONNECTED, consentNeeded = true, problems = emptyList())

        assertEquals(WidgetToggle.Action.DISCONNECT, decision.action)
        assertEquals(WidgetToggle.Blocked.NONE, decision.blocked)
    }
}
