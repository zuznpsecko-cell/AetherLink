package link.aether.client

/**
 * What the home-screen widget button does, as pure state: the receiver
 * gathers the inputs (tunnel phase, VPN consent, settings validation) and
 * [decide] maps them to the next action — the same rules as the main
 * screen's Connect/Disconnect button.
 */
object WidgetToggle {
    enum class Action {
        /** Start the tunnel with the active (last selected) profile. */
        CONNECT,

        /** Stop the tunnel; also cancels a connect still in progress. */
        DISCONNECT,

        /** Nothing to do in the widget: the app must open instead. */
        OPEN_APP,

        /** Ignore the press (the tunnel is already coming down). */
        NONE,
    }

    /** Why [Action.OPEN_APP]; the app shows the matching message. */
    enum class Blocked {
        NONE,
        /** `VpnService.prepare()` returned a consent intent. */
        CONSENT,
        /** The active profile does not validate. */
        SETTINGS,
    }

    data class Decision(val action: Action, val blocked: Blocked = Blocked.NONE)

    fun decide(phase: Phase, consentNeeded: Boolean, problems: List<SettingsProblem>): Decision =
        when (phase) {
            // Down: settings first, then consent — the order the main screen
            // validates in, so the widget never asks for consent just to
            // report an empty server field.
            Phase.IDLE, Phase.FAILED -> when {
                problems.isNotEmpty() -> Decision(Action.OPEN_APP, Blocked.SETTINGS)
                consentNeeded -> Decision(Action.OPEN_APP, Blocked.CONSENT)
                else -> Decision(Action.CONNECT)
            }
            // Connecting is cancellable: the main screen's button stays
            // enabled and says "Disconnect" until DISCONNECTING.
            Phase.CONNECTING, Phase.CONNECTED -> Decision(Action.DISCONNECT)
            Phase.DISCONNECTING -> Decision(Action.NONE)
        }
}
