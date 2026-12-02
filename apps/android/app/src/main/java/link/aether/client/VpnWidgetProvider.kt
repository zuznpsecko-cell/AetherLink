package link.aether.client

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.widget.Toast

/**
 * Home-screen widget: shows the active profile and the tunnel state, one
 * button toggles the connection with that profile (the last selected one,
 * DEC-013 — the service reads it from [ConfigStore] itself). The button
 * broadcasts [ACTION_TOGGLE] to this receiver; the system drives
 * [onUpdate] on placement and every 30 minutes.
 */
class VpnWidgetProvider : AppWidgetProvider() {

    override fun onUpdate(
        context: Context,
        appWidgetManager: AppWidgetManager,
        appWidgetIds: IntArray,
    ) {
        VpnWidgetRenderer.ensure(context)
        VpnWidgetRenderer.render(context)
    }

    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == ACTION_TOGGLE) {
            VpnWidgetRenderer.ensure(context)
            toggle(context)
            return
        }
        super.onReceive(context, intent)
    }

    private fun toggle(context: Context) {
        val phase = ServiceState.current.phase
        val down = phase == Phase.IDLE || phase == Phase.FAILED
        // Consent and validation are only consulted while the tunnel is
        // down: while it is up the service already validated the profile
        // when it connected, and prepare() has nothing to ask.
        val consentNeeded = down && VpnService.prepare(context) != null
        val problems = if (down) ConfigCodec.validate(ConfigStore(context).load()) else emptyList()

        val decision = WidgetToggle.decide(phase, consentNeeded, problems)
        when (decision.action) {
            WidgetToggle.Action.NONE -> Unit
            WidgetToggle.Action.DISCONNECT -> stop(context)
            WidgetToggle.Action.CONNECT -> start(context)
            WidgetToggle.Action.OPEN_APP -> {
                val message = if (decision.blocked == WidgetToggle.Blocked.SETTINGS) {
                    R.string.widget_bad_settings
                } else {
                    R.string.widget_need_consent
                }
                Toast.makeText(context, message, Toast.LENGTH_LONG).show()
                openApp(context)
            }
        }
    }

    private fun start(context: Context) {
        try {
            AetherVpnService.connect(context)
        } catch (_: IllegalStateException) {
            // Android 12+ refuses a foreground-service start from the
            // background when the widget press did not grant an exemption;
            // the main screen connects from the foreground instead.
            openApp(context)
        }
    }

    private fun stop(context: Context) {
        try {
            AetherVpnService.disconnect(context)
        } catch (_: IllegalStateException) {
            // Same restriction — and with no running service there is
            // nothing left to stop.
        }
    }

    /** Opens the app with a pending Connect (the consent dialog still asks). */
    private fun openApp(context: Context) {
        val intent = Intent(context, MainActivity::class.java)
            .putExtra(MainActivity.EXTRA_AUTO_CONNECT, true)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        val pending = PendingIntent.getActivity(
            context,
            OPEN_AUTO_REQUEST,
            intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        try {
            pending.send()
        } catch (_: PendingIntent.CanceledException) {
            // The app was removed or the task is gone: nothing to open.
        }
    }

    companion object {
        /** Button press: the widget broadcasts it to this receiver. */
        const val ACTION_TOGGLE = "link.aether.client.WIDGET_TOGGLE"

        private const val TOGGLE_REQUEST = 10
        private const val OPEN_BODY_REQUEST = 11
        private const val OPEN_AUTO_REQUEST = 12

        /** The button on every widget: toggles the tunnel. */
        fun toggleIntent(context: Context): PendingIntent = PendingIntent.getBroadcast(
            context,
            TOGGLE_REQUEST,
            Intent(context, VpnWidgetProvider::class.java).setAction(ACTION_TOGGLE),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )

        /** Tapping the widget body opens the app (no auto-connect). */
        fun openIntent(context: Context): PendingIntent = PendingIntent.getActivity(
            context,
            OPEN_BODY_REQUEST,
            Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
    }
}
