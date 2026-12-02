package link.aether.client

import android.appwidget.AppWidgetManager
import android.content.ComponentName
import android.content.Context
import android.widget.RemoteViews

/**
 * Pushes the tunnel state and the active profile to every placed widget.
 * [ensure] subscribes once per process to [ServiceState]; the listener runs
 * on whatever thread published the state (the service worker or the main
 * thread), which is fine for AppWidgetManager and SharedPreferences.
 */
object VpnWidgetRenderer {
    private val lock = Any()
    private var subscribed = false

    /** Last context seen; the listener uses it after the process kept running. */
    @Volatile
    private var app: Context? = null

    /** Idempotent: bind the context and start listening to state changes. */
    fun ensure(context: Context) {
        app = context.applicationContext
        synchronized(lock) {
            if (subscribed) return
            subscribed = true
            ServiceState.observe { renderLatest() }
        }
    }

    /** Re-render every placed widget (state or profile changed). */
    fun render(context: Context) {
        val ctx = context.applicationContext
        app = ctx
        val manager = AppWidgetManager.getInstance(ctx) ?: return
        val ids = manager.getAppWidgetIds(ComponentName(ctx, VpnWidgetProvider::class.java))
        if (ids.isEmpty()) return
        val profile = ConfigStore(ctx).loadBook().active?.name ?: ConfigStore.DEFAULT_PROFILE_NAME
        val views = buildViews(ctx, profile, ServiceState.current)
        ids.forEach { manager.updateAppWidget(it, views) }
    }

    private fun renderLatest() {
        val ctx = app ?: return
        render(ctx)
    }

    /** The RemoteViews for one widget, separated from the push so tests can read it. */
    fun buildViews(context: Context, profile: String, state: TunnelState): RemoteViews {
        val idle = state.phase == Phase.IDLE || state.phase == Phase.FAILED
        val views = RemoteViews(context.packageName, R.layout.vpn_widget)
        views.setTextViewText(R.id.widget_profile, profile)
        views.setTextViewText(R.id.widget_status, statusText(context, state))
        views.setTextViewText(
            R.id.widget_toggle,
            context.getString(if (idle) R.string.action_connect else R.string.action_disconnect),
        )
        views.setOnClickPendingIntent(R.id.widget_toggle, VpnWidgetProvider.toggleIntent(context))
        views.setOnClickPendingIntent(R.id.widget_root, VpnWidgetProvider.openIntent(context))
        return views
    }

    /** One line: the phase, plus the detail (server, failure reason) joined in. */
    private fun statusText(context: Context, state: TunnelState): String {
        val phase = when (state.phase) {
            Phase.IDLE -> context.getString(R.string.state_idle)
            Phase.CONNECTING -> context.getString(R.string.state_connecting)
            Phase.CONNECTED -> context.getString(R.string.state_connected)
            Phase.DISCONNECTING -> context.getString(R.string.state_disconnecting)
            Phase.FAILED -> context.getString(R.string.state_failed)
        }
        val detail = state.detail.replace("\n", " · ")
        return if (detail.isEmpty()) phase else "$phase · $detail"
    }
}
