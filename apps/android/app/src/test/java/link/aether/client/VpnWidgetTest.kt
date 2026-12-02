package link.aether.client

import android.appwidget.AppWidgetManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.widget.TextView
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowToast
import org.robolectric.shadows.ShadowVpnService

/**
 * P5: the home-screen widget — the RemoteViews it renders (active profile,
 * state, button) and what the toggle broadcast does in each situation.
 * ShadowVpnService.prepare returns a non-null Intent by default, so consent
 * is granted explicitly with setPrepareResult(null) in the tests that need it.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class VpnWidgetTest {

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val appWidgetManager = AppWidgetManager.getInstance(context)

    @Before
    fun setUp() {
        // SharedPreferences survive between Robolectric tests in one JVM.
        context.getSharedPreferences("aetherlink.config", Context.MODE_PRIVATE)
            .edit().clear().commit()
        ShadowVpnService.setPrepareResult(null) // consent granted by default
        ServiceState.update(TunnelState(Phase.IDLE))
        VpnWidgetRenderer.ensure(context)
    }

    private fun seedValidSettings() {
        val store = ConfigStore(context)
        store.saveBook(
            store.loadBook().add(
                "home",
                ClientSettings(server = "vpn.example.com", psk = "secret-0123456789"),
            ),
        )
    }

    private fun sendToggle() {
        VpnWidgetProvider().onReceive(
            context,
            Intent(context, VpnWidgetProvider::class.java).setAction(VpnWidgetProvider.ACTION_TOGGLE),
        )
    }

    @Test
    fun renderShowsTheActiveProfileAndTheCurrentState() {
        seedValidSettings()
        val shadow = shadowOf(appWidgetManager)
        val widgetId = shadow.createWidget(VpnWidgetProvider::class.java, R.layout.vpn_widget)

        ServiceState.update(TunnelState(Phase.CONNECTED, "vpn.example.com · все приложения"))
        VpnWidgetRenderer.render(context)

        val view = shadow.getViewFor(widgetId)
        assertEquals("home", view.findViewById<TextView>(R.id.widget_profile).text.toString())
        assertEquals(
            "Подключено · vpn.example.com · все приложения",
            view.findViewById<TextView>(R.id.widget_status).text.toString(),
        )
        assertEquals("Отключить", view.findViewById<TextView>(R.id.widget_toggle).text.toString())
    }

    @Test
    fun renderWhileDownSaysConnectAndNamesTheProfile() {
        seedValidSettings()
        val shadow = shadowOf(appWidgetManager)
        val widgetId = shadow.createWidget(VpnWidgetProvider::class.java, R.layout.vpn_widget)

        ServiceState.update(TunnelState(Phase.IDLE))
        VpnWidgetRenderer.render(context)

        val view = shadow.getViewFor(widgetId)
        assertEquals("home", view.findViewById<TextView>(R.id.widget_profile).text.toString())
        assertEquals("Отключено", view.findViewById<TextView>(R.id.widget_status).text.toString())
        assertEquals("Подключить", view.findViewById<TextView>(R.id.widget_toggle).text.toString())
    }

    @Test
    fun toggleStartsTheVpnServiceWhenConsentAndSettingsAreReady() {
        seedValidSettings()
        ServiceState.update(TunnelState(Phase.IDLE))

        sendToggle()

        val started = shadowOf(RuntimeEnvironment.getApplication()).nextStartedService
        assertEquals(AetherVpnService.ACTION_CONNECT, started.action)
        assertEquals(ComponentName(context, AetherVpnService::class.java), started.component)
    }

    @Test
    fun toggleStopsTheRunningTunnelWithoutAskingAnything() {
        ServiceState.update(TunnelState(Phase.CONNECTED, "vpn.example.com · все приложения"))

        sendToggle()

        val started = shadowOf(RuntimeEnvironment.getApplication()).nextStartedService
        assertEquals(AetherVpnService.ACTION_DISCONNECT, started.action)
        assertEquals(ComponentName(context, AetherVpnService::class.java), started.component)
    }

    @Test
    fun toggleWithoutVpnConsentOpensTheAppToAsk() {
        seedValidSettings()
        ShadowVpnService.setPrepareResult(Intent()) // not provisioned yet
        ServiceState.update(TunnelState(Phase.IDLE))

        sendToggle()

        val app = RuntimeEnvironment.getApplication()
        assertTrue("the tunnel must not start blind", shadowOf(app).getAllStartedServices().isEmpty())
        val started = shadowOf(app).nextStartedActivity
        assertEquals(ComponentName(context, MainActivity::class.java), started.component)
        assertEquals(true, started.getBooleanExtra(MainActivity.EXTRA_AUTO_CONNECT, false))
        assertEquals(
            context.getString(R.string.widget_need_consent),
            ShadowToast.getTextOfLatestToast().toString(),
        )
    }

    @Test
    fun toggleWithIncompleteSettingsOpensTheAppInsteadOfConnecting() {
        // Fresh prefs: no server, no PSK.
        ServiceState.update(TunnelState(Phase.IDLE))

        sendToggle()

        val app = RuntimeEnvironment.getApplication()
        assertTrue("the tunnel must not start with a bad profile", shadowOf(app).getAllStartedServices().isEmpty())
        val started = shadowOf(app).nextStartedActivity
        assertEquals(ComponentName(context, MainActivity::class.java), started.component)
        assertEquals(
            context.getString(R.string.widget_bad_settings),
            ShadowToast.getTextOfLatestToast().toString(),
        )
    }
}
