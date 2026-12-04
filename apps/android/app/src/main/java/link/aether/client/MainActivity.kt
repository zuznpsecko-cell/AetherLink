package link.aether.client

import android.app.AlertDialog
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.text.InputType
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.AdapterView
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.result.contract.ActivityResultContracts

/**
 * The one screen: profile selector, connection settings, status,
 * Connect/Disconnect and the entry to the app picker. Built in code (a single
 * LinearLayout), no XML. The fields edit the active profile; the app picker
 * selection is shared by every profile (DEC-013).
 */
class MainActivity : ComponentActivity() {
    private lateinit var store: ConfigStore
    private lateinit var flow: ConnectFlow

    private lateinit var profileSpinner: Spinner
    private lateinit var profileAdd: Button
    private lateinit var profileRename: Button
    private lateinit var profileDelete: Button
    private lateinit var server: EditText
    private lateinit var sni: EditText
    private lateinit var psk: EditText
    private lateinit var ca: EditText
    private lateinit var importButton: Button
    private lateinit var exportButton: Button
    private lateinit var status: TextView
    private lateinit var toggle: Button
    private lateinit var apps: Button

    private var unsubscribe: (() -> Unit)? = null

    // SAF pickers: the user chooses one file, so the app needs no storage
    // permission. Export never touches a path or a shared folder directly.
    private val openProfile = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        uri?.let(::importProfileFile)
    }
    private val saveProfile =
        registerForActivityResult(ActivityResultContracts.CreateDocument("application/json")) { uri ->
            uri?.let(::exportProfileFile)
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        store = ConfigStore(this)
        flow = ConnectFlow(this) {
            Toast.makeText(this, R.string.consent_denied, Toast.LENGTH_LONG).show()
        }

        profileSpinner = Spinner(this).apply {
            prompt = getString(R.string.profile_prompt)
            onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
                override fun onItemSelected(
                    parent: AdapterView<*>?,
                    view: View?,
                    position: Int,
                    id: Long,
                ) = onProfileSelected(position)

                override fun onNothingSelected(parent: AdapterView<*>?) = Unit
            }
        }
        profileAdd = smallButton(R.string.profile_new) { onAddProfile() }
        profileRename = smallButton(R.string.profile_rename) { onRenameProfile() }
        profileDelete = smallButton(R.string.profile_delete) { onDeleteProfile() }

        server = field(R.string.hint_server, InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI)
        sni = field(R.string.hint_sni, InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI)
        psk = field(R.string.hint_psk, InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD)
        ca = field(R.string.hint_ca, InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE).apply {
            minLines = 2
            maxLines = 6
            gravity = Gravity.TOP or Gravity.START
        }
        importButton = Button(this).apply {
            text = getString(R.string.profile_import)
            setOnClickListener {
                // Some providers report a generic type for .aether files.
                openProfile.launch(
                    arrayOf("application/json", "text/plain", "application/octet-stream"),
                )
            }
        }
        exportButton = Button(this).apply {
            text = getString(R.string.profile_export)
            setOnClickListener { onExportProfile() }
        }
        status = TextView(this).apply {
            textSize = 16f
            setPadding(0, dp(16), 0, dp(16))
        }
        toggle = Button(this).apply { setOnClickListener { onToggle() } }
        apps = Button(this).apply {
            setOnClickListener { startActivity(Intent(this@MainActivity, AppPickerActivity::class.java)) }
        }

        val profileButtons = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            listOf(profileAdd, profileRename, profileDelete).forEach { button ->
                addView(button, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
            }
        }
        val column = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(16), dp(16), dp(16))
            listOf<View>(
                profileSpinner,
                profileButtons,
                server,
                sni,
                psk,
                ca,
                importButton,
                exportButton,
                status,
                toggle,
                apps,
            ).forEach { addView(it) }
        }
        setContentView(ScrollView(this).apply { addView(column) })

        // Fields are filled only once: a rotation keeps what the user typed.
        if (savedInstanceState == null) {
            fillFields(store.loadBook().activeSettings())
            // A restore re-delivers the original intent; auto-connect only on
            // a fresh launch, and only with intact (restored) fields.
            maybeAutoConnect(intent)
        }
        refreshProfiles(store.loadBook())
        VpnWidgetRenderer.ensure(this)
    }

    override fun onStart() {
        super.onStart()
        val selected = store.load().allowedApps.size
        apps.text = if (selected == 0) {
            getString(R.string.apps_none)
        } else {
            getString(R.string.apps_selected, selected)
        }
        unsubscribe = ServiceState.observe { state -> runOnUiThread { render(state) } }
    }

    override fun onStop() {
        unsubscribe?.invoke()
        unsubscribe = null
        save()
        // The widget shows the profile as saved here (field edits included).
        VpnWidgetRenderer.render(this)
        super.onStop()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        maybeAutoConnect(intent)
    }

    /**
     * The widget opens this screen with [EXTRA_AUTO_CONNECT] when it could
     * not start the tunnel itself (missing VPN consent or invalid settings):
     * run the same press of the Connect button, dialogs included.
     */
    private fun maybeAutoConnect(intent: Intent?) {
        if (intent == null || !intent.getBooleanExtra(EXTRA_AUTO_CONNECT, false)) return
        intent.removeExtra(EXTRA_AUTO_CONNECT)
        when (ServiceState.current.phase) {
            Phase.IDLE, Phase.FAILED -> onToggle()
            else -> Unit // already connecting/connected: nothing to do
        }
    }

    private fun onToggle() {
        when (ServiceState.current.phase) {
            Phase.IDLE, Phase.FAILED -> {
                save()
                val problems = ConfigCodec.validate(store.load())
                if (problems.isNotEmpty()) {
                    render(TunnelState(Phase.FAILED, problems.joinToString { describe(it) }))
                    return
                }
                flow.connect()
            }
            else -> flow.disconnect()
        }
    }

    /** Export button: validate, then let SAF choose the destination. */
    private fun onExportProfile() {
        val settings = currentSettings()
        val problems = ConfigCodec.validate(settings)
        if (problems.isNotEmpty()) {
            render(TunnelState(Phase.FAILED, problems.joinToString { describe(it) }))
            return
        }
        saveProfile.launch(ProfileFile.suggestFileName(profileData(settings)))
    }

    private fun exportProfileFile(uri: Uri) {
        val settings = currentSettings()
        val problems = ConfigCodec.validate(settings)
        if (problems.isNotEmpty()) {
            toast(getString(R.string.profile_invalid, problems.joinToString { describe(it) }))
            return
        }

        val json = try {
            ProfileFile.encode(profileData(settings))
        } catch (_: IllegalArgumentException) {
            toast(R.string.profile_write_failed)
            return
        }

        val written = try {
            contentResolver.openOutputStream(uri)?.use { out ->
                out.write(json.toByteArray(Charsets.UTF_8))
            } != null
        } catch (_: Exception) {
            false
        }
        toast(if (written) R.string.profile_exported else R.string.profile_write_failed)
    }

    private fun importProfileFile(uri: Uri) {
        // The service read the settings when it connected: adding a profile
        // now would only take effect after a reconnect and would mislead the UI.
        if (ServiceState.current.phase != Phase.IDLE && ServiceState.current.phase != Phase.FAILED) {
            toast(R.string.profile_import_connected)
            return
        }

        val text = try {
            contentResolver.openInputStream(uri)?.use { it.readBytes().toString(Charsets.UTF_8) }
        } catch (_: Exception) {
            null
        }
        if (text == null) {
            toast(R.string.profile_read_failed)
            return
        }

        val data = try {
            ProfileFile.parse(text)
        } catch (e: ProfileFormatException) {
            toast(getString(R.string.profile_invalid, describe(e.reason)))
            return
        }

        // Same as the desktop GUI: the file becomes a NEW profile with a
        // unique name, selected right away. Nothing on the phone is replaced.
        store.saveBook(store.loadBook().import(data))
        finishProfileChange()
        toast(R.string.profile_imported)
    }

    /** Spinner: the selection switches the active profile. */
    private fun onProfileSelected(position: Int) {
        if (position != profileSpinner.selectedItemPosition) return // stale programmatic event
        val book = store.loadBook()
        val target = book.profiles.getOrNull(position) ?: return
        if (target.id == book.activeId) return // callback from the initial/refreshed selection
        // The spinner is disabled while the tunnel is up; treat a stray
        // callback as programmatic and put the selection back.
        if (ServiceState.current.phase != Phase.IDLE && ServiceState.current.phase != Phase.FAILED) {
            refreshProfiles(book)
            return
        }
        save() // edits so far belong to the profile being left
        store.saveBook(store.loadBook().select(target.id))
        finishProfileChange()
    }

    /** Save the current fields as a new named profile and switch to it. */
    private fun onAddProfile() {
        val suggested = store.loadBook().uniqueName(ProfileBook.hostOf(currentSettings().server))
        promptForName(R.string.profile_add_title, suggested) { name ->
            store.saveBook(store.loadBook().add(name, currentSettings()))
            finishProfileChange()
            toast(R.string.profile_added)
        }
    }

    private fun onRenameProfile() {
        val current = store.loadBook().active ?: return
        promptForName(R.string.profile_rename_title, current.name) { name ->
            if (name.isBlank()) return@promptForName
            store.saveBook(store.loadBook().rename(current.id, name))
            finishProfileChange()
            toast(R.string.profile_renamed)
        }
    }

    private fun onDeleteProfile() {
        val book = store.loadBook()
        val current = book.active ?: return
        if (!book.canRemove) return // the last profile cannot be deleted (DEC-013)
        AlertDialog.Builder(this)
            .setTitle(R.string.profile_delete_title)
            .setMessage(getString(R.string.profile_delete_confirm, current.name))
            .setPositiveButton(R.string.profile_delete) { _, _ ->
                store.saveBook(store.loadBook().remove(current.id))
                finishProfileChange()
                toast(R.string.profile_deleted)
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    /** Name prompt shared by Add and Rename; a blank answer is ignored. */
    private fun promptForName(title: Int, prefill: String, onConfirm: (String) -> Unit) {
        val edit = EditText(this).apply {
            hint = getString(R.string.profile_name_hint)
            setText(prefill)
            inputType = InputType.TYPE_CLASS_TEXT
        }
        AlertDialog.Builder(this)
            .setTitle(title)
            .setView(edit)
            .setPositiveButton(R.string.profile_save) { _, _ -> onConfirm(edit.text.toString().trim()) }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    /** Called after the book changed: reload the fields and the spinner. */
    private fun finishProfileChange() {
        val book = store.loadBook()
        fillFields(book.activeSettings())
        refreshProfiles(book)
        render(ServiceState.current)
        VpnWidgetRenderer.render(this)
    }

    /** Rebuilds the spinner rows; the active profile stays selected. */
    private fun refreshProfiles(book: ProfileBook) {
        val names = book.profiles.map { it.name }
        profileSpinner.adapter = ArrayAdapter(
            this,
            android.R.layout.simple_spinner_item,
            names,
        ).apply { setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item) }
        val position = book.profiles.indexOfFirst { it.id == book.activeId }.takeIf { it >= 0 } ?: 0
        if (profileSpinner.selectedItemPosition != position) {
            profileSpinner.setSelection(position, false)
        }
    }

    private fun render(state: TunnelState) {
        val phase = when (state.phase) {
            Phase.IDLE -> getString(R.string.state_idle)
            Phase.CONNECTING -> getString(R.string.state_connecting)
            Phase.CONNECTED -> getString(R.string.state_connected)
            Phase.DISCONNECTING -> getString(R.string.state_disconnecting)
            Phase.FAILED -> getString(R.string.state_failed)
        }
        status.text = if (state.detail.isEmpty()) phase else "$phase\n${state.detail}"
        val idle = state.phase == Phase.IDLE || state.phase == Phase.FAILED
        toggle.setText(if (idle) R.string.action_connect else R.string.action_disconnect)
        toggle.isEnabled = state.phase != Phase.DISCONNECTING
        // Editing settings of a live tunnel would silently not apply: profiles,
        // fields and import are read-only while connected. Export stays
        // available: it only reads the fields already in use.
        listOf(
            profileSpinner,
            profileAdd,
            profileRename,
            server,
            sni,
            psk,
            ca,
            apps,
            importButton,
        ).forEach { it.isEnabled = idle }
        // The last profile cannot be deleted, connected or not.
        profileDelete.isEnabled = idle && store.loadBook().canRemove
    }

    private fun save() {
        store.saveConnection(
            server = server.text.toString().trim(),
            sni = sni.text.toString().trim(),
            psk = psk.text.toString(),
            caPem = ca.text.toString().trim(),
        )
    }

    private fun currentSettings(): ClientSettings = ClientSettings(
        server = server.text.toString().trim(),
        sni = sni.text.toString().trim(),
        psk = psk.text.toString(),
        caPem = ca.text.toString().trim(),
    )

    private fun profileData(settings: ClientSettings): ProfileData = ProfileData(
        name = ProfileBook.hostOf(settings.server),
        server = settings.server,
        sni = settings.sni,
        psk = settings.psk,
        caPem = settings.caPem,
    )

    private fun fillFields(settings: ClientSettings) {
        server.setText(settings.server)
        sni.setText(settings.sni)
        psk.setText(settings.psk)
        ca.setText(settings.caPem)
    }

    private fun toast(message: Int) {
        Toast.makeText(this, message, Toast.LENGTH_SHORT).show()
    }

    private fun toast(message: String) {
        Toast.makeText(this, message, Toast.LENGTH_LONG).show()
    }

    private fun describe(problem: SettingsProblem): String = getString(
        when (problem) {
            SettingsProblem.SERVER_MISSING -> R.string.problem_server_missing
            SettingsProblem.SERVER_INVALID -> R.string.problem_server_invalid
            SettingsProblem.PSK_MISSING -> R.string.problem_psk_missing
            SettingsProblem.PSK_TOO_SHORT -> R.string.problem_psk_too_short
            SettingsProblem.CA_INVALID -> R.string.problem_ca_invalid
        },
    )

    private fun describe(reason: ProfileFormatException.Reason): String = getString(
        when (reason) {
            ProfileFormatException.Reason.NOT_JSON -> R.string.profile_problem_not_json
            ProfileFormatException.Reason.VERSION -> R.string.profile_problem_version
            ProfileFormatException.Reason.PROFILE -> R.string.profile_problem_profile
            ProfileFormatException.Reason.SERVER_INVALID -> R.string.problem_server_invalid
            ProfileFormatException.Reason.PSK_MISSING -> R.string.problem_psk_missing
            ProfileFormatException.Reason.PSK_TOO_SHORT -> R.string.problem_psk_too_short
            ProfileFormatException.Reason.CA_INVALID -> R.string.problem_ca_invalid
        },
    )

    private fun field(hint: Int, type: Int): EditText = EditText(this).apply {
        setHint(hint)
        // inputType alone decides single/multi line; setSingleLine() after a
        // password type would replace the masking transformation.
        inputType = type
    }

    private fun smallButton(label: Int, onClick: () -> Unit): Button = Button(this).apply {
        text = getString(label)
        // Default Material buttons are upper-case and wider; these three share
        // one row, so keep them compact.
        isAllCaps = false
        textSize = 13f
        setOnClickListener { onClick() }
    }

    private fun dp(value: Int): Int = (value * resources.displayMetrics.density).toInt()

    companion object {
        /**
         * Set by the widget when the tunnel could not start on its own:
         * connect as soon as this screen is up (consent and validation
         * dialogs still belong to the user).
         */
        const val EXTRA_AUTO_CONNECT = "link.aether.client.AUTO_CONNECT"
    }
}
