// Modified by the Spotter fork, 2026 (GPL-3.0 section 5a); see NOTICE.
package net.portswigger.mcp.config

import io.ktor.util.network.*
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import net.portswigger.mcp.ServerState
import net.portswigger.mcp.Swing
import net.portswigger.mcp.config.components.*
import net.portswigger.mcp.providers.ProxyJarManager
import java.awt.BorderLayout
import java.awt.Component.CENTER_ALIGNMENT
import java.awt.GridBagLayout
import java.awt.GridBagConstraints
import java.awt.Insets
import java.awt.GridLayout
import java.awt.Dimension
import javax.swing.*
import javax.swing.Box.*
import javax.swing.JOptionPane.ERROR_MESSAGE

class ConfigUi(private val config: McpConfig, private val proxyJarManager: ProxyJarManager) {

    private val panel = JPanel(BorderLayout())
    val component: JComponent get() = panel

    private val workbench = PrivacyWorkbench(config)
    private val listenerHandles = mutableListOf<ListenerHandle>()

    private val enabledToggle: ToggleSwitch = Design.createToggleSwitch(false) { enabled ->
        if (suppressToggleEvents) return@createToggleSwitch

        if (enabled) {
            ConfigValidation.validateServerConfig(hostField.text, portField.text)?.let { error ->
                validationErrorLabel.text = error
                validationErrorLabel.isVisible = true
                suppressToggleEvents = true
                enabledToggle.setState(false, animate = true)
                suppressToggleEvents = false
                return@createToggleSwitch
            }
        }

        validationErrorLabel.isVisible = false
        config.enabled = enabled
        toggleListener?.invoke(enabled)
    }
    private val validationErrorLabel = WarningLabel()
    private val serverChip = StatusChip().apply { set(StatusChip.Level.NEUTRAL, "Server starting…") }
    private val clientChip = StatusChip()
    private val privacyChip = StatusChip()
    private val keyChip = StatusChip()
    private val approvalChip = StatusChip()
    private val tabs = JTabbedPane()
    private val privacyCheckBox = JCheckBox("Mask sensitive values before they reach the agent", config.privacyEnabled)
    /** Asks before an action that weakens privacy or discards state. Replaceable in tests. */
    internal var confirmAction: (title: String, message: String, ok: String) -> Boolean = { title, message, ok ->
        JOptionPane.showOptionDialog(panel, message, title, JOptionPane.DEFAULT_OPTION, JOptionPane.WARNING_MESSAGE,
            null, arrayOf(ok, "Cancel"), "Cancel") == 0
    }
    private val approvedTargetCountLabel = JLabel().apply {
        font = Design.Typography.bodyLarge
        foreground = Design.Colors.onSurfaceVariant
        alignmentX = CENTER_ALIGNMENT
    }
    @Volatile private var serverRunning = false
    private val privacyDetailLabel = JLabel().apply {
        font = Design.Typography.bodyMedium
        foreground = Design.Colors.onSurfaceVariant
    }
    private val privacyTimer = Timer(1000) { refreshPrivacyStatus() }
    private val allowlistArea = JTextArea(config.privacyAllowlist, 4, 35).apply { lineWrap = false }
    private var shownAllowlist = config.privacyAllowlist
    private val keyLabel = JLabel()
    private val hostField = JTextField(15)
    private val portField = JTextField(5)
    private val reinstallNotice = WarningLabel("Generate new connection commands after changing server settings")

    private lateinit var serverConfigurationPanel: ServerConfigurationPanel
    private lateinit var advancedOptionsPanel: AdvancedOptionsPanel
    private lateinit var autoApproveTargetsPanel: AutoApproveTargetsPanel
    private lateinit var installationPanel: InstallationPanel

    private var toggleListener: ((Boolean) -> Unit)? = null
    private var suppressToggleEvents: Boolean = false

    private val dataAccessRefreshListener: () -> Unit = {
        SwingUtilities.invokeLater {
            serverConfigurationPanel.updateDataAccessCheckboxes()
        }
    }

    // McpConfig stores weak listeners; retain this callback while the UI is alive.
    private val approvedTargetsRefreshListener: () -> Unit = { SwingUtilities.invokeLater { refreshApprovedCount() } }

    init {
        enabledToggle.setState(config.enabled, animate = false)
        hostField.text = config.host
        portField.text = config.port.toString()

        initializeComponents()
        buildUi()
        refreshPrivacyStatus()
        privacyTimer.start()
    }

    private fun initializeComponents() {
        serverConfigurationPanel = ServerConfigurationPanel(
            config = config, enabledToggle = enabledToggle, validationErrorLabel = validationErrorLabel
        )

        advancedOptionsPanel = AdvancedOptionsPanel(
            hostField = hostField, portField = portField, reinstallNotice = reinstallNotice
        )

        autoApproveTargetsPanel = AutoApproveTargetsPanel(config = config)

        installationPanel = InstallationPanel(
            config = config, proxyJarManager = proxyJarManager, parentComponent = panel
        )

        setupConfigListeners()
    }

    private fun refreshApprovedCount() {
        approvedTargetCountLabel.text = "Auto-approved target entries: ${config.getAutoApproveTargetsList().size}"
    }

    private fun setupConfigListeners() {
        val handle = config.addDataAccessChangeListener(dataAccessRefreshListener)
        listenerHandles.add(handle)
        refreshApprovedCount()
        listenerHandles.add(config.addTargetsChangeListener(approvedTargetsRefreshListener))
    }

    fun cleanup() {
        privacyTimer.stop()
        workbench.cleanup()
        listenerHandles.forEach { it.remove() }
        listenerHandles.clear()

        if (::autoApproveTargetsPanel.isInitialized) {
            autoApproveTargetsPanel.cleanup()
        }
    }

    internal fun refreshPrivacyStatus() {
        syncAllowlistArea()
        keyLabel.text = keyText()
        autoApproveTargetsPanel.isVisible = config.requireHttpRequestApproval
        if (privacyCheckBox.isSelected != config.privacyEnabled) privacyCheckBox.isSelected = config.privacyEnabled
        val activity = net.portswigger.mcp.ClientActivity
        clientChip.set(if (activity.lastTool != null) StatusChip.Level.OK else StatusChip.Level.NEUTRAL,
            activity.describe(serverRunning), "Clients that connected to this server and the last tool call. Click to connect a client.")
        if (config.privacyEnabled) privacyChip.set(StatusChip.Level.OK, "Privacy on", "Sensitive values are masked before they reach the agent. Click for privacy settings.")
        else privacyChip.set(StatusChip.Level.BAD, "Privacy OFF: real data reaches the agent", "Click for privacy settings.")
        val keyId = config.privacySession.keyId()
        if (config.recoveryKeyShownFor == keyId) keyChip.set(StatusChip.Level.OK, "Recovery key saved", "Key $keyId. Click to show it again.")
        else keyChip.set(StatusChip.Level.WARN, "Save the recovery key", "Without it, placeholders cannot be reproduced if this project is lost. Click to show it.")
        if (config.requireHttpRequestApproval) approvalChip.set(StatusChip.Level.OK, "Requests need approval", "Each target request asks first, unless the target is auto-approved.")
        else approvalChip.set(StatusChip.Level.WARN, "Requests sent without approval", "Click to change permissions.")
        val persistence = config.privacyPersistenceStatus()
        val saved = if (persistence.startsWith("Project persistence: active")) "Privacy state is saved in this project." else persistence
        privacyDetailLabel.foreground = if (config.privacyEnabled) Design.Colors.onSurfaceVariant else Design.Colors.error
        privacyDetailLabel.text = if (config.privacyEnabled)
            "${"%,d".format(config.privacySession.aliasCount())} values masked locally. Tools that would return unfiltered data are blocked. $saved"
            else "Privacy is off: tools return real target data (hosts, cookies, tokens, personal data). $saved"
    }

    private fun keyText() = "Key ID: ${config.privacySession.keyId()} — it appears in every placeholder."

    private fun showRecoveryKey() {
        val code = config.privacySession.key().recoveryCode()
        val field = JTextField(code, 60).apply { isEditable = false; selectAll() }
        JOptionPane.showMessageDialog(panel, arrayOf<Any>(
            "Save this recovery key in your password manager, labelled with the engagement.",
            "With it, a new Burp project (on any machine) reproduces the same placeholders.",
            "Keep it as confidential as the engagement data: with the key, masked values can be checked against guesses.",
            field), "Placeholder recovery key", JOptionPane.INFORMATION_MESSAGE)
        config.recoveryKeyShownFor = config.privacySession.keyId()
        refreshPrivacyStatus()
    }

    /** Restores a key from this machine's list or from a pasted recovery code. Returns true when the key changed. */
    internal fun restoreKey(selectedId: String?, pasted: String, confirm: (String) -> Boolean): Boolean {
        val key = try {
            when {
                pasted.isNotBlank() -> net.portswigger.mcp.privacy.PrivacyKey.parseRecoveryCode(pasted)
                selectedId != null -> config.keyStore?.find(selectedId) ?: throw net.portswigger.mcp.privacy.PrivacyException("Selected key is no longer stored on this machine")
                else -> throw net.portswigger.mcp.privacy.PrivacyException("Choose a key or paste a recovery key")
            }
        } catch (e: net.portswigger.mcp.privacy.PrivacyException) {
            Dialogs.showMessageDialog(panel, e.message ?: "Invalid recovery key", ERROR_MESSAGE); return false
        }
        if (key == config.privacySession.key()) { Dialogs.showMessageDialog(panel, "This key is already in use.", JOptionPane.INFORMATION_MESSAGE); return false }
        if (!confirm("Use key ${key.id}?\n\nThis starts a new privacy session: current references, documents and captured evidence are cleared, " +
                "and values are masked with the restored key's placeholders from now on. Tell the agent to list evidence again.")) return false
        config.changePrivacyKey(key); refreshPrivacyStatus()
        return true
    }

    private fun restoreKeyDialog() {
        val format = java.time.format.DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").withZone(java.time.ZoneId.systemDefault())
        val entries = runCatching { config.keyStore?.entries().orEmpty() }.getOrDefault(emptyList()).filter { it.id != config.privacySession.keyId() }
        data class Choice(val id: String?, val text: String) { override fun toString() = text }
        val choices = listOf(Choice(null, if (entries.isEmpty()) "No other key stored on this machine" else "— choose a key used on this machine —")) +
            entries.map { Choice(it.id, "${it.label.ifBlank { "(unnamed project)" }} · ${it.id.take(8)} · last used ${format.format(java.time.Instant.ofEpochMilli(it.lastUsed))}") }
        val combo = JComboBox(choices.toTypedArray())
        val pasted = JTextField(60)
        val result = JOptionPane.showConfirmDialog(panel, arrayOf<Any>("Key used on this machine:", combo, "…or paste a recovery key (bmpk1-…):", pasted),
            "Restore placeholder key", JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE)
        if (result != JOptionPane.OK_OPTION) return
        restoreKey((combo.selectedItem as Choice).id, pasted.text) { message ->
            JOptionPane.showConfirmDialog(panel, message, "Restore placeholder key", JOptionPane.OK_CANCEL_OPTION, JOptionPane.WARNING_MESSAGE) == JOptionPane.OK_OPTION
        }
    }

    private fun rotateKey() {
        val ok = JOptionPane.showConfirmDialog(panel,
            "Generate a new placeholder key?\n\nEvery value will get a NEW placeholder: the agent can no longer compare them with earlier ones. " +
                "References, documents and captured evidence are cleared. Use this between engagements, not to fix a lost mapping.",
            "Rotate placeholder key", JOptionPane.OK_CANCEL_OPTION, JOptionPane.WARNING_MESSAGE) == JOptionPane.OK_OPTION
        if (ok) { config.changePrivacyKey(net.portswigger.mcp.privacy.PrivacyKey.random()); refreshPrivacyStatus() }
    }

    private fun applyTerms(area: JTextArea) {
        val values = area.text.lines().map(String::trim).filter(String::isNotEmpty).distinct()
        if (values.size > 200 || values.any { it.length !in 3..200 }) {
            Dialogs.showMessageDialog(panel, "Use up to 200 terms, each 3–200 characters.", ERROR_MESSAGE); return
        }
        val text = values.joinToString("\n")
        if (text == config.privacyTerms) { area.text = text; return }
        if (!confirmAction("Save sensitive terms",
                "Saving the terms starts a new privacy session.\n\nReferences the agent holds expire, so it must list items again. Placeholders do not change.",
                "Save and start new session")) return
        config.privacyTerms = text; area.text = text; config.resetPrivacyState(); refreshPrivacyStatus()
    }

    private fun newSession() {
        if (!confirmAction("New privacy session",
                "Start a new privacy session?\n\nReferences and documents given to the agent expire, so it must list items again. Placeholders and notes do not change.",
                "Start new session")) return
        config.resetPrivacyState(); refreshPrivacyStatus()
    }

    private fun setPrivacy(enabled: Boolean) {
        if (!enabled && config.privacyEnabled && !confirmAction("Turn off privacy",
                "Turn off privacy?\n\nThe agent will receive real target data: hosts, cookies, tokens and personal data. " +
                    "Tools that bypass masking become available, and the current privacy session is reset.",
                "Turn off privacy")) {
            privacyCheckBox.isSelected = true; return
        }
        config.privacyEnabled = enabled; refreshPrivacyStatus()
    }

    /** Picks up rules added from the mapping view unless the user has unsaved edits in the box. */
    private fun syncAllowlistArea() {
        val stored = config.privacyAllowlist
        if (stored != shownAllowlist && allowlistArea.text == shownAllowlist) { allowlistArea.text = stored; shownAllowlist = stored }
    }

    internal fun applyAllowlist(text: String, confirm: (String) -> Boolean = { message ->
        JOptionPane.showConfirmDialog(panel, JScrollPane(JTextArea(message, 8, 60).apply { isEditable = false; lineWrap = true; wrapStyleWord = true }),
            "Allowlist weakens masking", JOptionPane.OK_CANCEL_OPTION, JOptionPane.WARNING_MESSAGE) == JOptionPane.OK_OPTION
    }): Boolean {
        val normalized = text.lines().map(String::trim).filter(String::isNotEmpty).distinct().joinToString("\n")
        val warnings = try { net.portswigger.mcp.privacy.PrivacyAllowlist.warnings(normalized) } catch (e: net.portswigger.mcp.privacy.PrivacyException) {
            Dialogs.showMessageDialog(panel, e.message ?: "Invalid allowlist", ERROR_MESSAGE); return false
        }
        if (warnings.isNotEmpty() && !confirm(warnings.joinToString("\n\n") + "\n\nApply anyway?")) return false
        config.privacyAllowlist = normalized
        allowlistArea.text = normalized; shownAllowlist = normalized
        refreshPrivacyStatus()
        return true
    }

    /** Left-aligned row of buttons at their natural width. */
    private fun buttonRow(vararg buttons: JComponent) = JPanel(java.awt.FlowLayout(java.awt.FlowLayout.LEFT, Design.Spacing.SM, 0)).apply {
        isOpaque = false
        buttons.forEach { add(it) }
        maximumSize = Dimension(Int.MAX_VALUE, preferredSize.height)
    }

    private fun help(text: String) = JLabel(text).apply {
        font = Design.Typography.bodyMedium
        foreground = Design.Colors.onSurfaceVariant
    }

    private fun editor(area: JTextArea) = JScrollPane(area).apply {
        preferredSize = Dimension(400, 110)
        maximumSize = Dimension(Int.MAX_VALUE, 150)
    }

    private fun createPrivacyPanel(): JPanel = JPanel().apply {
        layout = BoxLayout(this, BoxLayout.Y_AXIS)
        isOpaque = false

        add(Design.createSectionLabel("Masking"))
        add(createVerticalStrut(Design.Spacing.SM))
        add(privacyCheckBox.apply {
            font = Design.Typography.bodyLarge
            addActionListener { setPrivacy(isSelected) }
        })
        add(help("Values are replaced by placeholders such as __MCP_1a2b3c4d_EMAIL_9f8e7d6c5b4a__; Burp restores them when the agent sends a request."))
        add(help("Detection is heuristic: check what the agent sees in the Review tab, and add the names it misses below."))
        add(createVerticalStrut(Design.Spacing.SM))
        add(JCheckBox("Keep sequential numeric IDs readable (userId=4711)", config.privacySequentialIds).apply {
            isOpaque = false
            font = Design.Typography.bodyMedium
            addActionListener { config.privacySequentialIds = isSelected }
        })
        add(help("When a field such as userId or order_id returns numbers that look auto-incremented, the agent sees them, so it can test other objects. Applies to new reads."))

        add(createVerticalStrut(Design.Spacing.LG))
        add(Design.createSectionLabel("Always mask these terms"))
        add(createVerticalStrut(Design.Spacing.SM))
        add(help("Client, project or internal host names: one per line, 3–200 characters each."))
        val terms = JTextArea(config.privacyTerms, 4, 35).apply { lineWrap = true; wrapStyleWord = true }
        add(editor(terms))
        add(createVerticalStrut(Design.Spacing.SM))
        add(buttonRow(JButton("Save terms").apply { addActionListener { applyTerms(terms) } }))

        add(createVerticalStrut(Design.Spacing.LG))
        add(Design.createSectionLabel("Keep readable (allowlist)"))
        add(createVerticalStrut(Design.Spacing.SM))
        add(help("One rule per line: key:orderId (a field) · re:^[A-Z0-9]{6}$ (whole value) · ABC123 (exact value)."))
        add(help("Sensitive terms, e-mails, tokens and hosts inside an allowed field stay masked. Applies to new reads."))
        add(editor(allowlistArea))
        add(createVerticalStrut(Design.Spacing.SM))
        add(buttonRow(JButton("Save allowlist").apply { addActionListener { applyAllowlist(allowlistArea.text) } }))

        net.portswigger.mcp.tools.PrivacyPlugins.all.forEach { plugin ->
            runCatching { plugin.settingsPanel(config) }.getOrNull()?.let { add(createVerticalStrut(Design.Spacing.LG)); add(it) }
        }

        add(createVerticalStrut(Design.Spacing.LG))
        add(Design.createSectionLabel("Placeholder key"))
        add(createVerticalStrut(Design.Spacing.SM))
        add(help("The same value gets the same placeholder while this key is unchanged, across sessions and restarts."))
        add(help("Save the recovery key in your password manager: in a new project, Restore key brings back the same placeholders."))
        add(keyLabel.apply { font = Design.Typography.bodyMedium })
        add(createVerticalStrut(Design.Spacing.SM))
        add(buttonRow(
            JButton("Show recovery key").apply { addActionListener { showRecoveryKey() } },
            JButton("Restore key…").apply { addActionListener { restoreKeyDialog() } }))
        add(createVerticalStrut(Design.Spacing.MD))
        add(help("Between engagements only: a new key gives every value a new placeholder."))
        add(createVerticalStrut(Design.Spacing.SM))
        add(buttonRow(JButton("Rotate key…").apply {
            foreground = Design.Colors.error
            addActionListener { rotateKey() }
        }))
        components.forEach { (it as? JComponent)?.alignmentX = LEFT_ALIGNMENT }
    }

    /** Burp's built-in MCP server, reached by Spotter so its tools are used with masking. */
    private fun createBurpMcpPanel(): JPanel = JPanel().apply {
        layout = BoxLayout(this, BoxLayout.Y_AXIS)
        isOpaque = false
        add(Design.createSectionLabel("Burp's built-in MCP server"))
        add(createVerticalStrut(Design.Spacing.SM))
        add(help("Burp 2026.12+ (Professional, logged in, AI features on). In Burp's Agents tool click Connect MCP agent, name it Spotter, and paste its token here."))
        add(help("The agent then uses Burp's own tools (Repeater tabs, Locator, Sequencer, Intruder, Scanner…) through Spotter, with masking and your approvals."))
        add(help("Do not also connect your agent to Burp's server directly: it would read everything in clear."))
        add(createVerticalStrut(Design.Spacing.SM))
        val url = JTextField(config.burpMcpUrl, 30)
        val token = JPasswordField(config.burpMcpToken, 30)
        val status = JLabel(if (config.burpMcpToken.isBlank()) "Not connected." else "Token saved.").apply { font = Design.Typography.bodyMedium }
        fun row(label: String, field: JComponent) = JPanel(BorderLayout(8, 0)).apply {
            isOpaque = false
            add(JLabel(label).apply { preferredSize = Dimension(70, preferredSize.height) }, BorderLayout.WEST)
            add(field, BorderLayout.CENTER)
            maximumSize = Dimension(Int.MAX_VALUE, preferredSize.height)
        }
        add(row("Address", url)); add(createVerticalStrut(Design.Spacing.SM)); add(row("Token", token))
        add(createVerticalStrut(Design.Spacing.SM))
        add(buttonRow(
            JButton("Save and test").apply {
                addActionListener {
                    config.burpMcpUrl = url.text; config.burpMcpToken = String(token.password)
                    status.text = "Testing…"
                    object : SwingWorker<String, Unit>() {
                        override fun doInBackground(): String = kotlinx.coroutines.runBlocking {
                            val tools = net.portswigger.mcp.tools.BurpMcpClient({ config.burpMcpUrl }, { config.burpMcpToken }).tools()
                            val offered = tools.count { it.name in net.portswigger.mcp.tools.BurpGateway.KINDS }
                            "Connected: ${tools.size} tools in Burp, $offered offered to the agent through Spotter."
                        }
                        override fun done() {
                            status.text = runCatching { get() }.getOrElse { e -> "Not connected: " + ((e as? java.util.concurrent.ExecutionException)?.cause?.message ?: e.message) }
                        }
                    }.execute()
                }
            },
            JButton("Forget token").apply { addActionListener { config.burpMcpToken = ""; token.text = ""; status.text = "Not connected." } }))
        add(createVerticalStrut(Design.Spacing.SM))
        add(status)
        components.forEach { (it as? JComponent)?.alignmentX = LEFT_ALIGNMENT }
    }

    /** Review tab: compare what the agent saw with the original, then the activity and evidence views. */
    private fun createReviewPanel(): JPanel = JPanel(BorderLayout()).apply {
        add(JPanel(java.awt.FlowLayout(java.awt.FlowLayout.LEFT, Design.Spacing.SM, Design.Spacing.SM)).apply {
            add(JButton("Compare last exchange (original / masked)").apply {
                addActionListener {
                    val (original, masked) = config.privacySession.localPreview()
                    val view = JSplitPane(JSplitPane.HORIZONTAL_SPLIT,
                        JScrollPane(JTextArea(original).apply { isEditable = false }),
                        JScrollPane(JTextArea(masked).apply { isEditable = false })).apply {
                        preferredSize = Dimension(1000, 550); resizeWeight = 0.5
                    }
                    JOptionPane.showMessageDialog(panel, view, "Original (left) and what the agent saw (right) — first 200,000 characters per message", JOptionPane.PLAIN_MESSAGE)
                }
            })
            add(JButton("New privacy session…").apply { addActionListener { newSession() } })
            add(help("Nothing here is sent to the agent."))
        }, BorderLayout.NORTH)
        add(workbench, BorderLayout.CENTER)
    }

    fun onEnabledToggled(listener: (Boolean) -> Unit) {
        toggleListener = listener
    }

    fun getConfig(): McpConfig {
        config.host = hostField.text
        portField.text.toIntOrNull()?.let { config.port = it }
        return config
    }

    fun updateServerState(state: ServerState) {
        serverRunning = state is ServerState.Running
        CoroutineScope(Dispatchers.Swing).launch {
            suppressToggleEvents = true

            val enableAdvancedOptions = state is ServerState.Stopped || state is ServerState.Failed
            if (::advancedOptionsPanel.isInitialized) {
                advancedOptionsPanel.setFieldsEnabled(enableAdvancedOptions)
            }

            when (state) {
                ServerState.Starting, ServerState.Stopping -> {
                    serverChip.set(StatusChip.Level.NEUTRAL, if (state is ServerState.Starting) "Server starting…" else "Server stopping…")
                    enabledToggle.isEnabled = false
                }

                ServerState.Running -> {
                    serverChip.set(StatusChip.Level.OK, "Server running", "Listening on http://${config.host}:${config.port}/mcp")
                    enabledToggle.isEnabled = true
                    enabledToggle.setState(true, animate = false)
                }

                ServerState.Stopped -> {
                    serverChip.set(StatusChip.Level.WARN, "Server stopped", "Turn it on in Server & permissions.")
                    enabledToggle.isEnabled = true
                    enabledToggle.setState(false, animate = false)
                }

                is ServerState.Failed -> {
                    serverChip.set(StatusChip.Level.BAD, "Server failed to start", state.exception.message)
                    enabledToggle.isEnabled = true
                    enabledToggle.setState(false, animate = false)

                    val friendlyMessage = when (state.exception) {
                        is UnresolvedAddressException -> "Unable to resolve address"
                        else -> state.exception.message ?: state.exception.javaClass.simpleName
                    }

                    Dialogs.showMessageDialog(
                        panel, "Failed to start Spotter MCP Server: $friendlyMessage", ERROR_MESSAGE
                    )
                }
            }

            suppressToggleEvents = false
        }
    }

    private fun buildUi() {
        val header = JPanel().apply {
            layout = BoxLayout(this, BoxLayout.Y_AXIS)
            border = BorderFactory.createEmptyBorder(14, 20, 10, 20)
            add(JLabel("Spotter · MCP server for Burp Suite").apply {
                font = Design.Typography.titleMedium
                alignmentX = LEFT_ALIGNMENT
                toolTipText = "Version ${net.portswigger.mcp.BuildInfo.version}"
            })
            add(createVerticalStrut(8))
            add(JPanel(java.awt.FlowLayout(java.awt.FlowLayout.LEFT, 8, 0)).apply {
                isOpaque = false
                alignmentX = LEFT_ALIGNMENT
                listOf(serverChip, clientChip, privacyChip, keyChip, approvalChip).forEach { add(it) }
                maximumSize = Dimension(Int.MAX_VALUE, preferredSize.height * 3)
            })
            add(createVerticalStrut(6))
            add(privacyDetailLabel.apply { alignmentX = LEFT_ALIGNMENT })
        }
        // One viewport per tab; track its width instead of splitting the window in half.
        fun section(vararg sections: JComponent): JScrollPane {
            val content = object : JPanel(GridBagLayout()), Scrollable {
                override fun getPreferredScrollableViewportSize() = preferredSize
                override fun getScrollableTracksViewportWidth() = true
                override fun getScrollableTracksViewportHeight() = false
                override fun getScrollableUnitIncrement(r: java.awt.Rectangle, orientation: Int, direction: Int) = 20
                override fun getScrollableBlockIncrement(r: java.awt.Rectangle, orientation: Int, direction: Int) = maxOf(20, r.height - 20)
            }.apply {
                border = BorderFactory.createEmptyBorder(12, 20, 20, 20)
                sections.forEachIndexed { row, component ->
                    add(component, GridBagConstraints().apply {
                        gridx = 0; gridy = row; weightx = 1.0
                        fill = GridBagConstraints.HORIZONTAL; anchor = GridBagConstraints.NORTHWEST
                        insets = Insets(0, 0, 16, 0)
                    })
                }
                add(JPanel().apply { isOpaque = false }, GridBagConstraints().apply {
                    gridx = 0; gridy = sections.size; weighty = 1.0
                })
            }
            return JScrollPane(content).apply {
                border = null
                horizontalScrollBarPolicy = JScrollPane.HORIZONTAL_SCROLLBAR_NEVER
                verticalScrollBar.unitIncrement = 20
            }
        }
        tabs.apply {
            addTab("Connect", section(installationPanel, advancedOptionsPanel, reinstallNotice))
            addTab("Privacy", section(createPrivacyPanel()))
            addTab("Review", createReviewPanel())
            addTab("Server & permissions", section(serverConfigurationPanel, createBurpMcpPanel(), approvedTargetCountLabel, autoApproveTargetsPanel))
            setToolTipTextAt(0, "Connect Claude Desktop, Claude Code, VS Code or Codex")
            setToolTipTextAt(1, "What is masked before data reaches the agent")
            setToolTipTextAt(2, "What the agent saw, activity and evidence")
            setToolTipTextAt(3, "Server on/off, approvals and auto-approved targets")
        }
        clientChip.onClick("Open Connect") { tabs.selectedIndex = 0 }
        privacyChip.onClick("Open Privacy") { tabs.selectedIndex = 1 }
        keyChip.onClick("Show the recovery key") { showRecoveryKey() }
        approvalChip.onClick("Open Server & permissions") { tabs.selectedIndex = 3 }
        serverChip.onClick("Open Server & permissions") { tabs.selectedIndex = 3 }
        panel.add(header, BorderLayout.NORTH)
        panel.add(tabs, BorderLayout.CENTER)
    }
}
