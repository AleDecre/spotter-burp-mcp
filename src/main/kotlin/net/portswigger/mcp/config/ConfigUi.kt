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
    private val serverStatusLabel = JLabel("Server status: waiting").apply {
        font = Design.Typography.bodyLarge
        foreground = Design.Colors.onSurface
        alignmentX = CENTER_ALIGNMENT
    }
    private val approvedTargetCountLabel = JLabel().apply {
        font = Design.Typography.bodyLarge
        foreground = Design.Colors.onSurfaceVariant
        alignmentX = CENTER_ALIGNMENT
    }
    private val privacyStatusLabel = JLabel().apply { alignmentX = CENTER_ALIGNMENT }
    private val clientStatusLabel = JLabel().apply {
        font = Design.Typography.bodyLarge
        foreground = Design.Colors.onSurface
    }
    @Volatile private var serverRunning = false
    private val projectStateLabel = JLabel()
    private val privacyDetailLabel = JLabel().apply { alignmentX = CENTER_ALIGNMENT }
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
        projectStateLabel.text = config.privacyPersistenceStatus()
        clientStatusLabel.text = net.portswigger.mcp.ClientActivity.describe(serverRunning)
        privacyStatusLabel.text = "Selective HTTP privacy: ${if (config.privacyEnabled) "ON" else "OFF"}"
        privacyDetailLabel.text = if (config.privacyEnabled) "${config.privacySession.aliasCount()} aliases locally (${config.privacySession.evictedCount()} least-recently-used evicted); unfiltered tools blocked."
            else "Unfiltered tools are available; target data may leave Burp."
    }

    private fun keyText() = "Key ID: ${config.privacySession.keyId()} (appears in every placeholder)"

    private fun showRecoveryKey() {
        val code = config.privacySession.key().recoveryCode()
        val field = JTextField(code, 60).apply { isEditable = false; selectAll() }
        JOptionPane.showMessageDialog(panel, arrayOf<Any>(
            "Save this recovery key in your password manager, labelled with the engagement.",
            "With it, a new Burp project (on any machine) reproduces the same placeholders.",
            "Keep it as confidential as the engagement data: with the key, masked values can be checked against guesses.",
            field), "Placeholder recovery key", JOptionPane.INFORMATION_MESSAGE)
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

    private fun applyTerms(text: String) {
        val values = text.lines().map(String::trim).filter(String::isNotEmpty).distinct()
        if (values.size > 200 || values.any { it.length !in 3..200 }) {
            Dialogs.showMessageDialog(panel, "Use up to 200 terms, each 3–200 characters.", ERROR_MESSAGE)
        } else {
            config.privacyTerms = values.joinToString("\n"); config.resetPrivacyState(); refreshPrivacyStatus()
        }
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

    private fun createPrivacyPanel(): JPanel = JPanel().apply {
        layout = BoxLayout(this, BoxLayout.Y_AXIS)
        border = BorderFactory.createEmptyBorder(Design.Spacing.MD, Design.Spacing.MD, Design.Spacing.MD, Design.Spacing.MD)
        add(Design.createSectionLabel("HTTP Privacy — local selective masking"))
        add(JCheckBox("Selective HTTP privacy (local, reversible)", config.privacyEnabled).apply {
            addActionListener { config.privacyEnabled = isSelected; refreshPrivacyStatus() }
        })
        add(JLabel("Masks detected values and restores known placeholders before sending."))
        add(JLabel("Heuristic detection: review text; unknown sensitive data can remain."))
        add(JLabel("Text request bodies supported; unsupported response bodies explicitly omitted. No browser filtering."))
        add(createVerticalStrut(Design.Spacing.SM))
        add(JLabel("Additional sensitive terms — one per line (client names, internal names):"))
        val terms = JTextArea(config.privacyTerms, 4, 35)
        terms.lineWrap = true
        terms.wrapStyleWord = true
        add(JScrollPane(terms).apply {
            preferredSize = Dimension(400, 120)
            maximumSize = Dimension(Int.MAX_VALUE, 160)
        })
        val actions = JPanel(GridLayout(0, 1, 0, 8)).apply { isOpaque = false }
        add(createVerticalStrut(8))
        add(JPanel(GridLayout(0, 1)).apply {
            isOpaque = false
            add(JButton("Apply sensitive terms (new session)").apply {
                addActionListener { applyTerms(terms.text) }
            })
            maximumSize = Dimension(Int.MAX_VALUE, preferredSize.height)
        })
        add(createVerticalStrut(Design.Spacing.MD))
        add(JLabel("Allowlist — kept readable, one rule per line. Applies to new reads; existing placeholders stay valid."))
        add(JLabel("key:orderId = field in clear everywhere · re:^[A-Z0-9]{6}$ = whole-value regex · ABC123 = exact value."))
        add(JLabel("Sensitive terms always win. E-mails, tokens, hosts... inside an allowed field are still masked."))
        add(JScrollPane(allowlistArea).apply {
            preferredSize = Dimension(400, 120)
            maximumSize = Dimension(Int.MAX_VALUE, 160)
        })
        add(createVerticalStrut(8))
        add(JPanel(GridLayout(0, 1)).apply {
            isOpaque = false
            add(JButton("Apply allowlist (no reset)").apply {
                addActionListener { applyAllowlist(allowlistArea.text) }
            })
            maximumSize = Dimension(Int.MAX_VALUE, preferredSize.height)
        })
        net.portswigger.mcp.tools.PrivacyPlugins.all.forEach { plugin ->
            runCatching { plugin.settingsPanel(config) }.getOrNull()?.let { add(createVerticalStrut(Design.Spacing.MD)); add(it) }
        }
        add(createVerticalStrut(Design.Spacing.MD))
        add(JLabel("Placeholder key — same value, same placeholder, across sessions and restarts while the key is unchanged."))
        add(JLabel("If this project is lost, restore the key in a new project: values get back the placeholders the agent already knows."))
        add(keyLabel)
        add(createVerticalStrut(8))
        add(JPanel(GridLayout(1, 0, 8, 0)).apply {
            isOpaque = false
            add(JButton("Show recovery key").apply { addActionListener { showRecoveryKey() } })
            add(JButton("Restore key…").apply { addActionListener { restoreKeyDialog() } })
            add(JButton("Rotate key (new placeholders)").apply { addActionListener { rotateKey() } })
            maximumSize = Dimension(Int.MAX_VALUE, preferredSize.height)
        })
        actions.add(JButton("Review last exchange locally").apply {
            addActionListener {
                val (original, masked) = config.privacySession.localPreview()
                val view = JSplitPane(JSplitPane.HORIZONTAL_SPLIT,
                    JScrollPane(JTextArea(original).apply { isEditable = false }),
                    JScrollPane(JTextArea(masked).apply { isEditable = false })).apply {
                    preferredSize = Dimension(1000, 550); resizeWeight = 0.5
                }
                JOptionPane.showMessageDialog(panel, view, "Original / masked — local preview (first 200,000 characters per message)", JOptionPane.PLAIN_MESSAGE)
            }
        })
        actions.add(JButton("New privacy session (references expire, placeholders stay)").apply {
            addActionListener { config.resetPrivacyState(); refreshPrivacyStatus() }
        })
        add(createVerticalStrut(12))
        add(actions.apply { maximumSize = Dimension(Int.MAX_VALUE, preferredSize.height) })
        components.forEach { (it as? JComponent)?.alignmentX = LEFT_ALIGNMENT }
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
                    serverStatusLabel.text = if (state is ServerState.Starting) "Server status: starting" else "Server status: stopping"
                    enabledToggle.isEnabled = false
                }

                ServerState.Running -> {
                    serverStatusLabel.text = "Server status: running"
                    enabledToggle.isEnabled = true
                    enabledToggle.setState(true, animate = false)
                }

                ServerState.Stopped -> {
                    serverStatusLabel.text = "Server status: stopped"
                    enabledToggle.isEnabled = true
                    enabledToggle.setState(false, animate = false)
                }

                is ServerState.Failed -> {
                    serverStatusLabel.text = "Server status: failed"
                    enabledToggle.isEnabled = true
                    enabledToggle.setState(false, animate = false)

                    val friendlyMessage = when (state.exception) {
                        is UnresolvedAddressException -> "Unable to resolve address"
                        else -> state.exception.message ?: state.exception.javaClass.simpleName
                    }

                    Dialogs.showMessageDialog(
                        panel, "Failed to start Burp MCP Server: $friendlyMessage", ERROR_MESSAGE
                    )
                }
            }

            suppressToggleEvents = false
        }
    }

    private fun buildUi() {
        val header = JPanel().apply {
            layout = BoxLayout(this, BoxLayout.Y_AXIS)
            border = BorderFactory.createEmptyBorder(16, 20, 12, 20)
            add(JLabel("Burp MCP Server 1.5.0-privacy.24").apply {
                font = Design.Typography.headlineMedium
                alignmentX = LEFT_ALIGNMENT
            })
            add(createVerticalStrut(8))
            for (label in listOf(serverStatusLabel, clientStatusLabel, privacyStatusLabel, privacyDetailLabel, projectStateLabel, approvedTargetCountLabel)) {
                label.alignmentX = LEFT_ALIGNMENT
                add(label)
            }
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
        val tabs = JTabbedPane().apply {
            addTab("HTTP privacy", section(createPrivacyPanel()))
            addTab("Activity & evidence", workbench)
            addTab("Server & permissions", section(serverConfigurationPanel, autoApproveTargetsPanel))
            addTab("Connection & installation", section(advancedOptionsPanel, reinstallNotice, installationPanel))
        }
        panel.add(header, BorderLayout.NORTH)
        panel.add(tabs, BorderLayout.CENTER)
    }
}
