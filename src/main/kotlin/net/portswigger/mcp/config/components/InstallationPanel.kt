// Modified by the Burp MCP privacy fork, 2026 (GPL-3.0 section 5a); see NOTICE.
package net.portswigger.mcp.config.components

import net.portswigger.mcp.config.Design
import net.portswigger.mcp.config.Dialogs
import net.portswigger.mcp.config.McpConfig
import net.portswigger.mcp.providers.ClaudeDesktopInstaller
import net.portswigger.mcp.providers.ConnectionClient
import net.portswigger.mcp.providers.ConnectionCommand
import net.portswigger.mcp.providers.ConnectionCommands
import net.portswigger.mcp.providers.ConnectionTerminal
import net.portswigger.mcp.providers.ProxyJarManager
import java.awt.BorderLayout
import java.awt.Dimension
import java.awt.FlowLayout
import java.awt.Toolkit
import java.awt.datatransfer.StringSelection
import java.nio.file.Path
import javax.swing.*
import javax.swing.Box.createVerticalStrut

class InstallationPanel(
    private val config: McpConfig,
    private val proxyJarManager: ProxyJarManager,
    private val parentComponent: JComponent,
) : JPanel() {
    private val windows = System.getProperty("os.name").lowercase().startsWith("windows")
    private val terminal = JComboBox(if (windows)
        arrayOf(ConnectionTerminal.POWERSHELL, ConnectionTerminal.WSL)
    else arrayOf(ConnectionTerminal.POSIX))

    init {
        layout = BoxLayout(this, BoxLayout.Y_AXIS)
        updateColors()
        alignmentX = LEFT_ALIGNMENT
        add(Design.createSectionLabel("Connect your agent"))
        add(createVerticalStrut(Design.Spacing.SM))
        add(JPanel(FlowLayout(FlowLayout.LEFT, Design.Spacing.SM, Design.Spacing.SM)).apply {
            isOpaque = false
            alignmentX = LEFT_ALIGNMENT
            add(Design.createFilledButton("Install in Claude Desktop").apply {
                addActionListener { prepareDesktopConfig(this) }
            })
            add(JLabel("Adds burp-privacy to Claude Desktop on this computer (other servers kept, backup saved)."))
        })
        add(createVerticalStrut(Design.Spacing.MD))
        add(JPanel(FlowLayout(FlowLayout.LEFT)).apply {
            isOpaque = false
            alignmentX = LEFT_ALIGNMENT
            add(JLabel("Other clients — where will you paste the command?"))
            add(terminal)
        })
        add(JPanel(FlowLayout(FlowLayout.LEFT, Design.Spacing.SM, Design.Spacing.SM)).apply {
            isOpaque = false
            alignmentX = LEFT_ALIGNMENT
            ConnectionClient.entries.forEach { client ->
                add(Design.createOutlinedButton("Command for ${client.label}").apply {
                    addActionListener { prepareCommand(client, this) }
                })
            }
        })
        add(JTextArea("Copy the command and run it in that terminal; nothing is changed until you run it. Claude Code is the CLI, not the Claude Desktop app.").apply {
            isEditable = false
            lineWrap = true
            wrapStyleWord = true
            isOpaque = false
            alignmentX = LEFT_ALIGNMENT
            rows = 3
        })
    }

    override fun updateUI() {
        super.updateUI()
        updateColors()
    }

    private fun updateColors() {
        background = Design.Colors.surface
        border = BorderFactory.createCompoundBorder(
            BorderFactory.createLineBorder(Design.Colors.outlineVariant),
            BorderFactory.createEmptyBorder(Design.Spacing.MD, Design.Spacing.MD, Design.Spacing.MD, Design.Spacing.MD)
        )
    }

    private fun prepareCommand(client: ConnectionClient, button: JButton) {
        val selected = terminal.selectedItem as ConnectionTerminal
        // Snapshot the applied server configuration before background proxy extraction.
        val host = config.host
        val port = config.port
        button.isEnabled = false
        object : SwingWorker<ConnectionCommand, Unit>() {
            override fun doInBackground(): ConnectionCommand {
                val needsProxy = selected == ConnectionTerminal.WSL && client != ConnectionClient.VSCODE
                val java = if (needsProxy) Path.of(System.getProperty("java.home"), "bin", "java.exe").toString() else null
                val proxy = if (needsProxy) proxyJarManager.getProxyJar().toString() else null
                return ConnectionCommands.generate(client, selected, host, port, java, proxy)
            }

            override fun done() {
                button.isEnabled = true
                try {
                    showCommand(client, get())
                } catch (error: Exception) {
                    Dialogs.showMessageDialog(parentComponent,
                        "Could not prepare the connection command: ${error.cause?.message ?: error.message}", JOptionPane.ERROR_MESSAGE)
                }
            }
        }.execute()
    }

    private class DesktopSetup(val entry: kotlinx.serialization.json.JsonObject, val copy: ConnectionCommand, val files: List<Path>, val fallback: Path?)

    private fun prepareDesktopConfig(button: JButton) {
        val host = config.host
        val port = config.port
        button.isEnabled = false
        object : SwingWorker<DesktopSetup, Unit>() {
            override fun doInBackground(): DesktopSetup {
                val java = Path.of(System.getProperty("java.home"), "bin", if (windows) "java.exe" else "java").toString()
                val bridge = proxyJarManager.getProxyJar().toString()
                return DesktopSetup(ConnectionCommands.claudeDesktopEntry(host, port, java, bridge), ConnectionCommands.claudeDesktop(host, port, java, bridge),
                    installer.configFiles(), installer.defaultConfigFile())
            }

            override fun done() {
                button.isEnabled = true
                try {
                    installDesktop(get())
                } catch (error: Exception) {
                    Dialogs.showMessageDialog(parentComponent,
                        "Could not prepare the Claude Desktop configuration: ${error.cause?.message ?: error.message}", JOptionPane.ERROR_MESSAGE)
                }
            }
        }.execute()
    }

    private val installer = ClaudeDesktopInstaller()

    private fun installDesktop(setup: DesktopSetup) {
        val copyOnly = { showCommand("Claude Desktop configuration", setup.copy, "Copy configuration") }
        val target = when {
            setup.files.size > 1 -> JOptionPane.showInputDialog(parentComponent,
                "Several Claude Desktop configuration files exist on this computer.\nChoose the one Claude Desktop opens with Settings > Developer > Edit Config:",
                "Install in Claude Desktop", JOptionPane.QUESTION_MESSAGE, null, setup.files.toTypedArray(), setup.files.first()) as Path? ?: return
            setup.files.size == 1 -> setup.files.single()
            setup.fallback != null -> setup.fallback
            else -> {
                val choice = JOptionPane.showOptionDialog(parentComponent,
                    "Claude Desktop was not found for this user. Install it and open it once, then try again,\nor copy the configuration and paste it in Settings > Developer > Edit Config.",
                    "Install in Claude Desktop", JOptionPane.DEFAULT_OPTION, JOptionPane.INFORMATION_MESSAGE, null, arrayOf("Copy configuration", "Close"), "Close")
                if (choice == 0) copyOnly()
                return
            }
        }
        val choice = JOptionPane.showOptionDialog(parentComponent,
            "Add the burp-privacy server to Claude Desktop?\n\n$target\n\nOther servers and settings are kept, and a backup of the file is saved next to it.",
            "Install in Claude Desktop", JOptionPane.DEFAULT_OPTION, JOptionPane.QUESTION_MESSAGE, null,
            arrayOf("Install", "Copy configuration instead", "Cancel"), "Install")
        when (choice) {
            1 -> { copyOnly(); return }
            0 -> Unit
            else -> return
        }
        val result = try { installer.install(target, setup.entry) } catch (error: Exception) {
            Dialogs.showMessageDialog(parentComponent, "Claude Desktop was not changed: ${error.message}", JOptionPane.ERROR_MESSAGE); return
        }
        val legacy = if (result.legacyEntries.isEmpty()) "" else
            "\n\nThe file also has an older Burp entry (${result.legacyEntries.joinToString()}). It was left unchanged; remove it in Edit Config if you no longer use it."
        val message = if (!result.changed) "burp-privacy is already installed in Claude Desktop with these settings.$legacy"
            else "burp-privacy was added to Claude Desktop.${result.backup?.let { "\nBackup: ${it.fileName}" }.orEmpty()}\n\n" +
                "Keep Burp running, fully quit Claude Desktop (on Windows also from the tray icon) and reopen it.\n" +
                "This tab then shows the client and its last call; in a chat you can ask: run privacy_status from burp-privacy.$legacy"
        Dialogs.showMessageDialog(parentComponent, message, JOptionPane.INFORMATION_MESSAGE)
    }

    private fun showCommand(client: ConnectionClient, command: ConnectionCommand) =
        showCommand("Command for ${client.label}", command, "Copy command")

    private fun showCommand(title: String, command: ConnectionCommand, copyLabel: String) {
        val text = JTextArea(command.text, 5, 80).apply {
            isEditable = false
            lineWrap = true
            wrapStyleWord = false
            caretPosition = 0
        }
        val instructions = JTextArea(command.instructions, 6, 80).apply {
            isEditable = false
            lineWrap = true
            wrapStyleWord = true
            isOpaque = false
        }
        val panel = JPanel(BorderLayout(8, 8)).apply {
            add(JScrollPane(text).apply { preferredSize = Dimension(750, 130) }, BorderLayout.CENTER)
            add(instructions, BorderLayout.NORTH)
            add(JButton(copyLabel).apply {
                addActionListener {
                    try {
                        Toolkit.getDefaultToolkit().systemClipboard.setContents(StringSelection(command.text), null)
                        this.text = "Copied"
                    } catch (_: Exception) {
                        text.selectAll()
                        text.requestFocusInWindow()
                        this.text = "Select and copy manually"
                    }
                }
            }, BorderLayout.SOUTH)
        }
        JOptionPane.showMessageDialog(parentComponent, panel, title, JOptionPane.PLAIN_MESSAGE)
    }
}
