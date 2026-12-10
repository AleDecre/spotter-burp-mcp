package net.portswigger.mcp.config.components

import net.portswigger.mcp.config.Design
import net.portswigger.mcp.config.Dialogs
import net.portswigger.mcp.config.McpConfig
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
        add(JPanel(FlowLayout(FlowLayout.LEFT)).apply {
            isOpaque = false
            alignmentX = LEFT_ALIGNMENT
            add(JLabel("Where will you paste the command?"))
            add(terminal)
        })
        add(JPanel(FlowLayout(FlowLayout.LEFT, Design.Spacing.SM, Design.Spacing.SM)).apply {
            isOpaque = false
            alignmentX = LEFT_ALIGNMENT
            ConnectionClient.entries.forEach { client ->
                add(Design.createFilledButton("Command for ${client.label}").apply {
                    addActionListener { prepareCommand(client, this) }
                })
            }
        })
        add(JPanel(FlowLayout(FlowLayout.LEFT, Design.Spacing.SM, Design.Spacing.SM)).apply {
            isOpaque = false
            alignmentX = LEFT_ALIGNMENT
            add(Design.createFilledButton("Config for Claude Desktop").apply {
                addActionListener { prepareDesktopConfig(this) }
            })
            add(JLabel("Claude Desktop on this computer: paste into Settings > Developer > Edit Config."))
        })
        add(JTextArea("Choose the terminal, copy the command, then paste it there. No client settings are changed until you run it. Claude Code is the CLI; for the Claude Desktop app use Config for Claude Desktop.").apply {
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

    private fun prepareDesktopConfig(button: JButton) {
        val host = config.host
        val port = config.port
        button.isEnabled = false
        object : SwingWorker<ConnectionCommand, Unit>() {
            override fun doInBackground(): ConnectionCommand {
                val java = Path.of(System.getProperty("java.home"), "bin", if (windows) "java.exe" else "java").toString()
                return ConnectionCommands.claudeDesktop(host, port, java, proxyJarManager.getProxyJar().toString())
            }

            override fun done() {
                button.isEnabled = true
                try {
                    showCommand("Config for Claude Desktop", get(), "Copy configuration")
                } catch (error: Exception) {
                    Dialogs.showMessageDialog(parentComponent,
                        "Could not prepare the Claude Desktop configuration: ${error.cause?.message ?: error.message}", JOptionPane.ERROR_MESSAGE)
                }
            }
        }.execute()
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
