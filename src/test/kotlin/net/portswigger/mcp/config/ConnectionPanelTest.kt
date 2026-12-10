package net.portswigger.mcp.config

import io.mockk.mockk
import net.portswigger.mcp.config.components.InstallationPanel
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import java.awt.Component
import java.awt.Container
import javax.swing.JButton
import javax.swing.JPanel
import javax.swing.SwingUtilities

class ConnectionPanelTest {
    @Test fun `connection panel exposes the three client commands and the Claude Desktop config`() {
        SwingUtilities.invokeAndWait {
            val panel = InstallationPanel(mockk(relaxed = true), mockk(relaxed = true), JPanel())
            fun buttons(component: Component): List<String> =
                (if (component is JButton && !component.text.isNullOrBlank()) listOf(component.text) else emptyList()) +
                    (if (component is Container) component.components.flatMap(::buttons) else emptyList())
            assertEquals(listOf("Command for Claude Code", "Command for VS Code", "Command for Codex", "Install in Claude Desktop"), buttons(panel))
        }
    }
}
