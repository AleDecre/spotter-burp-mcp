package net.portswigger.mcp.config

import burp.api.montoya.logging.Logging
import burp.api.montoya.persistence.PersistedObject
import io.mockk.every
import io.mockk.mockk
import net.portswigger.mcp.ServerState
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import java.awt.Component
import java.awt.Container
import javax.swing.JLabel
import javax.swing.SwingUtilities

class ConfigUiTest {
    @Test fun `shows honest privacy status and server state`() {
        val storage=mockk<PersistedObject>(relaxed=true)
        every { storage.getString(any()) } returns ""
        var targets=""
        every { storage.getString("_autoApproveTargets") } answers { targets }
        every { storage.setString("_autoApproveTargets",any()) } answers { targets=secondArg() }
        every { storage.getInteger(any()) } returns 0
        var privacy = false
        every { storage.getBoolean("_privacyEnabled") } answers { privacy }
        every { storage.setBoolean("_privacyEnabled", any()) } answers { privacy = secondArg() }
        val config=McpConfig(storage,mockk<Logging>(relaxed=true))
        val ui=ConfigUi(config,mockk(relaxed = true))
        fun labels(component: Component): List<String> =
            (if(component is JLabel) listOf(component.text ?: "") else emptyList()) +
                (if(component is Container) component.components.flatMap(::labels) else emptyList())
        try {
            assertTrue(labels(ui.component).any { it.contains("Selective HTTP privacy: OFF") })
            assertTrue(labels(ui.component).none { it.contains("<html>",ignoreCase=true) })
            assertTrue(labels(ui.component).any { it == "Unfiltered tools are available; target data may leave Burp." })
            assertTrue(labels(ui.component).any { it == "Auto-approved target entries: 0" })
            fun checkboxes(component: Component): List<javax.swing.JCheckBox> =
                (if(component is javax.swing.JCheckBox) listOf(component) else emptyList()) +
                    (if(component is Container) component.components.flatMap(::checkboxes) else emptyList())
            SwingUtilities.invokeAndWait { checkboxes(ui.component).first { it.text == "Selective HTTP privacy (local, reversible)" }.doClick() }
            assertTrue(config.privacyEnabled)
            assertTrue(labels(ui.component).any { it == "Selective HTTP privacy: ON" })
            config.addAutoApproveTarget("example.test")
            SwingUtilities.invokeAndWait {}
            assertTrue(labels(ui.component).any { it == "Auto-approved target entries: 1" })
            ui.updateServerState(ServerState.Running)
            SwingUtilities.invokeAndWait {}
            assertTrue(labels(ui.component).any { it == "Server status: running" })
        } finally { ui.cleanup() }
    }
}
