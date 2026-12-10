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
            assertTrue(labels(ui.component).any { it == "Privacy OFF: real data reaches the agent" })
            assertTrue(labels(ui.component).none { it.contains("<html>",ignoreCase=true) })
            assertTrue(labels(ui.component).any { it.startsWith("Privacy is off: tools return real target data") })
            assertTrue(labels(ui.component).any { it == "Auto-approved target entries: 0" })
            assertTrue(labels(ui.component).any { it == "Save the recovery key" })
            fun checkboxes(component: Component): List<javax.swing.JCheckBox> =
                (if(component is javax.swing.JCheckBox) listOf(component) else emptyList()) +
                    (if(component is Container) component.components.flatMap(::checkboxes) else emptyList())
            val mask = checkboxes(ui.component).first { it.text == "Mask sensitive values before they reach the agent" }
            SwingUtilities.invokeAndWait { mask.doClick() }
            assertTrue(config.privacyEnabled)
            assertTrue(labels(ui.component).any { it == "Privacy on" })
            var asked = 0
            ui.confirmAction = { _, message, _ -> asked++; assertTrue(message.contains("real target data")); false }
            SwingUtilities.invokeAndWait { mask.doClick() }
            assertTrue(config.privacyEnabled && mask.isSelected && asked == 1, "cancel keeps privacy on")
            ui.confirmAction = { _, _, _ -> true }
            SwingUtilities.invokeAndWait { mask.doClick() }
            assertFalse(config.privacyEnabled)
            config.addAutoApproveTarget("example.test")
            SwingUtilities.invokeAndWait {}
            assertTrue(labels(ui.component).any { it == "Auto-approved target entries: 1" })
            ui.updateServerState(ServerState.Running)
            SwingUtilities.invokeAndWait {}
            assertTrue(labels(ui.component).any { it == "Server running" })
        } finally { ui.cleanup() }
    }
}
