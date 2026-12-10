package net.portswigger.mcp.config.components

import net.portswigger.mcp.config.Design
import java.awt.Color
import java.awt.Cursor
import java.awt.FlowLayout
import java.awt.event.KeyEvent
import java.awt.event.MouseAdapter
import java.awt.event.MouseEvent
import javax.swing.*

/** A compact status indicator for the header: coloured dot plus text (colour is never the only signal). */
class StatusChip : JPanel(FlowLayout(FlowLayout.LEFT, 6, 3)) {
    enum class Level { OK, WARN, BAD, NEUTRAL }

    private val dot = JLabel("●")
    val label = JLabel()
    private var action: (() -> Unit)? = null
    var level: Level = Level.NEUTRAL; private set

    init {
        isOpaque = false
        isFocusable = false
        label.font = Design.Typography.bodyMedium
        add(dot); add(label)
        updateBorder()
        val click = object : MouseAdapter() { override fun mouseClicked(e: MouseEvent) { action?.invoke() } }
        addMouseListener(click); label.addMouseListener(click); dot.addMouseListener(click)
        getInputMap(WHEN_FOCUSED).put(KeyStroke.getKeyStroke(KeyEvent.VK_SPACE, 0), "activate")
        getInputMap(WHEN_FOCUSED).put(KeyStroke.getKeyStroke(KeyEvent.VK_ENTER, 0), "activate")
        actionMap.put("activate", object : AbstractAction() { override fun actionPerformed(e: java.awt.event.ActionEvent?) { action?.invoke() } })
    }

    fun set(level: Level, text: String, tooltip: String? = null) {
        this.level = level
        dot.foreground = color(level)
        label.text = text
        toolTipText = tooltip; label.toolTipText = tooltip
    }

    /** Makes the chip a shortcut (for example to the tab where the state is changed). */
    fun onClick(tooltipSuffix: String, action: () -> Unit) {
        this.action = action
        isFocusable = true
        cursor = Cursor.getPredefinedCursor(Cursor.HAND_CURSOR)
        getAccessibleContext().accessibleDescription = tooltipSuffix
    }

    override fun updateUI() { super.updateUI(); runCatching { updateBorder() } }

    private fun updateBorder() {
        border = BorderFactory.createCompoundBorder(
            BorderFactory.createLineBorder(Design.Colors.outlineVariant, 1, true),
            BorderFactory.createEmptyBorder(0, 4, 0, 6))
    }

    companion object {
        fun color(level: Level): Color = when (level) {
            Level.OK -> UIManager.getColor("Burp.successColor") ?: Color(0x2E7D32)
            Level.WARN -> Design.Colors.warning
            Level.BAD -> Design.Colors.error
            Level.NEUTRAL -> Design.Colors.onSurfaceVariant
        }
    }
}
