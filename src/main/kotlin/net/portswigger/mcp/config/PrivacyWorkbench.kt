package net.portswigger.mcp.config

import net.portswigger.mcp.privacy.HttpMasker
import java.awt.BorderLayout
import java.awt.Color
import java.awt.FlowLayout
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import javax.swing.*
import javax.swing.table.DefaultTableModel
import javax.swing.table.TableRowSorter
import javax.swing.text.DefaultHighlighter

/** Local views only. Neither trace nor mappings have MCP endpoints. */
class PrivacyWorkbench(private val config: McpConfig) : JPanel(BorderLayout()) {
    private fun model(vararg columns: String) = object : DefaultTableModel(columns, 0) {
        override fun isCellEditable(row: Int, column: Int) = false
    }
    private val activityModel = model("Time", "Connection", "Tool", "Action", "Outcome", "ms")
    private val mappingModel = model("Placeholder", "Category", "Origin", "Original (local only)")
    private val original = JTextArea().apply { isEditable = false; lineWrap = false }
    private val masked = JTextArea().apply { isEditable = false; lineWrap = false }
    private val showOriginal = JCheckBox("Reveal original locally")
    private val showMappings = JCheckBox("Reveal original values and origins locally")
    private val summary = JLabel("No MCP activity yet")
    private var mappings = emptyList<HttpMasker.LocalMapping>()
    private var preview = "" to ""
    private var generation = config.privacySession.viewGeneration()
    private fun note(text: String) = JTextArea(text, 2, 0).apply { isEditable = false; lineWrap = true; wrapStyleWord = true; isOpaque = false }
    private val tabs = JTabbedPane()
    private val timer = Timer(1000) { refreshActivity() }

    init {
        border = BorderFactory.createEmptyBorder(12, 12, 12, 12)
        val activityTable = JTable(activityModel).apply { autoCreateRowSorter = true; fillsViewportHeight = true }
        tabs.addTab("Activity trace", JPanel(BorderLayout(0, 8)).apply {
            add(JPanel(FlowLayout(FlowLayout.LEFT)).apply {
                add(summary)
                add(JButton("Clear trace").apply { addActionListener { config.activity.clear(); refreshActivity() } })
            }, BorderLayout.NORTH)
            add(JScrollPane(activityTable), BorderLayout.CENTER)
            add(note("Last 500 events. No arguments, HTTP bodies or exception messages. Connections use opaque IDs."), BorderLayout.SOUTH)
        })
        val mappingTable = JTable(mappingModel).apply { autoResizeMode = JTable.AUTO_RESIZE_OFF; fillsViewportHeight = true }
        val sorter = TableRowSorter(mappingModel)
        mappingTable.rowSorter = sorter
        for (i in 0..3) mappingTable.columnModel.getColumn(i).preferredWidth = if (i == 0) 520 else if (i == 1) 90 else 250
        mappingTable.componentPopupMenu = JPopupMenu().apply {
            add(JMenuItem("Allow this value (keep readable from now on)").apply {
                addActionListener {
                    val row = mappingTable.selectedRow.takeIf { it >= 0 } ?: return@addActionListener
                    val placeholder = mappingModel.getValueAt(mappingTable.convertRowIndexToModel(row), 0) as String
                    val mapping = mappings.firstOrNull { it.placeholder == placeholder } ?: return@addActionListener
                    allowValue(mapping)
                }
            })
        }
        mappingTable.addMouseListener(object : java.awt.event.MouseAdapter() {
            // Right-click selects the row under the pointer before the popup opens.
            override fun mousePressed(e: java.awt.event.MouseEvent) {
                if (!SwingUtilities.isRightMouseButton(e)) return
                val row = mappingTable.rowAtPoint(e.point)
                if (row >= 0) mappingTable.setRowSelectionInterval(row, row)
            }
        })
        val search = JTextField(16)
        tabs.addTab("Privacy mapping", JPanel(BorderLayout(0, 8)).apply {
            val controls = JPanel(FlowLayout(FlowLayout.LEFT)).apply {
                add(JButton("Refresh mapping").apply {
                    addActionListener {
                        isEnabled = false
                        val requestedGeneration = config.privacySession.viewGeneration()
                        object : SwingWorker<List<HttpMasker.LocalMapping>, Unit>() {
                            override fun doInBackground() = config.privacySession.localMappings()
                            override fun done() { try { val result = get(); if (requestedGeneration == config.privacySession.viewGeneration()) { mappings = result; renderMappings() } } finally { isEnabled = true } }
                        }.execute()
                    }
                })
                add(showMappings.apply { addActionListener { renderMappings() } })
            }
            add(JPanel(BorderLayout(8, 8)).apply {
                add(controls, BorderLayout.NORTH)
                add(JPanel(BorderLayout(8, 0)).apply {
                    add(JLabel("Search:"), BorderLayout.WEST)
                    add(search, BorderLayout.CENTER)
                }, BorderLayout.SOUTH)
            }, BorderLayout.NORTH)
            add(JScrollPane(mappingTable), BorderLayout.CENTER)
            add(note("Stored in this Burp project; restart preserves placeholders. Reset invalidates them. No mapping export over MCP."), BorderLayout.SOUTH)
        })
        search.document.addDocumentListener(object : javax.swing.event.DocumentListener {
            private fun filter() { sorter.rowFilter = if (search.text.isBlank()) null else RowFilter.regexFilter("(?i)" + java.util.regex.Pattern.quote(search.text)) }
            override fun insertUpdate(e: javax.swing.event.DocumentEvent?) = filter()
            override fun removeUpdate(e: javax.swing.event.DocumentEvent?) = filter()
            override fun changedUpdate(e: javax.swing.event.DocumentEvent?) = filter()
        })
        val split = JSplitPane(JSplitPane.HORIZONTAL_SPLIT, JScrollPane(original), JScrollPane(masked)).apply { resizeWeight = 0.5 }
        tabs.addTab("Review exchange", JPanel(BorderLayout(0, 8)).apply {
            add(JPanel(FlowLayout(FlowLayout.LEFT)).apply {
                add(JButton("Load last prepared exchange").apply {
                    addActionListener {
                        isEnabled = false
                        val requestedGeneration = config.privacySession.viewGeneration()
                        object : SwingWorker<Pair<String, String>, Unit>() {
                            override fun doInBackground() = config.privacySession.localPreview()
                            override fun done() { try { val result = get(); if (requestedGeneration == config.privacySession.viewGeneration()) { preview = result; renderPreview() } } finally { isEnabled = true } }
                        }.execute()
                    }
                })
                add(showOriginal.apply { addActionListener { renderPreview() } })
            }, BorderLayout.NORTH)
            add(split, BorderLayout.CENTER)
            add(note("Original / masked preview: first 200,000 characters per message. Yellow = placeholder. To hand an exchange to the agent, right-click it in Burp: Copy MCP reference."), BorderLayout.SOUTH)
        })
        add(tabs, BorderLayout.CENTER)
        timer.start()
    }
    /** Adds an exact-value allowlist rule. No reset: the existing placeholder keeps restoring. */
    internal fun allowValue(mapping: HttpMasker.LocalMapping, confirm: (String) -> Boolean = { message ->
        JOptionPane.showConfirmDialog(this, message, "Allow value", JOptionPane.OK_CANCEL_OPTION, JOptionPane.QUESTION_MESSAGE) == JOptionPane.OK_OPTION
    }): Boolean {
        val rule = net.portswigger.mcp.privacy.PrivacyAllowlist.ruleForValue(mapping.original)
        if (rule == null) {
            JOptionPane.showMessageDialog(this, "This value cannot be written as a single allowlist line (multi-line, padded or too long).", "Allow value", JOptionPane.WARNING_MESSAGE)
            return false
        }
        val shown = if (showMappings.isSelected) rule else "the original of ${mapping.placeholder} (${mapping.category})"
        if (!confirm("Keep $shown readable in new MCP reads?\nThe existing placeholder stays valid. Edit or remove the rule in the HTTP privacy tab.")) return false
        return try { config.addAllowlistRule(rule); true } catch (e: Exception) {
            JOptionPane.showMessageDialog(this, "The allowlist could not be updated: fix it in the HTTP privacy tab.", "Allow value", JOptionPane.ERROR_MESSAGE); false
        }
    }
    private fun renderMappings() {
        mappingModel.rowCount = 0
        val origins = mappings.map { it.origin }.distinct().withIndex().associate { it.value to it.index + 1 }
        mappings.forEach { row -> mappingModel.addRow(arrayOf(row.placeholder, row.category,
            if (showMappings.isSelected) row.origin else "Origin ${origins[row.origin]}",
            if (showMappings.isSelected) row.original else "Hidden")) }
    }
    private fun renderPreview() {
        original.text = if (showOriginal.isSelected) preview.first else "Original hidden. Reveal locally to compare."
        masked.text = preview.second
        original.caretPosition = 0; masked.caretPosition = 0
        masked.highlighter.removeAllHighlights()
        Regex(HttpMasker.TOKEN_PATTERN).findAll(preview.second).forEach {
            masked.highlighter.addHighlight(it.range.first, it.range.last + 1, DefaultHighlighter.DefaultHighlightPainter(Color(255, 230, 120)))
        }
    }
    private fun refreshActivity() {
        if (generation != config.privacySession.viewGeneration()) {
            generation = config.privacySession.viewGeneration()
            mappings = emptyList(); preview = "" to ""
            showMappings.isSelected = false; showOriginal.isSelected = false
            renderMappings(); renderPreview()
        }
        val events = config.activity.snapshot()
        val last = events.lastOrNull()
        val clock = DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneId.systemDefault())
        summary.text = "Captured tool exchanges: ${config.privateTraffic.list("captured").size}; last event: ${last?.let { clock.format(Instant.ofEpochMilli(it.time)) } ?: "none"}"
        if (tabs.selectedIndex != 0) return
        activityModel.rowCount = 0
        events.asReversed().forEach { activityModel.addRow(arrayOf(clock.format(Instant.ofEpochMilli(it.time)), it.connection, it.tool, it.action, it.status, it.durationMs)) }
    }
    fun cleanup() { timer.stop(); mappings = emptyList(); preview = "" to ""; original.text = ""; masked.text = ""; mappingModel.rowCount = 0; activityModel.rowCount = 0 }
}
