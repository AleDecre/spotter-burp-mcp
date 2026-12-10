package net.portswigger.mcp.privacy

import kotlinx.serialization.Serializable

/** Metadata only: never retain arguments, HTTP content, originals or exception messages. */
class LocalActivity {
    @Serializable data class Event(val id: Long, val time: Long, val connection: String, val tool: String, val action: String, val status: String, val durationMs: Long)
    @Serializable data class State(val sequence: Long, val events: List<Event>)
    var onChange: () -> Unit = {}
    @Synchronized fun persistentState() = State(sequence, events.values.toList())
    private val events = LinkedHashMap<Long, Event>()
    private var sequence = 0L
    @Synchronized fun begin(tool: String, connection: String = "local"): Long {
        val id = ++sequence
        val action = when (tool) {
            "privacy_send_http_request" -> "HTTP replay"
            "privacy_start_audit" -> "Scanner audit"
            "privacy_send_to_tool" -> "Local staging"
            "local_http_authorization" -> "HTTP authorization"
            "local_copy_masked" -> "Local masked copy"
            "local_copy_masked_target" -> "Local masked target copy"
            else -> "Read / control"
        }
        events[id] = Event(id, System.currentTimeMillis(), connection, tool, action, "RUNNING", 0)
        while (events.size > 500) events.remove(events.keys.first())
        onChange(); return id
    }
    @Synchronized fun finish(id: Long, status: String) {
        val event = events[id] ?: return
        events[id] = event.copy(status = status, durationMs = maxOf(0, System.currentTimeMillis() - event.time))
        onChange()
    }
    @Synchronized fun snapshot(): List<Event> = events.values.toList()
    @Synchronized fun clear() { events.clear(); onChange() }
    companion object {
        fun fromState(state: State): LocalActivity {
            require(state.sequence >= 0 && state.sequence < Long.MAX_VALUE && state.events.size <= 500)
            val result = LocalActivity(); result.sequence = state.sequence
            state.events.forEach {
                require(it.id > 0 && it.id <= state.sequence && it.tool.length <= 100 && it.status.length <= 100 && it.connection.length <= 100 && it.action.length <= 100)
                require(result.events.put(it.id, if (it.status == "RUNNING") it.copy(status = "INTERRUPTED") else it) == null)
            }
            return result
        }
    }
}
