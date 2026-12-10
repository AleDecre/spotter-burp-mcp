package net.portswigger.mcp.privacy

import java.awt.HeadlessException
import java.util.concurrent.ExecutionException

/** Fixed diagnostic vocabulary. Never display upstream exception text or HTTP content. */
object PrivateCopyErrors {
    data class Failure(val code: String, val message: String)
    fun describe(error: Throwable, clipboardPhase: Boolean): Failure {
        var root = error
        repeat(8) { if (root is ExecutionException && root.cause != null) root = root.cause!! }
        if (clipboardPhase) return when (root) {
            is IllegalStateException -> Failure("CLIPBOARD_BUSY", "The system clipboard is busy. Wait briefly and retry the masked copy.")
            is SecurityException -> Failure("CLIPBOARD_DENIED", "Burp cannot access the system clipboard. Check the desktop/session clipboard permissions.")
            is HeadlessException -> Failure("CLIPBOARD_UNAVAILABLE", "No desktop clipboard is available to this Burp process.")
            else -> Failure("CLIPBOARD_ERROR", "The masked text was prepared, but writing to the system clipboard failed.")
        }
        if (root is PrivacyException) return when (root.message) {
            "Enable selective HTTP privacy before copying a masked exchange", "Enable selective HTTP privacy before copying a masked target" -> Failure("PRIVACY_DISABLED", "Enable selective HTTP privacy in the Spotter tab in Burp before copying.")
            "Privacy project store is closed" -> Failure("PROJECT_CLOSED", "The project/extension closed while copying. Reopen the project and retry with the restored session.")
            "Privacy session changed while copying", "Privacy session changed; list privacy history again" -> Failure("SESSION_CHANGED", "The privacy session changed during the copy. Retry using the current session.")
            "Privacy state could not be saved in the Burp project" -> Failure("PROJECT_SAVE_FAILED", "Masked text was prepared, but its mapping/reference could not be saved to the Burp project. Retry before sharing or closing the project.")
            "Saved privacy state could not be restored; inspect Burp locally before resetting" -> Failure("PROJECT_RESTORE_FAILED", "Saved privacy state could not be restored. It was retained without overwriting; inspect the local project status before an explicit reset.")
            "Privacy allowlist is invalid; fix it in the HTTP privacy tab" -> Failure("ALLOWLIST_INVALID", "The saved privacy allowlist is invalid. Fix it in the HTTP privacy tab and retry.")
            "No response available" ->Failure("NO_RESPONSE", "This exchange has no response.")
            "Selection cannot be copied masked" -> Failure("SELECTION", "This selection cannot be copied masked (omitted, binary or re-encoded body). Use Copy MCP reference: the agent reads the message through MCP.")
            "Compressed or transfer-encoded messages are not supported by selective privacy mode" -> Failure("UNSUPPORTED_ENCODING", "The request body uses unsupported compression or transfer encoding. Unsupported response bodies are represented by filtered headers with an explicit omission.")
            "This content type is not supported by selective privacy mode" -> Failure("UNSUPPORTED_CONTENT_TYPE", "The request has an unsupported content type. Text request bodies are supported; unsupported response bodies retain filtered headers with an explicit omission.")
            "Binary or undecodable message blocked by selective privacy mode" -> Failure("BINARY_OR_UNDECODABLE", "The exchange contains binary or undecodable text and cannot be shared safely.")
            "HTTP message has no header/body separator" -> Failure("HTTP_FORMAT", "The HTTP representation has no header/body separator. The copy was blocked rather than sharing incomplete data.")
            "Unsupported HTTP origin" -> Failure("HTTP_ORIGIN", "The selected request has no supported HTTP service/origin. Check its host and service in Burp.")
            "Reserved placeholder in target message" -> Failure("RESERVED_PLACEHOLDER", "The source already contains reserved privacy placeholders. Copy the original Burp exchange, not previously masked text.")
            "HTTP message exceeds the privacy memory limit", "Sanitized exchange exceeds the privacy memory limit", "Sanitized message exceeds the privacy memory limit", "Exchange exceeds the sharing memory limit", "Privacy map resource limit reached; start a new privacy session locally", "History reference limit reached; reset the privacy session locally" -> Failure("RESOURCE_LIMIT", "The privacy session reached a message, mapping or reference limit. Inspect the local session before retrying; resetting invalidates existing references.")
            else -> Failure("PRIVACY_ERROR", "Privacy validation blocked the copy. No original text was used as a fallback.")
        }
        return Failure("INTERNAL_ERROR", "An internal error occurred before masked-copy preparation completed. No original text was used as a fallback.")
    }
}
