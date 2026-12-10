package net.portswigger.mcp.privacy

import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import java.util.concurrent.ExecutionException

class PrivateCopyErrorsTest {
    @Test fun `worker failure preserves safe cause category without exposing exception text`() {
        val compressed = ExecutionException(PrivacyException("Compressed or transfer-encoded messages are not supported by selective privacy mode"))
        assertEquals("UNSUPPORTED_ENCODING", PrivateCopyErrors.describe(compressed, false).code)
        assertEquals("HTTP_FORMAT", PrivateCopyErrors.describe(ExecutionException(PrivacyException("HTTP message has no header/body separator")), false).code)
        assertEquals("SESSION_CHANGED", PrivateCopyErrors.describe(PrivacyException("Privacy session changed while copying"), false).code)
        for (error in listOf(IllegalStateException("private-canary"), PrivacyException("private-canary")))
            assertFalse(PrivateCopyErrors.describe(ExecutionException(error), false).toString().contains("private-canary"))
    }
    @Test fun `clipboard errors are distinguished from masking errors`() {
        assertEquals("CLIPBOARD_BUSY", PrivateCopyErrors.describe(IllegalStateException("private-canary"), true).code)
        assertEquals("CLIPBOARD_DENIED", PrivateCopyErrors.describe(SecurityException("private-canary"), true).code)
        assertEquals("INTERNAL_ERROR", PrivateCopyErrors.describe(IllegalStateException("private-canary"), false).code)
    }
}
