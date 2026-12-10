package net.portswigger.mcp.privacy

import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class PlaceholderVaultTest {
    @Test fun `stable placeholders round trip overlapping values`() {
        val vault = PlaceholderVault()
        val a = vault.register("customer.example")
        val b = vault.register("api.customer.example")
        assertEquals(a, vault.register("customer.example"))
        assertNotEquals(a,b)
        val input = "https://api.customer.example/ customer.example"
        val masked = vault.mask(input)
        assertFalse(masked.contains("customer.example"))
        assertEquals(input,vault.restore(masked))
    }
    @Test fun `unknown placeholders and collisions fail closed`() {
        val vault = PlaceholderVault()
        assertThrows(IllegalArgumentException::class.java) { vault.register("abc") }
        assertThrows(IllegalArgumentException::class.java) { vault.mask("__PENTEST_PLACEHOLDER_collision") }
        assertThrows(IllegalArgumentException::class.java) { vault.restore("__PENTEST_PLACEHOLDER_unknown__") }
    }
}
