package org.elysiumx2.browser

import org.elysiumx2.browser.vault.Md6
import org.elysiumx2.browser.vault.PasswordVault
import org.elysiumx2.browser.vault.VaultDerive
import org.elysiumx2.browser.vault.VaultEntry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class PasswordVaultTest {
    @Test
    fun md6KnownAnswersAndUrlIsolationMatchCoreVectors() {
        assertEquals("032f75b3ca02a393196a818328bd32e8", Md6.hash128Hex(ByteArray(0)))
        assertEquals("8db50d79cf42fe7d1807ebaa15329c61", Md6.hash128Hex("abc".toByteArray()))
        assertEquals("7b428f5ec47e0174faf31dc7c89590c6", Md6.hash128Hex("The quick brown fox jumps over the lazy dog".toByteArray()))
        val thousand = ByteArray(1000) { 'a'.code.toByte() }
        assertEquals("8f67b4e518ef8abfb1b72e5991cd1b30", Md6.hash128Hex(thousand))
        val sequential = ByteArray(8192) { it.toByte() }
        assertEquals("edaf821142ee4c45fef33d2600d7e158", Md6.hash128Hex(sequential))

        val a = VaultDerive.deriveSitePassword("correct horse", "https://example.com/login")
        val b = VaultDerive.deriveSitePassword("correct horse", "https://example.com:443/other")
        val c = VaultDerive.deriveSitePassword("correct horse", "https://example.org")
        assertEquals("454b708c02ee1d9449f06270d45a6d3e", a)
        assertEquals(a, b)
        assertEquals("2902c1ae8b966f8f4851b5fc1ed17987", c)
        assertNotEquals(a, c)
        assertEquals("1dd11880d10532d422e6ec0da450fdb1", VaultDerive.deriveSitePassword("correct horse", "example.com:8443/path"))
        assertEquals("5f7b4b71d0f2d5fccfb5d71e2511c322", VaultDerive.deriveSitePassword("correct horse", "http://example.com"))
        assertEquals("https://[::1]:8443", VaultDerive.normalizeOrigin("https://[::1]:8443"))
        assertEquals("https://xn--bcher-kva.example", VaultDerive.normalizeOrigin("https://bücher.example"))
        assertEquals(
            VaultDerive.deriveSitePassword("correct horse", "https://xn--bcher-kva.example"),
            VaultDerive.deriveSitePassword("correct horse", "https://bücher.example"),
        )
    }

    @Test
    fun mldsaSeedMatchesNobleAndDesktopVaultOpens() {
        val seed = ByteArray(32) { it.toByte() }
        val keys = PasswordVault.dsaKeysFromSeed(seed)
        val prefix = keys.second.encoded.take(16).joinToString("") { "%02x".format(it) }
        assertEquals("48683d91978e31eb3dddb8b0473482d2", prefix)
        val desktop = listOf(
            File("../../../packages/password-vault/fixtures/desktop-vault.bin"),
            File("../../packages/password-vault/fixtures/desktop-vault.bin"),
            File("packages/password-vault/fixtures/desktop-vault.bin"),
        ).firstOrNull { it.exists() }
        assertTrue("desktop vault fixture missing from ${File(".").absolutePath}", desktop != null)
        val opened = PasswordVault.open("master-password", desktop!!.readBytes())
        assertEquals("454b708c02ee1d9449f06270d45a6d3e", opened!!.single().password)
        val outDir = desktop.parentFile!!
        val androidFixture = File(outDir, "android-vault.bin")
        if (!androidFixture.exists()) {
            androidFixture.writeBytes(
                PasswordVault.seal(
                    "master-password",
                    listOf(VaultEntry("https://example.com", "454b708c02ee1d9449f06270d45a6d3e", "2026-01-01T00:00:00Z")),
                ),
            )
        }
        val androidOpened = PasswordVault.open("master-password", androidFixture.readBytes())
        assertEquals("454b708c02ee1d9449f06270d45a6d3e", androidOpened!!.single().password)
    }

    @Test
    fun oversizedArgonMemoryIsRejectedImmediately() {
        val sealed = PasswordVault.seal("master-password", emptyList())
        sealed[6] = 0x3b
        sealed[7] = 0x9a.toByte()
        sealed[8] = 0xca.toByte()
        sealed[9] = 0x00
        val started = System.nanoTime()
        assertNull(PasswordVault.open("master-password", sealed))
        assertTrue((System.nanoTime() - started) < 500_000_000L)
    }

    @Test
    fun vaultSealsUnlocksAndFailsClosed() {
        val file = File.createTempFile("elysium-vault", ".bin")
        file.delete()
        val vault = PasswordVault(file)
        vault.create("master-password")
        val saved = vault.saveDerived("https://example.com/login", "correct horse")
        assertEquals("454b708c02ee1d9449f06270d45a6d3e", saved.password)
        val raw = vault.rawBytes()!!
        val text = String(raw, Charsets.ISO_8859_1)
        assertFalse(text.contains("example.com"))
        assertFalse(text.contains("correct horse"))
        assertFalse(text.contains(saved.password))
        vault.lock()
        assertNull(vault.lookup("https://example.com"))
        assertFalse(vault.unlock("wrong-password"))
        assertTrue(vault.locked)
        assertTrue(vault.unlock("master-password"))
        assertEquals(saved.password, vault.lookup("https://example.com/account")!!.password)

        val tampered = raw.copyOf()
        tampered[tampered.lastIndex - 8] = (tampered[tampered.lastIndex - 8].toInt() xor 0xff).toByte()
        assertNull(PasswordVault.open("master-password", tampered))
        assertEquals(emptyList<VaultEntry>(), PasswordVault.open("master-password", PasswordVault.seal("master-password", emptyList())))
        file.delete()
    }

    @Test
    fun cookieHeaderParserSplitsNameValuePairs() {
        val parsed = CookieProtection.parseCookieHeader("sid=secret; theme=dark")
        assertEquals(listOf("sid" to "secret", "theme" to "dark"), parsed)
    }
}
