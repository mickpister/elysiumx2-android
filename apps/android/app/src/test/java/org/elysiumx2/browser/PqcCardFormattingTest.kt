package org.elysiumx2.browser

import org.elysiumx2.browser.pqc.LockInspection
import org.elysiumx2.browser.pqc.PqcRuntime
import org.elysiumx2.browser.pqc.PqcSession
import org.elysiumx2.browser.pqc.WrapRuntime
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PqcCardFormattingTest {
    private fun maroon() = WrapRuntime.inspection("www.nbcnews.com", null)

    private fun certbot(mode: String, lock: String, title: String) = LockInspection(
        mode, lock, "fp", "TLSv1.3", title, null, null, title, "ML-KEM + ML-DSA-65 + K_sess AEAD", true,
        algSuite = "ML-DSA-65", dnsQuorum = "3/3", ipfsLock = "Enabled", ipfsCid = "bafyexample", ipfsEpoch = 3,
    )

    @After
    fun cleanup() {
        PqcRuntime.sessions.remove("www.nbcnews.com")
        WrapRuntime.modes.remove("www.nbcnews.com")
    }

    @Test
    fun maroonCardShowsBrowserOverlayAndServerCertbotStatus() {
        val i = maroon()
        assertEquals("maroon", i.lock)
        val html = InternalPages.pqcStatusLines(i, 43)
        assertEquals(
            "<p>Browser Overlay: Active (TLS leaf-bound · Unidirectional PQC · 43 sealed cookies)</p>" +
                "<p>Server Certbot: Not installed on this site (standard HTTPS)</p>",
            html,
        )
        assertFalse(html.contains("Tier 1"))
        assertFalse(html.contains("Tier 2"))
        assertFalse(html.contains("Tier 3"))
        assertFalse(html.contains("n/a"))
        assertFalse(html.contains("K_sess suite: none"))
    }

    @Test
    fun certbotCardsKeepFullTierDetail() {
        val cases = listOf(
            certbot("TWO_PARTY_PQC", "green", "Full Two-Party Post-Quantum Encryption"),
            certbot("IPFS_EXPIRED", "amber", "IPFS Anchor Expired — awaiting renewal"),
            certbot("FAIL_CLOSED", "red", "Fail-closed"),
        )
        for (i in cases) {
            val html = InternalPages.pqcStatusLines(i, 7)
            assertTrue(i.lock, html.contains("<p>Tier 1: ML-DSA-65 · Tier 2: 3/3</p>"))
            assertTrue(i.lock, html.contains("<p>Tier 3: Enabled · bafyexample · epoch 3</p>"))
            assertTrue(i.lock, html.contains("<p>Active K_sess suite: ML-KEM + ML-DSA-65 + K_sess AEAD · Sealed cookies: 7</p>"))
            assertFalse(i.lock, html.contains("Browser Overlay:"))
            assertFalse(i.lock, html.contains("Server Certbot:"))
        }
    }

    @Test
    fun pqcPageRendersMaroonWordingForBoundNonCertbotOrigin() {
        val session = PqcSession()
        session.bind("www.nbcnews.com", "TLSv1.3", ByteArray(32) { 1 }, ByteArray(32) { 2 })
        PqcRuntime.sessions["www.nbcnews.com"] = session
        WrapRuntime.modes["www.nbcnews.com"] = "UNIDIRECTIONAL"
        val core = org.elysiumx2.browser.core.ElysiumCore(mutableListOf(), mutableListOf(), org.elysiumx2.browser.core.GopherNode("root", "", emptyList(), emptyList()))
        val html = InternalPages.render("elysium://pqc", ShieldEngine(), DnsEngine(ShieldEngine()), core)
        assertTrue(html.contains("www.nbcnews.com · MAROON"))
        assertTrue(html.contains("Browser Overlay: Active (TLS leaf-bound · Unidirectional PQC · 0 sealed cookies)"))
        assertTrue(html.contains("Server Certbot: Not installed on this site (standard HTTPS)"))
        assertFalse(html.contains("Tier 1: n/a · Tier 2: n/a"))
        assertFalse(html.contains("Tier 3: Not Enabled"))
        assertFalse(html.contains("Active K_sess suite: none"))
    }
}
