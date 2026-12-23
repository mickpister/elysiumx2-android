package org.elysiumx2.browser

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ShieldEngineTest {
    @Test
    fun blocksTrackerSuffixAndStripsCampaignParameters() {
        val shield = ShieldEngine()
        assertTrue(shield.isBlockedHost("ad.doubleclick.net"))
        assertFalse(shield.isBlockedHost("developer.mozilla.org"))
        val cleaned = shield.stripTracking("https://docs.example/path?utm_source=news&q=tls&gclid=abc")
        assertTrue(cleaned.contains("q=tls"))
        assertFalse(cleaned.contains("utm_source"))
        assertFalse(cleaned.contains("gclid"))
    }

    @Test
    fun dnsQueryEncodingStartsWithHeader() {
        val packet = DnsEngine(ShieldEngine()).encodeQuery("example.test")
        assertTrue(packet.size > 12)
    }
}
