package org.elysiumx2.browser

import org.elysiumx2.browser.pqc.DnsAnchor
import org.elysiumx2.browser.pqc.WrapRuntime
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class WrapV2Test {
    @Test
    fun acceptsV1AndV2DiscoveryDocuments() {
        val v1 = JSONObject().put("protocol", "elysiumx2-pqc-v1")
        val v2 = JSONObject()
            .put("protocol", "elysiumx2-pqc-v2")
            .put("supported_versions", JSONArray(listOf("elysiumx2-pqc-v1", "elysiumx2-pqc-v2")))
            .put("child_delegation", JSONObject())
            .put("zk_challenge_path", "/.well-known/elysiumx2-pqc/zk-challenge")
        assertTrue(WrapRuntime.isWrapProtocol(v1))
        assertTrue(WrapRuntime.isWrapProtocol(v2))
        assertTrue(WrapRuntime.advertisesV2(v2))
        assertFalse(WrapRuntime.advertisesV2(v1))
    }

    @Test
    fun dnsAnchorMismatchAndUnconfiguredAreDistinct() {
        val expected = "11".repeat(32)
        val mismatch = DnsAnchor.lookup("example.com", expected, null) { listOf("child_dsa_sha3=" + "22".repeat(32)) }
        val open = DnsAnchor.lookup("example.com", expected, "_elysiumx2-pqc.example.com") { emptyList() }
        val verified = DnsAnchor.lookup("example.com", expected, null) { listOf("child_dsa_sha3=$expected") }
        assertEquals("mismatch", mismatch.status)
        assertEquals("unconfigured", open.status)
        assertEquals("verified", verified.status)
        assertEquals("_elysiumx2-pqc.example.com", open.name)
        val stripped = DnsAnchor.lookup("example.com", expected, "_elysiumx2-pqc.example.com. IN TXT \"v=elysiumx2-pqc-v2\"") { emptyList() }
        assertEquals("_elysiumx2-pqc.example.com", stripped.name)
    }

    @Test
    fun certbotFirewallHashUsesV2JsonOrder() {
        val doc = JSONObject()
            .put("root_domain", "Example.COM")
            .put("allowed_hosts", JSONArray(listOf("WWW.Example.COM", "example.com")))
            .put("bound_ips", JSONArray(listOf("127.0.0.1")))
            .put("bound_ports", JSONArray(listOf(443, 80)))
        val policy = org.elysiumx2.browser.pqc.CertbotWire.normalizePolicy(doc)
        val canonical = org.elysiumx2.browser.pqc.CertbotWire.firewallCanonical(policy)
        assertEquals(
            "{\"root_domain\":\"example.com\",\"allowed_hosts\":[\"example.com\",\"www.example.com\"],\"bound_ips\":[\"127.0.0.1\"],\"bound_ports\":[80,443],\"scope\":\"SESSION_AUTH_ONLY\"}",
            canonical,
        )
    }
}
