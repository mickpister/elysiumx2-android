package org.elysiumx2.browser

import org.elysiumx2.browser.pqc.CertFirewall
import org.elysiumx2.browser.pqc.CertbotWire
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CertFirewallTest {
    @Test
    fun compressedAndExpandedIpv6PeersMatchBoundAddress() {
        val expanded = "2001:0db8:0000:0000:0000:0000:0000:0010"
        assertEquals(expanded, CertFirewall.normalizeIp("2001:db8::10"))
        assertEquals(expanded, CertFirewall.normalizeIp("[2001:0db8:0000:0000:0000:0000:0000:0010%eth0]"))
        assertEquals("127.0.0.1", CertFirewall.normalizeIp("::ffff:127.0.0.1"))

        fun doc(bound: String): JSONObject {
            val policy = CertbotWire.normalizePolicy(
                JSONObject()
                    .put("root_domain", "example.com")
                    .put("bound_ips", JSONArray().put("127.0.0.1"))
                    .put("bound_ports", JSONArray().put(443))
                    .put("bound_ipv6", JSONArray().put(bound))
                    .put("bound_tcp6_ports", JSONArray().put(443)),
                "example.com",
            )
            return JSONObject()
                .put("root_domain", "example.com")
                .put("bound_ips", JSONArray().put("127.0.0.1"))
                .put("bound_ports", JSONArray().put(443))
                .put("bound_ipv6", JSONArray().put(bound))
                .put("bound_tcp6_ports", JSONArray().put(443))
                .put("ep_sha3", CertbotWire.firewallHash(policy))
                .put("ep_v6_sha3", policy["ep_v6_sha3"].toString())
        }

        val expandedDoc = doc(expanded)
        val compressedDoc = doc("2001:db8::10")
        assertTrue(CertFirewall.verify(expandedDoc, "example.com", 443, "2001:db8::10", "00".repeat(32)).ok)
        assertTrue(CertFirewall.verify(compressedDoc, "example.com", 443, expanded, "00".repeat(32)).ok)
        val rejected = CertFirewall.verify(expandedDoc, "example.com", 443, "2001:db8::bad", "00".repeat(32))
        assertFalse(rejected.ok)
        assertEquals("ipv6-bind", rejected.reason)
    }
}
