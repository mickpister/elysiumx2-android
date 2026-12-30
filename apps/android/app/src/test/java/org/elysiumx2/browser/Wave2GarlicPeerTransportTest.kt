package org.elysiumx2.browser

import org.elysiumx2.browser.dnis.DnisCrypto
import org.elysiumx2.browser.dnis.GarlicPeerTransport
import org.elysiumx2.browser.dnis.InAppDnisDaemon
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

class Wave2GarlicPeerTransportTest {

    @Test
    fun aes256GcmAndGarlicEnvelopeRoundTrip() {
        val key = ByteArray(32).also { DnisCrypto.random.nextBytes(it) }
        val nonce = ByteArray(12).also { DnisCrypto.random.nextBytes(it) }
        val aad = "elysiumx2-garlic-lease".toByteArray(Charsets.UTF_8)
        val plain = "encrypted-lease-tunnel-payload".toByteArray(Charsets.UTF_8)
        val (ct, tag) = GarlicPeerTransport.aes256GcmSeal(key, nonce, plain, aad)
        assertArrayEquals(plain, GarlicPeerTransport.aes256GcmOpen(key, nonce, ct, tag, aad))

        val hop = GarlicPeerTransport.createGarlicHop("hop-unit-test")
        assertEquals(GarlicPeerTransport.ML_KEM_768_SPKI_BYTES * 2, hop.mlKemPubSpkiHex.length)
        assertTrue(hop.mlKemPubSpkiHex.startsWith(GarlicPeerTransport.ML_KEM_768_SPKI_PREFIX_HEX))
        val payload = JSONObject().put("requestId", "req-1").put("path", "/hello").toString()
        val env = GarlicPeerTransport.encryptGarlicEnvelope(payload, hop.x25519PubPem, hop.mlKemPubSpkiHex, hop.hopId, "dnis-http-request")
        val dec = GarlicPeerTransport.decryptGarlicEnvelope(env, hop.x25519PrivRaw, hop.mlKemPriv, "dnis-http-request")
        assertEquals("req-1", dec.getString("requestId"))
        assertEquals("/hello", dec.getString("path"))
    }

    @Test
    fun signedLeaseRecordZkLivenessAndPerTargetFailClosed() {
        val tmp = Files.createTempDirectory("android-garlic-unit-").toFile()
        try {
            assertTrue(InAppDnisDaemon.start(tmp, 0, 0, 0))
            val rec = InAppDnisDaemon.buildSignedLeaseRecord()
            assertTrue(GarlicPeerTransport.verifySignedPeerLeaseRecord(rec))
            // Per-target fail-closed: unknown remote target returns 404 without affecting local node
            val miss = GarlicPeerTransport.fetchRemoteGarlic("unknown.11111111111111", "GET", "/", emptyMap(), ByteArray(0))
            assertEquals(404, miss.statusCode)
            assertFalse(miss.verified)
            // Own signed lease still verifies
            assertTrue(GarlicPeerTransport.verifySignedPeerLeaseRecord(InAppDnisDaemon.buildSignedLeaseRecord()))
        } finally {
            InAppDnisDaemon.stop()
            tmp.deleteRecursively()
        }
    }
}
