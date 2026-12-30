package org.elysiumx2.browser

import okhttp3.OkHttpClient
import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyGenerationParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyPairGenerator
import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPublicKeyParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSASigner
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters
import org.elysiumx2.browser.pqc.AndroidKeyring
import org.elysiumx2.browser.pqc.PqcCrypto
import org.elysiumx2.browser.pqc.WRAP_LABEL
import org.elysiumx2.browser.pqc.WRAP_WELL_KNOWN
import org.elysiumx2.browser.pqc.WrapRuntime
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.security.SecureRandom

/** Wave 2: per-target fail-closed PQC wire parity (no Christmas-light cascading). */
class Wave2FailClosedIsolationTest {
    private val servers = ArrayList<LocalHttpServer>()

    @After
    fun tearDown() {
        servers.forEach { it.stop() }
        WrapRuntime.modes.clear()
        WrapRuntime.sessions.clear()
        WrapRuntime.reports.clear()
    }

    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }

    private fun discoveryDoc(pkTls: ByteArray): String {
        val kg = MLKEMKeyPairGenerator()
        kg.init(MLKEMKeyGenerationParameters(SecureRandom(), MLKEMParameters.ml_kem_768))
        val kemPk = (kg.generateKeyPair().public as MLKEMPublicKeyParameters).encoded
        val dg = MLDSAKeyPairGenerator()
        dg.init(MLDSAKeyGenerationParameters(SecureRandom(), MLDSAParameters.ml_dsa_65))
        val kp = dg.generateKeyPair()
        val dsaPk = (kp.public as MLDSAPublicKeyParameters).encoded
        val signer = MLDSASigner()
        signer.init(true, kp.private as MLDSAPrivateKeyParameters)
        val digest = PqcCrypto.sha3(PqcCrypto.concat(pkTls, kemPk, WRAP_LABEL.toByteArray()))
        signer.update(digest, 0, digest.size)
        val sig = signer.generateSignature()
        return JSONObject()
            .put("protocol", "elysiumx2-pqc-v1")
            .put("pk_tls_sha3_256", hex(PqcCrypto.sha3(pkTls)))
            .put("ml_kem_suite", "ML-KEM-768")
            .put("ml_kem_pk", hex(kemPk))
            .put("ml_dsa_pk", hex(dsaPk))
            .put("binding_sig", hex(sig))
            .put("handshake_path", "/.well-known/elysiumx2-pqc/handshake")
            .toString()
    }

    /** mode: "non200", "malformed", "drop", "none" (no wrapper advertised -> 404) */
    private fun startHost(mode: String, pkTls: ByteArray): String {
        val s = LocalHttpServer()
        servers += s
        if (mode != "none") {
            val doc = discoveryDoc(pkTls)
            s.createContext(WRAP_WELL_KNOWN) { ex ->
                ex.body = doc.toByteArray()
            }
            s.createContext("/.well-known/elysiumx2-pqc/handshake") { ex ->
                when (mode) {
                    "non200" -> { ex.status = 503; ex.body = "unavailable".toByteArray() }
                    "malformed" -> { ex.body = "this is not json".toByteArray() }
                    "drop" -> { ex.status = 200; ex.body = "{}".toByteArray() }
                    else -> { ex.status = 500 }
                }
            }
        }
        s.start()
        return "http://127.0.0.1:" + s.port
    }

    private val client = OkHttpClient()
    private val keyring = AndroidKeyring()

    @Test
    fun non200HandshakeFromDiscoveredWrapperFailsClosedForThatHostOnly() {
        val pkA = ByteArray(64) { 1 }
        val pkB = ByteArray(64) { 2 }
        val pkC = ByteArray(64) { 3 }
        val a = startHost("non200", pkA)
        val b = startHost("none", pkB)
        WrapRuntime.modes["already-good.example"] = "TWO_PARTY_PQC"

        assertNull(WrapRuntime.ensure(client, a, "bad-handshake.example", pkA, keyring))
        assertEquals("FAIL_CLOSED", WrapRuntime.modes["bad-handshake.example"])

        assertNull(WrapRuntime.ensure(client, b, "plain.example", pkB, keyring))
        assertEquals("UNIDIRECTIONAL", WrapRuntime.modes["plain.example"])
        assertEquals("TWO_PARTY_PQC", WrapRuntime.modes["already-good.example"])

        // The failed host stays isolated: re-checking the plain host does not change it, and vice versa.
        assertEquals("FAIL_CLOSED", WrapRuntime.modes["bad-handshake.example"])
        assertEquals("red", WrapRuntime.inspection("bad-handshake.example", null).lock)
        assertEquals("maroon", WrapRuntime.inspection("plain.example", null).lock)
        pkC.size
    }

    @Test
    fun malformedHandshakeReplyFromDiscoveredWrapperFailsClosed() {
        val pk = ByteArray(64) { 4 }
        val a = startHost("malformed", pk)
        assertNull(WrapRuntime.ensure(client, a, "malformed.example", pk, keyring))
        assertEquals("FAIL_CLOSED", WrapRuntime.modes["malformed.example"])
    }

    @Test
    fun exceptionDuringHandshakeAfterDiscoveryFailsClosedForThatHostOnly() {
        val pk = ByteArray(64) { 5 }
        // Discovery succeeds on the loopback server, but the advertised handshake path is an invalid URL,
        // so the handshake request throws after this host's wrapper was already discovered.
        val s = LocalHttpServer()
        servers += s
        val doc = JSONObject(discoveryDoc(pk)).put("handshake_path", "http://[invalid").toString()
        s.createContext(WRAP_WELL_KNOWN) { ex -> ex.body = doc.toByteArray() }
        s.start()
        WrapRuntime.modes["unaffected.example"] = "TWO_PARTY_PQC"
        assertNull(WrapRuntime.ensure(client, "http://127.0.0.1:" + s.port, "throws.example", pk, keyring))
        assertEquals("FAIL_CLOSED", WrapRuntime.modes["throws.example"])
        assertEquals("TWO_PARTY_PQC", WrapRuntime.modes["unaffected.example"])
        assertNull(WrapRuntime.modes["never-visited.example"])
    }

    @Test
    fun undiscoveredHostExceptionStaysUnidirectional() {
        val pk = ByteArray(64) { 6 }
        // Nothing listening on this port: discovery throws before any wrapper is discovered.
        val port = java.net.ServerSocket(0).use { it.localPort }
        assertNull(WrapRuntime.ensure(client, "http://127.0.0.1:" + port, "offline.example", pk, keyring))
        assertEquals("UNIDIRECTIONAL", WrapRuntime.modes["offline.example"])
    }
}
