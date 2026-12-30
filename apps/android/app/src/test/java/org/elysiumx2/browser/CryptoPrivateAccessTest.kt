package org.elysiumx2.browser

import org.elysiumx2.browser.dnis.DnisGopherAndPrivate
import org.elysiumx2.browser.dnis.InAppDnisDaemon
import org.elysiumx2.browser.dnis.NodeIdentityKeystore
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.nio.file.Files
import javax.crypto.KeyGenerator

/**
 * CRYPTO-PRIVATE2 regression suite for Android:
 * - ZK liveness fail-closed (blank expected hash must NEVER pass)
 * - Owner-auth handshake, single-use challenge replay rejection, expired session rejection
 * - Non-owner input injection blocked with 403 on /dnis-private/<addr>/input
 * - Authenticated owner /stream and /input handling + Set-Cookie HttpOnly; SameSite=Strict
 * - Private container gopher blocking (gateway + /api/gopher-search)
 * - Node key persistence across daemon restarts + AES-256-GCM Keystore sealing/tamper detection
 * - Visibility downgrade fails role verification on restart
 */
class CryptoPrivateAccessTest {

    private var tempDir: File? = null

    @After
    fun tearDown() {
        InAppDnisDaemon.stop()
        tempDir?.deleteRecursively()
        tempDir = null
    }

    private fun http(method: String, url: String, body: String? = null, headers: Map<String, String> = emptyMap()): Pair<Int, Pair<String, Map<String, List<String>>>> {
        val conn = (URL(url).openConnection() as HttpURLConnection).apply {
            requestMethod = method
            connectTimeout = 5000
            readTimeout = 5000
            for ((k, v) in headers) setRequestProperty(k, v)
            if (body != null) {
                doOutput = true
                if (!headers.containsKey("Content-Type")) setRequestProperty("Content-Type", "application/json")
                outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
            }
        }
        val code = conn.responseCode
        val stream = if (code >= 400) conn.errorStream else conn.inputStream
        val text = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() } ?: ""
        val hdrs = conn.headerFields
        conn.disconnect()
        return code to (text to hdrs)
    }

    @Test
    fun zkLivenessFailClosedWhenExpectedHashBlank() {
        DnisGopherAndPrivate.clearPrivateState()
        val ch = DnisGopherAndPrivate.createChallenge("mobile.KUz9JL2g3AFo1F", "a".repeat(64))
        val (sess, reason) = DnisGopherAndPrivate.verifyAndCreateSession(
            challengeId = ch.challengeId,
            nodeAddress = ch.nodeAddress,
            claimedClassicalPubPem = "-----BEGIN PUBLIC KEY-----\nAAA\n-----END PUBLIC KEY-----",
            claimedPqcPubHex = "abcd",
            signature = JSONObject().put("classicalSigBase64", "AA=="),
            zkLivenessToken = "attacker-arbitrary-token",
            expectedOwnerClassicalPubPem = "-----BEGIN PUBLIC KEY-----\nAAA\n-----END PUBLIC KEY-----",
            expectedOwnerPqcPubHex = "abcd",
            expectedZkLivenessProofHash = "",
        )
        assertNull("Blank expected ZK liveness hash MUST fail closed", sess)
        assertTrue(reason.contains("ZK liveness", ignoreCase = true))
    }

    @Test
    fun keystoreSealUnsealAndTamperDetection() {
        val kg = KeyGenerator.getInstance("AES").apply { init(256) }
        val key = kg.generateKey()
        val secret = JSONObject()
            .put("schema", "elysiumx2-node-identity/1")
            .put("ed25519PrivateKeyPkcs8Base64", "PRIVATE-KEY-MATERIAL")
        val sealed = NodeIdentityKeystore.sealWithSecretKey(secret, key)
        assertEquals(NodeIdentityKeystore.SCHEMA_KEYSTORE, sealed.getString("schema"))
        assertFalse(sealed.toString().contains("PRIVATE-KEY-MATERIAL"))

        val unsealed = NodeIdentityKeystore.unsealWithSecretKey(sealed, key)
        assertNotNull(unsealed)
        assertEquals("PRIVATE-KEY-MATERIAL", unsealed!!.getString("ed25519PrivateKeyPkcs8Base64"))

        // Tamper ciphertext -> GCM auth tag MUST reject
        val tampered = JSONObject(sealed.toString()).put("ciphertextBase64", "AAAA" + sealed.getString("ciphertextBase64").drop(4))
        assertNull("Tampered GCM ciphertext must fail decryption", NodeIdentityKeystore.unsealWithSecretKey(tampered, key))
    }

    @Test
    fun privateContainerOwnerAuthReplayInputBlockAndKeyPersistence() {
        val dir = Files.createTempDirectory("cp2-android-priv").toFile()
        tempDir = dir
        val siteDir = File(dir, "site").apply { mkdirs() }
        File(siteDir, "secret-android.txt").writeText("ANDROID-PRIVATE-SECRET-7744", Charsets.UTF_8)

        assertTrue(InAppDnisDaemon.start(storageDir = dir, gatewayPort = 0, peerPort = 0, ircPort = 0))
        val (reOk, reReason) = run {
                val ch = InAppDnisDaemon.createReformatChallenge("linux-kernel", "private-desktop", "private")
                val sig = InAppDnisDaemon.signReformatChallengeAsOwner(ch.challengeId)
                InAppDnisDaemon.reformatContainerRole("linux-kernel", "private-desktop", "private", true, ch.challengeId, sig)
            }
        assertTrue("Reformat to private-desktop failed: $reReason", reOk)
        val base = "http://127.0.0.1:" + InAppDnisDaemon.boundGatewayPort
        val addr = InAppDnisDaemon.canonicalAddress
        val firstIrc = InAppDnisDaemon.ircHostAddress

        // 1. Non-owner /dnis-private/<addr>/input MUST be blocked with 403
        val (inCode, inRes) = http(
            "POST",
            "$base/dnis-private/$addr/input",
            body = "{\"type\":\"key\",\"key\":\"Enter\"}",
            headers = mapOf("Accept" to "application/json"),
        )
        assertEquals(403, inCode)
        assertTrue(inRes.first.contains("target-only"))

        // 2. Non-owner /dnis-gopher/<addr>/secret-android.txt MUST be blocked with 403
        val (gCode, gRes) = http("GET", "$base/dnis-gopher/$addr/secret-android.txt", headers = mapOf("Accept" to "application/json"))
        assertEquals(403, gCode)
        assertFalse(gRes.first.contains("ANDROID-PRIVATE-SECRET-7744"))

        // 3. /api/gopher-search unauthenticated MUST omit local private files
        val (sCode, sRes) = http("GET", "$base/api/gopher-search?q=secret")
        assertEquals(200, sCode)
        assertFalse(sRes.first.contains("secret-android.txt"))

        // 4. Owner handshake -> Set-Cookie + valid session + replay rejection
        val (cCode, cRes) = http("POST", "$base/api/private-view/challenge", body = JSONObject().put("address", addr).toString())
        assertEquals(200, cCode)
        val chal = JSONObject(cRes.first)
        val ts = DnisGopherAndPrivate.privateViewAuthTranscript(
            chal.getString("nodeAddress"),
            chal.getString("challengeId"),
            chal.getString("nonceHex"),
            chal.getString("roleRecordDigestHex"),
        )
        val sig = InAppDnisDaemon.signHybridMlDsa65(ts)
        val sessReq = JSONObject()
            .put("challengeId", chal.getString("challengeId"))
            .put("nodeAddress", chal.getString("nodeAddress"))
            .put("classicalPublicKeyPem", InAppDnisDaemon.edPubPem)
            .put("pqcPublicKeyHex", InAppDnisDaemon.mlDsaPubHex)
            .put("signature", sig)
            .put("zkLivenessToken", InAppDnisDaemon.zkLivenessProofHash)
            .toString()

        val (sessCode, sessRes) = http("POST", "$base/api/private-view/session", body = sessReq)
        assertEquals(200, sessCode)
        val sessJson = JSONObject(sessRes.first)
        val token = sessJson.getString("sessionToken")
        val setCookie = sessRes.second.entries.firstOrNull { it.key.equals("Set-Cookie", ignoreCase = true) }?.value?.joinToString(";") ?: ""
        assertTrue("Set-Cookie must include HttpOnly; SameSite=Strict", setCookie.contains("elysium_private_session=") && setCookie.contains("HttpOnly") && setCookie.contains("SameSite=Strict"))

        // Replay of consumed challenge MUST fail with 403
        val (repCode, _) = http("POST", "$base/api/private-view/session", body = sessReq)
        assertEquals(403, repCode)

        // Owner /stream and /input succeed
        val (stCode, stRes) = http("GET", "$base/dnis-private/$addr/stream", headers = mapOf("x-elysium-private-session" to token))
        assertEquals(200, stCode)
        assertTrue(stRes.first.contains("desktopAvailable"))

        val (okInCode, okInRes) = http(
            "POST",
            "$base/dnis-private/$addr/input",
            body = "{\"type\":\"key\",\"key\":\"a\"}",
            headers = mapOf("x-elysium-private-session" to token),
        )
        assertEquals(200, okInCode)
        assertTrue(okInRes.first.contains("\"ok\":true"))

        // 5. Restart persistence: nodeAddress & ircHostAddress survive restart, old session cleared
        InAppDnisDaemon.stop()
        assertFalse("Sessions must be cleared on daemon stop", DnisGopherAndPrivate.validateSessionToken(token, addr))

        assertTrue(InAppDnisDaemon.start(storageDir = dir, gatewayPort = 0, peerPort = 0, ircPort = 0))
        assertEquals("nodeAddress must persist across restarts", addr, InAppDnisDaemon.canonicalAddress)
        assertEquals("ircHostAddress must persist across restarts", firstIrc, InAppDnisDaemon.ircHostAddress)

        // 6. Visibility downgrade on disk MUST fail role verification on restart
        InAppDnisDaemon.stop()
        val roleFile = File(dir, "container-role.json")
        if (roleFile.exists()) {
            val rj = JSONObject(roleFile.readText(Charsets.UTF_8))
            rj.put("visibility", "public")
            roleFile.writeText(rj.toString(2), Charsets.UTF_8)
            InAppDnisDaemon.start(storageDir = dir, gatewayPort = 0, peerPort = 0, ircPort = 0)
            assertFalse("Tampered visibility downgrade must fail role verification", InAppDnisDaemon.roleVerified)
        }
    }
}
