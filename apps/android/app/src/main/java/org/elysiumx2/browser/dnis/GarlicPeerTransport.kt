package org.elysiumx2.browser.dnis

import org.bouncycastle.crypto.digests.SHA3Digest
import org.bouncycastle.crypto.macs.HMac
import org.bouncycastle.crypto.modes.ChaCha20Poly1305
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.math.ec.rfc7748.X25519
import org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor
import org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.net.HttpURLConnection
import java.net.URL
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.PrivateKey
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Real wire-compatible DNIS Garlic & Gossip Peer Transport for Android (port 17778).
 * Byte-compatible with elysiumx2-dnis-container (commit 6608353).
 */
object GarlicPeerTransport {
    const val ML_KEM_768_SPKI_PREFIX_HEX = "308204b2300b0609608648016503040402038204a100"
    const val ML_KEM_768_SPKI_BYTES = 1206
    const val X25519_SPKI_PREFIX_HEX = "302a300506032b656e032100"
    const val HYBRID_HANDSHAKE_MODE = "ML-KEM-768+X25519+Ed25519"
    const val ZK_LIVENESS_SCHEME = "schnorr-ed25519-sha3-512/zk-liveness-v1"
    const val ZK_LIVENESS_EPOCH_MS = 60_000L
    const val LEASE_COUNT = 6
    const val LEASE_TTL_MS = 10L * 60L * 1000L
    const val GARLIC_CELL_SIZE = 1024
    const val MAX_RELAY_HOPS = 4

    data class GarlicHop(
        val hopId: String,
        val x25519PrivRaw: ByteArray,
        val x25519PubPem: String,
        val mlKemPriv: MLKEMPrivateKeyParameters,
        val mlKemPubSpkiHex: String,
    )

    data class VerifiedPeerEntry(
        val endpoint: String,
        val record: JSONObject,
        val nodeInfo: JSONObject,
        val distributedId: String,
        val hopId: String,
        val x25519PubPem: String,
        val mlKemPubHex: String,
        val classicalPubPem: String,
        val pqcPubHex: String,
    )

    data class GarlicHttpResult(
        val statusCode: Int,
        val headers: Map<String, String>,
        val body: ByteArray,
        val verified: Boolean,
        val relayedHops: Int = 0,
        val signedClove: JSONObject? = null,
    )

    val knownPeersByAddress = ConcurrentHashMap<String, VerifiedPeerEntry>()
    val configuredPeerEndpoints = ConcurrentHashMap.newKeySet<String>()

    @Volatile var localHop: GarlicHop? = null
        private set

    // --- Ed25519 curve math for exact Schnorr ZK Liveness Proof interop with zk-liveness.ts ---
    private val ED_P = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19))
    private val ED_L = BigInteger.ONE.shiftLeft(252).add(BigInteger("27742317777372353535851937790883648493"))
    private val ED_D = BigInteger.valueOf(-121665).multiply(BigInteger.valueOf(121666).modInverse(ED_P)).mod(ED_P)
    private val ED_BASE_Y = BigInteger.valueOf(4).multiply(BigInteger.valueOf(5).modInverse(ED_P)).mod(ED_P)
    private val ED_BASE_X = recoverEdX(ED_BASE_Y, 0)!!

    private data class EdPoint(val x: BigInteger, val y: BigInteger)
    private val ED_ID = EdPoint(BigInteger.ZERO, BigInteger.ONE)
    private val ED_BASE = EdPoint(ED_BASE_X, ED_BASE_Y)

    private fun recoverEdX(y: BigInteger, sign: Int): BigInteger? {
        if (y >= ED_P) return null
        val y2 = y.multiply(y).mod(ED_P)
        val num = y2.subtract(BigInteger.ONE).mod(ED_P)
        val den = ED_D.multiply(y2).add(BigInteger.ONE).mod(ED_P)
        val x2 = num.multiply(den.modInverse(ED_P)).mod(ED_P)
        if (x2 == BigInteger.ZERO) return if (sign == 1) null else BigInteger.ZERO
        var x = x2.modPow(ED_P.add(BigInteger.valueOf(3)).shiftRight(3), ED_P)
        if (x.multiply(x).subtract(x2).mod(ED_P) != BigInteger.ZERO) {
            x = x.multiply(BigInteger.TWO.modPow(ED_P.subtract(BigInteger.ONE).shiftRight(2), ED_P)).mod(ED_P)
        }
        if (x.multiply(x).subtract(x2).mod(ED_P) != BigInteger.ZERO) return null
        if ((x.and(BigInteger.ONE).toInt()) != sign) x = ED_P.subtract(x)
        return x
    }

    private fun edAdd(p1: EdPoint, p2: EdPoint): EdPoint {
        val t = ED_D.multiply(p1.x).mod(ED_P).multiply(p2.x).mod(ED_P).multiply(p1.y).mod(ED_P).multiply(p2.y).mod(ED_P)
        val x3 = p1.x.multiply(p2.y).add(p2.x.multiply(p1.y)).mod(ED_P)
            .multiply(BigInteger.ONE.add(t).mod(ED_P).modInverse(ED_P)).mod(ED_P)
        val y3 = p1.y.multiply(p2.y).add(p1.x.multiply(p2.x)).mod(ED_P)
            .multiply(BigInteger.ONE.subtract(t).mod(ED_P).modInverse(ED_P)).mod(ED_P)
        return EdPoint(x3, y3)
    }

    private fun edMul(scalar: BigInteger, point: EdPoint): EdPoint {
        var res = ED_ID
        var addend = point
        var k = scalar
        while (k > BigInteger.ZERO) {
            if (k.testBit(0)) res = edAdd(res, addend)
            addend = edAdd(addend, addend)
            k = k.shiftRight(1)
        }
        return res
    }

    private fun bytesToBigIntLE(bytes: ByteArray): BigInteger {
        val rev = ByteArray(bytes.size)
        for (i in bytes.indices) rev[i] = bytes[bytes.size - 1 - i]
        return BigInteger(1, rev)
    }

    private fun bigIntToBytesLE(n: BigInteger, length: Int): ByteArray {
        val out = ByteArray(length)
        var v = n
        for (i in 0 until length) {
            out[i] = v.and(BigInteger.valueOf(0xff)).toByte()
            v = v.shiftRight(8)
        }
        return out
    }

    private fun encodeEdPoint(p: EdPoint): ByteArray {
        val out = bigIntToBytesLE(p.y, 32)
        if (p.x.testBit(0)) out[31] = (out[31].toInt() or 0x80).toByte()
        return out
    }

    private fun decodeEdPoint(bytes: ByteArray): EdPoint? {
        if (bytes.size != 32) return null
        val copy = bytes.copyOf()
        val sign = (copy[31].toInt() and 0x80) ushr 7
        copy[31] = (copy[31].toInt() and 0x7f).toByte()
        val y = bytesToBigIntLE(copy)
        val x = recoverEdX(y, sign) ?: return null
        return EdPoint(x, y)
    }

    fun sha3_512(data: ByteArray): ByteArray {
        val d = SHA3Digest(512)
        d.update(data, 0, data.size)
        val out = ByteArray(64)
        d.doFinal(out, 0)
        return out
    }

    fun hmacSha3_256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = HMac(SHA3Digest(256))
        mac.init(KeyParameter(key))
        mac.update(data, 0, data.size)
        val out = ByteArray(32)
        mac.doFinal(out, 0)
        return out
    }

    fun hkdfSha3_256(ikm: ByteArray, tag: String, context: ByteArray, length: Int): ByteArray {
        val salt = DnisCrypto.sha3_256(DnisCrypto.utf8("ElysiumX2/HKDF-Salt/" + tag))
        val prk = hmacSha3_256(salt, ikm)
        val info = concat(DnisCrypto.lp16(DnisCrypto.utf8(tag)), context)
        val out = ByteArrayOutputStream()
        var prev = ByteArray(0)
        var counter = 1
        while (out.size() < length) {
            prev = hmacSha3_256(prk, concat(prev, info, byteArrayOf(counter.toByte())))
            out.write(prev)
            counter++
        }
        return out.toByteArray().copyOf(length)
    }

    fun deriveSiteNodeId(classicalPublicKeyPem: String, pqcPublicKeyHex: String): String {
        val fp = DnisCrypto.domainHash("ElysiumX2/DNIS/SiteIdentity/v1", classicalPublicKeyPem, pqcPublicKeyHex)
        val derived = hkdfSha3_256(fp, "ElysiumX2/DNIS/NodeIdB58/v1", DnisCrypto.utf8("14-char"), 16)
        val encoded = DnisCrypto.base58Encode(derived)
        return if (encoded.length >= 14) encoded.substring(0, 14) else encoded.padStart(14, '1')
    }

    fun verifySiteIdentityBinding(distributedId: String, classicalPublicKeyPem: String, pqcPublicKeyHex: String): Boolean {
        val dot = distributedId.lastIndexOf('.')
        if (dot <= 0 || dot >= distributedId.length - 1) return false
        val nodeId = distributedId.substring(dot + 1)
        return nodeId == deriveSiteNodeId(classicalPublicKeyPem, pqcPublicKeyHex)
    }

    fun createGarlicHop(hopId: String): GarlicHop {
        val xPriv = ByteArray(X25519.SCALAR_SIZE)
        val xPub = ByteArray(X25519.POINT_SIZE)
        X25519.generatePrivateKey(DnisCrypto.random, xPriv)
        X25519.generatePublicKey(xPriv, 0, xPub, 0)
        val xSpki = concat(hexDecode(X25519_SPKI_PREFIX_HEX), xPub)
        val xPubPem = DnisCrypto.pem("PUBLIC KEY", xSpki)

        val gen = MLKEMKeyPairGenerator()
        gen.init(MLKEMKeyGenerationParameters(DnisCrypto.random, MLKEMParameters.ml_kem_768))
        val kp = gen.generateKeyPair()
        val mlPub = kp.public as MLKEMPublicKeyParameters
        val mlPriv = kp.private as MLKEMPrivateKeyParameters
        val mlPubSpkiHex = ML_KEM_768_SPKI_PREFIX_HEX + DnisCrypto.hex(mlPub.encoded)
        return GarlicHop(hopId, xPriv, xPubPem, mlPriv, mlPubSpkiHex)
    }

    fun initLocalHop(nodeId: String): GarlicHop {
        val hop = createGarlicHop("site-hop-" + nodeId)
        localHop = hop
        return hop
    }

    fun clearPeers() {
        knownPeersByAddress.clear()
        configuredPeerEndpoints.clear()
    }

    private fun pemToDer(pem: String): ByteArray {
        val body = pem.lines().filter { !it.startsWith("-----") && it.isNotBlank() }.joinToString("")
        return Base64.getDecoder().decode(body)
    }

    private fun rawKeyFromPem32(pem: String): ByteArray {
        val der = pemToDer(pem)
        return der.copyOfRange(der.size - 32, der.size)
    }

    fun createZkLivenessProof(
        edPubPem: String,
        edPriv: PrivateKey,
        pqcPublicKeyHex: String,
        canonicalAddress: String,
        nowMs: Long = System.currentTimeMillis(),
    ): JSONObject {
        val epoch = nowMs / ZK_LIVENESS_EPOCH_MS
        val pkcs8 = edPriv.encoded
        val seed = if (pkcs8.size >= 48 && pkcs8[14].toInt() == 0x04 && pkcs8[15].toInt() == 0x20) pkcs8.copyOfRange(16, 48) else pkcs8.copyOfRange(pkcs8.size - 32, pkcs8.size)
        val h = MessageDigest.getInstance("SHA-512").digest(seed)
        val aBytes = h.copyOfRange(0, 32)
        aBytes[0] = (aBytes[0].toInt() and 248).toByte()
        aBytes[31] = (aBytes[31].toInt() and 63).toByte()
        aBytes[31] = (aBytes[31].toInt() or 64).toByte()
        val scalar = bytesToBigIntLE(aBytes)
        val prefix = h.copyOfRange(32, 64)
        val aEnc = rawKeyFromPem32(edPubPem)
        val commitmentHex = DnisCrypto.hex(
            sha3_512(concat(DnisCrypto.utf8("ElysiumX2/DNIS/ZkLiveness/Commitment/v1"), aEnc, hexDecode(pqcPublicKeyHex)))
        )
        val rand32 = ByteArray(32).also { DnisCrypto.random.nextBytes(it) }
        val nonceMat = sha3_512(
            concat(
                DnisCrypto.utf8("ElysiumX2/DNIS/ZkLiveness/Nonce/v1"),
                prefix,
                rand32,
                DnisCrypto.utf8(epoch.toString()),
                DnisCrypto.utf8(DnisAddress.normalizeCanonicalKey(canonicalAddress)),
            )
        )
        val k = bytesToBigIntLE(nonceMat).mod(ED_L)
        val rEnc = encodeEdPoint(edMul(k, ED_BASE))
        val c = zkChallenge(rEnc, aEnc, epoch, commitmentHex, canonicalAddress)
        val s = k.add(c.multiply(scalar)).mod(ED_L)
        return JSONObject()
            .put("scheme", ZK_LIVENESS_SCHEME)
            .put("epoch", epoch)
            .put("commitmentHex", commitmentHex)
            .put("canonicalAddress", canonicalAddress)
            .put("genesisAnchorHex", DnisGenesis.GENESIS_ANCHOR_HEX)
            .put("rHex", DnisCrypto.hex(rEnc))
            .put("sHex", DnisCrypto.hex(bigIntToBytesLE(s, 32)))
            .put("issuedAt", nowMs)
            .put("expiresAt", (epoch + 2L) * ZK_LIVENESS_EPOCH_MS)
    }

    private fun zkChallenge(
        rEnc: ByteArray,
        aEnc: ByteArray,
        epoch: Long,
        commitmentHex: String,
        canonicalAddress: String,
    ): BigInteger {
        val h = sha3_512(
            concat(
                DnisCrypto.utf8("ElysiumX2/DNIS/ZkLiveness/Challenge/v1"),
                rEnc,
                aEnc,
                DnisCrypto.utf8(epoch.toString()),
                hexDecode(DnisGenesis.GENESIS_ANCHOR_HEX),
                hexDecode(commitmentHex),
                DnisCrypto.utf8(DnisAddress.normalizeCanonicalKey(canonicalAddress)),
            )
        )
        return bytesToBigIntLE(h).mod(ED_L)
    }

    fun verifyZkLivenessProof(
        proof: JSONObject?,
        edPubPem: String,
        pqcPublicKeyHex: String,
        canonicalAddress: String,
        nowMs: Long = System.currentTimeMillis(),
    ): Boolean {
        return try {
            if (proof == null || proof.optString("scheme") != ZK_LIVENESS_SCHEME) return false
            if (proof.optString("genesisAnchorHex") != DnisGenesis.GENESIS_ANCHOR_HEX) return false
            if (!proof.optString("canonicalAddress").equals(canonicalAddress, ignoreCase = true)) return false
            val epochNow = nowMs / ZK_LIVENESS_EPOCH_MS
            val epoch = proof.optLong("epoch", -1L)
            if (epoch < epochNow - 1L || epoch > epochNow + 1L) return false
            val aEnc = rawKeyFromPem32(edPubPem)
            val expectedCommit = DnisCrypto.hex(
                sha3_512(concat(DnisCrypto.utf8("ElysiumX2/DNIS/ZkLiveness/Commitment/v1"), aEnc, hexDecode(pqcPublicKeyHex)))
            )
            if (proof.optString("commitmentHex").lowercase() != expectedCommit.lowercase()) return false
            val rEnc = hexDecode(proof.optString("rHex"))
            val sBytes = hexDecode(proof.optString("sHex"))
            if (rEnc.size != 32 || sBytes.size != 32) return false
            val rPt = decodeEdPoint(rEnc) ?: return false
            val aPt = decodeEdPoint(aEnc) ?: return false
            val s = bytesToBigIntLE(sBytes)
            if (s >= ED_L) return false
            val c = zkChallenge(rEnc, aEnc, epoch, expectedCommit, canonicalAddress)
            val lhs = edMul(s, ED_BASE)
            val rhs = edAdd(rPt, edMul(c, aPt))
            lhs == rhs
        } catch (_: Exception) {
            false
        }
    }

    private fun serializeSubProtocols(sp: JSONObject?): String {
        val site = sp?.optBoolean("site", true) ?: true
        val irc = sp?.optBoolean("irc", false) ?: false
        val gopher = sp?.optBoolean("gopher", false) ?: false
        return "{\"site\":" + site + ",\"irc\":" + irc + ",\"gopher\":" + gopher + "}"
    }

    private fun serializeZkLiveness(zk: JSONObject): String {
        return "{\"scheme\":" + JSONObject.quote(zk.getString("scheme")) +
            ",\"epoch\":" + zk.getLong("epoch") +
            ",\"commitmentHex\":" + JSONObject.quote(zk.getString("commitmentHex")) +
            ",\"canonicalAddress\":" + JSONObject.quote(zk.getString("canonicalAddress")) +
            ",\"genesisAnchorHex\":" + JSONObject.quote(zk.getString("genesisAnchorHex")) +
            ",\"rHex\":" + JSONObject.quote(zk.getString("rHex")) +
            ",\"sHex\":" + JSONObject.quote(zk.getString("sHex")) +
            ",\"issuedAt\":" + zk.getLong("issuedAt") +
            ",\"expiresAt\":" + zk.getLong("expiresAt") + "}"
    }

    fun padToFixedRecord(data: ByteArray): ByteArray {
        val framed = ByteArray(4 + data.size)
        ByteBuffer.wrap(framed, 0, 4).putInt(data.size)
        System.arraycopy(data, 0, framed, 4, data.size)
        val targetSize = when {
            framed.size <= 1024 -> 1024
            framed.size <= 4096 -> 4096
            framed.size <= 16384 -> 16384
            else -> ((framed.size + GARLIC_CELL_SIZE - 1) / GARLIC_CELL_SIZE) * GARLIC_CELL_SIZE
        }
        val out = ByteArray(targetSize)
        System.arraycopy(framed, 0, out, 0, framed.size)
        if (targetSize > framed.size) {
            val pad = ByteArray(targetSize - framed.size)
            DnisCrypto.random.nextBytes(pad)
            System.arraycopy(pad, 0, out, framed.size, pad.size)
        }
        return out
    }

    fun unpadFixedRecord(padded: ByteArray): ByteArray {
        require(padded.size >= 4) { "Invalid padded garlic record: too short" }
        val len = ByteBuffer.wrap(padded, 0, 4).int
        require(len >= 0 && len <= padded.size - 4) { "Invalid padded garlic record length" }
        return padded.copyOfRange(4, 4 + len)
    }

    private fun chachaSeal(key: ByteArray, nonce: ByteArray, plain: ByteArray, aad: ByteArray): Pair<ByteArray, ByteArray> {
        val cipher = ChaCha20Poly1305()
        cipher.init(true, AEADParameters(KeyParameter(key), 128, nonce, aad))
        val out = ByteArray(cipher.getOutputSize(plain.size))
        var len = cipher.processBytes(plain, 0, plain.size, out, 0)
        len += cipher.doFinal(out, len)
        return out.copyOfRange(0, len - 16) to out.copyOfRange(len - 16, len)
    }

    private fun chachaOpen(key: ByteArray, nonce: ByteArray, ct: ByteArray, tag: ByteArray, aad: ByteArray): ByteArray {
        val cipher = ChaCha20Poly1305()
        cipher.init(false, AEADParameters(KeyParameter(key), 128, nonce, aad))
        val input = concat(ct, tag)
        val out = ByteArray(cipher.getOutputSize(input.size))
        var len = cipher.processBytes(input, 0, input.size, out, 0)
        len += cipher.doFinal(out, len)
        return out.copyOf(len)
    }

    fun aes256GcmSeal(key: ByteArray, nonce: ByteArray, plain: ByteArray, aad: ByteArray): Pair<ByteArray, ByteArray> {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(aad)
        val full = cipher.doFinal(plain)
        return full.copyOfRange(0, full.size - 16) to full.copyOfRange(full.size - 16, full.size)
    }

    fun aes256GcmOpen(key: ByteArray, nonce: ByteArray, ct: ByteArray, tag: ByteArray, aad: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(aad)
        return cipher.doFinal(concat(ct, tag))
    }

    fun encryptGarlicEnvelope(
        payloadJson: String,
        recipientX25519PubPem: String,
        recipientMlKemPubSpkiHex: String,
        hopId: String,
        aadContext: String,
    ): JSONObject {
        val pkClean = recipientMlKemPubSpkiHex.lowercase()
        require(pkClean.length == ML_KEM_768_SPKI_BYTES * 2 && pkClean.startsWith(ML_KEM_768_SPKI_PREFIX_HEX)) {
            "Recipient garlic hop does not publish a real ML-KEM-768 public key (fail-closed)"
        }
        val rawMlPub = hexDecode(pkClean.removePrefix(ML_KEM_768_SPKI_PREFIX_HEX))
        val mlPubParams = MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_768, rawMlPub)
        val enc = MLKEMGenerator(DnisCrypto.random).generateEncapsulated(mlPubParams)
        val mlCtHex = DnisCrypto.hex(enc.encapsulation)
        val mlShared = enc.secret

        val ephPriv = ByteArray(X25519.SCALAR_SIZE)
        val ephPub = ByteArray(X25519.POINT_SIZE)
        X25519.generatePrivateKey(DnisCrypto.random, ephPriv)
        X25519.generatePublicKey(ephPriv, 0, ephPub, 0)
        val ephPubPem = DnisCrypto.pem("PUBLIC KEY", concat(hexDecode(X25519_SPKI_PREFIX_HEX), ephPub))
        val xShared = ByteArray(32)
        X25519.calculateAgreement(ephPriv, 0, rawKeyFromPem32(recipientX25519PubPem), 0, xShared, 0)

        val key = hkdfSha3_256(
            concat(xShared, mlShared),
            "ElysiumX2/DNIS/HybridKEM/X25519+ML-KEM-768/v2",
            DnisCrypto.utf8("dnis-clove:" + hopId + ":" + aadContext + ":" + mlCtHex),
            32,
        )
        val nonce = ByteArray(12).also { DnisCrypto.random.nextBytes(it) }
        val plaintext = padToFixedRecord(DnisCrypto.utf8(payloadJson))
        val aad = DnisCrypto.utf8("elysiumx2-dnis-clove:" + hopId + ":" + aadContext + ":" + mlCtHex)
        val (ct, tag) = chachaSeal(key, nonce, plaintext, aad)
        return JSONObject()
            .put("ephemeralPublicKeyPem", ephPubPem)
            .put("mlKemCiphertextHex", mlCtHex)
            .put("handshakeMode", HYBRID_HANDSHAKE_MODE)
            .put("hopId", hopId)
            .put("nonceHex", DnisCrypto.hex(nonce))
            .put("authTagHex", DnisCrypto.hex(tag))
            .put("paddedCiphertextBase64", Base64.getEncoder().encodeToString(ct))
    }

    fun decryptGarlicEnvelope(
        envelope: JSONObject,
        recipientX25519PrivRaw: ByteArray,
        recipientMlKemPriv: MLKEMPrivateKeyParameters,
        aadContext: String,
    ): JSONObject {
        val ephPubPem = envelope.getString("ephemeralPublicKeyPem")
        val mlCtHex = envelope.getString("mlKemCiphertextHex")
        val hopId = envelope.getString("hopId")
        val nonce = hexDecode(envelope.getString("nonceHex"))
        val tag = hexDecode(envelope.getString("authTagHex"))
        val ct = Base64.getDecoder().decode(envelope.getString("paddedCiphertextBase64"))

        val xShared = ByteArray(32)
        X25519.calculateAgreement(recipientX25519PrivRaw, 0, rawKeyFromPem32(ephPubPem), 0, xShared, 0)
        val mlShared = MLKEMExtractor(recipientMlKemPriv).extractSecret(hexDecode(mlCtHex))
        val key = hkdfSha3_256(
            concat(xShared, mlShared),
            "ElysiumX2/DNIS/HybridKEM/X25519+ML-KEM-768/v2",
            DnisCrypto.utf8("dnis-clove:" + hopId + ":" + aadContext + ":" + mlCtHex.lowercase()),
            32,
        )
        val aad = DnisCrypto.utf8("elysiumx2-dnis-clove:" + hopId + ":" + aadContext + ":" + mlCtHex)
        val padded = chachaOpen(key, nonce, ct, tag, aad)
        val raw = unpadFixedRecord(padded)
        return JSONObject(String(raw, Charsets.UTF_8))
    }

    fun buildEncryptedLeaseSetHashHex(distributedId: String, icFingerprint: ByteArray, hopId: String, nowMs: Long): String {
        val dayBucket = DateTimeFormatter.ISO_LOCAL_DATE.withZone(ZoneOffset.UTC).format(Instant.ofEpochMilli(nowMs))
        val leases = JSONArray()
        for (i in 0 until LEASE_COUNT) {
            val lid = DnisCrypto.hex(DnisCrypto.domainHash("ElysiumX2/Lease", distributedId, dayBucket, i.toString()).copyOf(8))
            val tid = DnisCrypto.hex(ByteArray(8).also { DnisCrypto.random.nextBytes(it) })
            leases.put(JSONObject().put("leaseId", lid).put("gatewayHopId", hopId).put("tunnelId", tid).put("expiresAt", nowMs + LEASE_TTL_MS))
        }
        val key = hkdfSha3_256(icFingerprint, "ElysiumX2/LeaseSet/DailyKey/v1", DnisCrypto.utf8(distributedId + ":" + dayBucket), 32)
        val nonce = ByteArray(12).also { DnisCrypto.random.nextBytes(it) }
        val (ct, _) = chachaSeal(key, nonce, DnisCrypto.utf8(leases.toString()), DnisCrypto.utf8(distributedId + ":" + dayBucket))
        return DnisCrypto.hex(DnisCrypto.sha3_256(ct))
    }

    fun canonicalLeaseTranscript(info: JSONObject, useWireOrder: Boolean = false): ByteArray {
        val hop = info.getJSONObject("garlicHop")
        val hostedArr = info.optJSONArray("hostedAddresses") ?: JSONArray()
        val hosted = (0 until hostedArr.length()).joinToString(",") { hostedArr.getString(it) }
        val spObj = info.optJSONObject("subProtocols")
        val zkObj = info.optJSONObject("zkLiveness")
        val sp = if (useWireOrder && spObj != null) spObj.toString() else serializeSubProtocols(spObj)
        val zk = if (useWireOrder && zkObj != null) zkObj.toString() else (zkObj?.let { serializeZkLiveness(it) } ?: "")
        val binding = info.optJSONObject("identityBinding")?.toString() ?: ""
        return DnisCrypto.domainHash(
            "ElysiumX2/DNIS/PeerLease/v2",
            info.getString("distributedId"),
            info.getString("label"),
            info.getString("nodeId"),
            info.getString("classicalPublicKeyPem"),
            info.getString("pqcPublicKeyHex"),
            hop.getString("hopId"),
            hop.getString("x25519PublicKeyPem"),
            hop.getString("mlKem768PublicKeyHex"),
            info.getString("leaseSetHashHex"),
            info.getInt("leaseCount").toString(),
            hosted,
            info.getLong("issuedAt").toString(),
            info.getLong("expiresAt").toString(),
            info.optString("advertisedEndpoint", ""),
            info.optString("identitySource", "self-generated"),
            binding,
            sp,
            info.optBoolean("zkDiscoverable", true).toString(),
            zk,
            info.optString("registrationTokenFingerprint", ""),
            info.optString("ircNetworkId", ""),
        )
    }

    fun buildSignedLeaseRecord(
        distributedId: String,
        edPubPem: String,
        edPriv: PrivateKey,
        pqcPubHex: String,
        advertisedEndpoint: String,
        zkDiscoverable: Boolean,
        regTokenFp: String,
        ircHostAddress: String,
        signFn: (ByteArray) -> JSONObject,
    ): JSONObject {
        val now = System.currentTimeMillis()
        val hop = localHop ?: initLocalHop(distributedId.substringAfterLast('.'))
        val label = distributedId.substringBeforeLast('.')
        val nodeId = distributedId.substringAfterLast('.')
        val icFp = DnisCrypto.domainHash("ElysiumX2/DNIS/SiteIdentity/v1", edPubPem, pqcPubHex)
        val leaseSetHashHex = buildEncryptedLeaseSetHashHex(distributedId, icFp, hop.hopId, now)
        val zkProof = createZkLivenessProof(edPubPem, edPriv, pqcPubHex, distributedId, now)
        val info = JSONObject()
            .put("distributedId", distributedId)
            .put("label", label)
            .put("nodeId", nodeId)
            .put("classicalPublicKeyPem", edPubPem)
            .put("pqcPublicKeyHex", pqcPubHex)
            .put(
                "garlicHop",
                JSONObject()
                    .put("hopId", hop.hopId)
                    .put("x25519PublicKeyPem", hop.x25519PubPem)
                    .put("mlKem768PublicKeyHex", hop.mlKemPubSpkiHex),
            )
            .put("leaseSetHashHex", leaseSetHashHex)
            .put("leaseCount", LEASE_COUNT)
            .put("hostedAddresses", JSONArray().put(distributedId))
            .put("issuedAt", now)
            .put("expiresAt", now + LEASE_TTL_MS)
            .put("advertisedEndpoint", advertisedEndpoint)
            .put("identitySource", "self-generated")
            .put("subProtocols", JSONObject().put("site", true).put("irc", true).put("gopher", false))
            .put("zkDiscoverable", zkDiscoverable)
            .put("zkLiveness", zkProof)
            .put("registrationTokenFingerprint", regTokenFp)
        if (ircHostAddress.isNotBlank()) info.put("ircNetworkId", ircHostAddress)
        val sig = signFn(canonicalLeaseTranscript(info, useWireOrder = true))
        return JSONObject().put("nodeInfo", info).put("signature", sig)
    }

    fun ceremonyDelegationTranscript(
        canonicalAddress: String,
        daemonClassicalPublicKeyPem: String,
        daemonPqcPublicKeyHex: String,
        preserveCase: Boolean = true,
    ): ByteArray {
        val addrKey = if (preserveCase) DnisAddress.normalizeCanonicalKey(canonicalAddress) else DnisAddress.normalizeCanonicalKey(canonicalAddress)
        return DnisCrypto.domainHash(
            "ElysiumX2/DNIS/CeremonyDelegation/v1",
            addrKey,
            daemonClassicalPublicKeyPem,
            daemonPqcPublicKeyHex.lowercase(),
        )
    }

    /**
     * Verify that the advertised DNIS address is bound to the lease's signing keys:
     * either directly derived from the lease signing keys, or authorized by a ceremony binding
     * (ceremony-keypair or ceremony-delegation) with valid ceremony evidence and hybrid signature.
     */
    fun verifyLeaseIdentityBinding(info: JSONObject): Boolean {
        val distId = info.optString("distributedId", "")
        val parsed = DnisAddress.parse(distId) ?: return false
        val label = info.optString("label", "")
        val nodeId = info.optString("nodeId", "")
        if (label.isNotEmpty() && !label.equals(parsed.label, ignoreCase = true)) return false
        if (nodeId.isNotEmpty() && nodeId != parsed.nodeIdB58) return false
        val edPub = info.optString("classicalPublicKeyPem", "")
        val pqcPub = info.optString("pqcPublicKeyHex", "")
        if (verifySiteIdentityBinding(parsed.canonical, edPub, pqcPub)) return true

        val source = info.optString("identitySource", "")
        if (source != "ceremony-keypair" && source != "ceremony-delegation") return false
        val b = info.optJSONObject("identityBinding") ?: return false
        if (b.optString("kind", "") != "ceremony-delegation") return false
        if (!DnisAddress.sameCanonical(b.optString("canonicalAddress", ""), parsed.canonical)) return false
        val cerEdPub = b.optString("ceremonyClassicalPublicKeyPem", "")
        val cerPqcPub = b.optString("ceremonyPqcPublicKeyHex", "")
        if (cerEdPub.isBlank() || cerPqcPub.isBlank()) return false

        // Verify ceremony evidence binds the ceremony keys to parsed.canonical
        val ev = b.optJSONObject("ceremonyEvidence") ?: return false
        val evAddr = ev.optString("distributedId", "")
        if (!DnisAddress.sameCanonical(evAddr, parsed.canonical)) return false
        val evEdPub = ev.optString("containerPublicKeyPem", "")
        val evPqcPub = ev.optString("containerPqcPublicKeyHex", "")
        if (evEdPub != cerEdPub || !evPqcPub.equals(cerPqcPub, ignoreCase = true)) return false

        if (source == "ceremony-keypair") {
            if (cerEdPub != edPub || !cerPqcPub.equals(pqcPub, ignoreCase = true)) return false
        } else {
            // A delegation from the daemon key to itself is not a ceremony authorization
            if (cerEdPub == edPub && cerPqcPub.equals(pqcPub, ignoreCase = true)) return false
        }
        val bSig = b.optJSONObject("signature") ?: return false
        return InAppDnisDaemon.verifyExternalHybridMlDsa65(
            ceremonyDelegationTranscript(parsed.canonical, edPub, pqcPub, preserveCase = true),
            bSig,
            cerEdPub,
            cerPqcPub,
        ) || InAppDnisDaemon.verifyExternalHybridMlDsa65(
            ceremonyDelegationTranscript(parsed.canonical, edPub, pqcPub, preserveCase = false),
            bSig,
            cerEdPub,
            cerPqcPub,
        )
    }

    fun verifySignedPeerLeaseRecord(record: JSONObject?, nowMs: Long = System.currentTimeMillis()): Boolean {
        return try {
            val info = record?.optJSONObject("nodeInfo") ?: return false
            val sig = record.optJSONObject("signature") ?: return false
            if (info.optLong("expiresAt", 0L) < nowMs - 30_000L) return false
            val distId = info.optString("distributedId", "")
            val edPub = info.optString("classicalPublicKeyPem", "")
            val pqcPub = info.optString("pqcPublicKeyHex", "")
            if (!verifyLeaseIdentityBinding(info)) return false
            val hop = info.optJSONObject("garlicHop") ?: return false
            val mlKemPub = hop.optString("mlKem768PublicKeyHex", "").lowercase()
            if (mlKemPub.length != ML_KEM_768_SPKI_BYTES * 2 || !mlKemPub.startsWith(ML_KEM_768_SPKI_PREFIX_HEX)) return false
            if (pqcPub.length != 1974 * 2 || !pqcPub.lowercase().startsWith(InAppDnisDaemon.ML_DSA_65_SPKI_PREFIX_HEX)) return false
            val zk = info.optJSONObject("zkLiveness") ?: return false
            if (!verifyZkLivenessProof(zk, edPub, pqcPub, distId, nowMs)) return false
            InAppDnisDaemon.verifyExternalHybridMlDsa65(canonicalLeaseTranscript(info, useWireOrder = false), sig, edPub, pqcPub) ||
                InAppDnisDaemon.verifyExternalHybridMlDsa65(canonicalLeaseTranscript(info, useWireOrder = true), sig, edPub, pqcPub)
        } catch (_: Exception) {
            false
        }
    }

    fun canonicalResponseTranscript(clove: JSONObject): ByteArray {
        val bodyBytes = Base64.getDecoder().decode(clove.optString("bodyBase64", ""))
        val hdrObj = clove.optJSONObject("headers") ?: JSONObject()
        val sortedKeys = hdrObj.keys().asSequence().toList().sorted()
        val hdrStr = sortedKeys.joinToString("\n") { k -> k.lowercase() + ":" + hdrObj.optString(k, "") }
        val headersHash = DnisCrypto.sha3_256(DnisCrypto.utf8(hdrStr))
        val bodyHash = DnisCrypto.sha3_256(bodyBytes)
        return DnisCrypto.domainHash(
            "ElysiumX2/DNIS/GarlicHttpResponse/v1",
            clove.getString("requestId"),
            clove.getString("distributedId"),
            clove.getString("method").uppercase(),
            clove.getString("path"),
            clove.getInt("statusCode").toString(),
            headersHash,
            bodyHash,
            clove.getLong("timestamp").toString(),
        )
    }

    fun verifySignedGarlicResponseClove(
        clove: JSONObject,
        expectedDistributedId: String,
        peer: VerifiedPeerEntry,
        expectedRequestId: String? = null,
        expectedMethod: String? = null,
        expectedPath: String? = null,
    ): Boolean {
        return try {
            val sig = clove.optJSONObject("signature") ?: return false
            val distId = clove.optString("distributedId", "")
            if (!DnisAddress.sameCanonical(distId, expectedDistributedId)) return false
            if (expectedRequestId != null && clove.optString("requestId", "") != expectedRequestId) return false
            if (expectedMethod != null && !clove.optString("method", "").equals(expectedMethod, ignoreCase = true)) return false
            if (expectedPath != null && clove.optString("path", "") != expectedPath) return false
            if (clove.optString("classicalPublicKeyPem") != peer.classicalPubPem) return false
            if (!clove.optString("pqcPublicKeyHex").equals(peer.pqcPubHex, ignoreCase = true)) return false
            val transcript = canonicalResponseTranscript(clove)
            InAppDnisDaemon.verifyExternalHybridMlDsa65(transcript, sig, peer.classicalPubPem, peer.pqcPubHex)
        } catch (_: Exception) {
            false
        }
    }

    fun mergePeerDirectory(directory: JSONObject, ownCanonicalAddress: String, onVerified: (String, String) -> Unit) {
        fun tryAdd(endpointHint: String?, rec: JSONObject?) {
            if (rec == null) return
            if (!verifySignedPeerLeaseRecord(rec)) return
            val info = rec.getJSONObject("nodeInfo")
            val distId = info.getString("distributedId")
            if (DnisAddress.sameCanonical(distId, ownCanonicalAddress)) return
            val ep = info.optString("advertisedEndpoint", "").ifBlank { endpointHint.orEmpty() }.trimEnd('/')
            if (!ep.startsWith("http://") && !ep.startsWith("https://")) return
            val hop = info.getJSONObject("garlicHop")
            val entry = VerifiedPeerEntry(
                endpoint = ep,
                record = rec,
                nodeInfo = info,
                distributedId = distId,
                hopId = hop.getString("hopId"),
                x25519PubPem = hop.getString("x25519PublicKeyPem"),
                mlKemPubHex = hop.getString("mlKem768PublicKeyHex"),
                classicalPubPem = info.getString("classicalPublicKeyPem"),
                pqcPubHex = info.getString("pqcPublicKeyHex"),
            )
            knownPeersByAddress[DnisAddress.normalizeCanonicalKey(distId)] = entry
            val ircId = info.optString("ircNetworkId", "")
            if (ircId.isNotBlank()) knownPeersByAddress[DnisAddress.normalizeCanonicalKey(ircId)] = entry
            onVerified(distId, ep)
        }
        tryAdd(directory.optString("advertisedEndpoint", ""), directory.optJSONObject("self"))
        val arr = directory.optJSONArray("knownPeers") ?: return
        for (i in 0 until arr.length()) {
            val item = arr.optJSONObject(i) ?: continue
            tryAdd(item.optString("endpoint", ""), item.optJSONObject("record"))
        }
    }

    fun buildPeerDirectory(selfRecord: JSONObject?, advertisedEndpoint: String): JSONObject {
        val knownArr = JSONArray()
        for ((_, peer) in knownPeersByAddress) {
            knownArr.put(JSONObject().put("endpoint", peer.endpoint).put("record", peer.record))
        }
        val out = JSONObject().put("self", selfRecord ?: JSONObject.NULL).put("knownPeers", knownArr)
        if (advertisedEndpoint.isNotBlank()) out.put("advertisedEndpoint", advertisedEndpoint)
        return out
    }

    fun syncWithPeer(
        endpoint: String,
        selfDirectory: JSONObject,
        ownCanonicalAddress: String,
        onVerified: (String, String) -> Unit,
    ): Boolean {
        val clean = endpoint.trim().trimEnd('/')
        if (!clean.startsWith("http://") && !clean.startsWith("https://")) return false
        configuredPeerEndpoints.add(clean)
        return try {
            val conn = (URL(clean + "/dnis-peer/gossip").openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                connectTimeout = 5000
                readTimeout = 10000
                doOutput = true
                setRequestProperty("Content-Type", "application/json; charset=utf-8")
            }
            conn.outputStream.use { it.write(selfDirectory.toString().toByteArray(Charsets.UTF_8)) }
            val code = conn.responseCode
            val body = (if (code >= 400) conn.errorStream else conn.inputStream)?.readBytes() ?: ByteArray(0)
            conn.disconnect()
            if (code !in 200..299) return false
            val incoming = JSONObject(String(body, Charsets.UTF_8))
            mergePeerDirectory(incoming, ownCanonicalAddress, onVerified)
            true
        } catch (_: Exception) {
            false
        }
    }

    fun fetchRemoteGarlic(
        targetAddress: String,
        method: String,
        pathWithQuery: String,
        headers: Map<String, String>,
        body: ByteArray,
        service: String = "site",
        relayDepth: Int = 0,
        forcedRequestId: String? = null,
    ): GarlicHttpResult {
        if (relayDepth >= MAX_RELAY_HOPS) {
            return GarlicHttpResult(502, mapOf("content-type" to "application/json"), JSONObject().put("ok", false).put("error", "Garlic relay hop limit exceeded").toString().toByteArray(), false)
        }
        val normTarget = DnisAddress.normalizeCanonicalKey(targetAddress)
        val peer = knownPeersByAddress[normTarget]
            ?: return GarlicHttpResult(404, mapOf("content-type" to "application/json"), JSONObject().put("ok", false).put("error", "Node address " + normTarget + " not reachable (fail-closed for this target only)").toString().toByteArray(), false)

        val requestId = forcedRequestId ?: DnisCrypto.hex(ByteArray(16).also { DnisCrypto.random.nextBytes(it) })
        val replyHop = createGarlicHop("reply-" + requestId)
        val hdrObj = JSONObject()
        for ((k, v) in headers) hdrObj.put(k, v)
        if (relayDepth > 0) hdrObj.put("x-dnis-relay-hops", relayDepth.toString())

        val reqClove = JSONObject()
            .put("requestId", requestId)
            .put("targetAddress", targetAddress)
            .put("method", method.uppercase())
            .put("path", pathWithQuery)
            .put("headers", hdrObj)
            .put("bodyBase64", Base64.getEncoder().encodeToString(body))
            .put("service", service)
            .put("replyPublicKeyPem", replyHop.x25519PubPem)
            .put("replyMlKemPublicKeyHex", replyHop.mlKemPubSpkiHex)
            .put("timestamp", System.currentTimeMillis())

        return try {
            val env = encryptGarlicEnvelope(
                reqClove.toString(),
                peer.x25519PubPem,
                peer.mlKemPubHex,
                peer.hopId,
                "dnis-http-request",
            )
            val conn = (URL(peer.endpoint + "/dnis-peer/garlic").openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                connectTimeout = 5000
                readTimeout = 15000
                doOutput = true
                setRequestProperty("Content-Type", "application/json; charset=utf-8")
            }
            conn.outputStream.use { it.write(env.toString().toByteArray(Charsets.UTF_8)) }
            val code = conn.responseCode
            val respBytes = (if (code >= 400) conn.errorStream else conn.inputStream)?.readBytes() ?: ByteArray(0)
            conn.disconnect()
            if (code !in 200..299) {
                return GarlicHttpResult(502, mapOf("content-type" to "application/json"), JSONObject().put("ok", false).put("error", "Garlic peer returned HTTP " + code).toString().toByteArray(), false)
            }
            val encResp = JSONObject(String(respBytes, Charsets.UTF_8))
            val respClove = decryptGarlicEnvelope(encResp, replyHop.x25519PrivRaw, replyHop.mlKemPriv, "dnis-http-response:" + requestId)
            if (!verifySignedGarlicResponseClove(respClove, normTarget, peer, expectedRequestId = requestId, expectedMethod = method, expectedPath = pathWithQuery)) {
                return GarlicHttpResult(502, mapOf("content-type" to "application/json"), JSONObject().put("ok", false).put("error", "Garlic response ML-DSA-65 signature or request binding verification failed (fail-closed)").toString().toByteArray(), false)
            }
            val outHeaders = LinkedHashMap<String, String>()
            val rh = respClove.optJSONObject("headers")
            if (rh != null) {
                for (k in rh.keys()) outHeaders[k] = rh.optString(k, "")
            }
            val outBody = Base64.getDecoder().decode(respClove.optString("bodyBase64", ""))
            GarlicHttpResult(respClove.getInt("statusCode"), outHeaders, outBody, verified = true, relayedHops = relayDepth + 1, signedClove = respClove)
        } catch (e: Exception) {
            GarlicHttpResult(502, mapOf("content-type" to "application/json"), JSONObject().put("ok", false).put("error", "Garlic transport failed for " + targetAddress + ": " + e.message).toString().toByteArray(), false)
        }
    }

    private fun hexDecode(hex: String): ByteArray {
        val clean = hex.trim()
        require(clean.length % 2 == 0) { "Odd hex length" }
        val out = ByteArray(clean.length / 2)
        for (i in out.indices) {
            out[i] = clean.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
        return out
    }

    private fun concat(vararg arrays: ByteArray): ByteArray {
        val total = arrays.sumOf { it.size }
        val out = ByteArray(total)
        var off = 0
        for (a in arrays) {
            System.arraycopy(a, 0, out, off, a.size)
            off += a.size
        }
        return out
    }
}
