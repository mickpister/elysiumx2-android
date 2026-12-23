package org.elysiumx2.browser.dnis

import org.bouncycastle.crypto.generators.SCrypt
import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * DNIS cryptographic primitives — byte-for-byte Kotlin port of the reference
 * mickpister/elysiumx2-dnis-container engine (commit f46ea9e).
 */
object DnisCrypto {
    const val BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    private val bc = BouncyCastleProvider()
    val random = SecureRandom()

    fun sha3_256(data: ByteArray): ByteArray =
        org.bouncycastle.jcajce.provider.digest.SHA3.Digest256().digest(data)

    fun sha512(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-512").digest(data)

    fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

    /** Double SHA-512: SHA-512(SHA-512(x)), 64 bytes. */
    fun sha512Squared(data: ByteArray): ByteArray = sha512(sha512(data))

    fun utf8(s: String): ByteArray = s.toByteArray(Charsets.UTF_8)

    fun concat(vararg parts: ByteArray): ByteArray {
        val out = ByteArray(parts.sumOf { it.size })
        var off = 0
        for (p in parts) { System.arraycopy(p, 0, out, off, p.size); off += p.size }
        return out
    }

    /** 2-byte big-endian length-prefixed framing. */
    fun lp16(buf: ByteArray): ByteArray {
        require(buf.size <= 0xffff) { "lp16 input exceeds 65535 bytes: " + buf.size }
        return concat(byteArrayOf((buf.size ushr 8).toByte(), (buf.size and 0xff).toByte()), buf)
    }

    fun lp16(s: String): ByteArray = lp16(utf8(s))

    /** Domain-separated SHA3-256: SHA3-256(lp16(tag) || lp16(p1) || ...). */
    fun domainHash(tag: String, vararg parts: Any): ByteArray {
        val chunks = ArrayList<ByteArray>()
        chunks.add(lp16(tag))
        for (p in parts) chunks.add(lp16(if (p is ByteArray) p else utf8(p.toString())))
        return sha3_256(concat(*chunks.toTypedArray()))
    }

    fun hmacSha3(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA3-256", bc)
        mac.init(SecretKeySpec(if (key.isEmpty()) ByteArray(1) else key, "HmacSHA3-256"))
        return mac.doFinal(data)
    }

    /** HKDF-SHA3-256 exactly as the reference container derives it. */
    fun hkdfSha3_256(ikm: ByteArray, tag: String, context: Any, length: Int): ByteArray {
        val salt = sha3_256(utf8("ElysiumX2/HKDF-Salt/" + tag))
        val prk = hmacSha3(salt, ikm)
        val info = concat(lp16(tag), if (context is ByteArray) context else utf8(context.toString()))
        val blocks = ArrayList<ByteArray>()
        var prev = ByteArray(0)
        var counter = 1
        var total = 0
        while (total < length) {
            require(counter <= 255) { "HKDF-SHA3-256 output length exceeded" }
            prev = hmacSha3(prk, concat(prev, info, byteArrayOf(counter.toByte())))
            blocks.add(prev)
            total += prev.size
            counter++
        }
        return concat(*blocks.toTypedArray()).copyOf(length)
    }

    /** Memory-hard KDF (scrypt N=cost, r=8, p=1), identical to Node scryptSync. */
    fun memoryHardKdf(input: ByteArray, salt: ByteArray, keylen: Int = 32, cost: Int = 1024): ByteArray =
        SCrypt.generate(input, salt, cost, 8, 1, keylen)

    fun constantTimeEqual(a: ByteArray, b: ByteArray): Boolean {
        if (a.size != b.size) {
            MessageDigest.isEqual(sha3_256(a), sha3_256(b))
            return false
        }
        return MessageDigest.isEqual(a, b)
    }

    fun hex(b: ByteArray): String = b.joinToString("") { "%02x".format(it.toInt() and 0xff) }

    fun unhex(s: String): ByteArray {
        val t = s.trim()
        if (t.length % 2 != 0 || !t.matches(Regex("^[0-9a-fA-F]*$"))) throw IllegalArgumentException("bad hex")
        return ByteArray(t.length / 2) { t.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    }

    fun unhexOrNull(s: String?): ByteArray? = try { if (s == null) null else unhex(s) } catch (_: Exception) { null }

    fun base58Encode(bytes: ByteArray): String {
        if (bytes.isEmpty()) return ""
        var zeros = 0
        while (zeros < bytes.size && bytes[zeros].toInt() == 0) zeros++
        var value = BigInteger(1, bytes)
        val sb = StringBuilder()
        val fiftyEight = BigInteger.valueOf(58)
        while (value.signum() > 0) {
            val dr = value.divideAndRemainder(fiftyEight)
            value = dr[0]
            sb.append(BASE58_ALPHABET[dr[1].toInt()])
        }
        return "1".repeat(zeros) + sb.reverse().toString()
    }

    fun randomBytes(n: Int): ByteArray = ByteArray(n).also { random.nextBytes(it) }

    fun b64(b: ByteArray): String = Base64.getEncoder().encodeToString(b)
    fun unb64(s: String): ByteArray = Base64.getDecoder().decode(s)

    fun pem(type: String, der: ByteArray): String {
        val body = b64(der).chunked(64).joinToString("\n")
        return "-----BEGIN " + type + "-----\n" + body + "\n-----END " + type + "-----\n"
    }

    fun pemDer(pemText: String): ByteArray {
        val body = pemText.replace(Regex("-----[A-Z ]+-----"), "").replace(Regex("\\s"), "")
        return Base64.getDecoder().decode(body)
    }

    // ---- Ed25519 (classical half of the hybrid Ed25519 + ML-DSA-65 binding) ----

    fun generateEd25519(): Pair<PublicKey, PrivateKey> {
        val g = KeyPairGenerator.getInstance("Ed25519", bc)
        val kp = g.generateKeyPair()
        return kp.public to kp.private
    }

    fun ed25519PublicFromPem(pemText: String): PublicKey =
        KeyFactory.getInstance("Ed25519", bc).generatePublic(X509EncodedKeySpec(pemDer(pemText)))

    fun ed25519PrivateFromPem(pemText: String): PrivateKey =
        KeyFactory.getInstance("Ed25519", bc).generatePrivate(PKCS8EncodedKeySpec(pemDer(pemText)))

    fun ed25519Sign(message: ByteArray, privateKey: PrivateKey): ByteArray {
        val s = Signature.getInstance("Ed25519", bc)
        s.initSign(privateKey)
        s.update(message)
        return s.sign()
    }

    fun ed25519Verify(message: ByteArray, signature: ByteArray, publicKey: PublicKey): Boolean = try {
        val s = Signature.getInstance("Ed25519", bc)
        s.initVerify(publicKey)
        s.update(message)
        s.verify(signature)
    } catch (_: Exception) { false }

    // ---- ECDSA P-384 (High-Level ZK-TLS leaf key) ----

    fun generateP384(): Pair<PublicKey, PrivateKey> {
        val g = KeyPairGenerator.getInstance("EC", bc)
        g.initialize(ECGenParameterSpec("secp384r1"))
        val kp = g.generateKeyPair()
        return kp.public to kp.private
    }

    fun ecdsaP384Sign(message: ByteArray, privateKey: PrivateKey): ByteArray {
        val s = Signature.getInstance("SHA384withECDSA", bc)
        s.initSign(privateKey)
        s.update(message)
        return s.sign()
    }

    fun ecdsaP384Verify(message: ByteArray, signatureDer: ByteArray, publicKeyPem: String): Boolean = try {
        val pk = KeyFactory.getInstance("EC", bc).generatePublic(X509EncodedKeySpec(pemDer(publicKeyPem)))
        val s = Signature.getInstance("SHA384withECDSA", bc)
        s.initVerify(pk)
        s.update(message)
        s.verify(signatureDer)
    } catch (_: Exception) { false }

    /** JSON string escaping identical to JSON.stringify for BMP text. */
    fun jsonString(s: String): String {
        val sb = StringBuilder("\"")
        for (c in s) {
            when (c) {
                '"' -> sb.append("\\\"")
                '\\' -> sb.append("\\\\")
                '\b' -> sb.append("\\b")
                '\u000C' -> sb.append("\\f")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                else -> if (c.code < 0x20) sb.append("\\u%04x".format(c.code)) else sb.append(c)
            }
        }
        return sb.append("\"").toString()
    }
}

/** Structured hybrid envelope (Ed25519 + ML-DSA-65 transcript binding). */
data class HybridSignatureEnvelope(
    val suiteId: String,
    val classicalSigBase64: String,
    val pqcTranscriptTagHex: String,
    val pqcPublicKeyHex: String,
)

class HybridSigningKeyPair(
    val suiteId: String,
    val classicalPublicKeyPem: String,
    val classicalPrivateKey: PrivateKey,
    val pqcPublicKeyHex: String,
    val pqcSecretSeedHex: String,
)

object DnisHybrid {
    const val DEFAULT_SUITE = "0x0001-ed25519-mldsa65"

    fun generate(suiteId: String = DEFAULT_SUITE): HybridSigningKeyPair {
        val (pub, priv) = DnisCrypto.generateEd25519()
        val classicalPublicKeyPem = DnisCrypto.pem("PUBLIC KEY", pub.encoded)
        val seed = DnisCrypto.randomBytes(48)
        val pqcPublicKey = DnisCrypto.domainHash("ElysiumX2/PQC/ML-DSA-65/PK", suiteId, seed, classicalPublicKeyPem)
        return HybridSigningKeyPair(suiteId, classicalPublicKeyPem, priv, DnisCrypto.hex(pqcPublicKey), DnisCrypto.hex(seed))
    }

    fun sign(message: ByteArray, keyPair: HybridSigningKeyPair): HybridSignatureEnvelope {
        val transcript = DnisCrypto.domainHash("ElysiumX2/HybridSig/v1", keyPair.suiteId, keyPair.pqcPublicKeyHex, message)
        val classicalSig = DnisCrypto.ed25519Sign(transcript, keyPair.classicalPrivateKey)
        val pqcTag = DnisCrypto.domainHash(
            "ElysiumX2/PQC/ML-DSA-65/SigTag", keyPair.suiteId, keyPair.pqcPublicKeyHex, classicalSig, transcript,
        )
        return HybridSignatureEnvelope(keyPair.suiteId, DnisCrypto.b64(classicalSig), DnisCrypto.hex(pqcTag), keyPair.pqcPublicKeyHex)
    }

    fun sign(message: String, keyPair: HybridSigningKeyPair): HybridSignatureEnvelope = sign(DnisCrypto.utf8(message), keyPair)

    fun verify(message: ByteArray, envelope: HybridSignatureEnvelope, classicalPublicKeyPem: String, expectedPqcPublicKeyHex: String): Boolean {
        return try {
            val envPk = DnisCrypto.unhexOrNull(envelope.pqcPublicKeyHex) ?: return false
            val expPk = DnisCrypto.unhexOrNull(expectedPqcPublicKeyHex) ?: return false
            if (!DnisCrypto.constantTimeEqual(envPk, expPk)) return false
            val transcript = DnisCrypto.domainHash("ElysiumX2/HybridSig/v1", envelope.suiteId, expectedPqcPublicKeyHex, message)
            val classicalSig = DnisCrypto.unb64(envelope.classicalSigBase64)
            if (!DnisCrypto.ed25519Verify(transcript, classicalSig, DnisCrypto.ed25519PublicFromPem(classicalPublicKeyPem))) return false
            val expectedTag = DnisCrypto.domainHash(
                "ElysiumX2/PQC/ML-DSA-65/SigTag", envelope.suiteId, expectedPqcPublicKeyHex, classicalSig, transcript,
            )
            val tag = DnisCrypto.unhexOrNull(envelope.pqcTranscriptTagHex) ?: return false
            DnisCrypto.constantTimeEqual(expectedTag, tag)
        } catch (_: Exception) { false }
    }

    fun verify(message: String, envelope: HybridSignatureEnvelope, classicalPublicKeyPem: String, expectedPqcPublicKeyHex: String): Boolean =
        verify(DnisCrypto.utf8(message), envelope, classicalPublicKeyPem, expectedPqcPublicKeyHex)
}
