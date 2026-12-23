package org.elysiumx2.browser.pqc

import java.util.Base64
import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPublicKeyParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSASigner
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec

object HybridSig {
    const val CERTBOT_SIG_ALG = "ECDSA-P256-SHA256+ML-DSA-65"
    private val P256_N = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)
    private val P256_HALF_N = P256_N.shiftRight(1)

    fun decodeKey(text: String?): ByteArray? {
        if (text.isNullOrBlank()) return null
        val clean = text.trim()
        return try {
            if (clean.matches(Regex("^[0-9a-fA-F]+$")) && clean.length % 2 == 0) WrapRuntime.fromHex(clean)
            else Base64.getDecoder().decode(clean)
        } catch (_: Exception) {
            null
        }
    }

    fun uncompressed(publicKey: ByteArray): ByteArray? {
        return try {
            if (publicKey.size == 65 && publicKey[0] == 4.toByte()) return publicKey
            if (publicKey.size != 33 || (publicKey[0] != 2.toByte() && publicKey[0] != 3.toByte())) return null
            val params = org.bouncycastle.jce.ECNamedCurveTable.getParameterSpec("secp256r1")
            val point = params.curve.decodePoint(publicKey).normalize()
            fun coord(value: ByteArray): ByteArray = if (value.size >= 32) value.copyOfRange(value.size - 32, value.size) else ByteArray(32 - value.size) + value
            byteArrayOf(4) + coord(point.affineXCoord.encoded) + coord(point.affineYCoord.encoded)
        } catch (_: Exception) {
            null
        }
    }

    fun compressed(publicKey: ByteArray): ByteArray? {
        val uncompressed = uncompressed(publicKey) ?: return null
        val prefix = if ((uncompressed[64].toInt() and 1) == 1) 3.toByte() else 2.toByte()
        return byteArrayOf(prefix) + uncompressed.copyOfRange(1, 33)
    }

    fun isLowS(signature: ByteArray): Boolean {
        if (signature.size != 64) return false
        val r = BigInteger(1, signature.copyOfRange(0, 32))
        val s = BigInteger(1, signature.copyOfRange(32, 64))
        return r > BigInteger.ZERO && r < P256_N && s > BigInteger.ZERO && s <= P256_HALF_N
    }

    fun verifyEcdsa(publicKey: ByteArray, message: ByteArray, signatureB64: String): Boolean {
        return try {
            val uncompressed = uncompressed(publicKey) ?: return false
            val parameters = AlgorithmParameters.getInstance("EC")
            parameters.init(ECGenParameterSpec("secp256r1"))
            val spec = parameters.getParameterSpec(ECParameterSpec::class.java)
            val point = ECPoint(BigInteger(1, uncompressed.copyOfRange(1, 33)), BigInteger(1, uncompressed.copyOfRange(33, 65)))
            val key = KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(point, spec))
            val raw = Base64.getDecoder().decode(signatureB64)
            val der = if (raw.size == 64) p1363ToDer(raw) else raw
            val verifier = Signature.getInstance("SHA256withECDSA")
            verifier.initVerify(key)
            verifier.update(message)
            verifier.verify(der)
        } catch (_: Exception) {
            false
        }
    }

    fun verifyEcdsaP1363LowS(publicKey: ByteArray, message: ByteArray, signatureB64: String): Boolean {
        return try {
            val raw = Base64.getDecoder().decode(signatureB64)
            isLowS(raw) && verifyEcdsa(publicKey, message, signatureB64)
        } catch (_: Exception) {
            false
        }
    }

    fun verifyMlDsa(publicKey: ByteArray, message: ByteArray, signatureB64: String): Boolean {
        return try {
            val signature = Base64.getDecoder().decode(signatureB64)
            if (signature.size != 3309 || publicKey.size != 1952) return false
            val signer = MLDSASigner()
            signer.init(false, MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65, publicKey))
            signer.update(message, 0, message.size)
            signer.verifySignature(signature)
        } catch (_: Exception) {
            false
        }
    }

    fun verifyHybrid(message: ByteArray, ecdsaSig: String?, mldsaSig: String?, sigAlg: String?, ecdsaPk: ByteArray?, mldsaPk: ByteArray?): Boolean {
        if (ecdsaSig.isNullOrBlank() || ecdsaPk == null) return false
        if (!verifyEcdsa(ecdsaPk, message, ecdsaSig)) return false
        val alg = (sigAlg ?: "").lowercase()
        val wants = !mldsaSig.isNullOrBlank() || alg.contains("ml-dsa") || alg.contains("mldsa")
        if (!wants) return true
        if (mldsaSig.isNullOrBlank() || mldsaPk == null) return false
        return verifyMlDsa(mldsaPk, message, mldsaSig)
    }

    fun verifyCertbotHybrid(message: ByteArray, ecdsaSig: String?, mldsaSig: String?, sigAlg: String?, ecdsaPk: ByteArray?, mldsaPk: ByteArray?): Boolean {
        if (sigAlg != CERTBOT_SIG_ALG || ecdsaSig.isNullOrBlank() || mldsaSig.isNullOrBlank() || ecdsaPk == null || mldsaPk == null) return false
        if (!verifyEcdsaP1363LowS(ecdsaPk, message, ecdsaSig)) return false
        return verifyMlDsa(mldsaPk, message, mldsaSig)
    }

    private fun p1363ToDer(raw: ByteArray): ByteArray {
        fun intBytes(src: ByteArray): ByteArray {
            var i = 0
            while (i < src.size - 1 && src[i] == 0.toByte()) i++
            var out = src.copyOfRange(i, src.size)
            if (out[0] < 0) out = byteArrayOf(0) + out
            return out
        }
        val r = intBytes(raw.copyOfRange(0, 32))
        val s = intBytes(raw.copyOfRange(32, 64))
        val body = byteArrayOf(0x02, r.size.toByte()) + r + byteArrayOf(0x02, s.size.toByte()) + s
        return byteArrayOf(0x30, body.size.toByte()) + body
    }
}
