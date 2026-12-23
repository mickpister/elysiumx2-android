package org.elysiumx2.browser.pqc

import org.bouncycastle.jce.ECNamedCurveTable
import java.math.BigInteger

object Schnorr {
    private val spec = ECNamedCurveTable.getParameterSpec("secp256r1")

    fun verify(childPk: ByteArray, nonce: ByteArray, r: ByteArray, sBytes: ByteArray): Boolean {
        return try {
            if (childPk.size != 65 || r.size != 65 || childPk[0] != 4.toByte() || r[0] != 4.toByte()) return false
            val point = spec.curve.decodePoint(childPk).normalize()
            val commitment = spec.curve.decodePoint(r).normalize()
            val s = BigInteger(1, sBytes)
            if (s <= BigInteger.ZERO || s >= spec.n) return false
            val challenge = BigInteger(1, PqcCrypto.sha3(r + childPk + nonce)).mod(spec.n)
            val left = spec.g.multiply(s).normalize()
            val right = commitment.add(point.multiply(challenge)).normalize()
            left.affineXCoord.toBigInteger() == right.affineXCoord.toBigInteger() &&
                left.affineYCoord.toBigInteger() == right.affineYCoord.toBigInteger()
        } catch (_: Exception) {
            false
        }
    }

    fun verifyCertbot(
        rBytes: ByteArray,
        yBytes: ByteArray,
        sBytes: ByteArray,
        pkTls: ByteArray,
        challengeBytes: ByteArray,
        sidBytes: ByteArray,
    ): Boolean {
        return try {
            if (rBytes.size != 33 || yBytes.size != 33 || sBytes.size != 32) return false
            val commitment = spec.curve.decodePoint(rBytes).normalize()
            val point = spec.curve.decodePoint(yBytes).normalize()
            val s = BigInteger(1, sBytes)
            if (s <= BigInteger.ZERO || s >= spec.n) return false
            val material = rBytes + yBytes + pkTls + challengeBytes + sidBytes + "ELYSIUMX2-ZK-POK-V2".toByteArray()
            val e = BigInteger(1, PqcCrypto.sha3(material)).mod(spec.n)
            if (e == BigInteger.ZERO) return false
            val left = spec.g.multiply(s).normalize()
            val right = commitment.add(point.multiply(e)).normalize()
            left.affineXCoord.toBigInteger() == right.affineXCoord.toBigInteger() &&
                left.affineYCoord.toBigInteger() == right.affineYCoord.toBigInteger()
        } catch (_: Exception) {
            false
        }
    }
}
