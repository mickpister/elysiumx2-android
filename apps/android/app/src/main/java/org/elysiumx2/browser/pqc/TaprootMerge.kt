package org.elysiumx2.browser.pqc

import org.json.JSONObject
import java.math.BigInteger
import java.security.MessageDigest

data class TaprootMergeObserved(
    val domain: String,
    val ipv4: String = "",
    val ipv6: String = "",
    val port: Int,
    val pqcMldsa65PubSha256: String,
    val pqcMlkem768PubSha256: String,
    val liveLeafPubKeyHex: String,
)

data class TaprootMergeResult(
    val valid: Boolean,
    val reason: String?,
    val computedMergedHex: String? = null,
    val tweakHex: String? = null,
)

/**
 * F14: Reverse-compatible Taproot-style ECDSA P-384 curve merge verifier (ELYSIUMX2-MERGE-V1).
 * Verifies Q0 + SHA-384(transcript) * G == Q_TLS == merged_public_key_q_hex on NIST P-384.
 */
object TaprootMerge {
    const val SCHEME = "ELYSIUMX2-MERGE-V1"
    const val CURVE = "secp384r1"
    const val CURVE_FAIL_REASON =
        "curve check failed: Q0 + t(domain, IP, port, PQC keys)*G does not equal the live TLS leaf public key (domain/IP/port/PQC mismatch or tampered key)"

    private val P = BigInteger("fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff", 16)
    private val A = P.subtract(BigInteger.valueOf(3))
    private val B = BigInteger("b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef", 16)
    private val N = BigInteger("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973", 16)
    private val GX = BigInteger("aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7", 16)
    private val GY = BigInteger("3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f", 16)
    private val THREE = BigInteger.valueOf(3)
    private val TWO = BigInteger.valueOf(2)

    private val P384_SPKI_PREFIX = byteArrayOf(
        0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86.toByte(), 0x48, 0xce.toByte(), 0x3d,
        0x02, 0x01, 0x06, 0x05, 0x2b, 0x81.toByte(), 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
    )

    private data class Point(val x: BigInteger, val y: BigInteger)

    private fun isOnCurve(pt: Point): Boolean {
        if (pt.x.signum() < 0 || pt.x >= P || pt.y.signum() < 0 || pt.y >= P) return false
        val lhs = pt.y.multiply(pt.y).mod(P)
        val rhs = pt.x.multiply(pt.x).mod(P).multiply(pt.x).add(A.multiply(pt.x)).add(B).mod(P)
        return lhs == rhs
    }

    private fun pointDouble(p1: Point?): Point? {
        if (p1 == null || p1.y.signum() == 0) return null
        val num = THREE.multiply(p1.x).multiply(p1.x).add(A).mod(P)
        val den = TWO.multiply(p1.y).mod(P).modInverse(P)
        val lam = num.multiply(den).mod(P)
        val x3 = lam.multiply(lam).subtract(TWO.multiply(p1.x)).mod(P)
        val y3 = lam.multiply(p1.x.subtract(x3)).subtract(p1.y).mod(P)
        return Point(x3, y3)
    }

    private fun pointAdd(p1: Point?, p2: Point?): Point? {
        if (p1 == null) return p2
        if (p2 == null) return p1
        if (p1.x == p2.x) {
            if (p1.y.add(p2.y).mod(P).signum() == 0) return null
            return pointDouble(p1)
        }
        val num = p2.y.subtract(p1.y).mod(P)
        val den = p2.x.subtract(p1.x).mod(P).modInverse(P)
        val lam = num.multiply(den).mod(P)
        val x3 = lam.multiply(lam).subtract(p1.x).subtract(p2.x).mod(P)
        val y3 = lam.multiply(p1.x.subtract(x3)).subtract(p1.y).mod(P)
        return Point(x3, y3)
    }

    private fun scalarMul(k: BigInteger, pt: Point): Point? {
        var scalar = k.mod(N)
        var res: Point? = null
        var addend: Point? = pt
        while (scalar.signum() > 0) {
            if (scalar.testBit(0)) res = pointAdd(res, addend)
            addend = pointDouble(addend)
            scalar = scalar.shiftRight(1)
        }
        return res
    }

    private fun parseUncompressedPoint(hexStr: String): Point? {
        val clean = hexStr.trim().lowercase()
        if (clean.length != 194 || !clean.startsWith("04") || !clean.all { it in '0'..'9' || it in 'a'..'f' }) return null
        val x = BigInteger(clean.substring(2, 98), 16)
        val y = BigInteger(clean.substring(98, 194), 16)
        val pt = Point(x, y)
        return if (isOnCurve(pt)) pt else null
    }

    private fun encodeUncompressedPoint(pt: Point): String {
        val xHex = pt.x.toString(16).padStart(96, '0')
        val yHex = pt.y.toString(16).padStart(96, '0')
        return "04$xHex$yHex"
    }

    fun extractP384UncompressedFromSpki(pkTls: ByteArray): String? {
        if (pkTls.size != 120 || pkTls[23] != 0x04.toByte()) return null
        for (i in P384_SPKI_PREFIX.indices) {
            if (pkTls[i] != P384_SPKI_PREFIX[i]) return null
        }
        return pkTls.copyOfRange(23, 120).joinToString("") { "%02x".format(it) }
    }

    private fun canonicalIpv6(ipv6: String): String {
        val trimmed = ipv6.trim()
        if (trimmed.isEmpty()) return ""
        return CertFirewall.expandIpv6(CertFirewall.normalizeIp(trimmed)) ?: trimmed.lowercase()
    }

    fun buildTranscript(q0Hex: String, observed: TaprootMergeObserved): String {
        val domain = observed.domain.trim().trimEnd('.').lowercase()
        val ipv4 = observed.ipv4.trim()
        val ipv6 = canonicalIpv6(observed.ipv6)
        val port = observed.port.toString()
        val dsa = observed.pqcMldsa65PubSha256.trim().lowercase()
        val kem = observed.pqcMlkem768PubSha256.trim().lowercase()
        return listOf(SCHEME, q0Hex.trim().lowercase(), domain, ipv4, ipv6, port, dsa, kem).joinToString("|")
    }

    fun verify(meta: JSONObject?, observed: TaprootMergeObserved): TaprootMergeResult {
        if (meta == null) return TaprootMergeResult(false, "no taproot_merge metadata")
        if (meta.optString("scheme") != SCHEME || meta.optString("curve") != CURVE) {
            return TaprootMergeResult(false, "unsupported taproot_merge scheme or curve")
        }
        val q0Hex = meta.optString("base_public_key_q0_hex")
        val q0 = parseUncompressedPoint(q0Hex) ?: return TaprootMergeResult(false, "invalid base_public_key_q0_hex on secp384r1")
        val liveHex = observed.liveLeafPubKeyHex.trim().lowercase()
        parseUncompressedPoint(liveHex) ?: return TaprootMergeResult(false, "invalid live TLS leaf public key on secp384r1")

        val transcript = buildTranscript(q0Hex, observed)
        val digest = MessageDigest.getInstance("SHA-384").digest(transcript.toByteArray(Charsets.UTF_8))
        val tweakHex = digest.joinToString("") { "%02x".format(it) }
        val t = BigInteger(1, digest).mod(N)
        if (t.signum() == 0) return TaprootMergeResult(false, "degenerate zero tweak")

        val tG = scalarMul(t, Point(GX, GY))
        val qExpected = pointAdd(q0, tG) ?: return TaprootMergeResult(false, CURVE_FAIL_REASON)
        val computedHex = encodeUncompressedPoint(qExpected)
        val declaredHex = meta.optString("merged_public_key_q_hex").trim().lowercase()
        if (computedHex != liveHex || (declaredHex.isNotEmpty() && computedHex != declaredHex)) {
            return TaprootMergeResult(false, CURVE_FAIL_REASON, computedHex, tweakHex)
        }
        return TaprootMergeResult(true, null, computedHex, tweakHex)
    }
}
