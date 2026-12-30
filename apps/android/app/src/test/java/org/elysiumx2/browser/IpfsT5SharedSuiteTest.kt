package org.elysiumx2.browser

import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyGenerationParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyPairGenerator
import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPublicKeyParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSASigner
import org.elysiumx2.browser.pqc.AnchorCache
import org.elysiumx2.browser.pqc.AnchorCacheEntry
import org.elysiumx2.browser.pqc.CanonicalJson
import org.elysiumx2.browser.pqc.Cid
import org.elysiumx2.browser.pqc.HybridSig
import org.elysiumx2.browser.pqc.IpfsLock
import org.elysiumx2.browser.pqc.ROGUE_REINSTALL
import org.elysiumx2.browser.pqc.WrapRuntime
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.util.Base64

/**
 * Shared 10-scenario IPFS T5 rotation suite (S1, S1b, S2, R1-R7), identical rules to the
 * authoritative macOS / iOS / Certbot behavior:
 *  - a hop reply that does not match the requested CID is skipped and the remaining sources are tried;
 *    if none match, the hop is unreachable;
 *  - a same-parent advance is never rejected because of a walk failure;
 *  - nextCid == active.cid means the cached anchor was reached;
 *  - every walked hop must satisfy hop.epoch > active.epoch (and hop.epoch < previous hop epoch).
 */
class IpfsT5SharedSuiteTest {
    private val p256N = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)
    private val p256HalfN = p256N.shiftRight(1)
    private val childFp = "bb".repeat(32)
    private val epSha3 = "cc".repeat(32)
    private val issued = 1_900_000_000L
    private val expires = 1_950_000_000L
    private val missing = "b" + "7".repeat(58)

    private class Parent(
        val ecPriv: PrivateKey,
        val ecCompressed: ByteArray,
        val mlPriv: MLDSAPrivateKeyParameters,
        val mlPub: ByteArray,
        val fp: String,
    )

    private class Anchor(val cid: String, val bytes: ByteArray, val epoch: Int)

    @After
    fun cleanup() {
        AnchorCache.entries.clear()
        AnchorCache.tombstones.clear()
        IpfsLock.fetcher = null
        IpfsLock.nowSeconds = null
    }

    private fun pad32(bi: BigInteger): ByteArray {
        val raw = bi.toByteArray()
        return when {
            raw.size == 32 -> raw
            raw.size > 32 -> raw.copyOfRange(raw.size - 32, raw.size)
            else -> ByteArray(32 - raw.size) + raw
        }
    }

    private fun parent(): Parent {
        val g = KeyPairGenerator.getInstance("EC")
        g.initialize(java.security.spec.ECGenParameterSpec("secp256r1"), SecureRandom())
        val kp = g.generateKeyPair()
        val pub = kp.public as ECPublicKey
        val compressed = HybridSig.compressed(byteArrayOf(4) + pad32(pub.w.affineX) + pad32(pub.w.affineY))!!
        val mg = MLDSAKeyPairGenerator()
        mg.init(MLDSAKeyGenerationParameters(SecureRandom(), MLDSAParameters.ml_dsa_65))
        val mk = mg.generateKeyPair()
        return Parent(kp.private, compressed, mk.private as MLDSAPrivateKeyParameters, (mk.public as MLDSAPublicKeyParameters).encoded, IpfsLock.parentFingerprint(compressed))
    }

    private fun lowS(der: ByteArray): ByteArray {
        var i = 2
        if ((der[1].toInt() and 0x80) != 0) i += (der[1].toInt() and 0x7f)
        val rLen = der[i + 1].toInt() and 0xff
        val r = BigInteger(1, der.copyOfRange(i + 2, i + 2 + rLen))
        i += 2 + rLen
        val sLen = der[i + 1].toInt() and 0xff
        var s = BigInteger(1, der.copyOfRange(i + 2, i + 2 + sLen))
        if (s > p256HalfN) s = p256N.subtract(s)
        return pad32(r) + pad32(s)
    }

    /** owner = parent keys written in the payload; signer = parent that signs (chain signature by predecessor). */
    private fun anchor(domain: String, owner: Parent, epoch: Int, prevCid: String?, signer: Parent = owner): Anchor {
        val payload = JSONObject()
            .put("alg_suite", "X25519MLKEM1024")
            .put("child_pub_fp", childFp)
            .put("domain", domain)
            .put("ep_sha3", epSha3)
            .put("ep_v6_sha3", JSONObject.NULL)
            .put("epoch", epoch)
            .put("expires_at", expires)
            .put("issued_at", issued)
            .put("parent_mldsa65_pub_b64", Base64.getEncoder().encodeToString(owner.mlPub))
            .put("parent_pub_b64", Base64.getEncoder().encodeToString(owner.ecCompressed))
            .put("parent_pub_fp", owner.fp)
            .put("prev_cid", prevCid ?: JSONObject.NULL)
            .put("private_ports_salted_hash", JSONObject.NULL)
            .put("protocol_version", "elysiumx2-pqc-v2")
            .put("subdomains", JSONArray())
        val msg = CanonicalJson.encode(payload).toByteArray(Charsets.UTF_8)
        val ec = Signature.getInstance("SHA256withECDSA").apply { initSign(signer.ecPriv); update(msg) }.sign()
        val ml = MLDSASigner().apply { init(true, signer.mlPriv); update(msg, 0, msg.size) }.generateSignature()
        val env = JSONObject()
            .put("ecdsa_sig_b64", Base64.getEncoder().encodeToString(lowS(ec)))
            .put("mldsa65_sig_b64", Base64.getEncoder().encodeToString(ml))
            .put("payload", payload)
            .put("sig_alg", HybridSig.CERTBOT_SIG_ALG)
        val bytes = CanonicalJson.encode(env).toByteArray(Charsets.UTF_8)
        return Anchor(Cid.cidV1RawSha256(bytes), bytes, epoch)
    }

    private fun cacheActive(domain: String, a: Anchor, p: Parent) {
        AnchorCache.set(domain, AnchorCacheEntry(a.cid, p.fp, a.epoch, expires, issued, WrapRuntime.hex(p.ecCompressed), WrapRuntime.hex(p.mlPub)))
    }

    private fun verify(domain: String, a: Anchor, live: Parent) = IpfsLock.verify(
        null,
        mapOf("ipfs_cid" to a.cid, "ipfs_exp" to expires.toString(), "ipfs_epoch" to a.epoch.toString()),
        domain, 443, live.fp, childFp, epSha3, live.ecCompressed, live.mlPub,
    )

    /** Serves the published anchor on every source; hop replies are looked up by requested CID and gateway index. */
    private fun serve(published: Anchor, hops: Map<String, (String) -> ByteArray?>) {
        IpfsLock.nowSeconds = { issued + 500 }
        IpfsLock.fetcher = { url ->
            when {
                url.endsWith(published.cid) -> published.bytes
                url.contains("/.well-known/elysiumx2-anchor") -> published.bytes // origin serves only the CURRENT anchor
                else -> {
                    val cid = url.substringAfterLast("/")
                    hops[cid]?.invoke(url)
                }
            }
        }
    }

    @Test
    fun s1SameParentSkippedEpochDirectPrevIsVerified() {
        val d = "s1.example.com"
        val p = parent()
        val e1 = anchor(d, p, 1, null)
        val e3 = anchor(d, p, 3, e1.cid)
        cacheActive(d, e1, p)
        serve(e3, emptyMap())
        assertEquals("verified", verify(d, e3, p).outcome)
    }

    @Test
    fun s1bFirstSourceReturnsNonMatchingCurrentAnchorTriesRemainingSources() {
        val d = "s1b.example.com"
        val p = parent()
        val e1 = anchor(d, p, 1, null)
        val e2 = anchor(d, p, 2, e1.cid)
        val e3 = anchor(d, p, 3, e2.cid)
        cacheActive(d, e1, p)
        serve(e3, mapOf(e2.cid to { url -> if (url.startsWith("https://dweb.link/")) e3.bytes else e2.bytes }))
        val res = verify(d, e3, p)
        assertEquals("verified", res.outcome)
    }

    @Test
    fun s2SameParentWalkUnreachableIsNeverRejected() {
        val d = "s2.example.com"
        val p = parent()
        val e1 = anchor(d, p, 1, null)
        val e5 = anchor(d, p, 5, missing)
        cacheActive(d, e1, p)
        serve(e5, emptyMap())
        assertEquals("verified", verify(d, e5, p).outcome)
    }

    @Test
    fun s2bSameParentHopReplyingOnlyNonMatchingBytesIsUnreachableAndAccepted() {
        val d = "s2b.example.com"
        val p = parent()
        val e1 = anchor(d, p, 1, null)
        val e2 = anchor(d, p, 2, e1.cid)
        val e4 = anchor(d, p, 4, e2.cid)
        cacheActive(d, e1, p)
        serve(e4, mapOf(e2.cid to { e4.bytes }))
        assertEquals("verified", verify(d, e4, p).outcome)
    }

    @Test
    fun r1RotationDirectlySignedByCachedParentIsVerified() {
        val d = "r1.example.com"
        val a = parent()
        val b = parent()
        val e1 = anchor(d, a, 1, null)
        val e2 = anchor(d, b, 2, e1.cid, signer = a)
        cacheActive(d, e1, a)
        serve(e2, emptyMap())
        assertEquals("verified", verify(d, e2, b).outcome)
    }

    @Test
    fun r2RotationDirectPrevNotSignedByCachedParentIsRogue() {
        val d = "r2.example.com"
        val a = parent()
        val b = parent()
        val e1 = anchor(d, a, 1, null)
        val e2 = anchor(d, b, 2, e1.cid)
        cacheActive(d, e1, a)
        serve(e2, emptyMap())
        val res = verify(d, e2, b)
        assertEquals("failed", res.outcome)
        assertEquals(ROGUE_REINSTALL, res.reason)
    }

    @Test
    fun r3RotationThroughIntermediateHopSignedByOldParentIsVerified() {
        val d = "r3.example.com"
        val a = parent()
        val b = parent()
        val e1 = anchor(d, a, 1, null)
        val e2 = anchor(d, a, 2, e1.cid)
        val e3 = anchor(d, b, 3, e2.cid, signer = a)
        cacheActive(d, e1, a)
        serve(e3, mapOf(e2.cid to { e2.bytes }))
        assertEquals("verified", verify(d, e3, b).outcome)
    }

    @Test
    fun r4RotationWithUnreachableChainIsRogue() {
        val d = "r4.example.com"
        val a = parent()
        val b = parent()
        val e1 = anchor(d, a, 1, null)
        val e3 = anchor(d, b, 3, missing)
        cacheActive(d, e1, a)
        serve(e3, emptyMap())
        val res = verify(d, e3, b)
        assertEquals("failed", res.outcome)
        assertEquals(ROGUE_REINSTALL, res.reason)
    }

    @Test
    fun r5RotationHopSourcesReturningOnlyNonMatchingBytesAreUnreachableAndRogue() {
        val d = "r5.example.com"
        val a = parent()
        val b = parent()
        val e1 = anchor(d, a, 1, null)
        val e2 = anchor(d, a, 2, e1.cid)
        val e3 = anchor(d, b, 3, e2.cid, signer = a)
        cacheActive(d, e1, a)
        serve(e3, mapOf(e2.cid to { e3.bytes }))
        val res = verify(d, e3, b)
        assertEquals("failed", res.outcome)
        assertEquals(ROGUE_REINSTALL, res.reason)
    }

    @Test
    fun r6EpochRollbackIsRejected() {
        val d = "r6.example.com"
        val p = parent()
        val e1 = anchor(d, p, 1, null)
        val e3 = anchor(d, p, 3, e1.cid)
        cacheActive(d, e3, p)
        serve(e1, emptyMap())
        val res = verify(d, e1, p)
        assertEquals("failed", res.outcome)
        assertTrue(res.reason!!.contains("rollback"))
    }

    @Test
    fun r7SameEpochEquivocationIsRejected() {
        val d = "r7.example.com"
        val p = parent()
        val e1 = anchor(d, p, 1, null)
        val e3 = anchor(d, p, 3, e1.cid)
        val e3b = anchor(d, p, 3, missing)
        cacheActive(d, e3, p)
        serve(e3b, emptyMap())
        val res = verify(d, e3b, p)
        assertEquals("failed", res.outcome)
        assertTrue(res.reason!!.contains("equivocation"))
    }

    @Test
    fun hopEpochMustBeStrictlyGreaterThanActiveEpoch() {
        // Rotation chain whose intermediate hop sits at the active epoch cannot bridge to the cached anchor.
        val d = "epoch.example.com"
        val a = parent()
        val b = parent()
        val e1 = anchor(d, a, 2, null)
        val hop = anchor(d, a, 2, e1.cid)
        val e3 = anchor(d, b, 3, hop.cid, signer = a)
        cacheActive(d, e1, a)
        serve(e3, mapOf(hop.cid to { hop.bytes }))
        val res = verify(d, e3, b)
        assertEquals("failed", res.outcome)
        assertEquals(ROGUE_REINSTALL, res.reason)
    }
}
