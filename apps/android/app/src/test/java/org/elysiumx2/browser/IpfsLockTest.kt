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
import org.elysiumx2.browser.pqc.IPFS_MAX_LIFETIME_SEC
import org.elysiumx2.browser.pqc.IpfsLock
import org.elysiumx2.browser.pqc.ROGUE_REINSTALL
import org.elysiumx2.browser.pqc.WrapRuntime
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64

class IpfsLockTest {
    private val p256N = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)
    private val p256HalfN = p256N.shiftRight(1)

    private data class TestParent(
        val ecPriv: PrivateKey,
        val ecCompressed: ByteArray,
        val mlPriv: MLDSAPrivateKeyParameters,
        val mlPub: ByteArray,
        val fp: String,
    )

    private data class SignedAnchor(
        val cid: String,
        val bytes: ByteArray,
        val epoch: Int,
        val issuedAt: Long,
        val expiresAt: Long,
    )

    @After
    fun cleanup() {
        AnchorCache.entries.clear()
        AnchorCache.tombstones.clear()
        IpfsLock.fetcher = null
        IpfsLock.nowSeconds = null
    }

    private fun generateParent(): TestParent {
        val ecGen = KeyPairGenerator.getInstance("EC")
        ecGen.initialize(ECGenParameterSpec("secp256r1"), SecureRandom())
        val ecKp = ecGen.generateKeyPair()
        val pub = ecKp.public as ECPublicKey
        fun pad32(bi: BigInteger): ByteArray {
            val raw = bi.toByteArray()
            return when {
                raw.size == 32 -> raw
                raw.size > 32 -> raw.copyOfRange(raw.size - 32, raw.size)
                else -> ByteArray(32 - raw.size) + raw
            }
        }
        val uncompressed = byteArrayOf(4) + pad32(pub.w.affineX) + pad32(pub.w.affineY)
        val compressed = HybridSig.compressed(uncompressed)!!

        val mlGen = MLDSAKeyPairGenerator()
        mlGen.init(MLDSAKeyGenerationParameters(SecureRandom(), MLDSAParameters.ml_dsa_65))
        val mlKp = mlGen.generateKeyPair()
        val mlPub = (mlKp.public as MLDSAPublicKeyParameters).encoded
        val mlPriv = mlKp.private as MLDSAPrivateKeyParameters
        return TestParent(ecKp.private, compressed, mlPriv, mlPub, IpfsLock.parentFingerprint(compressed))
    }

    private fun derToP1363LowS(der: ByteArray): ByteArray {
        var i = 2
        if ((der[1].toInt() and 0x80) != 0) i += (der[1].toInt() and 0x7f)
        require(der[i] == 0x02.toByte())
        val rLen = der[i + 1].toInt() and 0xff
        val r = BigInteger(1, der.copyOfRange(i + 2, i + 2 + rLen))
        i += 2 + rLen
        require(der[i] == 0x02.toByte())
        val sLen = der[i + 1].toInt() and 0xff
        var s = BigInteger(1, der.copyOfRange(i + 2, i + 2 + sLen))
        if (s > p256HalfN) s = p256N.subtract(s)
        fun pad32(bi: BigInteger): ByteArray {
            val raw = bi.toByteArray()
            return when {
                raw.size == 32 -> raw
                raw.size > 32 -> raw.copyOfRange(raw.size - 32, raw.size)
                else -> ByteArray(32 - raw.size) + raw
            }
        }
        return pad32(r) + pad32(s)
    }

    private fun buildAnchor(
        domain: String,
        owner: TestParent,
        signer: TestParent = owner,
        epoch: Int,
        prevCid: String? = null,
        issuedAt: Long = 1_900_000_000L,
        expiresAt: Long = 1_950_000_000L,
        childFp: String = "bb".repeat(32),
        epSha3: String = "cc".repeat(32),
    ): SignedAnchor {
        val payload = JSONObject()
            .put("alg_suite", "X25519MLKEM1024")
            .put("child_pub_fp", childFp)
            .put("domain", domain)
            .put("ep_sha3", epSha3)
            .put("ep_v6_sha3", JSONObject.NULL)
            .put("epoch", epoch)
            .put("expires_at", expiresAt)
            .put("issued_at", issuedAt)
            .put("parent_mldsa65_pub_b64", Base64.getEncoder().encodeToString(owner.mlPub))
            .put("parent_pub_b64", Base64.getEncoder().encodeToString(owner.ecCompressed))
            .put("parent_pub_fp", owner.fp)
            .put("prev_cid", prevCid ?: JSONObject.NULL)
            .put("private_ports_salted_hash", JSONObject.NULL)
            .put("protocol_version", "elysiumx2-pqc-v2")
            .put("subdomains", JSONArray())
        val msg = CanonicalJson.encode(payload).toByteArray(Charsets.UTF_8)

        val ecSig = Signature.getInstance("SHA256withECDSA").apply {
            initSign(signer.ecPriv)
            update(msg)
        }.sign()
        val ecP1363 = derToP1363LowS(ecSig)

        val mlSigner = MLDSASigner()
        mlSigner.init(true, signer.mlPriv)
        mlSigner.update(msg, 0, msg.size)
        val mlSig = mlSigner.generateSignature()

        val envelope = JSONObject()
            .put("ecdsa_sig_b64", Base64.getEncoder().encodeToString(ecP1363))
            .put("mldsa65_sig_b64", Base64.getEncoder().encodeToString(mlSig))
            .put("payload", payload)
            .put("sig_alg", HybridSig.CERTBOT_SIG_ALG)
        val bytes = CanonicalJson.encode(envelope).toByteArray(Charsets.UTF_8)
        val cid = Cid.cidV1RawSha256(bytes)
        return SignedAnchor(cid, bytes, epoch, issuedAt, expiresAt)
    }

    @Test
    fun cidV1RawSha256IsStableAndRejectsTampering() {
        val bytes = "elysiumx2-anchor".toByteArray()
        val cid = Cid.cidV1RawSha256(bytes)
        assertTrue(cid.startsWith("b"))
        assertEquals(cid, cid.lowercase())
        assertTrue(Cid.matches(cid, bytes))
        assertFalse(Cid.matches(cid, "elysiumx2-anchor!".toByteArray()))
    }

    @Test
    fun expiredAnchorIsEvictedWithoutGatewayFetches() {
        AnchorCache.entries.clear()
        AnchorCache.tombstones.clear()
        val cid = "bafkreiexample"
        AnchorCache.set("example.com", AnchorCacheEntry(cid, "aa", 1, 100, 1))
        var fetches = 0
        IpfsLock.nowSeconds = { 101 }
        IpfsLock.fetcher = {
            fetches += 1
            ByteArray(0)
        }
        val result = IpfsLock.verify(null, mapOf("ipfs_cid" to cid, "ipfs_exp" to "100"), "example.com", 443, "aa", "bb", "cc", null, null)
        assertEquals("expired", result.outcome)
        assertEquals(0, fetches)
        assertEquals(0, result.fetches)
        assertNull(AnchorCache.get("example.com"))
        assertEquals(100L, AnchorCache.getTombstone("example.com")?.lastExpiredAt)
        assertEquals("aa", AnchorCache.getTombstone("example.com")?.lastParentPubFp)
    }

    @Test
    fun lifetimeCapConstantIs730Days() {
        assertEquals(63072000L, IPFS_MAX_LIFETIME_SEC)
        assertEquals("Rogue Reinstall / Root Mismatch Detected", ROGUE_REINSTALL)
    }

    @Test
    fun claim4SkippedEpoch1To3And1To5SameParentPass() {
        val domain = "skip.example.com"
        val parent = generateParent()
        val childFp = "bb".repeat(32)
        val epSha3 = "cc".repeat(32)
        val e1 = buildAnchor(domain, parent, epoch = 1, prevCid = null, childFp = childFp, epSha3 = epSha3)
        val e2 = buildAnchor(domain, parent, epoch = 2, prevCid = e1.cid, childFp = childFp, epSha3 = epSha3)
        val e3 = buildAnchor(domain, parent, epoch = 3, prevCid = e2.cid, childFp = childFp, epSha3 = epSha3)
        val e5 = buildAnchor(domain, parent, epoch = 5, prevCid = "b" + "f".repeat(58), childFp = childFp, epSha3 = epSha3)

        AnchorCache.set(
            domain,
            AnchorCacheEntry(e1.cid, parent.fp, 1, e1.expiresAt, e1.issuedAt, WrapRuntime.hex(parent.ecCompressed), WrapRuntime.hex(parent.mlPub)),
        )
        IpfsLock.nowSeconds = { 1_900_000_500L }
        // Only serve e3 (e2 intentionally unavailable to prove opportunistic walk accepts same-parent skip 1 -> 3)
        IpfsLock.fetcher = { url ->
            when {
                url.endsWith(e3.cid) -> e3.bytes
                url.endsWith(e5.cid) -> e5.bytes
                else -> null
            }
        }

        val res13 = IpfsLock.verify(
            null,
            mapOf("ipfs_cid" to e3.cid, "ipfs_exp" to e3.expiresAt.toString(), "ipfs_epoch" to "3"),
            domain, 443, parent.fp, childFp, epSha3, parent.ecCompressed, parent.mlPub,
        )
        assertEquals("verified", res13.outcome)
        assertEquals(3, res13.epoch)
        assertEquals(3, AnchorCache.get(domain)?.epoch)

        // Reset cache to epoch 1 and verify 1 -> 5 skip with same parent
        AnchorCache.set(
            domain,
            AnchorCacheEntry(e1.cid, parent.fp, 1, e1.expiresAt, e1.issuedAt, WrapRuntime.hex(parent.ecCompressed), WrapRuntime.hex(parent.mlPub)),
        )
        val res15 = IpfsLock.verify(
            null,
            mapOf("ipfs_cid" to e5.cid, "ipfs_exp" to e5.expiresAt.toString(), "ipfs_epoch" to "5"),
            domain, 443, parent.fp, childFp, epSha3, parent.ecCompressed, parent.mlPub,
        )
        assertEquals("verified", res15.outcome)
        assertEquals(5, res15.epoch)
    }

    @Test
    fun claim4SkippedEpochChangedParentFailsClosed() {
        val domain = "rogue.example.com"
        val parentA = generateParent()
        val parentB = generateParent()
        val childFp = "bb".repeat(32)
        val epSha3 = "cc".repeat(32)
        val e1 = buildAnchor(domain, parentA, epoch = 1, prevCid = null, childFp = childFp, epSha3 = epSha3)
        val e3Rogue = buildAnchor(domain, parentB, epoch = 3, prevCid = "b" + "9".repeat(58), childFp = childFp, epSha3 = epSha3)

        AnchorCache.set(
            domain,
            AnchorCacheEntry(e1.cid, parentA.fp, 1, e1.expiresAt, e1.issuedAt, WrapRuntime.hex(parentA.ecCompressed), WrapRuntime.hex(parentA.mlPub)),
        )
        IpfsLock.nowSeconds = { 1_900_000_500L }
        IpfsLock.fetcher = { url -> if (url.endsWith(e3Rogue.cid)) e3Rogue.bytes else null }

        val res = IpfsLock.verify(
            null,
            mapOf("ipfs_cid" to e3Rogue.cid, "ipfs_exp" to e3Rogue.expiresAt.toString(), "ipfs_epoch" to "3"),
            domain, 443, parentB.fp, childFp, epSha3, parentB.ecCompressed, parentB.mlPub,
        )
        assertEquals("failed", res.outcome)
        assertEquals(ROGUE_REINSTALL, res.reason)
    }

    @Test
    fun claim4EpochRollbackAndSameEpochEquivocationFailClosed() {
        val domain = "rollback.example.com"
        val parent = generateParent()
        val childFp = "bb".repeat(32)
        val epSha3 = "cc".repeat(32)
        val e2 = buildAnchor(domain, parent, epoch = 2, prevCid = null, childFp = childFp, epSha3 = epSha3)
        val e3 = buildAnchor(domain, parent, epoch = 3, prevCid = e2.cid, childFp = childFp, epSha3 = epSha3)
        val e3Equiv = buildAnchor(domain, parent, epoch = 3, prevCid = e2.cid, issuedAt = 1_900_000_010L, childFp = childFp, epSha3 = epSha3)

        AnchorCache.set(
            domain,
            AnchorCacheEntry(e3.cid, parent.fp, 3, e3.expiresAt, e3.issuedAt, WrapRuntime.hex(parent.ecCompressed), WrapRuntime.hex(parent.mlPub)),
        )
        IpfsLock.nowSeconds = { 1_900_000_500L }
        IpfsLock.fetcher = { url ->
            when {
                url.endsWith(e2.cid) -> e2.bytes
                url.endsWith(e3Equiv.cid) -> e3Equiv.bytes
                else -> null
            }
        }

        val rollback = IpfsLock.verify(
            null,
            mapOf("ipfs_cid" to e2.cid, "ipfs_exp" to e2.expiresAt.toString(), "ipfs_epoch" to "2"),
            domain, 443, parent.fp, childFp, epSha3, parent.ecCompressed, parent.mlPub,
        )
        assertEquals("failed", rollback.outcome)
        assertTrue(rollback.reason!!.contains("rollback", ignoreCase = true))

        val equiv = IpfsLock.verify(
            null,
            mapOf("ipfs_cid" to e3Equiv.cid, "ipfs_exp" to e3Equiv.expiresAt.toString(), "ipfs_epoch" to "3"),
            domain, 443, parent.fp, childFp, epSha3, parent.ecCompressed, parent.mlPub,
        )
        assertEquals("failed", equiv.outcome)
        assertTrue(equiv.reason!!.contains("equivocation", ignoreCase = true))
    }

    @Test
    fun t5WebsiteServingCurrentAnchorForEveryRequestSameParentPassesChangedParentFails() {
        val domain = "origin.example.com"
        val parentA = generateParent()
        val parentB = generateParent()
        val childFp = "bb".repeat(32)
        val epSha3 = "cc".repeat(32)
        val a1 = buildAnchor(domain, parentA, epoch = 1, prevCid = null, childFp = childFp, epSha3 = epSha3)
        val a2 = buildAnchor(domain, parentA, epoch = 2, prevCid = a1.cid, childFp = childFp, epSha3 = epSha3)
        val a3 = buildAnchor(domain, parentA, epoch = 3, prevCid = a2.cid, childFp = childFp, epSha3 = epSha3)
        // Changed parent at epoch 3, linked through an unreachable epoch 2 anchor of parent A.
        val r3 = buildAnchor(domain, parentB, signer = parentA, epoch = 3, prevCid = a2.cid, childFp = childFp, epSha3 = epSha3)
        IpfsLock.nowSeconds = { 1_900_000_500L }

        fun seedEpoch1() {
            AnchorCache.entries.clear()
            AnchorCache.tombstones.clear()
            AnchorCache.set(
                domain,
                AnchorCacheEntry(a1.cid, parentA.fp, 1, a1.expiresAt, a1.issuedAt, WrapRuntime.hex(parentA.ecCompressed), WrapRuntime.hex(parentA.mlPub)),
            )
        }

        // Gateways hold nothing older; the website well-known path answers every older-CID request with the CURRENT anchor.
        var originHits = 0
        IpfsLock.fetcher = { url ->
            when {
                url.endsWith(a3.cid) -> a3.bytes
                url.endsWith(r3.cid) -> r3.bytes
                url.contains("/.well-known/elysiumx2-anchor") -> {
                    originHits += 1
                    a3.bytes
                }
                else -> null
            }
        }

        seedEpoch1()
        val same = IpfsLock.verify(
            null,
            mapOf("ipfs_cid" to a3.cid, "ipfs_exp" to a3.expiresAt.toString(), "ipfs_epoch" to "3"),
            domain, 443, parentA.fp, childFp, epSha3, parentA.ecCompressed, parentA.mlPub,
        )
        assertTrue("website was consulted for the older anchor", originHits > 0)
        assertEquals("verified", same.outcome)
        assertEquals(3, AnchorCache.get(domain)?.epoch)

        seedEpoch1()
        val changed = IpfsLock.verify(
            null,
            mapOf("ipfs_cid" to r3.cid, "ipfs_exp" to r3.expiresAt.toString(), "ipfs_epoch" to "3"),
            domain, 443, parentB.fp, childFp, epSha3, parentB.ecCompressed, parentB.mlPub,
        )
        assertEquals("failed", changed.outcome)
        assertEquals(ROGUE_REINSTALL, changed.reason)
        assertEquals(1, AnchorCache.get(domain)?.epoch)
    }
}
