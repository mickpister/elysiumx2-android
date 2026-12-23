package org.elysiumx2.browser

import org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters
import org.elysiumx2.browser.pqc.AnchorCache
import org.elysiumx2.browser.pqc.AnchorCacheEntry
import org.elysiumx2.browser.pqc.CertFirewall
import org.elysiumx2.browser.pqc.CertbotWire
import org.elysiumx2.browser.pqc.DnsAnchor
import org.elysiumx2.browser.pqc.PqcCrypto
import org.elysiumx2.browser.pqc.TaprootMerge
import org.elysiumx2.browser.pqc.TaprootMergeObserved
import org.elysiumx2.browser.pqc.WrapRuntime
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.security.SecureRandom

class AuditRemediationTest {
    @Test
    fun f3DirectionalNoncesDiffer() {
        val kSess = PqcCrypto.random(32)
        val c2s = WrapRuntime.envelopeNonce(kSess, 1L, "c2s")
        val s2c = WrapRuntime.envelopeNonce(kSess, 1L, "s2c")
        assertNotEquals(WrapRuntime.hex(c2s), WrapRuntime.hex(s2c))
    }

    @Test
    fun f4DomainBoundDnsAnchorRecord() {
        assertTrue(CertbotWire.isValidAnchorRecord("app.example.com", "_elysiumx2-pqc.app.example.com"))
        assertTrue(CertbotWire.isValidAnchorRecord("app.example.com", "_elysiumx2-pqc.example.com"))
        assertTrue(CertbotWire.isValidAnchorRecord("app.example.com", "_elysiumx2.example.com"))
        assertFalse(CertbotWire.isValidAnchorRecord("app.example.com", "_elysiumx2-pqc.attacker.com"))
        assertFalse(CertbotWire.isValidAnchorRecord("app.example.com", "_elysiumx2-pqc.com"))
        assertFalse(CertbotWire.isValidAnchorRecord("shop.co.uk", "_elysiumx2-pqc.co.uk"))
        assertEquals("_elysiumx2-pqc.victim.com", CertbotWire.anchorName("victim.com", "_elysiumx2-pqc.attacker.com"))
    }

    @Test
    fun f9AnchorCachePersistsToDisk() {
        val dir = Files.createTempDirectory("elysium-anchor-cache").toFile()
        val file = File(dir, "anchors.json")
        AnchorCache.entries.clear()
        AnchorCache.tombstones.clear()
        AnchorCache.initStorage(file)
        AnchorCache.set("persist.example.com", AnchorCacheEntry("b" + "a".repeat(58), "aa".repeat(32), 3, 2_000_000_000L, 1_900_000_000L))
        assertTrue(file.exists())
        AnchorCache.entries.clear()
        AnchorCache.initStorage(file)
        val reloaded = AnchorCache.get("persist.example.com")
        assertNotNull(reloaded)
        assertEquals(3, reloaded!!.epoch)
        dir.deleteRecursively()
    }

    @Test
    fun f12DnsTxidValidationRejectsMismatch() {
        val pkt = DnsAnchor.encodeTxtQuery("_elysiumx2-pqc.example.com", 0x4242)
        val txid = ((pkt[0].toInt() and 0xff) shl 8) or (pkt[1].toInt() and 0xff)
        assertEquals(0x4242, txid)
        assertTrue(DnsAnchor.parseTxt(pkt, pkt.size, 0x9999).isEmpty())
    }

    @Test
    fun f13MlKem1024EncapsulationDecapsulation() {
        val gen = MLKEMKeyPairGenerator()
        gen.init(MLKEMKeyGenerationParameters(SecureRandom(), MLKEMParameters.ml_kem_1024))
        val kp = gen.generateKeyPair()
        val pub = kp.public as MLKEMPublicKeyParameters
        val priv = kp.private as MLKEMPrivateKeyParameters
        val (ct, ssClient) = WrapRuntime.encapsulateTo("ML-KEM-1024", pub.encoded)
        val ssServer = MLKEMExtractor(priv).extractSecret(ct)
        assertArrayEquals(ssServer, ssClient)
    }

    @Test
    fun f14TaprootP384GoldenVectors() {
        val meta = JSONObject()
            .put("scheme", "ELYSIUMX2-MERGE-V1")
            .put("curve", "secp384r1")
            .put("base_public_key_q0_hex", "0434df77b48be0a280538afb46b675f64bab9d9a5663891d0483d9209f66ffeeaf31b2d05b92bad66b0be3dfe66b3dede56770f2d7525047497d25ee313d19828a4b3c171fe40f987005779b6a92aef452e4e1d30179ca36b29fdf11a46359f256")
            .put("merged_public_key_q_hex", "044aa6cccd1d37b1f16d330a5954e38ff365d7c5ea9c24a79e1aca4b1cb404cacbf7542470f4387476b5173f848907d8819ebb8edaf4acd4784d85a9ae41f93f8b09c85387bb6650f3d5d74913254172dc83dc1d9de2d0c29de8a8b492977a4f5e")
        val live = "044aa6cccd1d37b1f16d330a5954e38ff365d7c5ea9c24a79e1aca4b1cb404cacbf7542470f4387476b5173f848907d8819ebb8edaf4acd4784d85a9ae41f93f8b09c85387bb6650f3d5d74913254172dc83dc1d9de2d0c29de8a8b492977a4f5e"
        val dsa = "a1".repeat(32)
        val kem = "b2".repeat(32)

        assertTrue(TaprootMerge.verify(meta, TaprootMergeObserved("example.com", "203.0.113.10", "2001:0db8:0000:0000:0000:0000:0000:0010", 443, dsa, kem, live)).valid)
        assertTrue(TaprootMerge.verify(meta, TaprootMergeObserved("EXAMPLE.COM", "203.0.113.10", "2001:DB8::10", 443, dsa, kem, live)).valid)
        assertFalse(TaprootMerge.verify(meta, TaprootMergeObserved("example.com", "203.0.113.11", "2001:0db8::10", 443, dsa, kem, live)).valid)
        assertFalse(TaprootMerge.verify(meta, TaprootMergeObserved("example.com", "203.0.113.10", "2001:db8::11", 443, dsa, kem, live)).valid)
        assertFalse(TaprootMerge.verify(meta, TaprootMergeObserved("example.com", "203.0.113.10", "2001:db8::10", 8443, dsa, kem, live)).valid)
        assertFalse(TaprootMerge.verify(meta, TaprootMergeObserved("evil.example.com", "203.0.113.10", "2001:db8::10", 443, dsa, kem, live)).valid)
        assertFalse(TaprootMerge.verify(meta, TaprootMergeObserved("example.com", "203.0.113.10", "2001:db8::10", 443, "c3".repeat(32), kem, live)).valid)
        assertFalse(TaprootMerge.verify(meta, TaprootMergeObserved("example.com", "203.0.113.10", "2001:db8::10", 443, dsa, "d4".repeat(32), live)).valid)
        assertFalse(TaprootMerge.verify(null, TaprootMergeObserved("example.com", "203.0.113.10", "2001:db8::10", 443, dsa, kem, live)).valid)
    }

    @Test
    fun f17CertFirewallCidrMatching() {
        assertTrue(CertFirewall.ipMatchesBound("203.0.113.42", "203.0.113.0/24"))
        assertFalse(CertFirewall.ipMatchesBound("203.0.114.42", "203.0.113.0/24"))
        assertTrue(CertFirewall.ipMatchesBound("2001:db8::abcd", "2001:db8::/32"))
        assertFalse(CertFirewall.ipMatchesBound("2001:db9::abcd", "2001:db8::/32"))
    }
}
