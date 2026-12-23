package org.elysiumx2.browser

import org.elysiumx2.browser.pqc.AnchorCache
import org.elysiumx2.browser.pqc.AnchorCacheEntry
import org.elysiumx2.browser.pqc.Cid
import org.elysiumx2.browser.pqc.IPFS_MAX_LIFETIME_SEC
import org.elysiumx2.browser.pqc.IpfsLock
import org.elysiumx2.browser.pqc.ROGUE_REINSTALL
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class IpfsLockTest {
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
        IpfsLock.fetcher = null
        IpfsLock.nowSeconds = null
    }

    @Test
    fun lifetimeCapConstantIs730Days() {
        assertEquals(63072000L, IPFS_MAX_LIFETIME_SEC)
        assertEquals("Rogue Reinstall / Root Mismatch Detected", ROGUE_REINSTALL)
    }
}
