package org.elysiumx2.browser

import org.elysiumx2.browser.pqc.WrapRuntime
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class CookieT10Test {
    @Test
    fun onlyPqcWrappedOriginsAreSealedAndCleared() {
        WrapRuntime.modes.remove("ordinary.example")
        WrapRuntime.modes["wrapped.example"] = "TWO_PARTY_PQC"
        WrapRuntime.modes["expired.example"] = "IPFS_EXPIRED"
        WrapRuntime.modes["overlay.example"] = "UNIDIRECTIONAL"
        assertFalse(CookieProtection.isPqcWrappedOrigin("ordinary.example"))
        assertFalse(CookieProtection.isPqcWrappedOrigin("overlay.example"))
        assertFalse(CookieProtection.isPqcWrappedOrigin(null))
        assertTrue(CookieProtection.isPqcWrappedOrigin("wrapped.example"))
        assertTrue(CookieProtection.isPqcWrappedOrigin("expired.example"))
    }

    @Test
    fun wrappedSitesShowPostBypassNoticeOrdinarySitesDoNot() {
        WrapRuntime.modes["wrapped.example"] = "TWO_PARTY_PQC"
        WrapRuntime.modes.remove("ordinary.example")
        assertNull(CookieProtection.postBypassNotice("ordinary.example"))
        val notice = CookieProtection.postBypassNotice("wrapped.example")
        assertNotNull(notice)
        assertTrue(notice!!.contains("bypass the PQC tunnel"))
        CookieProtection.lastPostBypassHost = "wrapped.example"
        assertTrue(CookieProtection.postBypassNotice("wrapped.example")!!.contains("observed"))
        CookieProtection.lastPostBypassHost = null
    }

    @Test
    fun sealAndClearNoLongerWipesEverySitesCookies() {
        val src = java.io.File("src/main/java/org/elysiumx2/browser/CookieProtection.kt").readText()
        assertFalse(src.contains("removeAllCookies"))
        assertTrue(src.contains("if (!isPqcWrappedOrigin(host)) return"))
    }
}
