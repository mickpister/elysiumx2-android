package org.elysiumx2.browser

import org.elysiumx2.browser.dnis.DnisActionGuard
import org.elysiumx2.browser.dnis.DnisPages
import org.elysiumx2.browser.dnis.DnisRuntime
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class DnisActionGuardTest {
    private val internalPage = DnisActionGuard.Source(isMainFrame = true, initiatorUrl = "elysium://dnis")

    @Before
    fun setUp() {
        DnisRuntime.reset()
        DnisRuntime.lastActionRejected = null
        DnisActionGuard.rotate()
    }

    private fun action(extra: String = "action=daemon&enabled=1", token: String? = DnisActionGuard.token()) =
        "elysium://dnis?" + (token?.let { "token=$it&" } ?: "") + extra

    @Test
    fun internalPageEmbedsCurrentOneTimeTokenInEveryAction() {
        val html = DnisPages.renderOnboarding(true)
        val token = DnisActionGuard.token()
        assertTrue(html.contains("token=$token"))
        assertFalse(Regex("href='elysium://dnis\\?action=").containsMatchIn(html))
    }

    @Test
    fun validTokenFromInternalPageSucceedsAndRotates() {
        val before = DnisActionGuard.token()
        val decision = DnisActionGuard.applyIfAuthorized(action(), internalPage)
        assertEquals(true, decision?.allowed)
        assertTrue(DnisRuntime.daemonEnabled)
        assertNotEquals(before, DnisActionGuard.token())
        assertNull(DnisRuntime.lastActionRejected)
    }

    @Test
    fun replayOfUsedTokenIsRejectedWithZeroStateChange() {
        val url = action()
        assertEquals(true, DnisActionGuard.applyIfAuthorized(url, internalPage)?.allowed)
        assertTrue(DnisRuntime.daemonEnabled)
        val current = DnisActionGuard.token()
        val replay = DnisActionGuard.applyIfAuthorized(url.replace("enabled=1", "enabled=0"), internalPage)
        assertEquals(false, replay?.allowed)
        assertEquals("invalid-token", replay?.reason)
        assertTrue("replay must not turn the daemon off", DnisRuntime.daemonEnabled)
        assertEquals("rejection must not rotate the token", current, DnisActionGuard.token())
    }

    @Test
    fun missingAndInvalidTokensAreRejectedWithZeroStateChange() {
        val current = DnisActionGuard.token()
        val missing = DnisActionGuard.applyIfAuthorized(action(token = null), internalPage)
        assertEquals("missing-token", missing?.reason)
        val invalid = DnisActionGuard.applyIfAuthorized(action(token = "not-the-token"), internalPage)
        assertEquals("invalid-token", invalid?.reason)
        assertFalse(DnisRuntime.daemonEnabled)
        assertEquals(current, DnisActionGuard.token())
    }

    @Test
    fun externalHttpPageAndReferrerAreRejectedEvenWithValidToken() {
        val current = DnisActionGuard.token()
        val fromSite = DnisActionGuard.applyIfAuthorized(action(), DnisActionGuard.Source(initiatorUrl = "https://evil.example/page"))
        assertEquals("external-initiator", fromSite?.reason)
        val fromHttp = DnisActionGuard.applyIfAuthorized(action(), DnisActionGuard.Source(initiatorUrl = "http://evil.example/"))
        assertEquals("external-initiator", fromHttp?.reason)
        val referrer = DnisActionGuard.applyIfAuthorized(action(), DnisActionGuard.Source(initiatorUrl = null, referrer = "https://evil.example/"))
        assertEquals("external-referrer", referrer?.reason)
        assertFalse(DnisRuntime.daemonEnabled)
        assertEquals(current, DnisActionGuard.token())
    }

    @Test
    fun embeddedAndSubresourceRequestsAreRejectedEvenWithValidToken() {
        val current = DnisActionGuard.token()
        val sub = DnisActionGuard.applyIfAuthorized(action(), DnisActionGuard.Source(isMainFrame = false, initiatorUrl = "elysium://dnis"))
        assertEquals("embedded-content", sub?.reason)
        val subExternal = DnisActionGuard.applyIfAuthorized(action(), DnisActionGuard.Source(isMainFrame = false, initiatorUrl = "https://evil.example/"))
        assertEquals(false, subExternal?.allowed)
        assertFalse(DnisRuntime.daemonEnabled)
        assertEquals(current, DnisActionGuard.token())
    }

    @Test
    fun internalBaseUrlInitiatorIsAcceptedAndPlainPageViewIsNotAnAction() {
        assertNull(DnisActionGuard.applyIfAuthorized("elysium://dnis", DnisActionGuard.Source(initiatorUrl = "https://evil.example/")))
        val ok = DnisActionGuard.applyIfAuthorized(action(), DnisActionGuard.Source(initiatorUrl = "https://elysium.local/"))
        assertEquals(true, ok?.allowed)
        assertTrue(DnisRuntime.daemonEnabled)
    }
}
