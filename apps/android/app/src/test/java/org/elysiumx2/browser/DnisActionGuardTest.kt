package org.elysiumx2.browser

import org.elysiumx2.browser.dnis.DnisActionGuard
import org.elysiumx2.browser.dnis.DnisPages
import org.elysiumx2.browser.dnis.DnisRuntime
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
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
    fun internalPageEmbedsSessionTokenInEveryAction() {
        val html = DnisPages.renderOnboarding(true)
        val token = DnisActionGuard.token()
        assertTrue(html.contains("token=$token"))
        assertFalse(Regex("href='elysium://dnis\\?action=").containsMatchIn(html))
    }

    @Test
    fun sessionTokenStaysStableAcrossMultipleClicksBackAndSecondView() {
        val sessionToken = DnisActionGuard.token()
        val first = DnisActionGuard.applyIfAuthorized(action("action=daemon&enabled=1", sessionToken), internalPage)
        assertEquals(true, first?.allowed)
        assertTrue(DnisRuntime.daemonEnabled)
        assertEquals("token must remain stable for the browser session", sessionToken, DnisActionGuard.token())

        // Clicking another button (or after Back / in a second tab) with the same session token succeeds
        val second = DnisActionGuard.applyIfAuthorized(action("action=daemon&enabled=0", sessionToken), internalPage)
        assertEquals(true, second?.allowed)
        assertFalse(DnisRuntime.daemonEnabled)
        assertNull(DnisRuntime.lastActionRejected)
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
    fun externalWebsiteTopLevelNonExportShowsAllowPromptAndExecutesOnlyOnAllow() {
        val fromSite = DnisActionGuard.applyIfAuthorized(
            action("action=daemon&enabled=1", token = null),
            DnisActionGuard.Source(isMainFrame = true, initiatorUrl = "https://partner.example/page"),
        )
        assertEquals(false, fromSite?.allowed)
        assertEquals(true, fromSite?.needsPrompt)
        assertFalse("must not execute before user clicks Allow", DnisRuntime.daemonEnabled)
        assertNotNull(DnisRuntime.pendingExternalPrompt)
        assertEquals("https://partner.example", DnisRuntime.pendingExternalPrompt?.origin)

        val html = DnisPages.renderOnboarding(true)
        assertTrue(html.contains("dnis-external-prompt"))
        assertTrue(html.contains("https://partner.example"))
        assertTrue(html.contains("action=approve-external"))
        assertTrue(html.contains("action=deny-external"))

        // User clicks Allow
        val approve = DnisActionGuard.applyIfAuthorized(action("action=approve-external"), internalPage)
        assertEquals(true, approve?.allowed)
        assertTrue(DnisRuntime.daemonEnabled)
        assertNull(DnisRuntime.pendingExternalPrompt)
    }

    @Test
    fun externalWebsiteKeyExportIsAlwaysHardBlockedWithNoPrompt() {
        DnisActionGuard.applyIfAuthorized(action("action=daemon&enabled=1"), internalPage)
        DnisActionGuard.applyIfAuthorized(action("action=register&label=alice"), internalPage)

        val exportFromSite = DnisActionGuard.applyIfAuthorized(
            action("action=export&what=private", token = null),
            DnisActionGuard.Source(isMainFrame = true, initiatorUrl = "https://evil.example/"),
        )
        assertEquals(false, exportFromSite?.allowed)
        assertEquals(false, exportFromSite?.needsPrompt)
        assertEquals("external-export-blocked", exportFromSite?.reason)
        assertNull(DnisRuntime.pendingExternalPrompt)
        assertNull(DnisRuntime.pendingExport)
    }

    @Test
    fun embeddedAndSubresourceRequestsAreHardBlockedEvenWithValidToken() {
        val sub = DnisActionGuard.applyIfAuthorized(action(), DnisActionGuard.Source(isMainFrame = false, initiatorUrl = "elysium://dnis"))
        assertEquals("embedded-content", sub?.reason)
        assertEquals(false, sub?.needsPrompt)
        val subExternal = DnisActionGuard.applyIfAuthorized(action(), DnisActionGuard.Source(isMainFrame = false, initiatorUrl = "https://evil.example/"))
        assertEquals(false, subExternal?.allowed)
        assertEquals(false, subExternal?.needsPrompt)
        assertFalse(DnisRuntime.daemonEnabled)
    }

    @Test
    fun registerAndResetRequireConfirmationAndOfferKeyExportWhenIdentityExists() {
        DnisActionGuard.applyIfAuthorized(action("action=daemon&enabled=1"), internalPage)
        DnisActionGuard.applyIfAuthorized(action("action=register&label=alice"), internalPage)
        val originalId = DnisRuntime.onboarding?.distributedId
        assertNotNull(originalId)

        // Second register without confirmed=1 must NOT replace identity; must show confirm + export offer
        DnisActionGuard.applyIfAuthorized(action("action=register&label=bob"), internalPage)
        assertEquals(originalId, DnisRuntime.onboarding?.distributedId)
        assertEquals("register", DnisRuntime.pendingConfirmation?.action)
        val confirmHtml = DnisPages.renderOnboarding(true)
        assertTrue(confirmHtml.contains("dnis-replace-confirm"))
        assertTrue(confirmHtml.contains("Export Private Key"))
        assertTrue(confirmHtml.contains("confirmed=1"))

        // Confirmed register replaces identity
        DnisActionGuard.applyIfAuthorized(action("action=register&label=bob&confirmed=1"), internalPage)
        assertTrue(DnisRuntime.onboarding?.distributedId?.startsWith("bob.") == true)
        assertNull(DnisRuntime.pendingConfirmation)

        // Reset without confirmed=1 must NOT wipe identity
        val bobId = DnisRuntime.onboarding?.distributedId
        DnisActionGuard.applyIfAuthorized(action("action=reset"), internalPage)
        assertEquals(bobId, DnisRuntime.onboarding?.distributedId)
        assertEquals("reset", DnisRuntime.pendingConfirmation?.action)

        // Confirmed reset wipes identity
        DnisActionGuard.applyIfAuthorized(action("action=reset&confirmed=1"), internalPage)
        assertNull(DnisRuntime.onboarding)
        assertNull(DnisRuntime.pendingConfirmation)
    }

    @Test
    fun guardNeverRestrictsHostedWebsiteUrlsOrButtons() {
        assertFalse(DnisActionGuard.isDnisUrl("https://example.com/submit?action=reset"))
        assertFalse(DnisActionGuard.isDnisUrl("dnis://alice.123456789abcde/form?action=register"))
        assertNull(DnisActionGuard.applyIfAuthorized("https://example.com/form?action=register", DnisActionGuard.Source(initiatorUrl = "https://example.com/")))
    }

    @Test
    fun internalBaseUrlInitiatorIsAcceptedAndPlainPageViewIsNotAnAction() {
        assertNull(DnisActionGuard.applyIfAuthorized("elysium://dnis", DnisActionGuard.Source(initiatorUrl = "https://evil.example/")))
        val ok = DnisActionGuard.applyIfAuthorized(action(), DnisActionGuard.Source(initiatorUrl = "https://elysium.local/"))
        assertEquals(true, ok?.allowed)
        assertTrue(DnisRuntime.daemonEnabled)
    }
}
