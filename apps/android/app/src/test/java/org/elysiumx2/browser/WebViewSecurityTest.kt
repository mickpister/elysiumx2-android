package org.elysiumx2.browser

import android.webkit.WebSettings
import org.elysiumx2.browser.pqc.CookieAttributes
import org.elysiumx2.browser.pqc.SealedCookie
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class WebViewSecurityTest {
    @Test
    fun f26BridgeRestrictedToInternalTopLevelOriginOnly() {
        assertTrue(CookieProtection.isAllowedBridgeRequest("https://api.example/v1", "https://elysium.local/", isMainFrame = true))
        assertTrue(CookieProtection.isAllowedBridgeRequest("https://api.example/v1", "elysium://search?q=test", isMainFrame = true))
        // Cross-origin iframes / subframes are blocked even from internal page
        assertFalse(CookieProtection.isAllowedBridgeRequest("https://api.example/v1", "https://elysium.local/", isMainFrame = false))
        // Remote pages are blocked even for same-origin requests
        assertFalse(CookieProtection.isAllowedBridgeRequest("https://bank.example/api", "https://bank.example/page", isMainFrame = true))
        assertFalse(CookieProtection.isAllowedBridgeRequest("https://bank.example/api", "https://evil.example/page", isMainFrame = true))
        // Bridge script refuses to install in subframes or remote origins
        assertTrue(CookieProtection.bridgeScript().contains("window.top !== window"))
        assertTrue(CookieProtection.bridgeScript().contains("https://elysium.local"))
    }

    @Test
    fun f27CookieParsingAndReplayRulesEnforceSameSiteSecurePathDomainHttpOnly() {
        val parsed = CookieProtection.parseSetCookie(
            "sid=secret123; Path=/app; Domain=.bank.example; Secure; HttpOnly; SameSite=Strict",
            "https://portal.bank.example/app/login",
        )
        assertNotNull(parsed)
        assertEquals("sid", parsed!!.name)
        assertEquals("secret123", parsed.value)
        assertEquals("Strict", parsed.attributes.sameSite)
        assertTrue(parsed.attributes.secure)
        assertTrue(parsed.attributes.httpOnly)
        assertEquals("/app", parsed.attributes.path)
        assertEquals("bank.example", parsed.attributes.domain)

        // Reject Set-Cookie trying to set Domain for an unrelated host
        assertNull(CookieProtection.parseSetCookie("x=1; Domain=other.example", "https://bank.example/"))

        val secureLax = SealedCookie("https://bank.example", "sid", 1L, ByteArray(1), sameSite = "Lax", secure = true, path = "/app", domain = "bank.example", httpOnly = true)
        // NEVER send Secure cookie over http://
        assertFalse(CookieProtection.shouldSendCookie(secureLax, "http://bank.example/app/home", "http://bank.example/app", isForMainFrame = true))
        // Path mismatch blocked
        assertFalse(CookieProtection.shouldSendCookie(secureLax, "https://bank.example/public", "https://bank.example/public", isForMainFrame = true))
        // Same-site sub-resource allowed
        assertTrue(CookieProtection.shouldSendCookie(secureLax, "https://api.bank.example/app/data", "https://bank.example/app", isForMainFrame = false))
        // Cross-site sub-resource / iframe blocked for SameSite=Lax
        assertFalse(CookieProtection.shouldSendCookie(secureLax, "https://bank.example/app/data", "https://evil.example/embed", isForMainFrame = false))

        // Cross-site sub-resource allowed ONLY for SameSite=None; Secure over HTTPS
        val crossSiteNone = SealedCookie("https://cdn.example", "prefs", 2L, ByteArray(1), sameSite = "None", secure = true, path = "/")
        assertTrue(CookieProtection.shouldSendCookie(crossSiteNone, "https://cdn.example/widget", "https://news.example/story", isForMainFrame = false))
        val insecureNone = SealedCookie("https://cdn.example", "prefs", 3L, ByteArray(1), sameSite = "None", secure = false, path = "/")
        assertFalse(CookieProtection.shouldSendCookie(insecureNone, "https://cdn.example/widget", "https://news.example/story", isForMainFrame = false))
    }

    @Test
    fun f27RejectsHttpsToHttpRedirectDowngradeOnPublicHosts() {
        assertNull(RedirectPolicy.resolveLocation("https://bank.example/login", "http://bank.example/login"))
        assertNull(RedirectPolicy.resolveLocation("https://bank.example/login", "http://evil.example/phish"))
        // HTTPS -> HTTPS remains allowed
        assertEquals("https://bank.example/dashboard", RedirectPolicy.resolveLocation("https://bank.example/login", "https://bank.example/dashboard"))
        // Loopback and RFC1918 LAN exceptions remain allowed
        assertEquals("http://localhost:8080/cb", RedirectPolicy.resolveLocation("https://bank.example/login", "http://localhost:8080/cb"))
        assertEquals("http://127.0.0.1/cb", RedirectPolicy.resolveLocation("https://bank.example/login", "http://127.0.0.1/cb"))
        assertEquals("http://192.168.1.50/setup", RedirectPolicy.resolveLocation("https://router.local/init", "http://192.168.1.50/setup"))
    }

    @Test
    fun f28ExplicitWebViewHardeningDefaults() {
        assertFalse(WebViewSecurityPolicy.ALLOW_FILE_ACCESS)
        assertFalse(WebViewSecurityPolicy.ALLOW_CONTENT_ACCESS)
        assertFalse(WebViewSecurityPolicy.ALLOW_FILE_ACCESS_FROM_FILE_URLS)
        assertFalse(WebViewSecurityPolicy.ALLOW_UNIVERSAL_ACCESS_FROM_FILE_URLS)
        assertEquals(WebSettings.MIXED_CONTENT_NEVER_ALLOW, WebViewSecurityPolicy.MIXED_CONTENT_MODE)
        assertFalse(WebViewSecurityPolicy.webContentsDebuggingEnabled(isDebugBuild = false))
        assertTrue(WebViewSecurityPolicy.webContentsDebuggingEnabled(isDebugBuild = true))
    }

    @Test
    fun f28VaultAutofillRequiresExactHttpsOriginMatch() {
        assertTrue(WebViewSecurityPolicy.canAutofillVault("https://bank.example/login", "https://bank.example:443/account"))
        assertTrue(WebViewSecurityPolicy.canAutofillVault("bank.example", "https://BANK.EXAMPLE/signin"))
        // Reject plain HTTP
        assertFalse(WebViewSecurityPolicy.canAutofillVault("http://bank.example/login", "http://bank.example/login"))
        assertFalse(WebViewSecurityPolicy.canAutofillVault("https://bank.example", "http://bank.example/login"))
        // Reject cross-origin, subdomain, and port mismatch
        assertFalse(WebViewSecurityPolicy.canAutofillVault("https://bank.example", "https://evil.example/login"))
        assertFalse(WebViewSecurityPolicy.canAutofillVault("https://bank.example", "https://sub.bank.example/login"))
        assertFalse(WebViewSecurityPolicy.canAutofillVault("https://bank.example:8443", "https://bank.example/login"))
        assertFalse(WebViewSecurityPolicy.canAutofillVault("https://bank.example", "elysium://newtab"))
    }
}
