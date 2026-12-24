package org.elysiumx2.browser

import org.elysiumx2.browser.core.UrlSanitizer
import org.elysiumx2.browser.dnis.DnisAddress
import org.elysiumx2.browser.pqc.WrapRuntime
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class BrowserRepairTest {
    @Before
    fun setUp() {
        CookieProtection.ordinaryCookieSupplier = null
        CookieProtection.ordinaryCookieWriter = null
        WrapRuntime.modes.remove("127.0.0.1")
        WrapRuntime.modes.remove("localhost")
    }

    @After
    fun tearDown() {
        CookieProtection.ordinaryCookieSupplier = null
        CookieProtection.ordinaryCookieWriter = null
        WrapRuntime.modes.remove("127.0.0.1")
        WrapRuntime.modes.remove("localhost")
    }

    @Test
    fun ordinaryFirstPartyRequestAttachesCookieManagerCookiesAndStoresPlainHttpSetCookie() {
        val server = LocalHttpServer()
        val port = server.port
        var seenCookie: String? = null
        server.createContext("/dashboard") { ex ->
            seenCookie = ex.requestHeaders["cookie"]
            ex.responseHeaders.add("Set-Cookie", "prefs=dark; Path=/")
            val body = "ok".toByteArray()
            ex.sendResponseHeaders(200, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.start()
        try {
            val stored = mutableListOf<Pair<String, List<String>>>()
            CookieProtection.ordinaryCookieSupplier = { url ->
                if (url.contains("/dashboard")) "session=abc123" else null
            }
            CookieProtection.ordinaryCookieWriter = { url, headers ->
                stored += url to headers
            }
            val engine = DnsEngine(ShieldEngine()) { resolver, _ ->
                ResolverResult(resolver, listOf("127.0.0.1"), 1, true)
            }
            val client = InterceptClient(engine)
            val resp = client.fetch(
                url = "http://127.0.0.1:$port/dashboard",
                method = "GET",
                headers = emptyMap(),
                pageUrl = "http://127.0.0.1:$port/",
                isForMainFrame = true,
            )
            assertEquals(200, resp.status)
            assertEquals("session=abc123", seenCookie)
            assertTrue(stored.any { it.second.any { h -> h.contains("prefs=dark") } })
        } finally {
            server.stop()
        }
    }

    @Test
    fun ordinaryRedirectRereadsCookiesForTargetUrlAndDropsPriorHostCookies() {
        val server = LocalHttpServer()
        val port = server.port
        var hop1Cookie: String? = null
        var hop2Cookie: String? = null
        server.createContext("/start") { ex ->
            hop1Cookie = ex.requestHeaders["cookie"]
            ex.responseHeaders.add("Set-Cookie", "login=fresh; Path=/")
            ex.responseHeaders.add("Location", "http://localhost:$port/after")
            ex.sendResponseHeaders(302, -1)
        }
        server.createContext("/after") { ex ->
            hop2Cookie = ex.requestHeaders["cookie"]
            val body = "done".toByteArray()
            ex.sendResponseHeaders(200, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.start()
        try {
            val jar = mutableMapOf<String, String>("127.0.0.1" to "old=1")
            CookieProtection.ordinaryCookieSupplier = { url ->
                val h = HeaderSanitizer.hostOf(url)
                if (h != null) jar[h] else null
            }
            CookieProtection.ordinaryCookieWriter = { url, headers ->
                val h = HeaderSanitizer.hostOf(url)
                if (h != null && headers.isNotEmpty()) jar[h] = headers.first().substringBefore(";")
            }
            val engine = DnsEngine(ShieldEngine()) { resolver, _ ->
                ResolverResult(resolver, listOf("127.0.0.1"), 1, true)
            }
            val client = InterceptClient(engine)
            val resp = client.fetch(
                url = "http://127.0.0.1:$port/start",
                method = "GET",
                headers = emptyMap(),
                pageUrl = "http://127.0.0.1:$port/",
                isForMainFrame = true,
            )
            assertEquals(200, resp.status)
            assertEquals("old=1", hop1Cookie)
            // Redirected to localhost, which has no cookies in jar -> must NOT leak 127.0.0.1's cookie
            assertNull(hop2Cookie)

            // Now populate localhost cookie and verify redirect re-reads target host's cookie
            jar["localhost"] = "target_sid=xyz"
            val resp2 = client.fetch(
                url = "http://127.0.0.1:$port/start",
                method = "GET",
                headers = emptyMap(),
                pageUrl = "http://127.0.0.1:$port/",
                isForMainFrame = true,
            )
            assertEquals(200, resp2.status)
            assertEquals("target_sid=xyz", hop2Cookie)
        } finally {
            server.stop()
        }
    }

    @Test
    fun thirdPartyEmbeddedSubresourceNeverReceivesOrdinaryCookies() {
        val server = LocalHttpServer()
        val port = server.port
        var seenCookie: String? = "NOT_CALLED"
        server.createContext("/pixel.png") { ex ->
            seenCookie = ex.requestHeaders["cookie"]
            val body = ByteArray(1)
            ex.sendResponseHeaders(200, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.start()
        try {
            CookieProtection.ordinaryCookieSupplier = { "secret=should-not-leak" }
            val engine = DnsEngine(ShieldEngine()) { resolver, _ ->
                ResolverResult(resolver, listOf("127.0.0.1"), 1, true)
            }
            val client = InterceptClient(engine)
            val resp = client.fetch(
                url = "http://127.0.0.1:$port/pixel.png",
                method = "GET",
                headers = mapOf("Cookie" to "stale=1"),
                pageUrl = "https://publisher.example/article",
                isForMainFrame = false,
            )
            assertEquals(200, resp.status)
            assertNull("third-party embedded request must not receive cookies", seenCookie)
        } finally {
            server.stop()
        }
    }

    @Test
    fun wrappedOriginDoesNotUseOrdinaryCookieSupplier() {
        val server = LocalHttpServer()
        val port = server.port
        var seenCookie: String? = "NOT_CALLED"
        server.createContext("/wrapped") { ex ->
            seenCookie = ex.requestHeaders["cookie"]
            val body = "ok".toByteArray()
            ex.sendResponseHeaders(200, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.start()
        try {
            WrapRuntime.modes["127.0.0.1"] = "TWO_PARTY_PQC"
            CookieProtection.ordinaryCookieSupplier = { "ordinary=should-not-be-used" }
            val engine = DnsEngine(ShieldEngine()) { resolver, _ ->
                ResolverResult(resolver, listOf("127.0.0.1"), 1, true)
            }
            val client = InterceptClient(engine)
            val resp = client.fetch(
                url = "http://127.0.0.1:$port/wrapped",
                method = "GET",
                headers = emptyMap(),
                pageUrl = "http://127.0.0.1:$port/",
                isForMainFrame = true,
            )
            assertEquals(200, resp.status)
            assertNull("wrapped origin must not read from ordinary CookieManager", seenCookie)
        } finally {
            server.stop()
        }
    }

    @Test
    fun dnisAndElysiumIrcLinksPassUrlSanitizerWhenValidAndFailWhenMalformed() {
        val validDnis = "dnis://alice.23456789abcdef/about"
        val validIrc = "elysium-irc://alice.23456789abcdef/#general"
        assertTrue(DnisAddress.parse(validDnis) != null)
        assertTrue(DnisAddress.parse(validIrc) != null)
        assertTrue(UrlSanitizer.isSafeInternalOrWebHref(validDnis))
        assertTrue(UrlSanitizer.isSafeInternalOrWebHref(validIrc))
        assertEquals(validDnis, UrlSanitizer.sanitizeHref(validDnis))
        assertEquals(validIrc, UrlSanitizer.sanitizeHref(validIrc))

        // Malformed DNIS / dangerous schemes remain rejected
        assertFalse(UrlSanitizer.isSafeInternalOrWebHref("dnis://not-valid"))
        assertFalse(UrlSanitizer.isSafeInternalOrWebHref("elysium-irc://bad"))
        assertFalse(UrlSanitizer.isSafeInternalOrWebHref("javascript:alert(1)"))
        assertFalse(UrlSanitizer.isSafeInternalOrWebHref("data:text/html,hi"))
        assertEquals("#", UrlSanitizer.sanitizeHref("dnis://not-valid"))
    }
}
