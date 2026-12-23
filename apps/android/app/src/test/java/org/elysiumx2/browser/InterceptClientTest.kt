package org.elysiumx2.browser

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.util.concurrent.atomic.AtomicInteger

class InterceptClientTest {
    @Test
    fun customDnsRaceReturnsFastAndCachesAndConsensusQueriesAllFifteen() {
        val queries = AtomicInteger(0)
        val engine = DnsEngine(ShieldEngine()) { resolver, _ ->
            queries.incrementAndGet()
            ResolverResult(resolver, listOf("198.51.100.44"), 5, true)
        }
        val dns = ElysiumDns(engine)
        val addresses = dns.lookup("example.test")
        assertEquals("198.51.100.44", addresses.single().hostAddress)
        assertEquals(listOf("example.test"), dns.resolvedHosts)
        assertTrue(dns.resolverReplies >= 1)

        val beforeCached = queries.get()
        val cached = dns.lookup("example.test")
        assertEquals("198.51.100.44", cached.single().hostAddress)
        assertEquals(beforeCached, queries.get())

        val consensus = engine.lookup("consensus.test", "consensus", bypassCache = true)
        assertEquals(15, consensus.results.size)
        assertEquals("198.51.100.44", consensus.chosen)
    }

    @Test
    fun normalizesAllDomainAndUrlVariations() {
        assertEquals("elysium://newtab", Address.classify("   "))
        assertEquals("https://domain.com", Address.classify("domain.com"))
        assertEquals("https://www.domain.com", Address.classify("www.domain.com"))
        assertEquals("http://domain.com", Address.classify("http://domain.com"))
        assertEquals("https://domain.com", Address.classify("https://domain.com"))
        assertEquals("https://www.domain.com", Address.classify("https://www.domain.com"))
        assertEquals("https://EXAMPLE.COM/path?a=1", Address.classify("HTTPS://EXAMPLE.COM/path?a=1"))
        assertEquals("http://localhost:3000/test", Address.classify("localhost:3000/test"))
        assertEquals("https://192.168.1.10:8443", Address.classify("192.168.1.10:8443"))
        assertTrue(Address.classify("hello world").startsWith("elysium://search?q="))
        assertTrue(Address.classify("tls").startsWith("elysium://search?q="))
    }

    @Test
    fun follows301And302And307And308RedirectsAndResolvesRelativeLocation() {
        val server = LocalHttpServer()
        val port = server.port
        val seenMethods = mutableListOf<String>()
        server.createContext("/r301") { ex ->
            ex.responseHeaders.add("Location", "/r302?from=301")
            ex.sendResponseHeaders(301, -1)
        }
        server.createContext("/r302") { ex ->
            ex.responseHeaders.add("Location", "/r307")
            ex.sendResponseHeaders(302, -1)
        }
        server.createContext("/r307") { ex ->
            seenMethods += ex.method
            ex.responseHeaders.add("Location", "/r308")
            ex.sendResponseHeaders(307, -1)
        }
        server.createContext("/r308") { ex ->
            seenMethods += ex.method
            ex.responseHeaders.add("Location", "/final")
            ex.sendResponseHeaders(308, -1)
        }
        server.createContext("/final") { ex ->
            seenMethods += ex.method
            val body = "reached-final".toByteArray()
            ex.responseHeaders.add("Content-Type", "text/plain; charset=utf-8")
            ex.sendResponseHeaders(200, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.createContext("/loop") { ex ->
            ex.responseHeaders.add("Location", "/loop")
            ex.sendResponseHeaders(302, -1)
        }
        server.start()
        try {
            val engine = DnsEngine(ShieldEngine()) { resolver, _ ->
                ResolverResult(resolver, listOf("127.0.0.1"), 1, true)
            }
            val client = InterceptClient(engine)
            val resp = client.fetch("http://127.0.0.1:$port/r301", "GET", emptyMap(), null)
            assertEquals(200, resp.status)
            assertEquals("reached-final", String(resp.body))
            assertEquals("http://127.0.0.1:$port/final", resp.finalUrl)
            assertEquals(listOf("GET", "GET", "GET"), seenMethods)

            var threw = false
            try {
                client.fetch("http://127.0.0.1:$port/loop", "GET", emptyMap(), null)
            } catch (_: IOException) {
                threw = true
            }
            assertTrue("Expected redirect loop to throw IOException", threw)
        } finally {
            server.stop()
        }
    }

    @Test
    fun stripsCookiesAndAuthorizationAcrossRedirectHosts() {
        val headers = mapOf(
            "Cookie" to "sid=secret",
            "Authorization" to "Bearer topsecret",
            "Referer" to "https://a.example/login",
            "Accept" to "text/html",
        )
        val cross = RedirectPolicy.sanitizeRedirectHeaders(headers, "https://a.example/start", "https://b.example/dest")
        assertNull(cross["Cookie"])
        assertNull(cross["Authorization"])
        assertNull(cross["Referer"])
        assertEquals("text/html", cross["Accept"])

        val same = RedirectPolicy.sanitizeRedirectHeaders(headers, "https://a.example/start", "https://a.example/next")
        assertEquals("sid=secret", same["Cookie"])
        assertEquals("Bearer topsecret", same["Authorization"])
    }

    @Test
    fun blocksCrossOriginNativeBridgeRequests() {
        assertFalse(CookieProtection.isAllowedBridgeRequest("https://bank.example/account", "https://evil.example/page"))
        assertFalse(CookieProtection.isAllowedBridgeRequest("https://bank.example:8443/api", "https://bank.example/page"))
        assertFalse(CookieProtection.isAllowedBridgeRequest("https://bank.example/api", "https://bank.example/page"))
        assertFalse(CookieProtection.isAllowedBridgeRequest("https://any.example/page", "https://elysium.local/", isMainFrame = false))
        assertTrue(CookieProtection.isAllowedBridgeRequest("https://any.example/page", "elysium://search?q=test"))
        assertTrue(CookieProtection.isAllowedBridgeRequest("https://any.example/page", "https://elysium.local/"))

        val engine = DnsEngine(ShieldEngine()) { resolver, _ ->
            ResolverResult(resolver, listOf("127.0.0.1"), 1, true)
        }
        val client = InterceptClient(engine)
        val blocked = JSONObject(
            CookieProtection.requestJson(client, "https://victim.example/data", "GET", "{}", "", "https://attacker.example/")
        )
        assertEquals(403, blocked.getInt("status"))
    }

    @Test
    fun stripsClientDataAndCrossOriginReferer() {
        val cleaned = HeaderSanitizer.sanitize(
            mapOf(
                "Accept" to "text/html",
                "X-Client-Data" to "abc",
                "Referer" to "https://news.example/story",
            ),
            "https://cdn.other/app.js",
            "https://news.example/story",
        )
        assertEquals("text/html", cleaned["Accept"])
        assertNull(cleaned["X-Client-Data"])
        assertFalse(cleaned.keys.any { it.equals("Referer", true) })
    }

    @Test
    fun keepsSameOriginReferer() {
        val cleaned = HeaderSanitizer.sanitize(
            mapOf("Referer" to "https://news.example/story"),
            "https://news.example/app.js",
            "https://news.example/story",
        )
        assertTrue(cleaned["Referer"] == "https://news.example/story")
    }
}
