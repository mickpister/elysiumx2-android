package org.elysiumx2.browser

import org.elysiumx2.browser.core.CrawlSeed
import org.elysiumx2.browser.core.Doc
import org.elysiumx2.browser.core.ElysiumCore
import org.elysiumx2.browser.core.GopherClient
import org.elysiumx2.browser.core.OrganicCrawler
import org.elysiumx2.browser.core.PersistentIndex
import org.elysiumx2.browser.pqc.PqcRuntime
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.ServerSocket
import java.nio.charset.StandardCharsets
import java.util.concurrent.CopyOnWriteArrayList

class OrganicMeshBrowserTest {
    private fun core(): ElysiumCore {
        val candidates = listOf(
            File("../../../packages/core/data"),
            File("../../packages/core/data"),
            File("src/main/assets/core"),
            File("app/src/main/assets/core"),
        )
        val dir = candidates.firstOrNull { File(it, "corpus.json").exists() }
            ?: error("core data not found from ${File(".").absolutePath}")
        return ElysiumCore.fromDirectory(dir)
    }

    @Test
    fun realRfc1436GopherTcpClientCrawlsAndPersistsIndex() {
        ServerSocket(0).use { server ->
            val port = server.localPort
            val worker = Thread {
                repeat(2) {
                    try {
                        server.accept().use { sock ->
                            val selector = BufferedReader(InputStreamReader(sock.getInputStream())).readLine().orEmpty()
                            val payload = if (selector == "/about.txt") {
                                "ElysiumX2 self-sovereign RFC 1436 Gopher document body.\r\n.\r\n"
                            } else {
                                buildString {
                                    append("iWelcome to Local Gopher\tfake\tnull.host\t70\r\n")
                                    append("0About ElysiumX2\t/about.txt\t127.0.0.1\t$port\r\n")
                                    append("hOpen Standards Portal\tURL:https://www.rfc-editor.org/\texample.org\t70\r\n")
                                    append(".\r\n")
                                }
                            }
                            sock.getOutputStream().write(payload.toByteArray(StandardCharsets.UTF_8))
                            sock.getOutputStream().flush()
                        }
                    } catch (_: Exception) { }
                }
            }.apply { isDaemon = true; start() }

            val core = core()
            val indexFile = File.createTempFile("elysium-gopher-index-", ".json").apply { deleteOnExit() }
            val summary = OrganicCrawler.crawl(
                seeds = listOf(CrawlSeed("gopher://127.0.0.1:$port/1/", field = "networking", path = "Directory/Local")),
                core = core,
                indexFile = indexFile,
                maxPages = 4,
                maxDepth = 1,
            )
            worker.join(2000)

            assertTrue("Expected gopher docs indexed", summary.gopherDocs >= 2)
            assertTrue("Expected link edges recorded", summary.linkEdges >= 1)
            assertTrue("Expected persistent index file written", indexFile.exists() && indexFile.length() > 20)

            val reloaded = PersistentIndex.load(indexFile)
            assertTrue(reloaded.any { it.url.contains("gopher://127.0.0.1:$port") })
            assertTrue(reloaded.any { it.url == "https://www.rfc-editor.org/" })
        }
    }

    @Test
    fun directHttpsCrawlerRespectsRobotsParsesRssAndPassivelyIndexesNonPrivatePages() {
        ServerSocket(0).use { server ->
            val port = server.localPort
            val worker = Thread {
                repeat(6) {
                    try {
                        server.accept().use { sock ->
                            val reqLine = BufferedReader(InputStreamReader(sock.getInputStream())).readLine().orEmpty()
                            val path = reqLine.split(" ").getOrNull(1) ?: "/"
                            val (ct, body) = when (path) {
                                "/robots.txt" -> "text/plain" to "User-agent: *\nDisallow: /private\n"
                                "/index.html" -> "text/html" to "<html><head><title>Organic Mesh Spec</title></head><body><h1>Organic Mesh</h1><p>Self-sovereign local indexing with BM25 and recursive compression.</p><a href=\"/feed.xml\">RSS Feed</a><a href=\"/private/secret\">Secret</a></body></html>"
                                "/feed.xml" -> "application/rss+xml" to "<rss><channel><item><title>Feed Entry Alpha</title><link>http://127.0.0.1:$port/article-1</link><description>Decentralized organic search architecture update.</description></item></channel></rss>"
                                else -> "text/html" to "<html><title>Forbidden</title><body>Should not be crawled</body></html>"
                            }
                            val resp = "HTTP/1.1 200 OK\r\nContent-Type: $ct\r\nContent-Length: ${body.toByteArray().size}\r\nConnection: close\r\n\r\n$body"
                            sock.getOutputStream().write(resp.toByteArray(StandardCharsets.UTF_8))
                            sock.getOutputStream().flush()
                        }
                    } catch (_: Exception) { }
                }
            }.apply { isDaemon = true; start() }

            val core = core()
            val indexFile = File.createTempFile("elysium-https-index-", ".json").apply { deleteOnExit() }
            val summary = OrganicCrawler.crawl(
                seeds = listOf(
                    CrawlSeed("http://127.0.0.1:$port/index.html", field = "web"),
                    CrawlSeed("http://127.0.0.1:$port/private/secret", field = "web"),
                ),
                core = core,
                indexFile = indexFile,
                maxPages = 4,
                maxDepth = 1,
            )
            worker.join(2000)

            assertTrue("Expected HTTPS/RSS docs indexed", summary.httpsDocs >= 2)
            assertTrue("Expected /private skipped by robots.txt", summary.skippedRobots >= 1)
            assertTrue(core.snapshotOrganicDocs().any { it.title == "Organic Mesh Spec" })
            assertTrue(core.snapshotOrganicDocs().any { it.title == "Feed Entry Alpha" })
            assertFalse(core.snapshotOrganicDocs().any { it.url.contains("/private/secret") })

            // Passive indexing: public page indexed, private/login pages skipped
            val indexedPublic = OrganicCrawler.indexVisitedPage(
                url = "https://docs.example.org/mesh-guide",
                title = "Mesh Guide",
                htmlOrText = "<html><body><p>A complete technical guide to on-device organic web indexing and authority scoring.</p></body></html>",
                responseHeaders = mapOf("Cache-Control" to "public, max-age=3600"),
                core = core,
                indexFile = indexFile,
            )
            val indexedPrivate = OrganicCrawler.indexVisitedPage(
                url = "https://bank.example.org/statement",
                title = "Statement",
                htmlOrText = "<html><body><p>Confidential bank statement that must never be indexed.</p></body></html>",
                responseHeaders = mapOf("Cache-Control" to "private, no-store"),
                core = core,
                indexFile = indexFile,
            )
            val indexedLogin = OrganicCrawler.indexVisitedPage(
                url = "https://app.example.org/login",
                title = "Sign In",
                htmlOrText = "<html><body><p>Enter your account credentials to sign in.</p></body></html>",
                responseHeaders = emptyMap(),
                core = core,
                indexFile = indexFile,
            )
            assertTrue(indexedPublic)
            assertFalse(indexedPrivate)
            assertFalse(indexedLogin)
            assertTrue(PersistentIndex.load(indexFile).any { it.url == "https://docs.example.org/mesh-guide" })
        }
    }

    @Test
    fun all55ChannelsAndCapstones56And57GovernStandaloneOrganicRankingWithZeroScraping() {
        LiveSearch.wipeSession()
        assertNull(LiveSearch.last)

        val core = core()
        // Ingest 120 organic documents across all 4 shards to exercise full 50-per-page pagination & mesh scoring
        for (i in 1..120) {
            core.ingest(
                Doc(
                    id = "org-synthetic-$i",
                    title = "Organic Search Mesh Document $i",
                    path = "Shard${i % 4}/Docs",
                    url = "https://organic.example.org/doc/$i",
                    field = if (i % 2 == 0) "retrieval" else "networking",
                    source = "organic-web",
                    authority = if (i == 42) 0.98 else 0.50 + (i % 10) * 0.02,
                    citations = if (i % 5 == 0) listOf("org-synthetic-42", "ir-bm25") else listOf("ir-bm25"),
                    text = "BM25 inverted index ranking and organic mesh document $i with recursive shard compression.",
                    expiresAt = null,
                ),
            )
        }

        val result = core.search("How does BM25 rank documents in an inverted index?", limit = 250)
        // Zero reliance on external scrapes
        assertNull("Standalone Organic search must NOT invoke LiveSearch", LiveSearch.last)
        // All 1 + 5 + 55 + 2 = 63 trace nodes ran with ZERO orphan/skipped algorithms
        assertEquals(63, result.trace.size)
        assertEquals(63, result.trace.count { it.ran })
        assertEquals(55, result.meshActiveChannels)
        assertTrue(result.trace.any { it.id == "56" && it.ran })
        assertTrue(result.trace.any { it.id == "57" && it.ran })
        assertEquals(4, result.capstone56Weights.size)
        assertTrue(result.capstone57Reranked)
        assertTrue(result.fluxConverged)
        assertTrue("Expected > 100 organic results for pagination, got ${result.cards.size}", result.cards.size > 100)

        // Verify Capstone 56 & Capstone 57 actively contribute positive boosts to top cards
        val top = result.cards.first()
        assertTrue("Expected Capstone 56 boost > 0", top.capstone56Boost > 0.0)
        assertTrue("Expected Capstone 57 boost > 0", top.capstone57Boost > 0.0)
        assertEquals("ElysiumX²", top.source)
        assertEquals(57, top.meshChannels)

        // Verify cards are strictly sorted by final mesh hybrid score
        for (i in 0 until result.cards.size - 1) {
            assertTrue(result.cards[i].hybrid >= result.cards[i + 1].hybrid)
        }

        // Verify Channel 54 feedback directly alters the organic ranking score
        val beforeScore = result.cards.first { it.id == "ir-bm25" }.hybrid
        core.recordFeedback("ir-bm25", true)
        core.recordFeedback("ir-bm25", true)
        val afterScore = core.search("How does BM25 rank documents in an inverted index?", limit = 250).cards.first { it.id == "ir-bm25" }.hybrid
        assertTrue("Expected feedback channel 54 to boost organic score ($beforeScore -> $afterScore)", afterScore > beforeScore)
    }

    @Test
    fun webCompareScrapeIsEphemeralCookieFreeAndNeverTouchesVaultOrOrganicIndex() {
        val receivedCookieHeaders = CopyOnWriteArrayList<String>()
        ServerSocket(0).use { server ->
            val port = server.localPort
            val worker = Thread {
                repeat(2) {
                    try {
                        server.accept().use { sock ->
                            val reader = BufferedReader(InputStreamReader(sock.getInputStream()))
                            while (true) {
                                val line = reader.readLine() ?: break
                                if (line.isEmpty()) break
                                if (line.startsWith("Cookie:", ignoreCase = true)) {
                                    receivedCookieHeaders += line
                                }
                            }
                            val body = "{\"ok\":true}"
                            val resp = "HTTP/1.1 200 OK\r\n" +
                                "Content-Type: application/json\r\n" +
                                "Set-Cookie: tracker=evil123; Path=/\r\n" +
                                "Set-Cookie: sid=ephemeral999; HttpOnly\r\n" +
                                "Content-Length: ${body.length}\r\n" +
                                "Connection: close\r\n\r\n$body"
                            sock.getOutputStream().write(resp.toByteArray(StandardCharsets.UTF_8))
                            sock.getOutputStream().flush()
                        }
                    } catch (_: Exception) { }
                }
            }.apply { isDaemon = true; start() }

            val vaultSessionsBefore = PqcRuntime.sessions.size
            val first = LiveSearch.fetchEphemeral("http://127.0.0.1:$port/search?q=one")
            val second = LiveSearch.fetchEphemeral("http://127.0.0.1:$port/search?q=two")
            worker.join(2000)

            assertEquals(200, first.status)
            assertEquals(200, second.status)
            assertEquals(0, first.cookiesSent)
            assertEquals(0, second.cookiesSent)
            assertTrue("Expected Set-Cookie headers discarded on first fetch", first.setCookiesDiscarded >= 2)
            assertTrue("Expected Set-Cookie headers discarded on second fetch", second.setCookiesDiscarded >= 2)
            assertTrue("Server must receive ZERO Cookie headers across repeated scrapes", receivedCookieHeaders.isEmpty())
            assertEquals("Tier-2 Cookie Vault sessions must be untouched", vaultSessionsBefore, PqcRuntime.sessions.size)

            // Verify session wipe clears prior scrape state and increments nonce
            val n1 = LiveSearch.wipeSession()
            val n2 = LiveSearch.wipeSession()
            assertNull(LiveSearch.last)
            assertTrue(n2 > n1)
        }
    }

    @Test
    fun unifiedHeaderUiPaginationBrandingWikiAndStrictCompliance() {
        // Smart routing classification
        assertEquals("gopher://gopher.floodgap.com/1/", Address.classify("gopher://gopher.floodgap.com/1/"))
        assertEquals("https://anything.me", Address.classify("anything.me"))
        assertTrue(Address.isBareDomain("anything.me"))
        assertTrue(Address.isBareDomain("google.com"))
        assertFalse(Address.isBareDomain("https://google.com"))
        assertFalse(Address.isBareDomain("rust memory safety"))

        val core = core()
        for (i in 1..115) {
            core.ingest(
                Doc(
                    id = "page-doc-$i",
                    title = "ElysiumX2 Pagination Result $i",
                    path = "Docs/Pagination",
                    url = "https://organic.example.org/p/$i",
                    field = "retrieval",
                    source = "organic-web",
                    authority = 0.70,
                    citations = emptyList(),
                    text = "Pagination test organic search result $i for BM25 ranking.",
                    expiresAt = null,
                ),
            )
        }

        val shield = ShieldEngine()
        val dns = DnsEngine(shield)
        val prefs = SearchPreferences(resultsPerPage = 50, mixScrapedEngines = false)

        val homeHtml = InternalPages.render("elysium://newtab", shield, dns, core, darkMode = true, prefs = prefs)
        val page1Html = InternalPages.render("elysium://search?q=BM25&tab=organic&page=1", shield, dns, core, darkMode = true, prefs = prefs)
        val page2Html = InternalPages.render("elysium://search?q=BM25&tab=organic&page=2", shield, dns, core, darkMode = true, prefs = prefs)
        val wikiHtml = InternalPages.render("elysium://wiki", shield, dns, core, darkMode = true, prefs = prefs)

        // NO oversized hero logo & NO duplicate mid-page search box
        assertFalse(homeHtml.contains("hero-brand"))
        assertFalse(homeHtml.contains("<form"))
        assertFalse(page1Html.contains("<form"))

        // Clean Organic | Web Compare tabs + ElysiumX² branding + NO GOPHER/HTTPS pills on cards
        assertTrue(page1Html.contains(">Organic<"))
        assertTrue(page1Html.contains(">Web Compare<"))
        assertTrue(page1Html.contains("<span class=\"brand-badge\">ElysiumX²</span>"))
        assertFalse(page1Html.contains(">GOPHER<"))
        assertFalse(page1Html.contains(">HTTPS<"))

        // 50 results per page + numbered pagination 1 2 3 4 5
        val page1CardCount = Regex("<article class=\"result-card\">").findAll(page1Html).count()
        val page2CardCount = Regex("<article class=\"result-card\">").findAll(page2Html).count()
        assertEquals(50, page1CardCount)
        assertEquals(50, page2CardCount)
        for (p in 1..5) {
            assertTrue("Expected page $p link in footer", page1Html.contains("page=$p\">$p</a>"))
        }

        // Wiki content check
        assertTrue(wikiHtml.contains("Self-Sovereign On-Device Search"))
        assertTrue(wikiHtml.contains("Ephemeral Cookie-Free Web Compare"))
        assertTrue(wikiHtml.contains("Tier-2 Encrypted Cookie Vault"))

        // Top-right ⋮ menu controls in activity_main.xml
        val xmlFile = File("src/main/res/layout/activity_main.xml").takeIf { it.exists() }
            ?: File("app/src/main/res/layout/activity_main.xml")
        val xml = xmlFile.readText()
        for (id in listOf("menuRpp10", "menuRpp25", "menuRpp50", "menuRpp100", "menuSearchMode", "menuWiki")) {
            assertTrue("Missing $id in activity_main.xml", xml.contains(id))
        }

        // STRICT COMPLIANCE: never mention ACME, SHA-512, 50 rounds, or MD6-128 in UI or Wiki
        val forbidden = listOf("ACME", "SHA-512", "50 rounds", "MD6-128")
        for (surface in listOf(homeHtml, page1Html, wikiHtml, xml)) {
            for (term in forbidden) {
                assertFalse("Forbidden compliance term $term found in UI/Wiki", surface.contains(term, ignoreCase = true))
            }
        }
    }

    @Test
    fun liveOrganicQueryHowToMakeMoneyReturnsOnlyRealExternalWebUrls() {
        val core = core()
        val indexFile = File.createTempFile("elysium-live-money-", ".json").apply { deleteOnExit() }
        val report = OrganicCrawler.crawlForQuery("how to make money", core, indexFile)
        val result = core.searchOrganicWeb("how to make money", limit = 250)

        println("LIVE ANDROID 'how to make money' -> indexed=${report.indexedDocs}, results=${result.cards.size}, sources=${report.sources}, elapsedMs=${report.elapsedMs}")
        result.cards.take(5).forEachIndexed { idx, card ->
            println("  TOP ${idx + 1}: ${card.title} | ${card.url}")
        }

        assertTrue("Zero external search-engine scrapers allowed", !report.externalScrapersUsed)
        assertTrue("Expected at least 10 live organic web results, got ${result.cards.size}", result.cards.size >= 10)
        assertTrue(
            "Every single result MUST be a real https://, http://, or gopher:// URL",
            result.cards.all { it.url.startsWith("https://") || it.url.startsWith("http://") || it.url.startsWith("gopher://") },
        )
        assertTrue(
            "ZERO elysium:// internal docs allowed in Organic web search results",
            result.cards.none { it.url.startsWith("elysium://") },
        )
        assertEquals("All 63 algorithms (1+5+55+2) must be present", 63, result.trace.size)
        assertEquals("All 63 algorithms must execute with zero orphans", 63, result.trace.count { it.ran })
        assertEquals("notRan must be 0", 0, result.trace.count { !it.ran })
    }
}
