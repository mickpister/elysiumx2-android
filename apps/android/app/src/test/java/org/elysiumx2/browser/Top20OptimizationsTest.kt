package org.elysiumx2.browser

import org.elysiumx2.browser.core.Doc
import org.elysiumx2.browser.core.ElysiumCore
import org.elysiumx2.browser.core.GopherNode
import org.elysiumx2.browser.core.OrganicCrawler
import org.elysiumx2.browser.core.PersistentIndex
import org.elysiumx2.browser.core.RankingLedger
import org.elysiumx2.browser.core.SearchCard
import org.elysiumx2.browser.core.UrlSanitizer
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

class Top20OptimizationsTest {

    private fun testCore(maxExternal: Int = ElysiumCore.MAX_EXTERNAL_DOCS): ElysiumCore {
        val root = GopherNode("root", "", emptyList(), emptyList())
        return ElysiumCore(mutableListOf(), mutableListOf(), root, maxExternalDocs = maxExternal)
    }

    @Test
    fun shardedGzipIndexRoundTripMigrationAndLearnedLedgerPersistence() {
        val dir = Files.createTempDirectory("elysium-sharded-test-").toFile().apply { deleteOnExit() }
        val indexFile = File(dir, PersistentIndex.DEFAULT_FILENAME)

        // 1. Verify transparent migration from legacy v1 plain organic-index.json
        val legacyDoc = JSONObject()
            .put("id", "legacy-1")
            .put("title", "Legacy Open Guide")
            .put("path", "Organic/example.org")
            .put("url", "https://example.org/legacy-guide")
            .put("field", "web")
            .put("source", "organic-web")
            .put("authority", 0.85)
            .put("citations", JSONArray())
            .put("text", "A complete self-sovereign guide to open web indexing and peer crawling.")
        val legacyRoot = JSONObject()
            .put("version", 1)
            .put("count", 1)
            .put("documents", JSONArray().put(legacyDoc))
        indexFile.writeText(legacyRoot.toString(), Charsets.UTF_8)

        val migrated = PersistentIndex.load(indexFile)
        assertEquals("Legacy v1 index should migrate transparently", 1, migrated.size)
        assertEquals("https://example.org/legacy-guide", migrated[0].url)

        // 2. Save 40 docs into 16 gzip-compressed shards + manifest
        val docs = (1..40).map { i ->
            Doc(
                id = "doc-$i",
                title = "Open Web Resource Number $i",
                path = "Organic/site$i.example.org",
                url = "https://site$i.example.org/articles/guide-$i",
                field = "web",
                source = "common-crawl-cdx",
                authority = 0.70 + (i % 10) * 0.02,
                citations = emptyList(),
                text = "Detailed independent guide $i covering open web crawling, sitemap parsing, and sharded gzip compression on device. ".repeat(4),
                expiresAt = System.currentTimeMillis() + 86_400_000L,
            )
        }
        val stats = PersistentIndex.save(indexFile, docs)
        assertTrue("Expected multiple active gzip shards", stats.shardCount in 2..16)
        assertEquals(40, stats.totalDocs)
        assertTrue("Expected compressed shard bytes > 0", stats.totalCompressedBytes > 0L)
        assertTrue("Expected organic-manifest.json written", File(dir, PersistentIndex.MANIFEST_FILENAME).exists())
        val gzShards = dir.listFiles { f -> f.name.startsWith("organic-shard-") && f.name.endsWith(".json.gz") } ?: emptyArray()
        assertTrue("Expected .json.gz shard files on disk", gzShards.isNotEmpty())

        // Verify compression shrinks payload vs uncompressed JSON
        val rawEstimate = docs.sumOf { it.text.length + it.title.length + it.url.length }
        assertTrue("Gzip shards ($stats.totalCompressedBytes B) should be smaller than raw text ($rawEstimate B)", stats.totalCompressedBytes < rawEstimate)

        val reloaded = PersistentIndex.load(indexFile)
        assertEquals("All 40 docs should round-trip cleanly from .json.gz shards", 40, reloaded.size)

        // 3. Learned Capstone 56/57 RankingLedger persistence (ranking-ledger.json.gz)
        val ledgerFile = File(dir, RankingLedger.DEFAULT_FILENAME)
        val ledger = RankingLedger()
        ledger.recordRankingOutcome("open web crawling", listOf("https://sba.gov/guide" to 0.92, "https://investopedia.com/money" to 0.85))
        ledger.recordFeedback("https://sba.gov/guide", useful = true)
        ledger.save(ledgerFile)
        assertTrue("Expected ranking-ledger.json.gz written", ledgerFile.exists() && ledgerFile.length() > 10)

        val reloadedLedger = RankingLedger()
        assertTrue(reloadedLedger.load(ledgerFile))
        assertTrue("Learned boost for sba.gov should persist > 0", reloadedLedger.boostFor("open web crawling", "https://sba.gov/other") > 0.0)
    }

    @Test
    fun canonicalUrlStrippingAndHardenedUrlSanitizerAndStrictCsp() {
        // #4 Canonical URL normalization
        val dirty = "HTTPS://Example.COM:443/Finance/Guide/?utm_source=x&fbclid=abc&gclid=123&mc_cid=9&mc_eid=8&page=2#section-top"
        val clean = UrlSanitizer.canonicalizeUrl(dirty)
        assertEquals("https://example.com/Finance/Guide?page=2", clean)

        val trailingSlash = UrlSanitizer.canonicalizeUrl("https://example.org/docs/start/?utm_medium=social")
        assertEquals("https://example.org/docs/start", trailingSlash)

        // #45 Hardened URL sanitizer blocks javascript:, data:, file://, vbscript:, blob:
        assertFalse(UrlSanitizer.isSafeWebUrl("javascript:alert(1)"))
        assertFalse(UrlSanitizer.isSafeWebUrl("DATA:text/html,<script>alert(1)</script>"))
        assertFalse(UrlSanitizer.isSafeWebUrl("file:///etc/passwd"))
        assertFalse(UrlSanitizer.isSafeWebUrl("vbscript:msgbox(1)"))
        assertFalse(UrlSanitizer.isSafeWebUrl("blob:https://example.com/123"))
        assertFalse(ElysiumCore.isExternalWebUrl("javascript:alert(1)"))
        assertEquals("#", UrlSanitizer.sanitizeHref("javascript:alert(1)"))
        assertEquals("#", UrlSanitizer.sanitizeHref("data:text/html;base64,PHNjcmlwdD4="))
        assertEquals("#", UrlSanitizer.sanitizeHref("file:///sdcard/secret.txt"))
        assertEquals("https://sba.gov/funding", UrlSanitizer.sanitizeHref("https://sba.gov/funding"))
        assertEquals("elysium://wiki", UrlSanitizer.sanitizeHref("elysium://wiki"))

        // #44 Strict CSP + #38 Wiki search box + #37 Empty state
        val core = testCore()
        val shield = ShieldEngine()
        val dns = DnsEngine(shield)
        val wikiHtml = InternalPages.render("elysium://wiki?q=gzip", shield, dns, core)
        assertTrue("Expected strict CSP meta tag", wikiHtml.contains("Content-Security-Policy") && wikiHtml.contains("default-src 'none'"))
        assertTrue("Expected Wiki in-page search form", wikiHtml.contains("action=\"elysium://wiki\"") && wikiHtml.contains("name=\"q\""))
        assertTrue("Expected Wiki filter to match gzip section", wikiHtml.contains("organic-shard-00.json.gz"))

        val emptySearchHtml = InternalPages.render("elysium://search?q=xyznonexistentterm987&tab=organic&page=1", shield, dns, core)
        assertTrue("Expected inline expanding-crawl state instead of blank page", emptySearchHtml.contains("No exact match yet") && emptySearchHtml.contains("Expand Organic Crawl"))

        // Compliance check: zero forbidden terms
        for (term in listOf("ACME", "SHA-512", "50 rounds", "MD6-128")) {
            assertFalse("Wiki must not contain $term", wikiHtml.contains(term, ignoreCase = true))
        }
    }

    @Test
    fun domainDiversityCapScoringBoostsEvictionAndPrivateModeFirewall() {
        // #21 Domain-diversity cap: max 3 per host per 50-result page
        val cards = mutableListOf<SearchCard>()
        for (i in 1..10) {
            cards += SearchCard("w-$i", "Wiki Article $i", "Organic/wiki", "https://en.wikipedia.org/wiki/Topic_$i", "snippet", 0.95 - i * 0.01, "shard-0")
        }
        for (i in 1..10) {
            cards += SearchCard("s-$i", "Primary Site $i", "Organic/site$i", "https://site$i.org/guide", "snippet", 0.80 - i * 0.01, "shard-1")
        }
        val diversified = ElysiumCore.applyDomainDiversity(cards, maxPerHostPerPage = 3, pageSize = 50)
        val page1 = diversified.take(13)
        val wikiCount = page1.count { UrlSanitizer.normalizedHost(it.url) == "en.wikipedia.org" }
        assertEquals("Wikipedia must be capped at 3 slots on Page 1", 3, wikiCount)

        // #23 Title/slug boosts + #24 exact-phrase bonus + #27 thin/spam demotion + #28 query snippet windowing
        val core = testCore(maxExternal = 5)
        core.ingest(
            Doc(
                id = "good-1",
                title = "How to Start a Small Business Guide",
                path = "Organic/sba.gov",
                url = "https://sba.gov/how-to-start-a-small-business",
                field = "web",
                source = "outbound-crawl",
                authority = 0.88,
                citations = emptyList(),
                text = "Introduction to entrepreneurship. Learning how to start a small business requires market research, a solid business plan, funding options, and registering your legal structure with your state.",
                expiresAt = null,
            )
        )
        core.ingest(
            Doc(
                id = "thin-1",
                title = "Business",
                path = "Organic/spam.example",
                url = "https://spam.example/p",
                field = "web",
                source = "organic-web",
                authority = 0.88,
                citations = emptyList(),
                text = "business business business",
                expiresAt = null,
            )
        )
        val res = core.searchOrganicWeb("how to start a small business", limit = 10)
        assertTrue(res.cards.isNotEmpty())
        assertEquals("Rich exact-phrase + slug match should outrank thin spam doc", "good-1", res.cards[0].id)
        assertTrue("Snippet should contain matched phrase", res.cards[0].snippet.contains("small business", ignoreCase = true))

        // #15 LRU + quality-weighted eviction cap (maxExternal = 5)
        for (i in 1..8) {
            core.ingest(
                Doc(
                    id = "cap-$i",
                    title = "Cap Doc $i",
                    path = "Organic/cap$i.org",
                    url = "https://cap$i.org/page",
                    field = "web",
                    source = "organic-web",
                    authority = 0.50 + i * 0.05,
                    citations = emptyList(),
                    text = "Substantial organic document number $i with enough text to pass thin content checks cleanly.",
                    expiresAt = null,
                )
            )
        }
        assertEquals("External doc count must be capped at maxExternalDocs=5", 5, core.snapshotExternalWebDocs().size)

        // #18 Strict Private Mode firewall
        val dir = Files.createTempDirectory("elysium-private-test-").toFile().apply { deleteOnExit() }
        val privIndex = File(dir, PersistentIndex.DEFAULT_FILENAME)
        val addedPrivate = OrganicCrawler.indexVisitedPage(
            url = "https://private-bank.example/statement",
            title = "Private Page",
            htmlOrText = "<html><body><h1>Private Statement</h1><p>This page must never be persisted during private browsing mode.</p></body></html>",
            responseHeaders = emptyMap(),
            core = core,
            indexFile = privIndex,
            privateMode = true,
        )
        assertFalse("Private mode must block passive indexing", addedPrivate)
        assertFalse("Private mode must never create index file on disk", privIndex.exists())
    }

    @Test
    fun parsersForCommonCrawlSitemapMetadataAndContentTypeGuard() {
        // #1 Common Crawl CDX NDJSON parser
        val ndjson = """
            {"url": "https://www.sba.gov/business-guide/?utm_source=cc", "mime": "text/html", "status": "200"}
            {"url": "https://en.wikipedia.org/wiki/Money", "mime": "text/html", "status": "200"}
            {"url": "javascript:alert(1)", "mime": "text/html", "status": "200"}
            {"url": "https://www.investopedia.com/terms/m/money.asp", "mime": "text/html", "status": "200"}
        """.trimIndent()
        val ccUrls = OrganicCrawler.parseCommonCrawlCdx(ndjson, maxUrls = 10)
        assertEquals(listOf("https://www.sba.gov/business-guide", "https://www.investopedia.com/terms/m/money.asp"), ccUrls)

        // #3 sitemap.xml parser
        val sitemapXml = """
            <?xml version="1.0" encoding="UTF-8"?>
            <urlset><url><loc>https://example.org/guide-1/?utm_campaign=x</loc></url><url><loc>https://example.org/sub-sitemap.xml</loc></url><url><loc>javascript:void(0)</loc></url></urlset>
        """.trimIndent()
        val smUrls = OrganicCrawler.parseSitemapXml(sitemapXml, maxUrls = 5)
        assertEquals(listOf("https://example.org/guide-1"), smUrls)

        // #10 Structured metadata + #4 rel="canonical"
        val html = """
            <html><head>
              <title>Fallback Title</title>
              <meta property="og:title" content="Structured OG Title"/>
              <meta content="Clean meta description for organic snippet." name="description"/>
              <meta property="article:published_time" content="2026-12-01"/>
              <link rel="canonical" href="https://example.org/canonical-article/?utm_source=test"/>
            </head><body><h1>Primary Heading</h1><p>Body paragraph text with real details.</p>
              <a href="https://sba.gov/reference">SBA Reference</a>
              <a href="javascript:alert(1)">Bad JS Link</a>
            </body></html>
        """.trimIndent()
        val extracted = OrganicCrawler.parseHtmlDocument("https://example.org/raw-article?fbclid=1", html, "web", "Organic/example.org")
        assertEquals("https://example.org/canonical-article", extracted.doc.url)
        assertEquals("Structured OG Title", extracted.doc.title)
        assertTrue(extracted.doc.text.contains("Clean meta description"))
        assertTrue(extracted.doc.text.contains("2026-12-01"))
        assertTrue(extracted.outboundLinks.contains("https://sba.gov/reference"))
        assertFalse(extracted.outboundLinks.any { it.startsWith("javascript:", true) })

        // #8 Content-Type binary guard
        assertTrue(OrganicCrawler.isAllowedTextContentType("text/html; charset=utf-8"))
        assertTrue(OrganicCrawler.isAllowedTextContentType("application/json"))
        assertFalse(OrganicCrawler.isAllowedTextContentType("image/png"))
        assertFalse(OrganicCrawler.isAllowedTextContentType("application/pdf"))
        assertFalse(OrganicCrawler.isAllowedTextContentType("video/mp4"))
    }
}
