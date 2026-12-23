package org.elysiumx2.browser

import org.elysiumx2.browser.core.Doc
import org.elysiumx2.browser.core.ElysiumCore
import org.elysiumx2.browser.core.OrganicCrawler
import org.elysiumx2.browser.core.PrivacyNetwork
import org.elysiumx2.browser.core.UrlSanitizer
import org.elysiumx2.browser.core.expandWithSynonyms
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.net.Proxy
import java.util.Base64

class Phase2OptimizationsTest {

    @Test
    fun universalOmniboxUrlMatrixAndDangerousSchemeBlocking() {
        assertEquals("https://anysite.com", Address.classify("anysite.com"))
        assertEquals("https://www.anysite.com", Address.classify("www.anysite.com"))
        assertEquals("https://anysite.com/a?b=1#c", Address.classify("https://anysite.com/a?b=1#c"))
        assertEquals("http://anysite.com", Address.classify("http://anysite.com"))
        assertEquals("https://anysite.com/docs?q=1", Address.classify("//anysite.com/docs?q=1"))
        assertEquals("http://localhost", Address.classify("localhost"))
        assertEquals("http://localhost:3000", Address.classify("localhost:3000"))
        assertEquals("http://127.0.0.1:8080", Address.classify("127.0.0.1:8080"))
        assertEquals("http://192.168.1.1", Address.classify("192.168.1.1"))
        assertEquals("https://192.168.1.10:8443", Address.classify("192.168.1.10:8443"))
        assertEquals("http://[::1]:8080", Address.classify("[::1]:8080"))
        assertEquals("https://[2001:db8::1]:8443/api", Address.classify("[2001:db8::1]:8443/api"))
        assertEquals("https://xn--mnchen-3ya.de/info", Address.classify("münchen.de/info"))
        assertEquals("https://elysium.technology/spec", Address.classify("elysium.technology/spec"))
        assertEquals("https://art.museum", Address.classify("art.museum"))
        for (bad in listOf("javascript:alert(1)", "data:text/html,<script>1</script>", "vbscript:msgbox(1)", "file:///etc/passwd")) {
            assertTrue("Expected blocked scheme for $bad", Address.isBlockedScheme(bad))
            assertEquals("elysium://newtab", Address.classify(bad))
            assertFalse(UrlSanitizer.isSafeInternalOrWebHref(bad))
        }
        for (nonUrl in listOf("v2.1", "3.14", "Mr. Smith", "how to make money")) {
            assertTrue("Expected search URL for $nonUrl", Address.classify(nonUrl).startsWith("elysium://search?q="))
            assertFalse("Must not classify as bare domain: $nonUrl", Address.isBareDomain(nonUrl))
        }
    }

    @Test
    fun antiMetadataPrivacyRedirectUnwrappingTrackerStrippingClientHintsAndDoHRotation() {
        val googleRedirect = "https://www.google.com/url?q=https%3A%2F%2Fexample.org%2Fguide%3Fved%3D123%26ei%3Dabc%26srsltid%3Dxyz%26utm_source%3Dg%26keep%3D1&sa=U"
        assertEquals("https://example.org/guide?keep=1", UrlSanitizer.unwrapRedirectUrl(googleRedirect))
        val ddgRedirect = "//duckduckgo.com/l/?uddg=https%3A%2F%2Finvestopedia.com%2Fmoney%3Fmsclkid%3D999%26yclid%3D777"
        assertEquals("https://investopedia.com/money", UrlSanitizer.unwrapRedirectUrl(ddgRedirect))
        val yahooRedirect = "https://r.search.yahoo.com/_ylt=Awr/RU=https%3a%2f%2fnerdwallet.com%2farticle%3figshid%3Dabc/RK=2/RS=xyz"
        assertEquals("https://nerdwallet.com/article", UrlSanitizer.unwrapRedirectUrl(yahooRedirect))
        val target = "https://forbes.com/advisor/business/how-to-make-money/?utm_medium=cpc&id=42"
        val b64 = Base64.getUrlEncoder().withoutPadding().encodeToString(target.toByteArray(Charsets.UTF_8))
        val bingRedirect = "https://www.bing.com/ck/a?u=a1$b64&ntb=1"
        assertEquals("https://forbes.com/advisor/business/how-to-make-money?id=42", UrlSanitizer.unwrapRedirectUrl(bingRedirect))
        val stripped = PrivacyNetwork.stripClientHintHeaders(mapOf(
            "Sec-CH-UA" to "Chromium",
            "Sec-CH-UA-Platform" to "Android",
            "Referer" to "https://elysium.local/search?q=secret",
            "Accept-Language" to "fr-FR,fr;q=0.9",
            "Accept" to "text/html",
        ))
        assertFalse(stripped.keys.any { it.lowercase().startsWith("sec-ch-ua") })
        assertFalse(stripped.keys.any { it.equals("referer", ignoreCase = true) })
        assertEquals(PrivacyNetwork.NORMALIZED_ACCEPT_LANGUAGE, stripped["Accept-Language"])
        assertEquals("text/html", stripped["Accept"])
        assertTrue(PrivacyNetwork.configureProxy("socks5://127.0.0.1:9050"))
        assertEquals(Proxy.Type.SOCKS, PrivacyNetwork.currentProxy().type())
        assertTrue(PrivacyNetwork.configureProxy("http://127.0.0.1:8080"))
        assertEquals(Proxy.Type.HTTP, PrivacyNetwork.currentProxy().type())
        assertTrue(PrivacyNetwork.configureProxy(""))
        assertEquals(Proxy.NO_PROXY, PrivacyNetwork.currentProxy())
        val dns = DnsEngine(ShieldEngine())
        val seen = (1..10).map { dns.nextRotatedDohResolver().ip }.toSet()
        assertTrue("Expected rotation across multiple distinct DoH resolvers, got $seen", seen.size >= 8)
    }

    @Test
    fun webCompareStrictWikipediaCapAndLiveDiverseMainstreamDomains() {
        val wikiHeavy = (1..6).map { i ->
            LiveHit("Wiki $i", "https://en.wikipedia.org/wiki/Topic_$i", "snippet", "bing")
        } + listOf(
            LiveHit("NerdWallet", "https://www.nerdwallet.com/article/finance/how-to-make-money", "guide", "bing"),
            LiveHit("Investopedia", "https://www.investopedia.com/how-to-make-money", "finance", "duckduckgo"),
            LiveHit("Forbes", "https://www.forbes.com/advisor/how-to-make-money", "ideas", "yahoo"),
        )
        val capped = LiveSearch.mergeAndCapHits(listOf(wikiHeavy))
        val wikiSurviving = capped.count { UrlSanitizer.normalizedHost(it.url).endsWith("wikipedia.org") }
        assertEquals("Wikipedia must be strictly capped at 2", 2, wikiSurviving)
        assertEquals(5, capped.size)
        val dns = DnsEngine(ShieldEngine())
        val report = LiveSearch.runEphemeral("how to make money", dns)
        assertEquals(0, report.cookiesSent)
        val liveWikiCount = report.hits.count { UrlSanitizer.normalizedHost(it.url).endsWith("wikipedia.org") }
        assertTrue("Live Web Compare must cap Wikipedia <= 2, got $liveWikiCount", liveWikiCount <= LiveSearch.MAX_WIKIPEDIA_HITS)
        val nonWikiHosts = report.hits.map { UrlSanitizer.normalizedHost(it.url) }.filter { !it.endsWith("wikipedia.org") && it.isNotBlank() }.distinct()
        val srcSummary = report.sources.joinToString(", ") { it.name + ":" + it.count }
        println("[PHASE2-WEB-COMPARE] hits=" + report.hits.size + " nonWikiHosts=" + nonWikiHosts.size + " wikiCount=" + liveWikiCount + " elapsed=" + report.elapsedMs + "ms sample=" + nonWikiHosts.take(8) + " sources=[" + srcSummary + "]")
        assertTrue("Expected diverse non-Wikipedia mainstream web domains in Web Compare, got $nonWikiHosts (sources=$srcSummary)", nonWikiHosts.size >= 3)
    }

    @Test
    fun adaptiveRecrawlSynonymExpansionClickFeedbackAndDeveloperModeGating() {
        val url = "https://example.org/phase2-recrawl-test"
        val t0 = 1_700_000_000_000L
        OrganicCrawler.markCrawled(url, t0)
        assertFalse(OrganicCrawler.shouldRecrawl(url, t0 + 60_000L, 3_600_000L))
        assertTrue(OrganicCrawler.shouldRecrawl(url, t0 + 4_000_000L, 3_600_000L))
        val expanded = expandWithSynonyms(setOf("money"))
        assertTrue(expanded.contains("incom"))
        assertTrue(expanded.contains("earn"))
        val core = core()
        val normalUrl = "https://normal-click-test.example.org/article"
        val privateUrl = "https://private-click-test.example.org/article"
        val beforeNormal = core.rankingLedger.boostFor("how to make money", normalUrl)
        core.recordClickFeedback("how to make money", normalUrl, privateMode = false)
        val afterNormal = core.rankingLedger.boostFor("how to make money", normalUrl)
        assertTrue("Click feedback must boost host in normal mode", afterNormal > beforeNormal)
        val beforePrivate = core.rankingLedger.boostFor("how to make money", privateUrl)
        core.recordClickFeedback("how to make money", privateUrl, privateMode = true)
        val afterPrivate = core.rankingLedger.boostFor("how to make money", privateUrl)
        assertEquals("Click feedback must be skipped in Private Mode", beforePrivate, afterPrivate, 1e-9)
        val freshDoc = Doc("f1", "Fresh", "https://example.org/fresh", "/web", "web", "crawl", 0.8, emptyList(), "fresh text", expiresAt = System.currentTimeMillis() + 25L * 86400_000L)
        val staleDoc = Doc("s1", "Stale", "https://example.org/stale", "/web", "web", "crawl", 0.8, emptyList(), "stale text", expiresAt = System.currentTimeMillis() - 86400_000L)
        assertTrue(core.freshnessBoost(freshDoc) > core.freshnessBoost(staleDoc))
        val shield = ShieldEngine()
        val dns = DnsEngine(shield)
        val endUserHtml = InternalPages.render("elysium://search?q=BM25&tab=organic&page=1", shield, dns, core, darkMode = true, prefs = SearchPreferences(developerMode = false))
        assertTrue(endUserHtml.contains("name=\"referrer\" content=\"no-referrer\""))
        assertFalse("End-user default UI must hide engine-chip", endUserHtml.contains("class=\"engine-chip\""))
        assertFalse("End-user default UI must hide raw mesh telemetry", endUserHtml.contains("mesh ✓"))
        val devHtml = InternalPages.render("elysium://search?q=BM25&tab=organic&page=1", shield, dns, core, darkMode = true, prefs = SearchPreferences(developerMode = true))
        assertTrue("Developer Mode must reveal engine-chip", devHtml.contains("class=\"engine-chip\""))
        assertTrue("Developer Mode must reveal mesh telemetry", devHtml.contains("mesh ✓"))
    }

    @Test
    fun activityMainXmlPassesGuiConsultantResponsivenessAudit() {
        val xmlFile = listOf(
            File("src/main/res/layout/activity_main.xml"),
            File("app/src/main/res/layout/activity_main.xml"),
        ).first { it.exists() }
        val xml = xmlFile.readText()
        assertTrue("Must have 18dp favicon ImageView beside lock", xml.contains("android:id=\"@+id/favicon\""))
        assertTrue("Must have menuProxy button", xml.contains("android:id=\"@+id/menuProxy\""))
        assertTrue("Must have menuDevMode button", xml.contains("android:id=\"@+id/menuDevMode\""))
        assertFalse("Vault buttons must not have fixed 34dp height", xml.contains("android:layout_height=\"34dp\""))
        assertFalse("RPP buttons must not have fixed 32dp height", xml.contains("android:layout_height=\"32dp\""))
        assertFalse("Menu rows must not use ellipsize=none", Regex("<Button[^>]*>").findAll(xml).any { it.value.contains("android:ellipsize=\"none\"") })
    }

    @Test
    fun wikipediaExtLinksParserExtractsPrimarySourcesCleanly() {
        val sample = """
            {
              "query": {
                "pages": {
                  "123": {
                    "extlinks": [
                      {"url": "https://www.sec.gov/investor/pubs/tenthingstoconsider.htm"},
                      {"url": "https://www.investor.gov/introduction-investing"},
                      {"url": "https://en.wikipedia.org/wiki/Ignored_Self"},
                      {"url": "javascript:alert(1)"},
                      {"url": "https://www.khanacademy.org/college-careers-more/personal-finance"}
                    ]
                  }
                }
              }
            }
        """.trimIndent()
        val links = OrganicCrawler.parseWikipediaExtLinks(sample, maxLinks = 10)
        assertEquals(3, links.size)
        assertTrue(links.any { it.contains("sec.gov") })
        assertTrue(links.any { it.contains("investor.gov") })
        assertTrue(links.any { it.contains("khanacademy.org") })
        assertFalse(links.any { it.contains("wikipedia.org") || it.startsWith("javascript:") })
    }

    @Test
    fun organicHybridCrawlReturnsBroadDiverseOpenWebNaturally() {
        val c = core()
        val report = OrganicCrawler.crawlForQuery("how to make money", c, privateMode = true)
        assertFalse("Organic crawl must never use external search-engine scrapers", report.externalScrapersUsed)
        val res = c.searchOrganicWeb("how to make money", limit = 60, privateMode = true)
        val cards = res.cards
        assertTrue("Expected rich Organic results, got ${cards.size}", cards.size >= 15)
        assertEquals("All 63 algorithms (1+5+55+2) must run", 63, res.trace.count { it.ran })
        assertEquals("Zero internal elysium:// links in Organic Web results", 0, cards.count { it.url.startsWith("elysium://") })
        val uniqueDomains = cards.map { UrlSanitizer.normalizedHost(it.url) }.filter { it.isNotBlank() }.distinct()
        val top10Hosts = cards.take(10).map { UrlSanitizer.normalizedHost(it.url) }
        println("[Organic Hybrid Live] query='how to make money' totalCards=${cards.size} uniqueDomains=${uniqueDomains.size} sources=${report.sources} top10=$top10Hosts")
        assertTrue("Expected >= 12 distinct open-web domains naturally via hybrid crawl, got ${uniqueDomains.size}: $uniqueDomains", uniqueDomains.size >= 12)
    }
    private fun core(): ElysiumCore {
        val candidates = listOf(
            File("../../../packages/core/data"),
            File("../../packages/core/data"),
            File("src/main/assets/core"),
        )
        val dir = candidates.firstOrNull { File(it, "corpus.json").exists() }
            ?: error("core data not found")
        return ElysiumCore.fromDirectory(dir)
    }
}
