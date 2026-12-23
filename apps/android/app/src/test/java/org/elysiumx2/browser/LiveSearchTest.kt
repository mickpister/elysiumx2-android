package org.elysiumx2.browser

import org.elysiumx2.browser.core.ElysiumCore
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class LiveSearchTest {
    @Test
    fun classifiesUrlsAndQueries() {
        assertEquals("https://example.com", Address.classify("example.com"))
        assertEquals("http://localhost:8080", Address.classify("localhost:8080"))
        assertEquals("gopher://gopher.floodgap.com/1/", Address.classify("gopher://gopher.floodgap.com/1/"))
        assertTrue(Address.classify("rust memory safety").startsWith("elysium://search?q="))
    }

    @Test
    fun liveSearchReturnsClickableWebUrlsAndDnsTelemetryWithoutPollutingOrganicIndex() {
        val core = core()
        val docsBefore = core.docCount()
        val dns = DnsEngine(ShieldEngine())
        val report = LiveSearch.run("rust memory safety", core, dns)
        assertTrue(report.hits.isNotEmpty())
        assertTrue(report.hits.all { it.url.startsWith("http://") || it.url.startsWith("https://") })
        assertTrue(report.dns.isNotEmpty())
        assertEquals(0, report.cookiesSent)
        assertEquals("Web Compare scrape must not pollute Organic index", docsBefore, core.docCount())
        assertEquals(15, dns.resolvers.size)
        val scored = core.search("rust memory safety")
        assertEquals(63, scored.trace.size)
    }

    @Test
    fun homePageEmbedsLogoUsesUnifiedHeaderAndOmitsDuplicateSearchBox() {
        val pages = InternalPages.render("elysium://newtab", ShieldEngine(), DnsEngine(ShieldEngine()), core())
        assertTrue(pages.contains(LogoAsset.DATA_URI))
        assertTrue(pages.contains("ElysiumX² Browser"))
        assertFalse(pages.contains("file:///android_asset"))
        assertFalse(pages.contains("Gopher directory"))
        assertFalse(pages.contains("<form"))
        val xml = File("src/main/res/layout/activity_main.xml").takeIf { it.exists() }
            ?: File("app/src/main/res/layout/activity_main.xml")
        val layout = xml.readText()
        assertTrue(layout.contains("android:layout_width=\"0dp\""))
        assertTrue(layout.contains("android:layout_weight=\"1\""))
        assertTrue(layout.contains("omniboxPill"))
        assertTrue(layout.contains("android:minWidth=\"200dp\""))
    }

    @Test
    fun normalizesBareDomainsAndQueriesAndFollowsGoogleRedirect() {
        assertEquals("https://google.com", Address.normalize("google.com"))
        assertEquals("https://www.google.com", Address.normalize("www.google.com"))
        assertEquals("https://youtube.com/watch?v=1", Address.normalize("youtube.com/watch?v=1"))
        assertEquals("https://google.com", Address.normalize("  google.com.  "))
        assertEquals("elysium://search?q=best%20coffee", Address.normalize("best coffee"))

        val dns = DnsEngine(ShieldEngine())
        val client = InterceptClient(dns)
        val response = client.fetch("https://google.com", "GET", emptyMap(), null)
        assertEquals(200, response.status)
        assertTrue("Expected redirect to www.google.com, got ${response.finalUrl}", response.finalUrl.contains("www.google.com"))
        assertTrue(response.body.isNotEmpty())
        assertTrue(!response.headers.keys.any { it.equals("Transfer-Encoding", true) })
    }

    @Test
    fun searchPageRendersOrganicAndWebCompareTabsWithPagination() {
        val core = core()
        val dns = DnsEngine(ShieldEngine())
        val shield = ShieldEngine()
        val report = LiveSearch.run("nasa", core, dns)
        assertTrue("Expected live hits for nasa", report.hits.isNotEmpty())
        assertTrue("Expected parallel live search under 10s, got ${report.elapsedMs}ms", report.elapsedMs < 10_000)

        val loadingHtml = InternalPages.renderLoadingSearch("nasa", "compare")
        assertTrue(loadingHtml.contains("Web Compare"))
        assertTrue(loadingHtml.contains("nasa"))

        val compareHtml = InternalPages.render("elysium://search?q=nasa&tab=compare&page=1", shield, dns, core)
        assertTrue(compareHtml.contains("result-card"))
        assertTrue(compareHtml.contains("result-title"))
        assertTrue(compareHtml.contains("https://"))
        assertTrue(compareHtml.contains("Ephemeral session"))
    }

    private fun core(): ElysiumCore {
        val candidates = listOf(
            File("../../../packages/core/data"),
            File("../../packages/core/data"),
            File("src/main/assets/core"),
        )
        val dir = candidates.firstOrNull { File(it, "corpus.json").exists() }
            ?: error("core data not found from ${File(".").absolutePath}")
        return ElysiumCore.fromDirectory(dir)
    }
}
