package org.elysiumx2.browser

import org.elysiumx2.browser.core.ElysiumCore
import org.elysiumx2.browser.core.UrlSanitizer
import org.elysiumx2.browser.core.GopherResponse
import org.elysiumx2.browser.pqc.PqcRuntime
import org.elysiumx2.browser.pqc.WrapRuntime
import java.net.URLEncoder
import kotlin.math.ceil
import kotlin.math.max
import kotlin.math.min

data class SearchPreferences(
    val resultsPerPage: Int = 50,
    val mixScrapedEngines: Boolean = false,
    val developerMode: Boolean = false,
) {
    val safePerPage: Int get() = resultsPerPage.coerceIn(10, 100)
}

private data class DisplayCard(
    val title: String,
    val url: String,
    val snippet: String,
    val brandLabel: String,
    val isOrganic: Boolean,
)

object InternalPages {
    fun render(
        url: String,
        shield: ShieldEngine,
        dns: DnsEngine,
        core: ElysiumCore,
        darkMode: Boolean = true,
        prefs: SearchPreferences = SearchPreferences(),
    ): String {
        val title = when {
            url.contains("wiki") -> "ElysiumX² Wiki"
            url.contains("search") -> "Search"
            url.contains("gopher") -> "ElysiumX² Directory"
            url.contains("model") -> "Engine Status"
            url.contains("dns") -> "15-DNS Resolvers"
            url.contains("shield") -> "Shield"
            url.contains("pqc") || url.contains("security") -> "PQC Security & Lock"
            url.contains("vault") -> "Password Vault"
            url.contains("cookies") -> "Cookie Vault"
            url.contains("feedback") -> "Feedback"
            else -> "ElysiumX²"
        }
        val home = url.contains("elysium://newtab") || url == "elysium://search" || (url.startsWith("elysium://search?") && UriQuery.param(url, "q").isBlank())
        val isSearch = url.contains("elysium://search") && UriQuery.param(url, "q").isNotBlank()
        val body = when {
            isSearch -> searchBody(url, core, prefs)
            url.contains("elysium://wiki") -> wikiBody(url, core)
            url.contains("elysium://gopher") -> gopherBody(url, core)
            url.contains("elysium://model") -> modelBody(core)
            url.contains("elysium://dnis") -> return org.elysiumx2.browser.dnis.DnisPages.renderOnboarding(darkMode)
            url.contains("elysium://dns") -> dnsBody(dns)
            url.contains("elysium://shield") -> shieldBody(shield)
            url.contains("elysium://pqc") || url.contains("elysium://security") -> pqcBody()
            url.contains("elysium://cookies") -> cookieBody()
            url.contains("elysium://vault") -> "<div class='card'><p>URL-bound PQC-encrypted password vault. Open Password Vault from the menu.</p></div>"
            url.contains("elysium://feedback") -> feedbackBody(url, core)
            else -> homeBody(core, prefs)
        }
        val header = if (home || isSearch) "" else """<header class="page-head"><img src="${LogoAsset.DATA_URI}" alt="ElysiumX²"/><div><h1>$title</h1></div></header>"""
        return shell(title, header, body, darkMode)
    }

    fun renderLoadingSearch(query: String, tab: String = "organic", darkMode: Boolean = true): String {
        val q = escape(query)
        val enc = encodeQuery(query)
        val organicActive = if (tab != "compare") "active" else ""
        val compareActive = if (tab == "compare") "active" else ""
        val msg = if (tab == "compare") "Running ephemeral cookie-free Web Compare for <strong>$q</strong>…" else "Running ElysiumX² organic mesh search for <strong>$q</strong>…"
        val body = """
            <nav class="tab-bar">
              <a class="tab-btn $organicActive" href="elysium://search?q=$enc&amp;tab=organic&amp;page=1">Organic</a>
              <a class="tab-btn $compareActive" href="elysium://search?q=$enc&amp;tab=compare&amp;page=1">Web Compare</a>
            </nav>
            <div class="card"><p class="muted">$msg</p></div>
        """.trimIndent()
        return shell("Search", "", body, darkMode)
    }

    fun renderGopherResponse(response: GopherResponse, darkMode: Boolean = true): String {
        val safeUrl = escape(response.url)
        val content = if (response.items.isNotEmpty()) {
            val rows = response.items.joinToString("") { item ->
                val display = escape(item.display.ifBlank { item.selector.ifBlank { "—" } })
                if (item.resolvedUrl != null) {
                    """<article class="result-card"><div class="result-meta"><span class="brand-badge">ElysiumX²</span><span class="result-url">${escape(item.resolvedUrl)}</span></div><a class="result-title" rel="noreferrer noopener" referrerpolicy="no-referrer" href="${escape(UrlSanitizer.sanitizeHref(item.resolvedUrl))}">$display</a></article>"""
                } else {
                    """<div class="gopher-info">$display</div>"""
                }
            }
            rows
        } else {
            """<pre class="gopher-pre">${escape(response.text)}</pre>"""
        }
        val body = """
            <div class="status-strip"><span><strong>ElysiumX²</strong> · $safeUrl</span><span>${response.elapsedMs} ms</span></div>
            $content
        """.trimIndent()
        return shell(response.host, "", body, darkMode)
    }

    fun renderErrorPage(url: String, reason: String, darkMode: Boolean = true): String {
        val safeUrl = escape(url)
        val safeReason = escape(reason.ifBlank { "The site could not be reached." })
        val body = """
            <div class="error-box">
              <h2>This page could not be loaded</h2>
              <p class="muted">$safeUrl</p>
              <div class="card"><strong>Details:</strong> $safeReason</div>
              <div class="error-actions">
                <a class="btn-primary" href="${escape(UrlSanitizer.sanitizeHref(url))}">Retry</a>
                <a class="btn-secondary" href="elysium://newtab">Home</a>
              </div>
            </div>
        """.trimIndent()
        return shell("Page Unavailable", "", body, darkMode)
    }

    private fun shell(title: String, header: String, body: String, darkMode: Boolean): String {
        val bg = if (darkMode) "#121316" else "#FFFFFF"
        val surface = if (darkMode) "#1E1F24" else "#F8F9FA"
        val border = if (darkMode) "#2D3039" else "#E2E5E9"
        val text = if (darkMode) "#F1F3F5" else "#202124"
        val muted = if (darkMode) "#9AA0A6" else "#5F6368"
        val accent = if (darkMode) "#8AB4F8" else "#1A73E8"
        val badgeBg = if (darkMode) "#1F2937" else "#E8F0FE"
        val badgeText = if (darkMode) "#93C5FD" else "#1967D2"
        val tabActiveBg = if (darkMode) "#262933" else "#E8F0FE"
        val link = if (darkMode) "#8AB4F8" else "#1A0DAB"
        val urlColor = if (darkMode) "#9AA0A6" else "#202124"
        return """
            <!doctype html>
            <html><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/><meta name="referrer" content="no-referrer"/><meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'; form-action elysium:"/>
            <title>${escape(title)} · ElysiumX² Browser</title>
            <style>
              *{box-sizing:border-box}
              body{margin:0;background:$bg;color:$text;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;line-height:1.5;font-size:14px}
              a{color:$accent;text-decoration:none}
              a:hover{text-decoration:underline}
              main{max-width:860px;margin:0 auto;padding:8px 14px 32px}
              .page-head{display:flex;align-items:center;gap:10px;padding:10px 0 14px;border-bottom:1px solid $border;margin-bottom:14px}
              .page-head img{width:28px;height:28px;border-radius:6px}
              .page-head h1{margin:0;font-size:18px;font-weight:600}
              .tab-bar{display:flex;align-items:center;gap:8px;padding:4px 0 10px;border-bottom:1px solid $border;margin-bottom:10px}
              .tab-btn{padding:6px 14px;border-radius:999px;font-size:13px;font-weight:600;color:$muted;border:1px solid transparent}
              .tab-btn.active{color:$accent;background:$tabActiveBg;border-color:$border}
              .tab-meta{margin-left:auto;font-size:12px;color:$muted;display:flex;align-items:center;gap:8px}
              .tab-meta img{width:18px;height:18px;border-radius:4px}
              .status-strip{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:6px;padding:6px 10px;border-radius:8px;background:$surface;border:1px solid $border;font-size:12px;color:$muted;margin-bottom:10px}
              .result-card{padding:11px 0;border-bottom:1px solid $border}
              .result-meta{display:flex;align-items:center;gap:8px;margin-bottom:3px;min-width:0}
              .brand-badge{display:inline-flex;align-items:center;padding:1px 7px;border-radius:999px;font-size:11px;font-weight:600;background:$badgeBg;color:$badgeText;flex-shrink:0}
              .source-badge{display:inline-flex;align-items:center;padding:1px 7px;border-radius:999px;font-size:11px;font-weight:600;background:$surface;color:$muted;border:1px solid $border;flex-shrink:0}
              .result-url{font-size:12px;color:$urlColor;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
              .result-title{display:block;font-size:16px;font-weight:500;color:$link;margin:2px 0 3px}
              .result-snippet{margin:0;font-size:13px;color:$muted}
              .pagination{display:flex;justify-content:center;align-items:center;gap:6px;padding:22px 0 12px;flex-wrap:wrap}
              .page-link{display:inline-flex;align-items:center;justify-content:center;min-width:34px;height:34px;padding:0 10px;border-radius:999px;font-size:13px;font-weight:600;color:$text;background:$surface;border:1px solid $border}
              .page-link.active{background:$accent;color:#121316;border-color:$accent}
              .card{background:$surface;border:1px solid $border;border-radius:10px;padding:12px 14px;margin-bottom:10px}
              .card h2,.card h3{margin:0 0 6px;font-size:15px}
              .card p{margin:4px 0}
              .muted{color:$muted}
              .engine-chip{margin-bottom:10px;background:$surface;border:1px solid $border;border-radius:8px;padding:6px 10px;font-size:12px;color:$muted}
              .engine-chip summary{cursor:pointer;display:flex;justify-content:space-between;align-items:center;list-style:none}
              .engine-chip-body{margin-top:8px;padding-top:8px;border-top:1px solid $border}
              table{width:100%;border-collapse:collapse;font-size:12px;margin-top:6px}
              th,td{text-align:left;padding:6px 8px;border-bottom:1px solid $border}
              .gopher-info{font-family:monospace;font-size:12px;color:$muted;white-space:pre-wrap;padding:2px 0}
              .gopher-pre{font-family:monospace;font-size:12px;white-space:pre-wrap;background:$surface;border:1px solid $border;border-radius:8px;padding:12px;overflow-x:auto}
              .error-box{padding:24px 0}
              .error-actions{display:flex;gap:10px;margin-top:14px}
              .btn-primary,.btn-secondary{padding:8px 16px;border-radius:999px;font-size:13px;font-weight:600}
              .btn-primary{background:$accent;color:#121316}
              .btn-secondary{background:$surface;color:$text;border:1px solid $border}
              .wiki-search-form{display:flex;gap:8px;margin-bottom:14px}
              .wiki-search-input{flex:1;padding:9px 12px;border-radius:10px;border:1px solid $border;background:$surface;color:$text;font-size:14px}
              .wiki-search-btn{padding:9px 14px;border-radius:10px;border:1px solid $border;background:$accent;color:#121316;font-weight:600;font-size:13px;cursor:pointer}
            </style>
            </head><body><main>$header$body</main></body></html>
        """.trimIndent()
    }

    /** Compact front-page results frame: NO oversized hero logo, NO duplicate mid-page search box. */
    private fun homeBody(core: ElysiumCore, prefs: SearchPreferences): String {
        val modeLabel = if (prefs.mixScrapedEngines) "Mix Scraped Engines" else "ElysiumX² Only"
        val docs = core.snapshotExternalWebDocs().filter { !it.text.contains("Gopher directory", ignoreCase = true) }.take(prefs.safePerPage)
        val cardsHtml = docs.joinToString("") { doc ->
            """<article class="result-card"><div class="result-meta"><span class="brand-badge">ElysiumX²</span><span class="result-url">${escape(doc.url)}</span></div><a class="result-title" rel="noreferrer noopener" referrerpolicy="no-referrer" href="${escape(UrlSanitizer.sanitizeHref(doc.url))}">${escape(doc.title)}</a><p class="result-snippet">${escape(doc.text.take(200))}</p></article>"""
        }
        return """
            <nav class="tab-bar">
              <a class="tab-btn active" href="elysium://newtab">Organic</a>
              <a class="tab-btn" href="elysium://wiki">Wiki</a>
              <span class="tab-meta"><img src="${LogoAsset.DATA_URI}" alt="ElysiumX²"/><span>${if (prefs.developerMode) "ElysiumX² · $modeLabel · ${core.docCount()} indexed" else "ElysiumX²"}</span></span>
            </nav>
            <div class="status-strip"><span>Self-sovereign on-device index · Enter a URL or search query in the top bar</span><span>${prefs.safePerPage}/page</span></div>
            ${cardsHtml.ifBlank { "<div class='card'><p class='muted'>Type any search query or domain in the top header bar to begin.</p></div>" }}
        """.trimIndent()
    }

    private fun searchBody(url: String, core: ElysiumCore, prefs: SearchPreferences): String {
        val q = UriQuery.param(url, "q")
        val enc = encodeQuery(q)
        val tab = UriQuery.param(url, "tab").lowercase().takeIf { it == "compare" } ?: "organic"
        val perPage = prefs.safePerPage
        val requestedPage = UriQuery.param(url, "page").toIntOrNull()?.coerceAtLeast(1) ?: 1

        val live = LiveSearch.last?.takeIf { it.query == q }
        val coreResult = core.searchOrganicWeb(q, limit = perPage * 5)

        val allCards: List<DisplayCard> = if (tab == "compare") {
            (live?.hits ?: emptyList()).filter { ElysiumCore.isExternalWebUrl(it.url) }.map {
                DisplayCard(it.title, it.url, it.snippet, it.source, isOrganic = false)
            }
        } else {
            val organic = coreResult.cards.filter { ElysiumCore.isExternalWebUrl(it.url) }.map {
                DisplayCard(it.title, it.url, it.snippet, "ElysiumX²", isOrganic = true)
            }
            if (prefs.mixScrapedEngines && live != null) {
                val seen = organic.map { it.url }.toMutableSet()
                val extra = live.hits.filter { seen.add(it.url) }.map {
                    DisplayCard(it.title, it.url, it.snippet, it.source, isOrganic = false)
                }
                organic + extra
            } else {
                organic
            }
        }

        val totalCount = allCards.size
        val totalPages = max(1, min(5, ceil(totalCount.toDouble() / perPage.toDouble()).toInt()))
        val page = requestedPage.coerceIn(1, 5)
        val fromIdx = (page - 1) * perPage
        val pageSlice = if (fromIdx < totalCount) allCards.subList(fromIdx, min(fromIdx + perPage, totalCount)) else emptyList()

        val cardsHtml = pageSlice.joinToString("") { card ->
            val badge = if (card.isOrganic) """<span class="brand-badge">ElysiumX²</span>""" else """<span class="source-badge">${escape(card.brandLabel)}</span>"""
            """<article class="result-card"><div class="result-meta">$badge<span class="result-url">${escape(card.url)}</span></div><a class="result-title" rel="noreferrer noopener" referrerpolicy="no-referrer" href="${escape(UrlSanitizer.sanitizeHref(card.url))}">${escape(card.title)}</a><p class="result-snippet">${escape(card.snippet)}</p></article>"""
        }

        val ran = coreResult.trace.count { it.ran }
        val total = coreResult.trace.size
        val modeLabel = if (prefs.mixScrapedEngines) "Mix Scraped Engines" else "ElysiumX² Only"
        val statusStrip = if (tab == "compare") {
            if (prefs.developerMode) {
                val info = live?.let { "${it.hits.size} scraped · ${it.elapsedMs} ms · Ephemeral session (0 cookies sent, ${it.setCookiesDiscarded} Set-Cookie discarded)" }
                    ?: "Ephemeral cookie-free Web Compare"
                """<div class="status-strip"><span>$info</span><span>Isolated from Organic</span></div>"""
            } else {
                val countLabel = live?.let { "${it.hits.size} results · Ephemeral session" } ?: "Ephemeral session"
                """<div class="status-strip"><span>$countLabel</span><span>Cookie-free</span></div>"""
            }
        } else {
            if (prefs.developerMode) {
                """<details class="engine-chip"><summary><span>${totalCount} organic results · Page $page · $modeLabel</span><span>$ran/$total mesh ✓ ▾</span></summary><div class="engine-chip-body"><div>1 + 5 + 55 + 2 active mesh · Capstone 56 compressed · Capstone 57 reverse-coordinated · <a href="elysium://model">Inspect trace</a> · <a href="elysium://wiki">Wiki</a></div></div></details>"""
            } else {
                """<div class="status-strip"><span>${totalCount} results · Page $page</span><span>$modeLabel</span></div>"""
            }
        }

        val paginationLinks = buildString {
            if (page > 1) {
                append("""<a class="page-link" href="elysium://search?q=$enc&amp;tab=$tab&amp;page=${page - 1}">Prev</a>""")
            }
            for (p in 1..5) {
                val active = if (p == page) " active" else ""
                append("""<a class="page-link$active" href="elysium://search?q=$enc&amp;tab=$tab&amp;page=$p">$p</a>""")
            }
            if (page < max(totalPages, 5)) {
                append("""<a class="page-link" href="elysium://search?q=$enc&amp;tab=$tab&amp;page=${page + 1}">Next</a>""")
            }
        }

        val organicActive = if (tab == "organic") "active" else ""
        val compareActive = if (tab == "compare") "active" else ""
        return """
            <nav class="tab-bar">
              <a class="tab-btn $organicActive" href="elysium://search?q=$enc&amp;tab=organic&amp;page=1">Organic</a>
              <a class="tab-btn $compareActive" href="elysium://search?q=$enc&amp;tab=compare&amp;page=1">Web Compare</a>
              <span class="tab-meta"><img src="${LogoAsset.DATA_URI}" alt="ElysiumX²"/><span>$perPage/page</span></span>
            </nav>
            $statusStrip
            ${cardsHtml.ifBlank {
                """<div class="card">
                  <h3>No exact match yet — expanding crawl</h3>
                  <p class="muted">No organic results on page $page for <strong>${escape(q)}</strong> yet. Run a deeper multi-hop crawl or check ephemeral cookie-free Web Compare.</p>
                  <div class="error-actions">
                    <a class="btn-primary" href="elysium://search?q=$enc&amp;tab=organic&amp;page=1&amp;deep=1">Expand Organic Crawl</a>
                    <a class="btn-secondary" href="elysium://search?q=$enc&amp;tab=compare&amp;page=1">Open Web Compare</a>
                  </div>
                </div>""".trimIndent()
            }}
            <footer class="pagination">$paginationLinks</footer>
        """.trimIndent()
    }

    private fun wikiBody(url: String, core: ElysiumCore): String {
        val filterQ = UriQuery.param(url, "q").trim()
        val filterTerms = filterQ.lowercase().split(Regex("\\s+")).filter { it.length >= 2 }
        val sections = listOf(
            "Self-Sovereign On-Device Search (ElysiumX²)" to
                "<p>ElysiumX² runs its hybrid organic search engine directly on your device with no third-party search server. A local robots-compliant crawler combines Common Crawl open-web discovery, primary-source reference link extraction, sitemap.xml spidering, RSS/Atom feeds, and RFC 1436 Gopher directory links, and passively indexes non-private pages you visit.</p>" +
                "<p class=\"muted\">Currently indexed on this device: <strong>${core.docCount()}</strong> organic documents stored across 16 compressed gzip shards (<code>organic-shard-00.json.gz</code>..<code>15.json.gz</code>) with atomic crash-safe writes and LRU + quality eviction.</p>",
            "Active Interconnected 1 + 5 + 55 + 2 Mesh &amp; Learned Ledger" to
                "<p>Every organic query runs through the Master Orchestrator, 5 recursive stages (Perceive, Integrate, Reason, Generate, Reflect), all 55 specialized channels, Capstone 56 (Compounded Recursive Compression), and Capstone 57 (Reverse Coordination). Capstone 56 and Capstone 57 enforces domain-diversity caps (max 3 results per host per 50-result page) and learns per-host authority over time in a compressed <code>ranking-ledger.json.gz</code> file — with zero orphan algorithms.</p>",
            "Ephemeral Cookie-Free Web Compare Scraping" to
                "<p>When you open the <strong>Web Compare</strong> tab or toggle <strong>Mix Scraped Engines</strong> in the top-right ⋮ menu, external search engines are queried in a fresh, wiped ephemeral session. Every scrape request sends zero <code>Cookie</code> headers, discards any incoming <code>Set-Cookie</code> headers, and erases the prior scrape session before each new search so no third-party engine can track you across queries.</p>",
            "Persistent Local Tier-2 Encrypted Cookie Vault &amp; Private Mode" to
                "<p>Your own browsing cookies stay encrypted locally inside the on-device Tier-2 Encrypted Cookie Vault. External search scrapes never read from, write to, or import cookies into your vault, and Private Mode tabs strictly firewall visited pages and learned ranking weights from ever writing to your persistent on-disk index.</p>",
            "Strict Internal CSP &amp; URL Sanitization" to
                "<p>All internal <code>elysium://</code> documentation and search pages enforce a strict Content-Security-Policy (<code>default-src 'none'; img-src data:; style-src 'unsafe-inline'; form-action elysium:</code>) and sanitize every untrusted crawled URL, blocking <code>javascript:</code>, <code>data:</code>, and <code>file://</code> links. Internal <code>elysium://</code> pages are strictly separated from Organic web search.</p>",
        )
        val matched = if (filterTerms.isEmpty()) {
            sections
        } else {
            sections.filter { (heading, html) ->
                val hay = (heading + " " + html.replace(Regex("<[^>]+>"), " ")).lowercase()
                filterTerms.all { hay.contains(it) }
            }
        }
        val sectionsHtml = if (matched.isNotEmpty()) {
            matched.joinToString("") { (heading, html) ->
                """<div class="card wiki-section"><h2>$heading</h2>$html</div>"""
            }
        } else {
            """<div class="card"><p class="muted">No internal ElysiumX² Wiki sections matched <strong>${escape(filterQ)}</strong>. <a href="elysium://wiki">Show all documentation</a></p></div>"""
        }
        val clearLink = if (filterQ.isNotBlank()) """<a class="btn-secondary" href="elysium://wiki">Clear</a>""" else ""
        return """
            <form class="wiki-search-form" action="elysium://wiki" method="get">
              <input class="wiki-search-input" type="search" name="q" value="${escape(filterQ)}" placeholder="Search internal ElysiumX² documentation…"/>
              <button class="wiki-search-btn" type="submit">Search Wiki</button>
              $clearLink
            </form>
            $sectionsHtml
        """.trimIndent()
    }

    private fun gopherBody(url: String, core: ElysiumCore): String {
        val path = url.substringAfter("elysium://gopher", "").substringBefore("?").trim('/')
        val (menus, docs) = core.gopherList(path)
        val menuHtml = menus.joinToString("") { "<div class='card'><a href='elysium://gopher/${it.path}'>${escape(it.name)}</a></div>" }
        val docHtml = docs.joinToString("") { "<article class='result-card'><div class='result-meta'><span class='brand-badge'>ElysiumX²</span><span class='result-url'>${escape(it.url)}</span></div><a class='result-title' href='${escape(UrlSanitizer.sanitizeHref(it.url))}'>${escape(it.title)}</a><p class='result-snippet'>${escape(it.text.take(200))}</p></article>" }
        return menuHtml + docHtml
    }

    private fun modelBody(core: ElysiumCore): String {
        val last = core.last ?: core.search("How does BM25 rank documents?")
        val rows = last.trace.joinToString("") { t ->
            "<tr><td>${escape(t.id)}</td><td>${escape(t.name)}</td><td>${if (t.ran) "✓" else "—"}</td><td>${escape(t.summary)}</td></tr>"
        }
        return """
            <div class="card">
              <p><strong>1 + 5 + 55 + 2 Active Mesh</strong> · Query: ${escape(last.inquiry)} · Status: ${escape(last.decisionStatus)} · Converged: ${last.fluxConverged}</p>
              <p class="muted">Organic documents: ${last.totalOrganicDocs} · Active channels: ${last.meshActiveChannels}/55 · Capstone 57 reranked: ${last.capstone57Reranked}</p>
            </div>
            <table><thead><tr><th>ID</th><th>Channel</th><th>Ran</th><th>Signal</th></tr></thead><tbody>$rows</tbody></table>
        """.trimIndent()
    }

    private fun dnsBody(dns: DnsEngine): String {
        val rows = dns.resolvers.joinToString("") { r ->
            "<tr><td>${escape(r.name)}</td><td>${escape(r.ip)}</td><td>${escape(r.doh)}</td></tr>"
        }
        return "<div class='card'><p>${dns.resolvers.size} parallel DoH resolvers configured.</p></div><table><thead><tr><th>Resolver</th><th>IP</th><th>DoH Endpoint</th></tr></thead><tbody>$rows</tbody></table>"
    }

    private fun shieldBody(shield: ShieldEngine): String {
        val blocked = shield.shouldBlock("https://doubleclick.net/track")
        return "<div class='card'><p>ElysiumX² Shield blocks trackers and strips tracking query parameters on every navigation (tracker filter active: <strong>" + (if (blocked) "yes" else "ready") + "</strong>).</p></div>"
    }

    private fun pqcBody(): String {
        val rows = PqcRuntime.sessions.values.joinToString("") { session ->
            val inspection = WrapRuntime.inspection(session.host, session)
            "<div class='card'><h3>${escape(session.host)} · ${escape(inspection.lock.uppercase())}</h3>" +
                "<p>${escape(inspection.title)}</p>" +
                pqcStatusLines(inspection, session.cookies.size) +
                "</div>"
        }
        return "<div class='card'><p>Dynamic keyring fingerprint: <strong>${escape(PqcRuntime.keyring.fingerprint)}</strong></p>" +
            "<p class='muted'>ML-DSA-65 · ML-KEM-768 · active K_sess suite follows the bound origin.</p></div>" +
            (rows.ifBlank { "<div class='card'><p class='muted'>No HTTPS origin bound yet.</p></div>" })
    }

    /**
     * elysium://pqc card status lines. Maroon (non-Certbot) origins run only the local
     * unidirectional browser-side overlay, so the server-side Certbot tier fields would all
     * read n/a; show plain Browser Overlay / Server Certbot status instead. Certbot-enabled
     * origins (Green, Amber, Red) keep the full Tier 1/2/3, K_sess suite and sealed cookie detail.
     */
    internal fun pqcStatusLines(inspection: org.elysiumx2.browser.pqc.LockInspection, sealedCookies: Int): String {
        if (inspection.lock == "maroon" && inspection.mode == "UNIDIRECTIONAL") {
            return "<p>Browser Overlay: Active (TLS leaf-bound · Unidirectional PQC · $sealedCookies sealed cookies)</p>" +
                "<p>Server Certbot: Not installed on this site (standard HTTPS)</p>"
        }
        return "<p>Tier 1: ${escape(inspection.algSuite ?: "n/a")} · Tier 2: ${escape(inspection.dnsQuorum ?: "n/a")}</p>" +
            "<p>Tier 3: ${escape(inspection.ipfsLock ?: "Not Enabled")} · ${escape(inspection.ipfsCid ?: "n/a")} · epoch ${escape(inspection.ipfsEpoch?.toString() ?: "n/a")}</p>" +
            "<p>Active K_sess suite: ${escape(inspection.suite ?: "none")} · Sealed cookies: $sealedCookies</p>"
    }

    private fun cookieBody(): String {
        val rows = PqcRuntime.sessions.values.joinToString("") { session ->
            "<tr><td>${escape(session.host)}</td><td>${session.cookies.size}</td><td>${escape(session.state)}</td></tr>"
        }
        return "<div class='card'><p>Persistent local Tier-2 Encrypted Cookie Vault for your browsing origins. Isolated from ephemeral Web Compare scrapes.</p></div><table><thead><tr><th>Origin</th><th>Sealed Cookies</th><th>State</th></tr></thead><tbody>$rows</tbody></table>"
    }

    private fun feedbackBody(url: String, core: ElysiumCore): String {
        val id = UriQuery.param(url, "id")
        val useful = UriQuery.param(url, "useful") == "1"
        if (id.isNotBlank()) core.recordFeedback(id, useful)
        return "<div class='card'><p>Recorded feedback for ${escape(id)}.</p></div>"
    }

    private fun encodeQuery(q: String): String = URLEncoder.encode(q, "UTF-8").replace("+", "%20")

    private fun escape(s: String) = s
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("\"", "&quot;")
        .replace("'", "&#39;")
}

object UriQuery {
    fun param(url: String, name: String): String {
        val q = url.substringAfter('?', "")
        return q.split('&').map { it.split('=', limit = 2) }.firstOrNull { it[0] == name }?.getOrNull(1)?.replace('+', ' ')?.let {
            java.net.URLDecoder.decode(it, "UTF-8")
        } ?: ""
    }
}
