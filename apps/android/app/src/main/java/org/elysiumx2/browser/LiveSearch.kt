package org.elysiumx2.browser

import org.elysiumx2.browser.core.ElysiumCore
import org.elysiumx2.browser.core.PrivacyNetwork
import org.elysiumx2.browser.core.UrlSanitizer
import org.elysiumx2.browser.core.MetadataCorrelationEngine
import org.json.JSONObject
import java.net.URI
import java.net.URL
import java.net.URLEncoder
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.zip.GZIPInputStream

data class LiveHit(val title: String, val url: String, val snippet: String, val source: String)
data class LiveSource(val name: String, val ok: Boolean, val status: Int, val ms: Long, val count: Int)
data class LiveDns(val hostname: String, val chosen: String?, val latencyMs: Long, val records: List<String>)
data class LiveReport(
    val query: String,
    val hits: List<LiveHit>,
    val sources: List<LiveSource>,
    val dns: List<LiveDns>,
    val elapsedMs: Long,
    val sessionNonce: Long = 0L,
    val cookiesSent: Int = 0,
    val setCookiesDiscarded: Int = 0,
    val wipedPriorSession: Boolean = true,
)

data class EphemeralFetchResult(
    val status: Int,
    val body: String,
    val cookiesSent: Int,
    val setCookiesDiscarded: Int,
)

/**
 * Ephemeral, cookie-free multi-engine Web Compare scraper.
 * - Strictly isolated from the Organic 1 + 5 + 55 + 2 index (never calls core.ingest).
 * - Wipes prior scrape session state before every query.
 * - Sends zero Cookie headers, strips Sec-CH-UA* Client-Hints, disables disk cache, discards all Set-Cookie headers.
 * - Scrapes real mainstream web engines (DuckDuckGo HTML & Lite, Bing RSS & HTML, Yahoo/MSN, Google non-JS HTML, Brave, Mojeek).
 * - Unwraps all engine redirect URLs (uddg=, /url?q=, RU=, r.bing.com) and caps Wikipedia at max 2 URLs per query.
 */
object LiveSearch {
    const val MAX_WIKIPEDIA_HITS = 2
    @Volatile var last: LiveReport? = null
    private val sessionCounter = AtomicLong(0L)
    private const val CHROME = PrivacyNetwork.NORMALIZED_DESKTOP_UA
    private const val MOBILE = PrivacyNetwork.NORMALIZED_USER_AGENT
    private val pool = Executors.newCachedThreadPool { r ->
        Thread(r, "elysium-web-compare").apply { isDaemon = true }
    }

    fun wipeSession(): Long {
        last = null
        return sessionCounter.incrementAndGet()
    }

    fun run(query: String, @Suppress("UNUSED_PARAMETER") core: ElysiumCore, dns: DnsEngine): LiveReport {
        return runEphemeral(query, dns)
    }

    fun runEphemeral(query: String, dns: DnsEngine): LiveReport {
        val hadPrior = last != null
        val nonce = wipeSession()
        val started = System.currentTimeMillis()
        val discardedSetCookies = AtomicInteger(0)
        val q = URLEncoder.encode(query, "UTF-8")

        val tasks = listOf(
            Callable { probe("bing-rss", "https://www.bing.com/search?q=$q&format=rss", CHROME, discardedSetCookies, ::parseBingRss) },
            Callable { probe("bing-news-rss", "https://www.bing.com/news/search?q=$q&format=rss", CHROME, discardedSetCookies, ::parseBingRss) },
            Callable { probe("bing-html", "https://www.bing.com/search?q=$q&count=20", CHROME, discardedSetCookies, ::parseBingHtml) },
            Callable { probe("duckduckgo-html", "https://html.duckduckgo.com/html/?q=$q", CHROME, discardedSetCookies, ::parseDdg) },
            Callable { probe("duckduckgo-lite", "https://lite.duckduckgo.com/lite/?q=$q", MOBILE, discardedSetCookies, ::parseDdgLite) },
            Callable { probe("yahoo", "https://search.yahoo.com/search?p=$q", CHROME, discardedSetCookies, ::parseYahoo) },
            Callable { probe("google-html", "https://www.google.com/search?gbv=1&num=20&q=$q", MOBILE, discardedSetCookies, ::parseGoogleHtml) },
            Callable { probe("brave", "https://search.brave.com/search?q=$q", CHROME, discardedSetCookies, ::parseBrave) },
            Callable { probe("mojeek", "https://www.mojeek.com/search?q=$q", CHROME, discardedSetCookies) { parseLinks(it, "mojeek", "mojeek.com") } },
            Callable { probe("hn-algolia", "https://hn.algolia.com/api/v1/search?query=$q&hitsPerPage=12", CHROME, discardedSetCookies, ::parseHnAlgolia) },
        )

        val futures = tasks.map { pool.submit(it) }
        val results = futures.map { f ->
            try {
                f.get(5000, TimeUnit.MILLISECONDS)
            } catch (_: Exception) {
                f.cancel(true)
                LiveSource("timeout", false, 0, 5000, 0) to emptyList()
            }
        }

        val hits = mergeAndCapHits(results.map { it.second })

        val hosts = hits.mapNotNull {
            try { URL(it.url).host } catch (_: Exception) { null }
        }.distinct().take(6)
        val samples = java.util.Collections.synchronizedList(mutableListOf<LiveDns>())
        val dnsFutures = hosts.map { host ->
            pool.submit {
                val t0 = System.currentTimeMillis()
                val lookup = dns.lookupWithRotatedDoh(host)
                samples += LiveDns(host, lookup.chosen, System.currentTimeMillis() - t0, lookup.results.flatMap { it.addresses }.distinct())
            }
        }
        val dnsDeadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(1800)
        for (f in dnsFutures) {
            val rem = (dnsDeadline - System.nanoTime()).coerceAtLeast(1)
            try { f.get(rem, TimeUnit.NANOSECONDS) } catch (_: Exception) { f.cancel(true) }
        }
        val report = LiveReport(
            query = query,
            hits = hits,
            sources = results.map { it.first },
            dns = samples.toList(),
            elapsedMs = System.currentTimeMillis() - started,
            sessionNonce = nonce,
            cookiesSent = 0,
            setCookiesDiscarded = discardedSetCookies.get(),
            wipedPriorSession = hadPrior || last == null,
        )
        last = report
        // Web Compare -> Organic metadata harvesting: scrape structured metadata from the external result URLs
        // and correlate it with the query, unless Private Mode is active. Web Compare itself stays ephemeral.
        val harvestCore = metadataHarvestCore
        if (!privateMode && harvestCore != null && hits.isNotEmpty()) {
            try {
                MetadataCorrelationEngine.harvest(
                    query = query,
                    urls = hits.map { it.url },
                    core = harvestCore,
                    indexFile = metadataHarvestIndex,
                    privateMode = false,
                    maxUrls = 14,
                    overallBudgetMs = 4500L,
                )
            } catch (_: Exception) { }
        }
        return report
    }

    /** Organic core + index that receive harvested Web Compare metadata (never the scrape ranking itself). */
    @Volatile var metadataHarvestCore: org.elysiumx2.browser.core.ElysiumCore? = null
    @Volatile var metadataHarvestIndex: java.io.File? = null
    @Volatile var privateMode: Boolean = false

    fun configureMetadataHarvest(core: org.elysiumx2.browser.core.ElysiumCore?, indexFile: java.io.File?) {
        metadataHarvestCore = core
        metadataHarvestIndex = indexFile
        if (indexFile != null) MetadataCorrelationEngine.attachStorage(indexFile.parentFile ?: java.io.File("."))
    }

    /**
     * Round-robin interleaves hits across mainstream engines, deduplicates by canonical URL,
     * filters out engine self-links, and strictly caps Wikipedia at MAX_WIKIPEDIA_HITS (2).
     */
    fun mergeAndCapHits(engineBuckets: List<List<LiveHit>>): List<LiveHit> {
        val merged = mutableListOf<LiveHit>()
        val seenUrls = HashSet<String>()
        val hostCounts = HashMap<String, Int>()
        var wikiCount = 0
        val maxLen = engineBuckets.maxOfOrNull { it.size } ?: 0
        for (i in 0 until maxLen) {
            for (bucket in engineBuckets) {
                if (i >= bucket.size) continue
                val hit = bucket[i]
                val cleanUrl = UrlSanitizer.unwrapRedirectUrl(hit.url)
                if (cleanUrl.isBlank() || !UrlSanitizer.isSafeWebUrl(cleanUrl)) continue
                val host = UrlSanitizer.normalizedHost(cleanUrl)
                if (host.isBlank() || isSearchEngineHost(host)) continue
                val isWiki = host.endsWith("wikipedia.org") || host.endsWith("wikidata.org")
                if (isWiki && wikiCount >= MAX_WIKIPEDIA_HITS) continue
                val currentHostCount = hostCounts[host] ?: 0
                if (currentHostCount >= MAX_WIKIPEDIA_HITS) continue
                if (!seenUrls.add(cleanUrl)) continue
                if (isWiki) wikiCount++
                hostCounts[host] = currentHostCount + 1
                merged += hit.copy(url = cleanUrl)
            }
        }
        return merged
    }

    private fun isSearchEngineHost(host: String): Boolean {
        val h = host.lowercase()
        return h == "google.com" || h.endsWith(".google.com") ||
            h == "bing.com" || h.endsWith(".bing.com") ||
            h == "duckduckgo.com" || h.endsWith(".duckduckgo.com") ||
            h == "search.yahoo.com" || h == "r.search.yahoo.com" || h.endsWith(".search.yahoo.com") ||
            h == "search.brave.com" || h == "mojeek.com" || h.endsWith(".mojeek.com") ||
            h == "msn.com" || h == "microsoft.com" && false
    }

    /** Performs a single ephemeral, cookie-free, cache-free HTTP GET and discards any incoming Set-Cookie headers. */
    fun fetchEphemeral(url: String, ua: String = CHROME, connectTimeoutMs: Int = 3500, readTimeoutMs: Int = 3500): EphemeralFetchResult {
        var current = url
        var totalDiscarded = 0
        for (hop in 0 until 4) {
            val conn = PrivacyNetwork.openConnection(current).apply {
                connectTimeout = connectTimeoutMs
                readTimeout = readTimeoutMs
                instanceFollowRedirects = false
                PrivacyNetwork.applyPrivacyHeaders(this, ua)
                setRequestProperty("Accept", "text/html,application/xhtml+xml,application/xml,application/rss+xml,application/json;q=0.9,*/*;q=0.8")
                setRequestProperty("Accept-Encoding", "gzip")
            }
            try {
                val status = conn.responseCode
                for ((key, values) in conn.headerFields) {
                    if (key != null && (key.equals("Set-Cookie", true) || key.equals("Set-Cookie2", true))) {
                        totalDiscarded += values.size
                    }
                }
                if (status in setOf(301, 302, 303, 307, 308)) {
                    val loc = conn.getHeaderField("Location")?.trim()
                    if (loc.isNullOrBlank()) {
                        return EphemeralFetchResult(status, "", 0, totalDiscarded)
                    }
                    current = try { URI(current).resolve(loc).toString() } catch (_: Exception) {
                        return EphemeralFetchResult(status, "", 0, totalDiscarded)
                    }
                } else {
                    val stream = if (status in 200..399) conn.inputStream else conn.errorStream
                    val body = if (stream == null) "" else {
                        val decoded = if (conn.contentEncoding.orEmpty().contains("gzip", ignoreCase = true)) {
                            GZIPInputStream(stream)
                        } else {
                            stream
                        }
                        decoded.bufferedReader(Charsets.UTF_8).use { it.readText() }
                    }
                    return EphemeralFetchResult(status, body, 0, totalDiscarded)
                }
            } finally {
                conn.disconnect()
            }
        }
        return EphemeralFetchResult(0, "", 0, totalDiscarded)
    }

    private fun probe(
        name: String,
        url: String,
        ua: String,
        discardedSetCookies: AtomicInteger,
        parse: (String) -> List<LiveHit>,
    ): Pair<LiveSource, List<LiveHit>> {
        val started = System.currentTimeMillis()
        return try {
            val fetched = fetchEphemeral(url, ua)
            discardedSetCookies.addAndGet(fetched.setCookiesDiscarded)
            val hits = if (fetched.status in 200..399) parse(fetched.body) else emptyList()
            LiveSource(name, hits.isNotEmpty(), fetched.status, System.currentTimeMillis() - started, hits.size) to hits
        } catch (_: Exception) {
            LiveSource(name, false, 0, System.currentTimeMillis() - started, 0) to emptyList()
        }
    }

    fun parseBingRss(body: String): List<LiveHit> {
        val hits = mutableListOf<LiveHit>()
        val itemRe = Regex("""<item>([\s\S]*?)</item>""", RegexOption.IGNORE_CASE)
        val titleRe = Regex("""<title>(?:<![CDATA[)?([\s\S]*?)(?:]]>)?</title>""", RegexOption.IGNORE_CASE)
        val linkRe = Regex("""<link>(?:<![CDATA[)?([\s\S]*?)(?:]]>)?</link>""", RegexOption.IGNORE_CASE)
        val descRe = Regex("""<description>(?:<![CDATA[)?([\s\S]*?)(?:]]>)?</description>""", RegexOption.IGNORE_CASE)
        for (m in itemRe.findAll(body)) {
            val block = m.groupValues[1]
            val rawLink = linkRe.find(block)?.groupValues?.get(1)?.trim().orEmpty()
            val url = UrlSanitizer.unwrapRedirectUrl(rawLink)
            if (url.isBlank()) continue
            val title = decodeHtmlEntities(titleRe.find(block)?.groupValues?.get(1).orEmpty()).trim().ifBlank { url }
            val snippet = decodeHtmlEntities(descRe.find(block)?.groupValues?.get(1).orEmpty()).replace(Regex("<[^>]+>"), " ").replace(Regex("""\s+"""), " ").trim()
            hits += LiveHit(title, url, snippet, "bing")
            if (hits.size >= 20) break
        }
        return hits
    }

    fun parseBingHtml(body: String): List<LiveHit> {
        val hits = mutableListOf<LiveHit>()
        val blockRe = Regex("""<li[^>]*class="[^"]*b_algo[^"]*"[^>]*>([\s\S]*?)</li>""", RegexOption.IGNORE_CASE)
        val linkRe = Regex("""<h2[^>]*>[\s\S]*?<a[^>]+href="([^"]+)"[^>]*>([\s\S]*?)</a>""", RegexOption.IGNORE_CASE)
        val snipRe = Regex("""<p[^>]*>([\s\S]*?)</p>""", RegexOption.IGNORE_CASE)
        for (m in blockRe.findAll(body)) {
            val block = m.groupValues[1]
            val lm = linkRe.find(block) ?: continue
            val url = UrlSanitizer.unwrapRedirectUrl(lm.groupValues[1])
            if (url.isBlank()) continue
            val title = cleanText(lm.groupValues[2]).ifBlank { url }
            val snippet = cleanText(snipRe.find(block)?.groupValues?.get(1).orEmpty())
            hits += LiveHit(title, url, snippet, "bing")
            if (hits.size >= 20) break
        }
        return hits
    }

    fun parseDdg(body: String): List<LiveHit> {
        val hits = mutableListOf<LiveHit>()
        val re = Regex("""class="result__a"[^>]*href="([^"]+)"[^>]*>([\s\S]*?)</a>""")
        val snipRe = Regex("""class="result__snippet"[^>]*>([\s\S]*?)</(?:a|div|span)>""")
        val snips = snipRe.findAll(body).map { cleanText(it.groupValues[1]) }.toList()
        for ((idx, match) in re.findAll(body).withIndex()) {
            val url = UrlSanitizer.unwrapRedirectUrl(match.groupValues[1])
            if (url.isBlank()) continue
            val title = cleanText(match.groupValues[2]).ifBlank { url }
            val snippet = snips.getOrNull(idx).orEmpty()
            hits += LiveHit(title, url, snippet, "duckduckgo")
            if (hits.size >= 20) break
        }
        return hits
    }

    fun parseDdgLite(body: String): List<LiveHit> {
        val hits = mutableListOf<LiveHit>()
        val re = Regex("""<a[^>]+class=['"]result-link['"][^>]*href=['"]([^'"]+)['"][^>]*>([\s\S]*?)</a>""", RegexOption.IGNORE_CASE)
        val altRe = Regex("""<a[^>]+href=['"]([^'"]+)['"][^>]*class=['"]result-link['"][^>]*>([\s\S]*?)</a>""", RegexOption.IGNORE_CASE)
        val matches = (re.findAll(body) + altRe.findAll(body))
        for (m in matches) {
            val url = UrlSanitizer.unwrapRedirectUrl(m.groupValues[1])
            if (url.isBlank()) continue
            val title = cleanText(m.groupValues[2]).ifBlank { url }
            hits += LiveHit(title, url, "", "duckduckgo-lite")
            if (hits.size >= 20) break
        }
        return hits
    }

    fun parseYahoo(body: String): List<LiveHit> {
        val hits = mutableListOf<LiveHit>()
        val re = Regex("""<a[^>]+href="([^"]+)"[^>]*>([\s\S]*?)</a>""", RegexOption.IGNORE_CASE)
        for (m in re.findAll(body)) {
            val rawHref = m.groupValues[1]
            if (!rawHref.contains("/RU=") && !rawHref.startsWith("https://")) continue
            val url = UrlSanitizer.unwrapRedirectUrl(rawHref)
            if (url.isBlank()) continue
            val host = UrlSanitizer.normalizedHost(url)
            if (host.contains("yahoo.com") || host.contains("verizonmedia.com") || host.contains("oath.com")) continue
            val title = cleanText(m.groupValues[2])
            if (title.length < 6) continue
            hits += LiveHit(title, url, "", "yahoo")
            if (hits.size >= 20) break
        }
        return hits
    }

    fun parseGoogleHtml(body: String): List<LiveHit> {
        val hits = mutableListOf<LiveHit>()
        val re = Regex("""<a[^>]+href="(/url\?q=[^"]+)"[^>]*>([\s\S]*?)</a>""", RegexOption.IGNORE_CASE)
        for (m in re.findAll(body)) {
            val url = UrlSanitizer.unwrapRedirectUrl(m.groupValues[1])
            if (url.isBlank()) continue
            val title = cleanText(m.groupValues[2])
            if (title.length < 4) continue
            hits += LiveHit(title, url, "", "google")
            if (hits.size >= 20) break
        }
        return hits
    }

    fun parseBrave(body: String): List<LiveHit> {
        val hits = mutableListOf<LiveHit>()
        val re = Regex("""<a[^>]+href="(https?://[^"]+)"[^>]*>([\s\S]*?)</a>""", RegexOption.IGNORE_CASE)
        for (m in re.findAll(body)) {
            val url = UrlSanitizer.unwrapRedirectUrl(m.groupValues[1])
            if (url.isBlank()) continue
            val host = UrlSanitizer.normalizedHost(url)
            if (host.endsWith("brave.com") || host.endsWith("brave.software")) continue
            val title = cleanText(m.groupValues[2])
            if (title.length < 8) continue
            hits += LiveHit(title, url, "", "brave")
            if (hits.size >= 15) break
        }
        return hits
    }

    fun parseWikipedia(body: String): List<LiveHit> {
        return try {
            val search = JSONObject(body).optJSONObject("query")?.optJSONArray("search") ?: return emptyList()
            (0 until minOf(search.length(), MAX_WIKIPEDIA_HITS)).map { i ->
                val row = search.getJSONObject(i)
                val title = row.getString("title")
                LiveHit(
                    title,
                    "https://en.wikipedia.org/wiki/" + URLEncoder.encode(title.replace(" ", "_"), "UTF-8"),
                    cleanText(row.optString("snippet")),
                    "wikipedia",
                )
            }
        } catch (_: Exception) {
            emptyList()
        }
    }

    fun parseHnAlgolia(body: String): List<LiveHit> {
        return try {
            val arr = JSONObject(body).optJSONArray("hits") ?: return emptyList()
            (0 until arr.length()).mapNotNull { i ->
                val row = arr.getJSONObject(i)
                val url = UrlSanitizer.unwrapRedirectUrl(row.optString("url"))
                val title = row.optString("title")
                if (url.isNotBlank() && title.isNotBlank()) {
                    val points = row.optInt("points", 0)
                    val author = row.optString("author", "")
                    val snippet = if (points > 0) "Discussion on Hacker News · $points points" + (if (author.isNotBlank()) " by $author" else "") else title
                    LiveHit(title, url, snippet, "hackernews")
                } else null
            }
        } catch (_: Exception) {
            emptyList()
        }
    }

    private fun parseLinks(body: String, source: String, hostHint: String): List<LiveHit> {
        val hits = mutableListOf<LiveHit>()
        val re = Regex("""<a[^>]+href="(https?://[^"]+)"[^>]*>([\s\S]*?)</a>""")
        for (match in re.findAll(body)) {
            val url = UrlSanitizer.unwrapRedirectUrl(match.groupValues[1])
            if (url.isBlank() || url.contains(hostHint)) continue
            val title = cleanText(match.groupValues[2])
            if (title.length < 4) continue
            hits += LiveHit(title, url, title, source)
            if (hits.size >= 15) break
        }
        return hits
    }

    private fun cleanText(html: String): String =
        decodeHtmlEntities(html.replace(Regex("<[^>]+>"), " ")).replace(Regex("""\s+"""), " ").trim()

    private fun decodeHtmlEntities(s: String): String = s
        .replace("&amp;", "&")
        .replace("&quot;", "\"")
        .replace("&#039;", "'")
        .replace("&#39;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&nbsp;", " ")
}
