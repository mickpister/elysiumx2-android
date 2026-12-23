package org.elysiumx2.browser.core

import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URI
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.zip.GZIPInputStream
import kotlin.math.ln
import kotlin.math.max
import kotlin.math.min

/**
 * Structured page metadata harvested statelessly and cookie-free from open-web pages
 * returned by Web Compare or any open-web organic crawl.
 */
data class HarvestedMetadata(
    val url: String,
    val canonicalUrl: String,
    val domain: String,
    val title: String,
    val metaDescription: String,
    val ogTitle: String,
    val ogDescription: String,
    val metaKeywords: List<String>,
    val h1: List<String>,
    val h2: List<String>,
    val keyphrases: List<String>,
    val harvestedAt: Long,
    val quality: Double,
    val queries: List<String> = emptyList(),
) {
    fun toJson(): JSONObject = JSONObject()
        .put("url", url)
        .put("canonicalUrl", canonicalUrl)
        .put("domain", domain)
        .put("title", title)
        .put("metaDescription", metaDescription)
        .put("ogTitle", ogTitle)
        .put("ogDescription", ogDescription)
        .put("metaKeywords", JSONArray(metaKeywords))
        .put("h1", JSONArray(h1))
        .put("h2", JSONArray(h2))
        .put("keyphrases", JSONArray(keyphrases))
        .put("harvestedAt", harvestedAt)
        .put("quality", quality)
        .put("queries", JSONArray(queries))

    fun allText(): String = (listOf(title, ogTitle, metaDescription, ogDescription) + metaKeywords + h1 + h2 + keyphrases)
        .filter { it.isNotBlank() }.joinToString(" ")

    fun headingsAndKeywords(): String = (h1 + h2 + metaKeywords + keyphrases).joinToString(" ")

    fun descriptionText(): String = listOf(metaDescription, ogDescription).filter { it.isNotBlank() }.joinToString(" ")

    fun toDoc(existing: Doc? = null): Doc {
        val metaText = listOf(descriptionText(), headingsAndKeywords()).filter { it.isNotBlank() }.joinToString(". ")
        val body = when {
            existing != null && existing.text.length >= metaText.length -> existing.text
            else -> (metaText + " " + (existing?.text ?: "")).trim()
        }.ifBlank { title }
        return Doc(
            id = GopherClient.docIdForUrl(canonicalUrl),
            title = (existing?.title?.takeIf { it.isNotBlank() } ?: title.ifBlank { ogTitle }.ifBlank { domain }).take(180),
            path = existing?.path ?: "Metadata/$domain",
            url = canonicalUrl,
            field = existing?.field ?: "web",
            source = existing?.source ?: "metadata-harvest",
            authority = max(existing?.authority ?: 0.0, 0.55 + 0.25 * quality),
            citations = existing?.citations ?: emptyList(),
            text = body.take(3500),
            expiresAt = existing?.expiresAt ?: (System.currentTimeMillis() + 30L * 24 * 3600 * 1000),
        )
    }

    companion object {
        fun fromJson(o: JSONObject): HarvestedMetadata? = try {
            fun arr(k: String) = o.optJSONArray(k)?.let { a -> (0 until a.length()).map { a.optString(it) }.filter { it.isNotBlank() } } ?: emptyList()
            HarvestedMetadata(
                url = o.getString("url"),
                canonicalUrl = o.optString("canonicalUrl", o.getString("url")),
                domain = o.optString("domain"),
                title = o.optString("title"),
                metaDescription = o.optString("metaDescription"),
                ogTitle = o.optString("ogTitle"),
                ogDescription = o.optString("ogDescription"),
                metaKeywords = arr("metaKeywords"),
                h1 = arr("h1"),
                h2 = arr("h2"),
                keyphrases = arr("keyphrases"),
                harvestedAt = o.optLong("harvestedAt", 0L),
                quality = o.optDouble("quality", 0.5),
                queries = arr("queries"),
            )
        } catch (_: Exception) {
            null
        }
    }
}

/** Crawl expansion seeds discovered from previously harvested metadata for the same or related keywords. */
data class CorrelationExpansion(
    val matchedKeywords: List<String>,
    val seedUrls: List<String>,
    val seedDomains: List<String>,
    val relatedKeywords: List<String>,
) {
    val isEmpty: Boolean get() = seedUrls.isEmpty() && relatedKeywords.isEmpty()
    companion object {
        val EMPTY = CorrelationExpansion(emptyList(), emptyList(), emptyList(), emptyList())
    }
}

data class HarvestReport(
    val query: String,
    val attempted: Int,
    val harvested: Int,
    val persistedDocs: Int,
    val persistedLedger: Boolean,
    val privateMode: Boolean,
    val elapsedMs: Long,
)

/**
 * Web-to-Organic metadata harvesting & keyword correlation engine.
 *
 * - Stateless, cookie-free page metadata fetch (2.5 s per-host timeout, 256 KB body cap).
 * - Harvested metadata documents are persisted into the compressed 16-shard organic index.
 * - keyword-correlation-ledger.json.gz maps normalized keywords/phrases <-> correlated URLs,
 *   co-occurring terms, domains and cross-web metadata affinity (atomic write, LRU/quality bounded).
 * - Strict Private Mode firewall: nothing is written to disk or to the shared in-memory stores.
 */
object MetadataCorrelationEngine {
    const val LEDGER_FILENAME = "keyword-correlation-ledger.json.gz"
    const val METADATA_STORE_FILENAME = "metadata-harvest-store.json.gz"
    const val PER_HOST_TIMEOUT_MS = 2500
    const val MAX_BODY_BYTES = 256 * 1024
    const val MAX_LEDGER_KEYWORDS = 6000
    const val MAX_URLS_PER_KEYWORD = 60
    const val MAX_METADATA_DOCS = 6000
    private const val UA = "ElysiumX2/1.0 (+self-sovereign organic indexer; robots-compliant)"

    private val STOP = setOf(
        "a", "an", "the", "and", "or", "of", "to", "in", "on", "for", "is", "are", "how", "does", "do", "what", "which",
        "when", "with", "by", "at", "from", "that", "this", "it", "as", "be", "was", "were", "your", "you", "can", "will",
        "i", "we", "they", "he", "she", "its", "our", "their", "my", "not", "but", "if", "than", "then", "so", "about",
        "into", "over", "up", "out", "all", "any", "more", "most", "other", "some", "such", "no", "only", "own", "same",
        "too", "very", "just", "also", "has", "have", "had", "been", "being", "would", "could", "should", "there", "here",
    )

    private val lock = Any()
    private val metadataByUrl = LinkedHashMap<String, HarvestedMetadata>()
    private val keywordEntries = LinkedHashMap<String, KeywordEntry>()
    private val queryHistory = LinkedHashMap<String, QueryHistoryEntry>()
    @Volatile private var storageDir: File? = null
    @Volatile private var predictiveSink: ((phrases: List<Pair<String, Double>>, domain: String?) -> Unit)? = null
    private val diskWrites = java.util.concurrent.atomic.AtomicLong(0)

    class KeywordEntry(val keyword: String) {
        val urls = LinkedHashMap<String, UrlAffinity>()
        val coTerms = LinkedHashMap<String, Int>()
        val domains = LinkedHashMap<String, Int>()
        var observations = 0
        var lastSeen = 0L
    }

    class UrlAffinity(var affinity: Double, var hits: Int, var lastSeen: Long)

    class QueryHistoryEntry(val query: String, var count: Int, var lastSeen: Long)

    fun diskWriteCount(): Long = diskWrites.get()

    // ------------------------------------------------------------------ storage
    fun attachStorage(dir: File) {
        synchronized(lock) {
            if (storageDir?.canonicalPath == dir.canonicalPath) return
            storageDir = dir
            metadataByUrl.clear()
            keywordEntries.clear()
            queryHistory.clear()
            loadLocked(dir)
        }
    }

    fun storageDirectory(): File? = storageDir

    /** Test hook: detach storage and wipe shared in-memory state. */
    fun resetForTests() {
        synchronized(lock) {
            storageDir = null
            metadataByUrl.clear()
            keywordEntries.clear()
            queryHistory.clear()
        }
    }

    fun setPredictiveSink(sink: ((phrases: List<Pair<String, Double>>, domain: String?) -> Unit)?) {
        predictiveSink = sink
    }

    private fun loadLocked(dir: File) {
        val store = File(dir, METADATA_STORE_FILENAME)
        if (store.exists()) {
            try {
                val arr = JSONObject(AtomicFileIo.readGzipText(store)).optJSONArray("documents")
                if (arr != null) for (i in 0 until arr.length()) {
                    HarvestedMetadata.fromJson(arr.optJSONObject(i) ?: continue)?.let { metadataByUrl[it.canonicalUrl] = it }
                }
            } catch (_: Exception) { }
        }
        val ledger = File(dir, LEDGER_FILENAME)
        if (ledger.exists()) {
            try {
                val root = JSONObject(AtomicFileIo.readGzipText(ledger))
                val kws = root.optJSONArray("keywords")
                if (kws != null) for (i in 0 until kws.length()) {
                    val k = kws.optJSONObject(i) ?: continue
                    val e = KeywordEntry(k.optString("keyword"))
                    if (e.keyword.isBlank()) continue
                    e.observations = k.optInt("observations", 0)
                    e.lastSeen = k.optLong("lastSeen", 0L)
                    k.optJSONArray("urls")?.let { ua ->
                        for (j in 0 until ua.length()) {
                            val u = ua.optJSONObject(j) ?: continue
                            e.urls[u.optString("url")] = UrlAffinity(u.optDouble("affinity", 0.0), u.optInt("hits", 1), u.optLong("lastSeen", 0L))
                        }
                    }
                    k.optJSONObject("coTerms")?.let { ct -> ct.keys().forEach { t -> e.coTerms[t] = ct.optInt(t, 0) } }
                    k.optJSONObject("domains")?.let { dm -> dm.keys().forEach { d -> e.domains[d] = dm.optInt(d, 0) } }
                    keywordEntries[e.keyword] = e
                }
                root.optJSONArray("history")?.let { h ->
                    for (i in 0 until h.length()) {
                        val q = h.optJSONObject(i) ?: continue
                        val text = q.optString("query")
                        if (text.isNotBlank()) queryHistory[text] = QueryHistoryEntry(text, q.optInt("count", 1), q.optLong("lastSeen", 0L))
                    }
                }
            } catch (_: Exception) { }
        }
    }

    private fun persistLocked(): Boolean {
        val dir = storageDir ?: return false
        return try {
            val docsArr = JSONArray()
            for (m in metadataByUrl.values) docsArr.put(m.toJson())
            AtomicFileIo.writeGzipJsonAtomic(
                File(dir, METADATA_STORE_FILENAME),
                JSONObject().put("version", 1).put("updatedAt", System.currentTimeMillis()).put("documents", docsArr).toString(),
            )
            diskWrites.incrementAndGet()
            val kws = JSONArray()
            for (e in keywordEntries.values) {
                val urls = JSONArray()
                for ((u, a) in e.urls) urls.put(JSONObject().put("url", u).put("affinity", a.affinity).put("hits", a.hits).put("lastSeen", a.lastSeen))
                val ct = JSONObject(); for ((t, c) in e.coTerms) ct.put(t, c)
                val dm = JSONObject(); for ((d, c) in e.domains) dm.put(d, c)
                kws.put(JSONObject().put("keyword", e.keyword).put("observations", e.observations).put("lastSeen", e.lastSeen)
                    .put("urls", urls).put("coTerms", ct).put("domains", dm))
            }
            val hist = JSONArray()
            for (h in queryHistory.values) hist.put(JSONObject().put("query", h.query).put("count", h.count).put("lastSeen", h.lastSeen))
            AtomicFileIo.writeGzipJsonAtomic(
                File(dir, LEDGER_FILENAME),
                JSONObject().put("version", 1).put("updatedAt", System.currentTimeMillis()).put("keywords", kws).put("history", hist).toString(),
            )
            diskWrites.incrementAndGet()
            true
        } catch (_: Exception) {
            false
        }
    }

    private fun trimLocked() {
        if (metadataByUrl.size > MAX_METADATA_DOCS) {
            val keep = metadataByUrl.values.sortedByDescending { it.quality * 0.6 + recency(it.harvestedAt) * 0.4 }
                .take(MAX_METADATA_DOCS).map { it.canonicalUrl }.toSet()
            metadataByUrl.keys.retainAll(keep)
        }
        if (keywordEntries.size > MAX_LEDGER_KEYWORDS) {
            val keep = keywordEntries.values.sortedByDescending { ln(1.0 + it.observations) * 0.5 + recency(it.lastSeen) * 0.5 }
                .take(MAX_LEDGER_KEYWORDS).map { it.keyword }.toSet()
            keywordEntries.keys.retainAll(keep)
        }
        if (queryHistory.size > 2000) {
            val keep = queryHistory.values.sortedByDescending { it.lastSeen }.take(2000).map { it.query }.toSet()
            queryHistory.keys.retainAll(keep)
        }
    }

    private fun recency(ts: Long): Double {
        val ageDays = (System.currentTimeMillis() - ts).coerceAtLeast(0L).toDouble() / (24.0 * 3600 * 1000)
        return 1.0 / (1.0 + ageDays / 14.0)
    }

    // ------------------------------------------------------------------ normalization
    fun normalizeKeyword(raw: String): String = raw.lowercase()
        .replace(Regex("[^\\p{L}\\p{N}+#.' -]"), " ")
        .replace(Regex("\\s+"), " ")
        .trim()
        .trim('.', '-', '\'')

    fun tokens(text: String): List<String> = Regex("[\\p{L}][\\p{L}\\p{N}'+#]*|\\d+").findAll(text.lowercase()).map { it.value }.toList()

    fun contentTokens(text: String): List<String> = tokens(text).filter { it.length > 1 && it !in STOP }

    fun stem(w: String): String {
        var s = w.lowercase()
        if (s.length > 4 && s.endsWith("ies")) return s.dropLast(3) + "y"
        for (suf in listOf("ing", "ed", "es", "s")) if (s.length > suf.length + 3 && s.endsWith(suf) && !s.endsWith("ss")) return s.dropLast(suf.length)
        return s
    }

    /** Full normalized phrase plus each content term, so related-keyword lookups hit too. */
    fun keywordKeysFor(query: String): List<String> {
        val phrase = normalizeKeyword(query)
        if (phrase.isBlank()) return emptyList()
        val out = linkedSetOf(phrase)
        val content = contentTokens(phrase)
        if (content.size >= 2) {
            for (i in 0 until content.size - 1) out += content[i] + " " + content[i + 1]
        }
        out += content
        return out.toList()
    }

    // ------------------------------------------------------------------ parsing
    private fun decodeEntities(s: String): String = s
        .replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"")
        .replace("&#39;", "'").replace("&#x27;", "'").replace("&nbsp;", " ")
        .replace(Regex("&#(\\d+);")) { m -> m.groupValues[1].toIntOrNull()?.let { if (it in 32..0xFFFF) it.toChar().toString() else " " } ?: " " }

    private fun clean(raw: String, maxLen: Int): String = decodeEntities(raw.replace(Regex("<[^>]+>"), " "))
        .replace(Regex("\\s+"), " ").trim().take(maxLen)

    internal fun metaContent(html: String, attr: String, value: String): String {
        val esc = Regex.escape(value)
        val p1 = Regex("<meta[^>]+\\b$attr\\s*=\\s*[\"']$esc[\"'][^>]*\\bcontent\\s*=\\s*[\"']([^\"']*)[\"']", RegexOption.IGNORE_CASE)
        p1.find(html)?.groupValues?.get(1)?.let { if (it.isNotBlank()) return clean(it, 400) }
        val p2 = Regex("<meta[^>]+\\bcontent\\s*=\\s*[\"']([^\"']*)[\"'][^>]*\\b$attr\\s*=\\s*[\"']$esc[\"']", RegexOption.IGNORE_CASE)
        return p2.find(html)?.groupValues?.get(1)?.let { clean(it, 400) }.orEmpty()
    }

    private fun headings(html: String, tag: String, max: Int): List<String> =
        Regex("<$tag\\b[^>]*>([\\s\\S]*?)</$tag>", RegexOption.IGNORE_CASE).findAll(html).take(max)
            .map { clean(it.groupValues[1], 140) }.filter { it.isNotBlank() }.distinct().toList()

    fun extractKeyphrases(texts: List<String>, maxPhrases: Int = 12): List<String> {
        val scores = LinkedHashMap<String, Double>()
        for ((idx, t) in texts.withIndex()) {
            val weight = if (idx == 0) 1.6 else 1.0
            val toks = tokens(t)
            for (n in 1..3) {
                for (i in 0..toks.size - n) {
                    val gram = toks.subList(i, i + n)
                    if (gram.first() in STOP || gram.last() in STOP) continue
                    if (gram.any { it.length < 2 }) continue
                    if (n == 1 && gram[0].length < 3) continue
                    val key = gram.joinToString(" ")
                    scores[key] = (scores[key] ?: 0.0) + weight * (if (n == 1) 0.6 else if (n == 2) 1.2 else 1.0)
                }
            }
        }
        return scores.entries.sortedByDescending { it.value }.map { it.key }.take(maxPhrases)
    }

    fun parseMetadata(url: String, html: String, harvestedAt: Long = System.currentTimeMillis()): HarvestedMetadata {
        val head = html.take(MAX_BODY_BYTES)
        val canonicalHref = Regex("<link[^>]+rel\\s*=\\s*[\"']canonical[\"'][^>]+href\\s*=\\s*[\"']([^\"']+)[\"']", RegexOption.IGNORE_CASE)
            .find(head)?.groupValues?.get(1)?.trim()
            ?: Regex("<link[^>]+href\\s*=\\s*[\"']([^\"']+)[\"'][^>]+rel\\s*=\\s*[\"']canonical[\"']", RegexOption.IGNORE_CASE)
                .find(head)?.groupValues?.get(1)?.trim()
        val host = UrlSanitizer.normalizedHost(url)
        val canonical = if (!canonicalHref.isNullOrBlank()) {
            try {
                val resolved = URI(url).resolve(decodeEntities(canonicalHref)).toString()
                if (UrlSanitizer.isSafeWebUrl(resolved) && UrlSanitizer.normalizedHost(resolved) == host) UrlSanitizer.canonicalizeUrl(resolved)
                else UrlSanitizer.canonicalizeUrl(url)
            } catch (_: Exception) { UrlSanitizer.canonicalizeUrl(url) }
        } else UrlSanitizer.canonicalizeUrl(url)
        val title = Regex("<title[^>]*>([\\s\\S]*?)</title>", RegexOption.IGNORE_CASE).find(head)?.groupValues?.get(1)?.let { clean(it, 200) }.orEmpty()
        val desc = metaContent(head, "name", "description")
        val ogTitle = metaContent(head, "property", "og:title").ifBlank { metaContent(head, "name", "og:title") }
        val ogDesc = metaContent(head, "property", "og:description").ifBlank { metaContent(head, "name", "og:description") }
        val kw = metaContent(head, "name", "keywords").split(',').map { normalizeKeyword(it) }.filter { it.isNotBlank() }.distinct().take(20)
        val h1 = headings(head, "h1", 4)
        val h2 = headings(head, "h2", 10)
        val keyphrases = extractKeyphrases(listOf(title.ifBlank { ogTitle }, ogTitle, desc.ifBlank { ogDesc }) + h1 + h2 + kw)
        var quality = 0.0
        if (title.isNotBlank() || ogTitle.isNotBlank()) quality += 0.3
        if (desc.isNotBlank() || ogDesc.isNotBlank()) quality += 0.3
        if (h1.isNotEmpty() || h2.isNotEmpty()) quality += 0.2
        if (kw.isNotEmpty()) quality += 0.1
        if (keyphrases.size >= 4) quality += 0.1
        return HarvestedMetadata(
            url = url, canonicalUrl = canonical, domain = host.ifBlank { UrlSanitizer.normalizedHost(canonical) },
            title = title, metaDescription = desc, ogTitle = ogTitle, ogDescription = ogDesc, metaKeywords = kw,
            h1 = h1, h2 = h2, keyphrases = keyphrases, harvestedAt = harvestedAt, quality = quality.coerceIn(0.0, 1.0),
        )
    }

    // ------------------------------------------------------------------ fetching (stateless, cookie-free)
    internal fun fetchPageHtml(url: String, timeoutMs: Int = PER_HOST_TIMEOUT_MS): String? {
        var current = url
        for (hop in 0 until 4) {
            if (!UrlSanitizer.isSafeWebUrl(current)) return null
            val conn: HttpURLConnection = try { PrivacyNetwork.openConnection(current) } catch (_: Exception) { return null }
            conn.connectTimeout = timeoutMs
            conn.readTimeout = timeoutMs
            conn.instanceFollowRedirects = false
            PrivacyNetwork.applyPrivacyHeaders(conn, UA)
            conn.setRequestProperty("Accept", "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5")
            conn.setRequestProperty("Accept-Encoding", "gzip")
            try {
                val code = conn.responseCode
                if (code in setOf(301, 302, 303, 307, 308)) {
                    val loc = conn.getHeaderField("Location")?.trim() ?: return null
                    current = try { URI(current).resolve(loc).toString() } catch (_: Exception) { return null }
                    continue
                }
                if (code !in 200..299) return null
                val ct = conn.contentType.orEmpty().lowercase()
                if (ct.isNotBlank() && !ct.contains("html") && !ct.contains("xml")) return null
                val stream = if (conn.contentEncoding.orEmpty().contains("gzip", true)) GZIPInputStream(conn.inputStream) else conn.inputStream
                val bytes = stream.use { input ->
                    val out = java.io.ByteArrayOutputStream(32_768)
                    val buf = ByteArray(8192)
                    var total = 0
                    while (total < MAX_BODY_BYTES) {
                        val n = input.read(buf, 0, minOf(buf.size, MAX_BODY_BYTES - total))
                        if (n <= 0) break
                        out.write(buf, 0, n)
                        total += n
                    }
                    out.toByteArray()
                }
                return String(bytes, Charsets.UTF_8)
            } catch (_: Exception) {
                return null
            } finally {
                conn.disconnect()
            }
        }
        return null
    }

    // ------------------------------------------------------------------ harvesting
    /**
     * Harvest metadata for [urls] (external open-web results), correlate with [query], persist into the
     * compressed shard index and keyword-correlation-ledger.json.gz unless [privateMode] is active.
     * [bodies] may supply already-downloaded HTML keyed by URL to avoid refetching.
     */
    fun harvest(
        query: String,
        urls: List<String>,
        core: ElysiumCore?,
        indexFile: File?,
        privateMode: Boolean = false,
        maxUrls: Int = 14,
        overallBudgetMs: Long = 4500L,
        bodies: Map<String, String> = emptyMap(),
        fetcher: ((String) -> String?)? = null,
    ): HarvestReport {
        val started = System.currentTimeMillis()
        val targets = urls.asSequence()
            .map { UrlSanitizer.unwrapRedirectUrl(it).ifBlank { it } }
            .filter { UrlSanitizer.isSafeWebUrl(it) && !OrganicCrawler.isForbiddenScraperUrl(it) }
            .map { UrlSanitizer.canonicalizeUrl(it) }
            .distinct()
            .take(maxUrls)
            .toList()
        if (targets.isEmpty()) return HarvestReport(query, 0, 0, 0, false, privateMode, 0L)

        val now = System.currentTimeMillis()
        val fresh = if (privateMode) emptySet() else synchronized(lock) {
            targets.filter { t -> metadataByUrl[t]?.let { now - it.harvestedAt < 3L * 24 * 3600 * 1000 } == true }.toSet()
        }
        val harvested = mutableListOf<HarvestedMetadata>()
        val toFetch = mutableListOf<String>()
        for (t in targets) {
            val body = bodies[t]
            when {
                body != null -> harvested += parseMetadata(t, body)
                t in fresh -> synchronized(lock) { metadataByUrl[t] }?.let { harvested += it }
                else -> toFetch += t
            }
        }
        if (toFetch.isNotEmpty()) {
            val pool = Executors.newFixedThreadPool(minOf(8, toFetch.size))
            try {
                val futures = toFetch.map { t -> pool.submit(Callable<HarvestedMetadata?> { (fetcher?.invoke(t) ?: fetchPageHtml(t))?.let { parseMetadata(t, it) } }) }
                val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(overallBudgetMs)
                for (f in futures) {
                    val rem = deadline - System.nanoTime()
                    if (rem <= 0) { f.cancel(true); continue }
                    try { f.get(rem, TimeUnit.NANOSECONDS)?.let { harvested += it } } catch (_: Exception) { f.cancel(true) }
                }
            } finally {
                pool.shutdownNow()
            }
        }
        val usable = harvested.filter { it.quality > 0.0 && it.title.ifBlank { it.ogTitle }.isNotBlank() || it.metaDescription.isNotBlank() }
        if (privateMode) {
            // Strict Private Mode firewall: no disk writes, no shared in-memory index or ledger mutation.
            return HarvestReport(query, targets.size, usable.size, 0, false, true, System.currentTimeMillis() - started)
        }
        var persistedDocs = 0
        var persistedLedger = false
        if (usable.isNotEmpty()) {
            synchronized(lock) {
                for (m in usable) {
                    val prev = metadataByUrl[m.canonicalUrl]
                    val qs = ((prev?.queries ?: emptyList()) + listOf(normalizeKeyword(query)).filter { it.isNotBlank() }).distinct().takeLast(12)
                    metadataByUrl[m.canonicalUrl] = m.copy(queries = qs)
                    correlateLocked(query, m)
                }
                trimLocked()
                persistedLedger = persistLocked()
            }
            if (core != null) {
                val existingByUrl = core.snapshotOrganicDocs().associateBy { UrlSanitizer.canonicalizeUrl(it.url) }
                for (m in usable) {
                    val existing = existingByUrl[m.canonicalUrl]
                    if (existing != null && existing.source != "metadata-harvest") {
                        // Enrich: keep the richer crawled document but fold metadata text in when missing.
                        val extra = m.allText()
                        if (extra.isNotBlank() && (m.metaDescription.isBlank() || !existing.text.contains(m.metaDescription))) {
                            core.ingest(existing.copy(text = (existing.text + " " + m.descriptionText() + " " + m.headingsAndKeywords()).trim().take(3500)))
                        }
                        continue
                    }
                    core.ingest(m.toDoc(existing))
                    persistedDocs++
                }
                if (indexFile != null) {
                    try { PersistentIndex.save(indexFile, core.snapshotExternalWebDocs()) } catch (_: Exception) { }
                }
            }
            predictiveSink?.let { sink ->
                for (m in usable) sink(predictivePhrasesOf(m), m.domain)
            }
        }
        return HarvestReport(query, targets.size, usable.size, persistedDocs, persistedLedger, false, System.currentTimeMillis() - started)
    }

    private fun predictivePhrasesOf(m: HarvestedMetadata): List<Pair<String, Double>> {
        val out = mutableListOf<Pair<String, Double>>()
        if (m.title.isNotBlank()) out += m.title to 1.0
        if (m.ogTitle.isNotBlank() && m.ogTitle != m.title) out += m.ogTitle to 0.9
        (m.h1 + m.h2).forEach { out += it to 0.8 }
        m.metaKeywords.forEach { out += it to 0.9 }
        m.keyphrases.filter { it.contains(' ') }.forEach { out += it to 0.7 }
        return out
    }

    private fun correlateLocked(query: String, m: HarvestedMetadata) {
        val now = System.currentTimeMillis()
        val metaTokens = contentTokens(m.allText()).map { stem(it) }
        val metaSet = metaTokens.toSet()
        val keys = keywordKeysFor(query).toMutableSet()
        // Metadata-derived keyphrases are also ledger keys, so related searches find this URL later.
        for (kp in m.keyphrases.take(8)) keys += kp
        for (q in m.queries) keys += keywordKeysFor(q).take(1)
        for (key in keys) {
            if (key.length < 2) continue
            val entry = keywordEntries.getOrPut(key) { KeywordEntry(key) }
            val keyTerms = contentTokens(key).map { stem(it) }
            val overlap = if (keyTerms.isEmpty()) 0.0 else keyTerms.count { it in metaSet }.toDouble() / keyTerms.size
            val titleSet = contentTokens(m.title + " " + m.ogTitle).map { stem(it) }.toSet()
            val titleOverlap = if (keyTerms.isEmpty()) 0.0 else keyTerms.count { it in titleSet }.toDouble() / keyTerms.size
            val affinity = (0.25 + 0.35 * overlap + 0.25 * titleOverlap + 0.15 * m.quality).coerceIn(0.0, 1.0)
            val prev = entry.urls[m.canonicalUrl]
            if (prev == null) entry.urls[m.canonicalUrl] = UrlAffinity(affinity, 1, now)
            else { prev.affinity = max(prev.affinity, affinity) * 0.7 + affinity * 0.3 + 0.02 * min(prev.hits, 5); prev.affinity = prev.affinity.coerceAtMost(1.0); prev.hits += 1; prev.lastSeen = now }
            if (entry.urls.size > MAX_URLS_PER_KEYWORD) {
                val keep = entry.urls.entries.sortedByDescending { it.value.affinity + 0.1 * recency(it.value.lastSeen) }.take(MAX_URLS_PER_KEYWORD).map { it.key }.toSet()
                entry.urls.keys.retainAll(keep)
            }
            for (t in metaSet) if (t !in keyTerms) entry.coTerms[t] = (entry.coTerms[t] ?: 0) + 1
            if (entry.coTerms.size > 80) {
                val keep = entry.coTerms.entries.sortedByDescending { it.value }.take(60).map { it.key }.toSet()
                entry.coTerms.keys.retainAll(keep)
            }
            if (m.domain.isNotBlank()) entry.domains[m.domain] = (entry.domains[m.domain] ?: 0) + 1
            entry.observations += 1
            entry.lastSeen = now
        }
    }

    // ------------------------------------------------------------------ history (non-private searches & visits)
    fun recordSearchHistory(query: String, privateMode: Boolean) {
        if (privateMode) return
        val q = normalizeKeyword(query)
        if (q.length < 2 || q.length > 120) return
        synchronized(lock) {
            val e = queryHistory[q]
            if (e == null) queryHistory[q] = QueryHistoryEntry(q, 1, System.currentTimeMillis())
            else { e.count += 1; e.lastSeen = System.currentTimeMillis() }
            trimLocked()
            persistLocked()
        }
    }

    fun searchHistory(): List<Pair<String, Int>> = synchronized(lock) { queryHistory.values.map { it.query to it.count } }

    // ------------------------------------------------------------------ lookups
    fun metadataFor(url: String): HarvestedMetadata? = synchronized(lock) { metadataByUrl[UrlSanitizer.canonicalizeUrl(url)] }

    fun metadataSnapshot(): List<HarvestedMetadata> = synchronized(lock) { metadataByUrl.values.toList() }

    fun ledgerKeywordCount(): Int = synchronized(lock) { keywordEntries.size }

    fun correlatedUrlsFor(query: String): Map<String, Double> = synchronized(lock) {
        val out = HashMap<String, Double>()
        val keys = keywordKeysFor(query)
        val phrase = keys.firstOrNull() ?: return@synchronized out
        for ((idx, key) in keys.withIndex()) {
            val weight = if (key == phrase) 1.0 else if (key.contains(' ')) 0.7 else 0.5
            val e = keywordEntries[key] ?: continue
            for ((u, a) in e.urls) out[u] = max(out[u] ?: 0.0, a.affinity * weight)
            if (idx > 12) break
        }
        // Related keys whose keyword shares content terms with the query (cross-comparative related search)
        val qTerms = contentTokens(phrase).map { stem(it) }.toSet()
        if (qTerms.isNotEmpty()) {
            for (e in keywordEntries.values) {
                if (e.keyword in keys) continue
                val kTerms = contentTokens(e.keyword).map { stem(it) }.toSet()
                if (kTerms.isEmpty()) continue
                val shared = kTerms.count { it in qTerms }
                if (shared == 0) continue
                val rel = shared.toDouble() / (kTerms + qTerms).size
                if (rel < 0.2) continue
                for ((u, a) in e.urls) out[u] = max(out[u] ?: 0.0, a.affinity * rel * 0.6)
            }
        }
        out
    }

    /** Correlated domains and related keywords for seeding/expanding the open-web organic crawl. */
    fun expansionFor(query: String, maxSeeds: Int = 8): CorrelationExpansion = synchronized(lock) {
        val keys = keywordKeysFor(query)
        if (keys.isEmpty()) return@synchronized CorrelationExpansion.EMPTY
        val matched = keys.filter { keywordEntries.containsKey(it) }
        val urlScores = correlatedUrlsFor(query)
        if (urlScores.isEmpty() && matched.isEmpty()) return@synchronized CorrelationExpansion.EMPTY
        val seedUrls = urlScores.entries.sortedByDescending { it.value }.map { it.key }.filter { UrlSanitizer.isSafeWebUrl(it) }.take(maxSeeds)
        val domainCounts = HashMap<String, Double>()
        for (k in matched) for ((d, c) in keywordEntries[k]!!.domains) domainCounts[d] = (domainCounts[d] ?: 0.0) + c
        for (u in seedUrls) UrlSanitizer.normalizedHost(u).takeIf { it.isNotBlank() }?.let { domainCounts[it] = (domainCounts[it] ?: 0.0) + 1.0 }
        val seedDomains = domainCounts.entries.sortedByDescending { it.value }.map { it.key }.take(maxSeeds)
        val related = LinkedHashMap<String, Double>()
        for (k in matched) {
            val e = keywordEntries[k] ?: continue
            for ((t, c) in e.coTerms) related[t] = (related[t] ?: 0.0) + c
        }
        val qTerms = contentTokens(query).map { stem(it) }.toSet()
        val relatedKeywords = related.entries.filter { it.key !in qTerms }.sortedByDescending { it.value }.map { it.key }.take(6)
        CorrelationExpansion(matched, seedUrls, seedDomains, relatedKeywords)
    }

    /**
     * Cross-comparative correlation score in [0,1]: compares a live organic hit against harvested website
     * metadata and keyword co-occurrence recorded for the same or related keywords.
     */
    fun crossComparativeScore(query: String, url: String, title: String, text: String, correlated: Map<String, Double>? = null): Double {
        val canon = UrlSanitizer.canonicalizeUrl(url)
        val corr = correlated ?: correlatedUrlsFor(query)
        val direct = corr[canon] ?: 0.0
        val meta = metadataFor(canon)
        val qTerms = contentTokens(query).map { stem(it) }.toSet()
        if (qTerms.isEmpty()) return direct
        var metaOverlap = 0.0
        var headingOverlap = 0.0
        if (meta != null) {
            val mSet = contentTokens(meta.allText()).map { stem(it) }.toSet()
            metaOverlap = qTerms.count { it in mSet }.toDouble() / qTerms.size
            val hSet = contentTokens(meta.headingsAndKeywords() + " " + meta.title).map { stem(it) }.toSet()
            headingOverlap = qTerms.count { it in hSet }.toDouble() / qTerms.size
        }
        val host = UrlSanitizer.normalizedHost(canon)
        var domainAffinity = 0.0
        var coTermAffinity = 0.0
        synchronized(lock) {
            val keys = keywordKeysFor(query)
            var domTotal = 0
            var domHit = 0
            val co = HashMap<String, Int>()
            for (k in keys) {
                val e = keywordEntries[k] ?: continue
                domTotal += e.domains.values.sum()
                domHit += e.domains[host] ?: 0
                for ((t, c) in e.coTerms) co[t] = (co[t] ?: 0) + c
            }
            if (domTotal > 0) domainAffinity = (domHit.toDouble() / domTotal) * min(1.0, domTotal / 3.0)
            if (co.isNotEmpty()) {
                val top = co.entries.sortedByDescending { it.value }.take(10)
                val dSet = contentTokens("$title $text").map { stem(it) }.toSet() + (meta?.let { contentTokens(it.allText()).map { t -> stem(t) } } ?: emptyList())
                val hit = top.count { it.key in dSet }
                coTermAffinity = hit.toDouble() / top.size
            }
        }
        val score = 0.40 * direct + 0.22 * metaOverlap + 0.13 * headingOverlap + 0.10 * domainAffinity + 0.15 * coTermAffinity
        return score.coerceIn(0.0, 1.0)
    }

    /** Predictive vocabulary: harvested titles, headings, keywords, keyphrases, ledger keys and history. */
    fun predictiveVocabulary(): List<Triple<String, Double, String?>> = synchronized(lock) {
        val out = mutableListOf<Triple<String, Double, String?>>()
        for (m in metadataByUrl.values) {
            for ((p, w) in predictivePhrasesOf(m)) out += Triple(p, w * (0.5 + 0.5 * m.quality), m.domain)
        }
        for (e in keywordEntries.values) out += Triple(e.keyword, 0.5 + 0.1 * min(e.observations, 5), null)
        for (h in queryHistory.values) out += Triple(h.query, 1.2 + 0.2 * min(h.count, 5), null)
        out
    }
}
