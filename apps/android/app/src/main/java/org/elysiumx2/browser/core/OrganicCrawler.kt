package org.elysiumx2.browser.core

import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.net.URLEncoder
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.zip.GZIPInputStream

data class CrawlSeed(
    val url: String,
    val field: String = "web",
    val path: String = "Crawl/Web",
)

data class CrawlSummary(
    val crawledPages: Int,
    val indexedDocs: Int,
    val linkEdges: Int,
    val gopherDocs: Int,
    val httpsDocs: Int,
    val skippedRobots: Int,
    val persistedTo: String?,
)

data class QueryCrawlReport(
    val query: String,
    val indexedDocs: Int,
    val gopherDocs: Int,
    val httpsDocs: Int,
    val outboundCrawled: Int,
    val linkEdges: Int,
    val sources: Map<String, Int>,
    val elapsedMs: Long,
    val externalScrapersUsed: Boolean = false,
)

data class ShardStorageStats(
    val shardCount: Int,
    val totalDocs: Int,
    val totalCompressedBytes: Long,
    val manifestFile: File,
)

/**
 * Sharded gzip-compressed on-disk index (#11) with atomic crash-safe writes (#16)
 * and transparent migration from legacy plain organic-index.json.
 */
object PersistentIndex {
    const val DEFAULT_FILENAME = "organic-index.json"
    const val MANIFEST_FILENAME = "organic-manifest.json"
    const val SHARD_COUNT = 16

    fun shardFileName(index: Int): String = "organic-shard-${index.toString().padStart(2, '0')}.json.gz"

    private fun resolveShardDir(file: File): File {
        val parent = file.parentFile ?: File(".")
        return if (file.name == DEFAULT_FILENAME || file.name == MANIFEST_FILENAME) {
            parent
        } else {
            File(parent, file.nameWithoutExtension + "-shards")
        }
    }

    private fun shardIndexFor(docId: String): Int = Math.floorMod(docId.hashCode(), SHARD_COUNT)

    private fun docToJson(doc: Doc): JSONObject {
        val obj = JSONObject()
            .put("id", doc.id)
            .put("title", doc.title)
            .put("path", doc.path)
            .put("url", doc.url)
            .put("field", doc.field)
            .put("source", doc.source)
            .put("authority", doc.authority)
            .put("citations", JSONArray(doc.citations))
            .put("text", doc.text)
        if (doc.expiresAt != null) obj.put("expiresAt", doc.expiresAt)
        return obj
    }

    private fun parseDocArray(arr: JSONArray?): List<Doc> {
        if (arr == null) return emptyList()
        return (0 until arr.length()).mapNotNull { i ->
            try {
                Doc.from(arr.getJSONObject(i))
            } catch (_: Exception) {
                null
            }
        }
    }

    fun load(file: File): List<Doc> {
        val parent = file.parentFile ?: File(".")
        val manifestCandidate = when {
            file.exists() && file.isFile -> file
            File(parent, MANIFEST_FILENAME).exists() -> File(parent, MANIFEST_FILENAME)
            else -> return emptyList()
        }
        return try {
            val rawText = manifestCandidate.readText(Charsets.UTF_8)
            val root = JSONObject(rawText)
            if (root.optInt("version", 1) >= 2 && root.has("shards")) {
                val shardDirName = root.optString("shardDir", "").trim()
                val shardDir = if (shardDirName.isNotEmpty()) File(manifestCandidate.parentFile ?: parent, shardDirName) else resolveShardDir(manifestCandidate)
                val shards = root.optJSONArray("shards") ?: return emptyList()
                val out = mutableListOf<Doc>()
                for (i in 0 until shards.length()) {
                    val sObj = shards.optJSONObject(i) ?: continue
                    val sFileName = sObj.optString("file").trim()
                    if (sFileName.isEmpty()) continue
                    val sFile = File(shardDir, sFileName)
                    if (!sFile.exists() || !sFile.isFile) continue
                    try {
                        val sRoot = JSONObject(AtomicFileIo.readGzipText(sFile))
                        out += parseDocArray(sRoot.optJSONArray("documents"))
                    } catch (_: Exception) { /* isolate corrupt shard */ }
                }
                out
            } else {
                // Transparent migration support for legacy plain v1 organic-index.json
                parseDocArray(root.optJSONArray("documents"))
            }
        } catch (_: Exception) {
            emptyList()
        }
    }

    fun save(file: File, docs: List<Doc>): ShardStorageStats {
        val parent = file.parentFile ?: File(".")
        parent.mkdirs()
        val shardDir = resolveShardDir(file)
        shardDir.mkdirs()

        // Deduplicate by id & canonical url, and apply quality cap (#15)
        val dedup = LinkedHashMap<String, Doc>()
        for (doc in docs) {
            val canon = if (ElysiumCore.isExternalWebUrl(doc.url)) UrlSanitizer.canonicalizeUrl(doc.url) else doc.url
            val key = if (ElysiumCore.isExternalWebUrl(canon)) canon else doc.id
            val existing = dedup[key]
            if (existing == null || doc.authority >= existing.authority) {
                dedup[key] = if (canon != doc.url) doc.copy(url = canon) else doc
            }
        }
        val capped = if (dedup.size > ElysiumCore.MAX_EXTERNAL_DOCS) {
            dedup.values.sortedByDescending { it.authority }.take(ElysiumCore.MAX_EXTERNAL_DOCS)
        } else {
            dedup.values.toList()
        }

        val buckets = Array(SHARD_COUNT) { mutableListOf<Doc>() }
        for (doc in capped) {
            buckets[shardIndexFor(doc.id)] += doc
        }

        val shardsJson = JSONArray()
        var totalCompressed = 0L
        var activeShards = 0
        for (idx in 0 until SHARD_COUNT) {
            val shardName = shardFileName(idx)
            val shardFile = File(shardDir, shardName)
            val bucket = buckets[idx]
            if (bucket.isEmpty()) {
                if (shardFile.exists()) shardFile.delete()
                continue
            }
            val arr = JSONArray()
            for (d in bucket) arr.put(docToJson(d))
            val sRoot = JSONObject()
                .put("version", 2)
                .put("shard", idx)
                .put("count", bucket.size)
                .put("documents", arr)
            AtomicFileIo.writeGzipJsonAtomic(shardFile, sRoot.toString())
            val bytes = shardFile.length()
            totalCompressed += bytes
            activeShards++
            shardsJson.put(
                JSONObject()
                    .put("id", idx)
                    .put("file", shardName)
                    .put("count", bucket.size)
                    .put("bytes", bytes)
            )
        }

        val manifest = JSONObject()
            .put("version", 2)
            .put("format", "sharded-gzip")
            .put("shardCount", SHARD_COUNT)
            .put("updatedAt", System.currentTimeMillis())
            .put("count", capped.size)
            .put("totalCompressedBytes", totalCompressed)
            .put("shards", shardsJson)
        if (shardDir != parent) {
            manifest.put("shardDir", shardDir.name)
        }
        val manifestStr = manifest.toString()
        val manifestFile = File(shardDir, MANIFEST_FILENAME)
        AtomicFileIo.writeBytesAtomic(manifestFile, manifestStr.toByteArray(Charsets.UTF_8))
        if (file.canonicalPath != manifestFile.canonicalPath) {
            AtomicFileIo.writeBytesAtomic(file, manifestStr.toByteArray(Charsets.UTF_8))
        }
        return ShardStorageStats(activeShards, capped.size, totalCompressed, manifestFile)
    }

    fun stats(file: File): ShardStorageStats {
        val parent = file.parentFile ?: File(".")
        val manifestFile = if (file.exists()) file else File(parent, MANIFEST_FILENAME)
        if (!manifestFile.exists()) return ShardStorageStats(0, 0, 0L, manifestFile)
        return try {
            val root = JSONObject(manifestFile.readText(Charsets.UTF_8))
            val shards = root.optJSONArray("shards")
            ShardStorageStats(
                shardCount = shards?.length() ?: 0,
                totalDocs = root.optInt("count", 0),
                totalCompressedBytes = root.optLong("totalCompressedBytes", 0L),
                manifestFile = manifestFile,
            )
        } catch (_: Exception) {
            ShardStorageStats(0, 0, 0L, manifestFile)
        }
    }
}

/**
 * Self-sovereign organic crawler:
 * - Direct HTTPS web, RSS/Atom feed, and hyperlink crawler (robots.txt compliant, zero cookies)
 * - Direct RFC 1436 Gopher TCP/70 socket crawler via GopherClient
 * - Persistent local JSON index + passive indexing of visited non-private pages
 * - Zero reliance on external search-engine scrapes
 */
object OrganicCrawler {
    private const val USER_AGENT = "ElysiumX2/1.0 (+self-sovereign organic indexer; robots-compliant)"
    private val SENSITIVE_PATH_SEGMENTS = setOf(
        "login", "signin", "sign-in", "signup", "sign-up", "auth", "oauth",
        "checkout", "cart", "billing", "payment", "account", "settings", "password", "token",
    )

    fun loadSeeds(seedsFile: File): List<CrawlSeed> {
        if (!seedsFile.exists()) return emptyList()
        return try {
            val arr = JSONObject(seedsFile.readText(Charsets.UTF_8)).optJSONArray("seeds") ?: return emptyList()
            (0 until arr.length()).mapNotNull { i ->
                val o = arr.optJSONObject(i) ?: return@mapNotNull null
                val url = o.optString("url").trim()
                if (url.isEmpty()) null
                else CrawlSeed(
                    url = url,
                    field = o.optString("field", "web").ifBlank { "web" },
                    path = o.optString("path", "Crawl/Web").ifBlank { "Crawl/Web" },
                )
            }
        } catch (_: Exception) {
            emptyList()
        }
    }

    fun crawl(
        seeds: List<CrawlSeed>,
        core: ElysiumCore,
        indexFile: File? = null,
        maxPages: Int = 24,
        maxDepth: Int = 1,
        connectTimeoutMs: Int = 4000,
        readTimeoutMs: Int = 4000,
    ): CrawlSummary {
        val robotsCache = mutableMapOf<String, String>()
        val visited = mutableSetOf<String>()
        val queue = ArrayDeque<Pair<CrawlSeed, Int>>()
        for (seed in seeds) queue.addLast(seed to 0)

        var crawledPages = 0
        var indexedDocs = 0
        var linkEdges = 0
        var gopherDocs = 0
        var httpsDocs = 0
        var skippedRobots = 0

        while (queue.isNotEmpty() && crawledPages < maxPages) {
            val (seed, depth) = queue.removeFirst()
            val normalizedUrl = seed.url.trim()
            if (normalizedUrl.isEmpty() || !visited.add(normalizedUrl)) continue

            if (normalizedUrl.startsWith("gopher://", ignoreCase = true)) {
                try {
                    val response = GopherClient.fetch(normalizedUrl, connectTimeoutMs, readTimeoutMs)
                    val docs = GopherClient.toDocuments(response, seed.field)
                    for (doc in docs) {
                        core.ingest(doc)
                        indexedDocs++
                        gopherDocs++
                        linkEdges += doc.citations.size
                    }
                    crawledPages++
                    if (depth < maxDepth) {
                        for (item in response.items.take(4)) {
                            val target = item.resolvedUrl ?: continue
                            if (target !in visited && (target.startsWith("gopher://", true) || target.startsWith("https://", true) || target.startsWith("http://", true))) {
                                queue.addLast(CrawlSeed(target, seed.field, seed.path) to (depth + 1))
                            }
                        }
                    }
                } catch (_: Exception) {
                    /* unreachable gopher host leaves local index intact */
                }
                continue
            }

            if (!normalizedUrl.startsWith("https://", true) && !normalizedUrl.startsWith("http://", true)) continue

            try {
                val origin = originOf(normalizedUrl) ?: continue
                val path = try { URL(normalizedUrl).path.ifBlank { "/" } } catch (_: Exception) { "/" }
                val isNewOrigin = origin !in robotsCache
                val robots = robotsCache.getOrPut(origin) {
                    fetchHttp("$origin/robots.txt", connectTimeoutMs, readTimeoutMs)?.second.orEmpty()
                }
                if (isNewOrigin && depth == 0 && queue.size < maxPages) {
                    for (smUrl in discoverSitemapUrls(origin, robots, maxUrls = 3, connectTimeoutMs = minOf(connectTimeoutMs, 1500), readTimeoutMs = minOf(readTimeoutMs, 1500))) {
                        if (smUrl !in visited) queue.addLast(CrawlSeed(smUrl, seed.field, seed.path) to (depth + 1))
                    }
                }
                if (isDisallowed(robots, path)) {
                    skippedRobots++
                    continue
                }

                val fetched = fetchHttp(normalizedUrl, connectTimeoutMs, readTimeoutMs) ?: continue
                val (contentType, body) = fetched
                crawledPages++

                if (looksLikeFeed(contentType, body)) {
                    val feedDocs = parseFeed(normalizedUrl, body, seed.field, seed.path)
                    for (doc in feedDocs) {
                        core.ingest(doc)
                        indexedDocs++
                        httpsDocs++
                        linkEdges += doc.citations.size
                    }
                } else {
                    val extracted = parseHtmlDocument(normalizedUrl, body, seed.field, seed.path)
                    core.ingest(extracted.doc)
                    indexedDocs++
                    httpsDocs++
                    linkEdges += extracted.doc.citations.size

                    if (depth < maxDepth) {
                        for (link in extracted.outboundLinks.take(5)) {
                            if (link !in visited) {
                                queue.addLast(CrawlSeed(link, seed.field, seed.path) to (depth + 1))
                            }
                        }
                    }
                }
            } catch (_: Exception) {
                /* offline or blocked fetch leaves local index intact */
            }
        }

        if (indexFile != null && indexedDocs > 0) {
            PersistentIndex.save(indexFile, core.snapshotOrganicDocs())
        }
        core.recordCrawlStats(indexedDocs, linkEdges)

        return CrawlSummary(
            crawledPages = crawledPages,
            indexedDocs = indexedDocs,
            linkEdges = linkEdges,
            gopherDocs = gopherDocs,
            httpsDocs = httpsDocs,
            skippedRobots = skippedRobots,
            persistedTo = indexFile?.absolutePath,
        )
    }

    fun indexVisitedPage(
        url: String,
        title: String?,
        htmlOrText: String,
        responseHeaders: Map<String, String>,
        core: ElysiumCore,
        indexFile: File? = null,
        privateMode: Boolean = false,
    ): Boolean {
        if (privateMode) return false
        if (!UrlSanitizer.isSafeWebUrl(url) || !isPassivelyIndexable(url, responseHeaders)) return false
        val canonUrl = UrlSanitizer.canonicalizeUrl(url)
        val extracted = parseHtmlDocument(
            url = canonUrl,
            body = htmlOrText,
            field = inferField(canonUrl, title.orEmpty() + " " + htmlOrText.take(600)),
            path = "Visited/" + (try { URL(canonUrl).host } catch (_: Exception) { "web" }),
            explicitTitle = title,
            source = "passive-visit",
            authority = 0.68,
        )
        if (extracted.doc.text.length < 24) return false
        core.ingest(extracted.doc)
        if (indexFile != null) {
            PersistentIndex.save(indexFile, core.snapshotOrganicDocs())
        }
        return true
    }

    fun isPassivelyIndexable(url: String, responseHeaders: Map<String, String>): Boolean {
        val lower = url.trim().lowercase()
        if (!lower.startsWith("http://") && !lower.startsWith("https://")) return false
        if (lower.startsWith("https://elysium.local")) return false
        val path = try { URI(url).path.orEmpty().lowercase() } catch (_: Exception) { "" }
        if (path.split('/').any { it in SENSITIVE_PATH_SEGMENTS }) return false
        for ((k, v) in responseHeaders) {
            val kl = k.lowercase()
            val vl = v.lowercase()
            if (kl == "cache-control" && (vl.contains("no-store") || vl.contains("private"))) return false
            if (kl == "www-authenticate" || kl == "authorization") return false
        }
        return true
    }

    fun isDisallowed(robots: String, path: String): Boolean {
        if (robots.isBlank()) return false
        var applies = false
        for (line in robots.lines()) {
            val clean = line.substringBefore('#').trim()
            if (clean.startsWith("User-agent:", ignoreCase = true)) {
                val ua = clean.substringAfter(':').trim()
                applies = ua == "*" || ua.contains("elysium", ignoreCase = true)
            } else if (applies && clean.startsWith("Disallow:", ignoreCase = true)) {
                val rule = clean.substringAfter(':').trim()
                if (rule.isNotEmpty() && path.startsWith(rule)) return true
            }
        }
        return false
    }

    internal data class ExtractedHtml(val doc: Doc, val outboundLinks: List<String>)

    private fun extractMetaContent(body: String, attrName: String, attrValue: String): String {
        val esc = Regex.escape(attrValue)
        val p1 = Regex("<meta[^>]+\\b$attrName=[\"']$esc[\"'][^>]+\\bcontent=[\"']([^\"']+)[\"']", RegexOption.IGNORE_CASE)
        p1.find(body)?.groupValues?.get(1)?.trim()?.takeIf { it.isNotBlank() }?.let { return cleanSnippetText(it, 320) }
        val p2 = Regex("<meta[^>]+\\bcontent=[\"']([^\"']+)[\"'][^>]+\\b$attrName=[\"']$esc[\"']", RegexOption.IGNORE_CASE)
        return p2.find(body)?.groupValues?.get(1)?.trim()?.let { cleanSnippetText(it, 320) }.orEmpty()
    }

    internal fun parseHtmlDocument(
        url: String,
        body: String,
        field: String,
        path: String,
        explicitTitle: String? = null,
        source: String = "organic-web",
        authority: Double = 0.66,
    ): ExtractedHtml {
        val canonicalHref = Regex("<link[^>]+rel=[\"']canonical[\"'][^>]+href=[\"']([^\"']+)[\"']", RegexOption.IGNORE_CASE)
            .find(body)?.groupValues?.get(1)?.trim()
            ?: Regex("<link[^>]+href=[\"']([^\"']+)[\"'][^>]+rel=[\"']canonical[\"']", RegexOption.IGNORE_CASE)
                .find(body)?.groupValues?.get(1)?.trim()
        val resolvedCanonical = if (!canonicalHref.isNullOrBlank()) {
            try {
                val resolved = URI(url).resolve(canonicalHref).toString()
                if (UrlSanitizer.isSafeWebUrl(resolved) && UrlSanitizer.normalizedHost(resolved) == UrlSanitizer.normalizedHost(url)) {
                    UrlSanitizer.canonicalizeUrl(resolved)
                } else {
                    UrlSanitizer.canonicalizeUrl(url)
                }
            } catch (_: Exception) {
                UrlSanitizer.canonicalizeUrl(url)
            }
        } else {
            UrlSanitizer.canonicalizeUrl(url)
        }

        val ogTitle = extractMetaContent(body, "property", "og:title")
        val htmlTitle = Regex("<title[^>]*>([\\s\\S]*?)</title>", RegexOption.IGNORE_CASE)
            .find(body)?.groupValues?.get(1)
            ?.let { cleanSnippetText(it, 180) }
        val rawTitle = explicitTitle?.takeIf { it.isNotBlank() }
            ?: ogTitle.takeIf { it.isNotBlank() }
            ?: htmlTitle?.takeIf { it.isNotBlank() }
            ?: try { URL(resolvedCanonical).host } catch (_: Exception) { resolvedCanonical }

        val metaDesc = extractMetaContent(body, "name", "description")
            .ifBlank { extractMetaContent(body, "property", "og:description") }
            .ifBlank { extractMetaContent(body, "name", "twitter:description") }
        val pubTime = extractMetaContent(body, "property", "article:published_time")
            .ifBlank { extractMetaContent(body, "name", "pubdate") }
            .take(24)
        val headings = Regex("<h[12][^>]*>([\\s\\S]*?)</h[12]>", RegexOption.IGNORE_CASE)
            .findAll(body).take(4)
            .map { cleanSnippetText(it.groupValues[1], 120) }
            .filter { it.isNotBlank() && !it.equals(rawTitle, ignoreCase = true) }
            .joinToString(". ")

        val links = extractLinks(resolvedCanonical, body)
        val cleaned = body
            .replace(Regex("<script[\\s\\S]*?</script>", RegexOption.IGNORE_CASE), " ")
            .replace(Regex("<style[\\s\\S]*?</style>", RegexOption.IGNORE_CASE), " ")
            .replace(Regex("<noscript[\\s\\S]*?</noscript>", RegexOption.IGNORE_CASE), " ")
            .replace(Regex("<[^>]+>"), " ")
            .replace("&amp;", "&")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&#39;", "'")
            .replace("&nbsp;", " ")
            .replace(Regex("\\s+"), " ")
            .trim()

        val pubPrefix = if (pubTime.isNotBlank()) "Published $pubTime. " else ""
        val combinedText = listOf(pubPrefix + metaDesc, headings, cleaned)
            .map { it.trim() }
            .filter { it.isNotBlank() }
            .joinToString(" ")
            .take(3500)
        val citations = links.map { GopherClient.docIdForUrl(it) }.distinct().take(24)

        val doc = Doc(
            id = GopherClient.docIdForUrl(resolvedCanonical),
            title = rawTitle.take(180),
            path = path,
            url = resolvedCanonical,
            field = field,
            source = source,
            authority = authority,
            citations = citations,
            text = combinedText.ifBlank { rawTitle },
            expiresAt = System.currentTimeMillis() + 30L * 24 * 3600 * 1000,
        )
        return ExtractedHtml(doc, links)
    }

    internal fun parseFeed(feedUrl: String, xml: String, field: String, path: String): List<Doc> {
        val docs = mutableListOf<Doc>()
        val feedId = GopherClient.docIdForUrl(feedUrl)
        val itemPattern = Regex("<(?:item|entry)\\b[^>]*>([\\s\\S]*?)</(?:item|entry)>", RegexOption.IGNORE_CASE)
        for (m in itemPattern.findAll(xml).take(20)) {
            val block = m.groupValues[1]
            val title = extractXmlTag(block, "title")
            if (title.isBlank()) continue
            val link = extractXmlTag(block, "link").ifBlank {
                Regex("<link[^>]+href=[\"']([^\"']+)[\"']", RegexOption.IGNORE_CASE)
                    .find(block)?.groupValues?.get(1).orEmpty()
            }.trim()
            if (!link.startsWith("http://", true) && !link.startsWith("https://", true)) continue
            val desc = extractXmlTag(block, "description").ifBlank { extractXmlTag(block, "summary") }
                .replace(Regex("<[^>]+>"), " ")
                .replace(Regex("\\s+"), " ")
                .trim()
            docs += Doc(
                id = GopherClient.docIdForUrl(link),
                title = title.take(180),
                path = path,
                url = link,
                field = field,
                source = "organic-feed",
                authority = 0.70,
                citations = listOf(feedId),
                text = listOf(title, desc).filter { it.isNotBlank() }.joinToString(". ").take(2500),
                expiresAt = System.currentTimeMillis() + 30L * 24 * 3600 * 1000,
            )
        }
        return docs
    }

    private fun extractXmlTag(block: String, tag: String): String {
        val raw = Regex("<$tag\\b[^>]*>([\\s\\S]*?)</$tag>", RegexOption.IGNORE_CASE)
            .find(block)?.groupValues?.get(1)?.trim().orEmpty()
        return raw
            .removePrefix("<![CDATA[")
            .removeSuffix("]]>")
            .replace("&amp;", "&")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&#39;", "'")
            .trim()
    }

    private fun looksLikeFeed(contentType: String, body: String): Boolean {
        val ct = contentType.lowercase()
        if (ct.contains("rss") || ct.contains("atom") || ct.contains("xml")) {
            return body.contains("<rss", true) || body.contains("<feed", true) || body.contains("<item", true)
        }
        val head = body.take(400).lowercase()
        return head.contains("<rss") || head.contains("<feed ")
    }

    private fun extractLinks(baseUrl: String, html: String): List<String> {
        val base = try { URI(baseUrl) } catch (_: Exception) { return emptyList() }
        val out = linkedSetOf<String>()
        val pattern = Regex("<a\\b[^>]*href=[\"']([^\"']+)[\"']", RegexOption.IGNORE_CASE)
        for (m in pattern.findAll(html)) {
            if (out.size >= 30) break
            val href = m.groupValues[1].trim()
            if (href.isEmpty() || href.startsWith("#") || href.startsWith("javascript:", true) || href.startsWith("mailto:", true)) continue
            val resolvedRaw = try { base.resolve(href).toString().substringBefore('#') } catch (_: Exception) { continue }
            if (!UrlSanitizer.isSafeWebUrl(resolvedRaw)) continue
            val resolved = UrlSanitizer.canonicalizeUrl(resolvedRaw)
            if (resolved != baseUrl) out += resolved
        }
        return out.toList()
    }

    private const val MAX_RESPONSE_BYTES = 262_144

    internal fun isAllowedTextContentType(contentType: String): Boolean {
        val ct = contentType.substringBefore(';').trim().lowercase()
        if (ct.isEmpty()) return true
        return ct.startsWith("text/") ||
            ct == "application/xhtml+xml" ||
            ct == "application/xml" ||
            ct == "application/rss+xml" ||
            ct == "application/atom+xml" ||
            ct == "application/json" ||
            ct.endsWith("+xml") ||
            ct.endsWith("+json")
    }

    private fun fetchHttp(url: String, connectTimeoutMs: Int, readTimeoutMs: Int): Pair<String, String>? {
        var current = url
        for (hop in 0 until 5) {
            if (!UrlSanitizer.isSafeWebUrl(current)) return null
            val hostForRateLimit = UrlSanitizer.normalizedHost(current)
            if (hostForRateLimit.isNotBlank()) enforcePoliteDomainRateLimit(hostForRateLimit, 120L)
            val conn = PrivacyNetwork.openConnection(current).apply {
                this.connectTimeout = connectTimeoutMs
                this.readTimeout = readTimeoutMs
                this.instanceFollowRedirects = false
                PrivacyNetwork.applyPrivacyHeaders(this, USER_AGENT)
                setRequestProperty("Accept", "text/html,application/rss+xml,application/atom+xml,application/xml,application/json,text/plain;q=0.9")
                setRequestProperty("Accept-Encoding", "gzip")
            }
            try {
                val code = conn.responseCode
                if (code in setOf(301, 302, 303, 307, 308)) {
                    val loc = conn.getHeaderField("Location")?.trim() ?: return null
                    current = try { URI(current).resolve(loc).toString() } catch (_: Exception) { return null }
                } else if (code in 200..299) {
                    val ct = conn.contentType.orEmpty()
                    if (!isAllowedTextContentType(ct)) return null
                    val rawStream = if (conn.contentEncoding.orEmpty().contains("gzip", ignoreCase = true)) {
                        GZIPInputStream(conn.inputStream)
                    } else {
                        conn.inputStream
                    }
                    val bytes = rawStream.use { input ->
                        val out = java.io.ByteArrayOutputStream(minOf(MAX_RESPONSE_BYTES, 32_768))
                        val buf = ByteArray(8192)
                        var total = 0
                        while (total < MAX_RESPONSE_BYTES) {
                            val n = input.read(buf, 0, minOf(buf.size, MAX_RESPONSE_BYTES - total))
                            if (n <= 0) break
                            out.write(buf, 0, n)
                            total += n
                        }
                        out.toByteArray()
                    }
                    return ct to String(bytes, Charsets.UTF_8)
                } else {
                    return null
                }
            } finally {
                conn.disconnect()
            }
        }
        return null
    }

    private fun originOf(url: String): String? = try {
        val u = URL(url)
        val port = if (u.port > 0) ":${u.port}" else ""
        "${u.protocol}://${u.host}$port"
    } catch (_: Exception) {
        null
    }

    private fun inferField(url: String, text: String): String {
        val s = (url + " " + text).lowercase()
        return when {
            s.contains("tls") || s.contains("crypto") || s.contains("security") || s.contains("pqc") -> "security"
            s.contains("dns") || s.contains("tcp") || s.contains("gopher") || s.contains("quic") -> "networking"
            s.contains("bm25") || s.contains("search") || s.contains("ranking") || s.contains("index") -> "information retrieval"
            s.contains("sqlite") || s.contains("database") || s.contains("storage") -> "storage"
            else -> "web"
        }
    }

    private val FORBIDDEN_SCRAPER_HOSTS = setOf(
        "google.com", "www.google.com",
        "bing.com", "www.bing.com",
        "duckduckgo.com", "html.duckduckgo.com",
        "mojeek.com", "www.mojeek.com",
        "search.yahoo.com", "search.brave.com",
    )

    private val PUBLIC_GOPHERHOLES = listOf(
        CrawlSeed("gopher://gopher.floodgap.com:70/1/", "protocol", "Gopher/floodgap"),
        CrawlSeed("gopher://sdf.org:70/1/", "protocol", "Gopher/sdf"),
    )

    private val OPEN_RSS_FEEDS = listOf(
        CrawlSeed("https://news.ycombinator.com/rss", "technology", "Crawl/RSS/hn"),
        CrawlSeed("https://feeds.npr.org/1001/rss.xml", "general", "Crawl/RSS/npr"),
        CrawlSeed("https://feeds.bbci.co.uk/news/technology/rss.xml", "technology", "Crawl/RSS/bbc"),
    )

    @Volatile var lastQueryCrawl: QueryCrawlReport? = null
        private set

    @Volatile private var lastGopherRssCrawlAt: Long = 0L

    fun isForbiddenScraperUrl(rawUrl: String): Boolean {
        val host = try { URL(rawUrl).host.lowercase() } catch (_: Exception) { return false }
        return FORBIDDEN_SCRAPER_HOSTS.any { h -> host == h || host.endsWith(".$h") }
    }

    private fun cleanSnippetText(raw: String, maxLen: Int = 260): String {
        val stripped = raw
            .replace(Regex("<[^>]+>"), " ")
            .replace("&amp;", "&")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&#39;", "'")
            .replace("&nbsp;", " ")
            .replace(Regex("\\s+"), " ")
            .trim()
        return if (stripped.length <= maxLen) stripped else stripped.take(maxLen).trimEnd() + "…"
    }

    private val NON_PRIMARY_HOSTS = setOf(
        "wikipedia.org", "wikimedia.org", "wikidata.org", "wiktionary.org", "wikibooks.org",
        "wikisource.org", "wikiquote.org", "wikinews.org", "mediawiki.org", "web.archive.org",
        "facebook.com", "twitter.com", "x.com", "instagram.com", "tiktok.com", "pinterest.com",
    )

    @Volatile private var cachedCommonCrawlIndexUrl: String? = null
    @Volatile private var cachedCommonCrawlFetchedAt: Long = 0L
    private const val COMMON_CRAWL_CACHE_TTL_MS = 6L * 3600L * 1000L

    internal fun parseCommonCrawlCdx(ndjson: String, maxUrls: Int = 25): List<String> {
        val out = linkedSetOf<String>()
        val seenHosts = HashSet<String>()
        val fallbackSameHost = mutableListOf<String>()
        for (line in ndjson.lineSequence()) {
            val trimmed = line.trim()
            if (trimmed.isEmpty() || !trimmed.startsWith("{")) continue
            try {
                val obj = JSONObject(trimmed)
                val rawUrl = obj.optString("url").trim()
                val status = obj.optString("status", "200")
                if (status != "200" || !UrlSanitizer.isSafeWebUrl(rawUrl)) continue
                val canon = UrlSanitizer.canonicalizeUrl(rawUrl)
                if (isForbiddenScraperUrl(canon)) continue
                val host = UrlSanitizer.normalizedHost(canon)
                if (host.isBlank() || NON_PRIMARY_HOSTS.any { host == it || host.endsWith(".$it") }) continue
                if (seenHosts.add(host)) {
                    out += canon
                } else {
                    fallbackSameHost += canon
                }
                if (out.size >= maxUrls) break
            } catch (_: Exception) { }
        }
        if (out.size < maxUrls) {
            for (u in fallbackSameHost) {
                out += u
                if (out.size >= maxUrls) break
            }
        }
        return out.toList()
    }

    internal fun parseSitemapXml(xml: String, maxUrls: Int = 8): List<String> {
        val out = linkedSetOf<String>()
        val locPattern = Regex("<loc>\\s*([^<\\s]+)\\s*</loc>", RegexOption.IGNORE_CASE)
        for (m in locPattern.findAll(xml)) {
            val raw = m.groupValues[1].trim().replace("&amp;", "&")
            if (!UrlSanitizer.isSafeWebUrl(raw)) continue
            if (raw.endsWith(".xml", ignoreCase = true) || raw.endsWith(".xml.gz", ignoreCase = true)) continue
            val canon = UrlSanitizer.canonicalizeUrl(raw)
            if (!isForbiddenScraperUrl(canon)) {
                out += canon
                if (out.size >= maxUrls) break
            }
        }
        return out.toList()
    }

    fun discoverSitemapUrls(
        origin: String,
        robotsTxt: String,
        maxUrls: Int = 6,
        connectTimeoutMs: Int = 1800,
        readTimeoutMs: Int = 1800,
    ): List<String> {
        val sitemapLocations = mutableListOf<String>()
        for (line in robotsTxt.lineSequence()) {
            val clean = line.substringBefore('#').trim()
            if (clean.startsWith("Sitemap:", ignoreCase = true)) {
                val loc = clean.substringAfter(':').trim()
                if (UrlSanitizer.isSafeWebUrl(loc)) sitemapLocations += loc
            }
        }
        if (sitemapLocations.isEmpty()) {
            sitemapLocations += "${origin.trimEnd('/')}/sitemap.xml"
        }
        val discovered = linkedSetOf<String>()
        for (smUrl in sitemapLocations.take(2)) {
            val fetched = try { fetchHttp(smUrl, connectTimeoutMs, readTimeoutMs) } catch (_: Exception) { null } ?: continue
            for (u in parseSitemapXml(fetched.second, maxUrls * 2)) {
                val path = try { URL(u).path.ifBlank { "/" } } catch (_: Exception) { "/" }
                if (!isDisallowed(robotsTxt, path)) {
                    discovered += u
                    if (discovered.size >= maxUrls) return discovered.toList()
                }
            }
        }
        return discovered.toList()
    }

    internal fun extractPrimaryReferenceLinks(baseUrl: String, html: String, maxLinks: Int = 12): List<String> {
        val baseHost = UrlSanitizer.normalizedHost(baseUrl)
        val links = extractLinks(baseUrl, html)
        val candidates = linkedSetOf<String>()
        for (link in links) {
            if (!link.startsWith("https://", ignoreCase = true)) continue
            val host = UrlSanitizer.normalizedHost(link)
            if (host.isBlank() || host == baseHost) continue
            if (NON_PRIMARY_HOSTS.any { host == it || host.endsWith(".$it") }) continue
            if (isForbiddenScraperUrl(link)) continue
            candidates += link
        }
        return candidates.sortedByDescending { link ->
            val h = UrlSanitizer.normalizedHost(link)
            when {
                h.endsWith(".gov") || h.endsWith(".edu") -> 3
                h.endsWith(".org") -> 2
                else -> 1
            }
        }.take(maxLinks)
    }

    /**
     * Parses MediaWiki prop=extlinks JSON response to extract real external primary-source citations
     * directly from Wikipedia article References/External Links without getting stuck in HTML nav headers.
     */
    internal fun parseWikipediaExtLinks(jsonBody: String, maxLinks: Int = 18): List<String> {
        val out = linkedSetOf<String>()
        val seenHosts = HashSet<String>()
        try {
            val pages = JSONObject(jsonBody).optJSONObject("query")?.optJSONObject("pages") ?: return emptyList()
            val keys = pages.keys()
            while (keys.hasNext()) {
                val pageObj = pages.optJSONObject(keys.next()) ?: continue
                val extlinks = pageObj.optJSONArray("extlinks") ?: continue
                for (i in 0 until extlinks.length()) {
                    val row = extlinks.optJSONObject(i) ?: continue
                    val raw = row.optString("url").ifBlank { row.optString("*") }.trim()
                    val normalized = if (raw.startsWith("//")) "https:$raw" else raw
                    if (!normalized.startsWith("https://", ignoreCase = true)) continue
                    if (!UrlSanitizer.isSafeWebUrl(normalized) || isForbiddenScraperUrl(normalized)) continue
                    val canon = UrlSanitizer.canonicalizeUrl(normalized)
                    val host = UrlSanitizer.normalizedHost(canon)
                    if (host.isBlank() || NON_PRIMARY_HOSTS.any { host == it || host.endsWith(".$it") }) continue
                    if (canon.endsWith(".pdf", true) || canon.endsWith(".jpg", true) || canon.endsWith(".png", true)) continue
                    if (seenHosts.add(host)) {
                        out += canon
                        if (out.size >= maxLinks) return out.toList()
                    }
                }
            }
        } catch (_: Exception) { }
        return out.toList()
    }

    private fun resolveCommonCrawlEndpoint(connectTimeoutMs: Int, readTimeoutMs: Int): String {
        val now = System.currentTimeMillis()
        val cached = cachedCommonCrawlIndexUrl
        if (cached != null && (now - cachedCommonCrawlFetchedAt) < COMMON_CRAWL_CACHE_TTL_MS) {
            return cached
        }
        val defaultUrl = "https://index.commoncrawl.org/CC-MAIN-2025-08-index"
        return try {
            val coll = fetchHttp("https://index.commoncrawl.org/collinfo.json", minOf(connectTimeoutMs, 2000), minOf(readTimeoutMs, 2000))
            val arr = if (coll != null) JSONArray(coll.second) else null
            val latest = arr?.optJSONObject(0)?.optString("cdx-api")?.trim().orEmpty()
            val chosen = if (latest.startsWith("https://index.commoncrawl.org/")) latest else defaultUrl
            cachedCommonCrawlIndexUrl = chosen
            cachedCommonCrawlFetchedAt = now
            chosen
        } catch (_: Exception) {
            cached ?: defaultUrl
        }
    }

    private fun extractMainKeyword(query: String): String {
        val stops = setOf("the", "and", "for", "how", "what", "why", "when", "where", "who", "with", "from", "that", "this", "are", "was", "can", "you", "your", "into", "about", "best", "make")
        val tokens = Regex("[a-zA-Z0-9]{3,}").findAll(query.lowercase()).map { it.value }.toList()
        return tokens.filter { it !in stops }.maxByOrNull { it.length } ?: tokens.firstOrNull().orEmpty()
    }

    private fun selectDiverseHopTargets(candidates: Collection<String>, limit: Int): List<String> {
        val out = mutableListOf<String>()
        val seenHosts = HashSet<String>()
        val overflow = mutableListOf<String>()
        for (raw in candidates) {
            val canon = UrlSanitizer.canonicalizeUrl(raw)
            if (!UrlSanitizer.isSafeWebUrl(canon) || isForbiddenScraperUrl(canon)) continue
            val host = UrlSanitizer.normalizedHost(canon)
            if (host.isBlank()) continue
            if (seenHosts.add(host)) {
                out += canon
                if (out.size >= limit) return out
            } else {
                overflow += canon
            }
        }
        for (u in overflow) {
            if (u !in out) out += u
            if (out.size >= limit) break
        }
        return out
    }

    private fun safeIngest(doc: Doc, core: ElysiumCore): Boolean {
        if (!UrlSanitizer.isSafeWebUrl(doc.url) || !ElysiumCore.isExternalWebUrl(doc.url) || isForbiddenScraperUrl(doc.url)) return false
        if (doc.title.isBlank()) return false
        val canonUrl = UrlSanitizer.canonicalizeUrl(doc.url)
        val normalizedDoc = if (canonUrl != doc.url) doc.copy(id = GopherClient.docIdForUrl(canonUrl), url = canonUrl) else doc
        core.ingest(normalizedDoc)
        return true
    }

    private val correlatedSeedBodies = java.util.concurrent.ConcurrentHashMap<String, String>()

    fun crawlForQuery(
        query: String,
        core: ElysiumCore,
        indexFile: File? = null,
        deepCrawl: Boolean = false,
        connectTimeoutMs: Int = 3500,
        readTimeoutMs: Int = 3500,
        privateMode: Boolean = false,
    ): QueryCrawlReport {
        val started = System.currentTimeMillis()
        val q = query.trim()
        if (q.isEmpty()) {
            val empty = QueryCrawlReport("", 0, 0, 0, 0, 0, emptyMap(), 0L, externalScrapersUsed = false)
            lastQueryCrawl = empty
            return empty
        }
        val enc = URLEncoder.encode(q, "UTF-8")
        val slug = URLEncoder.encode(q.replace(Regex("\\s+"), "_"), "UTF-8")
        val sources = mutableMapOf<String, Int>()
        val collected = mutableListOf<Doc>()
        val outboundCandidates = linkedSetOf<String>()
        val pool = Executors.newFixedThreadPool(12)

        data class SourceBatch(val name: String, val docs: List<Doc>, val outbound: List<String> = emptyList())

        val tasks = mutableListOf<Callable<SourceBatch>>()

        // 1. Wikipedia (balanced top articles + deep primary-source external citation harvesting via prop=extlinks)
        tasks += Callable {
            val docs = mutableListOf<Doc>()
            val outLinks = mutableListOf<String>()
            val topTitles = mutableListOf<String>()
            try {
                val limit = if (deepCrawl) 6 else 4
                val apiUrl = "https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch=$enc&format=json&srlimit=$limit"
                val fetched = fetchHttp(apiUrl, connectTimeoutMs, readTimeoutMs)
                if (fetched != null) {
                    val arr = JSONObject(fetched.second).optJSONObject("query")?.optJSONArray("search")
                    if (arr != null) {
                        for (i in 0 until arr.length()) {
                            val row = arr.optJSONObject(i) ?: continue
                            val title = cleanSnippetText(row.optString("title"), 160)
                            if (title.isBlank()) continue
                            topTitles += title
                            val snippet = cleanSnippetText(row.optString("snippet"), 260)
                            val pageUrl = "https://en.wikipedia.org/wiki/" + URLEncoder.encode(title.replace(" ", "_"), "UTF-8").replace("+", "_")
                            docs += Doc(
                                id = GopherClient.docIdForUrl(pageUrl),
                                title = title,
                                path = "Organic/en.wikipedia.org",
                                url = pageUrl,
                                field = inferField(pageUrl, "$title $snippet"),
                                source = "wikipedia-organic",
                                authority = 0.76,
                                citations = emptyList(),
                                text = "$title. $snippet",
                                expiresAt = System.currentTimeMillis() + 7L * 24 * 3600 * 1000,
                            )
                        }
                    }
                }
            } catch (_: Exception) { }

            try {
                val summaryUrl = "https://en.wikipedia.org/api/rest_v1/page/summary/$slug"
                val fetched = fetchHttp(summaryUrl, minOf(connectTimeoutMs, 2200), minOf(readTimeoutMs, 2200))
                if (fetched != null) {
                    val json = JSONObject(fetched.second)
                    val title = cleanSnippetText(json.optString("title"), 160)
                    val extract = cleanSnippetText(json.optString("extract"), 1400)
                    val pageUrl = json.optJSONObject("content_urls")?.optJSONObject("desktop")?.optString("page").orEmpty()
                    if (title.isNotBlank() && extract.isNotBlank() && ElysiumCore.isExternalWebUrl(pageUrl)) {
                        if (title !in topTitles) topTitles.add(0, title)
                        docs += Doc(
                            id = GopherClient.docIdForUrl(pageUrl),
                            title = title,
                            path = "Organic/en.wikipedia.org",
                            url = pageUrl,
                            field = inferField(pageUrl, "$title $extract"),
                            source = "wikipedia-organic",
                            authority = 0.78,
                            citations = emptyList(),
                            text = "$title. $extract",
                            expiresAt = System.currentTimeMillis() + 7L * 24 * 3600 * 1000,
                        )
                    }
                }
            } catch (_: Exception) { }

            // Harvest real external primary-source citations via MediaWiki prop=extlinks (fast, bypasses HTML nav)
            if (topTitles.isNotEmpty()) {
                try {
                    val joinedTitles = URLEncoder.encode(topTitles.take(3).joinToString("|"), "UTF-8")
                    val extUrl = "https://en.wikipedia.org/w/api.php?action=query&prop=extlinks&ellimit=40&format=json&titles=$joinedTitles"
                    val extFetched = fetchHttp(extUrl, minOf(connectTimeoutMs, 2600), minOf(readTimeoutMs, 2600))
                    if (extFetched != null) {
                        outLinks += parseWikipediaExtLinks(extFetched.second, maxLinks = 16)
                    }
                } catch (_: Exception) { }
            }
            if (outLinks.size < 4) {
                for (wUrl in docs.map { it.url }.distinct().take(1)) {
                    try {
                        val page = fetchHttp(wUrl, minOf(connectTimeoutMs, 2200), minOf(readTimeoutMs, 2200))
                        if (page != null) {
                            outLinks += extractPrimaryReferenceLinks(wUrl, page.second, maxLinks = 8)
                        }
                    } catch (_: Exception) { }
                }
            }
            SourceBatch("wikipedia", docs, outLinks)
        }

        // 2. Hacker News Algolia API — real external mainstream web article https:// URLs
        tasks += Callable {
            val docs = mutableListOf<Doc>()
            val outLinks = mutableListOf<String>()
            try {
                val limit = if (deepCrawl) 35 else 28
                val apiUrl = "https://hn.algolia.com/api/v1/search?query=$enc&tags=story&hitsPerPage=$limit"
                val fetched = fetchHttp(apiUrl, connectTimeoutMs, readTimeoutMs)
                if (fetched != null) {
                    val hits = JSONObject(fetched.second).optJSONArray("hits")
                    if (hits != null) {
                        for (i in 0 until hits.length()) {
                            val h = hits.optJSONObject(i) ?: continue
                            val title = cleanSnippetText(h.optString("title"), 160)
                            val rawUrl = h.optString("url").trim()
                            val objectId = h.optString("objectID").trim()
                            val articleUrl = if (rawUrl.startsWith("https://", true) || rawUrl.startsWith("http://", true)) {
                                rawUrl
                            } else if (objectId.isNotEmpty()) {
                                "https://news.ycombinator.com/item?id=$objectId"
                            } else continue
                            if (title.isBlank() || isForbiddenScraperUrl(articleUrl)) continue
                            val points = h.optInt("points", 0)
                            val comments = h.optInt("num_comments", 0)
                            val storyText = cleanSnippetText(h.optString("story_text"), 400)
                            val host = UrlSanitizer.normalizedHost(articleUrl).ifBlank { "web" }
                            val snippet = if (storyText.isNotBlank()) storyText else "$title — published on $host ($points points, $comments comments)."
                            docs += Doc(
                                id = GopherClient.docIdForUrl(articleUrl),
                                title = title,
                                path = "Organic/$host",
                                url = articleUrl,
                                field = inferField(articleUrl, "$title $snippet"),
                                source = "hn-algolia-organic",
                                authority = 0.78 + minOf(0.12, points / 1200.0),
                                citations = emptyList(),
                                text = "$title. $snippet",
                                expiresAt = System.currentTimeMillis() + 7L * 24 * 3600 * 1000,
                            )
                            if (articleUrl.startsWith("https://", true) && !host.contains("ycombinator.com") && outLinks.size < 8) {
                                outLinks += articleUrl
                            }
                        }
                    }
                }
            } catch (_: Exception) { }
            SourceBatch("hn-algolia", docs, outLinks)
        }

        // 3. StackExchange Multi-Site Open Q&A API
        tasks += Callable {
            val docs = mutableListOf<Doc>()
            val ql = q.lowercase()
            val sites = buildList {
                if (ql.contains("money") || ql.contains("invest") || ql.contains("income") || ql.contains("finance") || ql.contains("tax") || ql.contains("budget") || ql.contains("salary") || ql.contains("stock") || ql.contains("wealth")) {
                    add("money")
                    add("workplace")
                    add("economics")
                } else if (ql.contains("security") || ql.contains("crypto") || ql.contains("tls") || ql.contains("cert") || ql.contains("privacy")) {
                    add("security")
                    add("stackoverflow")
                } else {
                    add("stackoverflow")
                    add("superuser")
                }
            }
            for (site in sites.take(3)) {
                try {
                    val apiUrl = "https://api.stackexchange.com/2.3/search/advanced?order=desc&sort=relevance&q=$enc&site=$site&pagesize=12"
                    val fetched = fetchHttp(apiUrl, connectTimeoutMs, readTimeoutMs) ?: continue
                    val items = JSONObject(fetched.second).optJSONArray("items") ?: continue
                    for (i in 0 until items.length()) {
                        val item = items.optJSONObject(i) ?: continue
                        val title = cleanSnippetText(item.optString("title"), 160)
                        val link = item.optString("link").trim()
                        if (title.isBlank() || !ElysiumCore.isExternalWebUrl(link) || isForbiddenScraperUrl(link)) continue
                        val tagsArr = item.optJSONArray("tags")
                        val tags = (0 until (tagsArr?.length() ?: 0)).mapNotNull { tagsArr?.optString(it) }.joinToString(", ")
                        val score = item.optInt("score", 0)
                        val answers = item.optInt("answer_count", 0)
                        val host = UrlSanitizer.normalizedHost(link).ifBlank { "stackexchange.com" }
                        val tagPart = if (tags.isNotBlank()) " · tags: $tags" else ""
                        val snippet = "$title — StackExchange ($site): $answers answers, score $score$tagPart."
                        docs += Doc(
                            id = GopherClient.docIdForUrl(link),
                            title = title,
                            path = "Organic/$host",
                            url = link,
                            field = inferField(link, "$title $tags"),
                            source = "stackexchange-$site",
                            authority = 0.81,
                            citations = emptyList(),
                            text = "$title. $snippet",
                            expiresAt = System.currentTimeMillis() + 7L * 24 * 3600 * 1000,
                        )
                    }
                } catch (_: Exception) { }
            }
            SourceBatch("stackexchange", docs)
        }

        // 4. Dynamic Latest Common Crawl CDX open-web discovery (collinfo.json cached + diverse host extraction)
        tasks += Callable {
            val docs = mutableListOf<Doc>()
            val outLinks = mutableListOf<String>()
            val kw = extractMainKeyword(q)
            if (kw.length >= 3) {
                try {
                    val ccTimeout = minOf(connectTimeoutMs, 3400)
                    val endpoint = resolveCommonCrawlEndpoint(ccTimeout, ccTimeout)
                    val encKw = URLEncoder.encode(kw, "UTF-8")
                    var fetched = fetchHttp("$endpoint?url=*$encKw*&output=json&limit=25&filter=status:200&filter=mime:text/html", ccTimeout, ccTimeout)
                    if ((fetched == null || fetched.second.isBlank()) && endpoint != "https://index.commoncrawl.org/CC-MAIN-2025-08-index") {
                        fetched = fetchHttp("https://index.commoncrawl.org/CC-MAIN-2025-08-index?url=*$encKw*&output=json&limit=25&filter=status:200&filter=mime:text/html", ccTimeout, ccTimeout)
                    }
                    if (fetched != null) {
                        val urls = parseCommonCrawlCdx(fetched.second, maxUrls = 22)
                        outLinks += urls.take(10)
                        for (u in urls) {
                            val host = UrlSanitizer.normalizedHost(u).ifBlank { "web" }
                            val slugTitle = try {
                                URL(u).path.trim('/').substringAfterLast('/').replace('-', ' ').replace('_', ' ').trim()
                            } catch (_: Exception) { "" }
                            val title = if (slugTitle.length >= 4) "$slugTitle — $host" else "$host — $kw"
                            docs += Doc(
                                id = GopherClient.docIdForUrl(u),
                                title = title.take(160),
                                path = "Organic/$host",
                                url = u,
                                field = inferField(u, "$title $q"),
                                source = "common-crawl-cdx",
                                authority = 0.81,
                                citations = emptyList(),
                                text = "$title. Open web resource discovered via Common Crawl for $q at $u.",
                                expiresAt = System.currentTimeMillis() + 7L * 24 * 3600 * 1000,
                            )
                        }
                    }
                } catch (_: Exception) { /* graceful fallback on CDX timeout */ }
            }
            SourceBatch("common-crawl-cdx", docs, outLinks)
        }

        // 5. Reddit Public JSON — real community threads AND external linked mainstream web articles
        tasks += Callable {
            val docs = mutableListOf<Doc>()
            val outLinks = mutableListOf<String>()
            try {
                val rdUrl = "https://www.reddit.com/search.json?q=$enc&limit=20&sort=relevance&raw_json=1"
                val fetched = fetchHttp(rdUrl, minOf(connectTimeoutMs, 3000), minOf(readTimeoutMs, 3000))
                if (fetched != null && fetched.second.trimStart().startsWith("{")) {
                    val children = JSONObject(fetched.second).optJSONObject("data")?.optJSONArray("children")
                    if (children != null) {
                        for (i in 0 until children.length()) {
                            val d = children.optJSONObject(i)?.optJSONObject("data") ?: continue
                            val title = cleanSnippetText(d.optString("title"), 160)
                            if (title.isBlank()) continue
                            val extUrl = d.optString("url_overridden_by_dest").ifBlank { d.optString("url") }.trim()
                            val permalink = d.optString("permalink").trim()
                            val sub = d.optString("subreddit_name_prefixed").ifBlank { "r/web" }
                            val score = d.optInt("score", 0)
                            val selfText = cleanSnippetText(d.optString("selftext"), 360)
                            val extHost = UrlSanitizer.normalizedHost(extUrl)
                            val isExternalArticle = extUrl.startsWith("https://", true) &&
                                extHost.isNotBlank() &&
                                !extHost.endsWith("reddit.com") &&
                                !extHost.endsWith("redd.it") &&
                                !extHost.endsWith("imgur.com") &&
                                !isForbiddenScraperUrl(extUrl)
                            val targetUrl = if (isExternalArticle) {
                                extUrl
                            } else if (permalink.startsWith("/")) {
                                "https://www.reddit.com$permalink"
                            } else continue
                            val host = UrlSanitizer.normalizedHost(targetUrl).ifBlank { "reddit.com" }
                            val snippet = if (selfText.isNotBlank()) selfText else "$title — shared in $sub ($score upvotes) on $host."
                            docs += Doc(
                                id = GopherClient.docIdForUrl(targetUrl),
                                title = title,
                                path = "Organic/$host",
                                url = targetUrl,
                                field = inferField(targetUrl, "$title $snippet"),
                                source = if (isExternalArticle) "reddit-external-link" else "reddit-organic",
                                authority = if (isExternalArticle) 0.80 else 0.77,
                                citations = emptyList(),
                                text = "$title. $snippet",
                                expiresAt = System.currentTimeMillis() + 7L * 24 * 3600 * 1000,
                            )
                            if (isExternalArticle && outLinks.size < 6) {
                                outLinks += targetUrl
                            }
                        }
                    }
                }
            } catch (_: Exception) { }
            SourceBatch("reddit", docs, outLinks)
        }

        // 6. Open-Access Journals (DOAJ) + GitHub Repositories
        tasks += Callable {
            val docs = mutableListOf<Doc>()
            val outLinks = mutableListOf<String>()
            try {
                val doajUrl = "https://doaj.org/api/search/articles/$enc?pageSize=8"
                val fetched = fetchHttp(doajUrl, minOf(connectTimeoutMs, 2600), minOf(readTimeoutMs, 2600))
                if (fetched != null && fetched.second.trimStart().startsWith("{")) {
                    val results = JSONObject(fetched.second).optJSONArray("results")
                    if (results != null) {
                        for (i in 0 until results.length()) {
                            val bib = results.optJSONObject(i)?.optJSONObject("bibjson") ?: continue
                            val title = cleanSnippetText(bib.optString("title"), 160)
                            val abstractText = cleanSnippetText(bib.optString("abstract"), 320)
                            val links = bib.optJSONArray("link")
                            var articleUrl = ""
                            if (links != null) {
                                for (j in 0 until links.length()) {
                                    val candidate = links.optJSONObject(j)?.optString("url").orEmpty().trim()
                                    if (UrlSanitizer.isSafeWebUrl(candidate) && !isForbiddenScraperUrl(candidate)) {
                                        articleUrl = candidate
                                        break
                                    }
                                }
                            }
                            if (title.isBlank() || articleUrl.isBlank()) continue
                            val host = UrlSanitizer.normalizedHost(articleUrl).ifBlank { "doaj.org" }
                            val snippet = abstractText.ifBlank { "$title — Open-access peer-reviewed article via DOAJ on $host." }
                            docs += Doc(
                                id = GopherClient.docIdForUrl(articleUrl),
                                title = title,
                                path = "Organic/$host",
                                url = articleUrl,
                                field = inferField(articleUrl, "$title $snippet"),
                                source = "doaj-open-access",
                                authority = 0.82,
                                citations = emptyList(),
                                text = "$title. $snippet",
                                expiresAt = System.currentTimeMillis() + 7L * 24 * 3600 * 1000,
                            )
                        }
                    }
                }
            } catch (_: Exception) { }

            try {
                val ghUrl = "https://api.github.com/search/repositories?q=$enc&sort=stars&per_page=8"
                val fetched = fetchHttp(ghUrl, minOf(connectTimeoutMs, 2400), minOf(readTimeoutMs, 2400))
                if (fetched != null && fetched.second.trimStart().startsWith("{")) {
                    val items = JSONObject(fetched.second).optJSONArray("items")
                    if (items != null) {
                        for (i in 0 until items.length()) {
                            val repo = items.optJSONObject(i) ?: continue
                            val fullName = cleanSnippetText(repo.optString("full_name"), 120)
                            val desc = cleanSnippetText(repo.optString("description"), 260)
                            val htmlUrl = repo.optString("html_url").trim()
                            val homepage = repo.optString("homepage").trim()
                            val targetUrl = if (homepage.startsWith("https://", true) && UrlSanitizer.isSafeWebUrl(homepage) && !isForbiddenScraperUrl(homepage)) homepage else htmlUrl
                            if (fullName.isBlank() || !UrlSanitizer.isSafeWebUrl(targetUrl)) continue
                            val host = UrlSanitizer.normalizedHost(targetUrl).ifBlank { "github.com" }
                            val stars = repo.optInt("stargazers_count", 0)
                            val titlePart = if (desc.isNotBlank()) "$fullName — ${desc.take(80)}" else fullName
                            docs += Doc(
                                id = GopherClient.docIdForUrl(targetUrl),
                                title = titlePart,
                                path = "Organic/$host",
                                url = targetUrl,
                                field = inferField(targetUrl, "$fullName $desc"),
                                source = "github-organic",
                                authority = 0.79,
                                citations = emptyList(),
                                text = "$fullName. $desc ($stars stars).",
                                expiresAt = System.currentTimeMillis() + 7L * 24 * 3600 * 1000,
                            )
                            if (targetUrl != htmlUrl && outLinks.size < 3) outLinks += targetUrl
                        }
                    }
                }
            } catch (_: Exception) { }
            SourceBatch("open-research-code", docs, outLinks)
        }

        // 7. Internet Archive + OpenLibrary (balanced open library & archive records)
        tasks += Callable {
            val docs = mutableListOf<Doc>()
            try {
                val archUrl = "https://archive.org/advancedsearch.php?q=$enc&fl[]=identifier&fl[]=title&fl[]=description&rows=8&output=json"
                val fetched = fetchHttp(archUrl, minOf(connectTimeoutMs, 2600), minOf(readTimeoutMs, 2600))
                if (fetched != null) {
                    val arr = JSONObject(fetched.second).optJSONObject("response")?.optJSONArray("docs")
                    if (arr != null) {
                        for (i in 0 until arr.length()) {
                            val row = arr.optJSONObject(i) ?: continue
                            val id = row.optString("identifier").trim()
                            val title = cleanSnippetText(row.optString("title").ifBlank { id }, 160)
                            if (id.isEmpty() || title.isBlank()) continue
                            val rawDesc = row.opt("description")
                            val descStr = when (rawDesc) {
                                is JSONArray -> (0 until rawDesc.length()).mapNotNull { rawDesc.optString(it) }.joinToString(" ")
                                is String -> rawDesc
                                else -> ""
                            }
                            val snippet = cleanSnippetText(descStr.ifBlank { "Internet Archive open resource: $title" }, 240)
                            val link = "https://archive.org/details/$id"
                            docs += Doc(
                                id = GopherClient.docIdForUrl(link),
                                title = title,
                                path = "Organic/archive.org",
                                url = link,
                                field = inferField(link, "$title $snippet"),
                                source = "archive-org",
                                authority = 0.76,
                                citations = emptyList(),
                                text = "$title. $snippet",
                                expiresAt = System.currentTimeMillis() + 7L * 24 * 3600 * 1000,
                            )
                        }
                    }
                }
            } catch (_: Exception) { }

            try {
                val olUrl = "https://openlibrary.org/search.json?q=$enc&limit=8"
                val fetched = fetchHttp(olUrl, minOf(connectTimeoutMs, 2600), minOf(readTimeoutMs, 2600))
                if (fetched != null) {
                    val arr = JSONObject(fetched.second).optJSONArray("docs")
                    if (arr != null) {
                        for (i in 0 until arr.length()) {
                            val row = arr.optJSONObject(i) ?: continue
                            val key = row.optString("key").trim()
                            val title = cleanSnippetText(row.optString("title"), 160)
                            if (key.isEmpty() || title.isBlank()) continue
                            val authorsArr = row.optJSONArray("author_name")
                            val author = (0 until minOf(2, authorsArr?.length() ?: 0)).mapNotNull { authorsArr?.optString(it) }.joinToString(", ")
                            val year = row.optInt("first_publish_year", 0)
                            val snippet = buildString {
                                append(title)
                                if (author.isNotBlank()) append(" by ").append(author)
                                if (year > 0) append(" (").append(year).append(")")
                                append(" — Open Library open book record.")
                            }
                            val link = "https://openlibrary.org$key"
                            docs += Doc(
                                id = GopherClient.docIdForUrl(link),
                                title = title,
                                path = "Organic/openlibrary.org",
                                url = link,
                                field = "books",
                                source = "openlibrary-organic",
                                authority = 0.75,
                                citations = emptyList(),
                                text = "$title. $snippet",
                                expiresAt = System.currentTimeMillis() + 7L * 24 * 3600 * 1000,
                            )
                        }
                    }
                }
            } catch (_: Exception) { }
            SourceBatch("archive-openlibrary", docs)
        }

        // 8. Periodic RSS + RFC 1436 Gopher holes
        val now = System.currentTimeMillis()
        val runBackgroundSeeds = deepCrawl || q.contains("gopher", ignoreCase = true) || (now - lastGopherRssCrawlAt > 10 * 60 * 1000L)
        if (runBackgroundSeeds) {
            lastGopherRssCrawlAt = now
            tasks += Callable {
                val docs = mutableListOf<Doc>()
                for (seed in PUBLIC_GOPHERHOLES) {
                    try {
                        val resp = GopherClient.fetch(seed.url, 2200, 2200)
                        docs += GopherClient.toDocuments(resp, seed.field).take(20)
                    } catch (_: Exception) { }
                }
                SourceBatch("gopher-tcp70", docs)
            }
            tasks += Callable {
                val docs = mutableListOf<Doc>()
                for (feed in OPEN_RSS_FEEDS) {
                    try {
                        val fetched = fetchHttp(feed.url, 2500, 2500) ?: continue
                        docs += parseFeed(feed.url, fetched.second, feed.field, feed.path).take(12)
                    } catch (_: Exception) { }
                }
                SourceBatch("open-rss", docs)
            }
        }

        var gopherDocs = 0
        var httpsDocs = 0
        var linkEdges = 0
        var outboundCrawled = 0

        // Web-to-Organic correlation: seed/expand the open-web crawl with correlated URLs, primary domains
        // and related keywords discovered from previously harvested website metadata (same or related keywords).
        val correlationExpansion = try { MetadataCorrelationEngine.expansionFor(q) } catch (_: Exception) { CorrelationExpansion.EMPTY }
        if (!correlationExpansion.isEmpty) {
            tasks += Callable {
                val docs = mutableListOf<Doc>()
                val fetchedBodies = java.util.concurrent.ConcurrentHashMap<String, String>()
                val inner = Executors.newFixedThreadPool(minOf(6, maxOf(1, correlationExpansion.seedUrls.size)))
                try {
                    val fs = correlationExpansion.seedUrls.take(8).map { seedUrl ->
                        inner.submit(Callable {
                            try {
                                val fetched = fetchHttp(seedUrl, 2500, 2500) ?: return@Callable null
                                if (!fetched.first.contains("html", ignoreCase = true) && !fetched.second.contains("<html", ignoreCase = true)) return@Callable null
                                fetchedBodies[UrlSanitizer.canonicalizeUrl(seedUrl)] = fetched.second
                                val host = UrlSanitizer.normalizedHost(seedUrl).ifBlank { "web" }
                                parseHtmlDocument(seedUrl, fetched.second, inferField(seedUrl, fetched.second.take(400)), "Organic/$host", source = "metadata-correlation-seed", authority = 0.82).doc
                            } catch (_: Exception) { null }
                        })
                    }
                    for (f in fs) {
                        try { f.get(3000, TimeUnit.MILLISECONDS)?.let { docs += it } } catch (_: Exception) { }
                    }
                } finally {
                    inner.shutdownNow()
                }
                correlatedSeedBodies.clear()
                correlatedSeedBodies.putAll(fetchedBodies)
                SourceBatch("metadata-correlation-seeds", docs)
            }
            for (domain in correlationExpansion.seedDomains.take(3)) {
                tasks += Callable {
                    val docs = mutableListOf<Doc>()
                    try {
                        val home = "https://$domain/"
                        val fetched = fetchHttp(home, 2500, 2500)
                        if (fetched != null && (fetched.first.contains("html", true) || fetched.second.contains("<html", true))) {
                            docs += parseHtmlDocument(home, fetched.second, inferField(home, fetched.second.take(400)), "Organic/$domain", source = "metadata-correlation-domain", authority = 0.78).doc
                        }
                    } catch (_: Exception) { }
                    SourceBatch("metadata-correlation-domain:$domain", docs)
                }
            }
            val related = correlationExpansion.relatedKeywords.take(2)
            if (related.isNotEmpty()) {
                tasks += Callable {
                    val docs = mutableListOf<Doc>()
                    for (rk in related) {
                        try {
                            val relQuery = URLEncoder.encode("$q $rk".trim(), "UTF-8")
                            val apiUrl = "https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch=$relQuery&format=json&srlimit=2"
                            val fetched = fetchHttp(apiUrl, 2200, 2200) ?: continue
                            val arr = JSONObject(fetched.second).optJSONObject("query")?.optJSONArray("search") ?: continue
                            for (i in 0 until arr.length()) {
                                val row = arr.optJSONObject(i) ?: continue
                                val title = cleanSnippetText(row.optString("title"), 160)
                                if (title.isBlank()) continue
                                val pageUrl = "https://en.wikipedia.org/wiki/" + URLEncoder.encode(title.replace(" ", "_"), "UTF-8").replace("+", "_")
                                docs += Doc(
                                    id = GopherClient.docIdForUrl(pageUrl), title = title, path = "Organic/en.wikipedia.org", url = pageUrl,
                                    field = inferField(pageUrl, title), source = "metadata-correlation-related", authority = 0.72,
                                    citations = emptyList(), text = "$title. " + cleanSnippetText(row.optString("snippet"), 260) + " Related keyword: $rk.",
                                    expiresAt = System.currentTimeMillis() + 7L * 24 * 3600 * 1000,
                                )
                            }
                        } catch (_: Exception) { }
                    }
                    SourceBatch("metadata-correlation-related", docs)
                }
            }
        }

        try {
            val futures = tasks.map { pool.submit(it) }
            for (future in futures) {
                try {
                    val batch = future.get(4500, TimeUnit.MILLISECONDS)
                    sources[batch.name] = batch.docs.size
                    collected += batch.docs
                    outboundCandidates += batch.outbound
                } catch (_: Exception) { }
            }

            val hopLimit = if (deepCrawl) 16 else 12
            val hopTargets = selectDiverseHopTargets(outboundCandidates, hopLimit)
            if (hopTargets.isNotEmpty()) {
                val hopFutures = hopTargets.map { targetUrl ->
                    pool.submit(Callable {
                        try {
                            val fetched = fetchHttp(targetUrl, 2400, 2400) ?: return@Callable null
                            val (ct, body) = fetched
                            if (!ct.contains("html", ignoreCase = true) && !body.contains("<html", ignoreCase = true)) return@Callable null
                            val host = UrlSanitizer.normalizedHost(targetUrl).ifBlank { "web" }
                            parseHtmlDocument(targetUrl, body, inferField(targetUrl, body.take(400)), "Organic/$host", source = "outbound-crawl", authority = 0.87).doc
                        } catch (_: Exception) {
                            null
                        }
                    })
                }
                for (hf in hopFutures) {
                    try {
                        val doc = hf.get(3200, TimeUnit.MILLISECONDS)
                        if (doc != null) {
                            collected += doc
                            outboundCrawled++
                        }
                    } catch (_: Exception) { }
                }
                sources["outbound-hop"] = outboundCrawled

                if (deepCrawl || outboundCrawled < 4) {
                    val primaryOrigin = hopTargets.firstNotNullOfOrNull { originOf(it) }
                    if (primaryOrigin != null) {
                        try {
                            val robotsTxt = fetchHttp("$primaryOrigin/robots.txt", 1500, 1500)?.second.orEmpty()
                            val smUrls = discoverSitemapUrls(primaryOrigin, robotsTxt, maxUrls = 3, connectTimeoutMs = 1500, readTimeoutMs = 1500)
                            sources["sitemap-xml"] = smUrls.size
                            for (smUrl in smUrls) {
                                val fetched = fetchHttp(smUrl, 1800, 1800) ?: continue
                                if (fetched.first.contains("html", ignoreCase = true) || fetched.second.contains("<html", ignoreCase = true)) {
                                    val h = UrlSanitizer.normalizedHost(smUrl).ifBlank { "web" }
                                    collected += parseHtmlDocument(smUrl, fetched.second, inferField(smUrl, fetched.second.take(300)), "Organic/$h", source = "sitemap-crawl", authority = 0.84).doc
                                }
                            }
                        } catch (_: Exception) { }
                    }
                }
            }
        } finally {
            pool.shutdownNow()
        }

        val seenUrls = mutableSetOf<String>()
        val seenTitles = mutableSetOf<String>()
        var indexed = 0
        for (doc in collected) {
            val canonUrl = UrlSanitizer.canonicalizeUrl(doc.url)
            if (!seenUrls.add(canonUrl)) continue
            val titleKey = UrlSanitizer.normalizeTitleKey(doc.title)
            if (titleKey.length >= 12 && !seenTitles.add(titleKey)) continue
            if (safeIngest(doc.copy(url = canonUrl), core)) {
                indexed++
                linkEdges += doc.citations.size
                if (canonUrl.startsWith("gopher://", ignoreCase = true)) gopherDocs++ else httpsDocs++
            }
        }
        core.recordCrawlStats(indexed, linkEdges)

        // Harvest structured metadata from the external URLs this open-web crawl surfaced (cookie-free, 2.5 s / 256 KB caps).
        try {
            if (indexFile != null) MetadataCorrelationEngine.attachStorage(indexFile.parentFile ?: File("."))
            val harvestUrls = collected.map { it.url }.filter { it.startsWith("http") }
            MetadataCorrelationEngine.harvest(
                query = q,
                urls = harvestUrls,
                core = core,
                indexFile = indexFile,
                privateMode = privateMode,
                maxUrls = if (deepCrawl) 18 else 12,
                overallBudgetMs = 4000L,
                bodies = correlatedSeedBodies.toMap(),
            )
            correlatedSeedBodies.clear()
        } catch (_: Exception) { }

        if (!privateMode && indexFile != null && indexed > 0) {
            try {
                PersistentIndex.save(indexFile, core.snapshotExternalWebDocs())
                core.saveRankingLedger(File(indexFile.parentFile ?: File("."), RankingLedger.DEFAULT_FILENAME))
            } catch (_: Exception) { }
        }

        val report = QueryCrawlReport(
            query = q,
            indexedDocs = indexed,
            gopherDocs = gopherDocs,
            httpsDocs = httpsDocs,
            outboundCrawled = outboundCrawled,
            linkEdges = linkEdges,
            sources = sources,
            elapsedMs = System.currentTimeMillis() - started,
            externalScrapersUsed = false,
        )
        lastQueryCrawl = report
        return report
    }

    // Phase 2: Per-domain polite rate limiter, adaptive recrawl intervals, and background idle spidering
    private val hostLastFetchMs = java.util.concurrent.ConcurrentHashMap<String, Long>()
    val lastCrawledAt = java.util.concurrent.ConcurrentHashMap<String, Long>()
    const val DEFAULT_RECRAWL_INTERVAL_MS = 6L * 60L * 60L * 1000L // 6 hours

    fun enforcePoliteDomainRateLimit(host: String, minGapMs: Long = 200L) {
        val h = host.lowercase().trim()
        if (h.isEmpty()) return
        val now = System.currentTimeMillis()
        val prev = hostLastFetchMs.put(h, now)
        if (prev != null) {
            val elapsed = now - prev
            if (elapsed in 0 until minGapMs) {
                try { Thread.sleep(minOf(minGapMs - elapsed, 300L)) } catch (_: InterruptedException) { }
            }
        }
    }

    fun shouldRecrawl(url: String, nowMs: Long = System.currentTimeMillis(), minIntervalMs: Long = DEFAULT_RECRAWL_INTERVAL_MS): Boolean {
        val canon = UrlSanitizer.canonicalizeUrl(url)
        val prev = lastCrawledAt[canon] ?: return true
        return (nowMs - prev) >= minIntervalMs
    }

    fun markCrawled(url: String, nowMs: Long = System.currentTimeMillis()) {
        lastCrawledAt[UrlSanitizer.canonicalizeUrl(url)] = nowMs
    }

    /**
     * Background idle spider pass: politely recrawls up to [maxPages] stale external URLs already in the index,
     * honoring robots.txt, per-domain rate limits, adaptive recrawl intervals, and Private Mode.
     */
    fun runIdleSpiderPass(
        core: ElysiumCore,
        indexFile: File?,
        maxPages: Int = 3,
        privateMode: Boolean = false,
        minRecrawlIntervalMs: Long = DEFAULT_RECRAWL_INTERVAL_MS,
    ): Int {
        if (privateMode || maxPages <= 0) return 0
        val now = System.currentTimeMillis()
        val candidates = core.snapshotExternalWebDocs()
            .filter { it.url.startsWith("https://") && shouldRecrawl(it.url, now, minRecrawlIntervalMs) }
            .take(maxPages)
        var refreshed = 0
        for (doc in candidates) {
            val host = UrlSanitizer.normalizedHost(doc.url)
            if (host.isBlank() || host in FORBIDDEN_SCRAPER_HOSTS) continue
            markCrawled(doc.url, now)
            try {
                val fetched = fetchHttp(doc.url, 2200, 2200) ?: continue
                if (!fetched.first.contains("html", ignoreCase = true) && !fetched.second.contains("<html", ignoreCase = true)) continue
                val parsed = parseHtmlDocument(doc.url, fetched.second, inferField(doc.url, fetched.second.take(400)), "Organic/$host", source = "idle-spider", authority = doc.authority)
                if (safeIngest(parsed.doc, core)) {
                    refreshed++
                    try {
                        if (indexFile != null) MetadataCorrelationEngine.attachStorage(indexFile.parentFile ?: File("."))
                        MetadataCorrelationEngine.harvest(parsed.doc.title, listOf(doc.url), core, null, privateMode = false, maxUrls = 1, bodies = mapOf(UrlSanitizer.canonicalizeUrl(doc.url) to fetched.second))
                    } catch (_: Exception) { }
                }
            } catch (_: Exception) { }
        }
        if (refreshed > 0 && indexFile != null) {
            try { PersistentIndex.save(indexFile, core.snapshotExternalWebDocs()) } catch (_: Exception) { }
        }
        return refreshed
    }

}
