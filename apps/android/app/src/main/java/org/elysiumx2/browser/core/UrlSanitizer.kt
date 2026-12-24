package org.elysiumx2.browser.core

import org.json.JSONObject
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URI
import java.net.URL
import java.net.URLDecoder
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.Base64
import java.util.zip.GZIPInputStream
import java.util.zip.GZIPOutputStream
import kotlin.math.max
import kotlin.math.min

/**
 * Shared anti-metadata privacy & optional SOCKS5/HTTP proxy relay helper for search & scrape clients.
 * - Normalizes User-Agent and Accept-Language ("en-US,en;q=0.9").
 * - Strips Sec-CH-UA* Client-Hints and Referer headers.
 * - Disables OS/HTTP disk caching (useCaches = false, Cache-Control: no-store).
 */
object PrivacyNetwork {
    const val NORMALIZED_USER_AGENT =
        "Mozilla/5.0 (Linux; Android 14; Mobile) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36"
    const val NORMALIZED_DESKTOP_UA =
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
    const val NORMALIZED_ACCEPT_LANGUAGE = "en-US,en;q=0.9"

    private val STRIPPED_CLIENT_HINTS = setOf(
        "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "sec-ch-ua-platform-version",
        "sec-ch-ua-full-version", "sec-ch-ua-full-version-list", "sec-ch-ua-model",
        "sec-ch-ua-arch", "sec-ch-ua-bitness", "x-requested-with", "referer",
    )

    @Volatile
    private var proxySpec: String = ""

    @Volatile
    private var activeProxy: Proxy = Proxy.NO_PROXY

    fun configureProxy(spec: String?): Boolean {
        val trimmed = spec?.trim().orEmpty()
        if (trimmed.isEmpty()) {
            proxySpec = ""
            activeProxy = Proxy.NO_PROXY
            return true
        }
        val parsed = parseProxy(trimmed) ?: return false
        proxySpec = trimmed
        activeProxy = parsed
        return true
    }

    fun currentProxySpec(): String = proxySpec

    fun currentProxy(): Proxy = activeProxy

    fun parseProxy(spec: String): Proxy? {
        val trimmed = spec.trim()
        if (trimmed.isEmpty()) return Proxy.NO_PROXY
        val lower = trimmed.lowercase()
        val (type, hostPort) = when {
            lower.startsWith("socks5://") -> Proxy.Type.SOCKS to trimmed.substring(9)
            lower.startsWith("socks://") -> Proxy.Type.SOCKS to trimmed.substring(8)
            lower.startsWith("http://") -> Proxy.Type.HTTP to trimmed.substring(7)
            lower.startsWith("https://") -> Proxy.Type.HTTP to trimmed.substring(8)
            else -> Proxy.Type.SOCKS to trimmed
        }
        val clean = hostPort.substringBefore('/')
        val idx = clean.lastIndexOf(':')
        if (idx <= 0 || idx >= clean.length - 1) return null
        val host = clean.substring(0, idx).trim('[', ']')
        val port = clean.substring(idx + 1).toIntOrNull() ?: return null
        if (host.isBlank() || port !in 1..65535) return null
        return Proxy(type, InetSocketAddress.createUnresolved(host, port))
    }

    fun openConnection(url: String): HttpURLConnection {
        val proxy = activeProxy
        val u = URL(url)
        return (if (proxy == Proxy.NO_PROXY) u.openConnection() else u.openConnection(proxy)) as HttpURLConnection
    }

    fun applyPrivacyHeaders(conn: HttpURLConnection, userAgent: String = NORMALIZED_USER_AGENT) {
        conn.useCaches = false
        conn.setRequestProperty("User-Agent", userAgent)
        conn.setRequestProperty("Accept-Language", NORMALIZED_ACCEPT_LANGUAGE)
        conn.setRequestProperty("Cache-Control", "no-store")
        conn.setRequestProperty("Pragma", "no-cache")
        conn.setRequestProperty("Referrer-Policy", "no-referrer")
        conn.setRequestProperty("DNT", "1")
    }

    fun stripClientHintHeaders(headers: Map<String, String>): Map<String, String> {
        val out = LinkedHashMap<String, String>()
        for ((k, v) in headers) {
            val lower = k.lowercase()
            if (lower in STRIPPED_CLIENT_HINTS || lower.startsWith("sec-ch-ua")) continue
            if (lower == "accept-language") continue
            out[k] = v
        }
        out["Accept-Language"] = NORMALIZED_ACCEPT_LANGUAGE
        return out
    }
}

/**
 * Hardened URL sanitizer (#45), redirect unwrapper, canonical URL normalizer (#4), and title deduplication helper (#5).
 * Strictly blocks javascript:, data:, file:, vbscript:, and blob: schemes from untrusted crawled pages.
 */
object UrlSanitizer {
    private val TRACKING_PARAM_EXACT = setOf(
        "fbclid", "gclid", "dclid", "msclkid", "mc_cid", "mc_eid",
        "yclid", "ref_src", "igsh", "igshid", "si", "spm", "_hsenc", "_hsmi",
        "mkt_tok", "vero_id", "oly_anon_id", "oly_enc_id",
        "ved", "ei", "srsltid", "uact", "oq", "gs_lcrp", "sxsrf", "aqs",
        "sourceid", "ie", "rls", "sa", "usg", "opi", "sca_esv",
    )

    private val BLOCKED_SCHEMES = listOf(
        "javascript:", "data:", "file:", "vbscript:", "blob:", "about:", "intent:", "content:",
    )

    fun isSafeWebUrl(url: String): Boolean {
        val trimmed = url.trim()
        if (trimmed.isEmpty() || trimmed.any { it.code < 0x20 || it.code == 0x7F }) return false
        val lower = trimmed.lowercase()
        if (BLOCKED_SCHEMES.any { lower.startsWith(it) }) return false
        if (!(lower.startsWith("https://") || lower.startsWith("http://") || lower.startsWith("gopher://"))) return false
        return try {
            val uri = URI(trimmed)
            val host = uri.host?.trim().orEmpty()
            host.isNotEmpty() && !host.contains(' ')
        } catch (_: Exception) {
            try {
                val u = URL(trimmed)
                u.host.isNotBlank() && !u.host.contains(' ')
            } catch (_: Exception) {
                false
            }
        }
    }

    fun isSafeInternalOrWebHref(url: String): Boolean {
        val trimmed = url.trim()
        if (trimmed.isEmpty() || trimmed.any { it.code < 0x20 || it.code == 0x7F }) return false
        val lower = trimmed.lowercase()
        if (BLOCKED_SCHEMES.any { lower.startsWith(it) }) return false
        if (lower.startsWith("elysium://")) return true
        if (lower.startsWith("dnis://") || lower.startsWith("elysium-irc://")) {
            return org.elysiumx2.browser.dnis.DnisAddress.parse(trimmed) != null
        }
        return isSafeWebUrl(trimmed)
    }

    fun sanitizeHref(url: String): String {
        val trimmed = url.trim()
        return if (isSafeInternalOrWebHref(trimmed)) trimmed else "#"
    }

    /**
     * Unwraps Google (/url?q=...), DuckDuckGo (uddg=...), Yahoo (RU=...), and Bing (r.bing.com / ck/a?u=a1...)
     * click-redirect wrappers, strips click-tracking parameters, and validates against dangerous schemes.
     */
    fun unwrapRedirectUrl(rawUrl: String): String {
        var current = rawUrl.trim().replace("&amp;", "&")
        if (current.startsWith("//")) current = "https:$current"
        if (current.isEmpty()) return ""

        // 1. DuckDuckGo uddg=
        if (current.contains("uddg=")) {
            val extracted = decodeQueryValue(current.substringAfter("uddg=").substringBefore('&'))
            if (extracted.isNotBlank()) current = extracted
        }

        // 2. Google /url?q=... or /url?url=...
        if (current.startsWith("/url?", ignoreCase = true) ||
            (current.contains("google.", ignoreCase = true) && current.contains("/url?", ignoreCase = true))
        ) {
            val query = current.substringAfter('?', "")
            val qVal = queryParam(query, "q") ?: queryParam(query, "url")
            if (!qVal.isNullOrBlank()) current = qVal
        }

        // 3. Yahoo r.search.yahoo.com/.../RU=.../RK=...
        if (current.contains("yahoo.com", ignoreCase = true) && current.contains("/RU=")) {
            val ruRaw = current.substringAfter("/RU=").substringBefore("/RK=").substringBefore("/")
            val decoded = decodeQueryValue(ruRaw)
            if (decoded.isNotBlank()) current = decoded
        }

        // 4. Bing r.bing.com or bing.com/ck/a?...&u=a1<base64url>
        if (current.contains("bing.com", ignoreCase = true) && (current.contains("/ck/a?") || current.contains("r.bing.com"))) {
            val query = current.substringAfter('?', "")
            val uVal = queryParam(query, "u") ?: queryParam(query, "r")
            if (!uVal.isNullOrBlank()) {
                current = if (uVal.startsWith("a1") && uVal.length > 4) {
                    decodeBingBase64(uVal.substring(2)) ?: current
                } else if (uVal.startsWith("http://") || uVal.startsWith("https://")) {
                    uVal
                } else {
                    current
                }
            }
        }

        if (current.startsWith("//")) current = "https:$current"
        if (!isSafeWebUrl(current)) return ""
        return canonicalizeUrl(current)
    }

    private fun decodeBingBase64(encoded: String): String? {
        return try {
            val padded = when (encoded.length % 4) {
                2 -> "$encoded=="
                3 -> "$encoded="
                else -> encoded
            }
            val decoded = String(Base64.getUrlDecoder().decode(padded), Charsets.UTF_8)
            if (decoded.startsWith("http://") || decoded.startsWith("https://")) decoded else null
        } catch (_: Exception) {
            null
        }
    }

    private fun queryParam(query: String, key: String): String? {
        for (pair in query.split('&')) {
            val idx = pair.indexOf('=')
            if (idx <= 0) continue
            if (pair.substring(0, idx).equals(key, ignoreCase = true)) {
                return decodeQueryValue(pair.substring(idx + 1))
            }
        }
        return null
    }

    private fun decodeQueryValue(raw: String): String {
        return try {
            URLDecoder.decode(raw, "UTF-8")
        } catch (_: Exception) {
            raw
        }
    }

    fun canonicalizeUrl(rawUrl: String): String {
        val trimmed = rawUrl.trim().substringBefore('#')
        if (!isSafeWebUrl(trimmed)) return trimmed
        if (trimmed.startsWith("gopher://", ignoreCase = true)) {
            return trimmed.trimEnd('/')
        }
        return try {
            val uri = URI(trimmed)
            val scheme = (uri.scheme ?: "https").lowercase()
            val host = (uri.host ?: return trimmed).lowercase()
            val port = uri.port
            val portPart = when {
                port <= 0 -> ""
                scheme == "http" && port == 80 -> ""
                scheme == "https" && port == 443 -> ""
                else -> ":$port"
            }
            var path = uri.rawPath.orEmpty()
            if (path.length > 1 && path.endsWith("/")) {
                path = path.trimEnd('/')
            }
            val rawQuery = uri.rawQuery
            val cleanQuery = if (rawQuery.isNullOrBlank()) {
                null
            } else {
                val kept = rawQuery.split('&').filter { pair ->
                    if (pair.isBlank()) return@filter false
                    val key = pair.substringBefore('=').lowercase()
                    !key.startsWith("utm_") && key !in TRACKING_PARAM_EXACT
                }
                if (kept.isEmpty()) null else kept.joinToString("&")
            }
            buildString {
                append(scheme).append("://").append(host).append(portPart)
                append(path)
                if (!cleanQuery.isNullOrBlank()) {
                    append('?').append(cleanQuery)
                }
            }
        } catch (_: Exception) {
            trimmed
        }
    }

    fun normalizedHost(url: String): String {
        return try {
            val host = URI(url.trim()).host?.lowercase().orEmpty()
            if (host.startsWith("www.")) host.removePrefix("www.") else host
        } catch (_: Exception) {
            try {
                val host = URL(url.trim()).host.lowercase()
                if (host.startsWith("www.")) host.removePrefix("www.") else host
            } catch (_: Exception) {
                ""
            }
        }
    }

    fun normalizeTitleKey(title: String): String {
        return title.lowercase()
            .replace(Regex("[^a-z0-9]+"), " ")
            .trim()
    }
}

/**
 * Atomic crash-safe file writer (#16): writes to .tmp, fsyncs, and atomically renames.
 */
object AtomicFileIo {
    fun writeBytesAtomic(target: File, bytes: ByteArray) {
        target.parentFile?.mkdirs()
        val tmp = File(target.parentFile, target.name + ".tmp")
        FileOutputStream(tmp).use { fos ->
            fos.write(bytes)
            fos.flush()
            try {
                fos.fd.sync()
            } catch (_: Exception) { /* virtual/tmpfs may not support fsync */ }
        }
        try {
            Files.move(tmp.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
        } catch (_: Exception) {
            try {
                Files.move(tmp.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING)
            } catch (_: Exception) {
                if (!tmp.renameTo(target)) {
                    target.writeBytes(bytes)
                    tmp.delete()
                }
            }
        }
    }

    fun writeGzipJsonAtomic(target: File, json: String) {
        target.parentFile?.mkdirs()
        val tmp = File(target.parentFile, target.name + ".tmp")
        FileOutputStream(tmp).use { fos ->
            GZIPOutputStream(fos).use { gz ->
                gz.write(json.toByteArray(Charsets.UTF_8))
                gz.finish()
            }
            fos.flush()
            try {
                fos.fd.sync()
            } catch (_: Exception) { }
        }
        try {
            Files.move(tmp.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
        } catch (_: Exception) {
            try {
                Files.move(tmp.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING)
            } catch (_: Exception) {
                if (!tmp.renameTo(target)) {
                    tmp.copyTo(target, overwrite = true)
                    tmp.delete()
                }
            }
        }
    }

    fun readGzipText(file: File): String {
        return FileInputStream(file).use { fis ->
            GZIPInputStream(fis).bufferedReader(Charsets.UTF_8).use { it.readText() }
        }
    }
}

/**
 * Persistent compressed learned Capstone 56 and Capstone 57 weight ledger (#14).
 * Stores per-host learned authority, query-quality boosts, and click-feedback signals in ranking-ledger.json.gz.
 */
class RankingLedger {
    private val lock = Any()
    private val hostWeights = LinkedHashMap<String, Double>()
    private val hostHits = LinkedHashMap<String, Int>()
    private val queryHostBoosts = LinkedHashMap<String, Double>(128, 0.75f, true)

    fun recordRankingOutcome(query: String, rankedUrlScores: List<Pair<String, Double>>) = synchronized(lock) {
        val qKey = UrlSanitizer.normalizeTitleKey(query).take(64)
        for ((idx, pair) in rankedUrlScores.take(10).withIndex()) {
            val host = UrlSanitizer.normalizedHost(pair.first)
            if (host.isBlank()) continue
            val hits = (hostHits[host] ?: 0) + 1
            hostHits[host] = hits
            val rankDecay = 1.0 / (1.0 + idx * 0.45)
            val delta = 0.006 * rankDecay * pair.second.coerceIn(0.0, 1.5)
            val cur = hostWeights[host] ?: 0.0
            hostWeights[host] = (cur + delta).coerceIn(-0.10, 0.14)
            if (qKey.isNotEmpty() && idx < 5) {
                val k = "$qKey|$host"
                val qCur = queryHostBoosts[k] ?: 0.0
                queryHostBoosts[k] = (qCur + 0.008 * rankDecay).coerceIn(0.0, 0.08)
            }
        }
        trimCaps()
    }

    fun recordClickFeedback(query: String, url: String, privateMode: Boolean = false) {
        if (privateMode) return
        synchronized(lock) {
            val host = UrlSanitizer.normalizedHost(url)
            if (host.isBlank()) return
            val cur = hostWeights[host] ?: 0.0
            hostWeights[host] = (cur + 0.025).coerceIn(-0.12, 0.16)
            hostHits[host] = (hostHits[host] ?: 0) + 1
            val qKey = UrlSanitizer.normalizeTitleKey(query).take(64)
            if (qKey.isNotEmpty()) {
                val k = "$qKey|$host"
                val qCur = queryHostBoosts[k] ?: 0.0
                queryHostBoosts[k] = (qCur + 0.03).coerceIn(0.0, 0.10)
            }
            trimCaps()
        }
    }

    fun recordFeedback(url: String, useful: Boolean) = synchronized(lock) {
        val host = UrlSanitizer.normalizedHost(url)
        if (host.isBlank()) return@synchronized
        val delta = if (useful) 0.035 else -0.04
        val cur = hostWeights[host] ?: 0.0
        hostWeights[host] = (cur + delta).coerceIn(-0.12, 0.16)
        hostHits[host] = (hostHits[host] ?: 0) + 1
        trimCaps()
    }

    fun boostFor(query: String, url: String): Double = synchronized(lock) {
        val host = UrlSanitizer.normalizedHost(url)
        if (host.isBlank()) return@synchronized 0.0
        val hBoost = hostWeights[host] ?: 0.0
        val qKey = UrlSanitizer.normalizeTitleKey(query).take(64)
        val qBoost = if (qKey.isNotEmpty()) queryHostBoosts["$qKey|$host"] ?: 0.0 else 0.0
        (hBoost + qBoost).coerceIn(-0.08, 0.14)
    }

    fun hostCount(): Int = synchronized(lock) { hostWeights.size }

    fun save(file: File) {
        val json = synchronized(lock) {
            val hw = JSONObject()
            for ((k, v) in hostWeights) hw.put(k, v)
            val hh = JSONObject()
            for ((k, v) in hostHits) hh.put(k, v)
            val qh = JSONObject()
            for ((k, v) in queryHostBoosts) qh.put(k, v)
            JSONObject()
                .put("version", 1)
                .put("updatedAt", System.currentTimeMillis())
                .put("hostWeights", hw)
                .put("hostHits", hh)
                .put("queryHostBoosts", qh)
                .toString()
        }
        AtomicFileIo.writeGzipJsonAtomic(file, json)
    }

    fun load(file: File): Boolean {
        if (!file.exists() || !file.isFile) return false
        return try {
            val root = JSONObject(AtomicFileIo.readGzipText(file))
            synchronized(lock) {
                root.optJSONObject("hostWeights")?.let { obj ->
                    val it = obj.keys()
                    while (it.hasNext()) {
                        val k = it.next()
                        hostWeights[k] = obj.optDouble(k, 0.0).coerceIn(-0.12, 0.16)
                    }
                }
                root.optJSONObject("hostHits")?.let { obj ->
                    val it = obj.keys()
                    while (it.hasNext()) {
                        val k = it.next()
                        hostHits[k] = max(0, obj.optInt(k, 0))
                    }
                }
                root.optJSONObject("queryHostBoosts")?.let { obj ->
                    val it = obj.keys()
                    while (it.hasNext()) {
                        val k = it.next()
                        queryHostBoosts[k] = min(0.10, max(0.0, obj.optDouble(k, 0.0)))
                    }
                }
                trimCaps()
            }
            true
        } catch (_: Exception) {
            false
        }
    }

    private fun trimCaps() {
        while (hostWeights.size > 1500) {
            val first = hostWeights.keys.firstOrNull() ?: break
            hostWeights.remove(first)
            hostHits.remove(first)
        }
        while (queryHostBoosts.size > 1000) {
            val first = queryHostBoosts.keys.firstOrNull() ?: break
            queryHostBoosts.remove(first)
        }
    }

    companion object {
        const val DEFAULT_FILENAME = "ranking-ledger.json.gz"
    }
}
