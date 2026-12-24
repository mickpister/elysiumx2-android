package org.elysiumx2.browser

import okhttp3.Dns
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.elysiumx2.browser.pqc.PqcCrypto
import org.elysiumx2.browser.pqc.PqcRuntime
import org.elysiumx2.browser.pqc.WrapRuntime
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.IOException
import java.net.InetAddress
import java.net.URI
import java.net.UnknownHostException
import java.security.cert.X509Certificate
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

class ElysiumDns(private val engine: DnsEngine) : Dns {
    val resolvedHosts = mutableListOf<String>()
    var resolverReplies = 0

    override fun lookup(hostname: String): List<InetAddress> {
        resolvedHosts += hostname
        val result = engine.lookup(hostname, "race")
        resolverReplies = result.results.size
        if (result.sinkholed) return listOf(InetAddress.getByName("0.0.0.0"))
        val chosen = result.chosen ?: throw UnknownHostException(hostname)
        return listOf(InetAddress.getByName(chosen))
    }
}

data class InterceptedResponse(
    val status: Int,
    val reason: String,
    val mime: String,
    val encoding: String,
    val headers: Map<String, String>,
    val body: ByteArray,
    val finalUrl: String = "",
)

object RedirectPolicy {
    const val MAX_REDIRECTS = 10
    private val REDIRECT_CODES = setOf(301, 302, 303, 307, 308)

    fun isRedirectStatus(status: Int): Boolean = status in REDIRECT_CODES

    fun isLoopbackOrLanHost(host: String?): Boolean {
        val h = host?.trim()?.lowercase()?.removePrefix("[")?.removeSuffix("]") ?: return false
        if (h == "localhost" || h == "::1" || h.endsWith(".local")) return true
        if (h.startsWith("127.")) return true
        if (h.startsWith("10.") || h.startsWith("192.168.") || h.startsWith("169.254.")) return true
        if (h.startsWith("172.")) {
            val second = h.split('.').getOrNull(1)?.toIntOrNull()
            if (second != null && second in 16..31) return true
        }
        if (h.startsWith("fc") || h.startsWith("fd") || h.startsWith("fe80:")) return true
        return false
    }

    fun resolveLocation(currentUrl: String, location: String): String? {
        val trimmed = location.trim()
        if (trimmed.isEmpty()) return null
        val resolved = try {
            URI(currentUrl).resolve(trimmed).toString()
        } catch (_: Exception) {
            return null
        }
        val currentScheme = try { URI(currentUrl).scheme?.lowercase() } catch (_: Exception) { null }
        val resolvedUri = try { URI(resolved) } catch (_: Exception) { return null }
        val scheme = resolvedUri.scheme?.lowercase()
        if (scheme != "http" && scheme != "https") return null
        // F27: Reject https -> http redirect downgrades on public hosts (allow loopback/LAN only)
        if (currentScheme == "https" && scheme == "http" && !isLoopbackOrLanHost(resolvedUri.host)) {
            return null
        }
        return resolved
    }

    fun isCrossHost(fromUrl: String, toUrl: String): Boolean {
        val fromHost = HeaderSanitizer.hostOf(fromUrl)
        val toHost = HeaderSanitizer.hostOf(toUrl)
        return fromHost == null || toHost == null || fromHost != toHost
    }

    fun sanitizeRedirectHeaders(
        headers: Map<String, String>,
        fromUrl: String,
        toUrl: String,
    ): MutableMap<String, String> {
        val crossHost = isCrossHost(fromUrl, toUrl)
        val out = linkedMapOf<String, String>()
        for ((key, value) in headers) {
            val lower = key.lowercase()
            if (crossHost && (lower == "cookie" || lower == "authorization" || lower == "proxy-authorization" || lower == "referer")) {
                continue
            }
            out[key] = value
        }
        return out
    }

    fun nextMethodAndBody(status: Int, currentMethod: String, currentBody: ByteArray?): Pair<String, ByteArray?> {
        val verb = currentMethod.uppercase()
        return when (status) {
            303 -> if (verb == "HEAD") "HEAD" to null else "GET" to null
            301, 302 -> if (verb == "POST") "GET" to null else verb to currentBody
            else -> verb to currentBody
        }
    }
}

object HeaderSanitizer {
    fun sanitize(headers: Map<String, String>, requestUrl: String, pageUrl: String?): Map<String, String> {
        val requestHost = hostOf(requestUrl)
        val pageHost = pageUrl?.let { hostOf(it) }
        val out = linkedMapOf<String, String>()
        for ((key, value) in headers) {
            val lower = key.lowercase()
            if (lower == "x-client-data" || lower == "x-client-data-proto") continue
            if (lower == "referer" && pageHost != null && requestHost != null && pageHost != requestHost) continue
            if (lower == "referer" && pageHost == null) {
                val refererHost = hostOf(value)
                if (refererHost != null && requestHost != null && refererHost != requestHost) continue
            }
            out[key] = value
        }
        return out
    }

    fun hostOf(url: String): String? = try {
        URI(url).host?.lowercase()
    } catch (_: Exception) {
        null
    }
}

class InterceptClient(engine: DnsEngine) {
    val dns = ElysiumDns(engine)
    private val wrapCheckedAt = ConcurrentHashMap<String, Long>()
    private val client = OkHttpClient.Builder()
        .dns(dns)
        .followRedirects(false)
        .followSslRedirects(false)
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(20, TimeUnit.SECONDS)
        .build()

    companion object {
        private const val WRAP_TTL_MS = 5 * 60 * 1000L
    }

    fun fetch(url: String, method: String, headers: Map<String, String>, pageUrl: String?, body: ByteArray? = null, isForMainFrame: Boolean = true): InterceptedResponse {
        var currentUrl = url
        var currentMethod = method.uppercase()
        var currentBody = body
        var currentHeaders = HeaderSanitizer.sanitize(headers, currentUrl, pageUrl).toMutableMap()

        for (hop in 0..RedirectPolicy.MAX_REDIRECTS) {
            val host = HeaderSanitizer.hostOf(currentUrl)
            val isWrapped = CookieProtection.isPqcWrappedOrigin(host)
            if (isWrapped) {
                val existing = host?.let { PqcRuntime.sessions[it] }
                if (existing != null && existing.state == "ACTIVE" && existing.pkTls != null && existing.sid != null) {
                    val recalled = existing.cookies
                        .filter { CookieProtection.shouldSendCookie(it, currentUrl, pageUrl, isForMainFrame) }
                        .mapNotNull { cookie ->
                            existing.openCookie(cookie.origin, cookie.name, existing.pkTls!!, existing.sid!!)?.let { "${cookie.name}=$it" }
                        }
                    if (recalled.isNotEmpty()) currentHeaders["Cookie"] = recalled.joinToString("; ")
                }
            } else {
                // Ordinary (non-wrapped) sites: WebView does not pass CookieManager cookies into
                // shouldInterceptRequest, so read CookieManager.getCookie(currentUrl) here on every hop
                // (including after redirects), and never attach cookies to third-party embedded requests.
                if (CookieProtection.shouldAttachOrdinaryCookies(currentUrl, pageUrl, isForMainFrame)) {
                    val ordinary = CookieProtection.getOrdinaryCookies(currentUrl)
                    if (!ordinary.isNullOrBlank()) {
                        currentHeaders.keys.removeAll { it.equals("Cookie", true) }
                        currentHeaders["Cookie"] = ordinary
                    } else if (hop > 0) {
                        currentHeaders.keys.removeAll { it.equals("Cookie", true) }
                    }
                } else {
                    currentHeaders.keys.removeAll { it.equals("Cookie", true) }
                }
            }

            if (host != null && currentUrl.startsWith("https://") && (WrapRuntime.modes[host] == "TWO_PARTY_PQC" || WrapRuntime.modes[host] == "IPFS_EXPIRED")) {
                val wrap = WrapRuntime.sessions[host]
                if (wrap != null) {
                    val path = try { URI(currentUrl).let { (it.rawPath ?: "/") + (it.rawQuery?.let { q -> "?$q" } ?: "") } } catch (_: Exception) { "/" }
                    val tunneled = WrapRuntime.tunnel(client, wrap, currentMethod, path, currentHeaders, currentBody?.let { String(it) } ?: "")
                    if (tunneled != null) {
                        val tr = tunneledResponse(tunneled, host, currentUrl)
                        val loc = tr.headers.entries.firstOrNull { it.key.equals("Location", true) }?.value
                        if (RedirectPolicy.isRedirectStatus(tr.status) && !loc.isNullOrBlank()) {
                            val nextUrl = RedirectPolicy.resolveLocation(currentUrl, loc) ?: return tr
                            currentHeaders = RedirectPolicy.sanitizeRedirectHeaders(currentHeaders, currentUrl, nextUrl)
                            val (nm, nb) = RedirectPolicy.nextMethodAndBody(tr.status, currentMethod, currentBody)
                            currentMethod = nm
                            currentBody = nb
                            currentUrl = nextUrl
                            continue
                        }
                        return tr
                    }
                }
            }

            val requestBody = if (currentMethod == "GET" || currentMethod == "HEAD") null else (currentBody ?: ByteArray(0)).toRequestBody(null)
            val builder = Request.Builder().url(currentUrl).method(currentMethod, requestBody)
            for ((key, value) in currentHeaders) {
                if (key.equals("Host", true) || key.equals("Accept-Encoding", true)) continue
                builder.header(key, value)
            }

            // The response is consumed inside the inline use {} lambda, so a redirect cannot
            // 'continue' the outer hop loop from inside it (experimental in Kotlin 1.9).
            // The lambda reports whether this hop redirected; the loop continues outside it.
            var redirected = false
            val hopResult: InterceptedResponse? = client.newCall(builder.build()).execute().use { response ->
                val location = response.header("Location")
                val isRedirect = RedirectPolicy.isRedirectStatus(response.code) && !location.isNullOrBlank()
                val handshake = response.handshake
                val leaf = handshake?.peerCertificates?.firstOrNull() as? X509Certificate
                if (host != null && leaf != null) {
                    val pkTls = leaf.publicKey.encoded
                    val tlsVersion = handshake.tlsVersion.javaName
                    val ssTls = PqcCrypto.sha3(PqcCrypto.concat(pkTls, tlsVersion.toByteArray(), host.toByteArray()))
                    val mode = WrapRuntime.modes[host]
                    val allowRotation = mode == null || mode == "UNIDIRECTIONAL"
                    val session = PqcRuntime.bindOrigin(host, tlsVersion, pkTls, ssTls, allowRotation)
                    if (session.state == "ACTIVE") {
                        if (CookieProtection.isPqcWrappedOrigin(host)) {
                            for (setCookie in response.headers("Set-Cookie")) {
                                val parsed = CookieProtection.parseSetCookie(setCookie, currentUrl)
                                if (parsed != null) session.sealCookie("https://$host", parsed.name, parsed.value, parsed.attributes)
                            }
                        }
                        if (!isRedirect) {
                            val now = System.currentTimeMillis()
                            val lastChecked = wrapCheckedAt[host] ?: 0L
                            val needsWrapCheck = mode == null || (now - lastChecked) > WRAP_TTL_MS
                            if (needsWrapCheck) {
                                wrapCheckedAt[host] = now
                                val origin = try {
                                    val uri = URI(currentUrl)
                                    "${uri.scheme}://${uri.host}${if (uri.port > 0) ":${uri.port}" else ""}"
                                } catch (_: Exception) {
                                    "https://$host"
                                }
                                val port = try { URI(currentUrl).port.let { if (it > 0) it else 443 } } catch (_: Exception) { 443 }
                                val remote = try { dns.lookup(host).firstOrNull()?.hostAddress ?: host } catch (_: Exception) { host }
                                val wrap = WrapRuntime.ensure(client, origin, host, pkTls, PqcRuntime.keyring, port, remote, tlsVersion)
                                if (wrap != null) {
                                    val path = try { URI(currentUrl).let { (it.rawPath ?: "/") + (it.rawQuery?.let { q -> "?$q" } ?: "") } } catch (_: Exception) { "/" }
                                    val tunneled = WrapRuntime.tunnel(client, wrap, currentMethod, path, currentHeaders, currentBody?.let { String(it) } ?: "")
                                    if (tunneled != null) return tunneledResponse(tunneled, host, currentUrl)
                                } else if (WrapRuntime.modes[host] == "FAIL_CLOSED") {
                                    session.failClosed("wrapper discovery rejected")
                                } else if (session.state == "ACTIVE") {
                                    WrapRuntime.modes[host] = WrapRuntime.modes[host] ?: "UNIDIRECTIONAL"
                                }
                            }
                        }
                    } else {
                        WrapRuntime.modes[host] = "FAIL_CLOSED"
                    }
                }

                if (host != null && !CookieProtection.isPqcWrappedOrigin(host)) {
                    // T10: keep ordinary sites' Set-Cookie (HTTP, HTTPS, and redirects) in Android's normal store.
                    CookieProtection.storeOrdinaryCookies(currentUrl, response.headers("Set-Cookie"))
                }
                if (isRedirect) {
                    if (hop >= RedirectPolicy.MAX_REDIRECTS) {
                        throw IOException("Too many redirects (>${RedirectPolicy.MAX_REDIRECTS}) for $currentUrl")
                    }
                    val nextUrl = RedirectPolicy.resolveLocation(currentUrl, location!!)
                        ?: throw IOException("Unsupported redirect target: $location")
                    currentHeaders = RedirectPolicy.sanitizeRedirectHeaders(currentHeaders, currentUrl, nextUrl)
                    val (nm, nb) = RedirectPolicy.nextMethodAndBody(response.code, currentMethod, currentBody)
                    currentMethod = nm
                    currentBody = nb
                    currentUrl = nextUrl
                    redirected = true
                    null
                } else {

                val mimeHeader = response.header("Content-Type") ?: "application/octet-stream"
                val mime = mimeHeader.substringBefore(";").trim().ifBlank { "application/octet-stream" }
                val encoding = mimeHeader.substringAfter("charset=", "utf-8").substringBefore(";").trim().ifBlank { "utf-8" }
                val outHeaders = linkedMapOf<String, String>()
                for (name in response.headers.names()) {
                    if (name.equals("Set-Cookie", true) && !CookieProtection.isPqcWrappedOrigin(host)) {
                        continue
                    }
                    if (name.equals("Content-Encoding", true) || name.equals("Content-Length", true) || name.equals("Set-Cookie", true) || name.equals("Transfer-Encoding", true) || name.equals("Connection", true) || name.equals("Keep-Alive", true) || name.equals("Location", true)) continue
                    outHeaders[name] = response.headers(name).joinToString(", ")
                }
                val responseBytes = response.body?.bytes() ?: ByteArray(0)
                return InterceptedResponse(
                    status = response.code,
                    reason = response.message.ifBlank { "OK" },
                    mime = mime,
                    encoding = encoding,
                    headers = outHeaders,
                    body = responseBytes,
                    finalUrl = currentUrl,
                )
                }
            }
            if (!redirected && hopResult != null) return hopResult
        }
        throw IOException("Too many redirects for $url")
    }

    private fun tunneledResponse(tunneled: JSONObject, host: String, finalUrl: String): InterceptedResponse {
        val headersObj = tunneled.optJSONObject("headers") ?: JSONObject()
        val outHeaders = linkedMapOf<String, String>()
        val keys = headersObj.keys()
        var contentType = "text/html"
        while (keys.hasNext()) {
            val k = keys.next()
            val v = headersObj.optString(k)
            if (k.equals("set-cookie", true)) {
                val parsed = CookieProtection.parseSetCookie(v, finalUrl)
                if (parsed != null) PqcRuntime.sessions[host]?.sealCookie("https://$host", parsed.name, parsed.value, parsed.attributes)
                continue
            }
            if (k.equals("content-type", true)) contentType = v
            if (k.equals("content-encoding", true) || k.equals("content-length", true)) continue
            outHeaders[k] = v
        }
        val mime = contentType.substringBefore(";").trim().ifBlank { "text/html" }
        val encoding = contentType.substringAfter("charset=", "utf-8").substringBefore(";").trim().ifBlank { "utf-8" }
        val bodyBytes = android.util.Base64.decode(tunneled.optString("body"), android.util.Base64.DEFAULT)
        return InterceptedResponse(
            status = tunneled.optInt("status", 200),
            reason = "OK",
            mime = mime,
            encoding = encoding,
            headers = outHeaders,
            body = bodyBytes,
            finalUrl = finalUrl,
        )
    }

    fun bodyStream(bytes: ByteArray) = ByteArrayInputStream(bytes)
}
