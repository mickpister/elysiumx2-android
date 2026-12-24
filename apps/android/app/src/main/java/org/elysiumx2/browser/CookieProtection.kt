package org.elysiumx2.browser

import android.webkit.CookieManager
import android.webkit.WebSettings
import org.elysiumx2.browser.pqc.CookieAttributes
import org.elysiumx2.browser.pqc.PqcRuntime
import org.elysiumx2.browser.pqc.WrapRuntime
import org.elysiumx2.browser.pqc.SealedCookie
import org.elysiumx2.browser.vault.VaultDerive
import org.json.JSONObject
import java.net.URI

data class ParsedSetCookie(
    val name: String,
    val value: String,
    val attributes: CookieAttributes,
)

/** F26–F28 explicit WebView hardening policy & vault autofill origin gate. */
object WebViewSecurityPolicy {
    const val ALLOW_FILE_ACCESS = false
    const val ALLOW_CONTENT_ACCESS = false
    const val ALLOW_FILE_ACCESS_FROM_FILE_URLS = false
    const val ALLOW_UNIVERSAL_ACCESS_FROM_FILE_URLS = false
    const val MIXED_CONTENT_MODE = WebSettings.MIXED_CONTENT_NEVER_ALLOW

    fun webContentsDebuggingEnabled(isDebugBuild: Boolean): Boolean = isDebugBuild

    @Suppress("DEPRECATION")
    fun applyTo(settings: WebSettings) {
        settings.javaScriptEnabled = true
        settings.domStorageEnabled = true
        settings.allowFileAccess = ALLOW_FILE_ACCESS
        settings.allowContentAccess = ALLOW_CONTENT_ACCESS
        settings.allowFileAccessFromFileURLs = ALLOW_FILE_ACCESS_FROM_FILE_URLS
        settings.allowUniversalAccessFromFileURLs = ALLOW_UNIVERSAL_ACCESS_FROM_FILE_URLS
        settings.mixedContentMode = MIXED_CONTENT_MODE
    }

    /** F28: Refuse vault autofill unless exact normalized HTTPS origin matches current top-level pageUrl. */
    fun canAutofillVault(vaultUrl: String?, pageUrl: String?): Boolean {
        if (vaultUrl.isNullOrBlank() || pageUrl.isNullOrBlank()) return false
        return try {
            val normalizedVault = VaultDerive.normalizeOrigin(vaultUrl)
            val normalizedPage = VaultDerive.normalizeOrigin(pageUrl)
            normalizedPage.startsWith("https://") && normalizedVault == normalizedPage
        } catch (_: Exception) {
            false
        }
    }
}

object CookieProtection {
    /**
     * T10: true only for origins served through the two-party PQC tunnel. Ordinary (non-wrapped) sites keep
     * their cookies in Android's normal CookieManager so native POST form submissions, which WebView sends
     * directly without shouldInterceptRequest, still carry logins, carts and form sessions.
     */
    fun isPqcWrappedOrigin(host: String?): Boolean {
        if (host.isNullOrBlank()) return false
        val mode = WrapRuntime.modes[host.lowercase()]
        return mode == "TWO_PARTY_PQC" || mode == "IPFS_EXPIRED"
    }

    /** T10: status line shown in the lock dialog for PQC-wrapped sites about native POST form submissions. */
    const val WRAPPED_POST_NOTICE =
        "POST form submissions on this PQC-wrapped site are sent by the Android WebView directly and bypass the PQC tunnel; sealed cookies are not attached to them."

    @Volatile var lastPostBypassHost: String? = null

    fun postBypassNotice(host: String?): String? {
        if (!isPqcWrappedOrigin(host)) return null
        val seen = lastPostBypassHost != null && lastPostBypassHost.equals(host, ignoreCase = true)
        return WRAPPED_POST_NOTICE + if (seen) " A POST submission from this site was observed." else ""
    }

    /** Test hook for reading ordinary cookies without Android's CookieManager runtime. */
    @Volatile var ordinaryCookieSupplier: ((String) -> String?)? = null

    /** Test hook for storing ordinary Set-Cookie headers without Android's CookieManager runtime. */
    @Volatile var ordinaryCookieWriter: ((String, List<String>) -> Unit)? = null

    /** Reads an ordinary (non-wrapped) site's cookies from Android's normal CookieManager. */
    fun getOrdinaryCookies(url: String): String? {
        ordinaryCookieSupplier?.let { return it(url)?.takeIf { c -> c.isNotBlank() } }
        val manager = try { CookieManager.getInstance() } catch (_: Exception) { return null }
        return runCatching { manager.getCookie(url) }.getOrNull()?.takeIf { it.isNotBlank() }
    }

    /**
     * Ordinary-site first-party check: attach CookieManager cookies on top-level main-frame
     * navigations and same-site subresources, never on third-party embedded requests.
     */
    fun shouldAttachOrdinaryCookies(requestUrl: String, pageUrl: String?, isForMainFrame: Boolean): Boolean {
        if (isForMainFrame) return true
        if (pageUrl.isNullOrBlank()) return false
        return isSameSite(requestUrl, pageUrl)
    }

    /** T10: writes an ordinary site's Set-Cookie headers into Android's normal cookie store. */
    fun storeOrdinaryCookies(url: String, setCookies: List<String>) {
        if (setCookies.isEmpty()) return
        ordinaryCookieWriter?.let { it(url, setCookies); return }
        val manager = try { CookieManager.getInstance() } catch (_: Exception) { return }
        for (header in setCookies) {
            if (header.isNotBlank()) runCatching { manager.setCookie(url, header) }
        }
        runCatching { manager.flush() }
    }

    fun sealAndClear(url: String) {
        val host = HeaderSanitizer.hostOf(url) ?: return
        // T10: never seal or clear cookies of ordinary, non-wrapped origins.
        if (!isPqcWrappedOrigin(host)) return
        val session = PqcRuntime.sessions[host] ?: return
        if (session.state != "ACTIVE") return
        val manager = try { CookieManager.getInstance() } catch (_: Exception) { return }
        val raw = manager.getCookie(url) ?: return
        val origin = originOf(url, host)
        val isHttps = url.trim().lowercase().startsWith("https://")
        for (part in raw.split(";")) {
            val pair = part.trim().split("=", limit = 2)
            if (pair.size == 2 && pair[0].isNotBlank()) {
                session.sealCookie(
                    origin,
                    pair[0].trim(),
                    pair[1].trim(),
                    CookieAttributes(sameSite = "Lax", secure = isHttps, path = "/", domain = null, httpOnly = false),
                )
            }
        }
        // T10: expire only this wrapped origin's cookies instead of wiping every site's cookie store.
        for (part in raw.split(";")) {
            val name = part.trim().split("=", limit = 2).firstOrNull()?.trim().orEmpty()
            if (name.isNotEmpty()) {
                manager.setCookie(origin, "$name=; Max-Age=0; Path=/")
                manager.setCookie(url, "$name=; Max-Age=0; Path=/")
            }
        }
        manager.flush()
    }

    /** F27: Parse a Set-Cookie response header including SameSite, Secure, Path, Domain, and HttpOnly. */
    fun parseSetCookie(header: String?, requestUrl: String): ParsedSetCookie? {
        if (header.isNullOrBlank()) return null
        val parts = header.split(";")
        val pair = parts.firstOrNull()?.trim()?.split("=", limit = 2) ?: return null
        if (pair.size != 2 || pair[0].isBlank()) return null
        val name = pair[0].trim()
        val value = pair[1].trim()

        var sameSite = "Lax"
        var secure = false
        var httpOnly = false
        var path: String? = null
        var domain: String? = null

        for (rawAttr in parts.drop(1)) {
            val attr = rawAttr.trim()
            if (attr.isEmpty()) continue
            val eq = attr.indexOf('=')
            val attrName = (if (eq >= 0) attr.substring(0, eq) else attr).trim().lowercase()
            val attrVal = if (eq >= 0) attr.substring(eq + 1).trim() else ""
            when (attrName) {
                "secure" -> secure = true
                "httponly" -> httpOnly = true
                "samesite" -> {
                    sameSite = when (attrVal.lowercase()) {
                        "strict" -> "Strict"
                        "none" -> "None"
                        "lax" -> "Lax"
                        else -> "Lax"
                    }
                }
                "path" -> if (attrVal.startsWith("/")) path = attrVal
                "domain" -> {
                    val cleaned = attrVal.trimStart('.').lowercase()
                    if (cleaned.isNotEmpty()) domain = cleaned
                }
            }
        }

        val reqHost = HeaderSanitizer.hostOf(requestUrl)
        if (domain != null && reqHost != null) {
            val validDomain = reqHost == domain || reqHost.endsWith(".$domain")
            if (!validDomain) return null
        }

        val resolvedPath = path ?: defaultCookiePath(requestUrl)
        return ParsedSetCookie(
            name = name,
            value = value,
            attributes = CookieAttributes(
                sameSite = sameSite,
                secure = secure,
                path = resolvedPath,
                domain = domain,
                httpOnly = httpOnly,
            ),
        )
    }

    private fun defaultCookiePath(url: String): String {
        val rawPath = try { URI(url).rawPath } catch (_: Exception) { null } ?: return "/"
        if (!rawPath.startsWith("/") || rawPath == "/") return "/"
        val idx = rawPath.lastIndexOf('/')
        return if (idx <= 0) "/" else rawPath.substring(0, idx)
    }

    /** F27: Enforce Secure, Domain, Path, and SameSite rules before attaching a sealed cookie. */
    fun shouldSendCookie(
        cookie: SealedCookie,
        requestUrl: String,
        pageUrl: String?,
        isForMainFrame: Boolean,
    ): Boolean {
        val reqUri = try { URI(requestUrl) } catch (_: Exception) { return false }
        val reqScheme = reqUri.scheme?.lowercase() ?: return false
        val reqHost = reqUri.host?.lowercase() ?: return false
        val reqPath = reqUri.rawPath?.ifBlank { "/" } ?: "/"

        // NEVER send Secure cookies over plain http://
        if (cookie.secure && reqScheme != "https") return false

        // Domain match
        val cookieOriginHost = HeaderSanitizer.hostOf(cookie.origin)
        val domainMatches = if (cookie.domain != null) {
            reqHost == cookie.domain || reqHost.endsWith(".${cookie.domain}")
        } else {
            cookieOriginHost != null && reqHost == cookieOriginHost
        }
        if (!domainMatches) return false

        // Path match (RFC 6265 section 5.1.4)
        val cookiePath = cookie.path.ifBlank { "/" }
        val pathMatches = reqPath == cookiePath ||
            cookiePath == "/" ||
            (reqPath.startsWith(cookiePath) && (cookiePath.endsWith("/") || reqPath.getOrNull(cookiePath.length) == '/'))
        if (!pathMatches) return false

        val sameSitePolicy = cookie.sameSite.lowercase()
        if (sameSitePolicy == "none" && (!cookie.secure || reqScheme != "https")) return false

        val sameSiteWithTop = isSameSite(requestUrl, pageUrl)
        if (!isForMainFrame) {
            // Sub-resources and iframes: only attach on same-site OR SameSite=None; Secure
            if (sameSiteWithTop) return true
            return sameSitePolicy == "none" && cookie.secure && reqScheme == "https"
        }

        // Top-level main-frame navigation
        if (sameSitePolicy == "strict") {
            if (pageUrl.isNullOrBlank() || isInternalOrigin(pageUrl)) return true
            return sameSiteWithTop
        }
        return true
    }

    /** Schemeful same-site check using registrable domain (eTLD+1 approximation) + scheme. */
    fun isSameSite(urlA: String?, urlB: String?): Boolean {
        if (urlA.isNullOrBlank() || urlB.isNullOrBlank()) return false
        return try {
            val a = URI(urlA)
            val b = URI(urlB)
            val schemeA = a.scheme?.lowercase() ?: return false
            val schemeB = b.scheme?.lowercase() ?: return false
            val hostA = a.host?.lowercase()?.trimEnd('.') ?: return false
            val hostB = b.host?.lowercase()?.trimEnd('.') ?: return false
            if (schemeA != schemeB) return false
            registrableSite(hostA) == registrableSite(hostB)
        } catch (_: Exception) {
            false
        }
    }

    private fun registrableSite(host: String): String {
        if (host.contains(':') || host.all { it.isDigit() || it == '.' }) return host
        val labels = host.split('.').filter { it.isNotEmpty() }
        if (labels.size <= 2) return host
        val lastTwo = "${labels[labels.size - 2]}.${labels[labels.size - 1]}"
        val multiPartTlds = setOf("co.uk", "org.uk", "ac.uk", "com.au", "net.au", "co.jp", "co.nz", "com.br", "co.in")
        return if (lastTwo in multiPartTlds && labels.size >= 3) {
            "${labels[labels.size - 3]}.$lastTwo"
        } else {
            lastTwo
        }
    }

    /** Splits a Cookie request header ("a=1; b=2") into ordered name/value pairs, skipping malformed parts. */
    fun parseCookieHeader(header: String?): List<Pair<String, String>> {
        if (header.isNullOrBlank()) return emptyList()
        val out = mutableListOf<Pair<String, String>>()
        for (part in header.split(";")) {
            val pair = part.trim().split("=", limit = 2)
            if (pair.size == 2 && pair[0].isNotBlank()) out += pair[0].trim() to pair[1].trim()
        }
        return out
    }

    fun isInternalOrigin(url: String?): Boolean {
        if (url.isNullOrBlank()) return false
        val lower = url.trim().lowercase()
        return lower.startsWith("elysium:") || lower.startsWith("https://elysium.local")
    }

    /**
     * F26: Strictly restrict ElysiumNative bridge requests to internal top-level pages
     * (https://elysium.local / elysium:). Cross-origin iframes and all remote pages are blocked.
     */
    fun isAllowedBridgeRequest(requestUrl: String, pageUrl: String?, isMainFrame: Boolean = true): Boolean {
        if (!isMainFrame) return false
        if (!isInternalOrigin(pageUrl)) return false
        return try {
            val req = URI(requestUrl)
            val reqScheme = req.scheme?.lowercase() ?: return false
            if (reqScheme != "http" && reqScheme != "https") return false
            !req.host.isNullOrBlank()
        } catch (_: Exception) {
            false
        }
    }

    fun bridgeScript(): String = """
        (function() {
          if (window.top !== window || location.origin !== 'https://elysium.local') return;
          if (window.__elysiumBridgeInstalled) return;
          window.__elysiumBridgeInstalled = true;
        })();
    """.trimIndent()

    fun requestJson(
        intercept: InterceptClient,
        url: String,
        method: String,
        headersJson: String,
        body: String,
        pageUrl: String,
        isMainFrame: Boolean = true,
    ): String {
        if (!isAllowedBridgeRequest(url, pageUrl, isMainFrame)) {
            return JSONObject()
                .put("status", 403)
                .put("body", "Untrusted or cross-origin native bridge request blocked")
                .put("headers", JSONObject())
                .toString()
        }
        val headers = mutableMapOf<String, String>()
        if (headersJson.isNotBlank()) {
            val parsed = JSONObject(headersJson)
            for (key in parsed.keys()) headers[key] = parsed.getString(key)
        }
        val fetched = intercept.fetch(url, method, headers, pageUrl, body.toByteArray(Charsets.UTF_8), isForMainFrame = isMainFrame)
        sealAndClear(fetched.finalUrl.ifBlank { url })
        val out = JSONObject()
        out.put("status", fetched.status)
        out.put("body", String(fetched.body, Charsets.UTF_8))
        val headerJson = JSONObject()
        for ((key, value) in fetched.headers) headerJson.put(key, value)
        out.put("headers", headerJson)
        return out.toString()
    }

    private fun originOf(url: String, host: String): String {
        val scheme = try { URI(url).scheme ?: "https" } catch (_: Exception) { "https" }
        return "$scheme://$host"
    }
}
