package org.elysiumx2.browser.dnis

import java.net.URLDecoder
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

/**
 * T11: state-changing DNIS actions (elysium://dnis?action=...) are accepted only when they carry the
 * one-time action token embedded into the internal elysium://dnis page render, and only when the
 * request is a top-level navigation that was not initiated by an external http(s) page or by
 * embedded / subresource content. Mirrors the macOS / Windows DnisActionTokenGuard.
 */
object DnisActionGuard {
    data class Decision(val allowed: Boolean, val reason: String?)

    /** Where a DNIS URL request came from. */
    data class Source(
        val isMainFrame: Boolean = true,
        /** URL of the page that initiated the navigation (null when unknown / typed by the user). */
        val initiatorUrl: String? = null,
        val referrer: String? = null,
        val userInitiated: Boolean = false,
    )

    private val random = SecureRandom()
    @Volatile private var current: String = newToken()

    private fun newToken(): String {
        val bytes = ByteArray(32)
        random.nextBytes(bytes)
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    }

    /** Current token, embedded only into the rendered internal elysium://dnis page. */
    @Synchronized
    fun token(): String = current

    @Synchronized
    fun rotate(): String {
        current = newToken()
        return current
    }

    private fun queryParams(url: String): Map<String, String> {
        val q = url.substringAfter("?", "")
        if (q.isEmpty()) return emptyMap()
        val out = LinkedHashMap<String, String>()
        for (pair in q.split("&")) {
            if (pair.isEmpty()) continue
            val k = runCatching { URLDecoder.decode(pair.substringBefore("="), "UTF-8") }.getOrDefault(pair.substringBefore("="))
            val v = if (pair.contains("=")) runCatching { URLDecoder.decode(pair.substringAfter("="), "UTF-8") }.getOrDefault("") else ""
            out[k] = v
        }
        return out
    }

    fun isDnisUrl(url: String): Boolean {
        val lower = url.trim().lowercase()
        return lower == "elysium://dnis" || lower.startsWith("elysium://dnis?") || lower.startsWith("elysium://dnis/") || lower.startsWith("elysium://dnis#")
    }

    /** True for elysium://dnis URLs that request a state-changing action. */
    fun isActionUrl(url: String): Boolean = isDnisUrl(url) && !queryParams(url)["action"].isNullOrBlank()

    fun actionToken(url: String): String? = queryParams(url)["token"]?.takeIf { it.isNotEmpty() }

    private fun isExternalWebUrl(raw: String?): Boolean {
        val v = raw?.trim()?.lowercase() ?: return false
        if (!(v.startsWith("http://") || v.startsWith("https://"))) return false
        // Internal pages are rendered with the https://elysium.local/ base URL.
        val host = v.substringAfter("://").substringBefore("/").substringBefore("?").substringBefore("#").substringAfter("@")
        return host != "elysium.local" && !host.startsWith("elysium.local:")
    }

    private fun matches(candidate: String): Boolean {
        val a = MessageDigest.getInstance("SHA-256").digest(candidate.toByteArray(Charsets.UTF_8))
        val b = MessageDigest.getInstance("SHA-256").digest(current.toByteArray(Charsets.UTF_8))
        return MessageDigest.isEqual(a, b)
    }

    /**
     * Checks a state-changing action. On success the token is consumed and rotated, so replaying the
     * same URL is rejected. On failure nothing is rotated.
     */
    @Synchronized
    fun authorize(url: String, source: Source): Decision {
        if (!source.isMainFrame) return Decision(false, "embedded-content")
        if (!source.userInitiated) {
            if (isExternalWebUrl(source.initiatorUrl)) return Decision(false, "external-initiator")
            if (isExternalWebUrl(source.referrer)) return Decision(false, "external-referrer")
        }
        val candidate = actionToken(url) ?: return Decision(false, "missing-token")
        if (!matches(candidate)) return Decision(false, "invalid-token")
        rotate()
        return Decision(true, null)
    }

    /**
     * Applies the action in [url] only when it is authorized. Returns the decision, or null when the URL
     * carries no state-changing action. Rejections never change DNIS state and never rotate the token.
     */
    fun applyIfAuthorized(url: String, source: Source): Decision? {
        if (!isActionUrl(url)) return null
        val decision = authorize(url, source)
        if (decision.allowed) {
            DnisRuntime.handleAction(url)
        } else {
            DnisRuntime.lastActionRejected = decision.reason
        }
        if (decision.allowed) DnisRuntime.lastActionRejected = null
        return decision
    }
}
