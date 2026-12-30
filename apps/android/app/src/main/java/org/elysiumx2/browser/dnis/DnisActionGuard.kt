package org.elysiumx2.browser.dnis

import java.net.URI
import java.net.URLDecoder
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * T11: Protects elysium://dnis state-changing actions with a browser-session token.
 *
 * - Keeps ONE token per browser session (never rotates on click, so Back and multiple views keep working).
 * - Always blocks hidden/embedded/subresource requests (!isMainFrame).
 * - Always hard-blocks website key/script export requests (never prompts).
 * - When a visible top-level navigation from an external website asks for a non-export DNIS action,
 *   requests an explicit user Allow / Cancel prompt instead of executing or silently failing.
 * - Only applies to elysium://dnis action URLs; never restricts buttons inside hosted websites.
 */
object DnisActionGuard {
    data class Source(
        val isMainFrame: Boolean = true,
        val initiatorUrl: String? = null,
        val referrer: String? = null,
        val userInitiated: Boolean = false,
        /** Browser tab that issued the navigation (prompts are kept per tab). */
        val tabId: String = DnisRuntime.MAIN_TAB,
    )

    data class Decision(
        val allowed: Boolean,
        val reason: String? = null,
        val needsPrompt: Boolean = false,
        val requestingOrigin: String? = null,
    )

    private val rng = SecureRandom()
    @Volatile private var current: String = generate()

    private fun generate(): String {
        val bytes = ByteArray(24)
        rng.nextBytes(bytes)
        return bytes.joinToString("") { "%02x".format(it) }
    }

    /** Returns the current browser-session action token to embed in elysium://dnis links and forms. */
    @Synchronized
    fun token(): String = current

    /** Generates a fresh session token (used for tests or explicit session reset). */
    @Synchronized
    fun rotate(): String {
        current = generate()
        return current
    }

    fun isDnisUrl(url: String?): Boolean {
        if (url.isNullOrBlank()) return false
        val lower = url.trim().lowercase()
        return lower == "elysium://dnis" ||
            lower.startsWith("elysium://dnis?") ||
            lower.startsWith("elysium://dnis/") ||
            lower.startsWith("elysium://dnis#")
    }

    fun actionName(url: String?): String? {
        if (!isDnisUrl(url)) return null
        val raw = queryParam(url!!, "action")?.trim()?.lowercase()
        return raw?.takeIf { it.isNotEmpty() }
    }

    fun isActionUrl(url: String?): Boolean = actionName(url) != null

    fun isExportAction(url: String?): Boolean {
        if (url.isNullOrBlank()) return false
        val lower = url.trim().lowercase()
        if (lower.contains("dnis-export")) return true
        val act = actionName(url)
        return act == "export" || act == "copy-script"
    }

    /**
     * Removes any confirmed query parameter from an external dnis-action URL before the Allow prompt,
     * so a website can never pre-confirm an identity replacement / reset on the user's behalf.
     */
    fun stripExternalConfirmation(url: String): String {
        val hash = if (url.contains("#")) "#" + url.substringAfter("#") else ""
        val beforeHash = url.substringBefore("#")
        if (!beforeHash.contains("?")) return url
        val path = beforeHash.substringBefore("?")
        val kept = beforeHash.substringAfter("?").split("&").filter { pair ->
            if (pair.isEmpty()) return@filter false
            val k = try { URLDecoder.decode(pair.substringBefore("="), "UTF-8") } catch (_: Exception) { pair.substringBefore("=") }
            k.lowercase() != "confirmed"
        }
        return path + (if (kept.isEmpty()) "" else "?" + kept.joinToString("&")) + hash
    }

    fun actionToken(url: String): String? = queryParam(url, "token")?.takeIf { it.isNotEmpty() }

    private fun queryParam(url: String, key: String): String? {
        val q = url.substringAfter("?", "").substringBefore("#")
        if (q.isEmpty()) return null
        for (pair in q.split("&")) {
            if (pair.isEmpty()) continue
            val k = try { URLDecoder.decode(pair.substringBefore("="), "UTF-8") } catch (_: Exception) { pair.substringBefore("=") }
            if (k == key) {
                return if (pair.contains("=")) {
                    try { URLDecoder.decode(pair.substringAfter("="), "UTF-8") } catch (_: Exception) { pair.substringAfter("=") }
                } else ""
            }
        }
        return null
    }

    fun isExternalWebUrl(url: String?): Boolean {
        if (url.isNullOrBlank()) return false
        val v = url.trim().lowercase()
        if (!v.startsWith("http://") && !v.startsWith("https://")) return false
        // Internal pages are rendered with the https://elysium.local/ base URL.
        val host = v.substringAfter("://").substringBefore("/").substringBefore("?").substringBefore("#").substringAfter("@")
        return host != "elysium.local" && !host.startsWith("elysium.local:")
    }

    private fun originOf(url: String?): String {
        if (url.isNullOrBlank()) return "external website"
        return try {
            val u = URI(url)
            val scheme = u.scheme?.lowercase() ?: return url
            val host = u.host?.lowercase() ?: return url
            if (u.port > 0) "$scheme://$host:${u.port}" else "$scheme://$host"
        } catch (_: Exception) {
            url
        }
    }

    private fun matches(candidate: String): Boolean {
        val a = MessageDigest.getInstance("SHA-256").digest(candidate.toByteArray(Charsets.UTF_8))
        val b = MessageDigest.getInstance("SHA-256").digest(current.toByteArray(Charsets.UTF_8))
        return MessageDigest.isEqual(a, b)
    }

    /**
     * Checks a state-changing DNIS action. Keeps the session token intact on success so Back and
     * multiple views keep working. Blocks hidden/embedded loads and external key export outright;
     * requests an Allow prompt for visible top-level external website requests.
     */
    @Synchronized
    fun authorize(url: String, source: Source): Decision {
        if (!source.isMainFrame) return Decision(false, "embedded-content")
        val externalUrl = if (!source.userInitiated) {
            when {
                isExternalWebUrl(source.initiatorUrl) -> source.initiatorUrl
                isExternalWebUrl(source.referrer) -> source.referrer
                else -> null
            }
        } else null
        if (externalUrl != null) {
            if (isExportAction(url)) {
                return Decision(false, "external-export-blocked", needsPrompt = false, requestingOrigin = originOf(externalUrl))
            }
            return Decision(false, "external-prompt", needsPrompt = true, requestingOrigin = originOf(externalUrl))
        }
        val candidate = actionToken(url) ?: return Decision(false, "missing-token")
        if (!matches(candidate)) return Decision(false, "invalid-token")
        return Decision(true, null)
    }

    /**
     * Applies the action in [url] only when it is authorized. Returns the decision, or null when the URL
     * carries no state-changing action. External top-level non-export requests queue an explicit Allow prompt.
     */
    fun applyIfAuthorized(url: String, source: Source): Decision? {
        if (!isActionUrl(url)) return null
        val decision = authorize(url, source)
        when {
            decision.allowed -> {
                DnisRuntime.handleAction(url)
                DnisRuntime.lastActionRejected = null
            }
            decision.needsPrompt -> {
                val sanitized = stripExternalConfirmation(url)
                DnisRuntime.requestExternalPrompt(
                    origin = decision.requestingOrigin ?: "external website",
                    action = actionName(sanitized) ?: "unknown",
                    url = sanitized,
                    tabId = source.tabId,
                )
                DnisRuntime.lastActionRejected = null
            }
            else -> {
                DnisRuntime.lastActionRejected = decision.reason
            }
        }
        return decision
    }
}
