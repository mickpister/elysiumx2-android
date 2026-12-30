package org.elysiumx2.browser

import java.net.IDN
import java.net.URLEncoder

object Address {
    private val BLOCKED_SCHEMES = listOf(
        "javascript:", "data:", "vbscript:", "file:", "blob:", "intent:", "content:",
    )

    private val asciiDomain = Regex(
        """^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9]{2,59})\.?(?::\d{1,5})?(?:[/?#].*)?$""",
        RegexOption.IGNORE_CASE,
    )
    private val ipv4 = Regex(
        """^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?::\d{1,5})?(?:[/?#].*)?$""",
    )
    private val bracketedIpv6 = Regex(
        """^\[[0-9a-fA-F:]+(?:%[^\]]+)?](?::\d{1,5})?(?:[/?#].*)?$""",
    )
    private val localHost = Regex(
        """^(?:localhost|127\.0\.0\.1|\[::1])(?::\d{1,5})?(?:[/?#].*)?$""",
        RegexOption.IGNORE_CASE,
    )
    private val versionOrDecimal = Regex(
        """^(?:v\d+(?:\.\d+)+|\d+\.\d+(?:\.\d+)?)$""",
        RegexOption.IGNORE_CASE,
    )
    fun normalize(raw: String): String = classify(raw)

    fun isBlockedScheme(raw: String): Boolean {
        val lower = raw.trim().lowercase()
        return BLOCKED_SCHEMES.any { lower.startsWith(it) }
    }

    fun isBareDomain(raw: String): Boolean {
        val input = raw.trim()
        if (input.isEmpty() || input.any { it.isWhitespace() }) return false
        val lower = input.lowercase()
        if (isBlockedScheme(input)) return false
        if (lower.startsWith("elysium:") || lower.startsWith("https://") || lower.startsWith("http://") ||
            lower.startsWith("gopher://") || lower.startsWith("//")
        ) {
            return false
        }
        if (versionOrDecimal.matches(input) || localHost.matches(input) || ipv4.matches(input) || bracketedIpv6.matches(input)) {
            return false
        }
        val ascii = toAsciiHostInput(input) ?: return false
        return asciiDomain.matches(ascii)
    }

    fun classify(raw: String): String {
        val input = raw.trim()
        if (input.isEmpty()) return "elysium://newtab"
        if (isBlockedScheme(input)) return "elysium://newtab"

        // Additive DNIS v2: canonical parser for elysium://, elysium:, dnis://, elysium-irc://, https://, gopher://, bare (+ optional .elysium)
        when (val cls = org.elysiumx2.browser.dnis.DnisAddress.classifyInput(input)) {
            is org.elysiumx2.browser.dnis.AddressClassification.Node -> return cls.parsed.navigationUrl
            is org.elysiumx2.browser.dnis.AddressClassification.InternalPage -> return cls.normalizedUrl
            is org.elysiumx2.browser.dnis.AddressClassification.BlockedInvalidNode -> {
                val low = input.lowercase()
                return when {
                    low.startsWith("elysium://") -> "elysium://" + input.substring(10)
                    low.startsWith("elysium:") -> "elysium:" + input.substring(8)
                    low.startsWith("dnis://") -> "dnis://" + input.substring(7)
                    low.startsWith("dnis:") -> "dnis:" + input.substring(5)
                    low.startsWith("elysium-irc://") -> "elysium-irc://" + input.substring(14)
                    low.startsWith("elysium-irc:") -> "elysium-irc:" + input.substring(12)
                    else -> input
                }
            }
            is org.elysiumx2.browser.dnis.AddressClassification.NonDnis -> Unit
        }

        val lower = input.lowercase()
        if (lower.startsWith("elysium:")) return "elysium:" + input.substring(8)
        if (lower.startsWith("https://")) return "https://" + normalizeAuthorityUnicode(input.substring(8))
        if (lower.startsWith("http://")) return "http://" + normalizeAuthorityUnicode(input.substring(7))
        if (lower.startsWith("gopher://")) return "gopher://" + input.substring(9)

        // Protocol-relative URL (e.g. //anysite.com/path) -> HTTPS-first upgrade
        if (input.startsWith("//") && !input.any { it.isWhitespace() }) {
            val rest = input.substring(2)
            val asciiRest = toAsciiHostInput(rest)
            if (asciiRest != null && (asciiDomain.matches(asciiRest) || ipv4.matches(asciiRest) || bracketedIpv6.matches(asciiRest) || localHost.matches(asciiRest))) {
                return "https://" + stripTrailingHostDot(asciiRest)
            }
        }

        // Spaces or dotted non-URLs (v2.1, 3.14, Mr. Smith) go straight to Organic search
        if (input.any { it.isWhitespace() } || versionOrDecimal.matches(input)) {
            return searchUrl(input)
        }

        // Localhost / loopback -> http:// unless explicit :443 or :8443
        if (localHost.matches(input)) {
            val port = extractPort(input)
            val scheme = if (port == 443 || port == 8443) "https" else "http"
            return "$scheme://$input"
        }

        // Bracketed IPv6 ([::1]:8080, [2001:db8::1]:8443)
        if (bracketedIpv6.matches(input)) {
            val port = extractPort(input)
            val isLocalV6 = lower.startsWith("[::1]") || lower.startsWith("[fe80:") || lower.startsWith("[fc") || lower.startsWith("[fd")
            val scheme = when {
                port == 443 || port == 8443 -> "https"
                isLocalV6 -> "http"
                else -> "https"
            }
            return "$scheme://$input"
        }

        // IPv4 (127.0.0.1:8080, 192.168.1.1, 192.168.1.10:8443, 8.8.8.8)
        if (ipv4.matches(input)) {
            val port = extractPort(input)
            val hostOnly = input.substringBefore('/').substringBefore('?').substringBefore('#').substringBefore(':')
            val isLanOrLoopback = isPrivateOrLoopbackIpv4(hostOnly)
            val scheme = when {
                port == 443 || port == 8443 -> "https"
                isLanOrLoopback -> "http"
                else -> "https"
            }
            return "$scheme://$input"
        }

        // Bare ASCII or Unicode/IDN domain with optional port/path/query/fragment
        val asciiInput = toAsciiHostInput(input)
        if (asciiInput != null && asciiDomain.matches(asciiInput)) {
            val cleaned = stripTrailingHostDot(asciiInput)
            return "https://$cleaned"
        }

        return searchUrl(input)
    }

    private fun searchUrl(query: String): String =
        "elysium://search?q=" + URLEncoder.encode(query, "UTF-8").replace("+", "%20")

    private fun normalizeAuthorityUnicode(rest: String): String {
        val slash = rest.indexOfFirst { it == '/' || it == '?' || it == '#' }
        val authority = if (slash < 0) rest else rest.substring(0, slash)
        val suffix = if (slash < 0) "" else rest.substring(slash)
        if (authority.startsWith("[")) return rest
        val colon = authority.lastIndexOf(':')
        val hostPart = if (colon > 0) authority.substring(0, colon) else authority
        val portPart = if (colon > 0) authority.substring(colon) else ""
        if (hostPart.all { it.code < 128 }) return rest
        return try {
            val ascii = IDN.toASCII(hostPart, IDN.ALLOW_UNASSIGNED)
            "$ascii$portPart$suffix"
        } catch (_: Exception) {
            rest
        }
    }

    private fun toAsciiHostInput(input: String): String? {
        if (input.isEmpty() || input.startsWith(".") || input.startsWith("-")) return null
        val slash = input.indexOfFirst { it == '/' || it == '?' || it == '#' }
        val authority = if (slash < 0) input else input.substring(0, slash)
        val suffix = if (slash < 0) "" else input.substring(slash)
        if (authority.startsWith("[")) return input
        val colon = authority.lastIndexOf(':')
        val hostPart = if (colon > 0) authority.substring(0, colon) else authority
        val portPart = if (colon > 0) authority.substring(colon) else ""
        if (hostPart.isEmpty() || !hostPart.contains('.')) return null
        val asciiHost = if (hostPart.all { it.code < 128 }) {
            hostPart
        } else {
            try {
                IDN.toASCII(hostPart, IDN.ALLOW_UNASSIGNED)
            } catch (_: Exception) {
                return null
            }
        }
        return "$asciiHost$portPart$suffix"
    }

    private fun extractPort(input: String): Int? {
        val authority = input.substringBefore('/').substringBefore('?').substringBefore('#')
        val afterHost = if (authority.startsWith("[")) {
            val end = authority.indexOf(']')
            if (end < 0) return null
            authority.substring(end + 1)
        } else {
            val idx = authority.indexOf(':')
            if (idx < 0) return null
            authority.substring(idx)
        }
        if (!afterHost.startsWith(":")) return null
        return afterHost.substring(1).toIntOrNull()
    }

    private fun isPrivateOrLoopbackIpv4(host: String): Boolean {
        val parts = host.split('.').mapNotNull { it.toIntOrNull() }
        if (parts.size != 4) return false
        val a = parts[0]
        val b = parts[1]
        return a == 127 || a == 10 || (a == 192 && b == 168) || (a == 172 && b in 16..31)
    }

    private fun stripTrailingHostDot(input: String): String {
        val slash = input.indexOfFirst { it == '/' || it == '?' || it == '#' || it == ':' }
        return if (slash < 0) {
            input.trimEnd('.')
        } else {
            input.substring(0, slash).trimEnd('.') + input.substring(slash)
        }
    }
}
