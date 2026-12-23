package org.elysiumx2.browser.dnis

/**
 * Distributed Address Network ID parser.
 * Accepts pure distributed network IDs (<label>.<14-char-Base58-ID>) over
 * https://, gopher:// (DNIS ZK relay), elysium-irc:// and dnis://, plus the bare form.
 * No ICANN TLD and no external certificate authority is involved.
 */
data class ParsedDistributedAddress(
    val raw: String,
    val canonical: String,
    val label: String,
    val nodeIdB58: String,
    val scheme: String,
    val port: Int?,
    val pathAndQuery: String,
) {
    /** Canonical navigation URL: bare IDs are routed as dnis://. */
    val navigationUrl: String
        get() = (if (scheme == "bare") "dnis" else scheme) + "://" + canonical +
            (port?.let { ":" + it } ?: "") + pathAndQuery
}

object DnisAddress {
    private val SCHEMES = listOf("https", "gopher", "elysium-irc", "dnis")

    fun parse(input: String): ParsedDistributedAddress? {
        val trimmed = input.trim()
        if (trimmed.isEmpty() || trimmed.any { it.isWhitespace() }) return null
        val lower = trimmed.lowercase()
        var scheme = "bare"
        var rest = trimmed
        val schemeIdx = trimmed.indexOf("://")
        if (schemeIdx > 0) {
            val s = lower.substring(0, schemeIdx)
            if (s !in SCHEMES) return null
            scheme = s
            rest = trimmed.substring(schemeIdx + 3)
        }
        var authorityEnd = rest.length
        for (i in rest.indices) {
            val c = rest[i]
            if (c == '/' || c == '?' || c == '#') { authorityEnd = i; break }
        }
        val authority = rest.substring(0, authorityEnd)
        val pathAndQuery = rest.substring(authorityEnd)
        if (authority.isEmpty() || authority.contains("@")) return null
        val colon = authority.indexOf(":")
        val host = if (colon >= 0) authority.substring(0, colon) else authority
        val port = if (colon >= 0) authority.substring(colon + 1).toIntOrNull() ?: return null else null
        val hostOnly = host.removeSuffix(".")
        val canonical = DnisPch.normalizeDistributedIdOrNull(hostOnly) ?: return null
        val dot = canonical.indexOf(".")
        return ParsedDistributedAddress(input, canonical, canonical.substring(0, dot), canonical.substring(dot + 1), scheme, port, pathAndQuery)
    }

    fun isDistributedAddress(input: String): Boolean = parse(input) != null

    /** Map a URL scheme to the DNIS namespace plane it rides on. */
    fun namespaceForScheme(scheme: String): String = when (scheme) {
        "gopher" -> "dnis-gopher"
        "elysium-irc" -> "elysium-irc"
        else -> "dnis-web"
    }
}
