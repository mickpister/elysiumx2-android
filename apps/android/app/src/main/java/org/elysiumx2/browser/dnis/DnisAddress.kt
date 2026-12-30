package org.elysiumx2.browser.dnis

/**
 * Canonical Distributed Address Network ID parser (CONTRACT-v2 §3).
 *
 * Accepts pure distributed network IDs (<label>.<14-char-Base58-ID>[.elysium][.]) over
 * elysium://, elysium:, dnis://, elysium-irc://, https://, gopher://, plus the bare form.
 * Lowercases ONLY the scheme, label, and optional .elysium suffix — NEVER the case-sensitive
 * 14-character Bitcoin Base58 nodeId.
 *
 * Wire / storage form:  <label>.<nodeId>  (suffix never enters signed transcripts)
 * Display form:         elysium://<label>.<nodeId>.elysium  (or elysium-irc:// for IRC)
 */
data class ParsedDistributedAddress(
    val raw: String,
    val canonical: String,
    val label: String,
    val nodeIdB58: String,
    val scheme: String,
    val port: Int?,
    val pathAndQuery: String,
    val hadElysiumSuffix: Boolean = false,
) {
    /** Plane per CONTRACT-v2 §3.1: "irc" | "gopher" | "auto". */
    val plane: String
        get() = when (scheme) {
            "elysium-irc" -> "irc"
            "gopher" -> "gopher"
            else -> "auto"
        }

    /** Canonical base display address (no path/query/fragment): elysium://<label>.<nodeId>.elysium. */
    val displayAddress: String
        get() = (if (scheme == "elysium-irc") "elysium-irc" else "elysium") + "://" + canonical + ".elysium"

    /** Canonical display URL including optional port, path, query and fragment. */
    val displayUrl: String
        get() = displayAddress + (port?.let { ":" + it } ?: "") + pathAndQuery

    val path: String
        get() {
            val noFrag = pathAndQuery.substringBefore("#")
            val p = noFrag.substringBefore("?")
            return if (p.isEmpty()) "/" else p
        }

    val query: String
        get() {
            val noFrag = pathAndQuery.substringBefore("#")
            val qIdx = noFrag.indexOf("?")
            return if (qIdx >= 0) noFrag.substring(qIdx) else ""
        }

    val fragment: String
        get() {
            val fIdx = pathAndQuery.indexOf("#")
            return if (fIdx >= 0) pathAndQuery.substring(fIdx) else ""
        }

    /** Canonical navigation URL: bare IDs route as dnis://; explicit schemes preserve scheme and strip .elysium for wire routing. */
    val navigationUrl: String
        get() = (if (scheme == "bare") "dnis" else scheme) + "://" + canonical +
            (port?.let { ":" + it } ?: "") + pathAndQuery
}

sealed class AddressClassification {
    data class Node(val parsed: ParsedDistributedAddress) : AddressClassification()
    data class InternalPage(
        val page: String,
        val normalizedUrl: String,
        val path: String = "/",
        val query: String = "",
        val fragment: String = "",
    ) : AddressClassification()
    data class BlockedInvalidNode(val raw: String, val scheme: String, val reason: String, val reasonCode: String = "invalid-host") : AddressClassification()
    object NonDnis : AddressClassification()
}

object DnisAddress {
    private val SCHEMES = listOf("elysium", "dnis", "elysium-irc", "https", "gopher")
    private val EXPLICIT_DNIS_SCHEMES = setOf("elysium", "dnis", "elysium-irc")
    private val INTERNAL_PAGE_RE = Regex("^[a-z0-9][a-z0-9-]{0,31}$")

    /**
     * Case-preserving canonical map key: lowercases ONLY the label before the first dot,
     * NEVER the case-sensitive Base58 nodeId.
     */
    fun normalizeCanonicalKey(canonical: String): String {
        val trimmed = canonical.trim().removeSuffix(".")
        val dot = trimmed.indexOf('.')
        if (dot <= 0 || dot == trimmed.length - 1) return trimmed
        val label = trimmed.substring(0, dot).lowercase()
        val rest = trimmed.substring(dot + 1)
        val secondDot = rest.indexOf('.')
        val nodeId = if (secondDot > 0 && rest.substring(secondDot + 1).equals("elysium", ignoreCase = true)) {
            rest.substring(0, secondDot)
        } else {
            rest
        }
        return label + "." + nodeId
    }

    /** Exact case-preserving equality for two DNIS addresses (label case-insensitive, nodeId case-sensitive). */
    fun sameCanonical(a: String?, b: String?): Boolean {
        if (a.isNullOrBlank() || b.isNullOrBlank()) return false
        return normalizeCanonicalKey(a) == normalizeCanonicalKey(b)
    }

    fun parse(input: String): ParsedDistributedAddress? =
        (classifyInput(input) as? AddressClassification.Node)?.parsed

    fun classifyInput(input: String): AddressClassification {
        val trimmed = input.trim()
        if (trimmed.isEmpty() || trimmed.any { it.isWhitespace() || it.code < 0x20 }) {
            return AddressClassification.NonDnis
        }
        val lower = trimmed.lowercase()
        var scheme = "bare"
        var rest = trimmed
        var hadExplicitScheme = false

        val schemeSlashIdx = trimmed.indexOf("://")
        if (schemeSlashIdx > 0) {
            val s = lower.substring(0, schemeSlashIdx)
            if (s !in SCHEMES) return AddressClassification.NonDnis
            scheme = s
            rest = trimmed.substring(schemeSlashIdx + 3)
            hadExplicitScheme = true
        } else if (lower.startsWith("elysium:") && !lower.startsWith("elysium://")) {
            scheme = "elysium"
            rest = trimmed.substring(8)
            hadExplicitScheme = true
        } else if (lower.startsWith("dnis:") && !lower.startsWith("dnis://")) {
            return AddressClassification.BlockedInvalidNode(input, "dnis", "Invalid dnis: address format (missing //)")
        } else if (lower.startsWith("elysium-irc:") && !lower.startsWith("elysium-irc://")) {
            return AddressClassification.BlockedInvalidNode(input, "elysium-irc", "Invalid elysium-irc: address format (missing //)")
        }

        var authorityEnd = rest.length
        for (i in rest.indices) {
            val c = rest[i]
            if (c == '/' || c == '?' || c == '#') { authorityEnd = i; break }
        }
        val authority = rest.substring(0, authorityEnd)
        val pathAndQuery = rest.substring(authorityEnd)

        if (authority.isEmpty()) {
            return if (hadExplicitScheme && scheme in EXPLICIT_DNIS_SCHEMES) {
                AddressClassification.BlockedInvalidNode(input, scheme, "Empty authority in " + scheme + " address", "empty-host")
            } else {
                AddressClassification.NonDnis
            }
        }
        if (authority.contains("@")) {
            return if (hadExplicitScheme && scheme in EXPLICIT_DNIS_SCHEMES) {
                AddressClassification.BlockedInvalidNode(input, scheme, "Userinfo (@) is not permitted in DNIS node addresses")
            } else {
                AddressClassification.NonDnis
            }
        }

        // Dotless elysium:// or elysium: host is an internal browser page (dnis, irc, newtab, settings, etc.)
        if (scheme == "elysium" && !authority.contains('.') && !authority.contains(':')) {
            val page = authority.lowercase()
            if (INTERNAL_PAGE_RE.matches(page)) {
                val noFrag = pathAndQuery.substringBefore("#")
                val p = noFrag.substringBefore("?").ifEmpty { "/" }
                val qIdx = noFrag.indexOf("?")
                val q = if (qIdx >= 0) noFrag.substring(qIdx) else ""
                val fIdx = pathAndQuery.indexOf("#")
                val f = if (fIdx >= 0) pathAndQuery.substring(fIdx) else ""
                return AddressClassification.InternalPage(page, "elysium://" + page + pathAndQuery, p, q, f)
            }
            return AddressClassification.BlockedInvalidNode(input, scheme, "Invalid internal elysium page '" + authority + "'")
        }

        val colon = authority.indexOf(':')
        val host = if (colon >= 0) authority.substring(0, colon) else authority
        val port: Int? = if (colon >= 0) {
            val portStr = authority.substring(colon + 1)
            val parsedPort = portStr.toIntOrNull()
            if (parsedPort == null || parsedPort !in 1..65535) {
                return if (hadExplicitScheme && scheme in EXPLICIT_DNIS_SCHEMES) {
                    AddressClassification.BlockedInvalidNode(input, scheme, "Invalid port '" + portStr + "' in DNIS address")
                } else {
                    AddressClassification.NonDnis
                }
            }
            parsedPort
        } else {
            null
        }

        if (host.startsWith(".") || host.endsWith("..")) {
            return if (hadExplicitScheme && scheme in EXPLICIT_DNIS_SCHEMES) {
                AddressClassification.BlockedInvalidNode(input, scheme, "Malformed dot in DNIS host '" + host + "'")
            } else {
                AddressClassification.NonDnis
            }
        }
        val hostOnly = if (host.endsWith(".")) host.substring(0, host.length - 1) else host
        val parts = hostOnly.split('.')

        val labelRaw: String
        val nodeIdRaw: String
        val hadSuffix: Boolean
        when (parts.size) {
            2 -> {
                labelRaw = parts[0]
                nodeIdRaw = parts[1]
                hadSuffix = false
            }
            3 -> {
                if (!parts[2].equals("elysium", ignoreCase = true)) {
                    return if (hadExplicitScheme && scheme in EXPLICIT_DNIS_SCHEMES) {
                        AddressClassification.BlockedInvalidNode(input, scheme, "Unsupported TLD '." + parts[2] + "' in " + scheme + " address; expected '.elysium' or no suffix", "invalid-tld")
                    } else {
                        AddressClassification.NonDnis
                    }
                }
                labelRaw = parts[0]
                nodeIdRaw = parts[1]
                hadSuffix = true
            }
            else -> {
                return if (hadExplicitScheme && scheme in EXPLICIT_DNIS_SCHEMES) {
                    AddressClassification.BlockedInvalidNode(input, scheme, "Expected <label>.<14-char-base58>[.elysium] in " + scheme + " address")
                } else {
                    AddressClassification.NonDnis
                }
            }
        }

        val label = labelRaw.lowercase()
        if (!DnisPch.isValidLabel(label)) {
            return if (hadExplicitScheme && scheme in EXPLICIT_DNIS_SCHEMES) {
                AddressClassification.BlockedInvalidNode(input, scheme, "Invalid DNIS label '" + labelRaw + "'", "invalid-label")
            } else {
                AddressClassification.NonDnis
            }
        }
        if (!DnisPch.isValidNodeId(nodeIdRaw)) {
            return if (hadExplicitScheme && scheme in EXPLICIT_DNIS_SCHEMES) {
                val rCode = when {
                    parts.size == 2 && nodeIdRaw.length in 2..6 && nodeIdRaw.all { it.isLetter() } && nodeIdRaw.lowercase() in setOf("com", "net", "org", "io", "dev", "app", "gov", "edu") -> "invalid-host"
                    nodeIdRaw.length != 14 -> "invalid-node-id-length"
                    else -> "invalid-base58-char"
                }
                AddressClassification.BlockedInvalidNode(input, scheme, "Invalid 14-character Base58 nodeId '" + nodeIdRaw + "' (fail-closed for this target only)", rCode)
            } else {
                AddressClassification.NonDnis
            }
        }

        val canonical = label + "." + nodeIdRaw
        return AddressClassification.Node(
            ParsedDistributedAddress(
                raw = input,
                canonical = canonical,
                label = label,
                nodeIdB58 = nodeIdRaw,
                scheme = scheme,
                port = port,
                pathAndQuery = pathAndQuery,
                hadElysiumSuffix = hadSuffix,
            ),
        )
    }

    fun isDistributedAddress(input: String): Boolean = parse(input) != null

    /** Map a URL scheme to the DNIS namespace plane it rides on. */
    fun namespaceForScheme(scheme: String): String = when (scheme.lowercase()) {
        "gopher" -> "dnis-gopher"
        "elysium-irc" -> "elysium-irc"
        else -> "dnis-web"
    }
}
