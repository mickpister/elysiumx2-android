package org.elysiumx2.browser.pqc

import org.json.JSONObject
import java.math.BigInteger

data class FirewallCheck(
    val ok: Boolean,
    val status: String,
    val matchedIp: String?,
    val matchedPort: Int?,
    val epSha3: String?,
    val reason: String?,
)

object CertFirewall {
    fun normalizeIp(address: String): String {
        var trimmed = address.trim().lowercase()
        val bracketed = Regex("^\\[([^\\]]+)](?::\\d+)?$").matchEntire(trimmed)
        trimmed = if (bracketed != null) bracketed.groupValues[1] else trimmed.removePrefix("[").removeSuffix("]")
        val zone = trimmed.indexOf('%')
        if (zone >= 0) trimmed = trimmed.substring(0, zone)
        if (trimmed.startsWith("::ffff:")) {
            val mapped = trimmed.removePrefix("::ffff:")
            if (mapped.contains('.') && !mapped.contains(':')) return mapped
        }
        if (!trimmed.contains(':')) return trimmed
        return expandIpv6(trimmed) ?: trimmed
    }

    private fun parseHextets(side: String): List<String>? {
        if (side.isEmpty()) return emptyList()
        val groups = side.split(":")
        if (groups.any { !it.matches(Regex("^[0-9a-f]{1,4}$")) }) return null
        return groups
    }

    private fun ipv4Tail(text: String): List<Int>? {
        val parts = text.split(".")
        if (parts.size != 4) return null
        val octets = parts.map { it.toIntOrNull() ?: return null }
        if (parts.indices.any { !parts[it].matches(Regex("^\\d{1,3}$")) || octets[it] !in 0..255 }) return null
        return octets
    }

    internal fun expandIpv6(address: String): String? {
        var head = address
        var tail: List<Int>? = null
        val lastColon = address.lastIndexOf(':')
        val last = if (lastColon >= 0) address.substring(lastColon + 1) else address
        if (last.contains('.')) {
            tail = ipv4Tail(last) ?: return null
            if (lastColon < 0) return null
            head = address.substring(0, lastColon)
        }
        val halves = head.split("::")
        if (halves.size > 2) return null
        val left = parseHextets(halves[0]) ?: return null
        val right = if (halves.size == 2) parseHextets(halves[1]) ?: return null else emptyList()
        val used = left.size + right.size + if (tail != null) 2 else 0
        val groups = if (halves.size == 1) {
            if (used != 8) return null
            left.toMutableList()
        } else {
            val missing = 8 - used
            if (missing < 1) return null
            (left + List(missing) { "0" } + right).toMutableList()
        }
        if (tail != null) {
            groups += ((tail[0] shl 8) or tail[1]).toString(16)
            groups += ((tail[2] shl 8) or tail[3]).toString(16)
        }
        if (groups.size != 8) return null
        return groups.joinToString(":") { it.padStart(4, '0') }
    }

    /** F17: Normalize an IP or CIDR entry (preserving /prefixLen when present). */
    fun normalizeIpOrCidr(entry: String): String {
        val trimmed = entry.trim().lowercase()
        val slash = trimmed.indexOf('/')
        if (slash < 0) return normalizeIp(trimmed)
        return "${normalizeIp(trimmed.substring(0, slash))}/${trimmed.substring(slash + 1).trim()}"
    }

    private fun ipv4ToUint32(ip: String): Long? {
        val parts = ip.split(".")
        if (parts.size != 4) return null
        var acc = 0L
        for (p in parts) {
            val v = p.toIntOrNull() ?: return null
            if (v !in 0..255) return null
            acc = (acc shl 8) or v.toLong()
        }
        return acc
    }

    private fun ipv6ToBigInt(ip: String): BigInteger? {
        val expanded = expandIpv6(ip) ?: return null
        return BigInteger(expanded.replace(":", ""), 16)
    }

    /** F17: Match an observed IP against an exact IP or IPv4/IPv6 CIDR range. */
    fun ipMatchesBound(observedIp: String, boundEntry: String): Boolean {
        val normObs = normalizeIp(observedIp)
        val entry = boundEntry.trim().lowercase()
        val slash = entry.indexOf('/')
        if (slash < 0) return normObs == normalizeIp(entry)
        val netPart = normalizeIp(entry.substring(0, slash))
        val prefixLen = entry.substring(slash + 1).trim().toIntOrNull() ?: return false
        if (normObs.contains(":") || netPart.contains(":")) {
            if (!normObs.contains(":") || !netPart.contains(":")) return false
            if (prefixLen !in 0..128) return false
            val obsVal = ipv6ToBigInt(normObs) ?: return false
            val netVal = ipv6ToBigInt(netPart) ?: return false
            if (prefixLen == 0) return true
            val shift = 128 - prefixLen
            return obsVal.shiftRight(shift) == netVal.shiftRight(shift)
        }
        if (prefixLen !in 0..32) return false
        val obsInt = ipv4ToUint32(normObs) ?: return false
        val netInt = ipv4ToUint32(netPart) ?: return false
        if (prefixLen == 0) return true
        val mask = (0xffffffffL shl (32 - prefixLen)) and 0xffffffffL
        return (obsInt and mask) == (netInt and mask)
    }

    fun fingerprint(domain: String, ips: List<String>, ports: List<Int>, pkTlsSha3: String): String {
        val material = domain.lowercase() + "\n" + ips.map(::normalizeIp).sorted().joinToString(",") + "\n" + ports.map { it.toString() }.sorted().joinToString(",") + "\n" + pkTlsSha3.lowercase()
        return WrapRuntime.hex(PqcCrypto.sha3(material.toByteArray()))
    }

    fun verify(doc: JSONObject?, host: String, port: Int, remoteAddress: String, pkTlsSha3: String): FirewallCheck {
        if (doc == null || doc.optString("ep_sha3").isBlank()) {
            return FirewallCheck(true, "absent", remoteAddress.ifBlank { null }, port, null, null)
        }
        val policy = CertbotWire.normalizePolicy(doc, host)
        val published = doc.optString("ep_sha3").lowercase()
        val v2 = CertbotWire.firewallHash(policy)
        val legacy = fingerprint(policy["root_domain"].toString().ifBlank { host }, (policy["bound_ips"] as List<*>).map { it.toString() }, (policy["bound_ports"] as List<*>).map { (it as Number).toInt() }, pkTlsSha3)
        if (published != v2 && published != legacy) {
            return FirewallCheck(false, "failed", normalizeIp(remoteAddress).ifBlank { null }, port, doc.optString("ep_sha3"), "ep_sha3")
        }
        val ip = normalizeIp(remoteAddress)
        val name = host.trim('.').lowercase()
        val root = policy["root_domain"].toString()
        val hosts = (policy["allowed_hosts"] as List<*>).map { it.toString() }
        val allowed = name == root || hosts.contains(name) || (hosts.contains("*.$root") && name.endsWith(".$root"))
        if (!allowed) return FirewallCheck(false, "failed", ip.ifBlank { null }, port, doc.optString("ep_sha3"), "domain")
        if (ip.contains(":")) {
            val ips = (policy["bound_ipv6"] as? List<*>)?.map { it.toString() } ?: emptyList()
            val ports = (policy["bound_tcp6_ports"] as? List<*>)?.map { (it as Number).toInt() } ?: emptyList()
            val publishedV6 = doc.optString("ep_v6_sha3")
            if (ips.none { ipMatchesBound(ip, it) } || !ports.contains(port) || publishedV6.isBlank()) {
                return FirewallCheck(false, "failed", ip, port, publishedV6.ifBlank { null }, "ipv6-bind")
            }
            val expectedV6 = CertbotWire.v6Hash(root, ips, ports)
            val legacyV6 = fingerprint(root, ips, ports, pkTlsSha3)
            if (publishedV6.lowercase() != expectedV6 && publishedV6.lowercase() != legacyV6) {
                return FirewallCheck(false, "failed", ip, port, publishedV6, "ep_v6_sha3")
            }
            return FirewallCheck(true, "verified", ip, port, published, null)
        }
        val ips = (policy["bound_ips"] as List<*>).map { it.toString() }
        val ports = (policy["bound_ports"] as List<*>).map { (it as Number).toInt() }
        if (ip.isBlank() || ips.none { ipMatchesBound(ip, it) } || !ports.contains(port)) {
            return FirewallCheck(false, "failed", ip.ifBlank { null }, port, doc.optString("ep_sha3"), "bind")
        }
        return FirewallCheck(true, "verified", ip, port, published, null)
    }

    fun fromFields(fields: Map<String, String>, host: String): JSONObject? {
        if (fields["ep_sha3"].isNullOrBlank()) return null
        return JSONObject()
            .put("domain", fields["domain"] ?: host)
            .put("ep_sha3", fields["ep_sha3"] ?: "")
            .put("ep_v6_sha3", fields["ep_v6_sha3"] ?: "")
    }
}
