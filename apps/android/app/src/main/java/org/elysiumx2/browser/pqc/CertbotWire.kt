package org.elysiumx2.browser.pqc

import org.json.JSONArray
import org.json.JSONObject
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

object CertbotWire {
    const val FIREWALL_V2 = "ELYSIUMX2-ENDPOINT-FIREWALL-V2"
    const val FIREWALL_V6 = "ELYSIUMX2-ENDPOINT-FIREWALL-V6"
    const val FIREWALL_SCOPE = "SESSION_AUTH_ONLY"
    const val DELEGATION_LABEL = "ELYSIUMX2-CHILD-DELEGATION-V2"
    private val additive = listOf(
        "alg_suite", "bound_ips", "bound_ipv6", "bound_ports", "bound_tcp6_ports",
        "expires_at", "ipfs_cid", "ipfs_epoch", "protocol_version",
    )

    private val publicTwoLabelSuffixes = setOf(
        "co.uk", "org.uk", "ac.uk", "gov.uk",
        "com.au", "net.au", "org.au", "edu.au",
        "co.nz", "co.jp", "ne.jp", "or.jp",
        "com.br", "net.br", "org.br",
        "co.za", "com.mx", "com.cn", "com.hk", "com.sg", "com.tw",
        "co.kr", "co.in", "com.ar", "com.tr",
    )

    /** F4: Accept advertised DNS anchor record ONLY if strictly bound to visited host or valid parent domain. */
    fun isValidAnchorRecord(host: String, advertised: String?): Boolean {
        val normalizedHost = host.trim().trimEnd('.').lowercase()
        val token = advertised?.trim()?.split(Regex("\\s+"))?.firstOrNull()?.trimEnd('.')?.lowercase().orEmpty()
        if (normalizedHost.isEmpty() || token.isEmpty()) return false
        val targetDomain = when {
            token.startsWith("_elysiumx2-pqc.") -> token.removePrefix("_elysiumx2-pqc.")
            token.startsWith("_elysiumx2.") -> token.removePrefix("_elysiumx2.")
            else -> return false
        }
        if (targetDomain.isEmpty() || targetDomain.contains("..") || targetDomain.startsWith(".")) return false
        if (targetDomain == normalizedHost) return true
        if (!normalizedHost.endsWith(".$targetDomain")) return false
        val labels = targetDomain.split(".").filter { it.isNotEmpty() }
        if (labels.size < 2) return false
        if (labels.size == 2 && publicTwoLabelSuffixes.contains(targetDomain)) return false
        return true
    }

    fun anchorName(host: String, advertised: String?): String {
        val normalizedHost = host.trim().trimEnd('.').lowercase()
        val token = advertised?.trim()?.split(Regex("\\s+"))?.firstOrNull()?.trimEnd('.')?.lowercase()
        if (!token.isNullOrBlank() && isValidAnchorRecord(normalizedHost, token)) return token
        return "_elysiumx2-pqc.$normalizedHost"
    }

    fun jsonStringify(value: Any?): String = when (value) {
        null, JSONObject.NULL -> "null"
        is String -> quote(value)
        is Boolean -> if (value) "true" else "false"
        is Int, is Long, is Short, is Byte -> value.toString()
        is Number -> {
            val d = value.toDouble()
            if (d % 1.0 == 0.0 && d in Long.MIN_VALUE.toDouble()..Long.MAX_VALUE.toDouble()) d.toLong().toString() else value.toString()
        }
        is JSONArray -> (0 until value.length()).joinToString(",", "[", "]") { jsonStringify(value.opt(it)) }
        is List<*> -> value.joinToString(",", "[", "]") { jsonStringify(it) }
        is JSONObject -> value.keys().asSequence().joinToString(",", "{", "}") { key -> quote(key) + ":" + jsonStringify(value.opt(key)) }
        is Map<*, *> -> value.entries.joinToString(",", "{", "}") { quote(it.key.toString()) + ":" + jsonStringify(it.value) }
        else -> quote(value.toString())
    }

    private fun quote(text: String): String {
        val out = StringBuilder("\"")
        for (ch in text) {
            when (ch) {
                '"' -> out.append("\\\"")
                '\\' -> out.append("\\\\")
                '\b' -> out.append("\\b")
                '\u000c' -> out.append("\\f")
                '\n' -> out.append("\\n")
                '\r' -> out.append("\\r")
                '\t' -> out.append("\\t")
                else -> if (ch.code < 0x20) out.append("\\u%04x".format(ch.code)) else out.append(ch)
            }
        }
        return out.append('"').toString()
    }

    fun normalizePolicy(input: JSONObject, fallbackDomain: String = ""): LinkedHashMap<String, Any> {
        val root = (input.optString("root_domain").ifBlank { input.optString("domain") }.ifBlank { fallbackDomain })
            .trim().lowercase().removePrefix("*.")
        val hosts = sortedUnique(jsonStrings(input, "allowed_hosts") + jsonStrings(input, "subdomains"))
        val boundIpv6 = sortedUnique(jsonStrings(input, "bound_ipv6").map(CertFirewall::normalizeIpOrCidr))
        val policy = linkedMapOf<String, Any>(
            "root_domain" to root,
            "allowed_hosts" to if (hosts.isNotEmpty()) hosts else if (root.isNotEmpty()) listOf(root) else emptyList<String>(),
            "bound_ips" to sortedUnique(jsonStrings(input, "bound_ips").map(CertFirewall::normalizeIpOrCidr)),
            "bound_ports" to sortedPorts(input, "bound_ports"),
            "scope" to FIREWALL_SCOPE,
        )
        if (boundIpv6.isNotEmpty()) {
            val ports6 = sortedPorts(input, "bound_tcp6_ports")
            policy["bound_ipv6"] = boundIpv6
            policy["bound_tcp6_ports"] = ports6
            policy["ep_v6_sha3"] = v6Hash(root, boundIpv6, ports6)
        }
        return policy
    }

    fun firewallCanonical(policy: Map<String, Any>): String {
        val canonical = linkedMapOf<String, Any>(
            "root_domain" to policy.getValue("root_domain"),
            "allowed_hosts" to policy.getValue("allowed_hosts"),
            "bound_ips" to policy.getValue("bound_ips"),
            "bound_ports" to policy.getValue("bound_ports"),
            "scope" to policy.getValue("scope"),
        )
        val ipv6 = policy["bound_ipv6"] as? List<*>
        if (!ipv6.isNullOrEmpty()) {
            canonical["bound_ipv6"] = ipv6
            canonical["bound_tcp6_ports"] = policy["bound_tcp6_ports"] ?: emptyList<Int>()
            canonical["ep_v6_sha3"] = policy["ep_v6_sha3"] ?: ""
        }
        return jsonStringify(canonical)
    }

    fun firewallHash(policy: Map<String, Any>): String =
        WrapRuntime.hex(PqcCrypto.sha3("$FIREWALL_V2\n${firewallCanonical(policy)}".toByteArray()))

    fun v6Canonical(root: String, ipv6: List<String>, ports: List<Int>): String =
        jsonStringify(linkedMapOf("root_domain" to root, "bound_ipv6" to ipv6, "bound_tcp6_ports" to ports))

    fun v6Hash(root: String, ipv6: List<String>, ports: List<Int>): String =
        WrapRuntime.hex(PqcCrypto.sha3("$FIREWALL_V6\n${v6Canonical(root, ipv6, ports)}".toByteArray()))

    fun discoveryFirewall(doc: JSONObject): JSONObject? {
        val raw = doc.optJSONObject("endpoint_firewall")
            ?: doc.optJSONObject("cert_firewall")
            ?: doc.optJSONObject("child_delegation")?.optJSONObject("endpoint_firewall")
            ?: return null
        val ep = raw.optString("ep_sha3").ifBlank { doc.optString("ep_sha3") }.ifBlank {
            doc.optJSONObject("child_delegation")?.optString("ep_sha3").orEmpty()
        }
        if (ep.isBlank()) return null
        if (raw.optString("ep_sha3").isBlank()) raw.put("ep_sha3", ep)
        return raw
    }

    fun signedField(doc: JSONObject, key: String): Any? {
        val delegation = doc.optJSONObject("child_delegation") ?: return if (doc.has(key)) doc.opt(key) else null
        if (delegation.has(key) && !delegation.isNull(key)) return delegation.opt(key)
        return null
    }

    fun field(doc: JSONObject, key: String): Any? {
        signedField(doc, key)?.let { return it }
        return if (doc.has(key) && !doc.isNull(key)) doc.opt(key) else null
    }

    fun childHash(doc: JSONObject): String? {
        val value = field(doc, "pk_child_dsa_sha3_256") ?: field(doc, "child_dsa_sha3") ?: field(doc, "child_pub_fp")
        return value?.toString()?.lowercase()?.ifBlank { null }
    }

    fun delegationPayload(doc: JSONObject): LinkedHashMap<String, Any?> {
        val payload = linkedMapOf<String, Any?>(
            "version" to (signedField(doc, "version") ?: field(doc, "version")),
            "domain" to (signedField(doc, "domain") ?: field(doc, "domain")),
            "pk_tls_sha3_256" to (signedField(doc, "pk_tls_sha3_256") ?: doc.optString("pk_tls_sha3_256")),
            "pk_child_dsa_sha3_256" to (signedField(doc, "pk_child_dsa_sha3_256") ?: signedField(doc, "child_dsa_sha3") ?: field(doc, "pk_child_dsa_sha3_256")),
            "ml_kem_suite" to (signedField(doc, "ml_kem_suite") ?: doc.optString("ml_kem_suite")),
            "ml_kem_pk" to (signedField(doc, "ml_kem_pk") ?: doc.optString("ml_kem_pk")),
            "ml_dsa_pk" to (signedField(doc, "ml_dsa_pk") ?: doc.optString("ml_dsa_pk")),
            "zk_pub_y" to (signedField(doc, "zk_pub_y") ?: signedField(doc, "child_pk")),
            "issued_at" to (signedField(doc, "issued_at") ?: field(doc, "issued_at")),
            "valid_until" to (signedField(doc, "valid_until") ?: field(doc, "valid_until")),
            "parent_alg" to (signedField(doc, "parent_alg") ?: field(doc, "parent_alg")),
        )
        val firewall = signedField(doc, "endpoint_firewall") as? JSONObject
        if (firewall != null) payload["endpoint_firewall"] = firewall
        val ep = signedField(doc, "ep_sha3")
        if (ep != null && ep.toString().isNotBlank()) payload["ep_sha3"] = ep
        val spki = signedField(doc, "parent_root_spki") ?: field(doc, "parent_root_spki")
        if (spki != null && spki.toString().isNotBlank()) payload["parent_root_spki"] = spki
        for (key in additive) {
            val value = signedField(doc, key)
            if (value != null) payload[key] = value
        }
        return payload
    }

    fun canonicalDelegationBytes(payload: Map<String, Any?>): ByteArray {
        val base = linkedMapOf<String, Any?>(
            "version" to payload["version"],
            "domain" to payload["domain"],
            "pk_tls_sha3_256" to payload["pk_tls_sha3_256"],
            "pk_child_dsa_sha3_256" to payload["pk_child_dsa_sha3_256"],
            "ml_kem_suite" to payload["ml_kem_suite"],
            "ml_kem_pk" to payload["ml_kem_pk"],
            "ml_dsa_pk" to payload["ml_dsa_pk"],
            "zk_pub_y" to payload["zk_pub_y"],
            "issued_at" to payload["issued_at"],
            "valid_until" to payload["valid_until"],
            "parent_alg" to payload["parent_alg"],
        )
        val firewall = payload["endpoint_firewall"]
        if (firewall is JSONObject) base["endpoint_firewall"] = normalizePolicy(firewall)
        else if (firewall is Map<*, *>) {
            val obj = JSONObject()
            firewall.forEach { (k, v) -> obj.put(k.toString(), v) }
            base["endpoint_firewall"] = normalizePolicy(obj)
        }
        val ep = payload["ep_sha3"]
        if (ep != null && ep.toString().isNotBlank() && ep != false) base["ep_sha3"] = ep
        val spki = payload["parent_root_spki"]
        if (spki != null && spki.toString().isNotBlank()) base["parent_root_spki"] = spki
        for (key in additive) if (payload.containsKey(key) && payload[key] != null) base[key] = payload[key]
        return "$DELEGATION_LABEL\n${jsonStringify(base)}".toByteArray()
    }

    fun decodeSpki(text: String?, leaf: ByteArray): ByteArray {
        if (text.isNullOrBlank()) return leaf
        val clean = text.trim()
        return try {
            val body = if (clean.contains("BEGIN")) {
                clean.replace(Regex("-----BEGIN [^-]+-----"), "").replace(Regex("-----END [^-]+-----"), "").replace(Regex("\\s+"), "")
            } else clean
            if (body.matches(Regex("^[0-9a-fA-F]+$")) && body.length % 2 == 0) WrapRuntime.fromHex(body)
            else Base64.getDecoder().decode(body)
        } catch (_: Exception) {
            leaf
        }
    }

    fun verifyParentSig(alg: String, spki: ByteArray, message: ByteArray, signatureB64: String): Boolean {
        return try {
            val sig = Base64.getDecoder().decode(signatureB64)
            val name = alg.trim()
            when {
                name.equals("Ed25519", true) -> {
                    val key = KeyFactory.getInstance("Ed25519").generatePublic(X509EncodedKeySpec(spki))
                    Signature.getInstance("Ed25519").run { initVerify(key); update(message); verify(sig) }
                }
                name.equals("RSA-SHA256", true) -> {
                    val key = KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(spki))
                    Signature.getInstance("SHA256withRSA").run { initVerify(key); update(message); verify(sig) }
                }
                name.equals("ECDSA-SHA256", true) -> {
                    val key = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spki))
                    val derOk = Signature.getInstance("SHA256withECDSA").run { initVerify(key); update(message); verify(sig) }
                    if (derOk) true
                    else if (sig.size == 64) {
                        val converted = p1363ToDer(sig)
                        Signature.getInstance("SHA256withECDSA").run { initVerify(key); update(message); verify(converted) }
                    } else false
                }
                else -> false
            }
        } catch (_: Exception) {
            false
        }
    }

    private fun p1363ToDer(sig: ByteArray): ByteArray {
        fun intBytes(raw: ByteArray): ByteArray {
            var i = 0
            while (i < raw.size - 1 && raw[i] == 0.toByte()) i++
            val body = raw.copyOfRange(i, raw.size)
            return if (body[0] < 0) byteArrayOf(0) + body else body
        }
        val r = intBytes(sig.copyOfRange(0, 32))
        val s = intBytes(sig.copyOfRange(32, 64))
        val body = byteArrayOf(0x02, r.size.toByte()) + r + byteArrayOf(0x02, s.size.toByte()) + s
        return byteArrayOf(0x30, body.size.toByte()) + body
    }

    fun decodeKeyMaterial(text: String?): ByteArray? {
        if (text.isNullOrBlank()) return null
        val clean = text.trim()
        return try {
            if (clean.matches(Regex("^[0-9a-fA-F]+$")) && clean.length % 2 == 0) WrapRuntime.fromHex(clean)
            else Base64.getDecoder().decode(clean)
        } catch (_: Exception) {
            null
        }
    }

    private fun sortedUnique(values: List<String>): List<String> =
        values.map { it.trim().lowercase() }.filter { it.isNotEmpty() }.distinct().sorted()

    private fun sortedPorts(doc: JSONObject, key: String): List<Int> {
        val array = doc.optJSONArray(key) ?: return emptyList()
        return (0 until array.length()).map { array.optInt(it) }.filter { it in 1..65535 }.distinct().sorted()
    }

    fun jsonStrings(doc: JSONObject, key: String): List<String> {
        val array = doc.optJSONArray(key) ?: return emptyList()
        return (0 until array.length()).map { array.optString(it) }
    }
}
