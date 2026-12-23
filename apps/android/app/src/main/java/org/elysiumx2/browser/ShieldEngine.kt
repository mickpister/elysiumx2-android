package org.elysiumx2.browser

class DomainSuffixTrie {
    private class Node {
        val children = HashMap<String, Node>()
        var terminal = false
    }

    private val root = Node()

    fun add(domain: String) {
        val labels = domain.lowercase().trim('.').split('.').filter { it.isNotEmpty() }.reversed()
        var node = root
        for (label in labels) {
            node = node.children.getOrPut(label) { Node() }
        }
        node.terminal = true
    }

    fun matches(hostname: String): Boolean {
        val labels = hostname.lowercase().trim('.').split('.').filter { it.isNotEmpty() }.reversed()
        var node = root
        for (label in labels) {
            val next = node.children[label] ?: return node.terminal
            node = next
            if (node.terminal) return true
        }
        return node.terminal
    }
}

class ShieldEngine {
    private val trie = DomainSuffixTrie()
    private val patterns = mutableListOf("/ads/", "/pagead/", "/pixel", "/collect?", "/beacon", "/telemetry", "googleads.", "/gtm.js", "/analytics.js")
    private val tracking = mutableListOf("utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content", "fbclid", "gclid", "msclkid", "dclid")
    var blocked = 0
        private set
    var allowed = 0
        private set
    val byHost = mutableMapOf<String, Int>()
    var enabled = true

    init {
        listOf(
            "doubleclick.net", "googlesyndication.com", "googleadservices.com", "google-analytics.com",
            "googletagmanager.com", "facebook.net", "scorecardresearch.com", "adnxs.com", "adsrvr.org",
            "taboola.com", "outbrain.com", "criteo.com", "hotjar.com", "amazon-adsystem.com", "2mdn.net",
        ).forEach { trie.add(it) }
    }

    fun loadBlocklist(json: String) {
        val domains = org.json.JSONObject(json).getJSONArray("domains")
        for (i in 0 until domains.length()) trie.add(domains.getString(i))
        val pats = org.json.JSONObject(json).optJSONArray("urlPatterns")
        if (pats != null) {
            patterns.clear()
            for (i in 0 until pats.length()) patterns.add(pats.getString(i).lowercase())
        }
        val params = org.json.JSONObject(json).optJSONArray("trackingParams")
        if (params != null) {
            tracking.clear()
            for (i in 0 until params.length()) tracking.add(params.getString(i).lowercase())
        }
    }

    fun isBlockedHost(host: String): Boolean = trie.matches(host)

    fun shouldBlock(url: String): Boolean {
        if (!enabled) return false
        val host = hostOf(url) ?: return false
        if (trie.matches(host)) {
            blocked++
            byHost[host] = (byHost[host] ?: 0) + 1
            return true
        }
        val hay = url.lowercase()
        if (patterns.any { hay.contains(it) }) {
            blocked++
            byHost[host] = (byHost[host] ?: 0) + 1
            return true
        }
        allowed++
        return false
    }

    fun stripTracking(url: String): String {
        val qIndex = url.indexOf('?')
        if (qIndex < 0) return url
        val base = url.substring(0, qIndex)
        val fragmentSplit = url.substring(qIndex + 1).split('#', limit = 2)
        val kept = fragmentSplit[0].split('&').filter { part ->
            val name = part.substringBefore('=').lowercase()
            name.isNotEmpty() && name !in tracking
        }
        val rebuilt = if (kept.isEmpty()) base else base + "?" + kept.joinToString("&")
        return if (fragmentSplit.size > 1) rebuilt + "#" + fragmentSplit[1] else rebuilt
    }

    private fun hostOf(url: String): String? {
        val scheme = url.indexOf("://")
        if (scheme < 0) return null
        val rest = url.substring(scheme + 3)
        val hostPort = rest.substringBefore('/').substringBefore('?')
        val host = hostPort.substringBefore(':').lowercase()
        return host.ifEmpty { null }
    }
}
