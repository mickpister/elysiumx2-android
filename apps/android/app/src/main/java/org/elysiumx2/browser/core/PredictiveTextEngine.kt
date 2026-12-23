package org.elysiumx2.browser.core

import java.util.concurrent.atomic.AtomicLong
import kotlin.math.min

/** A ranked, 100%-local predictive completion for the omnibox. */
data class Prediction(
    val text: String,
    val inlineSuffix: String,
    val type: String, // "query" | "url" | "history" | "refinement" | "phrase"
    val score: Double,
    val sourceDomain: String?,
)

/**
 * 100%-local real-time predictive text engine.
 * PrefixTrie + bigram/trigram phrase completion + fuzzy prefix matching over harvested metadata,
 * the keyword-correlation ledger, and non-private search history. Performs ZERO network calls.
 */
class PredictiveTextEngine {
    class PrefixTrie {
        class Node {
            val children = HashMap<Char, Node>()
            val terminals = ArrayList<Int>() // phrase ids whose full text ends here
            val passing = ArrayList<Int>()   // phrase ids passing through (bounded)
        }

        val root = Node()
        private val passingCap = 64

        fun insert(phrase: String, id: Int) {
            var node = root
            for (ch in phrase) {
                node = node.children.getOrPut(ch) { Node() }
                if (node.passing.size < passingCap) node.passing += id
            }
            node.terminals += id
        }

        fun nodeFor(prefix: String): Node? {
            var node = root
            for (ch in prefix) node = node.children[ch] ?: return null
            return node
        }

        fun completions(prefix: String): List<Int> = nodeFor(prefix)?.passing?.toList() ?: emptyList()

        /** Fuzzy prefix: completions reachable with at most one edit (substitution, insertion, deletion, transposition). */
        fun fuzzyCompletions(prefix: String): Set<Int> {
            val out = HashSet<Int>()
            if (prefix.length < 3) return out
            val variants = HashSet<String>()
            for (i in prefix.indices) {
                variants += prefix.removeRange(i, i + 1)
                if (i < prefix.length - 1) {
                    val c = prefix.toCharArray()
                    val t = c[i]; c[i] = c[i + 1]; c[i + 1] = t
                    variants += String(c)
                }
            }
            for (v in variants) nodeFor(v)?.passing?.let { out += it }
            // substitution: explore sibling branches at each position
            for (i in prefix.indices) {
                val base = nodeFor(prefix.substring(0, i)) ?: break
                for ((ch, child) in base.children) {
                    if (ch == prefix[i]) continue
                    var node: Node? = child
                    for (j in i + 1 until prefix.length) {
                        node = node?.children?.get(prefix[j])
                        if (node == null) break
                    }
                    node?.passing?.let { out += it }
                }
            }
            // insertion in typed text: allow one extra char between prefix chars
            for (i in 1..prefix.length) {
                val base = nodeFor(prefix.substring(0, i)) ?: continue
                for ((_, child) in base.children) {
                    var node: Node? = child
                    for (j in i until prefix.length) {
                        node = node?.children?.get(prefix[j])
                        if (node == null) break
                    }
                    node?.passing?.let { out += it }
                }
            }
            return out
        }
    }

    private data class Phrase(val display: String, val norm: String, var weight: Double, var domain: String?, var type: String, var uses: Int)

    private val lock = Any()
    private var trie = PrefixTrie()
    private val phrases = ArrayList<Phrase>()
    private val phraseIndex = HashMap<String, Int>()
    private val bigrams = HashMap<String, HashMap<String, Int>>()
    private val trigrams = HashMap<String, HashMap<String, Int>>()
    private val networkCalls = AtomicLong(0)
    @Volatile private var dirty = true
    @Volatile private var lastLookupMicros = 0L

    fun networkCallCount(): Long = networkCalls.get()
    fun lastLookupMicros(): Long = lastLookupMicros
    fun phraseCount(): Int = synchronized(lock) { phrases.size }

    fun markDirty() { dirty = true }

    private fun normalize(s: String): String = s.lowercase().replace(Regex("\\s+"), " ").trim()

    private fun cleanDisplay(s: String): String = s.replace(Regex("\\s+"), " ").trim().take(90)

    private fun looksLikeUrl(s: String): Boolean {
        val t = s.trim().lowercase()
        return t.startsWith("http://") || t.startsWith("https://") || t.startsWith("gopher://") ||
            (!t.contains(' ') && Regex("^[a-z0-9-]+(\\.[a-z0-9-]+)+(/.*)?$").matches(t))
    }

    private fun addPhraseLocked(text: String, weight: Double, domain: String?, type: String) {
        val display = cleanDisplay(text)
        val norm = normalize(display)
        if (norm.length < 2 || norm.length > 90) return
        val existing = phraseIndex[norm]
        if (existing != null) {
            val p = phrases[existing]
            p.weight = maxOf(p.weight, weight) + 0.05
            if (p.domain == null && domain != null) p.domain = domain
            if (type == "history") p.type = "history"
            return
        }
        phraseIndex[norm] = phrases.size
        phrases += Phrase(display, norm, weight, domain, type, 0)
        val toks = norm.split(' ').filter { it.isNotBlank() }
        for (i in 0 until toks.size - 1) {
            bigrams.getOrPut(toks[i]) { HashMap() }.merge(toks.subList(i + 1, min(toks.size, i + 4)).joinToString(" "), 1, Int::plus)
        }
        for (i in 0 until toks.size - 2) {
            trigrams.getOrPut(toks[i] + " " + toks[i + 1]) { HashMap() }.merge(toks.subList(i + 2, min(toks.size, i + 5)).joinToString(" "), 1, Int::plus)
        }
    }

    fun addPhrase(text: String, weight: Double = 1.0, domain: String? = null, type: String = "phrase", privateMode: Boolean = false) {
        if (privateMode) return // Private Mode never persists typed queries into the trie
        synchronized(lock) {
            addPhraseLocked(text, weight, domain, type)
            dirty = true
        }
    }

    fun addPhrases(items: List<Pair<String, Double>>, domain: String?) {
        synchronized(lock) {
            for ((t, w) in items) addPhraseLocked(t, w, domain, "phrase")
            dirty = true
        }
    }

    /** Record a finalized non-private search or visited URL for future prediction. */
    fun recordHistory(text: String, privateMode: Boolean) {
        if (privateMode) return
        val t = cleanDisplay(text)
        if (t.length < 2) return
        synchronized(lock) {
            addPhraseLocked(t, 1.5, if (looksLikeUrl(t)) UrlSanitizer.normalizedHost(if (t.contains("://")) t else "https://$t") else null, "history")
            phraseIndex[normalize(t)]?.let { phrases[it].uses += 1 }
            dirty = true
        }
    }

    fun recordVisitedUrl(url: String, title: String?, privateMode: Boolean) {
        if (privateMode) return
        if (!UrlSanitizer.isSafeWebUrl(url)) return
        val host = UrlSanitizer.normalizedHost(url)
        synchronized(lock) {
            if (host.isNotBlank()) addPhraseLocked(host, 1.1, host, "url")
            if (!title.isNullOrBlank()) addPhraseLocked(title, 0.9, host, "phrase")
            dirty = true
        }
    }

    /** Rebuild from local stores: harvested metadata, ledger keywords, search history and indexed docs. */
    fun rebuildFromLocalStores(core: ElysiumCore?) {
        val vocab = MetadataCorrelationEngine.predictiveVocabulary()
        val docs = core?.snapshotOrganicDocs().orEmpty()
        synchronized(lock) {
            for ((text, w, domain) in vocab) addPhraseLocked(text, w, domain, "phrase")
            for (d in docs) {
                val host = if (UrlSanitizer.isSafeWebUrl(d.url)) UrlSanitizer.normalizedHost(d.url) else null
                addPhraseLocked(d.title, 0.8 + 0.4 * d.authority, host, "phrase")
            }
            rebuildTrieLocked()
        }
    }

    private fun rebuildTrieLocked() {
        val t = PrefixTrie()
        for ((id, p) in phrases.withIndex()) {
            t.insert(p.norm, id)
            // word-level suffixes so "money" completes "how to make money"
            var idx = p.norm.indexOf(' ')
            var guard = 0
            while (idx >= 0 && guard < 8) {
                t.insert(p.norm.substring(idx + 1), id)
                idx = p.norm.indexOf(' ', idx + 1)
                guard++
            }
        }
        trie = t
        dirty = false
    }

    private fun scoreOf(p: Phrase, typed: String, exact: Boolean, fuzzy: Boolean): Double {
        var s = p.weight
        if (p.norm.startsWith(typed)) s += 1.5
        if (p.type == "history") s += 0.8 + 0.2 * min(p.uses, 5)
        if (p.type == "url") s += 0.3
        if (!exact) s -= 0.6
        if (fuzzy) s -= 1.0
        s += 0.4 / (1.0 + p.norm.length / 30.0)
        return s
    }

    /**
     * Ranked completions for the current omnibox text. Purely local; target latency < 5 ms.
     */
    fun predict(input: String, limit: Int = 6, privateMode: Boolean = false): List<Prediction> {
        val started = System.nanoTime()
        try {
            val rawTyped = input.lowercase()
            val typed = normalize(input)
            if (typed.isEmpty()) return emptyList()
            if (dirty) synchronized(lock) { if (dirty) rebuildTrieLocked() }
            val t = trie
            val out = LinkedHashMap<String, Prediction>()
            fun offer(p: Prediction) {
                val key = normalize(p.text)
                if (key == typed && p.type != "refinement") return
                val prev = out[key]
                if (prev == null || p.score > prev.score) out[key] = p
            }
            fun suffixFor(candidateNorm: String): String =
                if (candidateNorm.startsWith(rawTyped.trimStart()) && candidateNorm.length > rawTyped.trimStart().length) candidateNorm.substring(rawTyped.trimStart().length)
                else if (candidateNorm.startsWith(typed) && candidateNorm.length > typed.length) candidateNorm.substring(typed.length) else ""

            synchronized(lock) {
                // 1. Prefix completions (full phrase or word-suffix)
                for (id in t.completions(typed)) {
                    val p = phrases[id]
                    val type = when {
                        p.type == "history" -> "history"
                        p.type == "url" || looksLikeUrl(p.display) -> "url"
                        else -> "query"
                    }
                    offer(Prediction(p.display, suffixFor(p.norm), type, scoreOf(p, typed, exact = true, fuzzy = false), p.domain))
                }

                val toks = typed.split(' ').filter { it.isNotBlank() }
                val endsWithSpace = rawTyped.endsWith(" ")

                // 2. Next-word / phrase completion from bigram & trigram models (auto-adjust while typing)
                if (toks.isNotEmpty()) {
                    val base = if (endsWithSpace) typed else toks.dropLast(1).joinToString(" ")
                    val partial = if (endsWithSpace) "" else toks.last()
                    val contextLast = if (endsWithSpace) toks.lastOrNull() else toks.getOrNull(toks.size - 2)
                    val contextTwo = if (endsWithSpace) {
                        if (toks.size >= 2) toks[toks.size - 2] + " " + toks.last() else null
                    } else if (toks.size >= 3) toks[toks.size - 3] + " " + toks[toks.size - 2] else null
                    val options = LinkedHashMap<String, Int>()
                    if (contextTwo != null) trigrams[contextTwo]?.forEach { (k, v) -> options.merge(k, v * 2, Int::plus) }
                    if (contextLast != null) bigrams[contextLast]?.forEach { (k, v) -> options.merge(k, v, Int::plus) }
                    for ((cont, c) in options) {
                        if (partial.isNotEmpty() && !cont.startsWith(partial)) continue
                        if (partial.isNotEmpty() && cont == partial) continue
                        val full = (if (base.isBlank()) "" else "$base ") + cont
                        if (full == typed) continue
                        offer(Prediction(full, suffixFor(full), "refinement", 1.2 + 0.25 * min(c, 8) + (if (partial.isNotEmpty()) 0.3 else 0.0), null))
                    }
                    // complete the partial last word from the trie, appended to the typed prefix
                    if (partial.length >= 1 && !endsWithSpace && toks.size >= 2) {
                        for (id in t.completions(partial).take(24)) {
                            val p = phrases[id]
                            val firstWords = p.norm
                            // Use only the matched word (plus its own continuation) so the typed prefix is never duplicated.
                            val matchedWord = firstWords.split(' ').first()
                            val full = toks.dropLast(1).joinToString(" ") + " " + matchedWord
                            if (normalize(full) == typed) continue
                            offer(Prediction(full, suffixFor(normalize(full)), "refinement", 0.9 + 0.3 * p.weight, p.domain))
                        }
                    }
                }

                // 3. Fuzzy prefix matching (typo tolerance) when exact matches are thin
                if (out.size < limit && typed.length >= 3) {
                    val lastTok = toks.lastOrNull() ?: typed
                    val fuzzyIds = if (toks.size <= 1) t.fuzzyCompletions(typed) else t.fuzzyCompletions(lastTok)
                    for (id in fuzzyIds.take(40)) {
                        val p = phrases[id]
                        val typedPrefix = toks.dropLast(1).joinToString(" ")
                        val text = when {
                            toks.size <= 1 -> p.display
                            // Phrase already carries the typed prefix (or matched on a word inside it): never duplicate the prefix.
                            p.norm.startsWith(typedPrefix) -> p.display
                            p.norm.split(' ').first().let { lastTok.startsWith(it.take(2)) || it.startsWith(lastTok.take(2)) } -> typedPrefix + " " + p.norm.split(' ').first()
                            else -> p.display
                        }
                        offer(Prediction(text, "", if (looksLikeUrl(p.display)) "url" else "query", scoreOf(p, typed, exact = false, fuzzy = true), p.domain))
                    }
                }
            }
            return out.values.sortedByDescending { it.score }.take(limit)
        } finally {
            lastLookupMicros = (System.nanoTime() - started) / 1000
        }
    }

    /** Best inline completion suffix for ghost-text preview, or empty. */
    fun inlineCompletion(input: String, privateMode: Boolean = false): String =
        predict(input, limit = 6, privateMode = privateMode).firstOrNull { it.inlineSuffix.isNotEmpty() }?.inlineSuffix.orEmpty()
}

object PredictiveTextRuntime {
    val engine = PredictiveTextEngine()
}
