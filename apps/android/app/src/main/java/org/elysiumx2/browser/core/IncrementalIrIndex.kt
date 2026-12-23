package org.elysiumx2.browser.core

import kotlin.math.ln
import kotlin.math.max

/**
 * Phase 3 IR core: incremental inverted index with true field-weighted BM25F.
 *
 * Fields: 0=title, 1=url/slug, 2=headings/metaKeywords, 3=metaDescription, 4=body.
 * Inserts/updates/removals touch only the postings of the affected document, so indexing is
 * O(document length) per insert instead of an O(N^2) corpus rebuild.
 */
class IncrementalIrIndex {
    companion object {
        const val F_TITLE = 0
        const val F_SLUG = 1
        const val F_HEADINGS = 2
        const val F_DESCRIPTION = 3
        const val F_BODY = 4
        const val FIELD_COUNT = 5
        val FIELD_WEIGHTS = doubleArrayOf(3.0, 2.0, 1.8, 1.2, 1.0)
        val FIELD_B = doubleArrayOf(0.6, 0.5, 0.6, 0.7, 0.75)
        const val K1 = 1.4

        private val STOP = setOf("a", "an", "the", "and", "or", "of", "to", "in", "on", "for", "is", "are", "how", "does", "do", "what", "which", "when")

        fun tokenize(text: String): List<String> = Regex("[A-Za-z][A-Za-z0-9'\\-]*|\\d+").findAll(text.lowercase()).map { it.value }.toList()

        fun stem(w: String): String {
            var s = w.lowercase()
            if (s.length > 4 && s.endsWith("ies")) return s.dropLast(3) + "y"
            for (suf in listOf("ing", "ed", "es", "s")) if (s.length > suf.length + 3 && s.endsWith(suf) && !s.endsWith("ss")) return s.dropLast(suf.length)
            return s
        }

        fun terms(text: String): List<String> = tokenize(text).filter { it !in STOP && it.length > 1 }.map { stem(it) }

        fun slugText(url: String): String = try {
            val u = java.net.URI(url)
            (u.host.orEmpty() + " " + u.path.orEmpty()).replace(Regex("[/._\\-]+"), " ")
        } catch (_: Exception) {
            url.replace(Regex("[/:._\\-]+"), " ")
        }
    }

    private class Entry(val fields: Array<Map<String, Int>>, val lengths: IntArray, val semantic: Map<String, Double>)

    private val lock = Any()
    private val entries = HashMap<String, Entry>()
    private val postings = HashMap<String, HashMap<String, IntArray>>() // term -> docId -> per-field tf
    private val fieldLengthTotals = LongArray(FIELD_COUNT)
    private var updates = 0L

    fun size(): Int = synchronized(lock) { entries.size }
    fun updateCount(): Long = synchronized(lock) { updates }

    fun fieldsFor(doc: Doc): Array<String> {
        val meta = if (UrlSanitizer.isSafeWebUrl(doc.url)) MetadataCorrelationEngine.metadataFor(doc.url) else null
        val text = doc.text
        val headings = if (meta != null && meta.headingsAndKeywords().isNotBlank()) meta.headingsAndKeywords() + " " + text.take(180) else text.take(180)
        val description = if (meta != null && meta.descriptionText().isNotBlank()) meta.descriptionText() else text.take(320)
        return arrayOf(
            doc.title + if (meta != null && meta.ogTitle.isNotBlank() && meta.ogTitle != doc.title) " " + meta.ogTitle else "",
            slugText(doc.url) + " " + doc.path.replace('/', ' '),
            headings,
            description,
            text,
        )
    }

    fun upsert(doc: Doc) = synchronized(lock) {
        removeLocked(doc.id)
        val fieldTexts = fieldsFor(doc)
        val fields = Array(FIELD_COUNT) { f -> terms(fieldTexts[f]).groupingBy { it }.eachCount() }
        val lengths = IntArray(FIELD_COUNT) { f -> tokenize(fieldTexts[f]).size }
        for (f in 0 until FIELD_COUNT) {
            fieldLengthTotals[f] += lengths[f].toLong()
            for ((t, tf) in fields[f]) {
                val p = postings.getOrPut(t) { HashMap() }
                val arr = p.getOrPut(doc.id) { IntArray(FIELD_COUNT) }
                arr[f] = tf
            }
        }
        val semTokens = terms(doc.title + " " + doc.title + " " + doc.text.take(2500))
        val sem = semTokens.groupingBy { it }.eachCount().mapValues { 1.0 + ln(it.value.toDouble()) }
        entries[doc.id] = Entry(fields, lengths, sem)
        updates++
    }

    fun remove(docId: String) = synchronized(lock) { removeLocked(docId) }

    private fun removeLocked(docId: String) {
        val old = entries.remove(docId) ?: return
        for (f in 0 until FIELD_COUNT) {
            fieldLengthTotals[f] -= old.lengths[f].toLong()
            for (t in old.fields[f].keys) {
                val p = postings[t] ?: continue
                p.remove(docId)
                if (p.isEmpty()) postings.remove(t)
            }
        }
    }

    /** Drop postings for documents no longer present (eviction / expiry) and add missing ones. */
    fun syncWith(docs: List<Doc>) = synchronized(lock) {
        val ids = docs.mapTo(HashSet()) { it.id }
        val stale = entries.keys.filter { it !in ids }
        for (id in stale) removeLocked(id)
        for (d in docs) if (!entries.containsKey(d.id)) {
            // upsert re-enters the same monitor safely (intrinsic locks are reentrant)
            upsert(d)
        }
    }

    fun documentFrequency(term: String): Int = synchronized(lock) { postings[term]?.size ?: 0 }

    fun candidates(queryTerms: Collection<String>): Set<String> = synchronized(lock) {
        val out = HashSet<String>()
        for (t in queryTerms) postings[t]?.keys?.let { out += it }
        out
    }

    /** Field-weighted BM25F score with per-field length normalization. */
    fun bm25f(docId: String, queryTerms: Collection<String>): Double = synchronized(lock) {
        val e = entries[docId] ?: return@synchronized 0.0
        val n = entries.size.coerceAtLeast(1)
        var score = 0.0
        for (t in queryTerms.toSet()) {
            val p = postings[t] ?: continue
            val tfFields = p[docId] ?: continue
            val df = p.size
            val idf = ln(1.0 + (n - df + 0.5) / (df + 0.5))
            var weighted = 0.0
            for (f in 0 until FIELD_COUNT) {
                val tf = tfFields[f]
                if (tf == 0) continue
                val avgLen = max(1.0, fieldLengthTotals[f].toDouble() / n)
                val norm = 1.0 - FIELD_B[f] + FIELD_B[f] * (e.lengths[f] / avgLen)
                weighted += FIELD_WEIGHTS[f] * tf / max(0.1, norm)
            }
            if (weighted > 0.0) score += idf * (weighted * (K1 + 1.0)) / (K1 + weighted)
        }
        score
    }

    /** Incremental semantic similarity: cosine over stored sublinear-TF vectors with corpus IDF. */
    fun semanticSimilarity(docId: String, queryTerms: Collection<String>): Double = synchronized(lock) {
        val e = entries[docId] ?: return@synchronized 0.0
        val n = entries.size.coerceAtLeast(1)
        val q = queryTerms.toSet()
        if (q.isEmpty() || e.semantic.isEmpty()) return@synchronized 0.0
        var dot = 0.0
        var qNorm = 0.0
        for (t in q) {
            val idf = ln(1.0 + n.toDouble() / ((postings[t]?.size ?: 0) + 0.5))
            qNorm += idf * idf
            val d = e.semantic[t] ?: continue
            dot += idf * idf * d
        }
        var dNorm = 0.0
        for ((t, w) in e.semantic) {
            val idf = ln(1.0 + n.toDouble() / ((postings[t]?.size ?: 0) + 0.5))
            dNorm += (w * idf) * (w * idf)
        }
        if (dot <= 0.0 || dNorm <= 0.0 || qNorm <= 0.0) 0.0 else (dot / (kotlin.math.sqrt(dNorm) * kotlin.math.sqrt(qNorm))).coerceIn(0.0, 1.0)
    }
}

object RankFusion {
    const val RRF_K = 60.0

    /** Reciprocal Rank Fusion over several ranked id lists; returns normalized scores in [0,1]. */
    fun reciprocalRankFusion(rankings: List<Pair<List<String>, Double>>, k: Double = RRF_K): Map<String, Double> {
        val fused = HashMap<String, Double>()
        var maxPossible = 0.0
        for ((ranking, weight) in rankings) {
            if (ranking.isEmpty() || weight <= 0.0) continue
            maxPossible += weight / (k + 1.0)
            ranking.forEachIndexed { idx, id ->
                fused[id] = (fused[id] ?: 0.0) + weight / (k + idx + 1.0)
            }
        }
        if (maxPossible <= 0.0) return fused
        return fused.mapValues { (it.value / maxPossible).coerceIn(0.0, 1.0) }
    }

    fun rankByScore(scores: Map<String, Double>): List<String> =
        scores.entries.filter { it.value > 0.0 }.sortedWith(compareByDescending<Map.Entry<String, Double>> { it.value }.thenBy { it.key }).map { it.key }

    /**
     * Non-starving per-shard weights for Capstone 56: every shard that holds candidates gets a
     * guaranteed floor share derived from its mean score, so no populated shard is zeroed out.
     */
    fun nonStarvingShardInputs(shardScores: List<List<Double>>): List<Double> {
        val raw = shardScores.map { s -> if (s.isEmpty()) 0.0 else 0.6 * s.max() + 0.4 * s.average() }
        val globalMax = raw.maxOrNull() ?: 0.0
        return shardScores.indices.map { i ->
            if (shardScores[i].isEmpty()) raw[i]
            else max(raw[i], 0.15 * globalMax + 1e-6)
        }
    }

    /** Safe min-max normalization of PageRank-style authority that never divides by zero or yields NaN. */
    fun safeNormalize(values: Map<String, Double>): Map<String, Double> {
        if (values.isEmpty()) return emptyMap()
        val finite = values.mapValues { if (it.value.isFinite()) it.value else 0.0 }
        val mn = finite.values.minOrNull() ?: 0.0
        val mx = finite.values.maxOrNull() ?: 0.0
        val range = mx - mn
        if (range <= 1e-12) return finite.mapValues { if (mx > 0.0) 1.0 else 0.0 }
        return finite.mapValues { ((it.value - mn) / range).coerceIn(0.0, 1.0) }
    }
}
