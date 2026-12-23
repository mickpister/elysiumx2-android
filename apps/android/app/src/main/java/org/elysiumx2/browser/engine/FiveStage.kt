package org.elysiumx2.browser.engine

import kotlin.math.abs
import kotlin.math.ln
import kotlin.math.max
import kotlin.math.min
import kotlin.math.sqrt

data class NumberHit(val value: Double, val text: String, val unit: String, val year: Boolean, val date: Boolean)
data class TimeFeatures(
    val months: List<Int>,
    val years: List<Int>,
    val markers: List<String>,
    val hasTime: Boolean,
)
data class Element(
    val id: String,
    val text: String,
    val kind: String,
    val source: String,
    val roles: List<String>,
    val parent: String?,
    val tokens: List<String>,
    val terms: Set<String>,
    val entities: Set<String>,
    val numbers: List<NumberHit>,
    val time: TimeFeatures,
    val negated: Boolean,
)
data class PairFeatures(
    val correlation: Double,
    val disparity: Double,
    val conflict: Double,
    val sharedTerms: List<String>,
    val contradiction: Boolean,
    val reasons: List<String>,
    val numeric: List<String>,
    val temporal: List<String>,
    val antonyms: List<String>,
)
data class GridCell(
    val cell: String,
    val stage: String,
    val dimension: String,
    val elements: List<String>,
    val correlation: Double,
    val disparity: Double,
    val mass: Double,
    val micro: Map<String, Double>,
    val subCells: Int,
)
data class FluxResult(val state: List<Double>, val iterations: Int, val delta: Double, val converged: Boolean)
data class Interpretation(val id: String, val kind: String, val text: String, val weightAfter: Double)
data class FiveStageResult(
    val elements: List<Element>,
    val pairs: Map<String, PairFeatures>,
    val correlationMatrix: List<List<Double>>,
    val contradictions: List<String>,
    val disparities: List<String>,
    val grid: List<GridCell>,
    val rotations: Int,
    val flux: List<FluxResult>,
    val interpretations: List<Interpretation>,
    val collapsed: String,
    val stageScores: Map<String, Double>,
)

object Nlp {
    val stop = setOf(
        "a","an","the","and","or","but","if","then","of","to","in","on","at","by","for","from","with","as","is","are","was","were","be","been","do","does","did","have","has","had","will","would","can","could","may","might","must","i","you","he","she","it","we","they","this","that","these","those","what","which","who","when","where","why","how","not","no","also","very","just",
    )
    val negations = setOf("not","no","never","none","cannot","nothing","without","isn't","aren't","don't","doesn't","didn't","can't")
    val antonyms = listOf(
        "increase" to "decrease", "higher" to "lower", "more" to "less", "enable" to "disable", "enabled" to "disabled",
        "allow" to "forbid", "open" to "closed", "start" to "stop", "before" to "after", "always" to "never",
        "true" to "false", "safe" to "unsafe", "possible" to "impossible", "valid" to "invalid", "fast" to "slow",
        "include" to "exclude", "accept" to "reject", "present" to "absent", "compatible" to "incompatible",
    )
    val months = mapOf("january" to 1, "february" to 2, "march" to 3, "april" to 4, "may" to 5, "june" to 6, "july" to 7, "august" to 8, "september" to 9, "october" to 10, "november" to 11, "december" to 12)

    fun stem(word: String): String {
        var w = word.lowercase().trim('\'', '-')
        if (w.length > 4 && w.endsWith("ies")) return w.dropLast(3) + "y"
        for (suf in listOf("ing", "ed", "es", "s")) {
            if (w.length > suf.length + 3 && w.endsWith(suf) && !w.endsWith("ss")) return w.dropLast(suf.length)
        }
        return w
    }

    fun tokenize(text: String): List<String> =
        Regex("[A-Za-z][A-Za-z0-9'\\-]*|\\d+(?:[.,]\\d+)*%?").findAll(text.replace('\u2019', '\'')).map { it.value.lowercase() }.toList()

    fun contentTerms(tokens: List<String>): Set<String> =
        tokens.filter { it !in stop && it !in negations && it.length > 1 }.map { stem(it) }.toSet()

    fun splitSentences(text: String): List<String> =
        text.replace("\r", "\n").split("\n").flatMap { line ->
            line.trim().replace(Regex("^\\s*(?:[-*•]|\\d+[.)])\\s+"), "").split(Regex("(?<=[.!?])\\s+(?=[\"'(\\[A-Z0-9])"))
        }.map { it.trim() }.filter { it.isNotEmpty() }

    fun splitClauses(sentence: String): List<String> {
        val parts = sentence.split(Regex("\\s*(?:;|—|--)\\s*|\\s*,\\s+(?=(?:but|and|or|yet|so|because|although|though|while|whereas|if|unless|however|which|who)\\b)\\s*|\\s+\\b(?:but|because|although|though|whereas|unless|however)\\b\\s+", RegexOption.IGNORE_CASE))
            .map { it.trim(' ', ',') }.filter { it.isNotEmpty() }
        return if (parts.size > 1) parts else emptyList()
    }

    fun classify(text: String, source: String): Pair<String, List<String>> {
        val roles = mutableListOf<String>()
        val question = source != "candidate" && (text.trimEnd().endsWith("?") || Regex("^\\s*(who|what|when|where|why|how|which|is|are|do|does|can|could|should)\\b", RegexOption.IGNORE_CASE).containsMatchIn(text))
        val constraint = Regex("\\b(must|shall|should|need to|required|only|never|cannot|can't|at least|at most)\\b", RegexOption.IGNORE_CASE).containsMatchIn(text)
        val kind = when {
            source == "candidate" -> "candidate"
            question -> "question"
            constraint -> "constraint"
            source == "context" -> "context"
            else -> "claim"
        }
        if (question) roles += "question"
        if (constraint) roles += "constraint"
        val toks = tokenize(text)
        if (toks.any { it in negations || it.endsWith("n't") }) roles += "negated"
        if (extractTime(text).hasTime) roles += "temporal"
        if (extractNumbers(text).isNotEmpty()) roles += "numeric"
        return kind to roles
    }

    fun extractNumbers(text: String): List<NumberHit> {
        val out = mutableListOf<NumberHit>()
        val re = Regex("(?<num>\\d+(?:,\\d{3})*(?:\\.\\d+)?)\\s?(?<unit>[A-Za-z]+)?")
        for (m in re.findAll(text.lowercase())) {
            val raw = m.groups["num"]!!.value
            val value = raw.replace(",", "").toDouble()
            val unit = m.groups["unit"]?.value ?: ""
            val year = Regex("^(19|20)\\d{2}$").matches(raw)
            out += NumberHit(value, m.value.trim(), if (unit in setOf("second", "seconds", "minute", "minutes", "hour", "hours", "day", "days")) "time" else stem(unit), year, false)
        }
        return out
    }

    fun extractTime(text: String): TimeFeatures {
        val toks = tokenize(text)
        val monthsFound = toks.mapNotNull { months[it] }.distinct().sorted()
        val years = extractNumbers(text).filter { it.year }.map { it.value.toInt() }.distinct().sorted()
        val markers = toks.filter { it in setOf("before", "after", "during", "until", "since", "today", "tomorrow") }.distinct()
        return TimeFeatures(monthsFound, years, markers, monthsFound.isNotEmpty() || years.isNotEmpty() || markers.isNotEmpty())
    }

    fun extractEntities(text: String): Set<String> {
        val ents = mutableSetOf<String>()
        for (m in Regex("\\b([A-Z][\\w\\-]*(?:\\s+[A-Z][\\w\\-]*)*)\\b").findAll(text)) ents += m.value.lowercase()
        for (m in Regex("\\b[A-Z]{2,}\\b").findAll(text)) ents += m.value.lowercase()
        return ents
    }
}

object FiveStage {
    val stages = listOf("Perceive", "Integrate", "Reason", "Generate", "Reflect")
    val dimensions = listOf("Semantic", "Temporal", "Contextual", "Relational", "Uncertainty")

    fun integrate(inquiry: String, context: String, evidence: List<String>, depth: Int = 2): FiveStageResult {
        val elements = decompose(inquiry, context, evidence)
        val pairs = buildPairs(elements)
        val matrix = correlationMatrix(elements, pairs)
        val contradictions = findContradictions(elements, pairs)
        val disparities = disparities(elements, pairs)
        val fluxRuns = mutableListOf<FluxResult>()
        var firstGrid: List<GridCell> = emptyList()
        val stageAcc = mutableMapOf<String, MutableList<Double>>()
        for (rot in 0 until 5) {
            val grid = buildGrid(elements, pairs, depth.coerceIn(1, 4), rot)
            if (rot == 0) firstGrid = grid
            val state0 = grid.map { if (it.elements.isNotEmpty()) it.correlation * (1 - 0.5 * it.disparity) * min(1.0, it.mass) else 0.0 }
            val coupling = cellCoupling(grid, pairs)
            val flux = hyperFlux(state0, coupling)
            fluxRuns += flux
            for (s in 0 until 5) {
                val score = (0 until 5).map { d -> flux.state[s * 5 + d] }.average()
                stageAcc.getOrPut(stages[s]) { mutableListOf() }.add(score)
            }
        }
        val stageScores = stageAcc.mapValues { it.value.average() }
        val interpretations = quantumLike(elements, contradictions, stageScores)
        return FiveStageResult(
            elements, pairs, matrix, contradictions, disparities, firstGrid, 5, fluxRuns,
            interpretations, interpretations.maxByOrNull { it.weightAfter }?.text ?: inquiry, stageScores,
        )
    }

    fun decompose(inquiry: String, context: String, evidence: List<String>): List<Element> {
        val elements = mutableListOf<Element>()
        fun add(text: String, kind: String, source: String, parent: String?, roles: List<String>) {
            val toks = Nlp.tokenize(text)
            elements += Element(
                "E${(elements.size + 1).toString().padStart(2, '0')}",
                text, kind, source, roles.distinct().sorted(), parent, toks, Nlp.contentTerms(toks),
                Nlp.extractEntities(text), Nlp.extractNumbers(text), Nlp.extractTime(text),
                toks.any { it in Nlp.negations || it.endsWith("n't") },
            )
        }
        for ((source, block) in listOf("inquiry" to inquiry, "context" to context)) {
            for (sent in Nlp.splitSentences(block)) {
                val (kind, roles) = Nlp.classify(sent, source)
                val parentId = "E${(elements.size + 1).toString().padStart(2, '0')}"
                add(sent, kind, source, null, roles)
                for (clause in Nlp.splitClauses(sent)) {
                    val (ck, cr) = Nlp.classify(clause, source)
                    add(clause, if (ck == "claim") "clause" else ck, source, parentId, cr + "clause")
                }
            }
        }
        evidence.forEachIndexed { i, text -> add(text, "evidence", "evidence", null, listOf("evidence", "V$i")) }
        return elements.take(160)
    }

    fun buildPairs(elements: List<Element>): Map<String, PairFeatures> {
        val vectors = tfidf(elements)
        val disputed = disputedValues(elements)
        val pairs = mutableMapOf<String, PairFeatures>()
        for (i in elements.indices) for (j in i + 1 until elements.size) {
            pairs[key(elements[i].id, elements[j].id)] = pairFeatures(elements[i], elements[j], vectors[i], vectors[j], disputed)
        }
        return pairs
    }

    fun correlationMatrix(elements: List<Element>, pairs: Map<String, PairFeatures>): List<List<Double>> {
        return elements.indices.map { i ->
            elements.indices.map { j ->
                if (i == j) 1.0 else pairs[key(elements[i].id, elements[j].id)]?.correlation ?: 0.0
            }
        }
    }

    fun pairFeatures(a: Element, b: Element, va: Map<String, Double>, vb: Map<String, Double>, disputed: Set<Double>): PairFeatures {
        val shared = a.terms.filter { it in b.terms }.sorted()
        val jac = jaccard(a.terms, b.terms)
        val cos = max(0.0, cosine(va, vb))
        val cont = if (a.terms.isNotEmpty() && b.terms.isNotEmpty()) shared.size.toDouble() / min(a.terms.size, b.terms.size) else 0.0
        val topical = max(cos, max(jac, 0.6 * cont))
        val related = topical >= 0.2 || shared.isNotEmpty() || a.entities.any { it in b.entities }
        val reasons = mutableListOf<String>()
        val numeric = if (related) numericConflicts(a, b) else emptyList()
        val temporal = if (related) temporalConflicts(a, b) else emptyList()
        val ants = if (related && a.kind != "question" && b.kind != "question") antonymHits(a, b) else emptyList()
        if (a.negated != b.negated && topical >= 0.3 && shared.isNotEmpty() && a.kind != "question" && b.kind != "question") {
            reasons += "negation mismatch on shared content"
        }
        val keptNumeric = numeric.filter { hit ->
            val values = a.numbers + b.numbers
            !(a.source == "candidate" || b.source == "candidate") || values.none { n -> disputed.any { abs(n.value - it) < 1e-6 } }
        }
        if (keptNumeric.isNotEmpty()) reasons += "numeric conflict"
        val proposal = isProposal(a) || isProposal(b)
        val temporalConflict = if (temporal.isNotEmpty() && proposal) emptyList() else temporal
        if (temporalConflict.isNotEmpty()) reasons += "temporal conflict"
        if (ants.isNotEmpty() && topical >= 0.15) reasons += "antonym pair: ${ants.joinToString()}"
        var corr = 0.4 * cos + 0.25 * jac + 0.15 * jaccard(a.entities, b.entities) + 0.2 * if (related) cont else 0.0
        if (a.parent == b.id || b.parent == a.id) corr = max(corr, 0.5 + 0.5 * cont)
        corr = min(1.0, corr)
        var conflict = 0.0
        if (reasons.any { it.startsWith("negation") }) conflict += 0.6
        if (keptNumeric.isNotEmpty()) conflict += 0.5
        if (temporalConflict.isNotEmpty()) conflict += 0.5
        if (ants.isNotEmpty() && topical >= 0.15) conflict += 0.4
        conflict = min(1.0, conflict)
        val structural = a.parent == b.id || b.parent == a.id
        val disp = min(1.0, max(conflict, if (structural) 0.0 else 0.5 * (1 - topical)))
        return PairFeatures(corr, disp, conflict, shared, reasons.isNotEmpty(), reasons, keptNumeric, temporal, ants)
    }

    fun unitsCompatible(a: NumberHit, b: NumberHit): Boolean {
        if (a.unit == b.unit) return true
        val generic = setOf("", "count", "number")
        return a.unit in generic || b.unit in generic
    }

    fun numericConflicts(a: Element, b: Element): List<String> {
        val out = mutableListOf<String>()
        for (na in a.numbers) for (nb in b.numbers) {
            if (na.year != nb.year || na.date || nb.date) continue
            if (!unitsCompatible(na, nb)) continue
            if (abs(na.value - nb.value) > 1e-9 && (a.terms.any { it in b.terms } || na.unit.isNotEmpty())) {
                out += "${na.text} vs ${nb.text}"
            }
        }
        return out
    }

    fun internalNumericConflicts(el: Element): List<String> {
        val nums = el.numbers.filter { !it.year && !it.date }
        val out = mutableListOf<String>()
        for (i in nums.indices) for (j in i + 1 until nums.size) {
            if (unitsCompatible(nums[i], nums[j]) && abs(nums[i].value - nums[j].value) > 1e-9) out += "${nums[i].text} vs ${nums[j].text}"
        }
        return out
    }

    fun temporalConflicts(a: Element, b: Element): List<String> {
        if (a.terms.none { it in b.terms }) return emptyList()
        val out = mutableListOf<String>()
        if (a.time.months.isNotEmpty() && b.time.months.isNotEmpty() && a.time.months.none { it in b.time.months }) out += "month"
        if (a.time.years.isNotEmpty() && b.time.years.isNotEmpty() && a.time.years.none { it in b.time.years }) out += "year"
        if ((a.time.markers.contains("before") && b.time.markers.contains("after")) || (a.time.markers.contains("after") && b.time.markers.contains("before"))) out += "ordering"
        return out
    }

    fun antonymHits(a: Element, b: Element): List<String> {
        val ta = (a.tokens + a.tokens.map { Nlp.stem(it) }).toSet()
        val tb = (b.tokens + b.tokens.map { Nlp.stem(it) }).toSet()
        return Nlp.antonyms.mapNotNull { (x, y) ->
            val ax = x in ta || Nlp.stem(x) in ta
            val ay = y in ta || Nlp.stem(y) in ta
            val bx = x in tb || Nlp.stem(x) in tb
            val by = y in tb || Nlp.stem(y) in tb
            if ((ax && by) || (ay && bx)) if ((ax && ay) || (bx && by)) null else "$x/$y" else null
        }
    }

    fun isProposal(el: Element) = el.source == "candidate" || el.kind == "question" || el.tokens.any { it in setOf("should", "could", "would", "propose", "suggest", "option") }

    fun disputedValues(elements: List<Element>): Set<Double> {
        val vals = mutableSetOf<Double>()
        for (el in elements) if (el.kind != "entity" && el.kind != "clause" && internalNumericConflicts(el).isNotEmpty()) {
            el.numbers.filter { !it.year && !it.date }.forEach { vals += it.value }
        }
        return vals
    }

    fun findContradictions(elements: List<Element>, pairs: Map<String, PairFeatures>): List<String> {
        val out = mutableListOf<String>()
        for (el in elements) {
            val internal = if (el.kind != "entity" && el.kind != "clause") internalNumericConflicts(el) else emptyList()
            if (internal.isNotEmpty()) out += "numeric conflict within one statement: ${internal.joinToString()}"
        }
        for ((_, pair) in pairs) if (pair.contradiction) out += pair.reasons.joinToString()
        return out
    }

    fun disparities(elements: List<Element>, pairs: Map<String, PairFeatures>, topK: Int = 8): List<String> {
        val byId = elements.associateBy { it.id }
        return pairs.entries.mapNotNull { (k, p) ->
            val (a, b) = k.split("|")
            val ea = byId[a] ?: return@mapNotNull null
            val eb = byId[b] ?: return@mapNotNull null
            if (ea.parent == eb.id || eb.parent == ea.id) null else Triple(p.conflict, p.disparity, "$a/$b")
        }.sortedWith(compareByDescending<Triple<Double, Double, String>> { it.first }.thenByDescending { it.second }).take(topK).map { it.third }
    }

    fun buildGrid(elements: List<Element>, pairs: Map<String, PairFeatures>, depth: Int, rot: Int, level: Int = 0): List<GridCell> {
        val cells = mutableListOf<GridCell>()
        for (s in 0 until 5) for (d in 0 until 5) {
            val members = elements.mapNotNull { el ->
                val aff = assign(el, rot)
                val w = aff[s to d] ?: return@mapNotNull null
                el to w
            }
            val scored = scoreCell(members, pairs)
            var sub = 0
            var corr = scored.correlation
            var disp = scored.disparity
            if (level + 1 < depth && members.size >= 3) {
                val child = buildGrid(members.map { it.first }, pairs, depth, rot, level + 1)
                sub = child.size + child.sumOf { it.subCells }
                val kids = child.filter { it.mass > 0 }
                if (kids.isNotEmpty() && members.size > 1) {
                    corr = 0.7 * corr + 0.3 * kids.map { it.correlation }.average()
                    disp = 0.7 * disp + 0.3 * kids.map { it.disparity }.average()
                }
            }
            cells += GridCell("${stages[s]}·${dimensions[d]}", stages[s], dimensions[d], members.map { it.first.id }, corr, disp, scored.mass, scored.micro, sub)
        }
        return cells
    }

    fun stageAffinity(el: Element): List<Double> {
        val roles = el.roles.toSet()
        val p = 0.3 + (if (el.kind == "entity") 0.6 else 0.0) + (if (el.kind == "claim" || el.kind == "context") 0.3 else 0.0) + (if ("question" in roles) 0.2 else 0.0)
        val integ = 0.2 + (if (el.kind == "clause") 0.4 else 0.0) + (if (el.source == "context") 0.4 else 0.0)
        val reason = 0.2 + (if ("negated" in roles) 0.4 else 0.0) + (if ("numeric" in roles) 0.2 else 0.0)
        val gen = 0.15 + (if (el.kind == "candidate") 0.9 else 0.0) + (if ("question" in roles) 0.5 else 0.0)
        val refl = 0.15 + (if ("constraint" in roles) 0.7 else 0.0)
        return norm(listOf(p, integ, reason, gen, refl))
    }

    fun dimensionAffinity(el: Element): List<Double> {
        val roles = el.roles.toSet()
        val sem = 0.4 + 0.05 * min(el.terms.size, 8)
        val tmp = 0.05 + if (el.time.hasTime) 0.9 else 0.0
        val ctx = 0.15 + if (el.source == "context") 0.5 else 0.0
        val rel = 0.1 + 0.3 * min(el.entities.size, 3)
        val unc = 0.05 + (if ("question" in roles) 0.5 else 0.0) + (if ("negated" in roles) 0.3 else 0.0)
        return norm(listOf(sem, tmp, ctx, rel, unc))
    }

    fun cellCoupling(cells: List<GridCell>, pairs: Map<String, PairFeatures>): List<List<Double>> {
        val m = List(25) { MutableList(25) { 0.0 } }
        for (i in 0 until 25) for (j in 0 until 25) {
            if (i == j) { m[i][j] = 1.0; continue }
            val si = i / 5; val di = i % 5; val sj = j / 5; val dj = j % 5
            val vals = mutableListOf<Double>()
            for (x in cells[i].elements) for (y in cells[j].elements) {
                pairs[key(x, y)]?.let { vals += it.correlation - it.conflict }
            }
            val cross = if (vals.isEmpty()) 0.0 else vals.average()
            var struct = if (si == sj) 0.15 else if (di == dj) 0.10 else 0.0
            val dist = abs(si - sj)
            if (dist == 1 || dist == 4) struct += 0.05
            m[i][j] = cross + struct
        }
        return m
    }

    fun hyperFlux(cellState: List<Double>, coupling: List<List<Double>>, maxIter: Int = 50, tol: Double = 1e-6): FluxResult {
        val x0 = cellState.toList()
        var x = cellState.toMutableList()
        var delta = 0.0
        var it = 0
        for (step in 1..maxIter) {
            it = step
            val y = x.indices.map { i ->
                var wsum = 0.0
                var acc = 0.0
                for (j in x.indices) if (j != i) {
                    wsum += abs(coupling[i][j])
                    acc += coupling[i][j] * x[j]
                }
                val neigh = if (wsum > 0) acc / wsum else x[i]
                0.5 * x0[i] + 0.25 * x[i] + 0.25 * neigh
            }
            delta = x.indices.maxOf { abs(x[it] - y[it]) }
            x = y.toMutableList()
            if (delta < tol) break
        }
        return FluxResult(x, it, delta, delta < tol)
    }

    fun compressShards(scores: List<Double>): FluxResult {
        val state = if (scores.isEmpty()) listOf(0.0) else scores
        val n = state.size
        val coupling = List(n) { i -> List(n) { j -> if (i == j) 1.0 else 0.15 } }
        return hyperFlux(state, coupling)
    }

    private fun quantumLike(elements: List<Element>, contradictions: List<String>, stageScores: Map<String, Double>): List<Interpretation> {
        val texts = mutableListOf("Direct reading: answer the inquiry as stated, taking every statement at face value.")
        elements.filter { it.kind == "question" && it.source == "inquiry" && it.parent == null }.take(3).forEach {
            texts += "Focus on answering: ${it.text}"
        }
        if (contradictions.isNotEmpty()) texts += "Conflict-resolution reading: reconcile the conflicting statements."
        val support = texts.mapIndexed { index, text ->
            val terms = Nlp.contentTerms(Nlp.tokenize(text))
            val inq = elements.filter { it.source != "evidence" }.flatMap { it.terms }.toSet()
            val cover = if (terms.isEmpty()) 0.0 else terms.count { it in inq }.toDouble() / terms.size
            var sup = 0.3 + 0.4 * cover
            if (index == 0) sup += 0.1
            if (text.startsWith("Conflict") ) sup += 0.2 * (stageScores["Reflect"] ?: 0.0)
            max(0.01, sup)
        }
        val total = support.sum()
        var amp = support.map { sqrt(it / total) }
        val k = texts.size
        repeat(3) {
            val next = amp.indices.map { i ->
                var h = 0.0
                for (j in amp.indices) {
                    val hij = if (i == j) support[i] else jaccard(Nlp.contentTerms(Nlp.tokenize(texts[i])), Nlp.contentTerms(Nlp.tokenize(texts[j])))
                    h += hij * amp[j]
                }
                amp[i] + 0.35 * h
            }
            val nrm = sqrt(next.sumOf { it * it }).takeIf { it > 0 } ?: 1.0
            amp = next.map { it / nrm }
        }
        val probs = amp.map { it * it }
        val psum = probs.sum().takeIf { it > 0 } ?: 1.0
        return texts.mapIndexed { i, text -> Interpretation("I${i + 1}", if (i == 0) "direct" else "derived", text, probs[i] / psum) }
    }

    private fun assign(el: Element, rot: Int): Map<Pair<Int, Int>, Double> {
        val affS = stageAffinity(el)
        val affD = dimensionAffinity(el)
        val cells = mutableMapOf<Pair<Int, Int>, Double>()
        var topS = 0
        var topD = 0
        for (i in 1 until 5) {
            if (affS[i] > affS[topS]) topS = i
            if (affD[i] > affD[topD]) topD = i
        }
        for (s in 0 until 5) for (d in 0 until 5) {
            val dist = min((s - rot).mod(5), (rot - s).mod(5))
            val lead = if (dist < 2) 1 + 0.5 * (1 - dist / 2.0) else 1.0
            val w = affS[s] * affD[d] * lead
            if (w >= 0.06) cells[s to d] = w
        }
        cells[topS to topD] = affS[topS] * affD[topD]
        return cells
    }

    private data class Scored(val correlation: Double, val disparity: Double, val mass: Double, val micro: Map<String, Double>)

    private fun scoreCell(members: List<Pair<Element, Double>>, pairs: Map<String, PairFeatures>): Scored {
        var cw = 0.0
        var cc = 0.0
        var dd = 0.0
        val cors = mutableListOf<Double>()
        for (i in members.indices) for (j in i + 1 until members.size) {
            val p = pairs[key(members[i].first.id, members[j].first.id)] ?: continue
            val w = members[i].second * members[j].second
            cw += w
            cc += w * p.correlation
            dd += w * p.disparity
            cors += p.correlation
        }
        val mass = members.sumOf { it.second }
        val feature = if (members.isEmpty()) 0.0 else members.sumOf { it.second * min(1.0, it.first.terms.size / 8.0) } / (mass.takeIf { it > 0 } ?: 1.0)
        val function = min(1.0, members.map { it.first.kind }.toSet().size / 6.0)
        val weight = if (cors.isEmpty()) if (members.isEmpty()) 0.0 else mass / members.size else cors.average()
        return Scored(if (cw > 0) cc / cw else 0.0, if (cw > 0) dd / cw else 0.0, mass, mapOf("Feature" to feature, "Function" to function, "Weight" to weight))
    }

    private fun tfidf(elements: List<Element>): List<Map<String, Double>> {
        val df = mutableMapOf<String, Int>()
        for (el in elements) for (t in el.terms) df[t] = (df[t] ?: 0) + 1
        val n = elements.size
        return elements.map { el ->
            val tf = el.tokens.map { Nlp.stem(it) }.filter { it in el.terms }.groupingBy { it }.eachCount()
            val raw = tf.mapValues { (t, c) -> (1 + ln(c.toDouble())) * (ln((1.0 + n) / (1.0 + (df[t] ?: 0))) + 1) }
            val norm = sqrt(raw.values.sumOf { it * it }).takeIf { it > 0 } ?: 1.0
            raw.mapValues { it.value / norm }
        }
    }

    private fun cosine(a: Map<String, Double>, b: Map<String, Double>): Double {
        var s = 0.0
        for ((t, x) in a) s += x * (b[t] ?: 0.0)
        return s
    }

    private fun jaccard(a: Set<String>, b: Set<String>): Double {
        if (a.isEmpty() || b.isEmpty()) return 0.0
        val inter = a.count { it in b }
        return inter.toDouble() / (a.size + b.size - inter)
    }

    private fun norm(v: List<Double>): List<Double> {
        val s = v.sum()
        return if (s > 0) v.map { it / s } else v.map { 1.0 / v.size }
    }

    private fun key(a: String, b: String) = if (a < b) "$a|$b" else "$b|$a"
}
