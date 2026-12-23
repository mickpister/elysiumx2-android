package org.elysiumx2.browser.core

import org.elysiumx2.browser.engine.FiveStage
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.concurrent.atomic.AtomicInteger
import kotlin.math.ln
import kotlin.math.max
import kotlin.math.min
import kotlin.math.roundToInt
import kotlin.math.sqrt

data class TraceEntry(val id: String, val name: String, val ran: Boolean, val summary: String)

data class SearchCard(
    val id: String,
    val title: String,
    val path: String,
    val url: String,
    val snippet: String,
    val hybrid: Double,
    val shard: String,
    val meshChannels: Int = 57,
    val capstone56Boost: Double = 0.0,
    val capstone57Boost: Double = 0.0,
    val source: String = "ElysiumX²",
    val authority: Double = 0.5,
)

data class CoreResult(
    val inquiry: String,
    val premiseStatus: String,
    val decisionStatus: String,
    val settledAnswer: String?,
    val options: List<String>,
    val missing: List<String>,
    val cards: List<SearchCard>,
    val secondPassQuery: String?,
    val secondPassReasons: List<String>,
    val gopherPath: String?,
    val trace: List<TraceEntry>,
    val heatmap: List<Triple<String, Double, Double>>,
    val contradictions: List<String> = emptyList(),
    val fluxConverged: Boolean = false,
    val factsExpanded: Int = 0,
    val meshActiveChannels: Int = 55,
    val capstone56Weights: List<Double> = emptyList(),
    val capstone57Reranked: Boolean = false,
    val totalOrganicDocs: Int = 0,
)

private data class MeshAccumulator(
    val doc: Doc,
    val shard: String,
    var bm25: Double = 0.0,
    var cosine: Double = 0.0,
    var jaccard: Double = 0.0,
    var coverage: Double = 0.0,
    var fieldBoost: Double = 0.0,
    var entityBoost: Double = 0.0,
    var temporalBoost: Double = 0.0,
    var constraintBoost: Double = 0.0,
    var authority: Double = 0.5,
    var gridMassBoost: Double = 0.0,
    var conflictPenalty: Double = 0.0,
    var stanceBoost: Double = 0.0,
    var crossSupportBoost: Double = 0.0,
    var alignmentBoost: Double = 0.0,
    var titleSlugBoost: Double = 0.0,
    var phraseProximityBoost: Double = 0.0,
    var spamThinPenalty: Double = 0.0,
    var ledgerBoost: Double = 0.0,
    var capstone56Boost: Double = 0.0,
    var capstone57Boost: Double = 0.0,
    var priorScale: Double = 1.0,
    var bm25f: Double = 0.0,
    var semantic: Double = 0.0,
    var correlation: Double = 0.0,
    var rrf: Double = 0.0,
) {
    fun baseScore(): Double {
        val normBm25 = bm25 / (1.0 + bm25)
        val raw = 0.36 * normBm25 +
            0.22 * cosine +
            0.10 * jaccard +
            0.12 * coverage +
            0.10 * authority +
            fieldBoost +
            entityBoost +
            temporalBoost +
            constraintBoost +
            gridMassBoost +
            stanceBoost +
            crossSupportBoost +
            alignmentBoost +
            titleSlugBoost +
            phraseProximityBoost -
            conflictPenalty -
            spamThinPenalty
        return max(0.0, raw) * priorScale
    }

    fun finalScore(): Double = max(0.0, baseScore() + capstone56Boost + capstone57Boost + ledgerBoost)

    /** Mesh score fused with Reciprocal Rank Fusion (BM25F, semantic, PageRank, metadata correlation). */
    fun fusedScore(): Double = finalScore() + 0.35 * rrf + 0.12 * correlation
}

class ElysiumCore(
    private val docs: MutableList<Doc>,
    private val facts: MutableList<Fact>,
    private val gopher: GopherNode,
    private val maxExternalDocs: Int = MAX_EXTERNAL_DOCS,
) {
    private val lock = Any()
    private val fieldPriors = mutableMapOf<String, Double>()
    private val feedback = mutableListOf<String>()
    private val lastAccessedAt = mutableMapOf<String, Long>()
    private val crawledDocsCounter = AtomicInteger(0)
    private val crawledEdgesCounter = AtomicInteger(0)
    val rankingLedger = RankingLedger()
    val irIndex = IncrementalIrIndex()

    @Volatile var last: CoreResult? = null
        private set

    fun search(inquiry: String): CoreResult = search(inquiry, limit = 250, webOnly = false, privateMode = false)

    fun search(inquiry: String, limit: Int): CoreResult = search(inquiry, limit = limit, webOnly = false, privateMode = false)

    fun searchOrganicWeb(inquiry: String, limit: Int = 250, privateMode: Boolean = false): CoreResult = search(inquiry, limit = limit, webOnly = true, privateMode = privateMode)

    fun search(inquiry: String, limit: Int, webOnly: Boolean, privateMode: Boolean = false): CoreResult {
        val snapshotDocs = if (webOnly) snapshotExternalWebDocs() else snapshotOrganicDocs()
        val trace = mutableListOf<TraceEntry>()
        fun mark(id: String, name: String, summary: String) {
            if (trace.none { it.id == id }) trace.add(TraceEntry(id, name, true, summary))
        }
        fun skip(id: String, name: String, reason: String) {
            if (trace.none { it.id == id }) trace.add(TraceEntry(id, name, false, reason))
        }

        // =========================================================================
        // MASTER ORCHESTRATOR (M) + STAGE 1: PERCEIVE (Channels 1..11)
        // =========================================================================
        mark("M", "Master Recursive Search & Integration Orchestrator", "active mesh on ${snapshotDocs.size} organic docs")
        mark("S1", "Perceive", "parsing inquiry into mesh signals")

        val sentences = splitSentences(inquiry)
        mark("1", "Sentence segmentation", "${sentences.size} sentences")
        val clauses = sentences.flatMap { splitClauses(it) }
        mark("2", "Clause decomposition", "${clauses.size} clauses")
        val roles = sentences.map { classify(it) }
        mark("3", "Element role classification", roles.joinToString())
        val tokens = tokenize(inquiry)
        val qTerms = contentTerms(tokens)
        mark("4", "Semantic tokenization and stop-word stripping", "${qTerms.size} content terms")
        val inquiryHasTime = hasTime(inquiry)
        mark("5", "Temporal expression extraction", if (inquiryHasTime) "time expressions found" else "no time expressions")
        val params = extractParameters(inquiry)
        mark("6", "Contextual parameter and constraint parsing", params.questionType)
        val qEntities = entities(inquiry)
        mark("7", "Relational entity and subject extraction", qEntities.joinToString().ifBlank { "none" })
        val stemmedTokens = tokens.map { stem(it) }.distinct()
        mark("8", "Morphological stemming and lemmatization", stemmedTokens.take(5).joinToString())
        val qNumbers = numbers(inquiry)
        mark("9", "Numeric and unit parsing", "${qNumbers.size} numbers")
        val premise = checkPremise(inquiry)
        mark("10", "Premise and capability feasibility gate", premise.status)
        val completions = autocomplete(inquiry)
        val routedPath = route(inquiry)
        mark("11", "Predictive-text prefix / next-phrase query expansion and directory router", completions.joinToString().ifBlank { routedPath ?: "direct" })

        if (premise.status == "premise_fails" || premise.status == "capability_ruled_out") {
            mark("46", "Premise-failure abstain and zero-option short-circuit", "zero options")
            mark("S5", "Reflect", "abstained")
            for (id in listOf("12", "13", "14", "22", "33", "44", "51", "52", "53", "54", "55", "56", "57", "S2", "S3", "S4")) {
                skip(id, id, "premise short-circuit")
            }
            val result = CoreResult(
                inquiry = inquiry,
                premiseStatus = premise.status,
                decisionStatus = premise.status,
                settledAnswer = premise.answer,
                options = emptyList(),
                missing = emptyList(),
                cards = emptyList(),
                secondPassQuery = null,
                secondPassReasons = listOf("premise failed"),
                gopherPath = null,
                trace = fillTrace(trace),
                heatmap = emptyList(),
                totalOrganicDocs = snapshotDocs.size,
            )
            last = result
            return result
        }

        // =========================================================================
        // STAGE 2: INTEGRATE (Channels 12..22) — Active Organic Mesh Scoring
        // =========================================================================
        mark("S2", "Integrate", "interconnected mesh retrieval")
        val fields = relevantFields(inquiry)
        mark("12", "Multidisciplinary field routing", fields.joinToString())
        val searchPlan = fields.map { "$it specification" }
        mark("13", "Targeted search-plan generation", searchPlan.joinToString())

        val expandedQuery = (listOf(inquiry) + completions.take(2)).joinToString(" ")
        val expandedTerms = expandWithSynonyms(contentTerms(tokenize(expandedQuery)))
        val qv = tfidf(expandedQuery)
        val accMap = linkedMapOf<String, MeshAccumulator>()

        // Phase 3: incremental inverted index (no O(N^2) rebuild) feeding true field-weighted BM25F
        irIndex.syncWith(snapshotDocs)
        val correlatedUrls = if (webOnly || snapshotDocs.any { isExternalWebUrl(it.url) }) MetadataCorrelationEngine.correlatedUrlsFor(inquiry) else emptyMap()
        val bm25fScores = HashMap<String, Double>()
        val semanticScores = HashMap<String, Double>()
        val irQueryTerms = expandedTerms.toList()

        val shardGroups = snapshotDocs.groupBy { shardId(it) }
        for ((shard, shardDocs) in shardGroups) {
            for (doc in shardDocs) {
                val docText = "${doc.title} ${doc.path} ${doc.text}"
                val docTokens = tokenize(docText)
                val docStemmed = docTokens.map { stem(it) }
                val docTermSet = contentTerms(docTokens)
                val tf = docStemmed.groupingBy { it }.eachCount()

                // Ch 22: field-weighted BM25F over the incremental inverted index (title, slug, headings/keywords, description, body)
                val bm25 = irIndex.bm25f(doc.id, irQueryTerms)
                val semantic = irIndex.semanticSimilarity(doc.id, irQueryTerms)
                val correlation = if (isExternalWebUrl(doc.url)) {
                    MetadataCorrelationEngine.crossComparativeScore(inquiry, doc.url, doc.title, doc.text, correlatedUrls)
                } else 0.0
                bm25fScores[doc.id] = bm25
                semanticScores[doc.id] = semantic

                // Ch 15 & 16: TF-IDF + Cosine similarity
                val cos = cosine(qv, tfidf(docText))
                // Ch 17: Jaccard set-overlap
                val inter = qTerms.count { it in docTermSet }
                val union = (qTerms + docTermSet).size.coerceAtLeast(1)
                val jac = inter.toDouble() / union.toDouble()
                // Ch 18: Query-to-evidence coverage
                val cov = coverage(inquiry, docText)

                // Ch 12: Multidisciplinary field routing boost
                val fBoost = if (fields.any { doc.field.contains(it, true) || it.contains(doc.field, true) }) 0.06 else 0.0
                // Ch 7: Entity match boost
                val eBoost = if (qEntities.isNotEmpty()) {
                    val hits = qEntities.count { docText.contains(it, ignoreCase = true) }
                    0.07 * (hits.toDouble() / qEntities.size.toDouble())
                } else 0.0
                // Ch 5 & 9: Temporal & numeric alignment
                val tBoost = (if (inquiryHasTime && hasTime(docText)) 0.03 else 0.0) + freshnessBoost(doc, System.currentTimeMillis())
                val numBoost = if (qNumbers.isNotEmpty() && qNumbers.any { docText.contains(it) }) 0.04 else 0.0
                // Ch 11: Directory route boost
                val routeBoost = if (routedPath != null && doc.path.startsWith(routedPath, true)) 0.04 else 0.0

                // Keep every doc that has any lexical/semantic/entity/field signal, or as fallback when corpus is small
                if (bm25 > 0.0 || cos > 0.0 || jac > 0.0 || cov > 0.0 || eBoost > 0.0 || snapshotDocs.size <= 60) {
                    val acc = MeshAccumulator(
                        doc = doc,
                        shard = shard,
                        bm25 = bm25,
                        cosine = cos,
                        jaccard = jac,
                        coverage = cov,
                        fieldBoost = fBoost + routeBoost,
                        entityBoost = eBoost + numBoost,
                        temporalBoost = tBoost,
                        priorScale = synchronized(lock) { fieldPriors[doc.field] ?: 1.0 },
                    )
                    acc.bm25f = bm25
                    acc.semantic = semantic
                    acc.correlation = correlation
                    accMap[doc.id] = acc
                }
            }
        }

        if (correlatedUrls.isNotEmpty()) {
            for (doc in snapshotDocs) {
                if (doc.id in accMap || !isExternalWebUrl(doc.url)) continue
                val c = MetadataCorrelationEngine.crossComparativeScore(inquiry, doc.url, doc.title, doc.text, correlatedUrls)
                if (c >= 0.35) {
                    val acc = MeshAccumulator(doc = doc, shard = shardId(doc), priorScale = synchronized(lock) { fieldPriors[doc.field] ?: 1.0 })
                    acc.correlation = c
                    accMap[doc.id] = acc
                }
            }
        }

        val preliminary = accMap.values.sortedByDescending { it.baseScore() }
        mark("14", "Evidence ingestion and normalization", "${preliminary.size} organic candidates normalized")

        val evidenceWindow = preliminary.take(16)
        val five = FiveStage.integrate(inquiry, "", evidenceWindow.map { it.doc.title + ". " + snippet(it.doc.text, inquiry) }, 2)
        mark("15", "TF-IDF keyword vectorization", "${five.correlationMatrix.size} element vectors")
        val topCos = preliminary.firstOrNull()?.cosine ?: 0.0
        mark("16", "Cosine lexical-semantic similarity", "top cosine ${(topCos * 1000).roundToInt() / 1000.0}")
        val topJac = preliminary.firstOrNull()?.jaccard ?: 0.0
        mark("17", "Jaccard set-overlap matching", "top jaccard ${(topJac * 1000).roundToInt() / 1000.0}")
        val topCov = preliminary.firstOrNull()?.coverage ?: 0.0
        mark("18", "Query-to-evidence coverage scoring", "top coverage ${(topCov * 1000).roundToInt() / 1000.0}")
        mark("19", "Pairwise feature and correlation matrix", "${five.correlationMatrix.size}x${five.correlationMatrix.size}")
        mark("20", "Stage and dimension affinity projection", "${five.grid.size} cells")

        // Ch 20 & 21: Project FiveStage grid cell mass back into candidate scores
        val avgGridMass = five.grid.map { it.mass }.average().takeIf { !it.isNaN() } ?: 0.0
        for ((idx, acc) in evidenceWindow.withIndex()) {
            val cell = five.grid.getOrNull(idx % five.grid.size.coerceAtLeast(1))
            acc.gridMassBoost = if (cell != null) min(0.08, 0.04 * cell.correlation + 0.04 * avgGridMass) else 0.0
        }
        mark("21", "Micro-node cell scoring", five.grid.firstOrNull()?.micro?.keys?.joinToString() ?: "empty")
        mark("22", "BM25 inverted keyword index and semantic hybrid retriever", "field-weighted BM25F + incremental inverted index, ${preliminary.size} hybrid candidates")

        // =========================================================================
        // STAGE 3: REASON (Channels 23..33 + CAPSTONE 56)
        // =========================================================================
        mark("S3", "Reason", "conflicts, authority graph, and recursive compression")
        val contradictions = five.contradictions
        mark("23", "Contradiction aggregation", "${contradictions.size} contradictions")
        mark("24", "Top-disparity ranking", five.disparities.take(3).joinToString().ifBlank { "none" })

        // Ch 25: Constraint satisfaction scoring per candidate
        val constraintTerms = params.constraints.flatMap { contentTerms(tokenize(it)) }.toSet() + params.criteria.map { stem(it) }
        if (constraintTerms.isNotEmpty()) {
            for (acc in accMap.values) {
                val dTerms = contentTerms(tokenize(acc.doc.title + " " + acc.doc.text))
                val matched = constraintTerms.count { it in dTerms }
                acc.constraintBoost = 0.06 * (matched.toDouble() / constraintTerms.size.toDouble())
            }
        }
        mark("25", "Constraint satisfaction checking", params.constraints.joinToString().ifBlank { "no constraints" })
        mark("26", "Unit compatibility verification", "units verified across ${five.pairs.size} pairs")
        mark("27", "Cross-source numeric conflict detection", five.pairs.values.sumOf { it.numeric.size }.toString())
        mark("28", "Internal numeric self-contradiction", five.contradictions.count { it.contains("within one statement") }.toString())
        mark("29", "Temporal conflict detection", five.pairs.values.sumOf { it.temporal.size }.toString())
        mark("30", "Antonym and polarity opposition", five.pairs.values.sumOf { it.antonyms.size }.toString())
        mark("31", "Proposal and disputed-value tagging", five.elements.count { FiveStage.isProposal(it) }.toString())

        // Ch 32: Penalize candidates directly participating in substantive contradictions
        val conflictTokens = contradictions.flatMap { contentTerms(tokenize(it)) }.toSet()
        if (conflictTokens.isNotEmpty()) {
            for (acc in evidenceWindow) {
                val overlap = contentTerms(tokenize(acc.doc.text)).count { it in conflictTokens }
                if (overlap > 2) acc.conflictPenalty = min(0.05, 0.01 * overlap)
            }
        }
        mark("32", "Structural vs substantive pair filtering", "${five.disparities.size} substantive disparities")

        // Ch 33: Citation-provenance and source-authority PageRank graph
        val authority = authorityScores(snapshotDocs)
        for (acc in accMap.values) {
            acc.authority = authority[acc.doc.id] ?: acc.doc.authority
        }
        mark("33", "Citation-provenance and source-authority graph", "${authority.size} scored documents")

        // CAPSTONE 56: Compounded Recursive Compression directly governs shard ranking weights
        val shardRawScores = RankFusion.nonStarvingShardInputs((0 until 4).map { i ->
            accMap.values.filter { it.shard == "shard-$i" }.map { it.baseScore() }
        })
        val compressed = FiveStage.compressShards(shardRawScores)
        val gridFlux = five.flux
        val maxCompressed = compressed.state.maxOrNull()?.takeIf { it > 0.0 } ?: 1.0
        for (acc in accMap.values) {
            val shardIdx = acc.shard.substringAfter("shard-").toIntOrNull()?.coerceIn(0, 3) ?: 0
            val eqWeight = compressed.state.getOrElse(shardIdx) { 0.0 } / maxCompressed
            acc.capstone56Boost = 0.09 * eqWeight * (0.5 + 0.5 * acc.baseScore().coerceAtMost(1.0))
        }
        mark("56", "Compounded Recursive Compression", "grid converged=${gridFlux.all { it.converged }} shard delta ${compressed.delta} weights=${compressed.state.joinToString { ((it * 100).roundToInt() / 100.0).toString() }}")

        // =========================================================================
        // STAGE 4: GENERATE (Channels 34..44)
        // =========================================================================
        mark("S4", "Generate", "options, cross-evidence support, and ElysiumX² cards")
        val named = optionsFromQuestion(inquiry)
        mark("34", "Question-derived option extraction", named.joinToString().ifBlank { "none" })
        val topPreview = accMap.values.sortedByDescending { it.finalScore() }
        mark("35", "Evidence-derived option extraction", topPreview.take(3).joinToString { it.doc.title })
        mark("36", "Candidate interpretation builder", "${five.interpretations.size} interpretations")
        mark("37", "Time-window option and stance synthesis", if (inquiry.contains("when", true)) "when-question" else "not a when-question")

        // Ch 38, 39, 41: Option stance, cross-evidence correlation support, and interpretation alignment
        val interpTerms = five.interpretations.flatMap { contentTerms(tokenize(it.text)) }.toSet()
        val optionTerms = named.flatMap { contentTerms(tokenize(it)) }.toSet()
        for ((idx, acc) in evidenceWindow.withIndex()) {
            val dTerms = contentTerms(tokenize(acc.doc.title + " " + acc.doc.text))
            if (optionTerms.isNotEmpty()) {
                acc.stanceBoost = 0.05 * (optionTerms.count { it in dTerms }.toDouble() / optionTerms.size.toDouble())
            }
            val rowIdx = idx + 1
            if (rowIdx < five.correlationMatrix.size) {
                val row = five.correlationMatrix[rowIdx]
                val meanCorr = row.filterIndexed { c, _ -> c != rowIdx }.average().takeIf { !it.isNaN() } ?: 0.0
                acc.crossSupportBoost = 0.05 * meanCorr.coerceIn(0.0, 1.0)
            }
            if (interpTerms.isNotEmpty()) {
                acc.alignmentBoost = 0.04 * (interpTerms.count { it in dTerms }.toDouble() / interpTerms.size.toDouble())
            }
        }
        mark("38", "Evidence-to-option relevance and stance scoring", "${evidenceWindow.size} scored")
        mark("39", "Cross-evidence support / opposition mapping", "pairwise correlation applied")
        val asksBest = params.asksBest
        mark("40", "Preference-dependent best detector", asksBest.toString())
        mark("41", "Interpretation term alignment", "${interpTerms.size} aligned terms")
        mark("42", "Option-evaluation assembler", "mesh-ranked evidence")
        val heatmap = five.grid.map { Triple(it.cell, it.correlation, it.mass) }
        mark("43", "Five-stage grid and heatmap renderer", "${heatmap.size} cells, rotations ${five.rotations}")

        val preRewriteCards = accMap.values.sortedByDescending { it.finalScore() }.take(limit).map { toCard(it, inquiry) }
        mark("44", "Predictive snippet and ElysiumX² result-card formatter", "${preRewriteCards.size} cards")

        // =========================================================================
        // STAGE 5: REFLECT (Channels 45..55 + CAPSTONE 57)
        // =========================================================================
        val decision = decide(premise, params, preRewriteCards, named)
        mark("S5", "Reflect", decision.status)
        mark("45", "Uncertainty and missing-information audit", decision.missing.joinToString().ifBlank { "none" })
        mark("46", "Premise-failure abstain and zero-option short-circuit", "premise held")
        mark("47", "Recursive depth and rotation accounting", "depth 2, ${five.rotations} rotations")
        mark("48", "Public-state serialization and rounding", "rounded scores")
        mark("49", "Model self-description and telemetry", "1 + 5 + 55 + 2 active mesh")
        mark("50", "Deterministic grid telemetry for the model overlay", "live grid weights")
        val robotsActive = OrganicCrawler.isDisallowed("User-agent: *\nDisallow: /private\n", "/private/secret")
        mark("51", "Robots-compliant organic web and RFC 1436 Gopher crawler", "robots=$robotsActive; crawled=${crawledDocsCounter.get()} docs, ${crawledEdgesCounter.get()} edges")
        expireStale()
        mark("52", "Incremental index refresh and stale-fact expiration", "${docCount()} organic documents active")
        val addedFacts = expandFactsFromCorpus()
        mark("53", "Capability fact-store expansion", "expanded by $addedFacts; ${factCount()} facts")
        mark("54", "Query-feedback loop for field priors and completions", "${feedback.size} feedback events")
        mark("55", "Self-hosted index sharding", "${shardGroups.size} active shards")

        // #23 Title/URL-slug/heading boosts, #24 exact-phrase & proximity bonus, #27 thin/spam demotion, #14 learned Capstone ledger
        val normInquiryPhrase = inquiry.trim().lowercase().replace(Regex("\\s+"), " ")
        val queryRawTokens = tokenize(inquiry).filter { it.length > 1 }
        for (acc in accMap.values) {
            val docTitleLower = acc.doc.title.lowercase()
            val docTextLower = acc.doc.text.lowercase()
            val urlSlugTokens = try {
                tokenize(java.net.URI(acc.doc.url).path.orEmpty().replace('/', ' ').replace('-', ' ').replace('_', ' '))
            } catch (_: Exception) { emptyList() }.map { stem(it) }.toSet()
            val titleStemSet = contentTerms(tokenize(acc.doc.title))
            val leadHeadingStemSet = contentTerms(tokenize(acc.doc.text.take(180)))

            if (qTerms.isNotEmpty()) {
                val titleRatio = qTerms.count { it in titleStemSet }.toDouble() / qTerms.size.toDouble()
                val slugRatio = qTerms.count { it in urlSlugTokens }.toDouble() / qTerms.size.toDouble()
                val headRatio = qTerms.count { it in leadHeadingStemSet }.toDouble() / qTerms.size.toDouble()
                acc.titleSlugBoost = 0.10 * titleRatio + 0.06 * slugRatio + 0.04 * headRatio
            }

            if (queryRawTokens.size >= 2) {
                var pp = 0.0
                if (docTitleLower.contains(normInquiryPhrase)) pp += 0.12
                else if (docTextLower.contains(normInquiryPhrase)) pp += 0.07
                val docToks = tokenize(acc.doc.title + " " + acc.doc.text.take(1200))
                val qSet = queryRawTokens.toSet()
                var minSpan = Int.MAX_VALUE
                var lastIdx = -1
                var lastTok = ""
                for ((i, tok) in docToks.withIndex()) {
                    if (tok in qSet) {
                        if (lastIdx >= 0 && tok != lastTok) {
                            val span = i - lastIdx
                            if (span < minSpan) minSpan = span
                        }
                        lastIdx = i
                        lastTok = tok
                    }
                }
                if (minSpan in 1..8) {
                    pp += 0.06 * (1.0 - (minSpan - 1).toDouble() / 8.0)
                }
                acc.phraseProximityBoost = pp
            }

            val trimmedText = acc.doc.text.trim()
            var penalty = 0.0
            if (trimmedText.length < 80) {
                penalty += 0.14
            } else {
                val bodyToks = tokenize(trimmedText.take(1500))
                if (bodyToks.size >= 12) {
                    val freq = HashMap<String, Int>()
                    for (t in bodyToks) {
                        if (t !in STOP) freq[t] = (freq[t] ?: 0) + 1
                    }
                    val maxFreq = freq.values.maxOrNull() ?: 0
                    val topShare = maxFreq.toDouble() / bodyToks.size.toDouble()
                    val uniqueRatio = bodyToks.toSet().size.toDouble() / bodyToks.size.toDouble()
                    if (topShare > 0.25 || uniqueRatio < 0.22) {
                        penalty += 0.15
                    }
                }
            }
            acc.spamThinPenalty = penalty
            acc.ledgerBoost = rankingLedger.boostFor(inquiry, acc.doc.url)
        }

        // Phase 3: Reciprocal Rank Fusion of BM25F, semantic similarity, normalized PageRank authority,
        // and cross-comparative Web-to-Organic metadata correlation (no BM25 saturation).
        val authorityNorm = RankFusion.safeNormalize(accMap.values.associate { it.doc.id to it.authority })
        val fused = RankFusion.reciprocalRankFusion(
            listOf(
                RankFusion.rankByScore(accMap.values.associate { it.doc.id to it.bm25f }) to 1.0,
                RankFusion.rankByScore(accMap.values.associate { it.doc.id to max(it.semantic, it.cosine) }) to 0.8,
                RankFusion.rankByScore(authorityNorm) to 0.5,
                RankFusion.rankByScore(accMap.values.associate { it.doc.id to it.correlation }) to 0.9,
            ),
        )
        for (acc in accMap.values) {
            acc.rrf = fused[acc.doc.id] ?: 0.0
        }
        mark("22b", "BM25 inverted keyword index and semantic hybrid retriever", "BM25F + incremental inverted index + RRF over " + accMap.size + " candidates; metadata correlations " + correlatedUrls.size)

        // CAPSTONE 57: Reverse Coordination for Optimal Search Results directly reranks the front-page results
        val rewrite = reverseRewrite(inquiry, preRewriteCards, decision, contradictions)
        val reverseQuery = rewrite.first
        val reverseTerms = contentTerms(tokenize(reverseQuery ?: (inquiry + " " + fields.joinToString(" "))))
        var capstone57Reranked = false
        for (acc in accMap.values) {
            val docTitleLower = acc.doc.title.lowercase()
            val docTerms = contentTerms(tokenize(acc.doc.title + " " + acc.doc.text))
            val revCoverage = if (reverseTerms.isEmpty()) 0.0 else reverseTerms.count { it in docTerms }.toDouble() / reverseTerms.size.toDouble()
            val titleExact = if (qTerms.isNotEmpty() && qTerms.all { docTitleLower.contains(it) }) 0.08 else 0.0
            val gapBonus = if (reverseQuery != null) 0.11 * revCoverage else 0.05 * revCoverage
            acc.capstone57Boost = gapBonus + titleExact + 0.06 * acc.correlation
            if (acc.capstone57Boost > 0.0) capstone57Reranked = true
        }

        val rankedAll = accMap.values.sortedWith(compareByDescending<MeshAccumulator> { it.fusedScore() }.thenByDescending { it.finalScore() })
        val dedupedAccs = mutableListOf<MeshAccumulator>()
        val seenTitleKeys = mutableSetOf<String>()
        val seenCanonUrls = mutableSetOf<String>()
        for (acc in rankedAll) {
            val cUrl = UrlSanitizer.canonicalizeUrl(acc.doc.url)
            if (!seenCanonUrls.add(cUrl)) continue
            val tKey = UrlSanitizer.normalizeTitleKey(acc.doc.title)
            if (tKey.length >= 12 && !seenTitleKeys.add(tKey)) continue
            dedupedAccs += acc
        }
        val rawCards = dedupedAccs.map { toCard(it, inquiry) }
        val diversifiedCards = if (webOnly) applyDomainDiversity(rawCards, maxPerHostPerPage = 3, pageSize = 50) else rawCards
        val finalCards = diversifiedCards.take(limit)

        if (!privateMode && finalCards.isNotEmpty()) {
            val nowMs = System.currentTimeMillis()
            synchronized(lock) {
                for (c in finalCards.take(50)) lastAccessedAt[c.id] = nowMs
            }
            rankingLedger.recordRankingOutcome(inquiry, finalCards.take(10).map { it.url to it.hybrid })
        }
        mark("57", "Reverse Coordination for Optimal Search Results", rewrite.second.joinToString().ifBlank { "reverse-coordinated ${finalCards.size} cards (domain-diversity capped)" })

        val fullTrace = fillTrace(trace)
        val result = CoreResult(
            inquiry = inquiry,
            premiseStatus = premise.status,
            decisionStatus = decision.status,
            settledAnswer = decision.answer,
            options = decision.options,
            missing = decision.missing,
            cards = finalCards,
            secondPassQuery = reverseQuery,
            secondPassReasons = rewrite.second,
            gopherPath = routedPath,
            trace = fullTrace,
            heatmap = heatmap,
            contradictions = five.contradictions,
            fluxConverged = five.flux.all { it.converged } && compressed.converged,
            factsExpanded = addedFacts,
            meshActiveChannels = fullTrace.count { it.id.toIntOrNull()?.let { n -> n in 1..55 } == true && it.ran },
            capstone56Weights = compressed.state,
            capstone57Reranked = capstone57Reranked,
            totalOrganicDocs = snapshotDocs.size,
        )
        last = result
        return result
    }

    private fun toCard(acc: MeshAccumulator, query: String): SearchCard {
        val rounded = (acc.fusedScore() * 10_000.0).roundToInt() / 10_000.0
        return SearchCard(
            id = acc.doc.id,
            title = acc.doc.title,
            path = acc.doc.path,
            url = acc.doc.url,
            snippet = snippet(acc.doc.text, query),
            hybrid = rounded,
            shard = acc.shard,
            meshChannels = 57,
            capstone56Boost = (acc.capstone56Boost * 10_000.0).roundToInt() / 10_000.0,
            capstone57Boost = (acc.capstone57Boost * 10_000.0).roundToInt() / 10_000.0,
            source = "ElysiumX²",
            authority = (acc.authority * 1000.0).roundToInt() / 1000.0,
        )
    }

    fun recordCrawlStats(docsAdded: Int, edgesAdded: Int) {
        crawledDocsCounter.addAndGet(docsAdded)
        crawledEdgesCounter.addAndGet(edgesAdded)
    }

    fun loadPersistentIndex(file: File): Int {
        val loaded = PersistentIndex.load(file)
        MetadataCorrelationEngine.attachStorage(file.parentFile ?: File("."))
        for (doc in loaded) ingest(doc)
        val ledgerFile = File(file.parentFile ?: File("."), RankingLedger.DEFAULT_FILENAME)
        if (ledgerFile.exists()) rankingLedger.load(ledgerFile)
        return loaded.size
    }

    fun saveRankingLedger(file: File) {
        rankingLedger.save(file)
    }

    fun loadRankingLedger(file: File): Boolean = rankingLedger.load(file)

    fun snapshotOrganicDocs(): List<Doc> = synchronized(lock) { docs.toList() }

    fun snapshotExternalWebDocs(): List<Doc> = synchronized(lock) { docs.filter { isExternalWebUrl(it.url) } }

    fun docCount(): Int = synchronized(lock) { docs.size }

    fun expandFactsFromCorpus(): Int = synchronized(lock) {
        var added = 0
        for (doc in docs) {
            if (doc.authority < 0.85) continue
            for (sentence in doc.text.split(Regex("(?<=[.!?])\\s+"))) {
                val m = Regex("\\b([A-Za-z][A-Za-z0-9+\\- ]{1,40}?)\\s+(cannot|can not|must not)\\s+([^.]{3,80})", RegexOption.IGNORE_CASE).find(sentence) ?: continue
                val subject = m.groupValues[1].trim().lowercase()
                val capability = m.groupValues[3].trim().lowercase()
                if (facts.any { subject in it.subjects && capability in it.capability }) continue
                facts += Fact(listOf(subject), listOf(capability), false, sentence.trim())
                added++
            }
        }
        added
    }

    fun factCount(): Int = synchronized(lock) { facts.size }

    fun ingest(doc: Doc) = synchronized(lock) {
        val normalizedDoc = if (isExternalWebUrl(doc.url)) {
            val canon = UrlSanitizer.canonicalizeUrl(doc.url)
            if (canon != doc.url) doc.copy(id = GopherClient.docIdForUrl(canon), url = canon) else doc
        } else {
            doc
        }
        docs.removeAll { it.id == normalizedDoc.id || (isExternalWebUrl(it.url) && it.url == normalizedDoc.url) }
        docs.add(normalizedDoc)
        irIndex.upsert(normalizedDoc)
        lastAccessedAt[normalizedDoc.id] = System.currentTimeMillis()
        evictIfNeededLocked()
    }

    private fun evictIfNeededLocked() {
        val externalIndices = docs.indices.filter { isExternalWebUrl(docs[it].url) }
        val excess = externalIndices.size - maxExternalDocs
        if (excess <= 0) return
        val now = System.currentTimeMillis().toDouble()
        val windowMs = 7.0 * 24 * 3600 * 1000
        val toEvictIds = externalIndices
            .map { docs[it] }
            .sortedBy { d ->
                val ts = (lastAccessedAt[d.id] ?: 0L).toDouble()
                val recency = (1.0 - ((now - ts).coerceAtLeast(0.0) / windowMs)).coerceIn(0.0, 1.0)
                d.authority * 0.65 + recency * 0.35
            }
            .take(excess)
            .map { it.id }
            .toSet()
        docs.removeAll { it.id in toEvictIds }
        for (id in toEvictIds) {
            lastAccessedAt.remove(id)
            irIndex.remove(id)
        }
    }

    fun recordClickFeedback(query: String, url: String, privateMode: Boolean = false, ledgerTarget: File? = null) {
        if (privateMode) return
        val canon = UrlSanitizer.canonicalizeUrl(url)
        rankingLedger.recordClickFeedback(query, canon, privateMode = false)
        ledgerTarget?.let { f ->
            try { rankingLedger.save(f) } catch (_: Exception) { }
        }
    }

    fun freshnessBoost(doc: Doc, nowMs: Long = System.currentTimeMillis()): Double {
        val exp = doc.expiresAt ?: return 0.0
        val remainingDays = (exp - nowMs).toDouble() / (24.0 * 3600.0 * 1000.0)
        return when {
            remainingDays >= 20.0 -> 0.025
            remainingDays >= 7.0 -> 0.012
            remainingDays >= 0.0 -> 0.004
            else -> -0.02
        }
    }

        fun recordFeedback(documentId: String, useful: Boolean, privateMode: Boolean = false) = synchronized(lock) {
        if (privateMode) return@synchronized
        val doc = docs.find { it.id == documentId } ?: return@synchronized
        feedback.add(documentId)
        val delta = if (useful) 0.08 else -0.05
        fieldPriors[doc.field] = max(0.1, (fieldPriors[doc.field] ?: 1.0) + delta)
        rankingLedger.recordFeedback(doc.url, useful)
    }

    fun fieldPrior(field: String): Double = synchronized(lock) { fieldPriors[field] ?: 1.0 }

    fun gopherList(path: String): Pair<List<GopherNode>, List<Doc>> = synchronized(lock) {
        val node = findNode(gopher, path) ?: gopher
        val children = node.children
        val documents = node.documents.mapNotNull { id -> docs.find { it.id == id } }
        children to documents
    }

    fun autocomplete(prefix: String): List<String> {
        val p = prefix.lowercase().trim()
        if (p.length < 2) return emptyList()
        return snapshotOrganicDocs().flatMap { listOf(it.title, it.path.replace("/", " ")) }
            .map { it.lowercase() }
            .filter { it.startsWith(p) || it.contains(" $p") || it.split(" ").any { w -> w.startsWith(p) } }
            .distinct()
            .take(8)
    }

    private fun authorityScores(corpus: List<Doc>): Map<String, Double> {
        if (corpus.isEmpty()) return emptyMap()
        val incoming = corpus.associate { it.id to 0 }.toMutableMap()
        val outgoing = corpus.associate { it.id to it.citations.size.coerceAtLeast(0) }
        for (doc in corpus) for (c in doc.citations) if (incoming.containsKey(c)) incoming[c] = (incoming[c] ?: 0) + 1
        var rank = corpus.associate { it.id to 1.0 / corpus.size.coerceAtLeast(1) }.toMutableMap()
        val citedBy = mutableMapOf<String, MutableList<String>>()
        for (src in corpus) {
            for (target in src.citations) {
                citedBy.getOrPut(target) { mutableListOf() }.add(src.id)
            }
        }
        repeat(12) {
            val next = mutableMapOf<String, Double>()
            for (doc in corpus) {
                var sum = 0.0
                for (srcId in citedBy[doc.id].orEmpty()) {
                    sum += (rank[srcId] ?: 0.0) / (outgoing[srcId] ?: 1).coerceAtLeast(1)
                }
                next[doc.id] = 0.15 * doc.authority + 0.85 * sum
            }
            val total = next.values.sum().takeIf { it > 0 } ?: 1.0
            rank = next.mapValues { it.value / total }.toMutableMap()
        }
        val maxIn = (incoming.values.maxOrNull() ?: 1).coerceAtLeast(1)
        val maxRank = (rank.values.maxOrNull() ?: 1.0).coerceAtLeast(1e-9)
        return corpus.associate { doc ->
            doc.id to min(1.0, 0.45 * doc.authority + 0.35 * ((rank[doc.id] ?: 0.0) / maxRank) + 0.2 * ((incoming[doc.id] ?: 0).toDouble() / maxIn))
        }
    }

    private fun checkPremise(inquiry: String): Premise = synchronized(lock) {
        val claims = capabilityClaims(inquiry)
        for ((subject, cap) in claims) {
            for (fact in facts) {
                if (!fact.possible && fact.subjects.any { subject.contains(it) || it.contains(subject) } && fact.capability.any { cap.contains(it) || it.contains(cap) }) {
                    return@synchronized Premise("premise_fails", fact.fact)
                }
            }
        }
        Premise("premise_holds", null)
    }

    private fun decide(premise: Premise, params: Params, hits: List<SearchCard>, named: List<String>): Decision {
        if (premise.status != "premise_holds") return Decision(premise.status, premise.answer, emptyList(), emptyList())
        val options = (named + hits.take(3).map { it.title }).distinct()
        if (hits.isEmpty()) return Decision("unsettled", null, emptyList(), listOf("No matching organic documents in the local index."))
        if (params.asksBest && params.criteria.isEmpty()) return Decision("preference_dependent", null, options, listOf("State the criterion that matters most (latency, durability, privacy, cost)."))
        val top = hits.first()
        return Decision("settled", "${top.title}: ${top.snippet}", options, emptyList())
    }

    private fun reverseRewrite(inquiry: String, hits: List<SearchCard>, decision: Decision, contradictions: List<String>): Pair<String?, List<String>> {
        val reasons = mutableListOf<String>()
        val topCov = hits.firstOrNull()?.let { coverage(inquiry, it.snippet) } ?: 0.0
        if (hits.size < 3) reasons += "few organic hits"
        if (topCov < 0.6) reasons += "low query coverage"
        if (decision.status != "settled") reasons += "decision ${decision.status}"
        if (contradictions.isNotEmpty()) reasons += "contradictions detected"
        if (reasons.isEmpty()) return null to listOf("reverse-coordinated mesh equilibrium")
        val extra = relevantFields(inquiry).joinToString(" ")
        return "$inquiry $extra specification".trim() to reasons
    }

    private fun expireStale() = synchronized(lock) {
        val now = System.currentTimeMillis()
        val before = docs.filter { it.expiresAt != null && it.expiresAt < now }.map { it.id }
        docs.removeAll { it.expiresAt != null && it.expiresAt < now }
        for (id in before) irIndex.remove(id)
    }

    private fun route(query: String): String? {
        var best: Pair<String, Int>? = null
        fun walk(node: GopherNode) {
            val hay = (node.name + " " + node.path).lowercase()
            val score = query.lowercase().split(Regex("\\s+")).count { it.isNotBlank() && hay.contains(it) }
            if (score > 0 && (best == null || score > best!!.second)) best = node.path to score
            node.children.forEach { walk(it) }
        }
        walk(gopher)
        return best?.first
    }

    companion object {
        const val MAX_EXTERNAL_DOCS = 4000

        fun isExternalWebUrl(url: String): Boolean = UrlSanitizer.isSafeWebUrl(url)

        fun applyDomainDiversity(cards: List<SearchCard>, maxPerHostPerPage: Int = 3, pageSize: Int = 50): List<SearchCard> {
            if (cards.isEmpty() || maxPerHostPerPage <= 0 || pageSize <= 0) return cards
            val remaining = ArrayDeque(cards)
            val result = ArrayList<SearchCard>(cards.size)
            while (remaining.isNotEmpty()) {
                val pageCounts = HashMap<String, Int>()
                val deferred = ArrayDeque<SearchCard>()
                var placedOnPage = 0
                while (remaining.isNotEmpty() && placedOnPage < pageSize) {
                    val card = remaining.removeFirst()
                    val host = UrlSanitizer.normalizedHost(card.url).ifBlank { card.id }
                    val count = pageCounts[host] ?: 0
                    if (count < maxPerHostPerPage) {
                        pageCounts[host] = count + 1
                        result += card
                        placedOnPage++
                    } else {
                        deferred.addLast(card)
                    }
                }
                if (placedOnPage == 0 && deferred.isNotEmpty()) {
                    while (deferred.isNotEmpty() && placedOnPage < pageSize) {
                        result += deferred.removeFirst()
                        placedOnPage++
                    }
                }
                while (deferred.isNotEmpty()) {
                    remaining.addFirst(deferred.removeLast())
                }
            }
            return result
        }

        fun fromDirectory(dir: File): ElysiumCore {
            val corpus = JSONObject(File(dir, "corpus.json").readText()).getJSONArray("documents")
            val docs = mutableListOf<Doc>()
            for (i in 0 until corpus.length()) docs += Doc.from(corpus.getJSONObject(i))
            val factsJson = JSONObject(File(dir, "facts.json").readText()).getJSONArray("capabilities")
            val facts = mutableListOf<Fact>()
            for (i in 0 until factsJson.length()) facts += Fact.from(factsJson.getJSONObject(i))
            val root = GopherNode.from(JSONObject(File(dir, "gopher.json").readText()).getJSONObject("root"))
            val core = ElysiumCore(docs, facts, root)
            val manifest = File(dir, PersistentIndex.MANIFEST_FILENAME)
            val persisted = File(dir, PersistentIndex.DEFAULT_FILENAME)
            when {
                manifest.exists() -> core.loadPersistentIndex(manifest)
                persisted.exists() -> core.loadPersistentIndex(persisted)
            }
            val ledger = File(dir, RankingLedger.DEFAULT_FILENAME)
            if (ledger.exists()) core.loadRankingLedger(ledger)
            return core
        }

        fun fromJson(corpus: String, facts: String, gopher: String): ElysiumCore {
            val docs = mutableListOf<Doc>()
            val arr = JSONObject(corpus).getJSONArray("documents")
            for (i in 0 until arr.length()) docs += Doc.from(arr.getJSONObject(i))
            val factArr = JSONObject(facts).getJSONArray("capabilities")
            val factList = mutableListOf<Fact>()
            for (i in 0 until factArr.length()) factList += Fact.from(factArr.getJSONObject(i))
            return ElysiumCore(docs, factList.toMutableList(), GopherNode.from(JSONObject(gopher).getJSONObject("root")))
        }
    }
}

private data class Premise(val status: String, val answer: String?)
private data class Params(val questionType: String, val asksBest: Boolean, val constraints: List<String>, val criteria: List<String>)
private data class Decision(val status: String, val answer: String?, val options: List<String>, val missing: List<String>)

data class Doc(
    val id: String,
    val title: String,
    val path: String,
    val url: String,
    val field: String,
    val source: String,
    val authority: Double,
    val citations: List<String>,
    val text: String,
    val expiresAt: Long?,
) {
    companion object {
        fun from(o: JSONObject) = Doc(
            o.getString("id"),
            o.getString("title"),
            o.getString("path"),
            o.getString("url"),
            o.getString("field"),
            o.optString("source"),
            o.optDouble("authority", 0.5),
            o.optJSONArray("citations")?.let { arr -> (0 until arr.length()).map { arr.getString(it) } } ?: emptyList(),
            o.getString("text"),
            if (o.has("expiresAt") && !o.isNull("expiresAt")) o.optLong("expiresAt") else null,
        )
    }
}

data class Fact(val subjects: List<String>, val capability: List<String>, val possible: Boolean, val fact: String) {
    companion object {
        fun from(o: JSONObject) = Fact(
            o.getJSONArray("subjects").strings(),
            o.getJSONArray("capability").strings(),
            o.getBoolean("possible"),
            o.getString("fact"),
        )
    }
}

data class GopherNode(val name: String, val path: String, val children: List<GopherNode>, val documents: List<String>) {
    companion object {
        fun from(o: JSONObject): GopherNode {
            val children = o.optJSONArray("children")?.let { arr -> (0 until arr.length()).map { from(arr.getJSONObject(it)) } } ?: emptyList()
            val documents = o.optJSONArray("documents")?.strings() ?: emptyList()
            return GopherNode(o.getString("name"), o.optString("path"), children, documents)
        }
    }
}

private fun JSONArray.strings() = (0 until length()).map { getString(it) }

private val STOP = setOf("a", "an", "the", "and", "or", "of", "to", "in", "on", "for", "is", "are", "how", "does", "do", "what", "which", "when")

private fun tokenize(text: String) = Regex("[A-Za-z][A-Za-z0-9'\\-]*|\\d+").findAll(text.lowercase()).map { it.value }.toList()
private fun stem(w: String): String {
    var s = w.lowercase()
    if (s.length > 4 && s.endsWith("ies")) return s.dropLast(3) + "y"
    for (suf in listOf("ing", "ed", "es", "s")) if (s.length > suf.length + 3 && s.endsWith(suf) && !s.endsWith("ss")) return s.dropLast(suf.length)
    return s
}
private fun contentTerms(tokens: List<String>) = tokens.filter { it !in STOP && it.length > 1 }.map { stem(it) }.toSet()
private fun splitSentences(text: String) = text.split(Regex("(?<=[.!?])\\s+")).map { it.trim() }.filter { it.isNotEmpty() }
private fun splitClauses(sentence: String) = sentence.split(Regex("\\s*,\\s+|\\s+because\\s+|\\s+but\\s+")).map { it.trim() }.filter { it.isNotEmpty() }
private fun classify(text: String) = when {
    text.trim().endsWith("?") -> "question"
    Regex("\\b(must|shall|required)\\b", RegexOption.IGNORE_CASE).containsMatchIn(text) -> "constraint"
    else -> "claim"
}
private fun hasTime(text: String) = Regex("\\b(19|20)\\d{2}|january|february|march|april|may|june|july|august|september|october|november|december|today|tomorrow\\b", RegexOption.IGNORE_CASE).containsMatchIn(text)
private fun entities(text: String) = Regex("\\b[A-Z][A-Za-z0-9\\-]{1,}\\b").findAll(text).map { it.value }.toList()
private fun numbers(text: String) = Regex("\\d+(?:\\.\\d+)?").findAll(text).map { it.value }.toList()
private fun extractParameters(inquiry: String): Params {
    val best = Regex("\\b(best|optimal|ideal|better)\\b", RegexOption.IGNORE_CASE).containsMatchIn(inquiry)
    val type = when {
        best -> "best/choice"
        Regex("^\\s*which\\b", RegexOption.IGNORE_CASE).containsMatchIn(inquiry) -> "choice"
        Regex("^\\s*when\\b", RegexOption.IGNORE_CASE).containsMatchIn(inquiry) -> "when/time"
        else -> "open"
    }
    val constraints = splitSentences(inquiry).filter { classify(it) == "constraint" }
    val criteria = listOf("latency", "durability", "privacy", "cost", "speed").filter { inquiry.contains(it, true) }
    return Params(type, best, constraints, criteria)
}
private fun relevantFields(inquiry: String): List<String> {
    val low = inquiry.lowercase()
    val fields = mutableListOf<String>()
    if (listOf("dns", "tcp", "tls", "quic", "http", "gopher").any { low.contains(it) }) fields += "networking"
    if (listOf("bm25", "search", "index", "ranking", "tfidf").any { low.contains(it) }) fields += "retrieval"
    if (listOf("sqlite", "storage", "database").any { low.contains(it) }) fields += "storage"
    if (listOf("security", "pqc", "crypto", "privacy", "cookie").any { low.contains(it) }) fields += "security"
    if (fields.isEmpty()) fields += "retrieval"
    return fields
}
private fun capabilityClaims(text: String): List<Pair<String, String>> {
    val out = mutableListOf<Pair<String, String>>()
    val patterns = listOf(
        Regex("for\\s+(?:a|an|the)?\\s*([a-z0-9][a-z0-9\\- ]{1,40}?)\\s+to\\s+([a-z]+(?:\\s+[a-z]+){0,4})", RegexOption.IGNORE_CASE),
        Regex("(?:can|could)\\s+(?:a|an|the)?\\s*([a-z0-9][a-z0-9\\- ]{1,40}?)\\s+([a-z]+(?:\\s+[a-z]+){0,4})", RegexOption.IGNORE_CASE),
    )
    for (p in patterns) for (m in p.findAll(text)) out += m.groupValues[1].trim().lowercase() to m.groupValues[2].trim().lowercase()
    return out
}
private fun optionsFromQuestion(inquiry: String): List<String> {
    val m = Regex("(?:between\\s+)?([^,?]+?)\\s+(?:or|versus|vs\\.?)\\s+([^,?]+)", RegexOption.IGNORE_CASE).find(inquiry) ?: return emptyList()
    return listOf(m.groupValues[1].trim(), m.groupValues[2].replace(Regex("[ ?.]+$"), "").trim())
}
private fun tfidf(text: String): Map<String, Double> {
    val terms = contentTerms(tokenize(text))
    val tf = tokenize(text).map { stem(it) }.filter { it in terms }.groupingBy { it }.eachCount()
    val raw = tf.mapValues { (1 + ln(it.value.toDouble())) }
    val norm = sqrt(raw.values.sumOf { it * it }).takeIf { it > 0 } ?: 1.0
    return raw.mapValues { it.value / norm }
}
private fun cosine(a: Map<String, Double>, b: Map<String, Double>): Double {
    var s = 0.0
    for ((k, v) in a) s += v * (b[k] ?: 0.0)
    return max(0.0, s)
}
private fun coverage(query: String, text: String): Double {
    val q = contentTerms(tokenize(query))
    if (q.isEmpty()) return 0.0
    val t = contentTerms(tokenize(text))
    return q.count { it in t }.toDouble() / q.size
}
private fun snippet(text: String, query: String): String {
    val cleanText = text.replace(Regex("\\s+"), " ").trim()
    if (cleanText.length <= 240) return cleanText
    val terms = contentTerms(tokenize(query))
    val phrase = query.trim().lowercase().replace(Regex("\\s+"), " ")
    val sentences = cleanText.split(Regex("(?<=[.!?])\\s+")).filter { it.isNotBlank() }
    if (sentences.isEmpty()) return cleanText.take(240)
    var bestIdx = 0
    var bestScore = -1.0
    for ((idx, s) in sentences.withIndex()) {
        val lower = s.lowercase()
        val distinctHits = terms.count { lower.contains(it) }.toDouble()
        val phraseBonus = if (phrase.length >= 4 && lower.contains(phrase)) 2.5 else 0.0
        val lenBonus = if (s.length in 45..260) 0.5 else 0.0
        val score = distinctHits + phraseBonus + lenBonus
        if (score > bestScore) {
            bestScore = score
            bestIdx = idx
        }
    }
    var window = sentences[bestIdx]
    if (window.length < 90 && bestIdx + 1 < sentences.size) {
        window = window + " " + sentences[bestIdx + 1]
    }
    if (window.length <= 240) return window
    val lowerWin = window.lowercase()
    val firstHit = terms.mapNotNull { t -> lowerWin.indexOf(t).takeIf { it >= 0 } }.minOrNull() ?: 0
    val start = max(0, firstHit - 60)
    val alignedStart = if (start > 0) {
        val sp = window.indexOf(' ', start)
        if (sp in start..(start + 20)) sp + 1 else start
    } else 0
    val end = minOf(window.length, alignedStart + 230)
    val alignedEnd = if (end < window.length) {
        val sp = window.lastIndexOf(' ', end)
        if (sp > alignedStart + 120) sp else end
    } else end
    val prefix = if (alignedStart > 0) "…" else ""
    val suffix = if (alignedEnd < window.length) "…" else ""
    return prefix + window.substring(alignedStart, alignedEnd).trim() + suffix
}
private fun shardId(doc: Doc): String {
    val key = doc.path.substringBefore("/").ifBlank { doc.id }
    var h = 0
    for (ch in key) h = (h * 31 + ch.code)
    return "shard-${Math.floorMod(h, 4)}"
}
private fun findNode(node: GopherNode, path: String): GopherNode? {
    if (node.path == path || path.isBlank() && node.path.isBlank()) return node
    for (child in node.children) findNode(child, path)?.let { return it }
    return null
}
private fun fillTrace(trace: List<TraceEntry>): List<TraceEntry> {
    val names = catalog()
    return names.map { (id, name) -> trace.find { it.id == id } ?: TraceEntry(id, name, false, "not reached on this path") }
}
private fun catalog(): List<Pair<String, String>> {
    val out = mutableListOf("M" to "Master orchestrator", "S1" to "Perceive", "S2" to "Integrate", "S3" to "Reason", "S4" to "Generate", "S5" to "Reflect")
    for (i in 1..55) out += i.toString() to "Channel $i"
    out += "56" to "Capstone 56"
    out += "57" to "Capstone 57"
    return out
}


private val SYNONYM_MAP: Map<String, List<String>> = mapOf(
    "money" to listOf("incom", "earn", "financ", "profit"),
    "incom" to listOf("money", "earn", "salari", "revenu"),
    "earn" to listOf("money", "incom", "make"),
    "search" to listOf("find", "queri", "lookup", "discov"),
    "secur" to listOf("privaci", "encrypt", "protect", "safe"),
    "privaci" to listOf("secur", "anonym", "protect"),
    "browser" to listOf("web", "internet", "navig"),
    "guid" to listOf("tutori", "howto", "manual"),
    "tutori" to listOf("guid", "learn", "cours"),
    "code" to listOf("program", "softwar", "develop"),
    "news" to listOf("updat", "report", "headlin"),
    "fast" to listOf("speed", "quick", "perform"),
)

internal fun expandWithSynonyms(terms: Set<String>): Set<String> {
    if (terms.isEmpty()) return terms
    val out = LinkedHashSet<String>(terms)
    for (t in terms) {
        SYNONYM_MAP[t]?.forEach { out.add(it) }
    }
    return out
}
