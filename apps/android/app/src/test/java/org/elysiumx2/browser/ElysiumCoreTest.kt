package org.elysiumx2.browser

import org.elysiumx2.browser.core.ElysiumCore
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class ElysiumCoreTest {
    private fun core(): ElysiumCore {
        val candidates = listOf(
            File("../../../packages/core/data"),
            File("../../packages/core/data"),
            File("src/main/assets/core"),
        )
        val dir = candidates.firstOrNull { File(it, "corpus.json").exists() }
            ?: error("core data not found from ${File(".").absolutePath}")
        return ElysiumCore.fromDirectory(dir)
    }

    @Test
    fun premiseGateReturnsZeroOptions() {
        val result = core().search("When is the best time for a packet to travel faster than light?")
        assertEquals("premise_fails", result.decisionStatus)
        assertTrue(result.options.isEmpty())
        assertTrue(result.cards.isEmpty())
    }

    @Test
    fun hybridSearchFindsBm25AndRecordsTrace() {
        val result = core().search("How does BM25 rank documents in an inverted index?")
        assertTrue(result.cards.any { it.title.contains("BM25") || it.id == "ir-bm25" })
        assertEquals(63, result.trace.size)
        assertEquals(63, result.trace.count { it.ran })
        assertEquals(0, result.trace.count { !it.ran })
        assertTrue(result.trace.any { it.id == "22" && it.ran })
        assertTrue(result.trace.any { it.id == "56" && it.ran })
        assertTrue(result.trace.any { it.id == "57" && it.ran })
        assertTrue(result.heatmap.size == 25)
        assertTrue(result.fluxConverged)
        assertTrue(result.secondPassQuery != null || result.secondPassReasons.isNotEmpty())
    }

    @Test
    fun detectsNumericAndNegationContradictions() {
        val five = org.elysiumx2.browser.engine.FiveStage.integrate(
            "The cache TTL is 30 seconds. The cache TTL is 300 seconds. The cache is enabled. The cache is not enabled.",
            "",
            emptyList(),
        )
        val joined = five.contradictions.joinToString(" ")
        assertTrue(joined.contains("numeric") || joined.contains("negation"))
        assertTrue(five.flux.all { it.converged })
        assertEquals(25, five.grid.size)
        assertEquals(5, five.rotations)
    }

    @Test
    fun feedbackReweightsFieldPrior() {
        val engine = core()
        val before = engine.fieldPrior("information retrieval")
        engine.recordFeedback("ir-bm25", true)
        assertTrue(engine.fieldPrior("information retrieval") > before)
    }

    @Test
    fun fifteenResolversAreConfigured() {
        val dns = DnsEngine(ShieldEngine())
        assertEquals(15, dns.resolvers.size)
        assertTrue(dns.resolvers.any { it.ip == "1.1.1.1" })
        assertTrue(dns.resolvers.any { it.doh.startsWith("https://") })
    }
}
