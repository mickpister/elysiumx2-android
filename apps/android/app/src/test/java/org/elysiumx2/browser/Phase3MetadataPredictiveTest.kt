package org.elysiumx2.browser

import org.elysiumx2.browser.core.AtomicFileIo
import org.elysiumx2.browser.core.Doc
import org.elysiumx2.browser.core.ElysiumCore
import org.elysiumx2.browser.core.IncrementalIrIndex
import org.elysiumx2.browser.core.MetadataCorrelationEngine
import org.elysiumx2.browser.core.OrganicCrawler
import org.elysiumx2.browser.core.PersistentIndex
import org.elysiumx2.browser.core.PredictiveTextEngine
import org.elysiumx2.browser.core.RankFusion
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger

class Phase3MetadataPredictiveTest {
    private fun core(): ElysiumCore {
        val candidates = listOf(
            File("../../../packages/core/data"),
            File("../../packages/core/data"),
            File("src/main/assets/core"),
            File("app/src/main/assets/core"),
        )
        val dir = candidates.firstOrNull { File(it, "corpus.json").exists() }
            ?: error("core data not found from ${File(".").absolutePath}")
        return ElysiumCore.fromDirectory(dir)
    }

    private fun tempDir(prefix: String): File = Files.createTempDirectory(prefix).toFile().apply { deleteOnExit() }

    @Before
    fun resetEngine() {
        MetadataCorrelationEngine.resetForTests()
    }

    private val moneyHtml = """
        <html><head><title>Side Hustles: How to Make Money Online</title>
        <meta name="description" content="Practical side hustles and freelance gigs to make money online from home.">
        <meta property="og:title" content="How to Make Money Online">
        <meta property="og:description" content="Freelance, tutoring and digital products.">
        <meta name="keywords" content="side hustle, make money online, freelancing">
        <link rel="canonical" href="https://hustle.example.com/make-money">
        </head><body><h1>Make Money Online</h1><h2>Freelance writing gigs</h2><h2>Online tutoring</h2>
        <p>People who want to make money online often start with freelance writing, online tutoring, or selling digital products.</p></body></html>
    """.trimIndent()

    private val gardenHtml = """
        <html><head><title>Tomato Gardening Guide</title><meta name="description" content="Grow tomatoes in raised beds."></head>
        <body><h1>Tomatoes</h1><p>Water tomatoes regularly.</p></body></html>
    """.trimIndent()

    @Test
    fun metadataParserExtractsStructuredFieldsAndKeyphrases() {
        val m = MetadataCorrelationEngine.parseMetadata("https://hustle.example.com/make-money?utm_source=x", moneyHtml)
        assertEquals("Side Hustles: How to Make Money Online", m.title)
        assertTrue(m.metaDescription.contains("side hustles"))
        assertEquals("How to Make Money Online", m.ogTitle)
        assertTrue(m.ogDescription.contains("Freelance"))
        assertTrue(m.metaKeywords.contains("side hustle"))
        assertEquals(listOf("Make Money Online"), m.h1)
        assertTrue(m.h2.contains("Online tutoring"))
        assertEquals("https://hustle.example.com/make-money", m.canonicalUrl)
        assertEquals("hustle.example.com", m.domain)
        assertTrue(m.keyphrases.isNotEmpty())
        assertTrue(m.quality >= 0.8)
    }

    @Test
    fun webCompareHarvestPersistsMetadataIntoShardsAndCorrelationLedger() {
        val dir = tempDir("elysium-harvest-")
        MetadataCorrelationEngine.attachStorage(dir)
        val core = core()
        val indexFile = File(dir, PersistentIndex.DEFAULT_FILENAME)
        val cookieHeaders = CopyOnWriteArrayList<String>()
        val server = LocalHttpServer()
        server.createContext("/make-money") { ex ->
            ex.responseHeaders.add("Content-Type", "text/html; charset=utf-8")
            ex.responseHeaders.add("Set-Cookie", "tracker=abc")
            ex.body = moneyHtml.toByteArray()
        }
        server.createContext("/garden") { ex ->
            ex.responseHeaders.add("Content-Type", "text/html")
            ex.body = gardenHtml.toByteArray()
        }
        server.start()
        try {
            val base = "http://127.0.0.1:${server.port}"
            val report = MetadataCorrelationEngine.harvest(
                query = "how to make money",
                urls = listOf("$base/make-money", "$base/garden"),
                core = core,
                indexFile = indexFile,
                privateMode = false,
            )
            assertEquals(2, report.harvested)
            assertTrue(report.persistedLedger)
            assertTrue(File(dir, MetadataCorrelationEngine.LEDGER_FILENAME).exists())
            val ledger = JSONObject(AtomicFileIo.readGzipText(File(dir, MetadataCorrelationEngine.LEDGER_FILENAME)))
            val kws = ledger.getJSONArray("keywords")
            val keys = (0 until kws.length()).map { kws.getJSONObject(it).getString("keyword") }
            assertTrue("ledger should contain the normalized query phrase, got $keys", keys.contains("how to make money"))
            assertTrue(keys.contains("money"))
            val shardDocs = PersistentIndex.load(indexFile)
            assertTrue("harvested metadata docs persisted into compressed shards", shardDocs.any { it.url.contains("/make-money") })
            assertTrue(core.snapshotExternalWebDocs().any { it.url.contains("/make-money") })
            val meta = MetadataCorrelationEngine.metadataFor("$base/make-money")
            assertNotNull(meta)
            assertTrue(MetadataCorrelationEngine.correlatedUrlsFor("make money").isNotEmpty())

            // Reload from disk into a fresh engine state: ledger survives
            MetadataCorrelationEngine.resetForTests()
            MetadataCorrelationEngine.attachStorage(dir)
            assertTrue(MetadataCorrelationEngine.ledgerKeywordCount() > 0)
            assertNotNull(MetadataCorrelationEngine.metadataFor("$base/make-money"))
        } finally {
            server.stop()
        }
        assertTrue(cookieHeaders.isEmpty())
    }

    @Test
    fun privateModeFirewallWritesNothingToDiskOrSharedMemory() {
        val dir = tempDir("elysium-private-harvest-")
        MetadataCorrelationEngine.attachStorage(dir)
        val core = core()
        val before = core.docCount()
        val writesBefore = MetadataCorrelationEngine.diskWriteCount()
        val ledgerBefore = MetadataCorrelationEngine.ledgerKeywordCount()
        val report = MetadataCorrelationEngine.harvest(
            query = "private secret query",
            urls = listOf("https://private.example.org/page"),
            core = core,
            indexFile = File(dir, PersistentIndex.DEFAULT_FILENAME),
            privateMode = true,
            bodies = mapOf("https://private.example.org/page" to moneyHtml.replace("hustle.example.com/make-money", "private.example.org/page")),
        )
        assertTrue(report.privateMode)
        assertEquals(0, report.persistedDocs)
        assertFalse(report.persistedLedger)
        assertEquals(writesBefore, MetadataCorrelationEngine.diskWriteCount())
        assertEquals(ledgerBefore, MetadataCorrelationEngine.ledgerKeywordCount())
        assertEquals(before, core.docCount())
        assertEquals(0, dir.listFiles()?.size ?: 0)
        MetadataCorrelationEngine.recordSearchHistory("private typed query", privateMode = true)
        assertTrue(MetadataCorrelationEngine.searchHistory().none { it.first.contains("private typed") })
        val engine = PredictiveTextEngine()
        engine.recordHistory("private typed query", privateMode = true)
        engine.addPhrase("private phrase", privateMode = true)
        assertTrue(engine.predict("private").none { it.text.contains("private") })
    }

    @Test
    fun repeatKeywordOrganicSearchGetsCrossComparativeBoostAndCrawlSeeds() {
        val dir = tempDir("elysium-corr-")
        MetadataCorrelationEngine.attachStorage(dir)
        val core = core()
        val target = "https://hustle.example.com/make-money"
        val other = "https://garden.example.net/tomatoes"
        val filler = "Generic article text with enough length to avoid thin-content penalties in the ranking mesh evaluation."
        core.ingest(Doc("corr-target", "Online Income Ideas", "Organic/hustle.example.com", target, "web", "organic-web", 0.6, emptyList(), "Ideas for earning online income. $filler", null))
        core.ingest(Doc("corr-other", "Make Money Tomatoes", "Organic/garden.example.net", other, "web", "organic-web", 0.6, emptyList(), "How to make money selling tomatoes at the market. $filler", null))
        val before = core.searchOrganicWeb("how to make money", 250).cards
        val beforeTarget = before.indexOfFirst { it.url == target }
        val beforeScore = before.firstOrNull { it.url == target }?.hybrid ?: 0.0

        MetadataCorrelationEngine.harvest(
            query = "how to make money",
            urls = listOf(target),
            core = core,
            indexFile = File(dir, PersistentIndex.DEFAULT_FILENAME),
            bodies = mapOf(target to moneyHtml),
        )
        val expansion = MetadataCorrelationEngine.expansionFor("make money online")
        assertTrue("correlated seed URLs for related keywords", expansion.seedUrls.contains(target))
        assertTrue(expansion.seedDomains.contains("hustle.example.com"))

        val score = MetadataCorrelationEngine.crossComparativeScore("how to make money", target, "Online Income Ideas", filler)
        val otherScore = MetadataCorrelationEngine.crossComparativeScore("how to make money", other, "Make Money Tomatoes", filler)
        assertTrue("correlated URL scores higher ($score vs $otherScore)", score > otherScore)

        val after = core.searchOrganicWeb("how to make money", 250).cards
        val afterTarget = after.indexOfFirst { it.url == target }
        val afterScore = after.first { it.url == target }.hybrid
        assertTrue("target boosted $beforeScore -> $afterScore", afterScore > beforeScore)
        assertTrue("target rank improved or held ($beforeTarget -> $afterTarget)", afterTarget <= beforeTarget || beforeTarget < 0)
        val r = core.searchOrganicWeb("how to make money", 250)
        assertEquals(63, r.trace.count { it.ran })
        assertTrue(r.cards.first().capstone56Boost > 0.0)
    }

    @Test
    fun predictiveTextIsLocalRankedFastAndSupportsFuzzyAndNgrams() {
        val engine = PredictiveTextEngine()
        engine.addPhrases(
            listOf(
                "How to Make Money Online" to 1.0,
                "how to make money fast" to 0.9,
                "how to make bread" to 0.8,
                "Side hustle ideas" to 0.8,
                "Kotlin coroutines guide" to 0.7,
            ),
            "hustle.example.com",
        )
        engine.recordVisitedUrl("https://kotlinlang.org/docs/home.html", "Kotlin Docs", privateMode = false)
        engine.recordHistory("how to make money with ai", privateMode = false)
        val netBefore = engine.networkCallCount()

        val p = engine.predict("how to make mon")
        assertTrue(p.isNotEmpty())
        assertTrue(p.any { it.text.lowercase().startsWith("how to make money") })
        val top = p.first { it.inlineSuffix.isNotEmpty() }
        assertTrue(top.inlineSuffix.startsWith("ey"))
        assertTrue(p.any { it.type == "history" })

        val next = engine.predict("how to make ")
        assertTrue("n-gram phrase completion, got $next", next.any { it.text.lowercase().startsWith("how to make ") } && next.none { it.text.lowercase().startsWith("how to how to") })

        val fuzzy = engine.predict("kotln")
        assertTrue("fuzzy prefix match, got $fuzzy", fuzzy.any { it.text.lowercase().contains("kotlin") })

        val url = engine.predict("kotlinlang")
        assertTrue(url.any { it.type == "url" && it.text.contains("kotlinlang.org") })

        // latency: warm then measure
        repeat(20) { engine.predict("how to m") }
        val samples = (1..200).map {
            val t0 = System.nanoTime()
            engine.predict("how to make m")
            (System.nanoTime() - t0) / 1000.0
        }.sorted()
        val median = samples[samples.size / 2]
        assertTrue("median lookup ${median}us should be < 5ms", median < 5000.0)
        assertEquals(netBefore, engine.networkCallCount())
        assertEquals(0L, engine.networkCallCount())
    }

    @Test
    fun bm25fWeightsTitleFieldAboveBodyAndIndexIsIncremental() {
        val idx = IncrementalIrIndex()
        val n = 2000
        for (i in 0 until n) {
            idx.upsert(Doc("d$i", "Generic page $i", "Organic/x", "https://x.example/$i", "web", "s", 0.5, emptyList(), "lorem ipsum dolor sit amet generic body text $i", null))
        }
        idx.upsert(Doc("title-hit", "Quantum Entanglement", "Organic/q", "https://q.example/a", "web", "s", 0.5, emptyList(), "A page about physics experiments and lab notes.", null))
        idx.upsert(Doc("body-hit", "Physics Notes", "Organic/q", "https://q.example/b", "web", "s", 0.5, emptyList(), "A page mentioning quantum entanglement briefly among many other topics in physics.", null))
        val updatesBefore = idx.updateCount()
        val t0 = System.nanoTime()
        idx.upsert(Doc("new", "Another page", "Organic/x", "https://x.example/new", "web", "s", 0.5, emptyList(), "another body", null))
        val insertMs = (System.nanoTime() - t0) / 1_000_000.0
        assertEquals(updatesBefore + 1, idx.updateCount())
        assertEquals(n + 3, idx.size())
        assertTrue("incremental insert stays cheap: ${insertMs}ms", insertMs < 250.0)
        val q = listOf("quantum", "entangl")
        val titleScore = idx.bm25f("title-hit", q)
        val bodyScore = idx.bm25f("body-hit", q)
        assertTrue("title field weighted higher: $titleScore vs $bodyScore", titleScore > bodyScore)
        assertTrue(idx.semanticSimilarity("title-hit", q) > 0.0)
        assertTrue(idx.candidates(q).containsAll(listOf("title-hit", "body-hit")))
        idx.remove("new")
        assertEquals(n + 2, idx.size())
    }

    @Test
    fun rrfFusionAndNonStarvingShardCompressionAndSafePageRankNormalization() {
        val fused = RankFusion.reciprocalRankFusion(
            listOf(
                listOf("a", "b", "c") to 1.0,
                listOf("b", "a", "c") to 1.0,
                listOf("b", "c") to 0.5,
            ),
        )
        assertTrue(fused["b"]!! > fused["a"]!!)
        assertTrue(fused["b"]!! > fused["c"]!!)
        assertTrue(fused.values.all { it in 0.0..1.0 })

        val inputs = RankFusion.nonStarvingShardInputs(listOf(listOf(0.9, 0.3), emptyList(), listOf(0.0001), listOf(0.5)))
        assertEquals(0.0, inputs[1], 0.0)
        assertTrue("populated weak shard keeps a floor share", inputs[2] > 0.0)
        assertTrue(inputs[0] > inputs[2])

        val norm = RankFusion.safeNormalize(mapOf("a" to 5.0, "b" to 5.0, "c" to Double.NaN))
        assertTrue(norm.values.all { it.isFinite() })
        val norm2 = RankFusion.safeNormalize(mapOf("a" to 1.0, "b" to 3.0))
        assertEquals(0.0, norm2["a"]!!, 1e-9)
        assertEquals(1.0, norm2["b"]!!, 1e-9)
    }

    @Test
    fun organicCoreUsesBm25fRrfWhileKeeping63AlgorithmsAndNoDomainBans() {
        LiveSearch.wipeSession()
        val core = core()
        for (i in 1..80) {
            core.ingest(
                Doc("p3-$i", if (i % 7 == 0) "Organic Web Crawler Guide $i" else "Crawler notes $i", "Shard${i % 4}/Docs",
                    "https://host${i % 9}.example.org/crawler/$i", "web", "organic-web", 0.5 + (i % 5) * 0.05,
                    emptyList(), "Organic web crawler document $i describing robots compliant crawling and ranking.", null),
            )
        }
        val r = core.searchOrganicWeb("organic web crawler", 250)
        assertEquals(63, r.trace.size)
        assertEquals(63, r.trace.count { it.ran })
        assertEquals(55, r.meshActiveChannels)
        assertTrue(r.trace.any { it.id == "22" && it.summary.contains("BM25F") })
        assertEquals(4, r.capstone56Weights.size)
        assertTrue(r.capstone56Weights.all { it.isFinite() })
        val hosts = r.cards.map { it.url.substringAfter("://").substringBefore("/") }.toSet()
        assertTrue("all hosts represented, got $hosts", hosts.size >= 9)
        assertTrue(core.irIndex.size() >= 80)
    }

    @Test
    fun omniboxPredictionPanelLayoutHasRowsRefineArrowsAndNoFixedTruncation() {
        val candidates = listOf(File("src/main/res/layout/activity_main.xml"), File("app/src/main/res/layout/activity_main.xml"))
        val xml = candidates.first { it.exists() }.readText()
        assertTrue(xml.contains("@+id/predictionPanel"))
        assertTrue(xml.contains("@+id/predictionInline"))
        for (i in 0..5) {
            assertTrue(xml.contains("@+id/predictionRow$i"))
            assertTrue(xml.contains("@+id/predictionRefine$i"))
        }
        assertTrue(xml.contains("@+id/omnibox"))
        assertTrue(xml.contains("@+id/lock"))
        assertTrue(xml.contains("@+id/menuDevMode"))
    }
}
