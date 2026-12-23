package org.elysiumx2.browser.core

import java.io.File

object Maintenance {
    fun crawl(core: ElysiumCore, seeds: List<String>, indexFile: File? = null): Int = run(core, seeds, indexFile)

    fun run(core: ElysiumCore, seeds: List<String>, indexFile: File? = null): Int {
        val crawlSeeds = seeds.map { CrawlSeed(url = it) }
        val summary = OrganicCrawler.crawl(crawlSeeds, core, indexFile = indexFile, maxPages = 16, maxDepth = 1)
        return summary.indexedDocs
    }

    fun runFromDirectory(core: ElysiumCore, coreDir: File): CrawlSummary {
        val seeds = OrganicCrawler.loadSeeds(File(coreDir, "seeds.json"))
        val indexFile = File(coreDir, PersistentIndex.DEFAULT_FILENAME)
        return OrganicCrawler.crawl(seeds, core, indexFile = indexFile, maxPages = 24, maxDepth = 1)
    }
}
