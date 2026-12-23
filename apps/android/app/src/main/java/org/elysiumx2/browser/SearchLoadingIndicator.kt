package org.elysiumx2.browser

/**
 * Pure (JVM-testable) model for the top-left eX² search-loading indicator:
 * which navigations count as an active search, the alternating dot frames of the
 * tiny "searching..." label, and the searching/idle state transitions.
 */
object SearchLoadingIndicator {
    const val LABEL = "searching..."
    const val DOT_COUNT = 3
    const val DOT_TICK_MS = 320L
    const val SPIN_DURATION_MS = 680L
    private const val PREFIX = "searching"

    /** True when [url] is an ElysiumX² results page with a non-blank query (Organic or Web Compare, any page). */
    fun isSearchRequest(url: String): Boolean =
        url.startsWith("elysium://search") && UriQuery.param(url, "q").isNotBlank()

    /** "organic" or "compare" for a search URL (defaults to organic, mirroring the renderer). */
    fun tabOf(url: String): String =
        UriQuery.param(url, "tab").lowercase().takeIf { it == "compare" } ?: "organic"

    /** Number of visible dots for animation [tick]: 1, 2, 3, 1, 2, 3, ... */
    fun visibleDots(tick: Long): Int {
        val t = if (tick < 0) 0L else tick
        return (t % DOT_COUNT).toInt() + 1
    }

    /**
     * Per-character visibility mask for [LABEL] at [tick]. The prefix "searching" and the first
     * dot are always visible; trailing dots toggle so the word never shifts horizontally.
     */
    fun frameMask(tick: Long): BooleanArray {
        val visible = visibleDots(tick)
        return BooleanArray(LABEL.length) { i ->
            val dotIndex = i - PREFIX.length // 0..2 for the three dots, negative for the word
            dotIndex < visible
        }
    }

    /** Debug/text rendering of the frame with hidden dots replaced by spaces (same width). */
    fun frameText(tick: Long): String {
        val mask = frameMask(tick)
        return String(CharArray(LABEL.length) { i -> if (mask[i]) LABEL[i] else ' ' })
    }
}

/** Tracks whether the indicator is searching and which navigation generation owns it. */
class SearchLoadingIndicatorState {
    var searching: Boolean = false
        private set
    var ownerGeneration: Long = -1L
        private set

    /** Begin (or restart) the searching state for navigation [generation]. */
    fun start(generation: Long) {
        searching = true
        ownerGeneration = generation
    }

    /**
     * Finish the search owned by [generation]. Returns true if the indicator became idle.
     * A stale completion from a superseded navigation is ignored.
     */
    fun finish(generation: Long): Boolean {
        if (!searching || ownerGeneration != generation) return false
        reset()
        return true
    }

    /** Unconditionally return to idle (navigation elsewhere, destroy). */
    fun reset() {
        searching = false
        ownerGeneration = -1L
    }
}
