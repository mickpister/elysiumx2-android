package org.elysiumx2.browser

/**
 * Pure (JVM-testable) model for the top-left eX² search-loading indicator:
 * which navigations count as an active search, the tiny "crawling" caption with
 * three rapidly bouncing dots, and the searching/idle state transitions.
 */
object SearchLoadingIndicator {
    /** Caption word shown under the spinning eX² icon. */
    const val LABEL_WORD = "crawling"
    const val LABEL = "crawling..."
    const val DOT_COUNT = 3

    /** Caption text size in sp: small but crisp and legible. */
    const val LABEL_TEXT_SIZE_SP = 7f

    /** Minimum horizontal room (dp) the caption column must offer so "crawling..." never truncates. */
    const val CAPTION_MIN_WIDTH_DP = 46f

    const val SPIN_DURATION_MS = 680L

    /** One full bounce/pulse cycle of a single dot. */
    const val DOT_BOUNCE_DURATION_MS = 480L

    /** Start offsets for dot 1, dot 2 and dot 3 so the bounce travels left to right. */
    val DOT_STAGGER_DELAYS_MS = longArrayOf(0L, 120L, 240L)

    /** Peak upward travel of a bouncing dot, in dp. */
    const val DOT_BOUNCE_HEIGHT_DP = 2.5f

    /** Alpha pulse range for each dot. */
    const val DOT_ALPHA_MIN = 0.25f
    const val DOT_ALPHA_MAX = 1f

    /** True when [url] is an ElysiumX² results page with a non-blank query (Organic or Web Compare, any page). */
    fun isSearchRequest(url: String): Boolean =
        url.startsWith("elysium://search") && UriQuery.param(url, "q").isNotBlank()

    /** "organic" or "compare" for a search URL (defaults to organic, mirroring the renderer). */
    fun tabOf(url: String): String =
        UriQuery.param(url, "tab").lowercase().takeIf { it == "compare" } ?: "organic"

    /**
     * Eased 0 -> 1 -> 0 wave for a dot at [elapsedMs] since the caption started (AccelerateDecelerate shape).
     * Used to verify the stagger: the three dots peak at different times.
     */
    fun dotWave(dotIndex: Int, elapsedMs: Long): Float {
        val delay = DOT_STAGGER_DELAYS_MS[dotIndex]
        val t = elapsedMs - delay
        if (t < 0L) return 0f
        val phase = (t % DOT_BOUNCE_DURATION_MS).toFloat() / DOT_BOUNCE_DURATION_MS.toFloat()
        return ((1.0 - Math.cos(2.0 * Math.PI * phase)) / 2.0).toFloat()
    }

    /** Vertical offset (dp, negative = up) of a dot at [elapsedMs]. */
    fun dotTranslationYDp(dotIndex: Int, elapsedMs: Long): Float =
        -DOT_BOUNCE_HEIGHT_DP * dotWave(dotIndex, elapsedMs)

    /** Alpha of a dot at [elapsedMs]. */
    fun dotAlpha(dotIndex: Int, elapsedMs: Long): Float =
        DOT_ALPHA_MIN + (DOT_ALPHA_MAX - DOT_ALPHA_MIN) * dotWave(dotIndex, elapsedMs)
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
