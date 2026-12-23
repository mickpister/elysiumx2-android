package org.elysiumx2.browser

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SearchLoadingIndicatorTest {
    @Test
    fun dotFramesAlternateOneTwoThreeAndRepeat() {
        val frames = (0L until 7L).map { SearchLoadingIndicator.visibleDots(it) }
        assertEquals(listOf(1, 2, 3, 1, 2, 3, 1), frames)
        assertEquals(1, SearchLoadingIndicator.visibleDots(-5L))
    }

    @Test
    fun frameTextKeepsWordSteadyAndFixedWidth() {
        assertEquals("searching.  ", SearchLoadingIndicator.frameText(0))
        assertEquals("searching.. ", SearchLoadingIndicator.frameText(1))
        assertEquals("searching...", SearchLoadingIndicator.frameText(2))
        assertEquals("searching.  ", SearchLoadingIndicator.frameText(3))
        for (t in 0L..12L) {
            val text = SearchLoadingIndicator.frameText(t)
            assertEquals(SearchLoadingIndicator.LABEL.length, text.length)
            assertTrue(text.startsWith("searching."))
        }
    }

    @Test
    fun frameMaskOnlyTogglesTrailingDots() {
        assertArrayEquals(
            booleanArrayOf(true, true, true, true, true, true, true, true, true, true, false, false),
            SearchLoadingIndicator.frameMask(0),
        )
        assertArrayEquals(
            booleanArrayOf(true, true, true, true, true, true, true, true, true, true, true, false),
            SearchLoadingIndicator.frameMask(1),
        )
        assertArrayEquals(BooleanArray(12) { true }, SearchLoadingIndicator.frameMask(2))
    }

    @Test
    fun timingMatchesDesignSpec() {
        assertEquals(320L, SearchLoadingIndicator.DOT_TICK_MS)
        assertEquals(680L, SearchLoadingIndicator.SPIN_DURATION_MS)
        assertEquals("searching...", SearchLoadingIndicator.LABEL)
    }

    @Test
    fun organicAndWebCompareSearchesIncludingPaginationTriggerIndicator() {
        assertTrue(SearchLoadingIndicator.isSearchRequest("elysium://search?q=hello&tab=organic&page=1"))
        assertTrue(SearchLoadingIndicator.isSearchRequest("elysium://search?q=hello&tab=compare&page=1"))
        assertTrue(SearchLoadingIndicator.isSearchRequest("elysium://search?q=hello&tab=compare&page=3"))
        assertTrue(SearchLoadingIndicator.isSearchRequest("elysium://search?q=hello&tab=organic&page=1&deep=1"))
        assertEquals("compare", SearchLoadingIndicator.tabOf("elysium://search?q=hello&tab=compare&page=2"))
        assertEquals("organic", SearchLoadingIndicator.tabOf("elysium://search?q=hello"))
        assertFalse(SearchLoadingIndicator.isSearchRequest("elysium://search"))
        assertFalse(SearchLoadingIndicator.isSearchRequest("elysium://search?q="))
        assertFalse(SearchLoadingIndicator.isSearchRequest("elysium://newtab"))
        assertFalse(SearchLoadingIndicator.isSearchRequest("https://example.com/?q=hello"))
    }

    @Test
    fun stateTransitionsSearchingThenIdle() {
        val state = SearchLoadingIndicatorState()
        assertFalse(state.searching)
        state.start(1L)
        assertTrue(state.searching)
        assertEquals(1L, state.ownerGeneration)
        assertTrue(state.finish(1L))
        assertFalse(state.searching)
        // Finishing twice is a no-op.
        assertFalse(state.finish(1L))
    }

    @Test
    fun staleCompletionFromSupersededSearchDoesNotStopNewerSearch() {
        val state = SearchLoadingIndicatorState()
        state.start(4L)
        state.start(5L) // e.g. user switched Organic -> Web Compare while the first was running
        assertFalse(state.finish(4L))
        assertTrue(state.searching)
        assertTrue(state.finish(5L))
        assertFalse(state.searching)
    }

    @Test
    fun navigationAwayOrDestroyResetsToIdle() {
        val state = SearchLoadingIndicatorState()
        state.start(9L)
        state.reset()
        assertFalse(state.searching)
        assertEquals(-1L, state.ownerGeneration)
        assertFalse(state.finish(9L))
    }
}
