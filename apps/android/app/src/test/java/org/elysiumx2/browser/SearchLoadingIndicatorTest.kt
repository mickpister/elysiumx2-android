package org.elysiumx2.browser

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class SearchLoadingIndicatorTest {
    private fun layoutXml(): String = listOf(
        File("src/main/res/layout/activity_main.xml"),
        File("app/src/main/res/layout/activity_main.xml"),
    ).first { it.exists() }.readText()

    @Test
    fun captionWordIsCrawlingAndSmallButLegible() {
        assertEquals("crawling", SearchLoadingIndicator.LABEL_WORD)
        assertEquals("crawling...", SearchLoadingIndicator.LABEL)
        assertTrue(SearchLoadingIndicator.LABEL_TEXT_SIZE_SP in 6.5f..7f)
        assertTrue(SearchLoadingIndicator.CAPTION_MIN_WIDTH_DP >= 46f)
    }

    @Test
    fun layoutCaptionUsesCrawlingWithThreeSeparateDotsAndNoTruncation() {
        val xml = layoutXml()
        val start = xml.indexOf("android:id=\"@+id/searchingLabel\"")
        assertTrue("caption row present", start >= 0)
        val row = xml.substring(start, xml.indexOf("</LinearLayout>", start))
        assertTrue(row.contains("android:orientation=\"horizontal\""))
        assertTrue(row.contains("android:layout_width=\"wrap_content\""))
        assertTrue(row.contains("android:text=\"crawling\""))
        assertFalse("old word removed", xml.contains("searching...\""))
        for (id in listOf("searchingWord", "searchingDot1", "searchingDot2", "searchingDot3")) {
            assertTrue("$id present", row.contains("android:id=\"@+id/$id\""))
        }
        assertEquals(3, Regex("android:text=\"\\.\"").findAll(row).count())
        assertTrue(row.contains("android:textSize=\"7sp\""))
        assertTrue(row.contains("android:ellipsize=\"none\""))
        assertTrue(row.contains("android:singleLine=\"true\""))
        // The column wrapping icon + caption is wider than the 36dp slot and never narrower than 46dp.
        val column = xml.substring(xml.indexOf("@+id/homeIndicatorColumn"), xml.indexOf("@+id/searchingLabelSpacer"))
        assertTrue(column.contains("android:layout_width=\"56dp\""))
        assertTrue(column.contains("android:minWidth=\"46dp\""))
        assertTrue(column.contains("android:clipChildren=\"false\""))
    }

    @Test
    fun dotsBounceRapidlyWithStaggeredDelays() {
        assertEquals(480L, SearchLoadingIndicator.DOT_BOUNCE_DURATION_MS)
        assertEquals(listOf(0L, 120L, 240L), SearchLoadingIndicator.DOT_STAGGER_DELAYS_MS.toList())
        assertEquals(2.5f, SearchLoadingIndicator.DOT_BOUNCE_HEIGHT_DP, 0f)
        assertEquals(680L, SearchLoadingIndicator.SPIN_DURATION_MS)
    }

    @Test
    fun dotBounceAndAlphaPulseStayInRangeAndAreStaggered() {
        for (t in 0L..2000L step 10L) {
            for (d in 0 until SearchLoadingIndicator.DOT_COUNT) {
                val y = SearchLoadingIndicator.dotTranslationYDp(d, t)
                assertTrue(y <= 0.0001f && y >= -SearchLoadingIndicator.DOT_BOUNCE_HEIGHT_DP - 0.0001f)
                val a = SearchLoadingIndicator.dotAlpha(d, t)
                assertTrue(a >= SearchLoadingIndicator.DOT_ALPHA_MIN - 0.0001f && a <= SearchLoadingIndicator.DOT_ALPHA_MAX + 0.0001f)
            }
        }
        // Dot 1 peaks mid-cycle (240ms); dots 2 and 3 peak 120ms and 240ms later.
        assertEquals(-2.5f, SearchLoadingIndicator.dotTranslationYDp(0, 240L), 0.01f)
        assertEquals(-2.5f, SearchLoadingIndicator.dotTranslationYDp(1, 360L), 0.01f)
        assertEquals(-2.5f, SearchLoadingIndicator.dotTranslationYDp(2, 480L), 0.01f)
        assertEquals(0f, SearchLoadingIndicator.dotTranslationYDp(1, 0L), 0.0001f)
        assertEquals(SearchLoadingIndicator.DOT_ALPHA_MIN, SearchLoadingIndicator.dotAlpha(2, 0L), 0.0001f)
        // At 240ms the three dots are at different points of the wave.
        val values = (0 until 3).map { SearchLoadingIndicator.dotWave(it, 240L) }
        assertEquals(3, values.map { Math.round(it * 100f) }.toSet().size)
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
        assertFalse(state.finish(1L))
    }

    @Test
    fun staleCompletionFromSupersededSearchDoesNotStopNewerSearch() {
        val state = SearchLoadingIndicatorState()
        state.start(4L)
        state.start(5L)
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
