package org.elysiumx2.browser

import org.elysiumx2.browser.pqc.PqcSession
import org.elysiumx2.browser.pqc.UNIDIRECTIONAL_WARNING
import org.elysiumx2.browser.pqc.WRAPPER_REPO
import org.elysiumx2.browser.pqc.WrapRuntime
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class WrapLockTest {
    @Test
    fun ordinaryOriginStaysUnidirectionalWithWarningAndWrapperLink() {
        val session = PqcSession()
        val inspection = WrapRuntime.inspection("example.com", session)
        assertEquals("UNIDIRECTIONAL", inspection.mode)
        assertEquals("maroon", inspection.lock)
        assertEquals(UNIDIRECTIONAL_WARNING, inspection.warning)
        assertEquals(WRAPPER_REPO, inspection.wrapperRepo)
        assertTrue(inspection.warning!!.contains("Notify the webmaster to install the ElysiumX² server-side PQC wrapper."))
    }
}
