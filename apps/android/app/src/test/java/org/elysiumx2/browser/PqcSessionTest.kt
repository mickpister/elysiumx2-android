package org.elysiumx2.browser

import org.elysiumx2.browser.pqc.AndroidKeyring
import org.elysiumx2.browser.pqc.PqcCrypto
import org.elysiumx2.browser.pqc.PqcSession
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PqcSessionTest {
    @Test
    fun bindsLegacyCertificateSealsCookieAndFailsClosedOnCertChange() {
        val keyring = AndroidKeyring()
        val pkTls = PqcCrypto.random(294)
        val sid = PqcCrypto.random(32)
        val ssTls = PqcCrypto.random(32)
        val signature = keyring.sign(pkTls, sid)
        assertEquals(3309, signature.size)
        assertTrue(keyring.verify(signature, pkTls, sid))
        assertTrue(keyring.verifyBackup(keyring.signBackup(pkTls, sid), pkTls, sid))

        val session = PqcSession(keyring)
        session.bind("legacy.test", "TLSv1.2", pkTls, ssTls, sid)
        assertEquals("ACTIVE", session.state)
        assertEquals(32, session.keys!!.kSess.size)
        assertEquals(32, session.keys!!.kCookie.size)
        assertEquals(32, session.keys!!.kSync.size)
        session.sealCookie("https://legacy.test", "sid", "legacy-cookie")
        assertEquals("legacy-cookie", session.openCookie("https://legacy.test", "sid", pkTls, sid))

        val rotated = PqcCrypto.random(294)
        assertFalse(session.observeCertificate(rotated))
        assertEquals("FAIL_CLOSED", session.state)
        assertNull(session.keys)
        assertTrue(session.cookies.isEmpty())
    }

    @Test
    fun rejectsReplaySequence() {
        val session = PqcSession()
        session.bind("origin.test", "TLSv1", PqcCrypto.random(128), PqcCrypto.random(32))
        assertTrue(session.accept(1, true))
        assertFalse(session.accept(1, true))
        assertEquals("FAIL_CLOSED", session.state)
        assertNull(session.keys)
    }
}
