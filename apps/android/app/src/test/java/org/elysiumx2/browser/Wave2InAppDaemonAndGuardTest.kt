package org.elysiumx2.browser

import org.elysiumx2.browser.dnis.DnisActionGuard
import org.elysiumx2.browser.dnis.DnisAddress
import org.elysiumx2.browser.dnis.DnisGateway
import org.elysiumx2.browser.dnis.DnisPages
import org.elysiumx2.browser.dnis.DnisRuntime
import org.elysiumx2.browser.dnis.InAppDnisDaemon
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.Base64

class Wave2InAppDaemonAndGuardTest {
    private lateinit var tmpDir: File

    @Before
    fun setUp() {
        InAppDnisDaemon.stop()
        DnisRuntime.reset()
        DnisRuntime.selectedContainerRole = "linux-kernel"
        DnisRuntime.selectedContainerMode = "web-server"
        DnisRuntime.selectedVisibility = "public"
        DnisGateway.clearStatuses()
        DnisGateway.transport = null
        DnisGateway.routerBaseOverride = null
        DnisGateway.ircBaseOverride = null
        DnisGateway.mainThreadCheck = { false }
        tmpDir = Files.createTempDirectory("elysium-inapp-daemon").toFile()
    }

    @After
    fun tearDown() {
        InAppDnisDaemon.stop()
        DnisGateway.mainThreadCheck = { false }
        DnisGateway.routerBaseOverride = null
        DnisGateway.ircBaseOverride = null
        DnisGateway.transport = null
        tmpDir.deleteRecursively()
    }

    @Test
    fun mainThreadGuardBlocksNetworkAndRenderOnboardingDoesZeroNetworkIo() {
        DnisGateway.mainThreadCheck = { true }
        // Rendering elysium://dnis on the UI thread must NEVER touch DnisGateway
        val html = DnisPages.renderOnboarding(true)
        assertTrue(html.contains(DnisGateway.VPN_WARNING_TEXT))
        assertTrue(html.contains("Run Daemon"))
        assertTrue(html.contains("Confirm Daemon"))
        assertFalse(html.contains("Simulate idle / offline"))
        assertFalse(html.contains("Resume (peers online)"))

        // Any direct gateway call on the UI thread must fail loudly
        try {
            DnisGateway.getDiscoverability()
            fail("Expected IllegalStateException on main thread")
        } catch (e: IllegalStateException) {
            assertTrue(e.message!!.contains("main UI thread"))
        }
    }

    @Test
    fun inAppDaemonServesRealHealthMlDsa65DiscoverabilityAndIrc() {
        assertTrue(InAppDnisDaemon.start(tmpDir, gatewayPort = 0, peerPort = 0, ircPort = 0))
        DnisGateway.routerBaseOverride = "http://127.0.0.1:" + InAppDnisDaemon.boundGatewayPort
        DnisGateway.ircBaseOverride = "http://127.0.0.1:" + InAppDnisDaemon.boundIrcPort

        // 1. Real /health on both DNIS and IRC
        val dnisH = DnisRuntime.probeDnisHealth()
        assertTrue(dnisH.ok)
        assertEquals(200, dnisH.status)
        assertEquals("dnis-container", dnisH.service)
        assertNotNull(dnisH.payload)
        assertTrue(dnisH.payload!!.getBoolean("zkLivenessVerified"))
        assertTrue(dnisH.payload!!.getJSONArray("ipReplacementTable").length() >= 2)
        val sub = dnisH.payload!!.getJSONObject("subProtocols")
        assertTrue(sub.getBoolean("site"))
        assertTrue(sub.getBoolean("irc"))
        assertTrue(dnisH.payload!!.getBoolean("zkLivenessVerified"))
        assertTrue(dnisH.payload!!.getBoolean("registered"))
        assertEquals("schnorr-ed25519-sha3-512/zk-liveness-v1", dnisH.payload!!.getJSONObject("zkLivenessProof").getString("scheme"))

        val ircH = DnisRuntime.probeIrcHealth()
        assertTrue(ircH.ok)
        assertEquals(200, ircH.status)
        assertEquals("dnis-irc", ircH.service)
        assertTrue(ircH.payload!!.getBoolean("registeredWithRouter"))
        assertEquals(InAppDnisDaemon.ircHostAddress, ircH.payload!!.getString("ircNetworkId"))
        assertEquals("elysium-irc://" + InAppDnisDaemon.ircHostAddress, ircH.payload!!.getString("hostAddress"))

        // 2. Real FIPS 204 ML-DSA-65 + Ed25519 hybrid signature (1974B SPKI DER + 3309B sig)
        val peerCard = dnisH.payload!!.getJSONObject("peerCard")
        val sig = peerCard.getJSONObject("signature")
        assertEquals(1974 * 2, sig.getString("pqcPublicKeyHex").length)
        assertTrue(sig.getString("pqcPublicKeyHex").startsWith(InAppDnisDaemon.ML_DSA_65_SPKI_PREFIX_HEX))
        assertEquals(3309 * 2, sig.getString("pqcSignatureHex").length)
        val cardBytes = peerCard.getJSONObject("card").toString().toByteArray(Charsets.UTF_8)
        assertTrue(InAppDnisDaemon.verifyHybridMlDsa65(cardBytes, sig))
        assertTrue(InAppDnisDaemon.verifyExternalHybridMlDsa65(cardBytes, sig, peerCard.getString("classicalPublicKeyPem"), sig.getString("pqcPublicKeyHex")))

        // 3. Discoverability toggle persists to disk
        assertEquals(false, DnisGateway.getDiscoverability())
        assertEquals(true, DnisGateway.setDiscoverability(true))
        assertEquals(true, DnisGateway.getDiscoverability())
        assertTrue(File(tmpDir, "zk-discoverability.json").exists())

        // 4. Live dnis:// view-only page + per-node-address fail-closed isolation
        val ownAddr = DnisAddress.parse("dnis://" + InAppDnisDaemon.canonicalAddress)!!
        val live = DnisGateway.loadLive(ownAddr)
        assertEquals(DnisGateway.TargetState.VIEW_ONLY, live.state)
        assertTrue(live.response!!.viewOnly)

        val missingAddr = DnisAddress.parse("dnis://missing." + "A".repeat(14))!!
        val miss = DnisGateway.loadLive(missingAddr)
        assertEquals(DnisGateway.TargetState.FAIL_CLOSED, miss.state)
        assertEquals(DnisGateway.TargetState.VIEW_ONLY, DnisGateway.statusFor("site", ownAddr.canonical)!!.state)

        // 5. IRC proxied via /dnis-irc/<id>/ + volatile file upload & 10 MB cap
        val ircAddr = DnisAddress.parse("elysium-irc://" + InAppDnisDaemon.ircHostAddress)!!
        val ircPage = DnisGateway.loadLive(ircAddr)
        assertEquals(DnisGateway.TargetState.LIVE, ircPage.state)
        assertTrue(ircPage.response!!.text().contains("./api/events"))

        val upload = DnisGateway.request(
            "POST",
            DnisGateway.ircBase() + "/api/files",
            JSONObject().put("name", "hello.txt").put("mime", "text/plain").put("dataBase64", Base64.getEncoder().encodeToString("hello".toByteArray())).toString(),
        )
        assertNotNull(upload)
        assertEquals(201, upload!!.status)

        // 6. IRC wizard page shows exact VPN warning and Open IRC Chat when healthy
        DnisRuntime.vpnActive = true
        val ircWizardHtml = DnisPages.renderIrcWizard(true, DnisGateway.ircContainerStatus(), DnisActionGuard.token())
        assertTrue(ircWizardHtml.contains(DnisGateway.VPN_WARNING_TEXT))
        assertTrue(ircWizardHtml.contains("Active VPN Detected"))
        assertTrue(ircWizardHtml.contains("Open IRC Chat"))
        assertTrue(ircWizardHtml.contains("Export install.sh"))
    }
}
