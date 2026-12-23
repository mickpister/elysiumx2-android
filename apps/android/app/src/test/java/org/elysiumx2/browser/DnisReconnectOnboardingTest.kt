package org.elysiumx2.browser

import org.elysiumx2.browser.dnis.*
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test

class DnisReconnectOnboardingTest {
    @Before
    fun setUp() = DnisRuntime.reset()

    private fun localState(o: GuidedOnboardingResult, genesis: String = o.genesisAnchorHex, bhc: BrowserHandshakeCertificate = o.step2NetworkToken.certificate) =
        EncryptedLocalDaemonState(
            o.distributedId, o.distributedId.substringBefore("."), o.icFingerprintHex, bhc, o.ceremonyBundle.ceremony,
            o.ceremonyBundle.containerKeyPair, genesis, o.merkleGenesisRootHex, o.rollupHeader.epochNumber,
        )

    @Test
    fun guidedSixStepOnboardingProducesBusyBoxSshPackAndFlavorCommands() {
        val o = DnisOnboarding.runGuidedBrowserOnboarding("bob", 500, "devuan", powDifficultyBits = 8)
        assertTrue(o.step1Daemon.running)
        assertTrue(o.step1Daemon.genesisVerified)
        assertTrue(o.step1Daemon.clearnetFallbackDisabled)
        assertFalse(DnisOnboarding.confirmDaemonRunning(false, false).enabledByUser)
        assertTrue(DnisIdentity.verifyBrowserHandshakeCert(o.step2NetworkToken.certificate).valid)
        assertTrue(o.distributedId.startsWith("bob."))
        assertEquals(14, o.distributedId.substringAfter(".").length)
        assertFalse(o.centralRegistryQueried)
        assertFalse(o.persistentNodesRequired)
        assertEquals(DnisGenesis.GENESIS_ANCHOR_HEX, o.genesisAnchorHex)
        assertTrue(DnisOnboarding.verifyImportDescriptor(o.step4ImportDescriptor, o.step2NetworkToken.certificate))
        assertFalse(DnisOnboarding.verifyImportDescriptor(o.step4ImportDescriptor.copy(descriptorDigestHex = "00"), o.step2NetworkToken.certificate))
        val ssh = o.step5BusyBoxSshCredentials
        assertEquals(2222, ssh.binding.port)
        assertEquals("127.0.0.1", ssh.binding.bindHost)
        assertTrue(ssh.binding.passwordAuthDisabled)
        assertTrue(ssh.pinnedHostKeyFingerprint.startsWith("SHA256:"))
        assertTrue(ssh.clientPrivateKeyPem.contains("BEGIN PRIVATE KEY"))
        assertTrue(ssh.sshConfigSnippet.contains("PasswordAuthentication no"))
        assertTrue(ssh.sshConfigSnippet.contains("# Termux optional ProxyCommand: dnis-termux proxy --id " + o.distributedId + " --port 2222"))
        assertEquals("ssh -o ProxyCommand=\"dnis-termux proxy --id " + o.distributedId + " --port 2222\" elysium@" + o.distributedId, ssh.nameCard.termuxCommand)
        assertEquals("elysium-bob", ssh.nameCard.containerHandle)
        assertEquals("./scripts/elysium-install.sh devuan-slim nginx none", o.step6FlavorInstallCommand.command)
        val expected = mapOf("alpine" to "alpine", "void" to "void-musl", "debian" to "debian-slim", "ubuntu" to "ubuntu-minimal", "devuan" to "devuan-slim")
        for ((alias, canonical) in expected) assertEquals("./scripts/elysium-install.sh $canonical nginx none", DnisOnboarding.buildElysiumInstallCommand(alias).command)
        assertEquals("green", DnisZkTls.verifyHighLevelZkTlsCert(o.certificate, o.distributedId, o.rollup).lockState)
    }

    @Test
    fun reconnectStateMachineIsFailClosedAndNeverLeaksClearnet() {
        val o = DnisOnboarding.runGuidedBrowserOnboarding("carol", powDifficultyBits = 8)
        val mgr = DnisReconnectManager()
        assertEquals(ReconnectState.OFFLINE, mgr.getState())

        val solo = mgr.resumeFromLocalState(localState(o), onlinePeerCount = 0, jitterFraction = 0.5)
        assertEquals(ReconnectState.SOLO_LOCAL, solo.state)
        assertEquals(listOf(ReconnectState.OFFLINE, ReconnectState.VALIDATING_LOCAL, ReconnectState.REBUILDING_CLOVES, ReconnectState.SOLO_LOCAL), solo.stateHistory)
        assertEquals(0, solo.socketsOpenedBeforeValidation)
        assertEquals(0, solo.clearnetProbesAttempted)
        assertFalse(solo.clearnetFallbackUsed)
        assertTrue(solo.localValidationPassed)
        assertEquals(4, solo.freshHopIds.size)
        assertEquals(2222, solo.localhostSsh!!.port)
        assertTrue(solo.backoffMs in 750..1250)
        assertTrue(solo.soloBootstrapOperational)

        mgr.goOffline()
        assertEquals(ReconnectState.OFFLINE, mgr.getState())
        assertTrue(mgr.getActiveHopIds().isEmpty())

        val online = mgr.resumeFromLocalState(localState(o), onlinePeerCount = 3)
        assertEquals(ReconnectState.ONLINE, online.state)
        assertEquals(listOf(ReconnectState.OFFLINE, ReconnectState.VALIDATING_LOCAL, ReconnectState.REBUILDING_CLOVES, ReconnectState.ONLINE), online.stateHistory)
        assertEquals(o.rollupHeader.epochNumber + 1, online.epochBroadcast!!.epoch)
        assertEquals(DnisGenesis.GENESIS_ANCHOR_HEX, online.epochBroadcast!!.genesisAnchorHex)
        val ann = online.epochBroadcast!!
        val ls = ann.leaseSet
        // Real lease-set nonce (12 random bytes) is bound into the signed announcement digest, as in reconnect.ts.
        assertEquals(24, ls.nonceHex.length)
        assertEquals(6, ls.leaseCount)
        assertEquals(o.distributedId, ls.distributedId)
        val digest = DnisReconnectManager.leaseAnnounceDigest(ann.epoch, o.distributedId, o.icFingerprintHex, DnisGenesis.GENESIS_ANCHOR_HEX, ls)
        assertArrayEquals(DnisCrypto.domainHash("ElysiumX2/Reconnect/LeaseAnnounce/v1", ann.epoch.toString(), o.distributedId, o.icFingerprintHex,
            DnisGenesis.GENESIS_ANCHOR_HEX, ls.dayBucket, ls.nonceHex), digest)
        assertTrue(DnisHybrid.verify(digest, ann.signature, o.ceremonyBundle.ceremony.containerPublicKeyPem, o.ceremonyBundle.ceremony.containerPqcPublicKeyHex))
        // Placeholder nonce must NOT verify.
        val placeholder = DnisCrypto.domainHash("ElysiumX2/Reconnect/LeaseAnnounce/v1", ann.epoch.toString(), o.distributedId, o.icFingerprintHex,
            DnisGenesis.GENESIS_ANCHOR_HEX, ls.dayBucket, "nonce")
        assertFalse(DnisHybrid.verify(placeholder, ann.signature, o.ceremonyBundle.ceremony.containerPublicKeyPem, o.ceremonyBundle.ceremony.containerPqcPublicKeyHex))
        // Lease set decrypts (ChaCha20-Poly1305) to the 6 reference-format leases.
        val plain = DnisLeaseSet.decryptLeaseSet(ls, o.icFingerprintHex)
        assertNotNull(plain)
        assertTrue(plain!!.startsWith("[{\"leaseId\":"))
        assertEquals(6, Regex("\"tunnelId\"").findAll(plain).count())
        assertNull(DnisLeaseSet.decryptLeaseSet(ls.copy(authTagHex = "00" + ls.authTagHex.substring(2)), o.icFingerprintHex))
        // Each resume builds a fresh lease-set nonce.
        mgr.goOffline()
        val again = mgr.resumeFromLocalState(localState(o), onlinePeerCount = 3)
        assertNotEquals(ls.nonceHex, again.epochBroadcast!!.leaseSet.nonceHex)
        mgr.goOffline()
        mgr.resumeFromLocalState(localState(o), onlinePeerCount = 3)
        // Fresh ephemeral cloves every resume (rotated hops)
        assertTrue(online.freshHopIds.intersect(solo.freshHopIds.toSet()).isEmpty())
        // Same container rebinds the same localhost port
        assertEquals(2222, online.localhostSsh!!.port)

        // Tampered Genesis -> fail closed OFFLINE, no validation pass
        mgr.goOffline()
        val badGenesis = mgr.resumeFromLocalState(localState(o, genesis = "00" + o.genesisAnchorHex.substring(2)), onlinePeerCount = 3)
        assertEquals(ReconnectState.OFFLINE, badGenesis.state)
        assertFalse(badGenesis.localValidationPassed)
        assertTrue(badGenesis.freshHopIds.isEmpty())
        assertEquals(0, badGenesis.socketsOpenedBeforeValidation)
        assertFalse(badGenesis.clearnetFallbackUsed)

        // Tampered / expired BHC -> fail closed
        val b = o.step2NetworkToken.certificate
        val badBhc = mgr.resumeFromLocalState(localState(o, bhc = b.copy(networkMetricHex = "00" + b.networkMetricHex.substring(2))), onlinePeerCount = 3)
        assertEquals(ReconnectState.OFFLINE, badBhc.state)
        assertFalse(badBhc.localValidationPassed)

        // Backoff grows exponentially and is capped at 60s
        assertEquals(750L, DnisReconnectManager.computeJitteredBackoffMs(0, jitterFraction = 0.0))
        assertEquals(60_000L, DnisReconnectManager.computeJitteredBackoffMs(20, jitterFraction = 1.0))
        assertTrue(DnisReconnectManager.computeJitteredBackoffMs(3, jitterFraction = 0.5) > DnisReconnectManager.computeJitteredBackoffMs(1, jitterFraction = 0.5))
    }

    @Test
    fun runtimeDaemonOffByDefaultAndGuidedActionsDrivePadlock() {
        assertFalse(DnisRuntime.daemonEnabled)
        val parsed = DnisAddress.parse("dnis://dave.LQnLxY4H7MCYfH")!!
        assertEquals("red", DnisRuntime.padlockFor(parsed).lockState)

        // Registration refused while daemon is off
        DnisRuntime.handleAction("elysium://dnis?action=register&label=dave")
        assertNull(DnisRuntime.onboarding)
        assertNotNull(DnisRuntime.lastError)

        DnisRuntime.handleAction("elysium://dnis?action=daemon&enabled=1")
        assertTrue(DnisRuntime.daemonEnabled)
        assertTrue(DnisRuntime.daemonStatus().running)
        DnisRuntime.handleAction("elysium://dnis?action=token")
        assertTrue(DnisRuntime.completedStep >= 2)
        DnisRuntime.handleAction("elysium://dnis?action=register&label=Dave&tier=150")
        val o = DnisRuntime.onboarding
        assertNotNull(DnisRuntime.lastError ?: "ok")
        assertNotNull(o)
        assertEquals(150, o!!.step5BusyBoxSshCredentials.nameCard.tierMb)
        assertTrue(DnisRuntime.completedStep >= 3)
        DnisRuntime.handleAction("elysium://dnis?action=import")
        assertTrue(DnisRuntime.completedStep >= 4)
        DnisRuntime.handleAction("elysium://dnis?action=ssh")
        assertTrue(DnisRuntime.completedStep >= 5)
        DnisRuntime.handleAction("elysium://dnis?action=flavor&flavor=ubuntu")
        assertEquals(6, DnisRuntime.completedStep)
        assertEquals("ubuntu", DnisRuntime.selectedFlavor)

        val own = DnisAddress.parse("https://" + o.distributedId)!!
        assertEquals("green", DnisRuntime.padlockFor(own).lockState)
        assertEquals("amber", DnisRuntime.padlockFor(parsed).lockState)

        DnisRuntime.handleAction("elysium://dnis?action=idle")
        assertEquals(ReconnectState.OFFLINE, DnisRuntime.reconnect.getState())
        DnisRuntime.handleAction("elysium://dnis?action=reconnect&peers=2")
        assertEquals(ReconnectState.ONLINE, DnisRuntime.reconnect.getState())

        val page = DnisPages.renderOnboarding(true)
        for (step in 1..6) assertTrue("step $step", page.contains("Step $step"))
        assertTrue(page.contains(DnisGenesis.GENESIS_ANCHOR_HEX))
        assertTrue(page.contains("ProxyCommand"))
        assertTrue(page.contains("./scripts/elysium-install.sh ubuntu-minimal nginx none"))
        for (forbidden in listOf("ACME", "SHA-512", "50 rounds", "MD6-128", "56/57")) {
            assertFalse(forbidden, page.contains(forbidden))
            assertFalse(forbidden, DnisPages.renderDistributedAddress(own, DnisRuntime.padlockFor(own), false).contains(forbidden))
        }
        DnisRuntime.handleAction("elysium://dnis?action=daemon&enabled=0")
        assertFalse(DnisRuntime.daemonEnabled)
        assertEquals(ReconnectState.OFFLINE, DnisRuntime.reconnect.getState())
    }
}
