package org.elysiumx2.browser

import org.elysiumx2.browser.dnis.*
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

class IrcRootReformatAndGopherVerificationTest {
    private lateinit var root: File

    @Before fun setUp() {
        InAppDnisDaemon.stop()
        DnisRuntime.reset()
        DnisRuntime.selectedContainerRole = "linux-kernel"
        DnisRuntime.selectedContainerMode = "web-server"
        DnisRuntime.selectedVisibility = "public"
        root = Files.createTempDirectory("dnis-irc-reformat-").toFile()
    }

    @After fun tearDown() {
        InAppDnisDaemon.stop()
        DnisRuntime.persistentRootDir = null
        DnisRuntime.reset()
        DnisRuntime.selectedContainerRole = "linux-kernel"
        DnisRuntime.selectedContainerMode = "web-server"
        DnisRuntime.selectedVisibility = "public"
        root.deleteRecursively()
    }

    private fun reformat(role: String, mode: String, vis: String): Pair<Boolean, String> {
        val ch = InAppDnisDaemon.createReformatChallenge(role, mode, vis)
        val sig = InAppDnisDaemon.signHybridMlDsa65(ch.transcript())
        return InAppDnisDaemon.reformatContainerRole(role, mode, vis, true, ch.challengeId, sig)
    }

    @Test fun ircCrossSignatureUsesSeparatePinnedRootAndBoundHost() {
        val dir = File(root, "irc").apply { mkdirs() }
        DnisRuntime.selectedContainerRole = "irc-forum"
        DnisRuntime.selectedContainerMode = "irc-forum"
        assertTrue(InAppDnisDaemon.start(dir, gatewayPort = 0, peerPort = 0, ircPort = 0))
        assertTrue(InAppDnisDaemon.roleVerified)
        val own = InAppDnisDaemon.canonicalAddress
        val host = InAppDnisDaemon.ircHostAddress
        val ed = InAppDnisDaemon.edPubPem
        val ml = InAppDnisDaemon.mlDsaPubHex
        val irc = ContainerRole.loadIrcRoot(dir, own)!!
        assertNotEquals(ContainerRole.normalizePem(ed), irc.publicPem)
        val rec = JSONObject(File(dir, "container-role.json").readText())
        assertEquals(irc.publicPem, rec.getJSONObject("ircCrossSignature").getString("ircRootClassicalPublicKeyPem"))
        assertTrue(ContainerRole.verifyRecord(rec, own, ed, ml, irc.publicPem, host).valid)
        assertFalse(ContainerRole.verifyRecord(rec, own, ed, ml).valid)
        assertFalse(ContainerRole.verifyRecord(rec, own, ed, ml, irc.publicPem, "other.KUz9JL2g3AFo1F").valid)

        val (attackerPub, attackerPriv) = DnisCrypto.generateEd25519()
        val attackerPem = DnisCrypto.pem("PUBLIC KEY", attackerPub.encoded)
        val forged = ContainerRole.issueRecord(
            role = "irc-forum", mode = "irc-forum", visibility = "public",
            nodeAddress = own, ceremonyDigest = rec.getString("ceremonyDigest"),
            issuerClassicalPublicKeyPem = ed, issuerPqcPublicKeyHex = ml,
            signHybrid = { InAppDnisDaemon.signHybridMlDsa65(it) },
            ircHostAddress = host, ircRootEd25519Priv = attackerPriv,
            ircRootClassicalPublicKeyPem = attackerPem,
        )
        assertFalse(ContainerRole.verifyRecord(forged, own, ed, ml, irc.publicPem, host).valid)

        val otherHost = JSONObject(rec.toString())
        otherHost.getJSONObject("ircCrossSignature").put("ircHostAddress", "other.KUz9JL2g3AFo1F")
        assertFalse(ContainerRole.verifyRecord(otherHost, own, ed, ml, irc.publicPem, host).valid)

        InAppDnisDaemon.stop()
        assertTrue(InAppDnisDaemon.start(dir, gatewayPort = 0, peerPort = 0, ircPort = 0))
        assertTrue("Pinned IRC root must survive restart", InAppDnisDaemon.roleVerified)
        assertEquals(irc.publicPem, ContainerRole.loadIrcRoot(dir, own)!!.publicPem)

        InAppDnisDaemon.stop()
        assertTrue(ContainerRole.ircRootFile(dir).delete())
        InAppDnisDaemon.start(dir, gatewayPort = 0, peerPort = 0, ircPort = 0)
        assertFalse("Missing IRC root must fail closed", InAppDnisDaemon.roleVerified)
        assertFalse("Restart must not silently replace a missing IRC root", ContainerRole.ircRootFile(dir).exists())
    }

    @Test fun reformatRequiresPreviouslyIssuedSingleUseSignedChallenge() {
        val dir = File(root, "reformat").apply { mkdirs() }
        assertTrue(InAppDnisDaemon.start(dir, gatewayPort = 0, peerPort = 0, ircPort = 0))
        assertFalse(InAppDnisDaemon.reformatContainerRole("linux-kernel", "private-desktop", "private", true).first)

        val unknownSig = InAppDnisDaemon.signHybridMlDsa65(byteArrayOf(1, 2, 3))
        assertFalse(InAppDnisDaemon.reformatContainerRole("linux-kernel", "private-desktop", "private", true, "00".repeat(16), unknownSig).first)

        val cancelled = InAppDnisDaemon.createReformatChallenge("linux-kernel", "private-desktop", "private")
        val cancelledSig = InAppDnisDaemon.signHybridMlDsa65(cancelled.transcript())
        InAppDnisDaemon.cancelReformatChallenge(cancelled.challengeId)
        assertFalse(InAppDnisDaemon.reformatContainerRole("linux-kernel", "private-desktop", "private", true, cancelled.challengeId, cancelledSig).first)

        val mismatch = InAppDnisDaemon.createReformatChallenge("linux-kernel", "private-desktop", "private")
        val mismatchSig = InAppDnisDaemon.signHybridMlDsa65(mismatch.transcript())
        assertFalse(InAppDnisDaemon.reformatContainerRole("irc-forum", "irc-forum", "public", true, mismatch.challengeId, mismatchSig).first)

        val bad = InAppDnisDaemon.createReformatChallenge("linux-kernel", "private-desktop", "private")
        assertFalse(InAppDnisDaemon.reformatContainerRole("linux-kernel", "private-desktop", "private", true, bad.challengeId, unknownSig).first)
        assertEquals(1, InAppDnisDaemon.verifyCurrentRoleChain().sequence)

        val good = InAppDnisDaemon.createReformatChallenge("irc-forum", "irc-forum", "public")
        val sig = InAppDnisDaemon.signHybridMlDsa65(good.transcript())
        val result = InAppDnisDaemon.reformatContainerRole("irc-forum", "irc-forum", "public", true, good.challengeId, sig)
        assertTrue(result.second, result.first)
        assertFalse(InAppDnisDaemon.reformatContainerRole("irc-forum", "irc-forum", "public", true, good.challengeId, sig).first)
        assertEquals(2, InAppDnisDaemon.verifyCurrentRoleChain().sequence)
        assertTrue(reformat("linux-kernel", "web-server", "public").first)
    }

    @Test fun secondaryContainerRequiresPersistedIssuerIdentity() {
        val a = ContainerPersistence.containerDirFor(root, "mobile")
        assertTrue(InAppDnisDaemon.start(a, gatewayPort = 0, peerPort = 0, ircPort = 0))
        val first = InAppDnisDaemon.canonicalAddress
        InAppDnisDaemon.stop()

        // Create an independent second identity in another container.
        val b = ContainerPersistence.containerDirFor(root, "second")
        assertTrue(InAppDnisDaemon.start(b, gatewayPort = 0, peerPort = 0, ircPort = 0))
        val second = InAppDnisDaemon.canonicalAddress
        val digest = InAppDnisDaemon.roleRecordDigestHex
        InAppDnisDaemon.stop()

        fun save(label: String, addr: String, dir: File, d: String) = ContainerPersistence.saveContainer(
            root, ContainerPersistence.PersistedContainer(label, addr, "linux-kernel", "web-server", "public", d, dir.absolutePath, System.currentTimeMillis()),
        )
        save("first", first, a, "")
        save("second", second, b, digest)
        val ok = ContainerPersistence.autoRestartAll(root, gatewayPort = 0, peerPort = 0, ircPort = 0)
        assertTrue(ok.toString(), ok.first { it.label == "second" }.running)
        InAppDnisDaemon.stop()

        // Replace the second container's persisted identity with the first container's identity.
        File(a, "node-identity.json").copyTo(File(b, "node-identity.json"), overwrite = true)
        val bad = ContainerPersistence.autoRestartAll(root, gatewayPort = 0, peerPort = 0, ircPort = 0)
        assertTrue(bad.first { it.label == "first" }.running)
        assertFalse(bad.first { it.label == "second" }.running)
    }

    @Test fun localGopherResultsAreVerifiedOnlyAfterActualVerification() {
        val dir = File(root, "gopher").apply { mkdirs() }
        assertTrue(InAppDnisDaemon.start(dir, gatewayPort = 0, peerPort = 0, ircPort = 0))
        val own = InAppDnisDaemon.canonicalAddress
        val site = File(dir, "site")
        assertTrue(DnisGopherAndPrivate.listSiteEntries(site, own).all { !it.verified })
        assertTrue(DnisGopherAndPrivate.searchLocalSite(site, own, "").all { !it.verified })

        fun local(d: File = site): JSONArray = DnisGopherAndPrivate.aggregatedSearch(d, own, "", relayEnabled = false).getJSONArray("results")
        val good = local()
        assertTrue(good.length() > 0)
        for (i in 0 until good.length()) assertTrue(good.getJSONObject(i).getBoolean("verified"))

        val foreign = File(root, "foreign").apply { mkdirs() }
        File(foreign, "welcome.txt").writeText("ElysiumX2 foreign")
        val other = local(foreign)
        assertTrue(other.length() > 0)
        assertFalse(other.getJSONObject(0).getBoolean("verified"))

        val role = File(dir, "container-role.json")
        val original = role.readText()
        role.writeText(JSONObject(original).put("visibility", "private").put("mode", "private-desktop").toString())
        val tampered = local()
        assertTrue(tampered.length() > 0)
        for (i in 0 until tampered.length()) assertFalse(tampered.getJSONObject(i).getBoolean("verified"))
        role.writeText(original)

        InAppDnisDaemon.stop()
        val stopped = local()
        assertTrue(stopped.length() > 0)
        for (i in 0 until stopped.length()) assertFalse(stopped.getJSONObject(i).getBoolean("verified"))
    }
}
