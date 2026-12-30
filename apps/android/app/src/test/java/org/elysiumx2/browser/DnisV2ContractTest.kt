package org.elysiumx2.browser

import org.elysiumx2.browser.dnis.*
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.nio.file.Files

class DnisV2ContractTest {
    private var tempDir: File? = null

    @Before
    fun setUp() {
        InAppDnisDaemon.stop()
        DnisGateway.transport = null
        DnisGateway.routerBaseOverride = null
        DnisGateway.ircBaseOverride = null
        DnisGateway.clearStatuses()
        DnisRuntime.reset()
        DnisRuntime.selectedContainerRole = "linux-kernel"
        DnisRuntime.selectedContainerMode = "web-server"
        DnisRuntime.selectedVisibility = "public"
    }

    @After
    fun tearDown() {
        InAppDnisDaemon.stop()
        DnisGateway.transport = null
        DnisGateway.routerBaseOverride = null
        DnisGateway.ircBaseOverride = null
        tempDir?.deleteRecursively()
    }

    private fun http(method: String, url: String, body: String? = null, headers: Map<String, String> = emptyMap()): Pair<Int, String> {
        val c = (URL(url).openConnection() as HttpURLConnection).apply {
            requestMethod = method
            connectTimeout = 5000
            readTimeout = 8000
            for ((k, v) in headers) setRequestProperty(k, v)
            if (body != null) {
                doOutput = true
                setRequestProperty("Content-Type", "application/json")
                outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
            }
        }
        val code = c.responseCode
        val stream = if (code >= 400) c.errorStream else c.inputStream
        val txt = stream?.bufferedReader()?.readText().orEmpty()
        c.disconnect()
        return code to txt
    }

    @Test
    fun all48SharedAddressTestVectorsPass() {
        val stream = javaClass.classLoader!!.getResourceAsStream("dnis/elysium-address-v1.json")
        assertNotNull("Missing shared elysium-address-v1.json test vectors", stream)
        val root = JSONObject(stream!!.bufferedReader().readText())
        val vectors = root.getJSONArray("vectors")
        assertEquals(48, vectors.length())
        for (i in 0 until vectors.length()) {
            val v = vectors.getJSONObject(i)
            val id = v.getString("id")
            val input = v.getString("input")
            val exp = v.getJSONObject("expected")
            val expKind = exp.getString("kind")
            val actual = DnisAddress.classifyInput(input)
            when (expKind) {
                "node" -> {
                    assertTrue("$id ($input) expected Node, got $actual", actual is AddressClassification.Node)
                    val p = (actual as AddressClassification.Node).parsed
                    val expScheme = if (exp.isNull("scheme")) "bare" else exp.getString("scheme")
                    assertEquals("$id scheme", expScheme, p.scheme)
                    assertEquals("$id label", exp.getString("label"), p.label)
                    assertEquals("$id nodeId", exp.getString("nodeId"), p.nodeIdB58)
                    assertEquals("$id canonicalAddress", exp.getString("canonicalAddress"), p.canonical)
                    assertEquals("$id displayAddress", exp.getString("displayAddress"), p.displayAddress)
                    assertEquals("$id plane", exp.getString("plane"), p.plane)
                    val expPort = if (exp.isNull("port")) null else exp.getInt("port")
                    assertEquals("$id port", expPort, p.port)
                    assertEquals("$id path", exp.getString("path"), p.path)
                    assertEquals("$id query", exp.getString("query"), p.query)
                    assertEquals("$id fragment", exp.getString("fragment"), p.fragment)
                }
                "internal-page" -> {
                    assertTrue("$id ($input) expected InternalPage, got $actual", actual is AddressClassification.InternalPage)
                    val ip = actual as AddressClassification.InternalPage
                    assertEquals("$id page", exp.getString("page"), ip.page)
                    assertEquals("$id path", exp.getString("path"), ip.path)
                    assertEquals("$id query", exp.getString("query"), ip.query)
                    assertEquals("$id fragment", exp.getString("fragment"), ip.fragment)
                }
                "blocked" -> {
                    assertTrue("$id ($input) expected BlockedInvalidNode, got $actual", actual is AddressClassification.BlockedInvalidNode)
                    val blk = actual as AddressClassification.BlockedInvalidNode
                    if (exp.has("reason")) {
                        assertEquals("$id reason", exp.getString("reason"), blk.reasonCode)
                    }
                }
                "passthrough" -> {
                    assertTrue("$id ($input) expected NonDnis passthrough, got $actual", actual is AddressClassification.NonDnis)
                }
                else -> fail("Unknown expected kind $expKind in $id")
            }
        }
    }

    @Test
    fun caseSensitiveNodeIdsNeverCollideInGatewayStatus() {
        val upper = "maxim.KUz9JL2g3AFo1F"
        val lower = "maxim.kuz9jl2g3afo1f"
        assertNotEquals(DnisGateway.targetKey("site", upper), DnisGateway.targetKey("site", lower))
        assertEquals(DnisGateway.targetKey("site", "MAXIM.KUz9JL2g3AFo1F"), DnisGateway.targetKey("site", upper))
        DnisGateway.recordStatus("site", upper, DnisGateway.TargetState.FAIL_CLOSED, "failed")
        DnisGateway.recordStatus("site", lower, DnisGateway.TargetState.LIVE, "ok")
        assertEquals(DnisGateway.TargetState.FAIL_CLOSED, DnisGateway.statusFor("site", upper)?.state)
        assertEquals(DnisGateway.TargetState.LIVE, DnisGateway.statusFor("site", lower)?.state)
    }

    @Test
    fun strictHealthRequiresOkTrueAndValidJson() {
        DnisGateway.transport = { _, _, _ -> DnisGateway.GatewayResponse(200, emptyMap(), "not-json".toByteArray()) }
        assertFalse(DnisGateway.dnisHealth().ok)
        DnisGateway.transport = { _, _, _ -> DnisGateway.GatewayResponse(200, emptyMap(), "{\"service\":\"dnis-container\"}".toByteArray()) }
        assertFalse(DnisGateway.dnisHealth().ok)
        DnisGateway.transport = { _, _, _ -> DnisGateway.GatewayResponse(200, emptyMap(), "{\"ok\":false}".toByteArray()) }
        assertFalse(DnisGateway.dnisHealth().ok)
        DnisGateway.transport = { _, _, _ -> DnisGateway.GatewayResponse(200, emptyMap(), "{\"ok\":true}".toByteArray()) }
        assertTrue(DnisGateway.dnisHealth().ok)
    }

    @Test
    fun keyPersistenceAcrossRestartsAndUnifiedIrcHostIdDerivation() {
        val dir = Files.createTempDirectory("elysium-persist-").toFile().also { tempDir = it }
        assertTrue(InAppDnisDaemon.start(dir, gatewayPort = 0, peerPort = 0, ircPort = 0))
        val addr1 = InAppDnisDaemon.canonicalAddress
        val irc1 = InAppDnisDaemon.ircHostAddress
        val edPem1 = InAppDnisDaemon.edPubPem
        val mlHex1 = InAppDnisDaemon.mlDsaPubHex

        // Verify unified IRC host-ID formula matches elysiumx2-dnis-irc identity.rs:59-68
        val spki = DnisCrypto.ed25519PublicFromPem(edPem1).encoded
        val raw32 = spki.copyOfRange(spki.size - 32, spki.size)
        val ircLabel = irc1.substringBefore(".")
        val expectedIrcId = DnisCrypto.base58Encode(
            DnisCrypto.sha3_256(DnisCrypto.concat(DnisCrypto.utf8("elysium-irc-address-v1:"), raw32, DnisCrypto.utf8(":"), DnisCrypto.utf8(ircLabel))),
        ).take(14)
        assertEquals("$ircLabel.$expectedIrcId", irc1)

        InAppDnisDaemon.stop()
        assertTrue(InAppDnisDaemon.start(dir, gatewayPort = 0, peerPort = 0, ircPort = 0))
        assertEquals("canonicalAddress must persist across restarts", addr1, InAppDnisDaemon.canonicalAddress)
        assertEquals("ircHostAddress must persist across restarts", irc1, InAppDnisDaemon.ircHostAddress)
        assertEquals("Ed25519 pubkey must persist", edPem1, InAppDnisDaemon.edPubPem)
        assertEquals("ML-DSA-65 pubkey must persist", mlHex1, InAppDnisDaemon.mlDsaPubHex)
    }

    @Test
    fun signedRoleChainValidationRollbackRejectionAndReformat() {
        val dir = Files.createTempDirectory("elysium-role-").toFile().also { tempDir = it }
        assertTrue(InAppDnisDaemon.start(dir, gatewayPort = 0, peerPort = 0, ircPort = 0))
        val own = InAppDnisDaemon.canonicalAddress
        assertTrue(InAppDnisDaemon.roleVerified)
        assertEquals(64, InAppDnisDaemon.roleRecordDigestHex.length)
        assertEquals(
            "This container is cryptographically already assigned: linux-kernel/web-server at $own",
            InAppDnisDaemon.alreadyAssignedNotice(),
        )

        // Disallowed combo: private-desktop + public MUST fail
        assertFalse(ContainerRole.isAllowedCombination("linux-kernel", "private-desktop", "public"))
        val (badOk, _) = InAppDnisDaemon.reformatContainerRole("linux-kernel", "private-desktop", "public", true)
        assertFalse(badOk)

        // Unconfirmed reformat MUST fail
        val (unconfOk, _) = InAppDnisDaemon.reformatContainerRole("linux-kernel", "private-desktop", "private", false)
        assertFalse(unconfOk)

        // Confirmed reformat succeeds, writes key backup, advances to sequence 2
        val (reOk, _) = run {
                val ch = InAppDnisDaemon.createReformatChallenge("linux-kernel", "private-desktop", "private")
                val sig = InAppDnisDaemon.signReformatChallengeAsOwner(ch.challengeId)
                InAppDnisDaemon.reformatContainerRole("linux-kernel", "private-desktop", "private", true, ch.challengeId, sig)
            }
        assertTrue(reOk)
        assertTrue(File(dir, "keys/reformat-backup-seq1.json").exists())
        assertEquals("private-desktop", InAppDnisDaemon.containerMode)
        assertEquals("private", InAppDnisDaemon.visibility)
        assertEquals(2, InAppDnisDaemon.verifyCurrentRoleChain().sequence)

        // Attack: rollback active container-role.json to sequence 1 while chain has 2 entries -> MUST FAIL
        val chain = org.json.JSONArray(File(dir, "container-role-chain.json").readText())
        val seq1 = chain.getJSONObject(0)
        assertFalse("Rollback to seq 1 must be rejected", ContainerRole.verifyChain(chain, seq1, own).valid)
    }

    @Test
    fun liveV2EndpointsVerifyNodeGossipGopherAndPrivateContainer() {
        val dir = Files.createTempDirectory("elysium-v2live-").toFile().also { tempDir = it }
        assertTrue(InAppDnisDaemon.start(dir, gatewayPort = 0, peerPort = 0, ircPort = 0))
        val gwBase = "http://127.0.0.1:" + InAppDnisDaemon.boundGatewayPort
        val ircBase = "http://127.0.0.1:" + InAppDnisDaemon.boundIrcPort
        val own = InAppDnisDaemon.canonicalAddress

        // 1. /health v2 fields on both gateway and IRC
        val (hc, hb) = http("GET", "$gwBase/health")
        assertEquals(200, hc)
        val hj = JSONObject(hb)
        assertTrue(hj.getBoolean("ok"))
        assertEquals(2, hj.getInt("contractVersion"))
        assertEquals("linux-kernel", hj.getString("containerRole"))
        assertEquals("web-server", hj.getString("containerMode"))
        assertEquals("public", hj.getString("visibility"))
        assertTrue(hj.getBoolean("roleVerified"))
        assertTrue(hj.getBoolean("gopherRelayEnabled"))

        val (ihc, ihb) = http("GET", "$ircBase/health")
        assertEquals(200, ihc)
        val ihj = JSONObject(ihb)
        assertEquals(2, ihj.getInt("contractVersion"))
        assertTrue(ihj.getBoolean("registeredWithRouter"))
        assertTrue(ihj.getBoolean("mlDsaEnabled"))

        // 2. /api/verify-node: missing param -> 400; own node -> green (all 10 steps pass); invalid explicit -> red (target-only)
        assertEquals(400, http("GET", "$gwBase/api/verify-node").first)
        val (vc, vb) = http("GET", "$gwBase/api/verify-node?address=elysium://$own.elysium")
        assertEquals(200, vc)
        val vj = JSONObject(vb)
        assertTrue(vj.getBoolean("verified"))
        assertEquals("green", vj.getString("padlock"))
        assertEquals("verified", vj.getString("status"))
        assertEquals("target-only", vj.getString("failClosedScope"))
        val steps = vj.getJSONObject("steps")
        for (k in listOf("normalization", "networkId", "identityBinding", "mlDsa", "zkLiveness", "role", "lease", "garlicPath", "padlock", "failClosedScope")) {
            assertTrue("Step $k must pass for own verified node", steps.getJSONObject(k).getBoolean("passed"))
        }

        val (bc, bb) = http("GET", "$gwBase/api/verify-node?address=elysium://maxim.0Uz9JL2g3AFo1F")
        assertEquals(200, bc)
        val bj = JSONObject(bb)
        assertFalse(bj.getBoolean("verified"))
        assertEquals("red", bj.getString("padlock"))
        assertEquals("blocked", bj.getString("status"))
        assertEquals("target-only", bj.getString("failClosedScope"))
        assertTrue("canonicalAddress must be JSON null for blocked input", bj.isNull("canonicalAddress"))
        assertTrue("displayAddress must be JSON null for blocked input", bj.isNull("displayAddress"))
        // Own node is unaffected (no cascade)
        assertEquals("green", JSONObject(http("GET", "$gwBase/api/verify-node?address=$own").second).getString("padlock"))

        // 3. /api/gossip-ping honors ?address=
        val gOwn = JSONObject(http("GET", "$gwBase/api/gossip-ping?address=$own").second)
        assertTrue(gOwn.getBoolean("reachable"))
        assertTrue(gOwn.getBoolean("isLocal"))
        val gMiss = JSONObject(http("GET", "$gwBase/api/gossip-ping?address=missing.KUz9JL2g3AFo1F").second)
        assertFalse(gMiss.getBoolean("reachable"))
        assertFalse(gMiss.getBoolean("isLocal"))

        // 4. Gopher server + aggregated relay search (with dead peer fail-closed)
        val (gc, gb) = http("GET", "$gwBase/dnis-gopher/$own/")
        assertEquals(200, gc)
        assertTrue(gb.contains("\t$own\t70"))
        assertFalse("Gopher menu must never leak 127.0.0.1", gb.contains("127.0.0.1"))
        // Add a dead peer to verify per-peer fail-closed does not break aggregated search
        GarlicPeerTransport.knownPeersByAddress["dead.KUz9JL2g3AFo1F"] = GarlicPeerTransport.VerifiedPeerEntry(
            "http://127.0.0.1:1", JSONObject(), JSONObject(), "dead.KUz9JL2g3AFo1F", "hop-dead", "", "", "", "",
        )
        val (sc, sb) = http("GET", "$gwBase/api/gopher-search?q=ElysiumX2&timeoutMs=1500")
        assertEquals(200, sc)
        val sj = JSONObject(sb)
        assertTrue(sj.getBoolean("ok"))
        assertTrue(sj.getInt("totalResults") >= 1)
        assertEquals(1, sj.getJSONArray("peerResults").length())
        assertFalse(sj.getJSONArray("peerResults").getJSONObject(0).getBoolean("ok"))

        // 5. Private container enforcement + real owner challenge->signature->session handshake
        assertTrue(run {
                val ch = InAppDnisDaemon.createReformatChallenge("linux-kernel", "private-desktop", "private")
                val sig = InAppDnisDaemon.signReformatChallengeAsOwner(ch.challengeId)
                InAppDnisDaemon.reformatContainerRole("linux-kernel", "private-desktop", "private", true, ch.challengeId, sig)
            }.first)
        val (privDenied, privDeniedBody) = http("GET", "$gwBase/dnis/$own/", headers = mapOf("Accept" to "application/json"))
        assertEquals(403, privDenied)
        assertTrue(privDeniedBody.contains("Private container"))
        // G14: private container must ALSO refuse unauthenticated /dnis-gopher/<own>/
        assertEquals(403, http("GET", "$gwBase/dnis-gopher/$own/").first)

        val (chCode, chBody) = http("POST", "$gwBase/api/private-view/challenge", JSONObject().put("address", own).toString())
        assertEquals(200, chCode)
        val chJson = JSONObject(chBody)
        val ts = DnisGopherAndPrivate.privateViewAuthTranscript(own, chJson.getString("challengeId"), chJson.getString("nonceHex"), chJson.getString("roleRecordDigestHex"))
        val sig = InAppDnisDaemon.signHybridMlDsa65(ts)
        val sessReq = JSONObject()
            .put("challengeId", chJson.getString("challengeId"))
            .put("nodeAddress", own)
            .put("classicalPublicKeyPem", InAppDnisDaemon.edPubPem)
            .put("pqcPublicKeyHex", InAppDnisDaemon.mlDsaPubHex)
            .put("signature", sig)
            .put("zkLivenessToken", InAppDnisDaemon.zkLivenessProofHash)
        val (sessCode, sessBody) = http("POST", "$gwBase/api/private-view/session", sessReq.toString())
        assertEquals(200, sessCode)
        val sessJson = JSONObject(sessBody)
        val token = sessJson.getString("sessionToken")
        assertEquals(64, token.length)
        // Replay of consumed challenge MUST be rejected with 403
        assertEquals(403, http("POST", "$gwBase/api/private-view/session", sessReq.toString()).first)
        // Owner with valid session token gets HTTP 200 on /dnis-private/<own>/
        val (viewCode, viewBody) = http("GET", "$gwBase/dnis-private/$own/", headers = mapOf("X-Elysium-Private-Session" to token))
        assertEquals(200, viewCode)
        assertTrue(viewBody.contains("Owner Private Container View"))

        // 6. Upgraded IRC Web UI has clickable links, emoji bar, and host-only Save/Export/Auto-Recovery
        val (ircUiCode, ircUiHtml) = http("GET", "$ircBase/")
        assertEquals(200, ircUiCode)
        assertTrue(ircUiHtml.contains("emoji-bar"))
        assertTrue(ircUiHtml.contains("Save Snapshot (Host Only)"))
        assertTrue(ircUiHtml.contains("Export Chat (Host Only)"))
        assertTrue(ircUiHtml.contains("Toggle Auto-Recovery (Host Only)"))
        assertTrue(ircUiHtml.contains("appendTextWithLinks"))
    }

    @Test
    fun garlicResponseCloveRejectsRequestIdMethodPathMismatch() {
        val dir = Files.createTempDirectory("elysium-clove-").toFile().also { tempDir = it }
        assertTrue(InAppDnisDaemon.start(dir, gatewayPort = 0, peerPort = 0, ircPort = 0))
        val own = InAppDnisDaemon.canonicalAddress
        val peer = GarlicPeerTransport.VerifiedPeerEntry(
            "http://127.0.0.1:17778", JSONObject(), JSONObject(), own, "hop", "", "", InAppDnisDaemon.edPubPem, InAppDnisDaemon.mlDsaPubHex,
        )
        val clove = JSONObject()
            .put("requestId", "req-1")
            .put("distributedId", own)
            .put("method", "GET")
            .put("path", "/page")
            .put("statusCode", 200)
            .put("headers", JSONObject())
            .put("bodyBase64", "")
            .put("timestamp", System.currentTimeMillis())
            .put("classicalPublicKeyPem", InAppDnisDaemon.edPubPem)
            .put("pqcPublicKeyHex", InAppDnisDaemon.mlDsaPubHex)
        clove.put("signature", InAppDnisDaemon.signHybridMlDsa65(GarlicPeerTransport.canonicalResponseTranscript(clove)))

        assertTrue(GarlicPeerTransport.verifySignedGarlicResponseClove(clove, own, peer, "req-1", "GET", "/page"))
        assertFalse(GarlicPeerTransport.verifySignedGarlicResponseClove(clove, own, peer, "req-OTHER", "GET", "/page"))
        assertFalse(GarlicPeerTransport.verifySignedGarlicResponseClove(clove, own, peer, "req-1", "POST", "/page"))
        assertFalse(GarlicPeerTransport.verifySignedGarlicResponseClove(clove, own, peer, "req-1", "GET", "/other"))
    }

    @Test
    fun guiWizardRoleSelectionAndWordingContinuity() {
        val dir = Files.createTempDirectory("elysium-gui-").toFile().also { tempDir = it }
        assertTrue(InAppDnisDaemon.start(dir, gatewayPort = 0, peerPort = 0, ircPort = 0))
        val html = DnisPages.renderOnboarding(darkMode = true, developerMode = false)
        assertTrue(html.contains("Format container as:"))
        assertTrue(html.contains("1) IRC chat forum"))
        assertTrue(html.contains("2) Linux kernel"))
        assertTrue(html.contains("Web server (public site)"))
        assertTrue(html.contains("Private container (desktop environment, owner-only, VNC-style)"))
        assertTrue(html.contains("This container is cryptographically already assigned"))
        assertFalse("Must say node address, not its Network ID", html.contains("its Network ID"))
    }

    @Test
    fun attackCasesRoleForgeryGopherPoisoningAndUnverifiedGateway() {
        val dir = Files.createTempDirectory("elysium-atk-").toFile().also { tempDir = it }
        assertTrue(InAppDnisDaemon.start(dir, gatewayPort = 0, peerPort = 0, ircPort = 0))
        val own = InAppDnisDaemon.canonicalAddress
        val roleJson = JSONObject(File(dir, "container-role.json").readText())

        // Attack 1: omitted recordDigestHex MUST fail
        val noDigest = JSONObject(roleJson.toString()).apply { remove("recordDigestHex") }
        assertFalse(ContainerRole.verifyRecord(noDigest, own, InAppDnisDaemon.edPubPem, InAppDnisDaemon.mlDsaPubHex).valid)

        // Attack 2: float sequence 1.5 MUST fail
        val floatSeq = JSONObject(roleJson.toString()).apply { put("sequence", 1.5) }
        assertFalse(ContainerRole.verifyRecord(floatSeq, own, InAppDnisDaemon.edPubPem, InAppDnisDaemon.mlDsaPubHex).valid)

        // Attack 3: issuer key mismatch MUST fail
        val (otherPub, _) = DnisCrypto.generateEd25519()
        assertFalse(ContainerRole.verifyRecord(roleJson, own, DnisCrypto.pem("PUBLIC KEY", otherPub.encoded), InAppDnisDaemon.mlDsaPubHex).valid)

        // Attack 4 (G8): gopher peer menu poisoning with foreign host or .. selector MUST be dropped
        val peerAddr = "peer1.KUz9JL2g3AFo1F"
        val poisonedMenu = "0Good\t/ok.txt\t$peerAddr\t70\r\n" +
            "0Spoofed\t/bank.txt\tbank.KUz9JL2g3AFo1F\t70\r\n" +
            "0Traversal\t/../secret.txt\t$peerAddr\t70\r\n" +
            "xBadType\t/x.txt\t$peerAddr\t70\r\n" +
            ".\r\n"
        val parsed = DnisGopherAndPrivate.parsePeerGopherMenu(poisonedMenu, peerAddr)
        assertEquals(1, parsed.size)
        assertEquals("/ok.txt", parsed[0].selector)
        assertEquals(peerAddr, parsed[0].nodeAddress)

        // Attack 5 (V4): gateway 200 WITHOUT X-Elysium-DNIS-Verified: true MUST fail closed
        DnisGateway.transport = { _, _, _ -> DnisGateway.GatewayResponse(200, mapOf("content-type" to "text/html"), "<html>unverified</html>".toByteArray()) }
        val load = DnisGateway.loadLive(DnisAddress.parse("elysium://$own.elysium")!!)
        assertEquals(DnisGateway.TargetState.FAIL_CLOSED, load.state)
    }

    // ------------------------------------------------------------------
    // 14. PLAN-v2 §1b: Persistence, Auto-Restart, Delete Tombstone, Reinstall
    // ------------------------------------------------------------------
    @Test
    fun containerPersistenceAutoRestartDeleteTombstoneAndReinstall() {
        val root = Files.createTempDirectory("dnis-persist-1b-").toFile()
        try {
            DnisRuntime.persistentRootDir = root
            val c1Dir = ContainerPersistence.containerDirFor(root, "alpha")
            assertTrue(InAppDnisDaemon.start(c1Dir, gatewayPort = 0, peerPort = 0, ircPort = 0))
            val c1Addr = InAppDnisDaemon.canonicalAddress
            val c1Label = c1Addr.substringBefore(".")
            val c1EdPub = InAppDnisDaemon.edPubPem
            val c1MlPub = InAppDnisDaemon.mlDsaPubHex
            val c1RoleDigest = InAppDnisDaemon.roleRecordDigestHex

            // Register a second independent container in persistent registry
            val c2Dir = ContainerPersistence.containerDirFor(root, "beta")
            c2Dir.mkdirs()
            ContainerPersistence.saveContainer(
                root,
                ContainerPersistence.PersistedContainer(
                    label = "beta",
                    nodeAddress = "beta.KUz9JL2g3AFo1F",
                    role = "irc-forum",
                    mode = "irc-forum",
                    visibility = "public",
                    roleRecordDigestHex = "a".repeat(64),
                    containerDir = c2Dir.absolutePath,
                    savedAt = System.currentTimeMillis(),
                ),
            )
            assertEquals(2, ContainerPersistence.listContainers(root).size)

            // Verify GUI renders Delete container button and warning card
            val html1 = DnisPages.renderOnboarding(darkMode = false, actionToken = "tok123", developerMode = false)
            assertTrue(html1.contains("Delete container"))
            DnisRuntime.pendingDeleteContainerLabel = c1Label
            val htmlWarn = DnisPages.renderOnboarding(darkMode = false, actionToken = "tok123", developerMode = false)
            assertTrue(htmlWarn.contains("This permanently deletes"))
            assertTrue(htmlWarn.contains("Export keys first?"))
            assertTrue(htmlWarn.contains("Delete permanently"))
            assertTrue(htmlWarn.contains("Cancel"))
            DnisRuntime.pendingDeleteContainerLabel = null

            // Simulate browser exit -> daemon stopped, then browser relaunch -> autoRestartAll
            InAppDnisDaemon.stop()
            assertFalse(InAppDnisDaemon.isRunning())
            val restarted = ContainerPersistence.autoRestartAll(root, gatewayPort = 0, peerPort = 0, ircPort = 0)
            assertTrue("Primary container should auto-restart", restarted.any { it.label == c1Label && it.running })
            assertTrue("Daemon should be running after auto-restart", InAppDnisDaemon.isRunning())
            assertEquals("Node address must persist across relaunch", c1Addr, InAppDnisDaemon.canonicalAddress)

            // Delete without confirm must fail
            val (unconfirmedOk, _) = ContainerPersistence.deleteContainer(
                rootDir = root,
                label = c1Label,
                confirmDelete = false,
                issuerClassicalPublicKeyPem = c1EdPub,
                issuerPqcPublicKeyHex = c1MlPub,
                signHybrid = { ts -> InAppDnisDaemon.signHybridMlDsa65(ts) },
            )
            assertFalse(unconfirmedOk)

            // Delete with explicit confirmation: stops c1, removes c1 files, writes verified tombstone, leaves beta intact
            val (delOk, delMsg) = ContainerPersistence.deleteContainer(
                rootDir = root,
                label = c1Label,
                confirmDelete = true,
                issuerClassicalPublicKeyPem = c1EdPub,
                issuerPqcPublicKeyHex = c1MlPub,
                signHybrid = { ts -> InAppDnisDaemon.signHybridMlDsa65(ts) },
            )
            assertTrue("Delete must succeed: " + delMsg, delOk)
            assertFalse("Deleted container daemon must be stopped", InAppDnisDaemon.isRunning())
            assertFalse("Deleted container dir must be removed", c1Dir.exists())
            assertTrue("Signed tombstone must exist and verify", ContainerPersistence.hasVerifiedTombstone(root, c1Label))
            assertEquals("Other container (beta) must remain untouched", 1, ContainerPersistence.listContainers(root).size)
            assertEquals("beta", ContainerPersistence.listContainers(root).first().label)

            // Reinstall after delete detects tombstone and cleans leftovers
            val leftover = File(ContainerPersistence.containerDirFor(root, c1Label), "stale.tmp")
            leftover.writeText("leftover")
            assertTrue(ContainerPersistence.cleanTombstonedLeftoversBeforeInstall(root, c1Label))
            assertFalse("Leftover file must be cleaned", leftover.exists())
            assertFalse("Tombstone must be cleared after reinstall cleanup", ContainerPersistence.hasVerifiedTombstone(root, c1Label))
        } finally {
            InAppDnisDaemon.stop()
            DnisRuntime.persistentRootDir = null
            root.deleteRecursively()
        }
    }

    // ------------------------------------------------------------------
    // 15. Forged Tombstone Rejection (CRYPTO-ROLE) & /dnis-peer/ping Token (INTEROP-2)
    // ------------------------------------------------------------------
    @Test
    fun forgedSelfSignedTombstoneRejectedAndPeerPingIncludesRegistrationToken() {
        val root = Files.createTempDirectory("dnis-tomb-attack-").toFile()
        try {
            val cDir = ContainerPersistence.containerDirFor(root, "victim")
            assertTrue(InAppDnisDaemon.start(cDir, gatewayPort = 0, peerPort = 0, ircPort = 0))
            val victimAddr = InAppDnisDaemon.canonicalAddress
            val victimLabel = victimAddr.substringBefore(".")

            // 1. Forged tombstone signed by a valid keypair whose nodeId does NOT match victimAddr
            val fakeTarget = victimLabel + ".KUz9JL2g3AFo1F"
            val forged = ContainerPersistence.issueTombstone(
                label = victimLabel,
                nodeAddress = fakeTarget,
                role = "linux-kernel",
                mode = "web-server",
                visibility = "public",
                finalRoleDigestHex = "a".repeat(64),
                issuerClassicalPublicKeyPem = InAppDnisDaemon.edPubPem,
                issuerPqcPublicKeyHex = InAppDnisDaemon.mlDsaPubHex,
                signHybrid = { ts -> InAppDnisDaemon.signHybridMlDsa65(ts) },
            )
            assertFalse("Self-signed tombstone with mismatched nodeAddress binding must fail", ContainerPersistence.verifyTombstone(forged))

            // Write forged tombstone to disk and confirm cleanTombstonedLeftoversBeforeInstall refuses to delete cDir
            ContainerPersistence.tombstoneFileFor(root, victimLabel).writeText(forged.toString(2), Charsets.UTF_8)
            assertFalse(ContainerPersistence.cleanTombstonedLeftoversBeforeInstall(root, victimLabel))
            assertTrue("Container dir must NOT be deleted by forged tombstone", cDir.exists())

            // 2. /dnis-peer/ping returns signed elysiumx2-dnis-registration-token/2 matching pingNonce
            val nonce = "0123456789abcdef0123456789abcdef"
            val conn = java.net.URL("http://127.0.0.1:" + InAppDnisDaemon.boundPeerPort + "/dnis-peer/ping").openConnection() as java.net.HttpURLConnection
            conn.requestMethod = "POST"
            conn.doOutput = true
            conn.setRequestProperty("Content-Type", "application/json")
            conn.outputStream.use { it.write("""{"address":"$victimAddr","nonce":"$nonce","epoch":1}""".toByteArray(Charsets.UTF_8)) }
            assertEquals(200, conn.responseCode)
            val pingResp = JSONObject(conn.inputStream.bufferedReader().readText())
            assertEquals(nonce, pingResp.getString("nonce"))
            val regTok = pingResp.getJSONObject("registrationToken")
            assertEquals("elysiumx2-dnis-registration-token/2", regTok.getString("schema"))
            assertEquals(nonce, regTok.getString("pingNonce"))
            assertEquals(victimAddr, regTok.getString("canonicalAddress"))
            assertNotNull(regTok.optJSONObject("signature"))
        } finally {
            InAppDnisDaemon.stop()
            root.deleteRecursively()
        }
    }
}
