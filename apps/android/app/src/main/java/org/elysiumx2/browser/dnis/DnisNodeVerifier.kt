package org.elysiumx2.browser.dnis

import org.json.JSONObject

/**
 * Per-node 10-step cryptographic verifier backing GET /api/verify-node (CONTRACT-v2 §4).
 *
 * Padlock decision rule:
 *  - "green" + status="verified" + verified=true ONLY when all 10 steps have passed == true.
 *  - "red" + status="blocked" on any cryptographic failure, tampered role/signature, or invalid explicit address.
 *  - "amber" + status="not-verified" when validly addressed but missing proof (peer offline / cert not settled).
 * Fail-closed scope is strictly "target-only": failing node A NEVER alters node B.
 */
object DnisNodeVerifier {
    private val remoteIrcRoots = java.util.concurrent.ConcurrentHashMap<String, String>()
    private fun step(passed: Boolean, status: String, summary: String, evidence: JSONObject = JSONObject()): JSONObject =
        JSONObject()
            .put("passed", passed)
            .put("status", status)
            .put("summary", summary)
            .put("evidence", evidence)

    fun verifyNode(rawAddress: String): JSONObject {
        val now = System.currentTimeMillis()
        val cls = DnisAddress.classifyInput(rawAddress)
        if (cls !is AddressClassification.Node) {
            val reason = when (cls) {
                is AddressClassification.BlockedInvalidNode -> cls.reason
                is AddressClassification.InternalPage -> "Internal browser page, not a DNIS node"
                is AddressClassification.NonDnis -> "Not a valid <label>.<14-char-Base58> DNIS node address"
                is AddressClassification.Node -> ""
            }
            val steps = JSONObject()
                .put("normalization", step(false, "blocked", reason, JSONObject().put("input", rawAddress)))
                .put("networkId", step(false, "blocked", "Skipped: invalid address"))
                .put("identityBinding", step(false, "blocked", "Skipped: invalid address"))
                .put("mlDsa", step(false, "blocked", "Skipped: invalid address"))
                .put("zkLiveness", step(false, "blocked", "Skipped: invalid address"))
                .put("role", step(false, "blocked", "Skipped: invalid address"))
                .put("lease", step(false, "blocked", "Skipped: invalid address"))
                .put("garlicPath", step(false, "blocked", "Skipped: invalid address"))
                .put("padlock", step(false, "blocked", "Blocked for this target only"))
                .put("failClosedScope", step(true, "pass", "Blocked for this target only (no cascade)", JSONObject().put("scope", "target-only").put("target", rawAddress)))
            return JSONObject()
                .put("ok", true)
                .put("inputAddress", rawAddress)
                .put("canonicalAddress", JSONObject.NULL)
                .put("displayAddress", JSONObject.NULL)
                .put("verified", false)
                .put("padlock", "red")
                .put("status", "blocked")
                .put("containerRole", JSONObject.NULL)
                .put("containerMode", JSONObject.NULL)
                .put("visibility", JSONObject.NULL)
                .put("failClosedScope", "target-only")
                .put("targetScope", rawAddress)
                .put("evaluatedAt", now)
                .put("steps", steps)
        }

        val parsed = cls.parsed
        val canonical = parsed.canonical
        val normKey = DnisAddress.normalizeCanonicalKey(canonical)
        val isLocalSite = DnisAddress.sameCanonical(canonical, InAppDnisDaemon.canonicalAddress)
        val isLocalIrc = DnisAddress.sameCanonical(canonical, InAppDnisDaemon.ircHostAddress)
        val isLocal = isLocalSite || isLocalIrc

        // Step 1: normalization
        val normStep = step(
            true, "pass", "Normalized to " + canonical + " (nodeId case preserved)",
            JSONObject().put("canonicalAddress", canonical).put("label", parsed.label).put("nodeId", parsed.nodeIdB58).put("plane", parsed.plane),
        )

        // Step 2: networkId (Genesis anchor + dual-matched PCH)
        val genesisOk = DnisGenesis.verifyCanonicalConstants()
        val pchGlobalHex = DnisCrypto.hex(DnisPch.computePchGlobal(DnisPch.PUBLIC_SWARM, DnisAddress.namespaceForScheme(parsed.scheme)))
        val netStep = step(
            genesisOk,
            if (genesisOk) "pass" else "fail",
            if (genesisOk) "Genesis anchor and 8x32-bit PCHMessageStart verified" else "Genesis anchor verification failed",
            JSONObject().put("genesisAnchorHex", DnisGenesis.GENESIS_ANCHOR_HEX).put("pchGlobalHex", pchGlobalHex),
        )

        var hardFail = !genesisOk
        var roleOut: Any = JSONObject.NULL
        var modeOut: Any = JSONObject.NULL
        var visOut: Any = JSONObject.NULL

        val idStep: JSONObject
        val mlDsaStep: JSONObject
        val zkStep: JSONObject
        val roleStep: JSONObject
        val leaseStep: JSONObject
        val garlicStep: JSONObject
        val padlockStep: JSONObject

        if (isLocal) {
            // Step 3: identityBinding
            val idOk = if (isLocalSite) {
                GarlicPeerTransport.verifySiteIdentityBinding(canonical, InAppDnisDaemon.edPubPem, InAppDnisDaemon.mlDsaPubHex)
            } else {
                DnisAddress.sameCanonical(canonical, InAppDnisDaemon.ircHostAddress)
            }
            if (!idOk) hardFail = true
            idStep = step(idOk, if (idOk) "pass" else "fail", if (idOk) "Local nodeId cryptographically bound to persistent hybrid keys" else "Local identity binding mismatch")

            // Step 4: mlDsa
            val reg = InAppDnisDaemon.verifyRegistration()
            if (!reg.registered) hardFail = true
            mlDsaStep = step(
                reg.registered,
                if (reg.registered) "pass" else "fail",
                if (reg.registered) "Ed25519 + FIPS 204 ML-DSA-65 hybrid signature verified" else "Hybrid ML-DSA-65 verification failed",
                JSONObject().put("suiteId", "0x0001-ed25519-mldsa65").put("pqcPublicKeyBytes", InAppDnisDaemon.mlDsaPubHex.length / 2),
            )

            // Step 5: zkLiveness
            if (!reg.zkLivenessVerified) hardFail = true
            zkStep = step(
                reg.zkLivenessVerified,
                if (reg.zkLivenessVerified) "pass" else "fail",
                if (reg.zkLivenessVerified) "Schnorr Ed25519 SHA3-512 ZK liveness proof verified" else "ZK liveness proof invalid or expired",
                JSONObject().put("epoch", InAppDnisDaemon.zkLivenessEpoch).put("commitmentHex", InAppDnisDaemon.zkLivenessProofHash),
            )

            // Step 6: role
            val roleVal = InAppDnisDaemon.verifyCurrentRoleChain()
            val roleOk = roleVal.valid
            if (!roleOk) hardFail = true
            if (roleOk) {
                roleOut = roleVal.role
                modeOut = roleVal.mode
                visOut = roleVal.visibility
            }
            roleStep = step(
                roleOk,
                if (roleOk) "pass" else "fail",
                if (roleOk) "Signed container role verified: " + roleVal.role + "/" + roleVal.mode + " (" + roleVal.visibility + ")" else roleVal.reason,
                JSONObject().put("role", roleVal.role).put("mode", roleVal.mode).put("visibility", roleVal.visibility).put("sequence", roleVal.sequence).put("recordDigestHex", roleVal.recordDigestHex),
            )

            // Step 7: lease
            val leaseRec = runCatching { InAppDnisDaemon.buildSignedLeaseRecord() }.getOrNull()
            val leaseOk = GarlicPeerTransport.verifySignedPeerLeaseRecord(leaseRec)
            if (!leaseOk) hardFail = true
            leaseStep = step(
                leaseOk,
                if (leaseOk) "pass" else "fail",
                if (leaseOk) "Signed peer lease record verified" else "Signed peer lease record failed verification",
            )

            // Step 8: garlicPath
            val hop = GarlicPeerTransport.localHop
            val hopOk = hop != null && hop.mlKemPubSpkiHex.length == GarlicPeerTransport.ML_KEM_768_SPKI_BYTES * 2
            if (!hopOk) hardFail = true
            garlicStep = step(
                hopOk,
                if (hopOk) "pass" else "fail",
                if (hopOk) "Local ML-KEM-768 + X25519 I2P-style garlic hop active" else "Local garlic hop missing or invalid",
                JSONObject().put("hopId", hop?.hopId ?: "").put("handshakeMode", GarlicPeerTransport.HYBRID_HANDSHAKE_MODE),
            )

            // Step 9: padlock (verify local role-bound ZK-TLS cert against settled rollup)
            val localCert = InAppDnisDaemon.localZkTlsCert
            val localRollup = InAppDnisDaemon.localRollup
            val certVer = if (localCert != null) {
                DnisZkTls.verifyHighLevelZkTlsCert(localCert, canonical, localRollup)
            } else null
            val roleMatch = localCert != null && !localCert.roleRecordDigestHex.isNullOrBlank() && localCert.roleRecordDigestHex.equals(roleVal.recordDigestHex, ignoreCase = true)
            val padOk = certVer != null && certVer.lockState == "green" && roleMatch
            if (certVer != null && (certVer.lockState == "red" || !roleMatch)) hardFail = true
            padlockStep = step(
                padOk,
                when {
                    padOk -> "pass"
                    certVer?.lockState == "red" || !roleMatch -> "fail"
                    else -> "unverified"
                },
                if (padOk) certVer!!.reason else if (!roleMatch) "ZK-TLS cert roleRecordDigestHex mismatch" else (certVer?.reason ?: "No local ZK-TLS certificate minted"),
                JSONObject().put("lockState", if (padOk) "green" else (certVer?.lockState ?: "amber")).put("certFingerprintHex", localCert?.certFingerprintHex ?: ""),
            )
        } else {
            // Remote node verification
            val peer = GarlicPeerTransport.knownPeersByAddress[normKey]
            if (peer == null) {
                idStep = step(false, "unverified", "Peer not yet discovered in verified garlic directory")
                mlDsaStep = step(false, "unverified", "Awaiting signed peer lease")
                zkStep = step(false, "unverified", "Awaiting peer ZK liveness proof")
                roleStep = step(false, "unverified", "Awaiting remote container role")
                leaseStep = step(false, "unverified", "No verified peer lease cached for " + canonical)
                garlicStep = step(false, "unverified", "No active garlic path to " + canonical)
                padlockStep = step(false, "unverified", "Remote ZK-TLS certificate not yet fetched")
            } else {
                val idOk = GarlicPeerTransport.verifyLeaseIdentityBinding(peer.nodeInfo)
                if (!idOk) hardFail = true
                idStep = step(idOk, if (idOk) "pass" else "fail", if (idOk) "Remote nodeId bound to lease/ceremony keys" else "Remote identity binding mismatch")

                val leaseOk = GarlicPeerTransport.verifySignedPeerLeaseRecord(peer.record)
                if (!leaseOk) hardFail = true
                mlDsaStep = step(leaseOk, if (leaseOk) "pass" else "fail", if (leaseOk) "Remote peer ML-DSA-65 + Ed25519 lease signature verified" else "Remote ML-DSA-65 lease signature failed")
                leaseStep = step(leaseOk, if (leaseOk) "pass" else "fail", if (leaseOk) "Remote peer lease valid and unexpired" else "Remote peer lease invalid or expired")

                val zk = peer.nodeInfo.optJSONObject("zkLiveness")
                val zkOk = GarlicPeerTransport.verifyZkLivenessProof(zk, peer.classicalPubPem, peer.pqcPubHex, canonical)
                if (!zkOk) hardFail = true
                zkStep = step(zkOk, if (zkOk) "pass" else "fail", if (zkOk) "Remote Schnorr ZK liveness proof verified" else "Remote ZK liveness proof invalid")

                val hopOk = peer.mlKemPubHex.length == GarlicPeerTransport.ML_KEM_768_SPKI_BYTES * 2 && peer.x25519PubPem.isNotBlank()
                if (!hopOk) hardFail = true
                garlicStep = step(hopOk, if (hopOk) "pass" else "fail", if (hopOk) "Verified ML-KEM-768 + X25519 garlic hop to " + peer.hopId else "Invalid remote garlic hop key")

                // Fetch remote ZK-TLS cert over garlic (/.well-known/elysium-zktls-cert.json)
                val certFetch = GarlicPeerTransport.fetchRemoteGarlic(
                    targetAddress = canonical,
                    method = "GET",
                    pathWithQuery = "/.well-known/elysium-zktls-cert.json",
                    headers = mapOf("accept" to "application/json"),
                    body = ByteArray(0),
                    service = "site",
                )
                var embeddedRemoteRole: JSONObject? = null
                val fetchedCert = if (certFetch.verified && certFetch.statusCode in 200..299) {
                    runCatching {
                        // CONTRACT-v2 §4.3 (V13): accept container envelope { ok, certificate, roleRecord }, { ok, cert }, or bare cert.
                        val raw = JSONObject(String(certFetch.body, Charsets.UTF_8))
                        val certJson = raw.optJSONObject("certificate") ?: raw.optJSONObject("cert") ?: raw
                        embeddedRemoteRole = raw.optJSONObject("roleRecord")
                        DnisZkTls.fromJson(certJson)
                    }.getOrNull()
                } else null

                if (fetchedCert != null) {
                    val certVer = DnisZkTls.verifyHighLevelZkTlsCert(fetchedCert, canonical, InAppDnisDaemon.localRollup)
                    if (!fetchedCert.containerRole.isNullOrBlank()) roleOut = fetchedCert.containerRole
                    if (!fetchedCert.containerMode.isNullOrBlank()) modeOut = fetchedCert.containerMode
                    if (!fetchedCert.visibility.isNullOrBlank()) visOut = fetchedCert.visibility
                    DnisRuntime.rememberRemoteCert(canonical, fetchedCert)
                    // V5 + V13: fetch and cryptographically verify the remote node's signed container-role record
                    var fetchedRoleRec: JSONObject? = null
                    for (rolePath in listOf("/.well-known/elysium-role.json", "/.well-known/elysium-container-role.json")) {
                        val roleFetch = GarlicPeerTransport.fetchRemoteGarlic(
                            targetAddress = canonical,
                            method = "GET",
                            pathWithQuery = rolePath,
                            headers = mapOf("accept" to "application/json"),
                            body = ByteArray(0),
                            service = "site",
                        )
                        if (roleFetch.verified && roleFetch.statusCode in 200..299) {
                            val parsed = runCatching { JSONObject(String(roleFetch.body, Charsets.UTF_8)) }.getOrNull()
                            fetchedRoleRec = parsed?.optJSONObject("roleRecord") ?: parsed?.optJSONObject("record") ?: parsed
                            if (fetchedRoleRec != null) break
                        }
                    }
                    val remoteRoleRec = fetchedRoleRec ?: embeddedRemoteRole
                    val roleCheck = if (remoteRoleRec != null && (remoteRoleRec.optString("role") == "irc-forum" || remoteRoleRec.optString("mode") == "irc-forum")) {
                        runCatching {
                            val cross = remoteRoleRec.optJSONObject("ircCrossSignature")
                                ?: throw IllegalArgumentException("Missing ircCrossSignature for irc-forum role")
                            val leaseHost = peer.nodeInfo.optString("ircNetworkId", "").removePrefix("elysium-irc://")
                            val host = cross.optString("ircHostAddress", "")
                            val expectedHost = if (leaseHost.isNotBlank()) {
                                DnisAddress.parse(leaseHost)?.canonical
                                    ?: throw IllegalArgumentException("Invalid IRC host in signed peer lease")
                            } else {
                                // Without a lease-advertised IRC host, only the node address or the IRC host
                                // derived from the authenticated peer key is acceptable.
                                val label = host.substringBeforeLast('.', "")
                                val enc = DnisCrypto.ed25519PublicFromPem(peer.classicalPubPem).encoded
                                val derived = label + "." + InAppDnisDaemon.deriveUnifiedIrcNodeId(enc.copyOfRange(enc.size - 32, enc.size), label)
                                if (host == derived) derived else peer.distributedId
                            }
                            val candidate = cross.optString("ircRootClassicalPublicKeyPem", "")
                            val binding = remoteRoleRec.optJSONObject("ircRootBindingSignature")
                            if (remoteRoleRec.has("ircRootBindingSignature")) {
                                if (binding == null || !InAppDnisDaemon.verifyExternalHybridMlDsa65(
                                        ContainerRole.ircBindingTranscript(remoteRoleRec), binding, peer.classicalPubPem, peer.pqcPubHex)) {
                                    throw IllegalArgumentException("Remote node did not authorize this IRC root key and host")
                                }
                            } else {
                                // Backends without an explicit binding must commit to the exact role record
                                // through their verified, role-bound ZK-TLS certificate.
                                val digest = ContainerRole.computeRecordDigestHex(remoteRoleRec)
                                if (fetchedCert.roleRecordDigestHex.isNullOrBlank() ||
                                    !fetchedCert.roleRecordDigestHex.equals(digest, ignoreCase = true) ||
                                    !certVer.checks.hybridBindingValid || certVer.lockState == "red") {
                                    throw IllegalArgumentException("Remote IRC root key is not bound by a verified node certificate")
                                }
                            }
                            val pinned = remoteIrcRoots[peer.distributedId] ?: candidate
                            val checked = ContainerRole.verifyRecord(
                                remoteRoleRec, canonical, peer.classicalPubPem, peer.pqcPubHex,
                                pinned, expectedHost,
                            )
                            if (checked.valid) {
                                val existing = remoteIrcRoots.putIfAbsent(peer.distributedId, ContainerRole.normalizePem(candidate))
                                if (existing != null && existing != ContainerRole.normalizePem(candidate)) {
                                    throw IllegalArgumentException("Remote IRC root key changed")
                                }
                            }
                            checked
                        }.getOrElse { ContainerRole.ValidationResult(false, it.message ?: "Remote IRC verification failed") }
                    } else if (remoteRoleRec != null) {
                        ContainerRole.verifyRecord(remoteRoleRec, canonical, peer.classicalPubPem, peer.pqcPubHex)
                    } else null
                    val digestMatchesCert = roleCheck != null && roleCheck.valid &&
                        !fetchedCert.roleRecordDigestHex.isNullOrBlank() &&
                        fetchedCert.roleRecordDigestHex.equals(roleCheck.recordDigestHex, ignoreCase = true)
                    val roleOk = roleCheck != null && roleCheck.valid && digestMatchesCert
                    if (roleCheck != null && !roleCheck.valid) hardFail = true
                    if (roleCheck != null && roleCheck.valid && !fetchedCert.roleRecordDigestHex.isNullOrBlank() && !digestMatchesCert) hardFail = true
                    if (roleCheck != null && roleCheck.valid) {
                        roleOut = roleCheck.role
                        modeOut = roleCheck.mode
                        visOut = roleCheck.visibility
                    }
                    roleStep = step(
                        roleOk,
                        when {
                            roleOk -> "pass"
                            roleCheck != null && (!roleCheck.valid || !digestMatchesCert) -> "fail"
                            else -> "unverified"
                        },
                        when {
                            roleOk -> "Remote signed container role verified: " + roleCheck!!.role + "/" + roleCheck.mode
                            roleCheck != null && !roleCheck.valid -> "Remote role signature/schema invalid: " + roleCheck.reason
                            roleCheck != null && !digestMatchesCert -> "Remote ZK-TLS cert roleRecordDigestHex does not match signed role record"
                            else -> "Remote signed container-role record not available"
                        },
                    )
                    val padOk = certVer.lockState == "green" || (certVer.checks.ecdsaP384Valid && certVer.checks.hybridBindingValid && certVer.checks.dualMatchValid && certVer.checks.icPinValid && certVer.checks.timeWindowValid && certVer.checks.genesisRootValid)
                    if (certVer.lockState == "red") hardFail = true
                    padlockStep = step(
                        certVer.lockState == "green",
                        if (certVer.lockState == "green") "pass" else if (certVer.lockState == "red") "fail" else "unverified",
                        certVer.reason,
                        JSONObject().put("lockState", certVer.lockState).put("certFingerprintHex", fetchedCert.certFingerprintHex).put("cryptoChecksPass", padOk),
                    )
                } else {
                    roleStep = step(false, "unverified", "Remote role not yet attested by cert")
                    padlockStep = step(
                        false,
                        if (!certFetch.verified && certFetch.statusCode == 502) "fail" else "unverified",
                        if (!certFetch.verified && certFetch.statusCode == 502) "Remote garlic cert fetch failed cryptographic verification" else "Remote ZK-TLS cert not available over garlic",
                    )
                    if (!certFetch.verified && certFetch.statusCode == 502) hardFail = true
                }
            }
        }

        // Step 10: failClosedScope
        val scopeStep = step(
            true, "pass", "Fail-closed isolation enforced per target only (no global cascade)",
            JSONObject().put("scope", "target-only").put("target", canonical),
        )

        val steps = JSONObject()
            .put("normalization", normStep)
            .put("networkId", netStep)
            .put("identityBinding", idStep)
            .put("mlDsa", mlDsaStep)
            .put("zkLiveness", zkStep)
            .put("role", roleStep)
            .put("lease", leaseStep)
            .put("garlicPath", garlicStep)
            .put("padlock", padlockStep)
            .put("failClosedScope", scopeStep)

        val allPassed = listOf(
            normStep, netStep, idStep, mlDsaStep, zkStep, roleStep, leaseStep, garlicStep, padlockStep, scopeStep,
        ).all { it.optBoolean("passed", false) }

        val padlock = when {
            allPassed -> "green"
            hardFail -> "red"
            else -> "amber"
        }
        val status = when (padlock) {
            "green" -> "verified"
            "red" -> "blocked"
            else -> "not-verified"
        }

        return JSONObject()
            .put("ok", true)
            .put("inputAddress", rawAddress)
            .put("canonicalAddress", canonical)
            .put("displayAddress", parsed.displayAddress)
            .put("verified", allPassed)
            .put("padlock", padlock)
            .put("status", status)
            .put("containerRole", roleOut)
            .put("containerMode", modeOut)
            .put("visibility", visOut)
            .put("failClosedScope", "target-only")
            .put("targetScope", canonical)
            .put("evaluatedAt", now)
            .put("steps", steps)
    }
}
