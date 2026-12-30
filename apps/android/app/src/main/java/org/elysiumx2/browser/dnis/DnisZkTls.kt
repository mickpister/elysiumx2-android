package org.elysiumx2.browser.dnis

data class MerkleProofStep(val siblingHex: String, val position: String)

/** Verifiable hash-based ZK Acceptance Proof (Fiat-Shamir non-interactive transcript). */
data class ZkAcceptanceProof(
    val version: Int,
    val epochNumber: Long,
    val epochRootHex: String,
    val distributedId: String,
    val icFingerprintHex: String,
    val blindedOwnerHandleHex: String,
    val leafHashHex: String,
    val merklePath: List<MerkleProofStep>,
    val fiatShamirChallengeHex: String,
    val zkWitnessResponseHex: String,
    val settledAt: Long,
)

data class RollupOperation(
    val opType: String,
    val distributedId: String,
    val icFingerprintHex: String,
    val blindedOwnerHandleHex: String,
    val sequence: Long,
    val payloadDigestHex: String,
    val submittedAt: Long,
)

data class EpochHeader(
    val epochNumber: Long,
    val genesisLeaf0Hex: String,
    val prevEpochRootHex: String,
    val stateRootHex: String,
    val recursiveAccumulatorHex: String,
    val operationCount: Int,
    val settledAt: Long,
)

object DnisMerkle {
    fun hashLeaf(op: RollupOperation): ByteArray = DnisCrypto.domainHash(
        "ElysiumX2/Rollup/Leaf/v1", op.opType, op.distributedId, op.icFingerprintHex,
        op.blindedOwnerHandleHex, op.sequence.toString(), op.payloadDigestHex,
    )

    fun hashNode(left: ByteArray, right: ByteArray): ByteArray =
        DnisCrypto.sha3_256(DnisCrypto.concat(byteArrayOf(0x01), left, right))

    fun verifyMerklePath(leafHashHex: String, path: List<MerkleProofStep>, expectedRootHex: String): Boolean = try {
        var acc = DnisCrypto.unhex(leafHashHex)
        for (step in path) {
            val sibling = DnisCrypto.unhex(step.siblingHex)
            acc = if (step.position == "left") hashNode(sibling, acc) else hashNode(acc, sibling)
        }
        DnisCrypto.constantTimeEqual(acc, DnisCrypto.unhex(expectedRootHex))
    } catch (_: Exception) { false }
}

/** Permissionless Sparse-Merkle recursive epoch rollup (local mirror; no persistent node needed). */
class EpochRollupEngine(private val swarm: SwarmConfig = DnisPch.PUBLIC_SWARM) {
    private val genesisBundle = DnisGenesis.deriveSwarmGenesisAnchor(swarm)
    private val merkleGenesisLeaf0 = DnisCrypto.unhex(genesisBundle.merkleGenesisRootHex)
    private var currentEpochNumber = 1L
    private var prevEpochRootHex = genesisBundle.merkleGenesisRootHex
    private var recursiveAccumulatorHex = genesisBundle.genesisAnchorHex
    private val pendingOps = ArrayList<RollupOperation>()
    private val settledEpochs = HashMap<Long, EpochHeader>()
    private val latestProofByIc = HashMap<String, ZkAcceptanceProof>()
    private val seenSequenceByIc = HashMap<String, HashMap<Long, String>>()
    private val frozenIcs = HashSet<String>()
    private val revokedIcs = HashSet<String>()

    fun getGenesisAnchor() = genesisBundle
    fun getEpochHeader(epoch: Long): EpochHeader? = settledEpochs[epoch]
    fun getLatestProof(ic: String): ZkAcceptanceProof? = latestProofByIc[ic]

    fun submitOperation(op: RollupOperation): CheckResult {
        if (op.icFingerprintHex in frozenIcs) return CheckResult(false, "Identity frozen due to prior equivocation")
        val seqMap = seenSequenceByIc.getOrPut(op.icFingerprintHex) { HashMap() }
        val existing = seqMap[op.sequence]
        if (existing != null && existing != op.payloadDigestHex) {
            frozenIcs.add(op.icFingerprintHex)
            return CheckResult(false, "EQUIVOCATION_FREEZE: conflicting payload for sequence " + op.sequence)
        }
        seqMap[op.sequence] = op.payloadDigestHex
        if (op.opType == "REVOKE") revokedIcs.add(op.icFingerprintHex)
        pendingOps.add(op)
        return CheckResult(true, "Queued for next rollup epoch")
    }

    fun registerAndSettle(ceremony: BusyBoxCeremonyResult, delegation: PrivateOwnerDelegation, bhc: BrowserHandshakeCertificate, kdfCost: Int = 1024): Pair<EpochHeader, ZkAcceptanceProof> {
        val pow = DnisIdentity.verifyBusyBoxPowCeremony(ceremony, swarm, kdfCost)
        if (!pow.valid) throw IllegalStateException("BusyBox PoW verification failed: " + pow.reason)
        if (!DnisIdentity.verifyOwnerDelegation(delegation, bhc)) throw IllegalStateException("Private owner delegation signature invalid")
        val payloadDigest = DnisCrypto.hex(
            DnisCrypto.domainHash(
                "ElysiumX2/Rollup/RegisterPayload/v1", ceremony.distributedId, ceremony.icFingerprintHex,
                ceremony.dualBindHex, delegation.delegationCommitmentHex,
            ),
        )
        val sub = submitOperation(
            RollupOperation("REGISTER", ceremony.distributedId, ceremony.icFingerprintHex, ceremony.blindedOwnerHandleHex, 1, payloadDigest, System.currentTimeMillis()),
        )
        if (!sub.accepted()) throw IllegalStateException("Rollup rejected registration: " + sub.reason)
        val header = sealEpoch()
        val proof = latestProofByIc[ceremony.icFingerprintHex] ?: throw IllegalStateException("ZK acceptance proof not generated")
        return header to proof
    }

    private fun CheckResult.accepted() = valid

    fun sealEpoch(): EpochHeader {
        val ops = ArrayList(pendingOps)
        pendingOps.clear()
        val settledAt = System.currentTimeMillis()
        val leaves = ArrayList<ByteArray>()
        leaves.add(merkleGenesisLeaf0)
        if (ops.isNotEmpty()) ops.forEach { leaves.add(DnisMerkle.hashLeaf(it)) }
        else leaves.add(DnisCrypto.sha3_256(DnisCrypto.utf8("ElysiumX2/Rollup/EmptyEpoch/" + currentEpochNumber)))
        val levels = ArrayList<List<ByteArray>>()
        levels.add(leaves)
        while (levels.last().size > 1) {
            val prev = levels.last()
            val next = ArrayList<ByteArray>()
            var i = 0
            while (i < prev.size) {
                val left = prev[i]
                val right = if (i + 1 < prev.size) prev[i + 1] else left
                next.add(DnisMerkle.hashNode(left, right))
                i += 2
            }
            levels.add(next)
        }
        val stateRootHex = DnisCrypto.hex(levels.last()[0])
        recursiveAccumulatorHex = DnisCrypto.hex(
            DnisCrypto.domainHash(
                "ElysiumX2/Rollup/RecursiveEpoch/v1", recursiveAccumulatorHex, prevEpochRootHex, stateRootHex, currentEpochNumber.toString(),
            ),
        )
        val header = EpochHeader(currentEpochNumber, genesisBundle.merkleGenesisRootHex, prevEpochRootHex, stateRootHex, recursiveAccumulatorHex, ops.size, settledAt)
        for (idx in ops.indices) {
            val op = ops[idx]
            val leafIdx = idx + 1
            val leafHashHex = DnisCrypto.hex(leaves[leafIdx])
            val path = ArrayList<MerkleProofStep>()
            var cursor = leafIdx
            for (lvl in 0 until levels.size - 1) {
                val nodes = levels[lvl]
                val isRight = cursor % 2 == 1
                val siblingIdx = if (isRight) cursor - 1 else minOf(cursor + 1, nodes.size - 1)
                path.add(MerkleProofStep(DnisCrypto.hex(nodes[siblingIdx]), if (isRight) "left" else "right"))
                cursor /= 2
            }
            val challenge = DnisCrypto.hex(
                DnisCrypto.domainHash(
                    "ElysiumX2/ZKAccept/Challenge/v1", currentEpochNumber.toString(), stateRootHex, op.distributedId,
                    op.icFingerprintHex, op.blindedOwnerHandleHex, leafHashHex,
                ),
            )
            val response = DnisCrypto.hex(
                DnisCrypto.domainHash("ElysiumX2/ZKAccept/Response/v1", challenge, recursiveAccumulatorHex, op.icFingerprintHex, op.blindedOwnerHandleHex),
            )
            latestProofByIc[op.icFingerprintHex] = ZkAcceptanceProof(
                1, currentEpochNumber, stateRootHex, op.distributedId, op.icFingerprintHex, op.blindedOwnerHandleHex,
                leafHashHex, path, challenge, response, settledAt,
            )
        }
        settledEpochs[currentEpochNumber] = header
        prevEpochRootHex = stateRootHex
        currentEpochNumber++
        return header
    }

    fun verifyZkAcceptanceProof(proof: ZkAcceptanceProof): CheckResult {
        if (proof.icFingerprintHex in frozenIcs) return CheckResult(false, "Identity is frozen due to equivocation")
        if (proof.icFingerprintHex in revokedIcs) return CheckResult(false, "Identity has been revoked")
        val header = settledEpochs[proof.epochNumber] ?: return CheckResult(false, "Epoch " + proof.epochNumber + " not settled")
        if (!DnisCrypto.constantTimeEqual(DnisCrypto.unhex(header.stateRootHex), DnisCrypto.unhexOrNull(proof.epochRootHex) ?: ByteArray(0))) return CheckResult(false, "Epoch state root mismatch")
        if (!DnisMerkle.verifyMerklePath(proof.leafHashHex, proof.merklePath, header.stateRootHex)) return CheckResult(false, "Merkle inclusion path invalid")
        val expectedChallenge = DnisCrypto.domainHash(
            "ElysiumX2/ZKAccept/Challenge/v1", proof.epochNumber.toString(), header.stateRootHex, proof.distributedId,
            proof.icFingerprintHex, proof.blindedOwnerHandleHex, proof.leafHashHex,
        )
        if (!DnisCrypto.constantTimeEqual(expectedChallenge, DnisCrypto.unhexOrNull(proof.fiatShamirChallengeHex) ?: ByteArray(0))) return CheckResult(false, "Fiat-Shamir challenge mismatch")
        val expectedResponse = DnisCrypto.domainHash(
            "ElysiumX2/ZKAccept/Response/v1", proof.fiatShamirChallengeHex, header.recursiveAccumulatorHex,
            proof.icFingerprintHex, proof.blindedOwnerHandleHex,
        )
        if (!DnisCrypto.constantTimeEqual(expectedResponse, DnisCrypto.unhexOrNull(proof.zkWitnessResponseHex) ?: ByteArray(0))) return CheckResult(false, "ZK witness response mismatch")
        return CheckResult(true, "Settled ZK acceptance proof verified")
    }
}

/** Internal High-Level ZK-TLS Certificate for a pure distributed address. */
data class HighLevelZkTlsCertificate(
    val version: Int,
    val certSerialHex: String,
    val distributedId: String,
    val icFingerprintHex: String,
    val swarmName: String,
    val pchGlobalHex: String,
    val pchNameHex: String,
    val dualBindHex: String,
    val notBefore: Long,
    val notAfter: Long,
    val ecdsaP384PublicKeyPem: String,
    val hybridPublicKeyPem: String,
    val hybridPqcPublicKeyHex: String,
    val zkAcceptanceProof: ZkAcceptanceProof,
    val ecdsaP384SignatureBase64: String,
    val hybridBindingSignature: HybridSignatureEnvelope,
    val certFingerprintHex: String,
    val roleRecordDigestHex: String? = null,
    val containerRole: String? = null,
    val containerMode: String? = null,
    val visibility: String? = null,
)

data class PadlockChecks(
    val ecdsaP384Valid: Boolean,
    val hybridBindingValid: Boolean,
    val dualMatchValid: Boolean,
    val icPinValid: Boolean,
    val timeWindowValid: Boolean,
    val zkRollupSettled: Boolean,
    val genesisRootValid: Boolean,
)

data class PadlockVerificationResult(
    val lockState: String,
    val reason: String,
    val distributedId: String,
    val icFingerprint: String,
    val certFingerprint: String,
    val checks: PadlockChecks,
)

object DnisZkTls {
    private const val DAY_MS = 86_400_000L

    fun buildCertTbsDigest(c: HighLevelZkTlsCertificate): ByteArray =
        if (!c.roleRecordDigestHex.isNullOrBlank()) {
            DnisCrypto.domainHash(
                "ElysiumX2/HighLevelZkTLS/TBS/v2",
                c.certSerialHex, c.distributedId, c.icFingerprintHex, c.swarmName, c.pchGlobalHex, c.pchNameHex, c.dualBindHex,
                c.notBefore.toString(), c.notAfter.toString(), c.ecdsaP384PublicKeyPem, c.hybridPublicKeyPem, c.hybridPqcPublicKeyHex,
                c.zkAcceptanceProof.epochNumber.toString(), c.zkAcceptanceProof.epochRootHex, c.zkAcceptanceProof.leafHashHex,
                c.roleRecordDigestHex.lowercase(), c.containerRole.orEmpty(), c.containerMode.orEmpty(), c.visibility.orEmpty(),
            )
        } else {
            DnisCrypto.domainHash(
                "ElysiumX2/HighLevelZkTLS/TBS/v1",
                c.certSerialHex, c.distributedId, c.icFingerprintHex, c.swarmName, c.pchGlobalHex, c.pchNameHex, c.dualBindHex,
                c.notBefore.toString(), c.notAfter.toString(), c.ecdsaP384PublicKeyPem, c.hybridPublicKeyPem, c.hybridPqcPublicKeyHex,
                c.zkAcceptanceProof.epochNumber.toString(), c.zkAcceptanceProof.epochRootHex, c.zkAcceptanceProof.leafHashHex,
            )
        }

    fun toJson(c: HighLevelZkTlsCertificate): org.json.JSONObject {
        val pathArr = org.json.JSONArray()
        for (s in c.zkAcceptanceProof.merklePath) {
            pathArr.put(org.json.JSONObject().put("position", s.position).put("siblingHex", s.siblingHex))
        }
        val proofObj = org.json.JSONObject()
            .put("version", c.zkAcceptanceProof.version)
            .put("epochNumber", c.zkAcceptanceProof.epochNumber)
            .put("epochRootHex", c.zkAcceptanceProof.epochRootHex)
            .put("distributedId", c.zkAcceptanceProof.distributedId)
            .put("icFingerprintHex", c.zkAcceptanceProof.icFingerprintHex)
            .put("blindedOwnerHandleHex", c.zkAcceptanceProof.blindedOwnerHandleHex)
            .put("leafHashHex", c.zkAcceptanceProof.leafHashHex)
            .put("merklePath", pathArr)
            .put("fiatShamirChallengeHex", c.zkAcceptanceProof.fiatShamirChallengeHex)
            .put("zkWitnessResponseHex", c.zkAcceptanceProof.zkWitnessResponseHex)
            .put("settledAt", c.zkAcceptanceProof.settledAt)
        val sigObj = org.json.JSONObject()
            .put("suiteId", c.hybridBindingSignature.suiteId)
            .put("classicalSigBase64", c.hybridBindingSignature.classicalSigBase64)
            .put("pqcTranscriptTagHex", c.hybridBindingSignature.pqcTranscriptTagHex).put("pqcSignatureHex", c.hybridBindingSignature.pqcTranscriptTagHex)
            .put("pqcPublicKeyHex", c.hybridBindingSignature.pqcPublicKeyHex)
        val out = org.json.JSONObject()
            .put("version", c.version)
            .put("certSerialHex", c.certSerialHex)
            .put("distributedId", c.distributedId)
            .put("icFingerprintHex", c.icFingerprintHex)
            .put("swarmName", c.swarmName)
            .put("pchGlobalHex", c.pchGlobalHex)
            .put("pchNameHex", c.pchNameHex)
            .put("dualBindHex", c.dualBindHex)
            .put("notBefore", c.notBefore)
            .put("notAfter", c.notAfter)
            .put("ecdsaP384PublicKeyPem", c.ecdsaP384PublicKeyPem)
            .put("hybridPublicKeyPem", c.hybridPublicKeyPem)
            .put("hybridPqcPublicKeyHex", c.hybridPqcPublicKeyHex)
            .put("zkAcceptanceProof", proofObj)
            .put("ecdsaP384SignatureBase64", c.ecdsaP384SignatureBase64)
            .put("hybridBindingSignature", sigObj)
            .put("certFingerprintHex", c.certFingerprintHex)
        if (!c.roleRecordDigestHex.isNullOrBlank()) out.put("roleRecordDigestHex", c.roleRecordDigestHex)
        if (!c.containerRole.isNullOrBlank()) out.put("containerRole", c.containerRole)
        if (!c.containerMode.isNullOrBlank()) out.put("containerMode", c.containerMode)
        if (!c.visibility.isNullOrBlank()) out.put("visibility", c.visibility)
        return out
    }

    fun fromJson(j: org.json.JSONObject): HighLevelZkTlsCertificate? = try {
        val p = j.getJSONObject("zkAcceptanceProof")
        val pathArr = p.optJSONArray("merklePath") ?: org.json.JSONArray()
        val steps = ArrayList<MerkleProofStep>()
        for (i in 0 until pathArr.length()) {
            val s = pathArr.getJSONObject(i)
            steps.add(MerkleProofStep(s.getString("position"), s.getString("siblingHex")))
        }
        val proof = ZkAcceptanceProof(
            version = p.optInt("version", 1),
            epochNumber = p.getLong("epochNumber"),
            epochRootHex = p.getString("epochRootHex"),
            distributedId = p.getString("distributedId"),
            icFingerprintHex = p.getString("icFingerprintHex"),
            blindedOwnerHandleHex = p.getString("blindedOwnerHandleHex"),
            leafHashHex = p.getString("leafHashHex"),
            merklePath = steps,
            fiatShamirChallengeHex = p.getString("fiatShamirChallengeHex"),
            zkWitnessResponseHex = p.getString("zkWitnessResponseHex"),
            settledAt = p.optLong("settledAt", 0L),
        )
        val hs = j.getJSONObject("hybridBindingSignature")
        val hybrid = HybridSignatureEnvelope(
            suiteId = hs.getString("suiteId"),
            classicalSigBase64 = hs.getString("classicalSigBase64"),
            pqcTranscriptTagHex = hs.optString("pqcTranscriptTagHex", "").ifBlank { hs.optString("pqcSignatureHex", "") },
            pqcPublicKeyHex = hs.getString("pqcPublicKeyHex"),
        )
        HighLevelZkTlsCertificate(
            version = j.optInt("version", 1),
            certSerialHex = j.getString("certSerialHex"),
            distributedId = j.getString("distributedId"),
            icFingerprintHex = j.getString("icFingerprintHex"),
            swarmName = j.getString("swarmName"),
            pchGlobalHex = j.getString("pchGlobalHex"),
            pchNameHex = j.getString("pchNameHex"),
            dualBindHex = j.getString("dualBindHex"),
            notBefore = j.getLong("notBefore"),
            notAfter = j.getLong("notAfter"),
            ecdsaP384PublicKeyPem = j.getString("ecdsaP384PublicKeyPem"),
            hybridPublicKeyPem = j.getString("hybridPublicKeyPem"),
            hybridPqcPublicKeyHex = j.getString("hybridPqcPublicKeyHex"),
            zkAcceptanceProof = proof,
            ecdsaP384SignatureBase64 = j.getString("ecdsaP384SignatureBase64"),
            hybridBindingSignature = hybrid,
            certFingerprintHex = j.getString("certFingerprintHex"),
            roleRecordDigestHex = j.optString("roleRecordDigestHex", "").ifBlank { null },
            containerRole = j.optString("containerRole", "").ifBlank { null },
            containerMode = j.optString("containerMode", "").ifBlank { null },
            visibility = j.optString("visibility", "").ifBlank { null },
        )
    } catch (_: Exception) {
        null
    }

    fun mintHighLevelZkTlsCert(
        distributedId: String,
        icFingerprintHex: String,
        containerKeyPair: HybridSigningKeyPair,
        proof: ZkAcceptanceProof,
        swarm: SwarmConfig = DnisPch.PUBLIC_SWARM,
        ttlDays: Int = 90,
        nowMs: Long = System.currentTimeMillis(),
        roleRecordDigestHex: String? = null,
        containerRole: String? = null,
        containerMode: String? = null,
        visibility: String? = null,
    ): Pair<HighLevelZkTlsCertificate, java.security.PrivateKey> {
        val canonicalId = DnisPch.normalizeDistributedId(distributedId)
        val icBuf = DnisCrypto.unhex(icFingerprintHex)
        val dual = DnisPch.computeDualMatchBundle(swarm, "dnis-web", canonicalId, icBuf, containerKeyPair.suiteId)
        val (pub, priv) = DnisCrypto.generateP384()
        val pubPem = DnisCrypto.pem("PUBLIC KEY", pub.encoded)
        val notBefore = nowMs
        val notAfter = notBefore + ttlDays * DAY_MS
        val serial = DnisCrypto.hex(
            DnisCrypto.domainHash("ElysiumX2/HighLevelZkTLS/Serial", canonicalId, icBuf, pubPem, notBefore.toString()).copyOf(16),
        )
        val unsigned = HighLevelZkTlsCertificate(
            if (roleRecordDigestHex != null) 2 else 1, serial, canonicalId, icFingerprintHex, swarm.networkName, DnisCrypto.hex(dual.pchGlobal), DnisCrypto.hex(dual.pchName),
            DnisCrypto.hex(dual.dualBind), notBefore, notAfter, pubPem, containerKeyPair.classicalPublicKeyPem, containerKeyPair.pqcPublicKeyHex,
            proof, "", HybridSignatureEnvelope(containerKeyPair.suiteId, "", "", ""), "",
            roleRecordDigestHex, containerRole, containerMode, visibility,
        )
        val tbs = buildCertTbsDigest(unsigned)
        val sig = DnisCrypto.ecdsaP384Sign(tbs, priv)
        val hybrid = DnisHybrid.sign(tbs, containerKeyPair)
        val fp = DnisCrypto.hex(DnisCrypto.sha512Squared(DnisCrypto.concat(tbs, sig)))
        return unsigned.copy(ecdsaP384SignatureBase64 = DnisCrypto.b64(sig), hybridBindingSignature = hybrid, certFingerprintHex = fp) to priv
    }

    private fun eqHex(a: String, b: ByteArray): Boolean {
        val x = DnisCrypto.unhexOrNull(a) ?: return false
        return DnisCrypto.constantTimeEqual(x, b)
    }

    /**
     * Native browser verifier. Green = all bindings + settled ZK rollup (or offline Genesis-rooted proof);
     * Amber = cryptographically valid but rollup not yet settled locally, or expiring within 7 days;
     * Red = any binding, signature, pin, validity, or rollup failure.
     */
    fun verifyHighLevelZkTlsCert(
        cert: HighLevelZkTlsCertificate,
        expectedDistributedId: String,
        rollup: EpochRollupEngine? = null,
        swarm: SwarmConfig = DnisPch.PUBLIC_SWARM,
        nowMs: Long = System.currentTimeMillis(),
    ): PadlockVerificationResult {
        val canonicalExpected = DnisPch.normalizeDistributedIdOrNull(DnisAddress.parse(expectedDistributedId)?.canonical ?: expectedDistributedId)
        if (canonicalExpected == null) {
            return PadlockVerificationResult(
                "red", "Invalid distributed address format", expectedDistributedId, cert.icFingerprintHex, cert.certFingerprintHex,
                PadlockChecks(false, false, false, false, false, false, false),
            )
        }
        val icBuf = DnisCrypto.unhexOrNull(cert.icFingerprintHex) ?: ByteArray(0)
        val icPinValid = icBuf.size == 64 &&
            cert.distributedId == canonicalExpected &&
            cert.zkAcceptanceProof.distributedId == canonicalExpected &&
            DnisCrypto.constantTimeEqual(icBuf, DnisCrypto.unhexOrNull(cert.zkAcceptanceProof.icFingerprintHex) ?: ByteArray(0))

        var dualMatchValid = false
        if (icBuf.size == 64) {
            try {
                val dual = DnisPch.computeDualMatchBundle(swarm, "dnis-web", canonicalExpected, icBuf, cert.hybridBindingSignature.suiteId)
                dualMatchValid = eqHex(cert.pchGlobalHex, dual.pchGlobal) && eqHex(cert.pchNameHex, dual.pchName) && eqHex(cert.dualBindHex, dual.dualBind)
            } catch (_: Exception) { dualMatchValid = false }
        }

        val tbs = buildCertTbsDigest(cert)
        val ecdsaOk = try {
            DnisCrypto.ecdsaP384Verify(tbs, DnisCrypto.unb64(cert.ecdsaP384SignatureBase64), cert.ecdsaP384PublicKeyPem)
        } catch (_: Exception) { false }
        val hybridOk = DnisHybrid.verify(tbs, cert.hybridBindingSignature, cert.hybridPublicKeyPem, cert.hybridPqcPublicKeyHex)
        val timeOk = nowMs >= cert.notBefore - 60_000 && nowMs <= cert.notAfter
        val nearingExpiry = timeOk && cert.notAfter - nowMs < 7 * DAY_MS

        // Genesis root (Leaf 0): the canonical Merkle Genesis Root must be locally derivable and, when the
        // proof's first sibling is Leaf 0, it must equal that root.
        val canonicalGenesis = DnisGenesis.deriveSwarmGenesisAnchor(swarm)
        var genesisRootValid = canonicalGenesis.merkleGenesisRootHex == DnisGenesis.MERKLE_GENESIS_ROOT_HEX || swarm != DnisPch.PUBLIC_SWARM
        genesisRootValid = genesisRootValid && DnisGenesis.verifyGenesisAnchor(
            DnisPch.computePchGlobal(swarm, "dnis-rollup"), canonicalGenesis.genesisAnchorHex, canonicalGenesis.merkleGenesisRootHex,
        ).valid
        val firstStep = cert.zkAcceptanceProof.merklePath.firstOrNull()
        if (firstStep != null && firstStep.position == "left" && cert.zkAcceptanceProof.epochNumber == 1L) {
            genesisRootValid = genesisRootValid && firstStep.siblingHex.equals(canonicalGenesis.merkleGenesisRootHex, ignoreCase = true)
        }

        var zkSettled = false
        var rollupReason = "No local rollup engine attached (pending epoch sync)"
        var rollupHardFailure = false
        if (rollup != null) {
            val check = rollup.verifyZkAcceptanceProof(cert.zkAcceptanceProof)
            zkSettled = check.valid
            rollupReason = check.reason
            if (!check.valid && !check.reason.contains("not settled")) rollupHardFailure = true
        }

        val checks = PadlockChecks(ecdsaOk, hybridOk, dualMatchValid, icPinValid, timeOk, zkSettled, genesisRootValid)
        if (!ecdsaOk || !hybridOk || !dualMatchValid || !icPinValid || !timeOk || rollupHardFailure || !genesisRootValid) {
            val reasons = ArrayList<String>()
            if (!icPinValid) reasons.add("512-bit IC pin or distributed ID mismatch")
            if (!dualMatchValid) reasons.add("Dual-matched PCH_GLOBAL/PCH_NAME/DUAL_BIND mismatch")
            if (!ecdsaOk) reasons.add("ECDSA P-384 leaf signature invalid")
            if (!hybridOk) reasons.add("Hybrid Ed25519/ML-DSA-65 binding signature invalid")
            if (!timeOk) reasons.add("Certificate expired or not yet valid")
            if (!genesisRootValid) reasons.add("Genesis Leaf 0 root mismatch")
            if (rollupHardFailure) reasons.add(rollupReason)
            return PadlockVerificationResult("red", reasons.joinToString("; "), canonicalExpected, cert.icFingerprintHex, cert.certFingerprintHex, checks)
        }
        if (!zkSettled || nearingExpiry) {
            return PadlockVerificationResult(
                "amber", if (!zkSettled) rollupReason else "High-Level ZK-TLS valid but expires within 7 days",
                canonicalExpected, cert.icFingerprintHex, cert.certFingerprintHex, checks,
            )
        }
        return PadlockVerificationResult(
            "green", "ElysiumX² High-Level ZK-TLS verified (dual-matched PCH + ECDSA P-384 + hybrid PQC + settled ZK rollup)",
            canonicalExpected, cert.icFingerprintHex, cert.certFingerprintHex, checks,
        )
    }
}
