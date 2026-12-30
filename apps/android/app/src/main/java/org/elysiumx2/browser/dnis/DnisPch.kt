package org.elysiumx2.browser.dnis

/** Swarm configuration for dual-matched PCHMessageStart derivation. */
data class SwarmConfig(
    val mode: String = "public",
    val networkName: String = "elysiumx2-dnis-mainnet",
    val admissionKey: String = "",
)

/** Dual-matched PCHMessageStart: PCH_GLOBAL / PCH_NAME / PCH_LITERAL / DUAL_BIND + Genesis anchor. */
object DnisPch {
    const val PCH_SEED = "ElysiumX2/DNIS/PCHMessageStart/v1"
    val PUBLIC_SWARM = SwarmConfig()

    val NAMESPACE_CODES: Map<String, Int> = mapOf(
        "dnis-web" to 0x01,
        "dnis-mail" to 0x02,
        "dnis-repo" to 0x03,
        "elysium-irc" to 0x04,
        "dnis-rollup" to 0x05,
        "dnis-bridge" to 0x06,
        "dnis-index" to 0x07,
        "dnis-transport" to 0x08,
        "dnis-gopher" to 0x09,
    )

    private val LABEL_RE = Regex("^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$")
    private val NODE_RE = Regex("^[1-9A-HJ-NP-Za-km-z]{14}$")

    fun isValidLabel(label: String): Boolean = LABEL_RE.matches(label)
    fun isValidNodeId(nodeId: String): Boolean = NODE_RE.matches(nodeId)

    /** Canonical distributed address format: <label>.<14-char-base58>. Returns null when invalid. */
    fun normalizeDistributedIdOrNull(distributedId: String): String? {
        val rawTrimmed = distributedId.trim()
        val dotIdx = rawTrimmed.indexOf(".")
        if (dotIdx <= 0 || dotIdx == rawTrimmed.length - 1) return null
        val label = rawTrimmed.substring(0, dotIdx).lowercase()
        val nodeIdB58 = rawTrimmed.substring(dotIdx + 1)
        if (!LABEL_RE.matches(label)) return null
        if (!NODE_RE.matches(nodeIdB58)) return null
        return label + "." + nodeIdB58
    }

    fun normalizeDistributedId(distributedId: String): String =
        normalizeDistributedIdOrNull(distributedId)
            ?: throw IllegalArgumentException("Invalid distributed address ID '$distributedId'; expected '<label>.<14-char-base58>'")

    /** 32-byte (8x32-bit) PCH_GLOBAL for (swarm, namespace). */
    fun computePchGlobal(swarm: SwarmConfig = PUBLIC_SWARM, namespace: String = "dnis-web"): ByteArray {
        val base = DnisCrypto.sha3_256(DnisCrypto.utf8(PCH_SEED))
        val pinHash = DnisCrypto.sha3_256(DnisCrypto.utf8(swarm.admissionKey))
        val networkId = DnisCrypto.sha3_256(
            DnisCrypto.concat(DnisCrypto.utf8("ElysiumX2/DNIS/network"), DnisCrypto.lp16(swarm.networkName), pinHash),
        ).copyOf(8)
        val nsTag = DnisCrypto.sha3_256(
            DnisCrypto.concat(DnisCrypto.utf8("ElysiumX2/DNIS/namespace"), DnisCrypto.lp16(namespace)),
        ).copyOf(4)
        val out = base.copyOf()
        for (i in 0 until 8) {
            out[i] = (out[i].toInt() xor networkId[i].toInt()).toByte()
            out[16 + i] = (out[16 + i].toInt() xor networkId[i].toInt()).toByte()
        }
        for (i in 0 until 4) {
            out[8 + i] = (out[8 + i].toInt() xor nsTag[i].toInt()).toByte()
            out[28 + i] = (out[28 + i].toInt() xor nsTag[i].toInt()).toByte()
        }
        val code = NAMESPACE_CODES[namespace] ?: throw IllegalArgumentException("Unknown DNIS namespace '$namespace'")
        out[12] = (out[12].toInt() xor code).toByte()
        return out
    }

    fun computePchName(distributedId: String): ByteArray {
        val canonical = normalizeDistributedId(distributedId)
        return DnisCrypto.sha512Squared(
            DnisCrypto.concat(DnisCrypto.utf8("ElysiumX2/DNIS/PCHName/v1"), DnisCrypto.lp16(canonical)),
        ).copyOf(32)
    }

    fun computePchLiteral(distributedId: String): ByteArray {
        val canonical = normalizeDistributedId(distributedId)
        val ascii = canonical.toByteArray(Charsets.US_ASCII)
        if (ascii.size <= 31) {
            val out = ByteArray(32)
            System.arraycopy(ascii, 0, out, 0, ascii.size)
            out[31] = ascii.size.toByte()
            return out
        }
        return DnisCrypto.concat(byteArrayOf(0xff.toByte()), DnisCrypto.sha3_256(ascii).copyOf(31))
    }

    fun computeConfigDigest(swarm: SwarmConfig, namespace: String, suiteId: String): ByteArray =
        DnisCrypto.domainHash(
            "ElysiumX2/DNIS/ConfigDigest/v1",
            swarm.mode,
            swarm.networkName,
            DnisCrypto.sha3_256(DnisCrypto.utf8(swarm.admissionKey)),
            namespace,
            suiteId,
        )

    data class DualMatchBundle(
        val pchGlobal: ByteArray,
        val pchName: ByteArray,
        val pchLiteral: ByteArray,
        val dualBind: ByteArray,
        val configDigest: ByteArray,
        val genesisAnchorHex: String,
        val merkleGenesisRootHex: String,
    )

    fun computeDualMatchBundle(
        swarm: SwarmConfig,
        namespace: String,
        distributedId: String,
        icFingerprint: ByteArray,
        suiteId: String = DnisHybrid.DEFAULT_SUITE,
    ): DualMatchBundle {
        require(icFingerprint.size == 64) { "Expected 64-byte (512-bit) IC fingerprint, got " + icFingerprint.size }
        val pchGlobal = computePchGlobal(swarm, namespace)
        val pchName = computePchName(distributedId)
        val pchLiteral = computePchLiteral(distributedId)
        val configDigest = computeConfigDigest(swarm, namespace, suiteId)
        val dualBind = DnisCrypto.domainHash("ElysiumX2/DNIS/DualBind/v1", pchGlobal, pchName, pchLiteral, icFingerprint)
        val anchor = DnisGenesis.deriveGenesisAnchor(pchGlobal)
        return DualMatchBundle(pchGlobal, pchName, pchLiteral, dualBind, configDigest, anchor.genesisAnchorHex, anchor.merkleGenesisRootHex)
    }

    /** Dual-matched frame used for local resume re-validation (M1-M7). */
    class DualFrame(
        val version: Int,
        val namespace: String,
        val suiteId: String,
        val pchGlobal: ByteArray,
        val pchName: ByteArray,
        val pchLiteral: ByteArray,
        val dualBind: ByteArray,
        val icFingerprint: ByteArray,
        val configDigest: ByteArray,
        val nonce: ByteArray,
        val senderHint: ByteArray,
        val payload: ByteArray,
        var frameCommitment: ByteArray = ByteArray(0),
    )

    fun computeFrameCommitment(f: DualFrame): ByteArray = DnisCrypto.sha512Squared(
        DnisCrypto.concat(
            DnisCrypto.utf8("ElysiumX2/DNIS/FrameCommit/v1"),
            byteArrayOf(f.version.toByte()),
            DnisCrypto.lp16(f.namespace),
            DnisCrypto.lp16(f.suiteId),
            f.pchGlobal, f.pchName, f.pchLiteral, f.dualBind, f.icFingerprint, f.configDigest,
            f.nonce, f.senderHint, DnisCrypto.lp16(f.payload),
        ),
    )

    fun buildDualMatchFrame(
        swarm: SwarmConfig,
        namespace: String,
        distributedId: String,
        icFingerprint: ByteArray,
        nonce: ByteArray,
        senderHint: ByteArray,
        payload: ByteArray,
        suiteId: String = DnisHybrid.DEFAULT_SUITE,
    ): DualFrame {
        val b = computeDualMatchBundle(swarm, namespace, distributedId, icFingerprint, suiteId)
        val f = DualFrame(1, namespace, suiteId, b.pchGlobal, b.pchName, b.pchLiteral, b.dualBind, icFingerprint.copyOf(), b.configDigest, nonce.copyOf(), senderHint.copyOf(), payload.copyOf())
        f.frameCommitment = computeFrameCommitment(f)
        return f
    }

    data class DualMatchResult(val ok: Boolean, val code: String, val detail: String)

    fun verifyDualMatchFrame(
        frame: DualFrame,
        swarm: SwarmConfig,
        namespace: String,
        distributedId: String,
        icFingerprint: ByteArray,
        suiteId: String = DnisHybrid.DEFAULT_SUITE,
    ): DualMatchResult {
        val bundle = computeDualMatchBundle(swarm, namespace, distributedId, icFingerprint, suiteId)
        val m1 = DnisCrypto.constantTimeEqual(frame.pchGlobal, bundle.pchGlobal)
        val m2 = DnisCrypto.constantTimeEqual(frame.pchName, bundle.pchName)
        val m3 = DnisCrypto.constantTimeEqual(frame.pchLiteral, bundle.pchLiteral)
        val m4 = DnisCrypto.constantTimeEqual(frame.dualBind, bundle.dualBind)
        val m5 = DnisCrypto.constantTimeEqual(frame.frameCommitment, computeFrameCommitment(frame))
        val m6 = DnisCrypto.constantTimeEqual(frame.icFingerprint, icFingerprint)
        val m7 = DnisCrypto.constantTimeEqual(frame.configDigest, bundle.configDigest) &&
            frame.namespace == namespace && frame.suiteId == suiteId && frame.version == 1
        return when {
            !m1 && !m2 -> DualMatchResult(false, "BOTH_MAGIC_MISMATCH", "Both PCH_GLOBAL and PCH_NAME failed constant-time byte match")
            !m1 -> DualMatchResult(false, "NET_MAGIC_MISMATCH", "PCH_GLOBAL network/namespace magic mismatch")
            !m2 -> DualMatchResult(false, "NAME_MAGIC_MISMATCH", "PCH_NAME deterministic distributed-ID magic mismatch")
            !m3 -> DualMatchResult(false, "LITERAL_MAGIC_MISMATCH", "PCH_LITERAL exact 32-byte literal binding mismatch")
            !m6 -> DualMatchResult(false, "IDENTITY_PIN_MISMATCH", "512-bit IC_container identity pin mismatch")
            !m4 -> DualMatchResult(false, "DUAL_BIND_MISMATCH", "DUAL_BIND commitment mismatch across PCH_GLOBAL/PCH_NAME/PCH_LITERAL/IC")
            !m7 -> DualMatchResult(false, "CONFIG_DRIFT", "Swarm mode, namespace, version, or suite_id config drift detected")
            !m5 -> DualMatchResult(false, "FRAME_COMMITMENT_MISMATCH", "64-byte SHA512² frame_commitment verification failed")
            else -> DualMatchResult(true, "OK", "All M1-M7 dual-matched PCH checks passed")
        }
    }
}

/** Canonical offline-verifiable Dec 23, 2026 Genesis Anchor (zero persistent nodes). */
object DnisGenesis {
    const val GENESIS_STATEMENT = "The Times 23/Dec/2026 UK's tech and law sectors boom on AI — while cutting 34,000 jobs"
    const val GENESIS_ANCHOR_HEX = "758f9ff3fe21303b1648d8915d4a2d53df997897338aa77034feeaee24fc3d166fedd5823dcb4eb2772636e42dd62de6bf8145316a6b7509821cae5120a76adf"
    const val MERKLE_GENESIS_ROOT_HEX = "244c56e91ed646f48a0dc4e945d8cfd1c68ea9e67f1ba660d71028a6c1709eae"

    data class GenesisAnchorBundle(
        val statement: String,
        val pchGlobalHex: String,
        val h1Hex: String,
        val genesisAnchorHex: String,
        val merkleGenesisRootHex: String,
    )

    data class GenesisVerificationResult(
        val valid: Boolean,
        val reason: String,
        val expectedGenesisAnchorHex: String,
        val expectedMerkleGenesisRootHex: String,
    )

    /**
     * H1 = SHA-512(PCH_GLOBAL); GENESIS_ANCHOR = SHA-512(SHA-512(H1 || UTF8(GENESIS_STATEMENT)));
     * MERKLE_GENESIS_ROOT = SHA-256(GENESIS_ANCHOR).
     */
    fun deriveGenesisAnchor(pchGlobal: ByteArray, statement: String = GENESIS_STATEMENT): GenesisAnchorBundle {
        require(pchGlobal.size == 32) { "Expected 32-byte PCH_GLOBAL for Genesis Anchor, got " + pchGlobal.size }
        val h1 = DnisCrypto.sha512(pchGlobal)
        val anchor = DnisCrypto.sha512Squared(DnisCrypto.concat(h1, DnisCrypto.utf8(statement)))
        val root = DnisCrypto.sha256(anchor)
        return GenesisAnchorBundle(statement, DnisCrypto.hex(pchGlobal), DnisCrypto.hex(h1), DnisCrypto.hex(anchor), DnisCrypto.hex(root))
    }

    fun deriveSwarmGenesisAnchor(swarm: SwarmConfig = DnisPch.PUBLIC_SWARM, statement: String = GENESIS_STATEMENT): GenesisAnchorBundle =
        deriveGenesisAnchor(DnisPch.computePchGlobal(swarm, "dnis-rollup"), statement)

    /** Canonical public-swarm bundle, recomputed locally (never fetched from a node). */
    val canonical: GenesisAnchorBundle by lazy { deriveSwarmGenesisAnchor() }

    fun verifyGenesisAnchor(
        pchGlobal: ByteArray,
        presentedGenesisAnchorHex: String,
        presentedMerkleGenesisRootHex: String? = null,
        statement: String = GENESIS_STATEMENT,
    ): GenesisVerificationResult {
        val derived = deriveGenesisAnchor(pchGlobal, statement)
        val presentedAnchor = DnisCrypto.unhexOrNull(presentedGenesisAnchorHex)
            ?: return GenesisVerificationResult(false, "Malformed genesisAnchorHex", derived.genesisAnchorHex, derived.merkleGenesisRootHex)
        val anchorOk = DnisCrypto.constantTimeEqual(presentedAnchor, DnisCrypto.unhex(derived.genesisAnchorHex))
        var rootOk = true
        if (presentedMerkleGenesisRootHex != null) {
            val presentedRoot = DnisCrypto.unhexOrNull(presentedMerkleGenesisRootHex) ?: ByteArray(0)
            rootOk = DnisCrypto.constantTimeEqual(presentedRoot, DnisCrypto.unhex(derived.merkleGenesisRootHex))
        }
        if (!anchorOk) return GenesisVerificationResult(false, "GENESIS_ANCHOR_MISMATCH: single-bit or statement/PCH_GLOBAL tamper detected", derived.genesisAnchorHex, derived.merkleGenesisRootHex)
        if (!rootOk) return GenesisVerificationResult(false, "MERKLE_GENESIS_ROOT_MISMATCH: Leaf 0 root does not match SHA-256(GENESIS_ANCHOR)", derived.genesisAnchorHex, derived.merkleGenesisRootHex)
        return GenesisVerificationResult(true, "Immutable Dec 23, 2026 Genesis Anchor verified offline (zero persistent nodes required)", derived.genesisAnchorHex, derived.merkleGenesisRootHex)
    }

    /** Verify the frozen canonical constants against a fresh local derivation. */
    fun verifyCanonicalConstants(): Boolean {
        val d = canonical
        return d.genesisAnchorHex == GENESIS_ANCHOR_HEX && d.merkleGenesisRootHex == MERKLE_GENESIS_ROOT_HEX &&
            verifyGenesisAnchor(DnisCrypto.unhex(d.pchGlobalHex), GENESIS_ANCHOR_HEX, MERKLE_GENESIS_ROOT_HEX).valid
    }
}
