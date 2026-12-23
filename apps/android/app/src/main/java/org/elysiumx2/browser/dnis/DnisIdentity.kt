package org.elysiumx2.browser.dnis

/** Browser Handshake Certificate (network-wide token). Private keys never leave the browser. */
data class BrowserHandshakeCertificate(
    val version: Int,
    val bhcId: String,
    val issuedAt: Long,
    val expiresAt: Long,
    val swarmName: String,
    val pchGlobalHex: String,
    val networkMetricHex: String,
    val suiteId: String,
    val classicalPublicKeyPem: String,
    val pqcPublicKeyHex: String,
    val offlineRecoveryCommitmentHex: String,
    val selfSignature: HybridSignatureEnvelope,
) {
    /** Exact JSON.stringify field order used by the reference signer. */
    fun unsignedPayloadJson(): String = buildString {
        append("{")
        append("\"version\":").append(version).append(",")
        append("\"bhcId\":").append(DnisCrypto.jsonString(bhcId)).append(",")
        append("\"issuedAt\":").append(issuedAt).append(",")
        append("\"expiresAt\":").append(expiresAt).append(",")
        append("\"swarmName\":").append(DnisCrypto.jsonString(swarmName)).append(",")
        append("\"pchGlobalHex\":").append(DnisCrypto.jsonString(pchGlobalHex)).append(",")
        append("\"networkMetricHex\":").append(DnisCrypto.jsonString(networkMetricHex)).append(",")
        append("\"suiteId\":").append(DnisCrypto.jsonString(suiteId)).append(",")
        append("\"classicalPublicKeyPem\":").append(DnisCrypto.jsonString(classicalPublicKeyPem)).append(",")
        append("\"pqcPublicKeyHex\":").append(DnisCrypto.jsonString(pqcPublicKeyHex)).append(",")
        append("\"offlineRecoveryCommitmentHex\":").append(DnisCrypto.jsonString(offlineRecoveryCommitmentHex))
        append("}")
    }
}

class BrowserHandshakeBundle(
    val certificate: BrowserHandshakeCertificate,
    val privateKeyPair: HybridSigningKeyPair,
    val offlineRecoverySeedHex: String,
)

data class BusyBoxCeremonyResult(
    val label: String,
    val nodeIdB58: String,
    val distributedId: String,
    val icFingerprintHex: String,
    val powNonce: Long,
    val powDifficultyBits: Int,
    val powDigestHex: String,
    val blindedOwnerHandleHex: String,
    val containerPublicKeyPem: String,
    val containerPqcPublicKeyHex: String,
    val csrChallengeHex: String,
    val csrSignature: HybridSignatureEnvelope,
    val pchGlobalHex: String,
    val pchNameHex: String,
    val dualBindHex: String,
)

class BusyBoxCeremonyBundle(
    val ceremony: BusyBoxCeremonyResult,
    val containerKeyPair: HybridSigningKeyPair,
    val ownerBlindingFactorHex: String,
)

data class PrivateOwnerDelegation(
    val version: Int,
    val distributedId: String,
    val icFingerprintHex: String,
    val blindedOwnerHandleHex: String,
    val bhcId: String,
    val delegatedAt: Long,
    val delegationCommitmentHex: String,
    val ownerSignature: HybridSignatureEnvelope,
)

data class CheckResult(val valid: Boolean, val reason: String)

object DnisIdentity {
    private const val DAY_MS = 86_400_000L

    fun createBrowserHandshakeCert(swarm: SwarmConfig = DnisPch.PUBLIC_SWARM, ttlDays: Int = 365, nowMs: Long = System.currentTimeMillis()): BrowserHandshakeBundle {
        val suiteId = DnisHybrid.DEFAULT_SUITE
        val keyPair = DnisHybrid.generate(suiteId)
        val offlineRecoverySeed = DnisCrypto.randomBytes(48)
        val offlineRecoveryCommitment = DnisCrypto.domainHash(
            "ElysiumX2/BHC/OfflineRecovery/SLH-DSA-128s", offlineRecoverySeed, keyPair.pqcPublicKeyHex,
        )
        val pchGlobal = DnisPch.computePchGlobal(swarm, "dnis-rollup")
        val networkMetric = DnisCrypto.domainHash("ElysiumX2/BHC/NetworkMetric/v1", pchGlobal, swarm.networkName, keyPair.pqcPublicKeyHex)
        val issuedAt = nowMs
        val expiresAt = issuedAt + ttlDays * DAY_MS
        val bhcId = DnisCrypto.base58Encode(
            DnisCrypto.domainHash("ElysiumX2/BHC/ID", keyPair.classicalPublicKeyPem, keyPair.pqcPublicKeyHex).copyOf(16),
        )
        val unsigned = BrowserHandshakeCertificate(
            1, bhcId, issuedAt, expiresAt, swarm.networkName, DnisCrypto.hex(pchGlobal), DnisCrypto.hex(networkMetric),
            suiteId, keyPair.classicalPublicKeyPem, keyPair.pqcPublicKeyHex, DnisCrypto.hex(offlineRecoveryCommitment),
            HybridSignatureEnvelope(suiteId, "", "", ""),
        )
        val sig = DnisHybrid.sign(unsigned.unsignedPayloadJson(), keyPair)
        return BrowserHandshakeBundle(unsigned.copy(selfSignature = sig), keyPair, DnisCrypto.hex(offlineRecoverySeed))
    }

    fun verifyBrowserHandshakeCert(cert: BrowserHandshakeCertificate, swarm: SwarmConfig = DnisPch.PUBLIC_SWARM, nowMs: Long = System.currentTimeMillis()): CheckResult {
        if (cert.version != 1) return CheckResult(false, "Unsupported BHC version")
        if (nowMs < cert.issuedAt - 60_000 || nowMs > cert.expiresAt) return CheckResult(false, "BHC expired or not yet valid")
        val expectedPchGlobal = DnisPch.computePchGlobal(swarm, "dnis-rollup")
        val certPch = DnisCrypto.unhexOrNull(cert.pchGlobalHex) ?: return CheckResult(false, "BHC PCH_GLOBAL binding mismatch")
        if (!DnisCrypto.constantTimeEqual(certPch, expectedPchGlobal)) return CheckResult(false, "BHC PCH_GLOBAL binding mismatch")
        val expectedMetric = DnisCrypto.domainHash("ElysiumX2/BHC/NetworkMetric/v1", expectedPchGlobal, swarm.networkName, cert.pqcPublicKeyHex)
        val metric = DnisCrypto.unhexOrNull(cert.networkMetricHex) ?: return CheckResult(false, "BHC distributed network metric mismatch")
        if (!DnisCrypto.constantTimeEqual(metric, expectedMetric)) return CheckResult(false, "BHC distributed network metric mismatch")
        val ok = DnisHybrid.verify(cert.unsignedPayloadJson(), cert.selfSignature, cert.classicalPublicKeyPem, cert.pqcPublicKeyHex)
        return if (ok) CheckResult(true, "BHC verified") else CheckResult(false, "BHC hybrid signature invalid")
    }

    fun countLeadingZeroBits(buf: ByteArray): Int {
        var bits = 0
        for (b in buf) {
            val v = b.toInt() and 0xff
            if (v == 0) bits += 8 else { bits += Integer.numberOfLeadingZeros(v) - 24; break }
        }
        return bits
    }

    fun derive14CharBase58NodeId(icFingerprint: ByteArray): String {
        val derived = DnisCrypto.hkdfSha3_256(icFingerprint, "ElysiumX2/DNIS/NodeIdB58/v1", "14-char", 16)
        val encoded = DnisCrypto.base58Encode(derived)
        return if (encoded.length >= 14) encoded.substring(0, 14) else encoded.padStart(14, '1')
    }

    private fun nonceBuf(nonce: Long): ByteArray = ByteArray(8) { i -> (nonce ushr (8 * (7 - i))).toByte() }

    /**
     * BusyBox PoW & container identity ceremony: 512-bit IC_container, 14-char Base58 node ID,
     * blinded owner handle. Self-unique by cryptography: no central or persistent registry exists.
     */
    fun runBusyBoxPowCeremony(
        label: String,
        bhc: BrowserHandshakeCertificate,
        swarm: SwarmConfig = DnisPch.PUBLIC_SWARM,
        powDifficultyBits: Int = 16,
        kdfCost: Int = 1024,
    ): BusyBoxCeremonyBundle {
        val cleanLabel = label.trim().lowercase()
        require(DnisPch.isValidLabel(cleanLabel)) { "Invalid container label '$label'" }
        val containerKeyPair = DnisHybrid.generate(bhc.suiteId)
        val pchGlobal = DnisPch.computePchGlobal(swarm, "dnis-web")
        val kdfMaterial = DnisCrypto.memoryHardKdf(
            DnisCrypto.concat(DnisCrypto.utf8(containerKeyPair.classicalPublicKeyPem), DnisCrypto.unhex(containerKeyPair.pqcPublicKeyHex)),
            pchGlobal, 32, kdfCost,
        )
        var powNonce = 0L
        var powDigest: ByteArray
        while (true) {
            powDigest = DnisCrypto.sha3_256(
                DnisCrypto.concat(DnisCrypto.utf8("ElysiumX2/BusyBox/PoW/v1"), kdfMaterial, DnisCrypto.utf8(cleanLabel), nonceBuf(powNonce)),
            )
            if (countLeadingZeroBits(powDigest) >= powDifficultyBits) break
            powNonce++
        }
        val icFingerprint = DnisCrypto.sha512Squared(
            DnisCrypto.concat(
                DnisCrypto.utf8("ElysiumX2/DNIS/IC_container/v1"), pchGlobal, kdfMaterial, powDigest,
                DnisCrypto.unhex(containerKeyPair.pqcPublicKeyHex),
            ),
        )
        val nodeIdB58 = derive14CharBase58NodeId(icFingerprint)
        val distributedId = DnisPch.normalizeDistributedId(cleanLabel + "." + nodeIdB58)
        val dual = DnisPch.computeDualMatchBundle(swarm, "dnis-web", distributedId, icFingerprint, containerKeyPair.suiteId)
        val blinding = DnisCrypto.randomBytes(32)
        val blindedOwnerHandle = DnisCrypto.domainHash(
            "ElysiumX2/DNIS/BlindedOwner/v1", bhc.bhcId, bhc.pqcPublicKeyHex, blinding, icFingerprint,
        )
        val csrChallenge = DnisCrypto.domainHash(
            "ElysiumX2/BusyBox/CSRChallenge/v1", distributedId, icFingerprint, dual.dualBind, blindedOwnerHandle,
        )
        val csrSignature = DnisHybrid.sign(csrChallenge, containerKeyPair)
        return BusyBoxCeremonyBundle(
            BusyBoxCeremonyResult(
                cleanLabel, nodeIdB58, distributedId, DnisCrypto.hex(icFingerprint), powNonce, powDifficultyBits,
                DnisCrypto.hex(powDigest), DnisCrypto.hex(blindedOwnerHandle), containerKeyPair.classicalPublicKeyPem,
                containerKeyPair.pqcPublicKeyHex, DnisCrypto.hex(csrChallenge), csrSignature,
                DnisCrypto.hex(dual.pchGlobal), DnisCrypto.hex(dual.pchName), DnisCrypto.hex(dual.dualBind),
            ),
            containerKeyPair,
            DnisCrypto.hex(blinding),
        )
    }

    fun verifyBusyBoxPowCeremony(c: BusyBoxCeremonyResult, swarm: SwarmConfig = DnisPch.PUBLIC_SWARM, kdfCost: Int = 1024): CheckResult {
        return try {
            val pchGlobal = DnisPch.computePchGlobal(swarm, "dnis-web")
            val kdfMaterial = DnisCrypto.memoryHardKdf(
                DnisCrypto.concat(DnisCrypto.utf8(c.containerPublicKeyPem), DnisCrypto.unhex(c.containerPqcPublicKeyHex)),
                pchGlobal, 32, kdfCost,
            )
            val recomputed = DnisCrypto.sha3_256(
                DnisCrypto.concat(DnisCrypto.utf8("ElysiumX2/BusyBox/PoW/v1"), kdfMaterial, DnisCrypto.utf8(c.label), nonceBuf(c.powNonce)),
            )
            if (!DnisCrypto.constantTimeEqual(recomputed, DnisCrypto.unhex(c.powDigestHex))) return CheckResult(false, "PoW digest does not match recomputed witness")
            if (countLeadingZeroBits(recomputed) < c.powDifficultyBits) return CheckResult(false, "PoW difficulty threshold not satisfied")
            val ic = DnisCrypto.sha512Squared(
                DnisCrypto.concat(DnisCrypto.utf8("ElysiumX2/DNIS/IC_container/v1"), pchGlobal, kdfMaterial, recomputed, DnisCrypto.unhex(c.containerPqcPublicKeyHex)),
            )
            if (!DnisCrypto.constantTimeEqual(ic, DnisCrypto.unhex(c.icFingerprintHex))) return CheckResult(false, "IC_container mismatch")
            if (derive14CharBase58NodeId(ic) != c.nodeIdB58 || c.distributedId != c.label + "." + c.nodeIdB58) return CheckResult(false, "Node ID mismatch")
            if (!DnisHybrid.verify(DnisCrypto.unhex(c.csrChallengeHex), c.csrSignature, c.containerPublicKeyPem, c.containerPqcPublicKeyHex)) return CheckResult(false, "CSR hybrid signature invalid")
            CheckResult(true, "BusyBox PoW ceremony verified")
        } catch (e: Exception) {
            CheckResult(false, "Ceremony verification error: " + (e.message ?: "malformed"))
        }
    }

    fun createOwnerDelegation(bhcBundle: BrowserHandshakeBundle, ceremony: BusyBoxCeremonyResult, ownerBlindingFactorHex: String, nowMs: Long = System.currentTimeMillis()): PrivateOwnerDelegation {
        val expectedHandle = DnisCrypto.domainHash(
            "ElysiumX2/DNIS/BlindedOwner/v1",
            bhcBundle.certificate.bhcId,
            bhcBundle.certificate.pqcPublicKeyHex,
            DnisCrypto.unhex(ownerBlindingFactorHex),
            DnisCrypto.unhex(ceremony.icFingerprintHex),
        )
        require(DnisCrypto.constantTimeEqual(expectedHandle, DnisCrypto.unhex(ceremony.blindedOwnerHandleHex))) {
            "Blinded owner handle does not match BHC and blinding factor"
        }
        val commitment = DnisCrypto.domainHash(
            "ElysiumX2/DNIS/OwnerDelegation/v1",
            ceremony.distributedId,
            DnisCrypto.unhex(ceremony.icFingerprintHex),
            expectedHandle,
            bhcBundle.certificate.bhcId,
            nowMs.toString(),
        )
        val sig = DnisHybrid.sign(commitment, bhcBundle.privateKeyPair)
        return PrivateOwnerDelegation(1, ceremony.distributedId, ceremony.icFingerprintHex, DnisCrypto.hex(expectedHandle), bhcBundle.certificate.bhcId, nowMs, DnisCrypto.hex(commitment), sig)
    }

    fun verifyOwnerDelegation(d: PrivateOwnerDelegation, bhc: BrowserHandshakeCertificate): Boolean {
        if (d.bhcId != bhc.bhcId) return false
        val expected = DnisCrypto.domainHash(
            "ElysiumX2/DNIS/OwnerDelegation/v1", d.distributedId, DnisCrypto.unhex(d.icFingerprintHex),
            DnisCrypto.unhex(d.blindedOwnerHandleHex), d.bhcId, d.delegatedAt.toString(),
        )
        if (!DnisCrypto.constantTimeEqual(expected, DnisCrypto.unhexOrNull(d.delegationCommitmentHex) ?: return false)) return false
        return DnisHybrid.verify(expected, d.ownerSignature, bhc.classicalPublicKeyPem, bhc.pqcPublicKeyHex)
    }
}
