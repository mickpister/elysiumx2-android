package org.elysiumx2.browser.dnis

import java.time.Instant
import java.time.ZoneOffset

/**
 * Zero-IP-Leak Intermittent Reconnect & Daemon Resume Protocol.
 * DNIS has ZERO persistent network nodes. When the local daemon idles or loses connectivity the
 * hosted site goes offline fail-closed with zero clearnet IP fallback.
 *
 * OFFLINE -> VALIDATING_LOCAL -> REBUILDING_CLOVES -> ONLINE | SOLO_LOCAL
 */
enum class ReconnectState { OFFLINE, VALIDATING_LOCAL, REBUILDING_CLOVES, ONLINE, SOLO_LOCAL }

data class GarlicHopIdentity(val hopId: String, val sessionKeyCommitmentHex: String)

data class LocalhostSshBinding(
    val handle: String,
    val distributedId: String,
    val bindHost: String,
    val port: Int,
    val sshUser: String,
    val identityFilePath: String,
    val configFilePath: String,
    val sshCommand: String,
    val termuxProxyCommand: String,
    val passwordAuthDisabled: Boolean = true,
)

data class ContainerNameCard(
    val containerHandle: String,
    val distributedId: String,
    val icShortFingerprint: String,
    val localhostEndpoint: String,
    val sshCommand: String,
    val termuxCommand: String,
    val sshConfigSnippet: String,
    val tierMb: Int,
    val flavor: String,
)

/** Localhost-only (127.0.0.1:2222+) key-only SSH multiplexer. Never binds LAN interfaces. */
class LocalhostSshMultiplexer {
    companion object {
        const val SSH_BASE_PORT = 2222
        const val SSH_BIND_HOST = "127.0.0.1"
    }

    private var nextPort = SSH_BASE_PORT
    private val bindings = LinkedHashMap<String, LocalhostSshBinding>()

    @Synchronized
    fun allocateBinding(handle: String, distributedId: String, sshUser: String = "elysium", homeDir: String = "~"): LocalhostSshBinding {
        val cleanHandle = handle.trim().lowercase().replace(Regex("[^a-z0-9-]"), "-")
        val canonicalId = DnisPch.normalizeDistributedId(distributedId)
        bindings[cleanHandle]?.let { existing ->
            if (existing.distributedId == canonicalId) return existing
            // Same label registered again with a new distributed ID: keep the port, rebind the ID.
            val rebound = existing.copy(
                distributedId = canonicalId,
                termuxProxyCommand = "dnis-termux proxy --id " + canonicalId + " --port " + existing.port,
            )
            bindings[cleanHandle] = rebound
            return rebound
        }
        val port = nextPort++
        val configFilePath = homeDir + "/.ssh/config.d/elysium-" + cleanHandle + ".conf"
        val b = LocalhostSshBinding(
            cleanHandle, canonicalId, SSH_BIND_HOST, port, sshUser,
            homeDir + "/.ssh/elysium_" + cleanHandle + "_ed25519",
            configFilePath,
            "ssh -F " + configFilePath + " elysium-" + cleanHandle,
            "dnis-termux proxy --id " + canonicalId + " --port " + port,
        )
        bindings[cleanHandle] = b
        return b
    }

    fun renderSshConfig(b: LocalhostSshBinding): String = listOf(
        "# ElysiumX² DNIS Localhost-Only SSH Binding for " + b.distributedId,
        "Host elysium-" + b.handle,
        "  HostName " + b.bindHost,
        "  Port " + b.port,
        "  User " + b.sshUser,
        "  IdentityFile " + b.identityFilePath,
        "  IdentitiesOnly yes",
        "  PasswordAuthentication no",
        "  KbdInteractiveAuthentication no",
        "  StrictHostKeyChecking accept-new",
        "  ServerAliveInterval 20",
        "  ServerAliveCountMax 3",
        "  # Termux optional ProxyCommand: " + b.termuxProxyCommand,
        "",
    ).joinToString("\n")

    fun generateNameCard(b: LocalhostSshBinding, icFingerprintHex: String, tierMb: Int, flavor: String): ContainerNameCard = ContainerNameCard(
        "elysium-" + b.handle,
        b.distributedId,
        icFingerprintHex.take(16),
        b.bindHost + ":" + b.port,
        b.sshCommand,
        "ssh -o ProxyCommand=\"" + b.termuxProxyCommand + "\" " + b.sshUser + "@" + b.distributedId,
        renderSshConfig(b),
        tierMb,
        flavor,
    )
}

/** Synthetic virtual bridge (100.64.x.x / fd00:dnis::/48) with 512-bit IC pinning. */
class DnisVirtualBridge {
    private val byTarget = LinkedHashMap<String, Pair<String, String>>()
    private var counter = 2

    @Synchronized
    fun resolveAndPin(target: String, icPinHex: String): Pair<String, String> {
        val canonical = DnisPch.normalizeDistributedId(target)
        require((DnisCrypto.unhexOrNull(icPinHex)?.size ?: 0) == 64) { "Virtual bridge requires a 64-byte (512-bit) IC pin" }
        byTarget[canonical]?.let {
            if (!it.second.equals(icPinHex, ignoreCase = true)) throw IllegalStateException("IDENTITY_PIN_MISMATCH: target '" + canonical + "' already pinned to a different 512-bit IC")
            return it.first to canonical
        }
        val n = counter++
        val ip = "100.64." + ((n ushr 8) and 0xff) + "." + (n and 0xff)
        byTarget[canonical] = ip to icPinHex.lowercase()
        return ip to canonical
    }
}

/** Local encrypted daemon state reloaded on resume (never leaves the device). */
class EncryptedLocalDaemonState(
    val distributedId: String,
    val handle: String,
    val icFingerprintHex: String,
    val bhc: BrowserHandshakeCertificate,
    val ceremony: BusyBoxCeremonyResult,
    val containerKeyPair: HybridSigningKeyPair,
    val genesisAnchorHex: String,
    val merkleGenesisRootHex: String,
    val lastEpoch: Long,
    val swarm: SwarmConfig = DnisPch.PUBLIC_SWARM,
    val hopProfile: String = "2+2",
)

data class LeaseEntry(val leaseId: String, val gatewayHopId: String, val tunnelId: String, val expiresAt: Long)

/** Daily-rotating encrypted LeaseSet (6 leases, 10-minute TTL), identical to the reference garlic transport. */
data class EncryptedLeaseSet(
    val distributedId: String,
    val dayBucket: String,
    val issuedAt: Long,
    val expiresAt: Long,
    val leaseCount: Int,
    val nonceHex: String,
    val authTagHex: String,
    val encryptedLeases: ByteArray,
)

data class GossipLeaseAnnouncement(
    val epoch: Long,
    val distributedId: String,
    val icFingerprintHex: String,
    val genesisAnchorHex: String,
    val leaseSet: EncryptedLeaseSet,
    val announcedAt: Long,
    val signature: HybridSignatureEnvelope,
)

object DnisLeaseSet {
    const val LEASE_COUNT = 6
    const val LEASE_TTL_MS = 10 * 60 * 1000L

    /** JSON.stringify(leases) with the reference field insertion order. */
    fun leasesJson(leases: List<LeaseEntry>): String {
        val q = "\""
        return leases.joinToString(",", "[", "]") { l ->
            "{" + q + "leaseId" + q + ":" + DnisCrypto.jsonString(l.leaseId) +
                "," + q + "gatewayHopId" + q + ":" + DnisCrypto.jsonString(l.gatewayHopId) +
                "," + q + "tunnelId" + q + ":" + DnisCrypto.jsonString(l.tunnelId) +
                "," + q + "expiresAt" + q + ":" + l.expiresAt + "}"
        }
    }

    private fun chacha(encrypt: Boolean, key: ByteArray, nonce: ByteArray, aad: ByteArray, input: ByteArray): ByteArray {
        val c = org.bouncycastle.crypto.modes.ChaCha20Poly1305()
        c.init(encrypt, org.bouncycastle.crypto.params.AEADParameters(org.bouncycastle.crypto.params.KeyParameter(key), 128, nonce, aad))
        val out = ByteArray(c.getOutputSize(input.size))
        var n = c.processBytes(input, 0, input.size, out, 0)
        n += c.doFinal(out, n)
        return out.copyOf(n)
    }

    fun buildEncryptedLeaseSet(distributedId: String, icFingerprintHex: String, gatewayHopIds: List<String>, nowMs: Long = System.currentTimeMillis()): Pair<EncryptedLeaseSet, List<LeaseEntry>> {
        val dayBucket = Instant.ofEpochMilli(nowMs).atZone(ZoneOffset.UTC).toLocalDate().toString()
        val leases = (0 until LEASE_COUNT).map { i ->
            LeaseEntry(
                DnisCrypto.hex(DnisCrypto.domainHash("ElysiumX2/Lease", distributedId, dayBucket, i.toString()).copyOf(8)),
                gatewayHopIds.getOrNull(i % gatewayHopIds.size) ?: ("hop-" + i),
                DnisCrypto.hex(DnisCrypto.randomBytes(8)),
                nowMs + LEASE_TTL_MS,
            )
        }
        val key = DnisCrypto.hkdfSha3_256(DnisCrypto.unhex(icFingerprintHex), "ElysiumX2/LeaseSet/DailyKey/v1", distributedId + ":" + dayBucket, 32)
        val nonce = DnisCrypto.randomBytes(12)
        val sealed = chacha(true, key, nonce, DnisCrypto.utf8(distributedId + ":" + dayBucket), DnisCrypto.utf8(leasesJson(leases)))
        val ct = sealed.copyOf(sealed.size - 16)
        val tag = sealed.copyOfRange(sealed.size - 16, sealed.size)
        return EncryptedLeaseSet(distributedId, dayBucket, nowMs, nowMs + LEASE_TTL_MS, leases.size, DnisCrypto.hex(nonce), DnisCrypto.hex(tag), ct) to leases
    }

    /** Decrypt and authenticate a lease set (returns null on auth failure). */
    fun decryptLeaseSet(leaseSet: EncryptedLeaseSet, icFingerprintHex: String): String? = try {
        val key = DnisCrypto.hkdfSha3_256(DnisCrypto.unhex(icFingerprintHex), "ElysiumX2/LeaseSet/DailyKey/v1", leaseSet.distributedId + ":" + leaseSet.dayBucket, 32)
        String(chacha(false, key, DnisCrypto.unhex(leaseSet.nonceHex), DnisCrypto.utf8(leaseSet.distributedId + ":" + leaseSet.dayBucket), leaseSet.encryptedLeases + DnisCrypto.unhex(leaseSet.authTagHex)), Charsets.UTF_8)
    } catch (_: Exception) { null }
}

data class ReconnectAuditRecord(
    val state: ReconnectState,
    val stateHistory: List<ReconnectState>,
    val socketsOpenedBeforeValidation: Int,
    val clearnetProbesAttempted: Int,
    val clearnetFallbackUsed: Boolean,
    val localValidationPassed: Boolean,
    val freshHopIds: List<String>,
    val epochBroadcast: GossipLeaseAnnouncement?,
    val syntheticIpv4: String?,
    val localhostSsh: LocalhostSshBinding?,
    val soloBootstrapOperational: Boolean,
    val backoffMs: Long,
    val reason: String,
)

class DnisReconnectManager(
    private val swarm: SwarmConfig = DnisPch.PUBLIC_SWARM,
    initialEpoch: Long = 1,
    val bridge: DnisVirtualBridge = DnisVirtualBridge(),
    val sshMux: LocalhostSshMultiplexer = LocalhostSshMultiplexer(),
) {
    private var state = ReconnectState.OFFLINE
    private var currentEpoch = initialEpoch
    private var reconnectAttempts = 0
    private var activeHops: List<GarlicHopIdentity> = emptyList()

    fun getState() = state
    fun getCurrentEpoch() = currentEpoch
    fun getActiveHopIds() = activeHops.map { it.hopId }

    companion object {
        /** Reference digest: domainHash(tag, epoch, distributedId, ic, genesisAnchorHex, leaseSet.dayBucket, leaseSet.nonceHex). */
        fun leaseAnnounceDigest(epoch: Long, distributedId: String, icFingerprintHex: String, genesisAnchorHex: String, leaseSet: EncryptedLeaseSet): ByteArray =
            DnisCrypto.domainHash(
                "ElysiumX2/Reconnect/LeaseAnnounce/v1", epoch.toString(), distributedId, icFingerprintHex,
                genesisAnchorHex, leaseSet.dayBucket, leaseSet.nonceHex,
            )

        /** Jittered exponential backoff (base 1s, max 60s, +/-25% jitter). Zero clearnet probes. */
        fun computeJitteredBackoffMs(attempt: Int, baseMs: Long = 1000, maxMs: Long = 60_000, jitterFraction: Double = Math.random()): Long {
            val safeAttempt = maxOf(0, attempt)
            val exp = minOf(maxMs.toDouble(), baseMs * Math.pow(2.0, safeAttempt.toDouble()))
            val clamped = maxOf(0.0, minOf(1.0, jitterFraction))
            val factor = 0.75 + clamped * 0.5
            return Math.round(minOf(maxMs.toDouble(), exp * factor))
        }

        fun createGarlicHopIdentity(hopId: String): GarlicHopIdentity {
            val key = DnisCrypto.randomBytes(32)
            return GarlicHopIdentity(hopId, DnisCrypto.hex(DnisCrypto.domainHash("ElysiumX2/ML-KEM-768/HopPK", hopId, DnisCrypto.hex(key))))
        }
    }

    /** Fail-closed idle/disconnect: drops active garlic hops immediately, zero clearnet fallback. */
    fun goOffline(): ReconnectState {
        activeHops = emptyList()
        state = ReconnectState.OFFLINE
        return state
    }

    private fun failClosed(history: MutableList<ReconnectState>, jitter: Double?, reason: String): ReconnectAuditRecord {
        state = ReconnectState.OFFLINE
        history.add(state)
        activeHops = emptyList()
        return ReconnectAuditRecord(
            state, history.toList(), 0, 0, false, false, emptyList(), null, null, null, false,
            computeJitteredBackoffMs(reconnectAttempts++, jitterFraction = jitter ?: Math.random()), reason,
        )
    }

    fun resumeFromLocalState(local: EncryptedLocalDaemonState, onlinePeerCount: Int, nowMs: Long = System.currentTimeMillis(), jitterFraction: Double? = null): ReconnectAuditRecord {
        val history = mutableListOf(state)
        state = ReconnectState.VALIDATING_LOCAL
        history.add(state)

        val bhcCheck = DnisIdentity.verifyBrowserHandshakeCert(local.bhc, local.swarm, nowMs)
        if (!bhcCheck.valid) return failClosed(history, jitterFraction, "FAIL_CLOSED_LOCAL_VALIDATION: Browser Handshake Certificate invalid (" + bhcCheck.reason + ")")

        val rollupPch = DnisPch.computePchGlobal(local.swarm, "dnis-rollup")
        val genesisCheck = DnisGenesis.verifyGenesisAnchor(rollupPch, local.genesisAnchorHex, local.merkleGenesisRootHex)
        if (!genesisCheck.valid) return failClosed(history, jitterFraction, "FAIL_CLOSED_LOCAL_VALIDATION: " + genesisCheck.reason)

        val icBuf = DnisCrypto.unhexOrNull(local.icFingerprintHex) ?: ByteArray(0)
        val dual = try {
            val frame = DnisPch.buildDualMatchFrame(
                local.swarm, "dnis-web", local.distributedId, icBuf, DnisCrypto.randomBytes(16), DnisCrypto.randomBytes(16),
                DnisCrypto.utf8("dnis-local-resume-check"),
            )
            DnisPch.verifyDualMatchFrame(frame, local.swarm, "dnis-web", local.distributedId, icBuf)
        } catch (e: Exception) {
            DnisPch.DualMatchResult(false, "INVALID_LOCAL_STATE", e.message ?: "invalid")
        }
        if (!dual.ok || local.ceremony.icFingerprintHex != local.icFingerprintHex) {
            return failClosed(history, jitterFraction, "FAIL_CLOSED_LOCAL_VALIDATION: Dual-match PCH or IC pin mismatch (" + dual.code + ")")
        }

        // Local validation passed: only now may transport be rebuilt.
        state = ReconnectState.REBUILDING_CLOVES
        history.add(state)
        val hopCount = if (local.hopProfile == "3+3") 6 else 4
        val epochSeed = DnisCrypto.hex(DnisCrypto.randomBytes(6))
        activeHops = (0 until hopCount).map { createGarlicHopIdentity("ephemeral-hop-" + epochSeed + "-" + it) }
        val freshHopIds = activeHops.map { it.hopId }

        val mapping = bridge.resolveAndPin(local.distributedId, local.icFingerprintHex)
        val ssh = sshMux.allocateBinding(local.handle, local.distributedId)

        if (onlinePeerCount <= 0) {
            state = ReconnectState.SOLO_LOCAL
            history.add(state)
            return ReconnectAuditRecord(
                state, history.toList(), 0, 0, false, true, freshHopIds, null, mapping.first, ssh, true,
                computeJitteredBackoffMs(reconnectAttempts++, jitterFraction = jitterFraction ?: Math.random()),
                "SOLO_LOCAL: 0 swarm peers online; silent jittered backoff active with zero clearnet probes while localhost BusyBox SSH & Solo Bootstrap remain operational",
            )
        }

        currentEpoch = maxOf(currentEpoch, local.lastEpoch) + 1
        reconnectAttempts = 0
        val leaseSet = DnisLeaseSet.buildEncryptedLeaseSet(local.distributedId, local.icFingerprintHex, freshHopIds, nowMs).first
        val canonicalGenesis = DnisGenesis.deriveSwarmGenesisAnchor(local.swarm)
        val digest = leaseAnnounceDigest(currentEpoch, local.distributedId, local.icFingerprintHex, canonicalGenesis.genesisAnchorHex, leaseSet)
        val sig = DnisHybrid.sign(digest, local.containerKeyPair)
        val announcement = GossipLeaseAnnouncement(currentEpoch, local.distributedId, local.icFingerprintHex, canonicalGenesis.genesisAnchorHex, leaseSet, nowMs, sig)
        state = ReconnectState.ONLINE
        history.add(state)
        return ReconnectAuditRecord(
            state, history.toList(), 0, 0, false, true, freshHopIds, announcement, mapping.first, ssh, true, 0,
            "ONLINE: Resumed at epoch " + currentEpoch + " over " + hopCount + " fresh ephemeral garlic hops with zero clearnet IP leakage",
        )
    }
}
