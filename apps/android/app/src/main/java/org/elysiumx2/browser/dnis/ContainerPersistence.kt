package org.elysiumx2.browser.dnis

import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.concurrent.ConcurrentHashMap

/**
 * Persistent Container Registry, Auto-Restart, Signed Tombstone & Clean Reinstall (PLAN-v2 §1b).
 *
 * - Stores assigned containers in app-private persistent storage (never cache/temp), so containers
 *   survive browser exit, crash, update, and cache clears.
 * - Auto-restarts every active (non-tombstoned) container when the browser reopens, recording
 *   honest per-container status (one failing container never blocks another).
 * - Permanent deletion requires explicit confirmation + root-cert hybrid challenge, stops only
 *   that container, removes its keys/data/role chain, and writes a signed tombstone so it is
 *   never auto-restarted.
 * - Reinstalling after a verified tombstone removes any leftover files before formatting fresh.
 */
object ContainerPersistence {
    const val TOMBSTONE_SCHEMA = "elysiumx2-dnis-container-tombstone/1"
    const val REGISTRY_SCHEMA = "elysiumx2-dnis-container-registry/1"

    data class PersistedContainer(
        val label: String,
        val nodeAddress: String,
        val role: String,
        val mode: String,
        val visibility: String,
        val roleRecordDigestHex: String,
        val containerDir: String,
        val savedAt: Long,
    ) {
        fun toJson(): JSONObject = JSONObject()
            .put("label", label)
            .put("nodeAddress", nodeAddress)
            .put("role", role)
            .put("mode", mode)
            .put("visibility", visibility)
            .put("roleRecordDigestHex", roleRecordDigestHex)
            .put("containerDir", containerDir)
            .put("savedAt", savedAt)

        companion object {
            fun fromJson(j: JSONObject): PersistedContainer? = try {
                PersistedContainer(
                    label = j.getString("label"),
                    nodeAddress = j.getString("nodeAddress"),
                    role = j.getString("role"),
                    mode = j.getString("mode"),
                    visibility = j.getString("visibility"),
                    roleRecordDigestHex = j.optString("roleRecordDigestHex", ""),
                    containerDir = j.getString("containerDir"),
                    savedAt = j.optLong("savedAt", 0L),
                )
            } catch (_: Exception) {
                null
            }
        }
    }

    data class ContainerRuntimeStatus(
        val label: String,
        val nodeAddress: String,
        val running: Boolean,
        val statusMessage: String,
    )

    val runtimeStatusByLabel = ConcurrentHashMap<String, ContainerRuntimeStatus>()
    data class DeleteChallenge(val challengeId: String, val nonceHex: String, val nodeAddress: String, val roleRecordDigestHex: String, val expiresAt: Long)
    private val pendingDeleteChallenges = ConcurrentHashMap<String, DeleteChallenge>()

    fun createDeleteChallenge(nodeAddress: String, roleRecordDigestHex: String): JSONObject {
        val chId = DnisCrypto.hex(DnisCrypto.randomBytes(16))
        val nonceHex = DnisCrypto.hex(DnisCrypto.randomBytes(32))
        val exp = System.currentTimeMillis() + 5 * 60_000L
        pendingDeleteChallenges[chId] = DeleteChallenge(chId, nonceHex, nodeAddress, roleRecordDigestHex, exp)
        return JSONObject()
            .put("ok", true)
            .put("challengeId", chId)
            .put("nonceHex", nonceHex)
            .put("nodeAddress", nodeAddress)
            .put("roleRecordDigestHex", roleRecordDigestHex)
            .put("expiresAt", exp)
    }

    fun containersDir(rootDir: File): File = File(rootDir, "containers").apply { mkdirs() }
    fun containerDirFor(rootDir: File, label: String): File = File(containersDir(rootDir), label.lowercase()).apply { mkdirs() }
    fun tombstonesDir(rootDir: File): File = File(rootDir, "tombstones").apply { mkdirs() }
    fun tombstoneFileFor(rootDir: File, label: String): File = File(tombstonesDir(rootDir), label.lowercase() + ".tombstone.json")
    private fun registryFile(rootDir: File): File = File(rootDir, "containers.json")

    @Synchronized
    fun listContainers(rootDir: File): List<PersistedContainer> {
        val f = registryFile(rootDir)
        if (!f.exists()) return emptyList()
        return runCatching {
            val root = JSONObject(f.readText(Charsets.UTF_8))
            val arr = root.optJSONArray("containers") ?: JSONArray()
            val out = ArrayList<PersistedContainer>()
            for (i in 0 until arr.length()) {
                arr.optJSONObject(i)?.let { PersistedContainer.fromJson(it) }?.let { out.add(it) }
            }
            out
        }.getOrDefault(emptyList())
    }

    @Synchronized
    private fun writeRegistry(rootDir: File, list: List<PersistedContainer>) {
        rootDir.mkdirs()
        val arr = JSONArray()
        for (c in list) arr.put(c.toJson())
        val obj = JSONObject()
            .put("schema", REGISTRY_SCHEMA)
            .put("updatedAt", System.currentTimeMillis())
            .put("containers", arr)
        val tmp = File(rootDir, "containers.json.tmp")
        val target = registryFile(rootDir)
        tmp.writeText(obj.toString(2), Charsets.UTF_8)
        tmp.renameTo(target)
    }

    @Synchronized
    fun saveContainer(rootDir: File, entry: PersistedContainer) {
        val current = listContainers(rootDir).filterNot { it.label.equals(entry.label, ignoreCase = true) }
        writeRegistry(rootDir, current + entry)
    }

    /** Signed tombstone transcript (CONTRACT-v2 Amendment 2, hybrid Ed25519 + ML-DSA-65). */
    fun tombstoneTranscript(t: JSONObject): ByteArray = DnisCrypto.domainHash(
        "ElysiumX2/DNIS/ContainerTombstone/v1",
        t.getString("schema"),
        t.getString("nodeAddress"),
        t.getString("role"),
        t.getString("mode"),
        t.getString("visibility"),
        t.getString("deletedRoleDigestHex").lowercase(),
        t.getInt("deletedSequence").toString(),
        t.getString("genesisAnchor").lowercase(),
        t.getLong("deletedAt").toString(),
        t.getString("challengeId"),
        t.getString("nonceHex").lowercase(),
        ContainerRole.normalizePem(t.getString("issuerClassicalPublicKeyPem")),
        t.getString("issuerPqcPublicKeyHex").lowercase(),
    )

    fun computeTombstoneDigestHex(t: JSONObject): String {
        val tsHex = DnisCrypto.hex(tombstoneTranscript(t))
        val sig = t.getJSONObject("signature")
        return DnisCrypto.hex(
            DnisCrypto.domainHash(
                "ElysiumX2/DNIS/ContainerTombstoneDigest/v1",
                tsHex,
                sig.getString("classicalSigBase64"),
                sig.getString("pqcSignatureHex"),
            ),
        )
    }

    fun issueTombstone(
        label: String,
        nodeAddress: String,
        role: String,
        mode: String,
        visibility: String,
        finalRoleDigestHex: String,
        issuerClassicalPublicKeyPem: String,
        issuerPqcPublicKeyHex: String,
        signHybrid: (ByteArray) -> JSONObject,
        deletedAt: Long = System.currentTimeMillis(),
        deletedSequence: Int = 1,
        challengeId: String = DnisCrypto.hex(DnisCrypto.randomBytes(16)),
        nonceHex: String = DnisCrypto.hex(DnisCrypto.randomBytes(32)),
    ): JSONObject {
        val t = JSONObject()
            .put("schema", TOMBSTONE_SCHEMA)
            .put("label", label.lowercase())
            .put("nodeAddress", nodeAddress)
            .put("role", role)
            .put("mode", mode)
            .put("visibility", visibility)
            .put("deletedRoleDigestHex", finalRoleDigestHex.lowercase())
            .put("deletedSequence", deletedSequence)
            .put("genesisAnchor", DnisGenesis.GENESIS_ANCHOR_HEX)
            .put("deletedAt", deletedAt)
            .put("challengeId", challengeId)
            .put("nonceHex", nonceHex.lowercase())
            .put("issuerClassicalPublicKeyPem", ContainerRole.normalizePem(issuerClassicalPublicKeyPem))
            .put("issuerPqcPublicKeyHex", issuerPqcPublicKeyHex.lowercase())
        val sig = signHybrid(tombstoneTranscript(t))
        t.put("signature", sig)
        t.put("tombstoneDigestHex", computeTombstoneDigestHex(t))
        return t
    }

    fun verifyTombstone(
        t: JSONObject?,
        expectedClassicalPubPem: String? = null,
        expectedPqcPubHex: String? = null,
    ): Boolean {
        if (t == null) return false
        return try {
            if (t.optString("schema") != TOMBSTONE_SCHEMA) return false
            val nodeAddress = t.optString("nodeAddress", "")
            if (DnisAddress.parse(nodeAddress) == null) return false
            val pubPem = ContainerRole.normalizePem(t.optString("issuerClassicalPublicKeyPem", ""))
            val pqcHex = t.optString("issuerPqcPublicKeyHex", "").lowercase()
            if (pubPem.isBlank() || pqcHex.isBlank()) return false
            // Cryptographically bind issuer keys to nodeAddress (prevents self-signed attacker tombstone forgery)
            if (!GarlicPeerTransport.verifySiteIdentityBinding(nodeAddress, pubPem, pqcHex)) return false
            // If pinned issuer keys exist (from role record or persisted node identity), require exact equality
            if (!expectedClassicalPubPem.isNullOrBlank() && pubPem != ContainerRole.normalizePem(expectedClassicalPubPem)) return false
            if (!expectedPqcPubHex.isNullOrBlank() && pqcHex != expectedPqcPubHex.lowercase()) return false
            val sig = t.optJSONObject("signature") ?: return false
            val ts = tombstoneTranscript(t)
            if (!InAppDnisDaemon.verifyExternalHybridMlDsa65(ts, sig, pubPem, pqcHex)) return false
            val digest = computeTombstoneDigestHex(t)
            t.optString("tombstoneDigestHex", "").lowercase() == digest
        } catch (_: Exception) {
            false
        }
    }

    private fun readPinnedIssuerKeysForContainer(cDir: File): Pair<String?, String?> {
        val roleFile = File(cDir, "container-role.json")
        if (roleFile.exists()) {
            val rj = runCatching { JSONObject(roleFile.readText(Charsets.UTF_8)) }.getOrNull()
            val ed = rj?.optString("issuerClassicalPublicKeyPem", "")?.takeIf { it.isNotBlank() }
            val ml = rj?.optString("issuerPqcPublicKeyHex", "")?.takeIf { it.isNotBlank() }
            if (ed != null && ml != null) return ed to ml
        }
        val idFile = File(cDir, "node-identity.json")
        if (idFile.exists()) {
            val ij = runCatching { NodeIdentityKeystore.loadIdentityJson(idFile) }.getOrNull()
            val ed = ij?.optString("ed25519PublicKeyPem", "")?.takeIf { it.isNotBlank() }
            val ml = ij?.optString("mlDsa65PublicKeyHex", "")?.takeIf { it.isNotBlank() }
            if (ed != null && ml != null) return ed to ml
        }
        return null to null
    }

    fun hasVerifiedTombstone(
        rootDir: File,
        label: String,
        expectedClassicalPubPem: String? = null,
        expectedPqcPubHex: String? = null,
    ): Boolean {
        val f = tombstoneFileFor(rootDir, label)
        if (!f.exists()) return false
        val j = runCatching { JSONObject(f.readText(Charsets.UTF_8)) }.getOrNull() ?: return false
        val cDir = File(containersDir(rootDir), label.lowercase())
        val (diskEd, diskMl) = if (expectedClassicalPubPem == null && expectedPqcPubHex == null && cDir.exists()) {
            readPinnedIssuerKeysForContainer(cDir)
        } else {
            expectedClassicalPubPem to expectedPqcPubHex
        }
        return verifyTombstone(j, diskEd, diskMl)
    }

    /**
     * Clean leftover files when reinstalling a previously deleted (tombstoned) container.
     * Pins tombstone issuer keys to any surviving role record / node identity on disk AND to nodeAddress.
     * Returns true if a verified tombstone was found and cleaned up; false if no valid tombstone existed.
     */
    @Synchronized
    fun cleanTombstonedLeftoversBeforeInstall(rootDir: File, label: String): Boolean {
        val tf = tombstoneFileFor(rootDir, label)
        if (!tf.exists()) return false
        val j = runCatching { JSONObject(tf.readText(Charsets.UTF_8)) }.getOrNull()
        val cDir = File(containersDir(rootDir), label.lowercase())
        val (pinnedEd, pinnedMl) = if (cDir.exists()) readPinnedIssuerKeysForContainer(cDir) else (null to null)
        if (!verifyTombstone(j, pinnedEd, pinnedMl)) return false
        if (cDir.exists()) cDir.deleteRecursively()
        tf.delete()
        return true
    }

    /**
     * Permanently delete a single container (other containers unaffected):
     * 1. Requires explicit confirmDelete == true.
     * 2. Verifies root-cert challenge signature with the container's hybrid keypair.
     * 3. Writes a signed tombstone so the container is never auto-restarted.
     * 4. Stops the daemon ONLY if it is currently serving this container.
     * 5. Removes the container's directory (keys, data, role chain) and registry entry.
     */
    @Synchronized
    fun deleteContainer(
        rootDir: File,
        label: String,
        confirmDelete: Boolean,
        issuerClassicalPublicKeyPem: String,
        issuerPqcPublicKeyHex: String,
        signHybrid: (ByteArray) -> JSONObject,
    ): Pair<Boolean, String> {
        if (!confirmDelete) return false to "Explicit confirmation required to permanently delete container"
        val cleanLabel = label.lowercase()
        val existing = listContainers(rootDir).firstOrNull { it.label.equals(cleanLabel, ignoreCase = true) }
            ?: return false to "Container '$cleanLabel' not found"

        // Root-cert delete challenge
        val nonceHex = DnisCrypto.hex(DnisCrypto.randomBytes(32))
        val challengeTs = DnisCrypto.domainHash("ElysiumX2/DNIS/ContainerDeleteChallenge/v1", existing.nodeAddress, existing.roleRecordDigestHex, nonceHex)
        val challengeSig = signHybrid(challengeTs)
        if (!InAppDnisDaemon.verifyExternalHybridMlDsa65(challengeTs, challengeSig, issuerClassicalPublicKeyPem, issuerPqcPublicKeyHex)) {
            return false to "Root-cert delete challenge verification failed"
        }

        // Write signed tombstone atomically
        val tombstone = issueTombstone(
            label = existing.label,
            nodeAddress = existing.nodeAddress,
            role = existing.role,
            mode = existing.mode,
            visibility = existing.visibility,
            finalRoleDigestHex = existing.roleRecordDigestHex,
            issuerClassicalPublicKeyPem = issuerClassicalPublicKeyPem,
            issuerPqcPublicKeyHex = issuerPqcPublicKeyHex,
            signHybrid = signHybrid,
        )
        val tf = tombstoneFileFor(rootDir, cleanLabel)
        val tfTmp = File(tombstonesDir(rootDir), cleanLabel + ".tombstone.json.tmp")
        tfTmp.writeText(tombstone.toString(2), Charsets.UTF_8)
        tfTmp.renameTo(tf)

        // Stop ONLY this container's daemon if it is currently active
        if (InAppDnisDaemon.isRunning() && DnisAddress.sameCanonical(InAppDnisDaemon.canonicalAddress, existing.nodeAddress)) {
            InAppDnisDaemon.stop()
        }

        // Remove container data, keys, and role chain
        val cDir = File(existing.containerDir)
        if (cDir.exists()) cDir.deleteRecursively()

        // Remove from persistent registry (other containers untouched)
        val remaining = listContainers(rootDir).filterNot { it.label.equals(cleanLabel, ignoreCase = true) }
        writeRegistry(rootDir, remaining)
        runtimeStatusByLabel.remove(cleanLabel)
        return true to "Permanently deleted container " + existing.role + "/" + existing.mode + " at " + existing.nodeAddress + " (signed tombstone recorded)."
    }

    @Synchronized
    fun deleteContainerWithChallenge(
        rootDir: File,
        label: String,
        challengeId: String,
        challengeSignature: JSONObject,
        issuerClassicalPublicKeyPem: String,
        issuerPqcPublicKeyHex: String,
        signHybrid: (ByteArray) -> JSONObject,
        deletedSequence: Int = 1,
    ): Triple<Boolean, String, String> {
        val ch = pendingDeleteChallenges.remove(challengeId)
            ?: return Triple(false, "Unknown or already-used delete challengeId", "")
        if (System.currentTimeMillis() > ch.expiresAt) {
            return Triple(false, "Delete challenge expired", "")
        }
        val ts = DnisCrypto.domainHash(
            "ElysiumX2/DNIS/ContainerDeleteChallenge/v1",
            ch.challengeId,
            ch.nodeAddress,
            ch.roleRecordDigestHex,
            ch.nonceHex,
            ch.expiresAt.toString(),
        )
        if (!InAppDnisDaemon.verifyExternalHybridMlDsa65(ts, challengeSignature, issuerClassicalPublicKeyPem, issuerPqcPublicKeyHex)) {
            return Triple(false, "Invalid delete challengeSignature", "")
        }
        val (ok, msg) = deleteContainer(rootDir, label, true, issuerClassicalPublicKeyPem, issuerPqcPublicKeyHex, signHybrid)
        val digest = runCatching { JSONObject(tombstoneFileFor(rootDir, label).readText(Charsets.UTF_8)).optString("tombstoneDigestHex", "") }.getOrDefault("")
        return Triple(ok, msg, digest)
    }

    /**
     * Auto-restart all active (non-tombstoned) assigned containers on browser reopen/reload.
     * Records honest per-container status; one failing container never affects others.
     */
    @Synchronized
    fun autoRestartAll(rootDir: File, gatewayPort: Int = DnisGateway.ROUTER_PORT, peerPort: Int = DnisGateway.PEER_PORT, ircPort: Int = DnisGateway.IRC_PORT): List<ContainerRuntimeStatus> {
        val containers = listContainers(rootDir)
        val results = ArrayList<ContainerRuntimeStatus>()
        var daemonStarted = false
        for (c in containers) {
            if (hasVerifiedTombstone(rootDir, c.label)) {
                val st = ContainerRuntimeStatus(c.label, c.nodeAddress, false, "Deleted (signed tombstone present; not restarted)")
                runtimeStatusByLabel[c.label.lowercase()] = st
                results.add(st)
                continue
            }
            val cDir = File(c.containerDir)
            if (!cDir.exists()) {
                val st = ContainerRuntimeStatus(c.label, c.nodeAddress, false, "Container directory missing on disk")
                runtimeStatusByLabel[c.label.lowercase()] = st
                results.add(st)
                continue
            }
            val started = if (!daemonStarted) {
                val ok = InAppDnisDaemon.start(cDir, gatewayPort = gatewayPort, peerPort = peerPort, ircPort = ircPort)
                if (ok) daemonStarted = true
                ok
            } else {
                // Verify secondary container's persisted role chain independently
                val rf = File(cDir, "container-role.json")
                val cf = File(cDir, "container-role-chain.json")
                val rj = runCatching { JSONObject(rf.readText(Charsets.UTF_8)) }.getOrNull()
                val cj = runCatching { JSONArray(cf.readText(Charsets.UTF_8)) }.getOrNull()
                runCatching {
                    val identity = NodeIdentityKeystore.loadIdentityJson(File(cDir, "node-identity.json"))
                    val ed = identity?.optString("ed25519PublicKeyPem", "").orEmpty()
                    val ml = identity?.optString("mlDsa65PublicKeyHex", "").orEmpty()
                    if (ed.isBlank() || ml.isBlank() || !GarlicPeerTransport.verifySiteIdentityBinding(c.nodeAddress, ed, ml)) {
                        false
                    } else {
                        val irc = ContainerRole.loadIrcRoot(cDir, c.nodeAddress)
                        ContainerRole.verifyChain(cj, rj, c.nodeAddress, ed, ml, irc?.publicPem ?: "", irc?.ircHostAddress ?: "").valid
                    }
                }.getOrDefault(false)
            }
            val st = ContainerRuntimeStatus(
                label = c.label,
                nodeAddress = c.nodeAddress,
                running = started,
                statusMessage = if (started) "Running (auto-restarted)" else "Failed to start container (per-container isolation)",
            )
            runtimeStatusByLabel[c.label.lowercase()] = st
            results.add(st)
        }
        return results
    }
}
