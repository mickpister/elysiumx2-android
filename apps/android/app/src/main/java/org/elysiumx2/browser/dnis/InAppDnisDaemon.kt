package org.elysiumx2.browser.dnis

import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyGenerationParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyPairGenerator
import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPublicKeyParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSASigner
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URL
import java.net.URLDecoder
import java.security.KeyFactory
import java.security.PrivateKey
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Base64
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Real native in-process Android DNIS + Peer Gossip + Isolated Volatile IRC Daemon.
 *
 * Binds strictly to 127.0.0.1:
 *  - gatewayPort (default 17777): DNIS router & browser gateway (/health, /api/..., /dnis/<id>/, /dnis-irc/<id>/)
 *  - peerPort    (default 17778): Peer gossip/garlic listener with real FIPS 204 ML-DSA-65 pqcSignatureHex
 *  - ircPort     (default 17780): Isolated volatile IRC container (10 MB per-file, 100 MB session cap, RAM-only, SSE streaming)
 */
object InAppDnisDaemon {
    const val VERSION = "1.0.0-android-native"
    /** Exact 22-byte ASN.1 SPKI DER prefix for OID 2.16.840.1.101.3.4.3.18 (ML-DSA-65), matching Node 24. */
    const val ML_DSA_65_SPKI_PREFIX_HEX = "308207b2300b0609608648016503040312038207a100"
    const val MAX_VOLATILE_FILE_BYTES = 10 * 1024 * 1024
    const val MAX_VOLATILE_SESSION_BYTES = 100 * 1024 * 1024

    private val running = AtomicBoolean(false)
    private val pool = Executors.newCachedThreadPool { r ->
        Thread(r, "elysium-dnis-daemon").apply { isDaemon = true }
    }
    private var scheduler: ScheduledExecutorService? = null

    @Volatile private var gatewaySocket: ServerSocket? = null
    @Volatile private var peerSocket: ServerSocket? = null
    @Volatile private var ircSocket: ServerSocket? = null

    @Volatile var boundGatewayPort: Int = DnisGateway.ROUTER_PORT
        private set
    @Volatile var boundPeerPort: Int = DnisGateway.PEER_PORT
        private set
    @Volatile var boundIrcPort: Int = DnisGateway.IRC_PORT
        private set

    @Volatile private var dataDir: File? = null

    @Volatile var canonicalAddress: String = ""
        private set
    @Volatile var ircHostAddress: String = ""
        private set
    @Volatile var ircNetworkId: String = ""
        private set
    @Volatile var registrationTokenFingerprint: String = ""
        private set
    @Volatile var edPubPem: String = ""
        private set
    @Volatile private var edPriv: PrivateKey? = null
    @Volatile private var edPubRaw32: ByteArray = ByteArray(32)
    @Volatile private var mlDsaPub: MLDSAPublicKeyParameters? = null
    @Volatile private var mlDsaPriv: MLDSAPrivateKeyParameters? = null
    @Volatile var mlDsaPubHex: String = ""
        private set

    // CONTRACT-v2 container role, gopher relay & local ZK-TLS state
    @Volatile var containerRole: String = "linux-kernel"
        private set
    @Volatile var containerMode: String = "web-server"
        private set
    @Volatile var visibility: String = "public"
        private set
    @Volatile var roleVerified: Boolean = false
        private set
    @Volatile var roleRecordDigestHex: String = ""
        private set
    @Volatile var gopherRelayEnabled: Boolean = true
    @Volatile var localZkTlsCert: HighLevelZkTlsCertificate? = null
        private set
    @Volatile var localRollup: EpochRollupEngine? = null
        private set
    @Volatile private var activeRoleRecord: JSONObject? = null
    @Volatile private var roleChain: JSONArray? = null

    @Volatile var zkLivenessEpoch: Long = 0L
        private set
    @Volatile var zkLivenessProofHash: String = ""
        private set
    @Volatile var lastZkLivenessProof: JSONObject? = null
        private set
    @Volatile var zkDiscoverable: Boolean = false
        private set
    private val discoverabilityIssuedAt = AtomicLong(0L)

    private data class ServiceEntry(val service: String, val endpoint: String, val protocol: String, val registeredAtMs: Long)
    private val services = ConcurrentHashMap<String, ServiceEntry>()
    private val ipReplacementTable = ConcurrentHashMap<String, String>()
    private val verifiedPeers = ConcurrentHashMap<String, JSONObject>()
    private val ircChallenges = ConcurrentHashMap<String, Long>()
    @Volatile private var ircAutoRecovery: Boolean = false
    @Volatile private var ircSavedSnapshot: String? = null

    private data class IrcMessage(val id: String, val channel: String, val sender: String, val body: String, val atMs: Long)
    private data class VolatileFile(val id: String, val name: String, val mime: String, val sha256: String, val bytes: ByteArray, val uploadedAtMs: Long)

    @Volatile private var ircSessionHash: String = ""
    @Volatile private var ircRegisteredWithRouter: Boolean = false
    private val ircChannels = CopyOnWriteArrayList<String>(listOf("#general"))
    private val ircMessages = CopyOnWriteArrayList<IrcMessage>()
    private val ircFiles = ConcurrentHashMap<String, VolatileFile>()
    private val ircSseClients = CopyOnWriteArrayList<OutputStream>()

    fun isRunning(): Boolean = running.get()

    @Synchronized
    fun start(
        storageDir: File,
        gatewayPort: Int = DnisGateway.ROUTER_PORT,
        peerPort: Int = DnisGateway.PEER_PORT,
        ircPort: Int = DnisGateway.IRC_PORT,
    ): Boolean {
        if (running.get()) return true
        dataDir = storageDir.apply { mkdirs() }
        try {
            initIdentity(storageDir)
        } catch (_: Exception) {
            stop()
            return false
        }
        DnisGopherAndPrivate.ensureSiteDir(storageDir, canonicalAddress)
        initContainerRole(storageDir)
        mintLocalZkTlsCert()
        loadDiscoverability(storageDir)
        renewZkLiveness()
        resetVolatileIrcSession()

        val loopback = InetAddress.getByName("127.0.0.1")
        try {
            val gw = ServerSocket(gatewayPort, 50, loopback)
            val peer = ServerSocket(peerPort, 30, loopback)
            val irc = ServerSocket(ircPort, 50, loopback)
            gatewaySocket = gw
            peerSocket = peer
            ircSocket = irc
            boundGatewayPort = gw.localPort
            boundPeerPort = peer.localPort
            boundIrcPort = irc.localPort
            running.set(true)

            ipReplacementTable[canonicalAddress] = syntheticIpFor(canonicalAddress)
            ipReplacementTable[ircHostAddress] = syntheticIpFor(ircHostAddress)
            services["gopher"] = ServiceEntry("gopher", "http://127.0.0.1:" + boundGatewayPort, "dnis-gopher", System.currentTimeMillis())
            ircRegisteredWithRouter = registerIrcServiceSigned("http://127.0.0.1:" + boundIrcPort)
            registrationTokenFingerprint = computeRegistrationTokenFingerprint()
            DnisRuntime.persistentRootDir?.let { root ->
                val lbl = canonicalAddress.substringBefore(".").ifBlank { "mobile" }
                ContainerPersistence.saveContainer(
                    root,
                    ContainerPersistence.PersistedContainer(
                        label = lbl,
                        nodeAddress = canonicalAddress,
                        role = containerRole,
                        mode = containerMode,
                        visibility = visibility,
                        roleRecordDigestHex = roleRecordDigestHex,
                        containerDir = storageDir.absolutePath,
                        savedAt = System.currentTimeMillis(),
                    ),
                )
            }

            pool.execute { acceptLoop(gw, ::handleGatewayConnection) }
            pool.execute { acceptLoop(peer, ::handlePeerConnection) }
            pool.execute { acceptLoop(irc, ::handleIrcConnection) }

            scheduler = Executors.newSingleThreadScheduledExecutor { r ->
                Thread(r, "elysium-dnis-liveness").apply { isDaemon = true }
            }.also { sc ->
                sc.scheduleAtFixedRate({ runCatching { renewZkLiveness() } }, 60, 60, TimeUnit.SECONDS)
            }
            return true
        } catch (_: Exception) {
            stop()
            return false
        }
    }

    @Synchronized
    fun stop() {
        reformatChallenges.clear()
        DnisGopherAndPrivate.clearPrivateState()
        running.set(false)
        scheduler?.shutdownNow()
        scheduler = null
        runCatching { gatewaySocket?.close() }
        runCatching { peerSocket?.close() }
        runCatching { ircSocket?.close() }
        gatewaySocket = null
        peerSocket = null
        ircSocket = null
        ircRegisteredWithRouter = false
        services.clear()
        DnisGopherAndPrivate.clearPrivateState()
        resetVolatileIrcSession()
        GarlicPeerTransport.clearPeers()
    }

    private fun extractRawEd25519Pub32(spkiEncoded: ByteArray): ByteArray =
        if (spkiEncoded.size >= 32) spkiEncoded.copyOfRange(spkiEncoded.size - 32, spkiEncoded.size) else ByteArray(32)

    /** Unified IRC host-ID derivation (CONTRACT-v2 §3.1, matches elysiumx2-dnis-irc identity.rs:59-68). */
    fun deriveUnifiedIrcNodeId(rawEdPub32: ByteArray, label: String): String {
        val cleanLabel = IrcWizard.sanitizeLabel(label)
        val digest = DnisCrypto.sha3_256(
            DnisCrypto.concat(DnisCrypto.utf8("elysium-irc-address-v1:"), rawEdPub32, DnisCrypto.utf8(":"), DnisCrypto.utf8(cleanLabel)),
        )
        val encoded = DnisCrypto.base58Encode(digest)
        return if (encoded.length >= 14) encoded.substring(0, 14) else encoded.padStart(14, '1')
    }

    private fun initIdentity(storageDir: File) {
        val idStore = File(storageDir, "node-identity.json")
        var loaded = false
        if (idStore.exists()) {
            runCatching {
                val j = NodeIdentityKeystore.loadIdentityJson(idStore) ?: throw IllegalStateException("Keystore identity unavailable")
                val savedEdPubPem = j.getString("ed25519PublicKeyPem")
                val savedEdPrivPkcs8 = Base64.getDecoder().decode(j.getString("ed25519PrivateKeyPkcs8Base64"))
                val savedMlPubHex = j.getString("mlDsa65PublicKeyHex").lowercase()
                val savedMlPrivHex = j.getString("mlDsa65PrivateKeyHex").lowercase()
                val edPub = DnisCrypto.ed25519PublicFromPem(savedEdPubPem)
                val edPrv = DnisCrypto.ed25519PrivateFromPem(DnisCrypto.pem("PRIVATE KEY", savedEdPrivPkcs8))
                val savedMlSeedHex = j.optString("mlDsa65SeedHex", "").lowercase()
                val rawMlPub = DnisCrypto.unhex(savedMlPubHex.removePrefix(ML_DSA_65_SPKI_PREFIX_HEX))
                val rawMlSeedOrPriv = if (savedMlSeedHex.length == 64) DnisCrypto.unhex(savedMlSeedHex) else DnisCrypto.unhex(savedMlPrivHex)
                if (rawMlPub.size == 1952 && rawMlSeedOrPriv.isNotEmpty()) {
                    val restoredPriv = MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_65, rawMlSeedOrPriv)
                    val restoredPub = restoredPriv.publicKeyParameters
                    if (restoredPub.encoded.contentEquals(rawMlPub)) {
                        edPubPem = savedEdPubPem
                        edPriv = edPrv
                        edPubRaw32 = extractRawEd25519Pub32(edPub.encoded)
                        mlDsaPub = restoredPub
                        mlDsaPriv = restoredPriv
                        mlDsaPubHex = ML_DSA_65_SPKI_PREFIX_HEX + DnisCrypto.hex(restoredPub.encoded)
                        loaded = true
                    }
                }
            }
        }
        if (!loaded) {
            check(!idStore.exists()) { "Persisted node identity could not be loaded; refusing to overwrite it" }
            val (edPub, edPrv) = DnisCrypto.generateEd25519()
            edPubPem = DnisCrypto.pem("PUBLIC KEY", edPub.encoded)
            edPriv = edPrv
            edPubRaw32 = extractRawEd25519Pub32(edPub.encoded)

            val gen = MLDSAKeyPairGenerator()
            gen.init(MLDSAKeyGenerationParameters(DnisCrypto.random, MLDSAParameters.ml_dsa_65))
            val kp = gen.generateKeyPair()
            mlDsaPub = kp.public as MLDSAPublicKeyParameters
            mlDsaPriv = kp.private as MLDSAPrivateKeyParameters
            mlDsaPubHex = ML_DSA_65_SPKI_PREFIX_HEX + DnisCrypto.hex(mlDsaPub!!.encoded)

            val identityPayload = JSONObject()
                .put("schema", "elysiumx2-node-identity/1")
                .put("ed25519PublicKeyPem", edPubPem)
                .put("ed25519PrivateKeyPkcs8Base64", Base64.getEncoder().encodeToString(edPrv.encoded))
                .put("mlDsa65PublicKeyHex", mlDsaPubHex)
                .put("mlDsa65SeedHex", mlDsaPriv!!.seed?.let { DnisCrypto.hex(it) } ?: "")
                .put("mlDsa65PrivateKeyHex", DnisCrypto.hex(mlDsaPriv!!.encoded))
            NodeIdentityKeystore.saveIdentityJson(idStore, identityPayload)
        }

        val nodeId = GarlicPeerTransport.deriveSiteNodeId(edPubPem, mlDsaPubHex)
        val label = DnisRuntime.onboarding?.distributedId?.substringBefore(".")?.takeIf { it.isNotBlank() }?.lowercase() ?: "mobile"
        val ircLabel = IrcWizard.sanitizeLabel(DnisRuntime.ircLabel)
        val ircId = deriveUnifiedIrcNodeId(edPubRaw32, ircLabel)
        canonicalAddress = label + "." + nodeId
        ircHostAddress = ircLabel + "." + ircId
        ircNetworkId = ircHostAddress
        registrationTokenFingerprint = computeRegistrationTokenFingerprint()
        GarlicPeerTransport.initLocalHop(nodeId)
        val idFile = File(storageDir, "node-address.json")
        runCatching {
            idFile.writeText(
                JSONObject()
                    .put("canonicalAddress", canonicalAddress)
                    .put("ircHostAddress", ircHostAddress)
                    .toString(),
                Charsets.UTF_8,
            )
        }
    }

    private fun verifyLocalRoleChain(chain: JSONArray?, active: JSONObject?, dir: File? = dataDir): ContainerRole.ValidationResult {
        val irc = dir?.let { ContainerRole.loadIrcRoot(it, canonicalAddress) }
        return ContainerRole.verifyChain(
            chain, active, canonicalAddress, edPubPem, mlDsaPubHex,
            irc?.publicPem ?: "",
            irc?.ircHostAddress ?: "",
        )
    }

    private fun initContainerRole(storageDir: File) {
        val roleFile = File(storageDir, "container-role.json")
        val chainFile = File(storageDir, "container-role-chain.json")
        if (roleFile.exists() != chainFile.exists()) {
            activeRoleRecord = null
            roleChain = null
            roleVerified = false
            roleRecordDigestHex = ""
            return
        }
        if (roleFile.exists() && chainFile.exists()) {
            val parsedRole = runCatching { JSONObject(roleFile.readText(Charsets.UTF_8)) }.getOrNull()
            val parsedChain = runCatching { JSONArray(chainFile.readText(Charsets.UTF_8)) }.getOrNull()
            activeRoleRecord = parsedRole
            roleChain = parsedChain
            val res = verifyLocalRoleChain(parsedChain, parsedRole, storageDir)
            roleVerified = res.valid
            roleRecordDigestHex = if (res.valid) res.recordDigestHex else ""
            if (res.valid) {
                containerRole = res.role
                containerMode = res.mode
                visibility = res.visibility
            }
            return
        }
        // No role assigned yet: issue sequence=1 signed role record using runtime wizard selection
        val reqRole = DnisRuntime.selectedContainerRole
        val reqMode = DnisRuntime.selectedContainerMode
        val reqVis = if (reqMode == "private-desktop") "private" else DnisRuntime.selectedVisibility
        val role = if (ContainerRole.isAllowedCombination(reqRole, reqMode, reqVis)) reqRole else "linux-kernel"
        val mode = if (ContainerRole.isAllowedCombination(reqRole, reqMode, reqVis)) reqMode else "web-server"
        val vis = if (ContainerRole.isAllowedCombination(reqRole, reqMode, reqVis)) reqVis else "public"
        val cerDigest = DnisCrypto.hex(DnisCrypto.domainHash("ElysiumX2/DNIS/CeremonyDigest/v1", canonicalAddress, edPubPem, mlDsaPubHex))
        val ircRoot: ContainerRole.IrcRootKey?
        try {
            ircRoot = if (role == "irc-forum") {
                ContainerRole.getOrCreateIrcRoot(storageDir, canonicalAddress, ircHostAddress, edPubPem, allowCreate = true)
            } else null
        } catch (_: Exception) {
            activeRoleRecord = null
            roleChain = null
            roleVerified = false
            roleRecordDigestHex = ""
            return
        }
        val rec = ContainerRole.issueRecord(
            role = role,
            mode = mode,
            visibility = vis,
            nodeAddress = canonicalAddress,
            ceremonyDigest = cerDigest,
            issuerClassicalPublicKeyPem = edPubPem,
            issuerPqcPublicKeyHex = mlDsaPubHex,
            signHybrid = { msg -> signHybridMlDsa65(msg) },
            sequence = 1,
            previousDigest = ContainerRole.ZERO_DIGEST,
            ircHostAddress = ircRoot?.ircHostAddress,
            ircRootEd25519Priv = ircRoot?.privateKey,
            ircRootClassicalPublicKeyPem = ircRoot?.publicPem,
            ircRootEd25519PublicKeyHex = ircRoot?.publicHex,
        )
        val chain = ContainerRole.saveRoleAndChain(storageDir, rec, null)
        activeRoleRecord = rec
        roleChain = chain
        val v = verifyLocalRoleChain(chain, rec, storageDir)
        roleVerified = v.valid
        roleRecordDigestHex = if (v.valid) v.recordDigestHex else ""
        containerRole = role
        containerMode = mode
        visibility = vis
    }

    fun verifyCurrentRoleChain(): ContainerRole.ValidationResult =
        verifyLocalRoleChain(roleChain, activeRoleRecord)

    fun alreadyAssignedNotice(): String? {
        val v = verifyCurrentRoleChain()
        return if (v.valid) ContainerRole.alreadyAssignedNotice(v.role, v.mode, v.nodeAddress) else null
    }

    private val reformatChallenges = java.util.concurrent.ConcurrentHashMap<String, ContainerRole.ReformatChallenge>()

    /** Issue a server-tracked, single-use reformat challenge bound to the current role and requested change. */
    @Synchronized
    fun createReformatChallenge(newRole: String, newMode: String, newVisibility: String): ContainerRole.ReformatChallenge {
        check(running.get()) { "Daemon is not running" }
        require(ContainerRole.isAllowedCombination(newRole, newMode, newVisibility)) {
            "Disallowed role/mode/visibility combination: $newRole/$newMode/$newVisibility"
        }
        val current = verifyCurrentRoleChain()
        check(current.valid) { "Current role chain failed verification: " + current.reason }
        val now = System.currentTimeMillis()
        reformatChallenges.entries.removeIf { it.value.expiresAt < now }
        check(reformatChallenges.size < 64) { "Too many pending reformat challenges" }
        val ch = ContainerRole.ReformatChallenge(
            challengeId = DnisCrypto.hex(DnisCrypto.randomBytes(16)),
            nonceHex = DnisCrypto.hex(DnisCrypto.randomBytes(32)),
            nodeAddress = canonicalAddress,
            currentRecordDigestHex = current.recordDigestHex,
            newRole = newRole,
            newMode = newMode,
            newVisibility = newVisibility,
            issuedAt = now,
            expiresAt = now + 5 * 60_000L,
        )
        reformatChallenges[ch.challengeId] = ch
        return ch
    }

    @Synchronized
    fun cancelReformatChallenge(challengeId: String?) {
        if (challengeId != null) reformatChallenges.remove(challengeId)
    }

    /** Sign an existing challenge with the local owner's key after explicit confirmation in the browser UI. */
    @Synchronized
    fun signReformatChallengeAsOwner(challengeId: String): JSONObject? {
        val ch = reformatChallenges[challengeId] ?: return null
        if (!running.get() || System.currentTimeMillis() > ch.expiresAt || ch.nodeAddress != canonicalAddress) return null
        return signHybridMlDsa65(ch.transcript())
    }

    /** Root-cert challenge reformat (CONTRACT-v2 §1.4 + Amendment 1): backup keys + sequence+1. */
    @Synchronized
    fun reformatContainerRole(
        newRole: String,
        newMode: String,
        newVisibility: String,
        confirmReformat: Boolean,
        challengeId: String? = null,
        challengeSignature: JSONObject? = null,
    ): Pair<Boolean, String> {
        if (challengeId.isNullOrBlank()) return false to "A server-issued reformat challenge is required"
        val ch = reformatChallenges.remove(challengeId)
            ?: return false to "Unknown, expired, or already-used reformat challenge"
        if (!confirmReformat) return false to "Explicit confirmation required to reformat container role"
        if (!ContainerRole.isAllowedCombination(newRole, newMode, newVisibility)) {
            return false to "Disallowed role/mode/visibility combination: $newRole/$newMode/$newVisibility"
        }
        val now = System.currentTimeMillis()
        if (now > ch.expiresAt || now + 60_000L < ch.issuedAt) return false to "Reformat challenge expired"
        if (!running.get()) return false to "Daemon is not running"
        val dir = dataDir ?: return false to "Daemon storage directory not initialized"
        if (ch.nodeAddress != canonicalAddress || ch.newRole != newRole || ch.newMode != newMode || ch.newVisibility != newVisibility) {
            return false to "Reformat challenge does not match the requested container change"
        }
        val current = verifyCurrentRoleChain()
        if (!current.valid) return false to "Current role chain failed verification: " + current.reason
        if (ch.currentRecordDigestHex != current.recordDigestHex) return false to "Reformat challenge does not match the current role record"
        if (challengeSignature == null || !verifyExternalHybridMlDsa65(ch.transcript(), challengeSignature, edPubPem, mlDsaPubHex)) {
            return false to "Root-cert challenge signature verification failed"
        }
        val wasIrc = (roleChain?.let { arr ->
            (0 until arr.length()).any { arr.optJSONObject(it)?.optString("role") == "irc-forum" }
        } ?: false)
        val ircRoot = if (newRole == "irc-forum") {
            try {
                ContainerRole.getOrCreateIrcRoot(dir, canonicalAddress, ircHostAddress, edPubPem, allowCreate = !wasIrc)
            } catch (e: Exception) {
                return false to ("IRC root key unavailable: " + (e.message ?: "error"))
            }
        } else null
        // Key export backup before mutating
        val keysDir = File(dir, "keys").apply { mkdirs() }
        File(keysDir, "reformat-backup-seq" + current.sequence + ".json").writeText(
            JSONObject()
                .put("nodeAddress", canonicalAddress)
                .put("previousSequence", current.sequence)
                .put("previousRecordDigestHex", current.recordDigestHex)
                .put("ed25519PublicKeyPem", edPubPem)
                .put("mlDsa65PublicKeyHex", mlDsaPubHex)
                .toString(2),
            Charsets.UTF_8,
        )
        val cerDigest = DnisCrypto.hex(DnisCrypto.domainHash("ElysiumX2/DNIS/CeremonyDigest/v1", canonicalAddress, edPubPem, mlDsaPubHex))
        val nextRec = ContainerRole.issueRecord(
            role = newRole,
            mode = newMode,
            visibility = newVisibility,
            nodeAddress = canonicalAddress,
            ceremonyDigest = cerDigest,
            issuerClassicalPublicKeyPem = edPubPem,
            issuerPqcPublicKeyHex = mlDsaPubHex,
            signHybrid = { msg -> signHybridMlDsa65(msg) },
            sequence = current.sequence + 1,
            previousDigest = current.recordDigestHex,
            ircHostAddress = ircRoot?.ircHostAddress,
            ircRootEd25519Priv = ircRoot?.privateKey,
            ircRootClassicalPublicKeyPem = ircRoot?.publicPem,
            ircRootEd25519PublicKeyHex = ircRoot?.publicHex,
        )
        val nextChain = ContainerRole.saveRoleAndChain(dir, nextRec, roleChain)
        val verified = verifyLocalRoleChain(nextChain, nextRec, dir)
        if (!verified.valid) return false to "New role chain failed verification: " + verified.reason
        activeRoleRecord = nextRec
        roleChain = nextChain
        roleVerified = true
        roleRecordDigestHex = verified.recordDigestHex
        containerRole = newRole
        containerMode = newMode
        visibility = newVisibility
        mintLocalZkTlsCert()
        return true to "Reformatted to $newRole/$newMode ($newVisibility) at sequence " + verified.sequence
    }

    private fun mintLocalZkTlsCert() {
        runCatching {
            val kp = DnisHybrid.generate()
            val icFp = DnisCrypto.hex(DnisCrypto.sha512Squared(DnisCrypto.concat(DnisCrypto.utf8("ElysiumX2/LocalIC/v2"), DnisCrypto.utf8(canonicalAddress), DnisCrypto.utf8(mlDsaPubHex))))
            val blindedOwner = DnisCrypto.hex(DnisCrypto.sha3_256(DnisCrypto.utf8("owner:" + canonicalAddress)))
            val payloadDigest = DnisCrypto.hex(DnisCrypto.domainHash("ElysiumX2/Rollup/LocalRegister/v2", canonicalAddress, icFp, roleRecordDigestHex))
            val rollup = EpochRollupEngine()
            val op = RollupOperation(
                opType = "REGISTER",
                distributedId = canonicalAddress,
                icFingerprintHex = icFp,
                blindedOwnerHandleHex = blindedOwner,
                sequence = 1L,
                payloadDigestHex = payloadDigest,
                submittedAt = System.currentTimeMillis(),
            )
            rollup.submitOperation(op)
            rollup.sealEpoch()
            val proof = rollup.getLatestProof(icFp) ?: return
            val (cert, _) = DnisZkTls.mintHighLevelZkTlsCert(
                distributedId = canonicalAddress,
                icFingerprintHex = icFp,
                containerKeyPair = kp,
                proof = proof,
                roleRecordDigestHex = roleRecordDigestHex.ifBlank { null },
                containerRole = containerRole,
                containerMode = containerMode,
                visibility = visibility,
            )
            localRollup = rollup
            localZkTlsCert = cert
            DnisRuntime.rememberSite(canonicalAddress, cert, rollup)
        }
    }

    /** Real signed IRC router registration (CONTRACT-v2 §7.3). */
    private fun registerIrcServiceSigned(endpoint: String): Boolean {
        val ts = System.currentTimeMillis()
        val transcript = DnisCrypto.domainHash("ElysiumX2/DNIS/IrcRouterRegister/v1", "irc", endpoint, ircHostAddress, ts.toString())
        val sig = signHybridMlDsa65(transcript)
        val ok = verifyExternalHybridMlDsa65(transcript, sig, edPubPem, mlDsaPubHex)
        if (ok) {
            services["irc"] = ServiceEntry("irc", endpoint, "elysium-irc", ts)
        }
        return ok
    }

    fun siteDirectory(): File? = dataDir?.let { DnisGopherAndPrivate.ensureSiteDir(it, canonicalAddress) }

    fun isPrivateContainer(): Boolean = containerMode == "private-desktop" || visibility == "private"

    /** Performs the REAL owner challenge -> hybrid signature -> session handshake for opening own private node. */
    fun createOwnerPrivateSession(): String? {
        if (!running.get() || edPriv == null || mlDsaPriv == null) return null
        val ch = DnisGopherAndPrivate.createChallenge(canonicalAddress, roleRecordDigestHex)
        val ts = DnisGopherAndPrivate.privateViewAuthTranscript(ch.nodeAddress, ch.challengeId, ch.nonceHex, ch.roleRecordDigestHex)
        val sig = signHybridMlDsa65(ts)
        val (sess, _) = DnisGopherAndPrivate.verifyAndCreateSession(
            challengeId = ch.challengeId,
            nodeAddress = canonicalAddress,
            claimedClassicalPubPem = edPubPem,
            claimedPqcPubHex = mlDsaPubHex,
            signature = sig,
            zkLivenessToken = zkLivenessProofHash,
            expectedOwnerClassicalPubPem = edPubPem,
            expectedOwnerPqcPubHex = mlDsaPubHex,
            expectedZkLivenessProofHash = zkLivenessProofHash,
        )
        return sess?.sessionToken
    }
    private fun loadDiscoverability(storageDir: File) {
        val f = File(storageDir, "zk-discoverability.json")
        if (!f.exists()) return
        runCatching {
            val j = JSONObject(f.readText(Charsets.UTF_8))
            zkDiscoverable = j.optBoolean("zkDiscoverable", false)
            discoverabilityIssuedAt.set(j.optLong("issuedAt", 0L))
        }
    }

    @Synchronized
    private fun saveDiscoverability(approved: Boolean): Boolean {
        val now = maxOf(System.currentTimeMillis(), discoverabilityIssuedAt.get() + 1)
        discoverabilityIssuedAt.set(now)
        zkDiscoverable = approved
        dataDir?.let { dir ->
            runCatching {
                File(dir, "zk-discoverability.json").writeText(
                    JSONObject()
                        .put("zkDiscoverable", approved)
                        .put("issuedAt", now)
                        .toString(),
                    Charsets.UTF_8,
                )
            }
        }
        return approved
    }

    fun renewZkLiveness(): JSONObject {
        val priv = edPriv ?: error("Ed25519 key not initialized")
        val proof = GarlicPeerTransport.createZkLivenessProof(
            edPubPem = edPubPem,
            edPriv = priv,
            pqcPublicKeyHex = mlDsaPubHex,
            canonicalAddress = canonicalAddress,
        )
        lastZkLivenessProof = proof
        zkLivenessEpoch = proof.optLong("epoch", System.currentTimeMillis() / (5 * 60 * 1000L))
        zkLivenessProofHash = proof.optString("commitmentHex", "")
        return proof
    }

    data class RegistrationStatus(
        val registered: Boolean,
        val zkLivenessVerified: Boolean,
        val subProtocols: JSONObject,
    )

    fun verifyRegistration(): RegistrationStatus {
        val proof = lastZkLivenessProof ?: renewZkLiveness()
        val zkOk = GarlicPeerTransport.verifyZkLivenessProof(
            proof = proof,
            edPubPem = edPubPem,
            pqcPublicKeyHex = mlDsaPubHex,
            canonicalAddress = canonicalAddress,
        )
        val card = buildSignedPeerCard()
        val cardBody = card.optJSONObject("card")
        val cardSig = card.optJSONObject("signature")
        val sigOk = cardBody != null && cardSig != null && verifyExternalHybridMlDsa65(
            DnisCrypto.utf8(cardBody.toString()),
            cardSig,
            edPubPem,
            mlDsaPubHex,
        )
        val bindingOk = GarlicPeerTransport.verifySiteIdentityBinding(canonicalAddress, edPubPem, mlDsaPubHex)
        val kemOk = (GarlicPeerTransport.localHop?.mlKemPubSpkiHex?.length ?: 0) == 1206 * 2
        val subProtocols = JSONObject()
            .put("site", true)
            .put("irc", services.containsKey("irc"))
            .put("gopher", services.containsKey("gopher"))
        return RegistrationStatus(
            registered = running.get() && sigOk && bindingOk && kemOk,
            zkLivenessVerified = zkOk,
            subProtocols = subProtocols,
        )
    }

    /** Real FIPS 204 ML-DSA-65 + Ed25519 hybrid signature matching elysiumx2-dnis-container d135eec. */
    fun signHybridMlDsa65(message: ByteArray): JSONObject {
        val suiteId = "0x0001-ed25519-mldsa65"
        val transcript = DnisCrypto.domainHash("ElysiumX2/HybridSig/v1", suiteId, mlDsaPubHex.lowercase(), message)
        val classicalSig = DnisCrypto.ed25519Sign(transcript, edPriv!!)
        val pqcMsg = DnisCrypto.domainHash("ElysiumX2/HybridSig/ML-DSA-65/v2", transcript, classicalSig)
        val signer = MLDSASigner()
        signer.init(true, mlDsaPriv!!)
        signer.update(pqcMsg, 0, pqcMsg.size)
        val pqcSig = signer.generateSignature()
        return JSONObject()
            .put("suiteId", suiteId)
            .put("classicalSigBase64", DnisCrypto.b64(classicalSig))
            .put("pqcSignatureHex", DnisCrypto.hex(pqcSig))
            .put("pqcPublicKeyHex", mlDsaPubHex)
    }

    fun verifyExternalHybridMlDsa65(message: ByteArray, env: JSONObject, classicalPubPem: String, expectedPqcPubHex: String): Boolean {
        return try {
            val suiteId = env.getString("suiteId")
            val pkHex = env.getString("pqcPublicKeyHex").lowercase()
            if (!pkHex.equals(expectedPqcPubHex.lowercase())) return false
            val rawPkHex = if (pkHex.startsWith(ML_DSA_65_SPKI_PREFIX_HEX)) pkHex.removePrefix(ML_DSA_65_SPKI_PREFIX_HEX) else pkHex
            val rawPkBytes = DnisCrypto.unhex(rawPkHex)
            if (rawPkBytes.size != 1952) return false
            val transcript = DnisCrypto.domainHash("ElysiumX2/HybridSig/v1", suiteId, pkHex, message)
            val classicalSig = DnisCrypto.unb64(env.getString("classicalSigBase64"))
            if (!DnisCrypto.ed25519Verify(transcript, classicalSig, DnisCrypto.ed25519PublicFromPem(classicalPubPem))) return false
            val pqcMsg = DnisCrypto.domainHash("ElysiumX2/HybridSig/ML-DSA-65/v2", transcript, classicalSig)
            val pqcSig = DnisCrypto.unhex(env.getString("pqcSignatureHex"))
            val verifier = MLDSASigner()
            verifier.init(false, MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65, rawPkBytes))
            verifier.update(pqcMsg, 0, pqcMsg.size)
            verifier.verifySignature(pqcSig)
        } catch (_: Exception) {
            false
        }
    }

    fun verifyHybridMlDsa65(message: ByteArray, env: JSONObject): Boolean {
        return try {
            val suiteId = env.getString("suiteId")
            val pkHex = env.getString("pqcPublicKeyHex")
            if (!pkHex.equals(mlDsaPubHex, ignoreCase = true)) return false
            val transcript = DnisCrypto.domainHash("ElysiumX2/HybridSig/v1", suiteId, pkHex.lowercase(), message)
            val classicalSig = DnisCrypto.unb64(env.getString("classicalSigBase64"))
            if (!DnisCrypto.ed25519Verify(transcript, classicalSig, DnisCrypto.ed25519PublicFromPem(edPubPem))) return false
            val pqcMsg = DnisCrypto.domainHash("ElysiumX2/HybridSig/ML-DSA-65/v2", transcript, classicalSig)
            val pqcSig = DnisCrypto.unhex(env.getString("pqcSignatureHex"))
            val verifier = MLDSASigner()
            verifier.init(false, mlDsaPub!!)
            verifier.update(pqcMsg, 0, pqcMsg.size)
            verifier.verifySignature(pqcSig)
        } catch (_: Exception) {
            false
        }
    }

    private fun syntheticIpFor(addr: String): String {
        val h = DnisCrypto.sha3_256(DnisCrypto.utf8("ElysiumX2/SynthIP/" + addr))
        return "10." + (h[0].toInt() and 0xff) + "." + (h[1].toInt() and 0xff) + "." + ((h[2].toInt() and 0xfe) or 1)
    }

    private fun resetVolatileIrcSession() {
        ircSessionHash = DnisCrypto.hex(DnisCrypto.randomBytes(16))
        ircMessages.clear()
        ircFiles.clear()
        for (out in ircSseClients) runCatching { out.close() }
        ircSseClients.clear()
    }

    private fun acceptLoop(server: ServerSocket, handler: (Socket) -> Unit) {
        while (running.get() && !server.isClosed) {
            try {
                val client = server.accept()
                pool.execute {
                    try {
                        client.soTimeout = 15000
                        handler(client)
                    } catch (_: Exception) {
                    } finally {
                        runCatching { client.close() }
                    }
                }
            } catch (_: Exception) {
                if (!running.get()) break
            }
        }
    }

    private data class HttpReq(
        val method: String,
        val rawPath: String,
        val pathname: String,
        val query: String,
        val headers: Map<String, String>,
        val body: ByteArray,
    )

    private fun readHttpRequest(input: InputStream): HttpReq? {
        val bis = BufferedInputStream(input)
        val headerBuf = ByteArrayOutputStream()
        var state = 0
        while (headerBuf.size() < 64 * 1024) {
            val b = bis.read()
            if (b < 0) return null
            headerBuf.write(b)
            if (state == 0 && b == 13) state = 1
            else if (state == 1 && b == 10) state = 2
            else if (state == 2 && b == 13) state = 3
            else if (state == 3 && b == 10) break
            else state = if (b == 13) 1 else 0
        }
        val headerStr = String(headerBuf.toByteArray(), Charsets.UTF_8)
        val lines = headerStr.split("\r\n")
        if (lines.isEmpty()) return null
        val parts = lines[0].split(" ")
        if (parts.size < 2) return null
        val method = parts[0].uppercase()
        val rawPath = parts[1]
        val pathname = rawPath.substringBefore("?")
        val query = rawPath.substringAfter("?", "")
        val headers = LinkedHashMap<String, String>()
        for (i in 1 until lines.size) {
            val line = lines[i]
            if (line.isBlank()) break
            val idx = line.indexOf(':')
            if (idx > 0) headers[line.substring(0, idx).trim().lowercase()] = line.substring(idx + 1).trim()
        }
        val contentLength = headers["content-length"]?.toIntOrNull()?.coerceIn(0, MAX_VOLATILE_FILE_BYTES + 65536) ?: 0
        val body = ByteArray(contentLength)
        var read = 0
        while (read < contentLength) {
            val n = bis.read(body, read, contentLength - read)
            if (n < 0) break
            read += n
        }
        return HttpReq(method, rawPath, pathname, query, headers, if (read == contentLength) body else body.copyOf(read))
    }

    private fun isLoopbackControlAllowed(headers: Map<String, String>): Boolean {
        val host = headers["host"]?.lowercase()?.substringBefore(":") ?: return true
        if (host != "127.0.0.1" && host != "localhost") return false
        val origin = headers["origin"]?.lowercase()
        if (origin != null && !origin.startsWith("http://127.0.0.1") && !origin.startsWith("http://localhost") && !origin.startsWith("https://elysium.local")) {
            return false
        }
        return true
    }

    private fun writeResponse(
        out: OutputStream,
        status: Int,
        contentType: String,
        body: ByteArray,
        extraHeaders: Map<String, String> = emptyMap(),
        headOnly: Boolean = false,
    ) {
        val reason = when (status) {
            200 -> "OK"
            201 -> "Created"
            400 -> "Bad Request"
            403 -> "Forbidden"
            404 -> "Not Found"
            413 -> "Payload Too Large"
            502 -> "Bad Gateway"
            else -> "Error"
        }
        val sb = StringBuilder()
        sb.append("HTTP/1.1 ").append(status).append(" ").append(reason).append("\r\n")
        sb.append("Content-Type: ").append(contentType).append("\r\n")
        sb.append("Content-Length: ").append(body.size).append("\r\n")
        sb.append("Cache-Control: no-store\r\n")
        sb.append("Connection: close\r\n")
        for ((k, v) in extraHeaders) sb.append(k).append(": ").append(v).append("\r\n")
        sb.append("\r\n")
        out.write(sb.toString().toByteArray(Charsets.UTF_8))
        if (!headOnly && body.isNotEmpty()) out.write(body)
        out.flush()
    }

    private fun writeJson(out: OutputStream, status: Int, obj: JSONObject, headOnly: Boolean = false) =
        writeResponse(out, status, "application/json; charset=utf-8", obj.toString().toByteArray(Charsets.UTF_8), headOnly = headOnly)

    private fun buildSignedPeerCard(): JSONObject {
        val payload = JSONObject()
            .put("canonicalAddress", canonicalAddress)
            .put("peerPort", boundPeerPort)
            .put("zkLivenessEpoch", zkLivenessEpoch)
            .put("zkLivenessProofHash", zkLivenessProofHash)
            .put("zkDiscoverable", zkDiscoverable)
            .put("genesisAnchorHex", DnisGenesis.canonical.genesisAnchorHex)
        val sig = signHybridMlDsa65(DnisCrypto.utf8(payload.toString()))
        return JSONObject().put("card", payload).put("classicalPublicKeyPem", edPubPem).put("signature", sig)
    }

    private fun ipTableArray(): JSONArray {
        val arr = JSONArray()
        val now = System.currentTimeMillis()
        val localHopId = GarlicPeerTransport.localHop?.hopId ?: "hop-local"
        val peerEp = advertisedPeerEndpoint()
        for ((addr, ip) in ipReplacementTable) {
            val isIrc = addr.equals(ircHostAddress, ignoreCase = true)
            val svc = if (isIrc) "irc" else "site"
            val route = if (isIrc) "/dnis-irc/$addr/" else "/dnis/$addr/"
            arr.put(
                JSONObject()
                    .put("canonicalAddress", addr)
                    .put("service", svc)
                    .put("syntheticIp", ip)
                    .put("localRoute", route)
                    .put("garlicHops", JSONArray(listOf(localHopId)))
                    .put("zkOnline", true)
                    .put("lastVerifiedEpoch", zkLivenessEpoch)
                    .put("expiresAt", now + 10 * 60 * 1000L)
                    .put("endpoint", peerEp),
            )
        }
        return arr
    }

    private fun ipTableJson(): JSONObject {
        val entries = ipTableArray()
        return JSONObject().put("ok", true).put("count", entries.length()).put("entries", entries)
    }

    private fun handleGatewayConnection(socket: Socket) {
        val req = readHttpRequest(socket.getInputStream()) ?: return
        val out = socket.getOutputStream()
        val headOnly = req.method == "HEAD"

        if ((req.pathname == "/health" || req.pathname.startsWith("/api/")) && !isLoopbackControlAllowed(req.headers)) {
            writeJson(out, 403, JSONObject().put("ok", false).put("error", "Forbidden: loopback Host/Origin required"))
            return
        }

        when {
            req.pathname == "/health" && (req.method == "GET" || headOnly) -> {
                val reg = verifyRegistration()
                val allPeers = (GarlicPeerTransport.knownPeersByAddress.keys + verifiedPeers.keys).distinct()
                val payload = JSONObject()
                    .put("ok", true)
                    .put("service", "dnis-container")
                    .put("version", VERSION)
                    .put("localAddress", canonicalAddress)
                    .put("canonicalAddress", canonicalAddress)
                    .put("gatewayPort", boundGatewayPort)
                    .put("peerPort", boundPeerPort)
                    .put("registered", reg.registered)
                    .put("handshakeMode", "ml-kem-768+x25519+ml-dsa-65")
                    .put("registrationTokenFingerprint", registrationTokenFingerprint)
                    .put("subProtocols", reg.subProtocols)
                    .put("zkDiscoverable", zkDiscoverable)
                    .put("zkLivenessVerified", reg.zkLivenessVerified)
                    .put("zkLivenessEpoch", zkLivenessEpoch)
                    .put("zkLivenessProofHash", zkLivenessProofHash)
                    .put("zkLivenessProof", lastZkLivenessProof)
                    .put("identitySource", "in-app-android")
                    .put("knownPeers", JSONArray(allPeers))
                    .put("hostedSites", JSONArray(listOf(canonicalAddress)))
                    .put("peerCard", buildSignedPeerCard())
                    .put("ipReplacementTable", ipTableArray())
                    .put("contractVersion", 2)
                    .put("containerRole", containerRole)
                    .put("containerMode", containerMode)
                    .put("visibility", visibility)
                    .put("roleVerified", roleVerified)
                    .put("roleRecordDigestHex", roleRecordDigestHex)
                    .put("gopherRelayEnabled", gopherRelayEnabled)
                    .put("privateViewEnabled", isPrivateContainer())
                writeJson(out, 200, payload, headOnly = headOnly)
            }
            req.pathname == "/api/discoverability" && req.method == "GET" -> {
                writeJson(out, 200, JSONObject().put("ok", true).put("zkDiscoverable", zkDiscoverable).put("issuedAt", discoverabilityIssuedAt.get()))
            }
            req.pathname == "/api/discoverability" && req.method == "POST" -> {
                val bodyJson = runCatching { JSONObject(String(req.body, Charsets.UTF_8)) }.getOrNull()
                if (bodyJson == null || !bodyJson.has("approved")) {
                    writeJson(out, 400, JSONObject().put("ok", false).put("error", "Missing approved boolean"))
                    return
                }
                val saved = saveDiscoverability(bodyJson.getBoolean("approved"))
                writeJson(out, 200, JSONObject().put("ok", true).put("zkDiscoverable", saved).put("issuedAt", discoverabilityIssuedAt.get()))
            }
            req.pathname == "/api/verify-registration" -> {
                val reg = verifyRegistration()
                writeJson(
                    out,
                    200,
                    JSONObject()
                        .put("ok", true)
                        .put("registered", reg.registered)
                        .put("canonicalAddress", canonicalAddress)
                        .put("registrationTokenFingerprint", registrationTokenFingerprint)
                        .put("handshakeMode", "ml-kem-768+x25519+ml-dsa-65")
                        .put("subProtocols", reg.subProtocols)
                        .put("zkDiscoverable", zkDiscoverable)
                        .put("zkLivenessVerified", reg.zkLivenessVerified)
                        .put("zkLivenessEpoch", zkLivenessEpoch)
                        .put("zkLivenessProof", lastZkLivenessProof)
                        .put("genesisVerified", DnisGenesis.verifyCanonicalConstants()),
                    headOnly = headOnly,
                )
            }
            req.pathname == "/api/verify-node" && (req.method == "GET" || headOnly) -> {
                val rawAddr = parseQueryParam(req.query, "address")?.trim().orEmpty()
                if (rawAddr.isEmpty()) {
                    writeJson(out, 400, JSONObject().put("ok", false).put("error", "Missing required address query parameter"), headOnly = headOnly)
                    return
                }
                writeJson(out, 200, DnisNodeVerifier.verifyNode(rawAddr), headOnly = headOnly)
            }
            req.pathname == "/api/gopher-search" && (req.method == "GET" || headOnly) -> {
                val q = parseQueryParam(req.query, "q") ?: ""
                val maxPeers = parseQueryParam(req.query, "maxPeers")?.toIntOrNull() ?: 8
                val timeoutMs = parseQueryParam(req.query, "timeoutMs")?.toLongOrNull() ?: 4000L
                val includeLocal = !isPrivateContainer() || DnisGopherAndPrivate.validateSessionToken(DnisGopherAndPrivate.extractSessionToken(req.headers), canonicalAddress)
                val sDir = if (includeLocal) (siteDirectory() ?: File(System.getProperty("java.io.tmpdir"), "elysium-site").apply { mkdirs() }) else File(System.getProperty("java.io.tmpdir"), "elysium-empty-priv").apply { mkdirs() }
                val res = DnisGopherAndPrivate.aggregatedSearch(sDir, canonicalAddress, q, gopherRelayEnabled, maxPeers, timeoutMs)
                writeJson(out, 200, res, headOnly = headOnly)
            }
            req.pathname == "/api/container/reformat-challenge" && req.method == "POST" -> {
                val j = runCatching { JSONObject(String(req.body, Charsets.UTF_8)) }.getOrNull()
                if (j == null) {
                    writeJson(out, 400, JSONObject().put("ok", false).put("error", "Invalid JSON body"))
                } else if (j.optString("nodeAddress", "") != canonicalAddress) {
                    writeJson(out, 404, JSONObject().put("ok", false).put("error", "Target container not hosted locally").put("scope", "target-only"))
                } else {
                    try {
                        val ch = createReformatChallenge(j.optString("newRole", ""), j.optString("newMode", ""), j.optString("newVisibility", ""))
                        writeJson(out, 200, ch.toJson())
                    } catch (e: IllegalArgumentException) {
                        writeJson(out, 400, JSONObject().put("ok", false).put("error", e.message ?: "Invalid reformat request"))
                    } catch (e: IllegalStateException) {
                        writeJson(out, 409, JSONObject().put("ok", false).put("error", e.message ?: "Reformat unavailable"))
                    }
                }
            }
            req.pathname == "/api/container/reformat" && req.method == "POST" -> {
                val j = runCatching { JSONObject(String(req.body, Charsets.UTF_8)) }.getOrNull()
                if (j == null) {
                    writeJson(out, 400, JSONObject().put("ok", false).put("error", "Invalid JSON body"))
                } else if (j.optString("nodeAddress", "") != canonicalAddress) {
                    writeJson(out, 404, JSONObject().put("ok", false).put("error", "Target container not hosted locally").put("scope", "target-only"))
                } else {
                    val (ok, msg) = reformatContainerRole(
                        j.optString("newRole", ""),
                        j.optString("newMode", ""),
                        j.optString("newVisibility", ""),
                        j.opt("confirmReformat") == true,
                        j.optString("challengeId", ""),
                        j.optJSONObject("challengeSignature"),
                    )
                    writeJson(out, if (ok) 200 else 403, JSONObject().put("ok", ok).put(if (ok) "message" else "error", msg).put("scope", "target-only"))
                }
            }
            req.pathname == "/api/container/delete-challenge" && req.method == "POST" -> {
                val j = runCatching { JSONObject(String(req.body, Charsets.UTF_8)) }.getOrNull() ?: JSONObject()
                val addr = j.optString("address", canonicalAddress).ifBlank { canonicalAddress }
                val ch = ContainerPersistence.createDeleteChallenge(addr, roleRecordDigestHex)
                writeJson(out, 200, ch)
            }
            req.pathname == "/api/container/delete" && req.method == "POST" -> {
                val j = runCatching { JSONObject(String(req.body, Charsets.UTF_8)) }.getOrNull() ?: JSONObject()
                val chId = j.optString("challengeId", "")
                val nodeAddr = j.optString("nodeAddress", "")
                val confirm = j.optBoolean("confirmDelete", false)
                val sig = j.optJSONObject("challengeSignature")
                val root = DnisRuntime.persistentRootDir
                val lbl = nodeAddr.substringBefore(".")
                if (root == null || !confirm || chId.isBlank() || sig == null) {
                    writeJson(out, 400, JSONObject().put("ok", false).put("error", "Missing challengeId, confirmDelete, or challengeSignature"))
                } else {
                    val (ok, msg, digest) = ContainerPersistence.deleteContainerWithChallenge(
                        rootDir = root,
                        label = lbl,
                        challengeId = chId,
                        challengeSignature = sig,
                        issuerClassicalPublicKeyPem = edPubPem,
                        issuerPqcPublicKeyHex = mlDsaPubHex,
                        signHybrid = { ts -> signHybridMlDsa65(ts) },
                        deletedSequence = activeRoleRecord?.optInt("sequence", 1) ?: 1,
                    )
                    if (ok) {
                        writeJson(out, 200, JSONObject().put("ok", true).put("deleted", true).put("nodeAddress", nodeAddr).put("tombstoneDigestHex", digest).put("scope", "target-only"))
                    } else {
                        writeJson(out, 403, JSONObject().put("ok", false).put("error", msg))
                    }
                }
            }
            req.pathname == "/api/private-view/challenge" && req.method == "POST" -> {
                val j = runCatching { JSONObject(String(req.body, Charsets.UTF_8)) }.getOrNull()
                if (j == null) {
                    writeJson(out, 400, JSONObject().put("ok", false).put("error", "Invalid JSON body"))
                    return
                }
                val rawAddr = j.optString("address", "").trim()
                val norm = DnisAddress.parse(rawAddr)?.canonical ?: rawAddr
                if (norm.isEmpty() || !DnisAddress.sameCanonical(norm, canonicalAddress)) {
                    writeJson(out, 404, JSONObject().put("ok", false).put("error", "Target container not hosted locally").put("scope", "target-only"))
                    return
                }
                if (!roleVerified || activeRoleRecord == null) {
                    writeJson(out, 403, JSONObject().put("ok", false).put("error", "Container role not verified").put("scope", "target-only").put("canonicalAddress", canonicalAddress))
                    return
                }
                val ch = DnisGopherAndPrivate.createChallenge(canonicalAddress, roleRecordDigestHex)
                writeJson(
                    out,
                    200,
                    JSONObject()
                        .put("ok", true)
                        .put("challengeId", ch.challengeId)
                        .put("nonceHex", ch.nonceHex)
                        .put("nodeAddress", ch.nodeAddress)
                        .put("roleRecordDigestHex", ch.roleRecordDigestHex)
                        .put("expiresAt", ch.expiresAt),
                )
            }
            req.pathname == "/api/private-view/session" && req.method == "POST" -> {
                val j = runCatching { JSONObject(String(req.body, Charsets.UTF_8)) }.getOrNull()
                if (j == null) {
                    writeJson(out, 400, JSONObject().put("ok", false).put("error", "Invalid JSON body"))
                    return
                }
                if (!roleVerified || activeRoleRecord == null) {
                    writeJson(out, 403, JSONObject().put("ok", false).put("error", "Container role not verified").put("scope", "target-only").put("canonicalAddress", canonicalAddress))
                    return
                }
                val (sess, reason) = DnisGopherAndPrivate.verifyAndCreateSession(
                    challengeId = j.optString("challengeId", ""),
                    nodeAddress = j.optString("nodeAddress", ""),
                    claimedClassicalPubPem = j.optString("classicalPublicKeyPem", ""),
                    claimedPqcPubHex = j.optString("pqcPublicKeyHex", ""),
                    signature = j.optJSONObject("signature"),
                    zkLivenessToken = j.optString("zkLivenessToken", ""),
                    expectedOwnerClassicalPubPem = edPubPem,
                    expectedOwnerPqcPubHex = mlDsaPubHex,
                    expectedZkLivenessProofHash = zkLivenessProofHash,
                )
                if (sess == null) {
                    writeJson(out, 403, JSONObject().put("ok", false).put("error", reason).put("scope", "target-only"))
                    return
                }
                val sessBody = JSONObject()
                    .put("ok", true)
                    .put("sessionToken", sess.sessionToken)
                    .put("nodeAddress", sess.nodeAddress)
                    .put("expiresAt", sess.expiresAt)
                    .put("viewerUrl", "/dnis-private/" + sess.nodeAddress + "/")
                    .put("transport", "unavailable")
                    .put("desktopAvailable", false)
                    .put("desktopReason", "Android sandbox does not ship an X11/Xvfb VNC server; connect to a desktop container host or Termux X11 session for live framebuffer streaming.")
                writeResponse(
                    out,
                    200,
                    "application/json; charset=utf-8",
                    sessBody.toString().toByteArray(Charsets.UTF_8),
                    extraHeaders = mapOf(
                        "Set-Cookie" to ("elysium_private_session=" + sess.sessionToken + "; HttpOnly; SameSite=Strict; Path=/dnis-private/" + sess.nodeAddress + "/"),
                    ),
                )
            }
            req.pathname == "/api/gossip-ping" -> {
                val reg = verifyRegistration()
                val targetParam = parseQueryParam(req.query, "address")?.trim().orEmpty()
                val payload = JSONObject()
                    .put("ok", true)
                    .put("canonicalAddress", canonicalAddress)
                    .put("zkDiscoverable", zkDiscoverable)
                    .put("zkLivenessVerified", reg.zkLivenessVerified)
                    .put("zkLivenessEpoch", zkLivenessEpoch)
                    .put("zkLivenessProofHash", zkLivenessProofHash)
                    .put("zkLivenessProof", lastZkLivenessProof)
                    .put("onlinePeers", GarlicPeerTransport.knownPeersByAddress.keys.size)
                    .put("peerCard", buildSignedPeerCard())
                if (targetParam.isNotEmpty()) {
                    val parsedTarget = DnisAddress.parse(targetParam)
                    val targetCanonical = parsedTarget?.canonical ?: targetParam
                    val targetKey = DnisAddress.normalizeCanonicalKey(targetCanonical)
                    val isLocalTarget = DnisAddress.sameCanonical(targetCanonical, canonicalAddress) || DnisAddress.sameCanonical(targetCanonical, ircHostAddress)
                    val peer = GarlicPeerTransport.knownPeersByAddress[targetKey]
                    val vPeer = verifiedPeers[targetCanonical] ?: verifiedPeers[targetKey]
                    payload.put("targetAddress", targetCanonical)
                    payload.put("isLocal", isLocalTarget)
                    payload.put("reachable", isLocalTarget || peer != null || vPeer != null)
                    payload.put("peerFound", peer != null || vPeer != null)
                    if (peer != null) payload.put("peerEndpoint", peer.endpoint)
                }
                writeJson(out, 200, payload)
            }
            req.pathname == "/api/ip-replacement-table" -> {
                writeJson(out, 200, ipTableJson())
            }
            req.pathname == "/api/peer-card" && req.method == "POST" -> {
                val j = runCatching { JSONObject(String(req.body, Charsets.UTF_8)) }.getOrNull()
                val card = j?.optJSONObject("card")
                val sig = j?.optJSONObject("signature")
                val pubPem = j?.optString("classicalPublicKeyPem", "")?.ifBlank { card?.optString("classicalPublicKeyPem", "") ?: "" } ?: ""
                val addr = card?.optString("canonicalAddress", "")?.trim().orEmpty()
                val pqcPk = sig?.optString("pqcPublicKeyHex", "")?.trim().orEmpty()
                if (card == null || sig == null || addr.isEmpty() || pqcPk.isEmpty() || pubPem.isEmpty()) {
                    writeJson(out, 400, JSONObject().put("ok", false).put("error", "Valid signed peer card required"))
                    return
                }
                if (!verifyExternalHybridMlDsa65(DnisCrypto.utf8(card.toString()), sig, pubPem, pqcPk)) {
                    writeJson(out, 403, JSONObject().put("ok", false).put("error", "ML-DSA-65 hybrid peer card signature verification failed"))
                    return
                }
                verifiedPeers[addr] = j
                ipReplacementTable[addr] = syntheticIpFor(addr)
                writeJson(out, 200, JSONObject().put("ok", true).put("accepted", addr).put("peerCount", verifiedPeers.size))
            }
            req.pathname == "/api/register-service" && req.method == "POST" -> {
                val j = runCatching { JSONObject(String(req.body, Charsets.UTF_8)) }.getOrNull()
                val svc = j?.optString("service", "")?.trim().orEmpty()
                val ep = j?.optString("endpoint", "")?.trim().orEmpty()
                val proto = j?.optString("protocol", svc)?.trim().orEmpty()
                if (svc.isEmpty() || !ep.startsWith("http://127.0.0.1:")) {
                    writeJson(out, 400, JSONObject().put("ok", false).put("error", "Valid loopback service endpoint required"))
                    return
                }
                services[svc] = ServiceEntry(svc, ep, proto, System.currentTimeMillis())
                writeJson(out, 200, JSONObject().put("ok", true).put("service", svc).put("endpoint", ep))
            }
            req.pathname == "/api/peers" && req.method == "POST" -> {
                val j = runCatching { JSONObject(String(req.body, Charsets.UTF_8)) }.getOrNull()
                val ep = j?.optString("endpoint", "")?.trim().orEmpty()
                if (ep.isEmpty()) {
                    writeJson(out, 400, JSONObject().put("ok", false).put("error", "Peer endpoint required"))
                    return
                }
                val synced = syncPeer(ep)
                writeJson(
                    out,
                    if (synced) 200 else 502,
                    JSONObject()
                        .put("ok", synced)
                        .put("endpoint", ep)
                        .put("knownPeers", JSONArray(GarlicPeerTransport.knownPeersByAddress.keys.toList())),
                )
            }
            req.pathname.startsWith("/dnis-irc/") -> {
                val rest = req.pathname.removePrefix("/dnis-irc/")
                val id = URLDecoder.decode(rest.substringBefore("/"), "UTF-8")
                val subPath = if (rest.contains("/")) "/" + rest.substringAfter("/") else "/"
                val fullSub = if (req.query.isNotEmpty()) subPath + "?" + req.query else subPath
                val ircSvc = services["irc"]
                if (ircSvc != null && (DnisAddress.sameCanonical(id, ircHostAddress) || DnisAddress.sameCanonical(id, canonicalAddress))) {
                    if (isPrivateContainer() && !DnisGopherAndPrivate.validateSessionToken(DnisGopherAndPrivate.extractSessionToken(req.headers), canonicalAddress)) {
                        val wantsJson = req.headers["accept"]?.contains("application/json", ignoreCase = true) == true
                        if (wantsJson) {
                            writeJson(out, 403, JSONObject().put("ok", false).put("error", "Private container").put("scope", "target-only").put("canonicalAddress", canonicalAddress), headOnly = headOnly)
                        } else {
                            writeResponse(out, 403, "text/html; charset=utf-8", DnisGopherAndPrivate.renderPrivateBlockedHtml(canonicalAddress).toByteArray(Charsets.UTF_8), headOnly = headOnly)
                        }
                        return
                    }
                    proxyToIrc(req, ircSvc.endpoint + fullSub, out, socket)
                    return
                }
                val remote = GarlicPeerTransport.fetchRemoteGarlic(id, req.method, fullSub, req.headers, req.body, service = "irc")
                val ct = remote.headers["content-type"] ?: "application/octet-stream"
                writeResponse(
                    out,
                    remote.statusCode,
                    ct,
                    remote.body,
                    extraHeaders = mapOf(
                        "X-Elysium-DNIS-Verified" to remote.verified.toString(),
                        "X-Elysium-DNIS-Node-Address" to id,
                        "X-Elysium-DNIS-Garlic-Hops" to remote.relayedHops.toString(),
                    ),
                    headOnly = headOnly,
                )
            }
            req.pathname.startsWith("/dnis-private/") -> {
                val rest = req.pathname.removePrefix("/dnis-private/")
                val id = DnisAddress.normalizeCanonicalKey(URLDecoder.decode(rest.substringBefore("/"), "UTF-8"))
                val subPath = if (rest.contains("/")) "/" + rest.substringAfter("/") else "/"
                if (!DnisAddress.sameCanonical(id, canonicalAddress)) {
                    writeJson(out, 404, JSONObject().put("ok", false).put("error", "Private container not hosted locally").put("scope", "target-only"))
                    return
                }
                val token = DnisGopherAndPrivate.extractSessionToken(req.headers)
                if (!DnisGopherAndPrivate.validateSessionToken(token, canonicalAddress)) {
                    val wantsJson = req.headers["accept"]?.contains("application/json", ignoreCase = true) == true
                    if (wantsJson) {
                        writeJson(out, 403, JSONObject().put("ok", false).put("error", "Private container").put("scope", "target-only").put("canonicalAddress", canonicalAddress))
                    } else {
                        writeResponse(out, 403, "text/html; charset=utf-8", DnisGopherAndPrivate.renderPrivateBlockedHtml(canonicalAddress).toByteArray(Charsets.UTF_8), headOnly = headOnly)
                    }
                    return
                }
                if (subPath == "/stream" && (req.method == "GET" || headOnly)) {
                    val sse = "data: " + JSONObject()
                        .put("type", "status")
                        .put("desktopAvailable", false)
                        .put("transport", "unavailable")
                        .put("reason", "Android sandbox does not ship an X11/Xvfb VNC server.")
                        .put("at", System.currentTimeMillis())
                        .toString() + "\n\n"
                    writeResponse(out, 200, "text/event-stream; charset=utf-8", sse.toByteArray(Charsets.UTF_8), headOnly = headOnly)
                    return
                }
                if (subPath == "/input" && req.method == "POST") {
                    val ev = runCatching { JSONObject(String(req.body, Charsets.UTF_8)) }.getOrNull()
                    if (ev == null) {
                        writeJson(out, 400, JSONObject().put("ok", false).put("error", "Invalid input event JSON"))
                        return
                    }
                    writeJson(out, 200, JSONObject().put("ok", true).put("accepted", false).put("transport", "unavailable"))
                    return
                }
                val html = DnisGopherAndPrivate.renderOwnerPrivateViewerHtml(
                    canonicalAddress,
                    containerMode,
                    desktopAvailable = false,
                    desktopReason = "Android sandbox does not ship an X11/Xvfb VNC server; connect to a Linux/macOS/Windows container host or Termux X11 session for live VNC framebuffer streaming.",
                )
                val verifiedLocal = signAndVerifyLocalResponse(canonicalAddress, req.method, req.pathname, 200, html.toByteArray(Charsets.UTF_8))
                writeResponse(
                    out, 200, "text/html; charset=utf-8", html.toByteArray(Charsets.UTF_8),
                    extraHeaders = mapOf(
                        "X-Elysium-DNIS-Verified" to verifiedLocal.toString(),
                        "X-Elysium-DNIS-Node-Address" to canonicalAddress,
                        "X-Elysium-DNIS-Container-Mode" to containerMode,
                        "X-Elysium-DNIS-Visibility" to visibility,
                    ),
                    headOnly = headOnly,
                )
            }
            req.pathname.startsWith("/dnis-gopher/") -> {
                val rest = req.pathname.removePrefix("/dnis-gopher/")
                val id = DnisAddress.normalizeCanonicalKey(URLDecoder.decode(rest.substringBefore("/"), "UTF-8"))
                val subPath = if (rest.contains("/")) "/" + rest.substringAfter("/") else "/"
                val fullSub = if (req.query.isNotEmpty()) subPath + "?" + req.query else subPath
                if (DnisAddress.sameCanonical(id, canonicalAddress)) {
                    if (isPrivateContainer() && !DnisGopherAndPrivate.validateSessionToken(DnisGopherAndPrivate.extractSessionToken(req.headers), canonicalAddress)) {
                        writeJson(out, 403, JSONObject().put("ok", false).put("error", "Private container").put("scope", "target-only").put("canonicalAddress", canonicalAddress), headOnly = headOnly)
                        return
                    }
                    serveLocalGopher(out, subPath, req.query, headOnly)
                    return
                }
                val remote = GarlicPeerTransport.fetchRemoteGarlic(id, req.method, fullSub, req.headers, req.body, service = "gopher")
                val ct = remote.headers["content-type"] ?: "text/plain; charset=utf-8"
                writeResponse(
                    out, remote.statusCode, ct, remote.body,
                    extraHeaders = mapOf(
                        "X-Elysium-DNIS-Verified" to remote.verified.toString(),
                        "X-Elysium-DNIS-Node-Address" to id,
                        "X-Elysium-DNIS-Garlic-Hops" to remote.relayedHops.toString(),
                    ),
                    headOnly = headOnly,
                )
            }
            req.pathname.startsWith("/dnis/") -> {
                val rest = req.pathname.removePrefix("/dnis/")
                val id = DnisAddress.normalizeCanonicalKey(URLDecoder.decode(rest.substringBefore("/"), "UTF-8"))
                val subPath = if (rest.contains("/")) "/" + rest.substringAfter("/") else "/"
                val fullSub = if (req.query.isNotEmpty()) subPath + "?" + req.query else subPath
                val isLocal = DnisAddress.sameCanonical(id, canonicalAddress) || DnisAddress.sameCanonical(id, DnisRuntime.onboarding?.distributedId)
                if (isLocal) {
                    if (subPath == "/.well-known/elysium-role.json" || subPath == "/.well-known/elysium-container-role.json") {
                        val rec = activeRoleRecord
                        if (rec == null || !roleVerified) {
                            writeJson(out, 404, JSONObject().put("ok", false).put("error", "Verified container role not available"), headOnly = headOnly)
                        } else {
                            val env = JSONObject().put("ok", true).put("roleRecord", rec).put("record", rec).put("roleVerified", roleVerified)
                            writeJson(out, 200, env, headOnly = headOnly)
                        }
                        return
                    }
                    if (subPath == "/.well-known/elysium-zktls-cert.json") {
                        val cert = localZkTlsCert
                        if (cert == null) {
                            writeJson(out, 404, JSONObject().put("ok", false).put("error", "ZK-TLS certificate not yet minted"), headOnly = headOnly)
                        } else {
                            val cj = DnisZkTls.toJson(cert)
                            val env = JSONObject().put("ok", true).put("certificate", cj).put("cert", cj).put("roleVerified", roleVerified)
                            activeRoleRecord?.let { env.put("roleRecord", it) }
                            writeJson(out, 200, env, headOnly = headOnly)
                        }
                        return
                    }
                    if (!roleVerified) {
                        writeJson(out, 503, JSONObject().put("ok", false).put("error", "Container role verification failed (fail-closed for this container only)").put("scope", "target-only"))
                        return
                    }
                    if (isPrivateContainer()) {
                        val token = DnisGopherAndPrivate.extractSessionToken(req.headers)
                        if (!DnisGopherAndPrivate.validateSessionToken(token, canonicalAddress)) {
                            val wantsJson = req.headers["accept"]?.contains("application/json", ignoreCase = true) == true
                            if (wantsJson) {
                                writeJson(out, 403, JSONObject().put("ok", false).put("error", "Private container").put("scope", "target-only").put("canonicalAddress", canonicalAddress))
                            } else {
                                writeResponse(out, 403, "text/html; charset=utf-8", DnisGopherAndPrivate.renderPrivateBlockedHtml(canonicalAddress).toByteArray(Charsets.UTF_8), headOnly = headOnly)
                            }
                            return
                        }
                        val html = DnisGopherAndPrivate.renderOwnerPrivateViewerHtml(
                            canonicalAddress, containerMode, false,
                            "Android sandbox does not ship an X11/Xvfb VNC server; connect to a Linux/macOS/Windows container host or Termux X11 session for live VNC framebuffer streaming.",
                        )
                        val verifiedLocal = signAndVerifyLocalResponse(canonicalAddress, req.method, fullSub, 200, html.toByteArray(Charsets.UTF_8))
                        writeResponse(
                            out, 200, "text/html; charset=utf-8", html.toByteArray(Charsets.UTF_8),
                            extraHeaders = mapOf(
                                "X-Elysium-DNIS-Verified" to verifiedLocal.toString(),
                                "X-Elysium-DNIS-Node-Address" to canonicalAddress,
                                "X-Elysium-DNIS-Container-Mode" to containerMode,
                                "X-Elysium-DNIS-Visibility" to visibility,
                            ),
                            headOnly = headOnly,
                        )
                        return
                    }
                    if (containerMode == "irc-forum" && services.containsKey("irc")) {
                        proxyToIrc(req, "http://127.0.0.1:" + boundIrcPort + fullSub, out, socket)
                        return
                    }
                    val html = renderLocalSiteHtml(id)
                    val bytes = html.toByteArray(Charsets.UTF_8)
                    val verifiedLocal = signAndVerifyLocalResponse(canonicalAddress, req.method, fullSub, 200, bytes)
                    writeResponse(
                        out,
                        200,
                        "text/html; charset=utf-8",
                        bytes,
                        extraHeaders = mapOf(
                            "X-Elysium-DNIS-Verified" to verifiedLocal.toString(),
                            "X-Elysium-DNIS-View-Only" to "true",
                            "X-Elysium-DNIS-Node-Address" to id,
                            "X-Elysium-DNIS-Container-Mode" to containerMode,
                            "X-Elysium-DNIS-Visibility" to visibility,
                            "X-Elysium-DNIS-Handshake" to "ml-kem-768+x25519+ml-dsa-65",
                        ),
                        headOnly = headOnly,
                    )
                    return
                }
                val remote = GarlicPeerTransport.fetchRemoteGarlic(id, req.method, fullSub, req.headers, req.body, service = "site")
                val ct = remote.headers["content-type"] ?: "application/json; charset=utf-8"
                writeResponse(
                    out,
                    remote.statusCode,
                    ct,
                    remote.body,
                    extraHeaders = mapOf(
                        "X-Elysium-DNIS-Verified" to remote.verified.toString(),
                        "X-Elysium-DNIS-Node-Address" to id,
                        "X-Elysium-DNIS-Handshake" to GarlicPeerTransport.HYBRID_HANDSHAKE_MODE,
                        "X-Elysium-DNIS-Garlic-Hops" to remote.relayedHops.toString(),
                    ),
                    headOnly = headOnly,
                )
            }
            else -> writeJson(out, 404, JSONObject().put("ok", false).put("error", "Use /health, /api/..., /dnis/<label.id>/, /dnis-gopher/<label.id>/, /dnis-private/<label.id>/, or /dnis-irc/<label.id>/"))
        }
    }

    private fun proxyToIrc(req: HttpReq, targetUrl: String, out: OutputStream, clientSocket: Socket) {
        var conn: HttpURLConnection? = null
        try {
            conn = (URL(targetUrl).openConnection() as HttpURLConnection).apply {
                requestMethod = req.method
                connectTimeout = 3000
                readTimeout = if (req.pathname.endsWith("/api/events")) 0 else 10000
                instanceFollowRedirects = false
                req.headers["content-type"]?.let { setRequestProperty("Content-Type", it) }
            }
            if (req.body.isNotEmpty() && (req.method == "POST" || req.method == "PUT")) {
                conn.doOutput = true
                conn.outputStream.use { it.write(req.body) }
            }
            val status = conn.responseCode
            val ct = conn.contentType ?: "application/octet-stream"
            val isSse = ct.lowercase().contains("text/event-stream")
            if (isSse) {
                clientSocket.soTimeout = 0
                val hdr = "HTTP/1.1 " + status + " OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\nX-Elysium-DNIS-Verified: true\r\n\r\n"
                out.write(hdr.toByteArray(Charsets.UTF_8))
                out.flush()
                val stream = conn.inputStream
                val buf = ByteArray(1024)
                while (running.get()) {
                    val n = stream.read(buf)
                    if (n < 0) break
                    out.write(buf, 0, n)
                    out.flush()
                }
            } else {
                val stream = if (status >= 400) conn.errorStream else conn.inputStream
                val bytes = stream?.readBytes() ?: ByteArray(0)
                writeResponse(
                    out,
                    status,
                    ct,
                    bytes,
                    extraHeaders = mapOf("X-Elysium-DNIS-Verified" to "true"),
                    headOnly = req.method == "HEAD",
                )
            }
        } catch (e: Exception) {
            writeJson(out, 502, JSONObject().put("ok", false).put("error", "IRC upstream unreachable: " + (e.message ?: "error")))
        } finally {
            conn?.disconnect()
        }
    }

    private fun renderLocalSiteHtml(id: String): String {
        return "<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>ElysiumX² DNIS · " + id + "</title><style>body{font-family:system-ui,sans-serif;background:#101318;color:#E8EAED;margin:0;padding:24px;max-width:720px}code{background:#1B2028;padding:2px 6px;border-radius:4px}</style></head><body><h1>It works! — ElysiumX² DNIS Node</h1><p>Live default view-only network page served by the in-app Android DNIS daemon on <code>127.0.0.1:" + boundGatewayPort + "</code>.</p><p>Node address: <code>dnis://" + id + "</code></p><p>ZK Liveness Epoch: <code>" + zkLivenessEpoch + "</code> · Discoverable: <code>" + zkDiscoverable + "</code></p></body></html>"
    }

    fun advertisedPeerEndpoint(): String = "http://127.0.0.1:" + boundPeerPort

    private fun subProtocolsCanonicalJson(): String =
        "{\"site\":true,\"irc\":" + services.containsKey("irc") + ",\"gopher\":true}"

    private fun containerInstanceId(): String = "android-" + canonicalAddress

    private fun computeRegistrationTokenFingerprint(): String = DnisCrypto.hex(
        DnisCrypto.domainHash(
            "ElysiumX2/DNIS/RegistrationFingerprint/v2",
            canonicalAddress,
            containerInstanceId(),
            subProtocolsCanonicalJson(),
            edPubPem,
            mlDsaPubHex,
            DnisGenesis.GENESIS_ANCHOR_HEX,
        ),
    )

    /** Signed container registration token (elysiumx2-dnis-registration-token/2) for cross-node /dnis-peer/ping interop. */
    fun issueRegistrationToken(pingNonce: String): JSONObject {
        val now = System.currentTimeMillis()
        val expiresAt = now + 5 * 60_000L
        val subJson = subProtocolsCanonicalJson()
        val handshakeMode = "hybrid-pq-x25519-mlkem768-ed25519-mldsa65"
        val identitySource = "android-in-app-daemon"
        val ts = DnisCrypto.domainHash(
            "ElysiumX2/DNIS/ContainerRegistrationToken/v1",
            canonicalAddress,
            containerInstanceId(),
            subJson,
            handshakeMode,
            identitySource,
            edPubPem,
            mlDsaPubHex,
            DnisGenesis.GENESIS_ANCHOR_HEX,
            now.toString(),
            expiresAt.toString(),
            pingNonce,
        )
        return JSONObject()
            .put("schema", "elysiumx2-dnis-registration-token/2")
            .put("canonicalAddress", canonicalAddress)
            .put("containerInstanceId", containerInstanceId())
            .put("subProtocols", JSONObject().put("site", true).put("irc", services.containsKey("irc")).put("gopher", true))
            .put("handshakeMode", handshakeMode)
            .put("identitySource", identitySource)
            .put("daemonClassicalPublicKeyPem", edPubPem)
            .put("daemonPqcPublicKeyHex", mlDsaPubHex)
            .put("genesisAnchorHex", DnisGenesis.GENESIS_ANCHOR_HEX)
            .put("issuedAt", now)
            .put("expiresAt", expiresAt)
            .put("pingNonce", pingNonce)
            .put("signature", signHybridMlDsa65(ts))
    }

    fun buildSignedLeaseRecord(): JSONObject {
        return GarlicPeerTransport.buildSignedLeaseRecord(
            distributedId = canonicalAddress,
            edPubPem = edPubPem,
            edPriv = edPriv!!,
            pqcPubHex = mlDsaPubHex,
            advertisedEndpoint = advertisedPeerEndpoint(),
            zkDiscoverable = zkDiscoverable,
            regTokenFp = registrationTokenFingerprint,
            ircHostAddress = ircHostAddress,
            signFn = { msg -> signHybridMlDsa65(msg) },
        )
    }

    fun syncPeer(endpoint: String): Boolean {
        val selfDir = GarlicPeerTransport.buildPeerDirectory(buildSignedLeaseRecord(), advertisedPeerEndpoint())
        return GarlicPeerTransport.syncWithPeer(endpoint, selfDir, canonicalAddress) { distId, _ ->
            ipReplacementTable[distId] = syntheticIpFor(distId)
        }
    }

    private fun handlePeerConnection(socket: Socket) {
        val req = readHttpRequest(socket.getInputStream()) ?: return
        val out = socket.getOutputStream()
        when (req.pathname) {
            "/dnis-peer/gossip" -> {
                if (req.method != "POST") {
                    writeJson(out, 405, JSONObject().put("ok", false).put("error", "POST required"))
                    return
                }
                runCatching {
                    val incoming = JSONObject(String(req.body, Charsets.UTF_8))
                    GarlicPeerTransport.mergePeerDirectory(incoming, canonicalAddress) { distId, _ ->
                        ipReplacementTable[distId] = syntheticIpFor(distId)
                    }
                }
                val selfRec = if (zkDiscoverable || req.query.contains("invite=")) buildSignedLeaseRecord() else null
                val dir = GarlicPeerTransport.buildPeerDirectory(selfRec, advertisedPeerEndpoint())
                writeJson(out, 200, dir)
            }
            "/dnis-peer/ping" -> {
                val ping = runCatching { JSONObject(String(req.body, Charsets.UTF_8)) }.getOrNull() ?: JSONObject()
                val nonce = ping.optString("nonce", "")
                if (nonce.isEmpty()) {
                    writeJson(out, 400, JSONObject().put("ok", false).put("error", "Ping nonce required"))
                    return
                }
                writeJson(out, 200, JSONObject().put("ok", true).put("nonce", nonce).put("record", buildSignedLeaseRecord()).put("registrationToken", issueRegistrationToken(nonce)).put("advertisedEndpoint", advertisedPeerEndpoint()))
            }
            "/dnis-peer/garlic" -> {
                if (req.method != "POST") {
                    writeJson(out, 405, JSONObject().put("ok", false).put("error", "POST required"))
                    return
                }
                val hop = GarlicPeerTransport.localHop
                if (hop == null) {
                    writeJson(out, 503, JSONObject().put("ok", false).put("error", "Local garlic hop not initialized"))
                    return
                }
                try {
                    val env = JSONObject(String(req.body, Charsets.UTF_8))
                    val reqClove = GarlicPeerTransport.decryptGarlicEnvelope(env, hop.x25519PrivRaw, hop.mlKemPriv, "dnis-http-request")
                    val reqId = reqClove.getString("requestId")
                    val target = reqClove.getString("targetAddress")
                    val method = reqClove.optString("method", "GET").uppercase()
                    val path = reqClove.optString("path", "/")
                    val service = reqClove.optString("service", "site")
                    val replyPubPem = reqClove.getString("replyPublicKeyPem")
                    val replyMlKemHex = reqClove.getString("replyMlKemPublicKeyHex")
                    val reqHdrs = LinkedHashMap<String, String>()
                    reqClove.optJSONObject("headers")?.let { h -> for (k in h.keys()) reqHdrs[k] = h.optString(k, "") }
                    val reqBody = Base64.getDecoder().decode(reqClove.optString("bodyBase64", ""))

                    val isLocalSite = DnisAddress.sameCanonical(target, canonicalAddress) || DnisAddress.sameCanonical(target, DnisRuntime.onboarding?.distributedId)
                    val isLocalIrc = service == "irc" && (DnisAddress.sameCanonical(target, ircHostAddress) || DnisAddress.sameCanonical(target, canonicalAddress))
                    val isLocalGopher = service == "gopher" && isLocalSite

                    if (!isLocalSite && !isLocalIrc) {
                        // Multi-hop WAN garlic relay: NEVER re-sign as target; honor relayed.verified fail-closed (CRYPTO-GARLIC G5)
                        val prevHops = reqHdrs["x-dnis-relay-hops"]?.toIntOrNull() ?: 0
                        val relayed = GarlicPeerTransport.fetchRemoteGarlic(target, method, path, reqHdrs, reqBody, service = service, relayDepth = prevHops + 1, forcedRequestId = reqId)
                        if (!relayed.verified || relayed.signedClove == null) {
                            writeJson(out, 502, JSONObject().put("ok", false).put("error", "Relayed garlic response failed verification (fail-closed, not re-signed)").put("scope", "target-only"))
                            return
                        }
                        val encResp = GarlicPeerTransport.encryptGarlicEnvelope(relayed.signedClove.toString(), replyPubPem, replyMlKemHex, hop.hopId, "dnis-http-response:" + reqId)
                        writeJson(out, 200, encResp)
                        return
                    }

                    val respStatus: Int
                    val respHdrs = JSONObject()
                    val respBody: ByteArray
                    if (isLocalIrc) {
                        if (isPrivateContainer()) {
                            respStatus = 403
                            respHdrs.put("content-type", "application/json; charset=utf-8")
                            respBody = JSONObject().put("ok", false).put("error", "Private container").put("scope", "target-only").put("canonicalAddress", canonicalAddress).toString().toByteArray(Charsets.UTF_8)
                        } else {
                        val ircSvc = services["irc"]
                        if (ircSvc == null) {
                            respStatus = 404
                            respHdrs.put("content-type", "application/json; charset=utf-8")
                            respBody = JSONObject().put("ok", false).put("error", "No local IRC container registered").toString().toByteArray(Charsets.UTF_8)
                        } else {
                            val c = (URL(ircSvc.endpoint + path).openConnection() as HttpURLConnection).apply {
                                requestMethod = method; connectTimeout = 3000; readTimeout = 8000
                            }
                            if (reqBody.isNotEmpty() && (method == "POST" || method == "PUT")) {
                                c.doOutput = true; c.outputStream.use { it.write(reqBody) }
                            }
                            respStatus = c.responseCode
                            respHdrs.put("content-type", c.contentType ?: "application/octet-stream")
                            respBody = (if (respStatus >= 400) c.errorStream else c.inputStream)?.readBytes() ?: ByteArray(0)
                            c.disconnect()
                        }
                        }
                    } else if (isLocalGopher) {
                        if (isPrivateContainer()) {
                            respStatus = 403
                            respHdrs.put("content-type", "application/json; charset=utf-8")
                            respBody = JSONObject().put("ok", false).put("error", "Private container").put("scope", "target-only").put("canonicalAddress", canonicalAddress).toString().toByteArray(Charsets.UTF_8)
                        } else {
                            val sDir = siteDirectory() ?: File(System.getProperty("java.io.tmpdir"), "elysium-site").apply { mkdirs() }
                            val sub = path.substringBefore("?")
                            val q = path.substringAfter("?", "")
                            if (sub == "/search" || sub.startsWith("/search\t")) {
                                val term = if (sub.startsWith("/search\t")) sub.substringAfter("\t") else URLDecoder.decode(q.removePrefix("q="), "UTF-8")
                                val menu = DnisGopherAndPrivate.formatRfc1436Menu(DnisGopherAndPrivate.searchLocalSite(sDir, canonicalAddress, term))
                                respStatus = 200
                                respHdrs.put("content-type", "text/plain; charset=utf-8")
                                respBody = menu.toByteArray(Charsets.UTF_8)
                            } else if (!DnisGopherAndPrivate.isSafeSelector(sub)) {
                                respStatus = 403
                                respHdrs.put("content-type", "application/json; charset=utf-8")
                                respBody = JSONObject().put("ok", false).put("error", "Forbidden gopher selector").toString().toByteArray(Charsets.UTF_8)
                            } else {
                                val clean = sub.removePrefix("/")
                                val targetFile = if (clean.isEmpty()) sDir else File(sDir, clean)
                                val canonRoot = runCatching { sDir.canonicalPath }.getOrDefault(sDir.absolutePath)
                                val canonTarget = runCatching { targetFile.canonicalPath }.getOrDefault("")
                                if (!DnisGopherAndPrivate.isContainedIn(canonRoot, canonTarget) || !targetFile.exists()) {
                                    respStatus = 404
                                    respHdrs.put("content-type", "application/json; charset=utf-8")
                                    respBody = JSONObject().put("ok", false).put("error", "Gopher selector not found").toString().toByteArray(Charsets.UTF_8)
                                } else if (targetFile.isDirectory) {
                                    val menu = DnisGopherAndPrivate.formatRfc1436Menu(DnisGopherAndPrivate.listSiteEntries(sDir, canonicalAddress, sub))
                                    respStatus = 200
                                    respHdrs.put("content-type", "text/plain; charset=utf-8")
                                    respBody = menu.toByteArray(Charsets.UTF_8)
                                } else {
                                    respStatus = 200
                                    respHdrs.put("content-type", if (targetFile.extension.lowercase() in listOf("html", "htm")) "text/html; charset=utf-8" else "text/plain; charset=utf-8")
                                    respBody = targetFile.readBytes()
                                }
                            }
                        }
                    } else if (path.substringBefore("?") == "/.well-known/elysium-role.json" || path.substringBefore("?") == "/.well-known/elysium-container-role.json") {
                        val rec = activeRoleRecord
                        if (rec == null || !roleVerified) {
                            respStatus = 404
                            respHdrs.put("content-type", "application/json; charset=utf-8")
                            respBody = JSONObject().put("ok", false).put("error", "Verified container role not available").toString().toByteArray(Charsets.UTF_8)
                        } else {
                            respStatus = 200
                            respHdrs.put("content-type", "application/json; charset=utf-8")
                            val env = JSONObject().put("ok", true).put("roleRecord", rec).put("record", rec).put("roleVerified", roleVerified)
                            respBody = env.toString().toByteArray(Charsets.UTF_8)
                        }
                    } else if (path.substringBefore("?") == "/.well-known/elysium-zktls-cert.json") {
                        val cert = localZkTlsCert
                        if (cert == null) {
                            respStatus = 404
                            respHdrs.put("content-type", "application/json; charset=utf-8")
                            respBody = JSONObject().put("ok", false).put("error", "ZK-TLS cert not available").toString().toByteArray(Charsets.UTF_8)
                        } else {
                            respStatus = 200
                            respHdrs.put("content-type", "application/json; charset=utf-8")
                            val cj = DnisZkTls.toJson(cert)
                            val env = JSONObject().put("ok", true).put("certificate", cj).put("cert", cj).put("roleVerified", roleVerified)
                            activeRoleRecord?.let { env.put("roleRecord", it) }
                            respBody = env.toString().toByteArray(Charsets.UTF_8)
                        }
                    } else if (isPrivateContainer()) {
                        // Remote garlic callers are NEVER owners of a private container (CONTRACT-v2 §6.1)
                        respStatus = 403
                        respHdrs.put("content-type", "application/json; charset=utf-8")
                        respBody = JSONObject().put("ok", false).put("error", "Private container").put("scope", "target-only").put("canonicalAddress", canonicalAddress).toString().toByteArray(Charsets.UTF_8)
                    } else {
                        respStatus = 200
                        respHdrs.put("content-type", "text/html; charset=utf-8")
                        respBody = renderLocalSiteHtml(canonicalAddress).toByteArray(Charsets.UTF_8)
                    }
                    val unsignedResp = JSONObject()
                        .put("requestId", reqId)
                        .put("distributedId", if (isLocalIrc) target else canonicalAddress)
                        .put("method", method)
                        .put("path", path)
                        .put("statusCode", respStatus)
                        .put("headers", respHdrs)
                        .put("bodyBase64", Base64.getEncoder().encodeToString(respBody))
                        .put("timestamp", System.currentTimeMillis())
                        .put("classicalPublicKeyPem", edPubPem)
                        .put("pqcPublicKeyHex", mlDsaPubHex)
                    val sig = signHybridMlDsa65(GarlicPeerTransport.canonicalResponseTranscript(unsignedResp))
                    unsignedResp.put("signature", sig)
                    val encResp = GarlicPeerTransport.encryptGarlicEnvelope(unsignedResp.toString(), replyPubPem, replyMlKemHex, hop.hopId, "dnis-http-response:" + reqId)
                    writeJson(out, 200, encResp)
                } catch (e: Exception) {
                    writeJson(out, 400, JSONObject().put("ok", false).put("error", e.message ?: "Garlic decrypt failed"))
                }
            }
            "/health", "/gossip" -> writeJson(out, 200, JSONObject().put("ok", true).put("service", "dnis-peer").put("peerCard", buildSignedPeerCard()))
            else -> writeJson(out, 404, JSONObject().put("ok", false).put("error", "Use /health or /gossip"))
        }
    }

    private fun handleIrcConnection(socket: Socket) {
        val req = readHttpRequest(socket.getInputStream()) ?: return
        val out = socket.getOutputStream()
        val headOnly = req.method == "HEAD"

        if ((req.pathname == "/health" || req.pathname.startsWith("/api/")) && !isLoopbackControlAllowed(req.headers)) {
            writeJson(out, 403, JSONObject().put("ok", false).put("error", "Forbidden: loopback Host/Origin required"))
            return
        }

        when {
            req.pathname == "/health" && (req.method == "GET" || headOnly) -> {
                val totalFileBytes = ircFiles.values.sumOf { it.bytes.size }
                writeJson(
                    out,
                    200,
                    JSONObject()
                        .put("ok", true)
                        .put("service", "dnis-irc")
                        .put("version", VERSION)
                        .put("ircNetworkId", ircHostAddress)
                        .put("hostAddress", "elysium-irc://" + ircHostAddress)
                        .put("sessionHash", ircSessionHash)
                        .put("registeredWithRouter", running.get() && ircRegisteredWithRouter && services.containsKey("irc"))
                        .put("volatileFilesCount", ircFiles.size)
                        .put("volatileFilesBytes", totalFileBytes)
                        .put("contractVersion", 2)
                        .put("containerRole", "irc-forum")
                        .put("containerMode", "irc-forum")
                        .put("visibility", visibility)
                        .put("roleVerified", roleVerified)
                        .put("roleRecordDigestHex", roleRecordDigestHex)
                        .put("mlDsaEnabled", true),
                    headOnly = headOnly,
                )
            }
            req.pathname == "/api/dnis-service" -> {
                writeJson(
                    out,
                    200,
                    JSONObject()
                        .put("ok", true)
                        .put("service", "irc")
                        .put("protocol", "elysium-irc")
                        .put("ircNetworkId", ircNetworkId)
                        .put("hostAddress", ircHostAddress)
                        .put("endpoint", "http://127.0.0.1:" + boundIrcPort)
                        .put("sessionHash", ircSessionHash),
                )
            }
            req.pathname == "/api/dnis-router-status" -> {
                writeJson(
                    out,
                    200,
                    JSONObject()
                        .put("ok", true)
                        .put("registered", ircRegisteredWithRouter)
                        .put("routerUrl", "http://127.0.0.1:" + boundGatewayPort),
                )
            }
            req.pathname == "/api/identity" -> {
                writeJson(out, 200, JSONObject().put("ok", true).put("ircNetworkId", ircNetworkId).put("hostAddress", ircHostAddress).put("sessionHash", ircSessionHash))
            }
            req.pathname == "/api/join" && req.method == "POST" -> {
                val j = runCatching { JSONObject(String(req.body, Charsets.UTF_8)) }.getOrNull()
                val ch = j?.optString("channel", "")?.trim().orEmpty().let { if (it.startsWith("#")) it else "#" + it }
                if (ch.length < 2) { writeJson(out, 400, JSONObject().put("ok", false).put("error", "channel required")); return }
                if (!ircChannels.contains(ch)) ircChannels.add(ch)
                writeJson(out, 200, JSONObject().put("ok", true).put("channel", ch).put("channels", JSONArray(ircChannels)))
            }
            req.pathname == "/api/part" && req.method == "POST" -> {
                val j = runCatching { JSONObject(String(req.body, Charsets.UTF_8)) }.getOrNull()
                val ch = j?.optString("channel", "")?.trim().orEmpty()
                if (ch != "#general") ircChannels.remove(ch)
                writeJson(out, 200, JSONObject().put("ok", true).put("channels", JSONArray(ircChannels)))
            }
            req.pathname == "/api/reactions" && req.method == "POST" -> {
                val j = runCatching { JSONObject(String(req.body, Charsets.UTF_8)) }.getOrNull() ?: JSONObject()
                broadcastSse("reaction", j.toString())
                writeJson(out, 200, JSONObject().put("ok", true))
            }
            req.pathname == "/api/host/challenge" && req.method == "GET" -> {
                val ch = DnisCrypto.hex(DnisCrypto.randomBytes(24))
                ircChallenges[ch] = System.currentTimeMillis()
                writeJson(out, 200, JSONObject().put("ok", true).put("challenge", ch).put("ircNetworkId", ircNetworkId))
            }
            req.pathname == "/api/host/auth" && req.method == "POST" -> {
                val j = runCatching { JSONObject(String(req.body, Charsets.UTF_8)) }.getOrNull()
                val ch = j?.optString("challenge", "") ?: ""
                val sigB64 = j?.optString("signatureBase64", "") ?: ""
                if (ch.isEmpty() || !ircChallenges.containsKey(ch) || sigB64.isEmpty()) {
                    writeJson(out, 403, JSONObject().put("ok", false).put("error", "Valid signed root-certificate challenge required"))
                    return
                }
                val ok = runCatching { DnisCrypto.ed25519Verify(DnisCrypto.utf8(ch), DnisCrypto.unb64(sigB64), DnisCrypto.ed25519PublicFromPem(edPubPem)) }.getOrDefault(false)
                ircChallenges.remove(ch)
                if (!ok) { writeJson(out, 403, JSONObject().put("ok", false).put("error", "Invalid root-certificate signature")); return }
                writeJson(out, 200, JSONObject().put("ok", true).put("role", "sole-root-host-admin"))
            }
            req.pathname == "/api/admin/recovery" && req.method == "GET" -> {
                writeJson(out, 200, JSONObject().put("ok", true).put("autoRecovery", ircAutoRecovery).put("hasSnapshot", ircSavedSnapshot != null))
            }
            req.pathname == "/api/admin/auto-recovery" && req.method == "POST" -> {
                val j = runCatching { JSONObject(String(req.body, Charsets.UTF_8)) }.getOrNull()
                ircAutoRecovery = j?.optBoolean("enabled", false) ?: false
                writeJson(out, 200, JSONObject().put("ok", true).put("autoRecovery", ircAutoRecovery))
            }
            req.pathname == "/api/admin/save-snapshot" && req.method == "POST" -> {
                val arr = JSONArray()
                for (m in ircMessages) arr.put(JSONObject().put("id", m.id).put("channel", m.channel).put("sender", m.sender).put("body", m.body).put("atMs", m.atMs))
                ircSavedSnapshot = JSONObject().put("ircNetworkId", ircNetworkId).put("messages", arr).toString()
                writeJson(out, 200, JSONObject().put("ok", true).put("savedMessages", arr.length()))
            }
            req.pathname == "/api/admin/restore-snapshot" && req.method == "POST" -> {
                val snap = ircSavedSnapshot?.let { runCatching { JSONObject(it) }.getOrNull() }
                if (snap == null) { writeJson(out, 404, JSONObject().put("ok", false).put("error", "No saved snapshot")); return }
                val arr = snap.optJSONArray("messages") ?: JSONArray()
                ircMessages.clear()
                for (i in 0 until arr.length()) {
                    val m = arr.getJSONObject(i)
                    ircMessages.add(IrcMessage(m.getString("id"), m.getString("channel"), m.getString("sender"), m.getString("body"), m.getLong("atMs")))
                }
                writeJson(out, 200, JSONObject().put("ok", true).put("restoredMessages", ircMessages.size))
            }
            req.pathname == "/api/admin/clear-snapshot" && req.method == "POST" -> {
                ircSavedSnapshot = null
                writeJson(out, 200, JSONObject().put("ok", true))
            }
            req.pathname == "/api/admin/export-chat" && req.method == "GET" -> {
                val arr = JSONArray()
                for (m in ircMessages) arr.put(JSONObject().put("id", m.id).put("channel", m.channel).put("sender", m.sender).put("body", m.body).put("atMs", m.atMs))
                writeJson(out, 200, JSONObject().put("ok", true).put("ircNetworkId", ircNetworkId).put("sessionHash", ircSessionHash).put("messages", arr))
            }
            req.pathname == "/api/channels" -> {
                writeJson(out, 200, JSONObject().put("ok", true).put("channels", JSONArray(ircChannels)))
            }
            req.pathname == "/api/messages" && req.method == "GET" -> {
                val arr = JSONArray()
                for (m in ircMessages) {
                    arr.put(JSONObject().put("id", m.id).put("channel", m.channel).put("sender", m.sender).put("body", m.body).put("atMs", m.atMs))
                }
                writeJson(out, 200, JSONObject().put("ok", true).put("messages", arr))
            }
            req.pathname == "/api/messages" && req.method == "POST" -> {
                val j = runCatching { JSONObject(String(req.body, Charsets.UTF_8)) }.getOrNull()
                val ch = j?.optString("channel", "#general")?.ifBlank { "#general" } ?: "#general"
                val sender = j?.optString("sender", "host")?.ifBlank { "host" } ?: "host"
                val text = j?.optString("body", "")?.trim().orEmpty()
                if (text.isEmpty()) {
                    writeJson(out, 400, JSONObject().put("ok", false).put("error", "Message body required"))
                    return
                }
                val msg = IrcMessage(UUID.randomUUID().toString(), ch, sender, text.take(4000), System.currentTimeMillis())
                ircMessages.add(msg)
                if (ircMessages.size > 500) ircMessages.removeAt(0)
                val payload = JSONObject().put("id", msg.id).put("channel", msg.channel).put("sender", msg.sender).put("body", msg.body).put("atMs", msg.atMs)
                broadcastSse("message", payload.toString())
                writeJson(out, 201, JSONObject().put("ok", true).put("message", payload))
            }
            req.pathname == "/api/files" && req.method == "GET" -> {
                val arr = JSONArray()
                for (f in ircFiles.values) {
                    arr.put(JSONObject().put("id", f.id).put("name", f.name).put("mime", f.mime).put("size", f.bytes.size).put("sha256", f.sha256))
                }
                writeJson(out, 200, JSONObject().put("ok", true).put("files", arr))
            }
            req.pathname == "/api/files" && req.method == "POST" -> {
                val j = runCatching { JSONObject(String(req.body, Charsets.UTF_8)) }.getOrNull()
                val name = j?.optString("name", "file.bin")?.take(128) ?: "file.bin"
                val mime = j?.optString("mime", "application/octet-stream") ?: "application/octet-stream"
                val b64 = j?.optString("dataBase64", "") ?: ""
                val bytes = runCatching { Base64.getDecoder().decode(b64) }.getOrNull()
                if (bytes == null || bytes.isEmpty()) {
                    writeJson(out, 400, JSONObject().put("ok", false).put("error", "Valid dataBase64 required"))
                    return
                }
                if (bytes.size > MAX_VOLATILE_FILE_BYTES) {
                    writeJson(out, 413, JSONObject().put("ok", false).put("error", "File exceeds 10 MB volatile session limit"))
                    return
                }
                val currentTotal = ircFiles.values.sumOf { it.bytes.size }
                if (currentTotal + bytes.size > MAX_VOLATILE_SESSION_BYTES) {
                    writeJson(out, 413, JSONObject().put("ok", false).put("error", "Volatile session 100 MB cap reached"))
                    return
                }
                val id = UUID.randomUUID().toString()
                val sha = DnisCrypto.hex(DnisCrypto.sha256(bytes))
                val vf = VolatileFile(id, name, mime, sha, bytes, System.currentTimeMillis())
                ircFiles[id] = vf
                val meta = JSONObject().put("id", id).put("name", name).put("size", bytes.size).put("sha256", sha)
                broadcastSse("file", meta.toString())
                writeJson(out, 201, JSONObject().put("ok", true).put("file", meta))
            }
            req.pathname.startsWith("/api/files/") && req.method == "GET" -> {
                val id = req.pathname.removePrefix("/api/files/")
                val vf = ircFiles[id]
                if (vf == null) {
                    writeJson(out, 404, JSONObject().put("ok", false).put("error", "Volatile file not found"))
                    return
                }
                val safeName = vf.name.replace("\"", "")
                writeResponse(
                    out,
                    200,
                    vf.mime,
                    vf.bytes,
                    extraHeaders = mapOf(
                        "Content-Disposition" to ("attachment; filename=\"" + safeName + "\""),
                        "X-Content-Type-Options" to "nosniff",
                    ),
                )
            }
            req.pathname == "/api/events" && req.method == "GET" -> {
                socket.soTimeout = 0
                val hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\n\r\n"
                out.write(hdr.toByteArray(Charsets.UTF_8))
                out.write(("event: ready\ndata: {\"sessionHash\":\"" + ircSessionHash + "\"}\n\n").toByteArray(Charsets.UTF_8))
                out.flush()
                ircSseClients.add(out)
                try {
                    while (running.get() && !socket.isClosed) {
                        Thread.sleep(15000)
                        out.write(": ping\n\n".toByteArray(Charsets.UTF_8))
                        out.flush()
                    }
                } catch (_: Exception) {
                } finally {
                    ircSseClients.remove(out)
                }
            }
            req.pathname == "/" || req.pathname == "/index.html" -> {
                writeResponse(out, 200, "text/html; charset=utf-8", renderIrcWebUi().toByteArray(Charsets.UTF_8), headOnly = headOnly)
            }
            else -> writeJson(out, 404, JSONObject().put("ok", false).put("error", "Not found"))
        }
    }

    private fun broadcastSse(event: String, jsonData: String) {
        val frame = ("event: " + event + "\ndata: " + jsonData + "\n\n").toByteArray(Charsets.UTF_8)
        for (client in ircSseClients) {
            try {
                client.write(frame)
                client.flush()
            } catch (_: Exception) {
                ircSseClients.remove(client)
            }
        }
    }

    private fun parseQueryParam(query: String, name: String): String? {
        if (query.isEmpty()) return null
        for (part in query.split("&")) {
            val kv = part.split("=", limit = 2)
            if (kv[0] == name) return runCatching { URLDecoder.decode(kv.getOrElse(1) { "" }, "UTF-8") }.getOrNull()
        }
        return null
    }

    /** Per-request Ed25519 + ML-DSA-65 signature check on local pages before claiming X-Elysium-DNIS-Verified: true. */
    private fun signAndVerifyLocalResponse(id: String, method: String, path: String, status: Int, body: ByteArray): Boolean {
        if (edPriv == null || mlDsaPriv == null || !roleVerified) return false
        return runCatching {
            val clove = JSONObject()
                .put("requestId", UUID.randomUUID().toString())
                .put("distributedId", id)
                .put("method", method.uppercase())
                .put("path", path)
                .put("statusCode", status)
                .put("headers", JSONObject().put("content-type", "text/html; charset=utf-8"))
                .put("bodyBase64", Base64.getEncoder().encodeToString(body))
                .put("timestamp", System.currentTimeMillis())
                .put("classicalPublicKeyPem", edPubPem)
                .put("pqcPublicKeyHex", mlDsaPubHex)
            val ts = GarlicPeerTransport.canonicalResponseTranscript(clove)
            val sig = signHybridMlDsa65(ts)
            verifyHybridMlDsa65(ts, sig)
        }.getOrDefault(false)
    }

    /** Verify local gopher content by checking the persisted role chain and signing and verifying the served bytes. */
    @Synchronized
    fun verifyLocalGopherContent(siteDir: File, node: String, path: String, body: ByteArray): Boolean {
        if (!running.get() || !roleVerified || edPriv == null || mlDsaPriv == null) return false
        if (node != canonicalAddress) return false
        return runCatching {
            val ownSite = dataDir?.let { File(it, "site") } ?: return false
            if (siteDir.canonicalFile != ownSite.canonicalFile) return false
            if (!GarlicPeerTransport.verifySiteIdentityBinding(node, edPubPem, mlDsaPubHex)) return false
            val dir = dataDir ?: return false
            val diskRole = JSONObject(File(dir, "container-role.json").readText(Charsets.UTF_8))
            val diskChain = JSONArray(File(dir, "container-role-chain.json").readText(Charsets.UTF_8))
            val chain = verifyLocalRoleChain(diskChain, diskRole, dir)
            if (!chain.valid || chain.recordDigestHex != roleRecordDigestHex) return false
            signAndVerifyLocalResponse(node, "GET", path, 200, body)
        }.getOrDefault(false)
    }

    private fun serveLocalGopher(out: OutputStream, subPath: String, query: String, headOnly: Boolean) {
        val sDir = siteDirectory() ?: File(System.getProperty("java.io.tmpdir"), "elysium-site").apply { mkdirs() }
        if (subPath == "/search" || subPath.startsWith("/search\t")) {
            val q = if (subPath.startsWith("/search\t")) subPath.substringAfter("\t") else (parseQueryParam(query, "q") ?: URLDecoder.decode(query, "UTF-8"))
            val agg = DnisGopherAndPrivate.aggregatedSearch(sDir, canonicalAddress, q, gopherRelayEnabled)
            val menu = agg.optString("gopherMenu", ".\r\n")
            writeResponse(out, 200, "text/plain; charset=utf-8", menu.toByteArray(Charsets.UTF_8), extraHeaders = mapOf("X-Elysium-DNIS-Verified" to verifyLocalGopherContent(sDir, canonicalAddress, "/dnis-gopher/" + canonicalAddress + "/search", menu.toByteArray(Charsets.UTF_8)).toString(), "X-Elysium-DNIS-Node-Address" to canonicalAddress), headOnly = headOnly)
            return
        }
        if (!DnisGopherAndPrivate.isSafeSelector(subPath)) {
            writeJson(out, 403, JSONObject().put("ok", false).put("error", "Forbidden gopher selector"), headOnly = headOnly)
            return
        }
        val clean = subPath.removePrefix("/")
        val file = if (clean.isEmpty()) sDir else File(sDir, clean)
        val canonRoot = runCatching { sDir.canonicalPath }.getOrDefault(sDir.absolutePath)
        val canonFile = runCatching { file.canonicalPath }.getOrDefault("")
        if (!DnisGopherAndPrivate.isContainedIn(canonRoot, canonFile) || !file.exists()) {
            writeJson(out, 404, JSONObject().put("ok", false).put("error", "Gopher selector not found"), headOnly = headOnly)
            return
        }
        if (file.isDirectory) {
            val menu = DnisGopherAndPrivate.formatRfc1436Menu(DnisGopherAndPrivate.listSiteEntries(sDir, canonicalAddress, subPath))
            writeResponse(out, 200, "text/plain; charset=utf-8", menu.toByteArray(Charsets.UTF_8), extraHeaders = mapOf("X-Elysium-DNIS-Verified" to verifyLocalGopherContent(sDir, canonicalAddress, "/dnis-gopher/" + canonicalAddress + subPath, menu.toByteArray(Charsets.UTF_8)).toString(), "X-Elysium-DNIS-Node-Address" to canonicalAddress), headOnly = headOnly)
            return
        }
        val ct = if (file.extension.lowercase() in listOf("html", "htm")) "text/html; charset=utf-8" else "text/plain; charset=utf-8"
        writeResponse(out, 200, ct, file.readBytes(), extraHeaders = mapOf("X-Elysium-DNIS-Verified" to verifyLocalGopherContent(sDir, canonicalAddress, "/dnis-gopher/" + canonicalAddress + subPath, file.readBytes()).toString(), "X-Elysium-DNIS-Node-Address" to canonicalAddress), headOnly = headOnly)
    }

    private fun renderIrcWebUi(): String = """
<!doctype html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>
<title>ElysiumX² DNIS IRC</title><style>
body{font-family:system-ui,sans-serif;background:#101318;color:#E8EAED;margin:0;padding:12px}
.card{background:#181D24;border:1px solid #2A3240;border-radius:10px;padding:12px;margin-bottom:10px}
#log{min-height:180px;max-height:320px;overflow-y:auto;font-size:14px}
.msg{padding:6px 0;border-bottom:1px solid #252C36;word-break:break-word}.msg a{color:#7AB8FF;text-decoration:underline}
.emoji-bar{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:8px}.emoji-btn{background:#222936;border:1px solid #303846;border-radius:6px;padding:4px 8px;font-size:16px;cursor:pointer}
.admin-bar{display:flex;flex-wrap:wrap;gap:8px;margin-top:8px}
input,button{padding:10px;border-radius:8px;border:1px solid #303846;background:#101318;color:#E8EAED;font-size:14px}
button.primary{background:#1F8A3B;border:none;font-weight:600;cursor:pointer}button.secondary{background:#222936;cursor:pointer}.muted{color:#9AA0A6;font-size:12px}</style></head><body>
<div class='card'><h2 style='margin:0 0 6px'>ElysiumX² DNIS IRC · <code>elysium-irc://$ircNetworkId.elysium</code></h2>
<p class='muted'>Volatile RAM-only session (<code>$ircSessionHash</code>). Files up to 10 MB (100 MB session cap) are lost on disconnect unless saved by the sole root-certificate host admin.</p>
<div class='admin-bar' id='host-admin'>
<button type='button' class='secondary' id='btn-save'>Save Snapshot (Host Only)</button>
<button type='button' class='secondary' id='btn-export'>Export Chat (Host Only)</button>
<button type='button' class='secondary' id='btn-autorec'>Toggle Auto-Recovery (Host Only)</button>
</div><p class='muted' id='admin-status'></p></div>
<div class='card'><div id='log'></div></div>
<div class='card'><div class='emoji-bar' id='emoji-bar'></div>
<form id='f'><input id='sender' value='host' style='width:90px'> <input id='body' placeholder='Message #general (links &amp; emojis supported)' style='width:55%'> <button type='submit' class='primary'>Send</button></form></div>
<script>
const log=document.getElementById('log');const bodyIn=document.getElementById('body');const adminSt=document.getElementById('admin-status');
const EMOJIS=['😀','😃','😄','😁','😆','😅','🤣','😂','🙂','😉','😊','😇','🥰','😍','🤩','😘','😋','😛','😜','🤪','🤨','🧐','🤓','😎','🥳','😏','😒','😞','😔','😟','😕','🙁','😣','😖','😫','😩','🥺','😢','😭','😤','😠','😡','🤬','🤯','😳','🥵','🥶','😱','😨','😰','😥','😓','🤗','🤔','🤭','🤫','🤥','😶','😐','😑','😬','🙄','😯','😦','😧','😮','😲','🥱','😴','🤤','😪','😵','🤐','🥴','🤢','🤮','🤧','😷','🤒','🤕','👍','👎','👏','🙌','👐','🤲','🤝','🙏','✌️','🤞','🤟','🤘','👌','🤏','👈','👉','👆','👇','☝️','✋','🤚','🖐️','🖖','👋','🤙','💪','❤️','🧡','💛','💚','💙','💜','🖤','🤍','🤎','💔','❣️','💕','💞','💓','💗','💖','💘','💝','🔥','✨','🌟','💫','💥','💯','🎉','🎊','🎈','🎁','🏆','🥇','🎯','✅','❌','⚠️','🚫','❓','❗','🔒','🔓','🔐','🔑','🗝️','🛡️','⚔️','🔧','🔨','⚙️','🔩','💻','🖥️','🖨️','⌨️','🖱️','💾','💿','📱','☎️','📞','📟','📠','📺','📻','🧭','⏱️','⏲️','⏰','⏳','📡','🔋','🔌','💡','🔦','🕯️','🌐','🗺️','🚀','🛸','✈️','🚗','🚢','⚓','🏠','🏢','🏥','🏦','📎','📌','📍','✂️','📁','📂','📄','📃','📑','📊','📈','📉','📝','✏️','✒️','🔍','🔎','📖','📚','📰','🗞️','💬','💭','🗯️','🔔','🔕','🎵','🎶','🎤','🎧','📷','📹','🎬','☕','🍵','🍺','🍕','🍔','🍎','🌈','☀️','🌙','⭐','⚡','❄️','🌊','🌍','🌱','🌲','🌸','🐱','🐶','🦊','🦁','🐼','🦉','🦋'];
const bar=document.getElementById('emoji-bar');EMOJIS.forEach(em=>{const b=document.createElement('button');b.type='button';b.className='emoji-btn';b.textContent=em;b.onclick=()=>{bodyIn.value+=(bodyIn.value?' ':'')+em;bodyIn.focus();};bar.appendChild(b);});
const URL_RE=/\b((?:https?|elysium|elysium-irc|dnis|gopher):\/\/[^\s<>"']+)/gi;
function appendTextWithLinks(el,text){let last=0;let m;URL_RE.lastIndex=0;while((m=URL_RE.exec(text))!==null){if(m.index>last)el.appendChild(document.createTextNode(text.slice(last,m.index)));const a=document.createElement('a');a.href=m[1];a.textContent=m[1];a.rel='noopener noreferrer';el.appendChild(a);last=m.index+m[1].length;}if(last<text.length)el.appendChild(document.createTextNode(text.slice(last)));}
function add(m){const d=document.createElement('div');d.className='msg';d.appendChild(document.createTextNode('['+m.channel+'] '+m.sender+': '));appendTextWithLinks(d,String(m.body||''));log.appendChild(d);log.scrollTop=log.scrollHeight;}
fetch('./api/messages').then(r=>r.json()).then(d=>(d.messages||[]).forEach(add)).catch(()=>{});
const es=new EventSource('./api/events');es.addEventListener('message',e=>{try{add(JSON.parse(e.data));}catch(_){}});
document.getElementById('f').onsubmit=e=>{e.preventDefault();const s=document.getElementById('sender');if(!bodyIn.value.trim())return;fetch('./api/messages',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({channel:'#general',sender:s.value||'host',body:bodyIn.value})}).then(()=>{bodyIn.value='';});};
async function hostChallenge(ep,extra){try{const cr=await fetch('./api/admin/challenge',{method:'POST'});const cj=await cr.json();const r=await fetch(ep,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(Object.assign({challenge:cj.challenge||cj.nonce||''},extra||{}))});const j=await r.json();adminSt.textContent=j.ok?('Host action OK: '+JSON.stringify(j).slice(0,120)):('Host auth required: '+(j.error||r.status));}catch(err){adminSt.textContent='Error: '+err;}}
document.getElementById('btn-save').onclick=()=>hostChallenge('./api/admin/save-snapshot');
document.getElementById('btn-export').onclick=()=>hostChallenge('./api/admin/export-chat');
let autoRec=false;document.getElementById('btn-autorec').onclick=()=>{autoRec=!autoRec;hostChallenge('./api/admin/auto-recovery',{enabled:autoRec});};
</script></body></html>
""".trimIndent()
}
