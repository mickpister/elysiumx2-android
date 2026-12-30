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
import java.security.PrivateKey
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
    @Volatile private var edPubPem: String = ""
    @Volatile private var edPriv: PrivateKey? = null
    @Volatile private var mlDsaPub: MLDSAPublicKeyParameters? = null
    @Volatile private var mlDsaPriv: MLDSAPrivateKeyParameters? = null
    @Volatile private var mlDsaPubHex: String = ""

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
        initIdentity(storageDir)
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
            services["irc"] = ServiceEntry("irc", "http://127.0.0.1:" + boundIrcPort, "elysium-irc", System.currentTimeMillis())
            ircRegisteredWithRouter = true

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
        running.set(false)
        scheduler?.shutdownNow()
        scheduler = null
        runCatching { gatewaySocket?.close() }
        runCatching { peerSocket?.close() }
        runCatching { ircSocket?.close() }
        gatewaySocket = null
        peerSocket = null
        ircSocket = null
        resetVolatileIrcSession()
        GarlicPeerTransport.clearPeers()
    }

    private fun initIdentity(storageDir: File) {
        val (edPub, edPrv) = DnisCrypto.generateEd25519()
        edPubPem = DnisCrypto.pem("PUBLIC KEY", edPub.encoded)
        edPriv = edPrv

        val gen = MLDSAKeyPairGenerator()
        gen.init(MLDSAKeyGenerationParameters(DnisCrypto.random, MLDSAParameters.ml_dsa_65))
        val kp = gen.generateKeyPair()
        mlDsaPub = kp.public as MLDSAPublicKeyParameters
        mlDsaPriv = kp.private as MLDSAPrivateKeyParameters
        mlDsaPubHex = ML_DSA_65_SPKI_PREFIX_HEX + DnisCrypto.hex(mlDsaPub!!.encoded)

        val nodeId = GarlicPeerTransport.deriveSiteNodeId(edPubPem, mlDsaPubHex)
        val ircId = DnisCrypto.base58Encode(DnisCrypto.domainHash("ElysiumX2/IrcHostId/v1", edPubPem, mlDsaPubHex)).take(14)
        val label = DnisRuntime.onboarding?.distributedId?.substringBefore(".")?.takeIf { it.isNotBlank() } ?: "mobile"
        canonicalAddress = label + "." + nodeId
        ircHostAddress = IrcWizard.sanitizeLabel(DnisRuntime.ircLabel) + "." + ircId
        ircNetworkId = ircHostAddress
        registrationTokenFingerprint = DnisCrypto.hex(DnisCrypto.domainHash("ElysiumX2/RegToken/v1", canonicalAddress, mlDsaPubHex)).take(32)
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
            req.pathname == "/api/gossip-ping" -> {
                val reg = verifyRegistration()
                writeJson(
                    out,
                    200,
                    JSONObject()
                        .put("ok", true)
                        .put("canonicalAddress", canonicalAddress)
                        .put("zkDiscoverable", zkDiscoverable)
                        .put("zkLivenessVerified", reg.zkLivenessVerified)
                        .put("zkLivenessEpoch", zkLivenessEpoch)
                        .put("zkLivenessProofHash", zkLivenessProofHash)
                        .put("zkLivenessProof", lastZkLivenessProof)
                        .put("onlinePeers", GarlicPeerTransport.knownPeersByAddress.keys.size)
                        .put("peerCard", buildSignedPeerCard()),
                )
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
                if (ircSvc != null && (id.equals(ircHostAddress, ignoreCase = true) || id.equals(canonicalAddress, ignoreCase = true))) {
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
            req.pathname.startsWith("/dnis/") -> {
                val rest = req.pathname.removePrefix("/dnis/")
                val id = URLDecoder.decode(rest.substringBefore("/"), "UTF-8")
                val subPath = if (rest.contains("/")) "/" + rest.substringAfter("/") else "/"
                val fullSub = if (req.query.isNotEmpty()) subPath + "?" + req.query else subPath
                if (id.equals(canonicalAddress, ignoreCase = true) || DnisRuntime.onboarding?.distributedId?.equals(id, ignoreCase = true) == true) {
                    val html = renderLocalSiteHtml(id)
                    writeResponse(
                        out,
                        200,
                        "text/html; charset=utf-8",
                        html.toByteArray(Charsets.UTF_8),
                        extraHeaders = mapOf(
                            "X-Elysium-DNIS-Verified" to "true",
                            "X-Elysium-DNIS-View-Only" to "true",
                            "X-Elysium-DNIS-Node-Address" to id,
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
            else -> writeJson(out, 404, JSONObject().put("ok", false).put("error", "Use /health, /api/..., /dnis/<label.id>/, or /dnis-irc/<label.id>/"))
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
                writeJson(out, 200, JSONObject().put("ok", true).put("nonce", nonce).put("record", buildSignedLeaseRecord()).put("advertisedEndpoint", advertisedPeerEndpoint()))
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

                    val isLocalSite = target.equals(canonicalAddress, ignoreCase = true) || DnisRuntime.onboarding?.distributedId?.equals(target, ignoreCase = true) == true
                    val isLocalIrc = service == "irc" && (target.equals(ircHostAddress, ignoreCase = true) || target.equals(canonicalAddress, ignoreCase = true))

                    if (!isLocalSite && !isLocalIrc) {
                        // Multi-hop WAN garlic relay to verified peer
                        val prevHops = reqHdrs["x-dnis-relay-hops"]?.toIntOrNull() ?: 0
                        val relayed = GarlicPeerTransport.fetchRemoteGarlic(target, method, path, reqHdrs, reqBody, service = service, relayDepth = prevHops + 1)
                        val respHdrs = JSONObject()
                        for ((k, v) in relayed.headers) respHdrs.put(k, v)
                        respHdrs.put("x-elysium-dnis-relayed", "true")
                        val unsignedResp = JSONObject()
                            .put("requestId", reqId)
                            .put("distributedId", target)
                            .put("method", method)
                            .put("path", path)
                            .put("statusCode", relayed.statusCode)
                            .put("headers", respHdrs)
                            .put("bodyBase64", Base64.getEncoder().encodeToString(relayed.body))
                            .put("timestamp", System.currentTimeMillis())
                            .put("classicalPublicKeyPem", edPubPem)
                            .put("pqcPublicKeyHex", mlDsaPubHex)
                        val sig = signHybridMlDsa65(GarlicPeerTransport.canonicalResponseTranscript(unsignedResp))
                        unsignedResp.put("signature", sig)
                        val encResp = GarlicPeerTransport.encryptGarlicEnvelope(unsignedResp.toString(), replyPubPem, replyMlKemHex, hop.hopId, "dnis-http-response:" + reqId)
                        writeJson(out, 200, encResp)
                        return
                    }

                    val respStatus: Int
                    val respHdrs = JSONObject()
                    val respBody: ByteArray
                    if (isLocalIrc) {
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
                        .put("volatileFilesBytes", totalFileBytes),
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

    private fun renderIrcWebUi(): String =
        "<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>" +
        "<title>ElysiumX² DNIS IRC</title>" +
        "<style>body{font-family:system-ui,sans-serif;background:#101318;color:#E8EAED;margin:0;padding:16px;max-width:760px}" +
        ".card{background:#181D24;border:1px solid #2A313C;border-radius:12px;padding:14px;margin-bottom:12px}" +
        "#log{min-height:180px;max-height:320px;overflow-y:auto;font-size:14px}" +
        ".msg{padding:6px 0;border-bottom:1px solid #252C36}" +
        "input,button{padding:10px;border-radius:8px;border:1px solid #303846;background:#101318;color:#E8EAED;font-size:14px}" +
        "button{background:#1F8A3B;border:none;font-weight:600;cursor:pointer}.muted{color:#9AA0A6;font-size:12px}</style></head><body>" +
        "<div class='card'><h2>ElysiumX² DNIS IRC · <code>" + ircNetworkId + "</code></h2>" +
        "<p class='muted'>Volatile RAM-only session (<code>" + ircSessionHash + "</code>). Files up to 10 MB (100 MB session cap) are lost on disconnect unless saved by the sole root-certificate host admin.</p></div>" +
        "<div class='card'><div id='log'></div></div>" +
        "<div class='card'><form id='f'><input id='sender' value='host' style='width:90px'> <input id='body' placeholder='Message #general' style='width:55%'> <button type='submit'>Send</button></form></div>" +
        "<script>" +
        "const log=document.getElementById('log');" +
        "function add(m){const d=document.createElement('div');d.className='msg';d.textContent='['+m.channel+'] '+m.sender+': '+m.body;log.appendChild(d);log.scrollTop=log.scrollHeight;}" +
        "fetch('./api/messages').then(r=>r.json()).then(d=>(d.messages||[]).forEach(add)).catch(()=>{});" +
        "const es=new EventSource('./api/events');" +
        "es.addEventListener('message',e=>{try{add(JSON.parse(e.data));}catch(_){}});" +
        "document.getElementById('f').onsubmit=e=>{e.preventDefault();const b=document.getElementById('body');const s=document.getElementById('sender');if(!b.value.trim())return;fetch('./api/messages',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({channel:'#general',sender:s.value||'host',body:b.value})}).then(()=>{b.value='';});};" +
        "</script></body></html>"
}
