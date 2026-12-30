package org.elysiumx2.browser.dnis

import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest
import java.net.URLDecoder
import java.net.URLEncoder
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Gopher Server + Aggregated Garlic Relay Search (CONTRACT-v2 §5) and
 * Private Container Owner-Auth Handshake & VNC-style View (CONTRACT-v2 §6).
 */
object DnisGopherAndPrivate {
    data class GopherEntry(
        val itemType: String,
        val displayTitle: String,
        val selector: String,
        val nodeAddress: String,
        val source: String,
        val verified: Boolean,
    ) {
        val gopherUrl: String
            get() = "gopher://" + nodeAddress + ".elysium/" + itemType + selector

        fun toJson(): JSONObject = JSONObject()
            .put("itemType", itemType)
            .put("displayTitle", displayTitle)
            .put("selector", selector)
            .put("nodeAddress", nodeAddress)
            .put("gopherUrl", gopherUrl)
            .put("source", source)
            .put("verified", verified)

        /** RFC 1436 menu line: host column is ALWAYS canonicalAddress (zero IPv4/IPv6/clearnet leaks). */
        fun toRfc1436Line(): String =
            itemType + displayTitle.replace("\t", " ").replace("\r", "").replace("\n", "") +
                "\t" + selector + "\t" + nodeAddress + "\t70\r\n"
    }

    /** Seed site/ with a default welcome file if empty so every node publishes a real gopher & web root. */
    fun ensureSiteDir(storageDir: File, canonicalAddress: String): File {
        val siteDir = File(storageDir, "site").apply { mkdirs() }
        val welcome = File(siteDir, "welcome.txt")
        if (!welcome.exists()) {
            runCatching {
                welcome.writeText(
                    "ElysiumX2 DNIS Node: " + canonicalAddress + "\n" +
                        "Address: elysium://" + canonicalAddress + ".elysium\n" +
                        "Gopher: gopher://" + canonicalAddress + ".elysium/1/\n" +
                        "Transport: I2P-style garlic routing (ML-KEM-768 + X25519 + ML-DSA-65)\n",
                    Charsets.UTF_8,
                )
            }
        }
        return siteDir
    }

    fun itemTypeForFile(file: File): String {
        if (file.isDirectory) return "1"
        return when (file.extension.lowercase()) {
            "html", "htm" -> "h"
            "txt", "md", "json", "csv", "log", "xml", "yml", "yaml" -> "0"
            else -> "9"
        }
    }

    fun isSafeSelector(selector: String): Boolean {
        if (selector.any { it == '\r' || it == '\n' || it == '\u0000' }) return false
        val decoded = runCatching { URLDecoder.decode(selector, "UTF-8") }.getOrDefault(selector)
        if (decoded.contains("..") || decoded.contains("\\")) return false
        return true
    }

    fun isContainedIn(rootCanonical: String, candidateCanonical: String): Boolean =
        candidateCanonical == rootCanonical || candidateCanonical.startsWith(rootCanonical + File.separator)

    fun listSiteEntries(siteDir: File, canonicalAddress: String, subPath: String = "/"): List<GopherEntry> {
        if (!isSafeSelector(subPath)) return emptyList()
        val cleanSub = subPath.trim().removePrefix("/")
        val targetDir = if (cleanSub.isEmpty()) siteDir else File(siteDir, cleanSub)
        if (!targetDir.exists() || !targetDir.isDirectory) return emptyList()
        val canonicalSite = runCatching { siteDir.canonicalPath }.getOrDefault(siteDir.absolutePath)
        val targetCanon = runCatching { targetDir.canonicalPath }.getOrNull() ?: return emptyList()
        if (!isContainedIn(canonicalSite, targetCanon)) return emptyList()
        val entries = ArrayList<GopherEntry>()
        entries.add(GopherEntry("7", "Search this DNIS node & garlic peers", "/search", canonicalAddress, "local", false))
        val children = targetDir.listFiles()?.sortedBy { it.name.lowercase() } ?: emptyList()
        for (f in children) {
            if (f.name.startsWith(".")) continue
            val cp = runCatching { f.canonicalPath }.getOrNull() ?: continue
            if (!isContainedIn(canonicalSite, cp)) continue
            val rel = cp.removePrefix(canonicalSite).replace(File.separatorChar, '/').let { if (it.startsWith("/")) it else "/" + it }
            entries.add(GopherEntry(itemTypeForFile(f), f.name, rel, canonicalAddress, "local", false))
        }
        return entries
    }

    fun formatRfc1436Menu(entries: List<GopherEntry>): String {
        val sb = StringBuilder()
        for (e in entries) sb.append(e.toRfc1436Line())
        sb.append(".\r\n")
        return sb.toString()
    }

    /** Search local site/ files by filename and UTF-8 text content. */
    fun searchLocalSite(siteDir: File, canonicalAddress: String, query: String): List<GopherEntry> {
        val q = query.trim().lowercase()
        val canonicalSite = runCatching { siteDir.canonicalPath }.getOrDefault(siteDir.absolutePath)
        val results = ArrayList<GopherEntry>()
        fun walk(dir: File, depth: Int) {
            if (depth > 5) return
            val files = dir.listFiles()?.sortedBy { it.name.lowercase() } ?: return
            for (f in files) {
                if (f.name.startsWith(".")) continue
                val cp = runCatching { f.canonicalPath }.getOrNull() ?: continue
                if (!isContainedIn(canonicalSite, cp)) continue
                if (f.isDirectory) {
                    walk(f, depth + 1)
                } else {
                    val rel = cp.removePrefix(canonicalSite).replace(File.separatorChar, '/').let { if (it.startsWith("/")) it else "/" + it }
                    val nameMatch = q.isEmpty() || f.name.lowercase().contains(q) || rel.lowercase().contains(q)
                    val textMatch = if (!nameMatch && f.length() <= 256 * 1024L && itemTypeForFile(f) in listOf("0", "h")) {
                        runCatching { f.readText(Charsets.UTF_8).lowercase().contains(q) }.getOrDefault(false)
                    } else {
                        false
                    }
                    if (nameMatch || textMatch) {
                        results.add(GopherEntry(itemTypeForFile(f), f.name + " (" + canonicalAddress + ")", rel, canonicalAddress, "local", false))
                    }
                }
            }
        }
        walk(siteDir, 0)
        return results
    }

    private val ALLOWED_GOPHER_TYPES = setOf("0", "1", "7", "9", "h")
    private const val MAX_PEER_MENU_BYTES = 256 * 1024
    private const val MAX_PEER_MENU_ENTRIES = 64

    /** Strict RFC 1436 parser (CRYPTO-GARLIC G8): exact 4 TAB fields, allowed types, safe selector, host MUST equal verified responding peer. */
    fun parsePeerGopherMenu(menuText: String, expectedPeerAddress: String): List<GopherEntry> {
        if (menuText.length > MAX_PEER_MENU_BYTES) return emptyList()
        val expectedCanon = DnisAddress.normalizeCanonicalKey(expectedPeerAddress)
        val out = ArrayList<GopherEntry>()
        for (rawLine in menuText.split("\n")) {
            if (out.size >= MAX_PEER_MENU_ENTRIES) break
            val line = rawLine.trimEnd('\r')
            if (line.isEmpty() || line == ".") continue
            val type = line.substring(0, 1)
            if (type == "i" || type !in ALLOWED_GOPHER_TYPES) continue
            val cols = line.substring(1).split("\t")
            if (cols.size != 4) continue
            val title = cols[0].trim()
            val selector = cols[1].trim().ifEmpty { "/" }
            val rawHost = cols[2].trim()
            val port = cols[3].trim().toIntOrNull() ?: continue
            if (port !in 1..65535 || !isSafeSelector(selector)) continue
            // Reject foreign-host result poisoning: host column MUST match the responding peer's exact canonical address
            val parsedHost = DnisAddress.parse(rawHost)?.canonical ?: continue
            if (parsedHost != expectedCanon) continue
            out.add(GopherEntry(type, title, selector, expectedCanon, "peer", true))
        }
        return out
    }

    /**
     * Aggregated Gopher Relay Search (CONTRACT-v2 §5.2):
     * Searches local site/, fans out over garlic to up to maxPeers verified peers concurrently,
     * deduplicates by (nodeAddress, selector), and enforces per-peer fail-closed (a dead or
     * tampered peer is recorded in peerResults with ok:false and NEVER breaks the search).
     */
    fun aggregatedSearch(
        siteDir: File,
        localNode: String,
        query: String,
        relayEnabled: Boolean,
        maxPeers: Int = 8,
        timeoutMs: Long = 4000L,
    ): JSONObject {
        val seen = LinkedHashSet<String>()
        val allEntries = ArrayList<GopherEntry>()
        fun addUnique(e: GopherEntry) {
            val key = DnisAddress.normalizeCanonicalKey(e.nodeAddress) + "::" + e.selector
            if (seen.add(key)) allEntries.add(e)
        }

        val localEntries = searchLocalSite(siteDir, localNode, query)
        val localVerified = localEntries.isNotEmpty() && InAppDnisDaemon.verifyLocalGopherContent(
            siteDir,
            localNode,
            "/search?" + URLEncoder.encode(query, "UTF-8"),
            formatRfc1436Menu(localEntries).toByteArray(Charsets.UTF_8),
        )
        for (e in localEntries) addUnique(e.copy(verified = localVerified))

        val peerResultsArr = JSONArray()
        if (relayEnabled) {
            val peers = GarlicPeerTransport.knownPeersByAddress.values
                .distinctBy { DnisAddress.normalizeCanonicalKey(it.distributedId) }
                .filter { !DnisAddress.sameCanonical(it.distributedId, localNode) }
                .take(maxPeers.coerceIn(1, 32))

            if (peers.isNotEmpty()) {
                val exec = Executors.newFixedThreadPool(peers.size.coerceAtMost(8))
                val encodedQ = URLEncoder.encode(query, "UTF-8").replace("+", "%20")
                val futures = peers.map { peer ->
                    peer to exec.submit<Triple<JSONObject, List<GopherEntry>, Unit>> {
                        val t0 = System.currentTimeMillis()
                        try {
                            val res = GarlicPeerTransport.fetchRemoteGarlic(
                                targetAddress = peer.distributedId,
                                method = "GET",
                                pathWithQuery = "/search?" + encodedQ,
                                headers = mapOf("accept" to "text/plain"),
                                body = ByteArray(0),
                                service = "gopher",
                            )
                            val lat = System.currentTimeMillis() - t0
                            if (!res.verified || res.statusCode !in 200..299) {
                                Triple(
                                    JSONObject()
                                        .put("nodeAddress", peer.distributedId)
                                        .put("ok", false)
                                        .put("error", if (!res.verified) "Peer garlic response failed verification (fail-closed)" else "HTTP " + res.statusCode)
                                        .put("latencyMs", lat),
                                    emptyList(),
                                    Unit,
                                )
                            } else {
                                val parsed = parsePeerGopherMenu(String(res.body, Charsets.UTF_8), peer.distributedId)
                                Triple(
                                    JSONObject()
                                        .put("nodeAddress", peer.distributedId)
                                        .put("ok", true)
                                        .put("count", parsed.size)
                                        .put("latencyMs", lat),
                                    parsed,
                                    Unit,
                                )
                            }
                        } catch (e: Exception) {
                            val lat = System.currentTimeMillis() - t0
                            Triple(
                                JSONObject()
                                    .put("nodeAddress", peer.distributedId)
                                    .put("ok", false)
                                    .put("error", e.message ?: "Peer search failed")
                                    .put("latencyMs", lat),
                                emptyList(),
                                Unit,
                            )
                        }
                    }
                }
                for ((peer, fut) in futures) {
                    try {
                        val (pr, entries, _) = fut.get(timeoutMs.coerceIn(500L, 15_000L), TimeUnit.MILLISECONDS)
                        peerResultsArr.put(pr)
                        for (e in entries) addUnique(e)
                    } catch (_: Exception) {
                        fut.cancel(true)
                        peerResultsArr.put(
                            JSONObject()
                                .put("nodeAddress", peer.distributedId)
                                .put("ok", false)
                                .put("error", "Peer search timed out (per-peer fail-closed)"),
                        )
                    }
                }
                exec.shutdownNow()
            }
        }

        val resultsArr = JSONArray()
        for (e in allEntries) resultsArr.put(e.toJson())
        return JSONObject()
            .put("ok", true)
            .put("query", query)
            .put("relayEnabled", relayEnabled)
            .put("localNode", localNode)
            .put("totalResults", allEntries.size)
            .put("results", resultsArr)
            .put("peerResults", peerResultsArr)
            .put("gopherMenu", formatRfc1436Menu(allEntries))
    }

    // ---- Private Container Owner-Auth Challenge & Session Store (CONTRACT-v2 §6.2) ----
    data class PrivateChallenge(
        val challengeId: String,
        val nonceHex: String,
        val nodeAddress: String,
        val roleRecordDigestHex: String,
        val expiresAt: Long,
    )

    data class PrivateSession(
        val sessionToken: String,
        val nodeAddress: String,
        val expiresAt: Long,
    )

    private val challenges = ConcurrentHashMap<String, PrivateChallenge>()
    private val sessions = ConcurrentHashMap<String, PrivateSession>()

    fun clearPrivateState() {
        challenges.clear()
        sessions.clear()
    }

    private const val MAX_CHALLENGES = 256
    private const val MAX_SESSIONS = 64

    fun createChallenge(nodeAddress: String, roleRecordDigestHex: String, nowMs: Long = System.currentTimeMillis()): PrivateChallenge {
        // Prune expired challenges and cap map size against flood DoS
        challenges.entries.removeIf { it.value.expiresAt < nowMs }
        while (challenges.size >= MAX_CHALLENGES) {
            val oldest = challenges.entries.minByOrNull { it.value.expiresAt }?.key ?: break
            challenges.remove(oldest)
        }
        val ch = PrivateChallenge(
            challengeId = UUID.randomUUID().toString(),
            nonceHex = DnisCrypto.hex(DnisCrypto.randomBytes(32)),
            nodeAddress = nodeAddress,
            roleRecordDigestHex = roleRecordDigestHex.lowercase(),
            expiresAt = nowMs + 60_000L,
        )
        challenges[ch.challengeId] = ch
        return ch
    }

    fun privateViewAuthTranscript(nodeAddress: String, challengeId: String, nonceHex: String, roleRecordDigestHex: String): ByteArray {
        return DnisCrypto.domainHash(
            "ElysiumX2/DNIS/PrivateViewAuth/v1",
            nodeAddress,
            challengeId,
            nonceHex.lowercase(),
            roleRecordDigestHex.lowercase(),
        )
    }

    /** Single-use challenge consumption + owner key match + hybrid Ed25519/ML-DSA-65 + ZK liveness verification. */
    fun verifyAndCreateSession(
        challengeId: String,
        nodeAddress: String,
        claimedClassicalPubPem: String,
        claimedPqcPubHex: String,
        signature: JSONObject?,
        zkLivenessToken: String,
        expectedOwnerClassicalPubPem: String,
        expectedOwnerPqcPubHex: String,
        expectedZkLivenessProofHash: String,
        nowMs: Long = System.currentTimeMillis(),
    ): Pair<PrivateSession?, String> {
        val ch = challenges.remove(challengeId) ?: return null to "Unknown or already-consumed challengeId"
        if (nowMs > ch.expiresAt) return null to "Challenge expired"
        if (!DnisAddress.sameCanonical(ch.nodeAddress, nodeAddress)) return null to "Challenge nodeAddress mismatch"
        if (ContainerRole.normalizePem(claimedClassicalPubPem) != ContainerRole.normalizePem(expectedOwnerClassicalPubPem) ||
            !claimedPqcPubHex.equals(expectedOwnerPqcPubHex, ignoreCase = true)
        ) {
            return null to "Owner public keys do not match container owner identity"
        }
        if (signature == null) return null to "Missing hybrid signature"
        if (zkLivenessToken.isBlank() || expectedZkLivenessProofHash.isBlank() ||
            !MessageDigest.isEqual(zkLivenessToken.toByteArray(Charsets.UTF_8), expectedZkLivenessProofHash.toByteArray(Charsets.UTF_8))
        ) {
            return null to "Invalid or missing ZK liveness token"
        }
        val ts = privateViewAuthTranscript(ch.nodeAddress, ch.challengeId, ch.nonceHex, ch.roleRecordDigestHex)
        val sigOk = InAppDnisDaemon.verifyExternalHybridMlDsa65(ts, signature, expectedOwnerClassicalPubPem, expectedOwnerPqcPubHex)
        if (!sigOk) return null to "Hybrid Ed25519+ML-DSA-65 owner auth signature failed"

        sessions.entries.removeIf { it.value.expiresAt < nowMs }
        while (sessions.size >= MAX_SESSIONS) {
            val oldest = sessions.entries.minByOrNull { it.value.expiresAt }?.key ?: break
            sessions.remove(oldest)
        }
        val sess = PrivateSession(
            sessionToken = DnisCrypto.hex(DnisCrypto.randomBytes(32)),
            nodeAddress = ch.nodeAddress,
            expiresAt = nowMs + 15 * 60_000L,
        )
        sessions[sess.sessionToken] = sess
        return sess to "Verified"
    }

    fun validateSessionToken(token: String?, nodeAddress: String, nowMs: Long = System.currentTimeMillis()): Boolean {
        if (token.isNullOrBlank()) return false
        val s = sessions[token] ?: return false
        if (nowMs > s.expiresAt) {
            sessions.remove(token)
            return false
        }
        if (!DnisAddress.sameCanonical(s.nodeAddress, nodeAddress)) return false
        return MessageDigest.isEqual(s.sessionToken.toByteArray(Charsets.UTF_8), token.toByteArray(Charsets.UTF_8))
    }

    fun extractSessionToken(headers: Map<String, String>): String? {
        headers["x-elysium-private-session"]?.trim()?.takeIf { it.isNotEmpty() }?.let { return it }
        val cookie = headers["cookie"] ?: return null
        for (part in cookie.split(";")) {
            val kv = part.trim().split("=", limit = 2)
            if (kv.size == 2 && kv[0].trim() == "elysium_private_session") return kv[1].trim()
        }
        return null
    }

    fun renderPrivateBlockedHtml(canonicalAddress: String): String =
        "<!doctype html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>" +
            "<title>Private Container</title><style>body{font-family:system-ui,sans-serif;background:#101318;color:#E8EAED;padding:20px;margin:0}" +
            ".card{background:#181D24;border:1px solid #C62828;border-radius:12px;padding:18px;max-width:680px;margin:20px auto}</style></head><body>" +
            "<div class='card'><h1 style='margin-top:0;color:#EF5350'>Private container — owner only</h1>" +
            "<p><code>elysium://" + canonicalAddress + ".elysium</code> is configured as a private container.</p>" +
            "<p style='color:#9AA0A6'>Blocked for this node only (per-target fail-closed). Only the cryptographic owner authenticated with node keys and ZK liveness can view this container.</p>" +
            "</div></body></html>"

    fun renderOwnerPrivateViewerHtml(canonicalAddress: String, mode: String, desktopAvailable: Boolean, desktopReason: String): String =
        "<!doctype html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>" +
            "<title>Private Container · " + canonicalAddress + "</title><style>" +
            "body{font-family:system-ui,sans-serif;background:#0F1217;color:#E8EAED;margin:0;padding:16px}" +
            ".card{background:#181D24;border:1px solid #2A3240;border-radius:12px;padding:16px;margin-bottom:12px;max-width:860px}" +
            ".ok{color:#4CAF50;font-weight:700}.warn{color:#F9A825;font-weight:700}code{background:#101318;padding:2px 6px;border-radius:4px}" +
            "canvas{width:100%;max-height:420px;background:#080A0D;border:1px solid #2A3240;border-radius:8px;display:block}" +
            "</style></head><body>" +
            "<div class='card'><h1 style='margin:0 0 6px;font-size:20px'>Owner Private Container View</h1>" +
            "<p>Address: <code>elysium://" + canonicalAddress + ".elysium</code> · Mode: <strong>" + mode + "</strong> · Visibility: <span class='ok'>Private (Owner Authenticated)</span></p>" +
            (if (desktopAvailable) {
                "<p class='ok'>Live VNC framebuffer stream active.</p><canvas id='vnc' width='800' height='480' tabindex='0'></canvas>" +
                    "<script>(function(){const c=document.getElementById('vnc');const ctx=c.getContext('2d');const es=new EventSource('/dnis-private/" + canonicalAddress + "/stream');" +
                    "es.onmessage=e=>{try{const d=JSON.parse(e.data);if(d.frameBase64){const img=new Image();img.onload=()=>ctx.drawImage(img,0,0,c.width,c.height);img.src='data:image/png;base64,'+d.frameBase64;}}catch(_){}};" +
                    "function send(ev){fetch('/dnis-private/" + canonicalAddress + "/input',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(ev)}).catch(()=>{});}" +
                    "c.addEventListener('click',e=>{const r=c.getBoundingClientRect();send({type:'click',x:Math.round((e.clientX-r.left)*c.width/r.width),y:Math.round((e.clientY-r.top)*c.height/r.height)});});" +
                    "c.addEventListener('keydown',e=>{send({type:'key',key:e.key});});})();</script>"
            } else {
                "<p class='warn'>Desktop VNC Framebuffer Unavailable on Android Sandbox</p>" +
                    "<p>" + desktopReason + "</p>" +
                    "<p style='color:#9AA0A6'>Owner cryptographic authentication succeeded (Ed25519 + ML-DSA-65 + ZK liveness). Remote peers and unauthenticated callers are strictly refused (HTTP 403) for this node only.</p>"
            }) +
            "</div></body></html>"
}
