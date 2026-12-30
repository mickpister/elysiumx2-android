package org.elysiumx2.browser.pqc

import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPublicKeyParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSASigner
import org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters
import org.bouncycastle.math.ec.rfc7748.X25519
import org.json.JSONObject
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

const val WRAP_WELL_KNOWN = "/.well-known/elysiumx2-pqc"
const val WRAP_LABEL = "ELYSIUMX2-SERVER-WRAP-V1"
const val WRAP_V2_LABEL = "ELYSIUMX2-CHILD-DELEGATION-V2"
const val WRAPPER_REPO = "https://github.com/mickpister/elysiumx2-pqc-certbot"
const val UNIDIRECTIONAL_WARNING =
    "This unidirectional overlay binds the server's certificate and protects local cookies, but does not prevent plaintext from being read or interpreted in transit if the site's pre-existing TLS certificate is weak. Notify the webmaster to install the ElysiumX² server-side PQC wrapper."
const val TWO_PARTY_TITLE = "Full Two-Party Post-Quantum Encryption (PQC-to-PQC Active)"
const val TWO_PARTY_SUITE = "ML-KEM + ML-DSA-65 + K_sess AEAD"
const val UNIDIRECTIONAL_LAYER = "Unidirectional Browser-Side PQC Overlay + Tier-2 Cookie Vault"

data class LockInspection(
    val mode: String,
    val lock: String,
    val fingerprint: String,
    val tlsVersion: String,
    val layer: String,
    val warning: String?,
    val wrapperRepo: String?,
    val title: String,
    val suite: String?,
    val endToEnd: Boolean,
    val protocolVersion: String? = null,
    val parentBinding: String? = null,
    val childDelegation: String? = null,
    val zkPok: String? = null,
    val dnsAnchor: String? = null,
    val dnsAnchorName: String? = null,
    val badge: String? = null,
    val algSuite: String? = null,
    val zkChallenge: String? = null,
    val certFirewall: String? = null,
    val matchedIp: String? = null,
    val matchedPort: Int? = null,
    val epSha3: String? = null,
    val dnsQuorum: String? = null,
    val ipfsLock: String? = null,
    val ipfsCid: String? = null,
    val ipfsEpoch: Int? = null,
    val issuedAt: Long? = null,
    val expiresAt: Long? = null,
    val genesis: String? = null,
    val gateway: String? = null,
    val reason: String? = null,
)

data class WrapReport(
    val protocolVersion: String,
    val parentBinding: String,
    val childDelegation: String,
    val zkPok: String,
    val dnsAnchor: String,
    val dnsAnchorName: String?,
    val badge: String? = null,
    val title: String? = null,
    val algSuite: String? = null,
    val certFirewall: String? = null,
    val matchedIp: String? = null,
    val matchedPort: Int? = null,
    val epSha3: String? = null,
    val dnsQuorum: String? = null,
    val ipfsLock: String? = null,
    val ipfsCid: String? = null,
    val ipfsEpoch: Int? = null,
    val issuedAt: Long? = null,
    val expiresAt: Long? = null,
    val genesis: String? = null,
    val gateway: String? = null,
    val reason: String? = null,
)

data class WrapSession(
    val host: String,
    val origin: String,
    val pkTls: ByteArray,
    val sid: ByteArray,
    val keys: TripleKeys,
    val handshakePath: String,
    val tunnelPath: String,
    var nTx: Long = 0,
    var nRx: Long = 0,
    val directionalNonces: Boolean = false,
    val ephemeralX25519: Boolean = false,
    val endpointNonce: String? = null,
)

object WrapRuntime {
    val sessions = mutableMapOf<String, WrapSession>()
    val modes = mutableMapOf<String, String>()
    val reports = mutableMapOf<String, WrapReport>()
    var txtLookup: ((String) -> List<String>)? = null

    @Synchronized
    fun inspection(host: String, session: PqcSession?): LockInspection {
        val fingerprint = session?.fingerprint() ?: ""
        val tlsVersion = session?.tlsVersion ?: ""
        val report = reports[host]
        if (session?.state == "FAIL_CLOSED" || modes[host] == "FAIL_CLOSED") {
            return LockInspection(
                "FAIL_CLOSED", "red", fingerprint, tlsVersion, "Fail-closed",
                report?.reason ?: "The origin leaf certificate changed. Session keys were zeroized until an explicit reset.",
                null, report?.reason?.let { report.title } ?: "Fail-closed", null, false,
                report?.protocolVersion, report?.parentBinding, report?.childDelegation, report?.zkPok, report?.dnsAnchor, report?.dnsAnchorName,
                report?.badge ?: "Tamper / Cert-Firewall Violation / Rogue Reinstall", report?.algSuite, report?.zkPok, report?.certFirewall,
                report?.matchedIp, report?.matchedPort, report?.epSha3, report?.dnsQuorum, report?.ipfsLock ?: "Not Enabled",
                report?.ipfsCid, report?.ipfsEpoch, report?.issuedAt, report?.expiresAt, report?.genesis, report?.gateway, report?.reason,
            )
        }
        if (modes[host] == "IPFS_EXPIRED") {
            return LockInspection(
                "IPFS_EXPIRED", "amber", fingerprint, tlsVersion, TWO_PARTY_TITLE, "IPFS Anchor Expired — awaiting renewal", null,
                "IPFS Anchor Expired — awaiting renewal", TWO_PARTY_SUITE, true,
                report?.protocolVersion ?: "v1", report?.parentBinding ?: "verified", report?.childDelegation ?: "not-advertised",
                report?.zkPok ?: "not-advertised", report?.dnsAnchor ?: "not-checked", report?.dnsAnchorName,
                "IPFS Anchor Expired — awaiting renewal", report?.algSuite, report?.zkPok, report?.certFirewall,
                report?.matchedIp, report?.matchedPort, report?.epSha3, report?.dnsQuorum, report?.ipfsLock ?: "Enabled",
                report?.ipfsCid, report?.ipfsEpoch, report?.issuedAt, report?.expiresAt, report?.genesis, report?.gateway, report?.reason,
            )
        }
        if (modes[host] == "TWO_PARTY_PQC") {
            return LockInspection(
                "TWO_PARTY_PQC", "green", fingerprint, tlsVersion, TWO_PARTY_TITLE, null, null, TWO_PARTY_TITLE, TWO_PARTY_SUITE, true,
                report?.protocolVersion ?: "v1",
                report?.parentBinding ?: "verified",
                report?.childDelegation ?: "not-advertised",
                report?.zkPok ?: "not-advertised",
                report?.dnsAnchor ?: "not-checked",
                report?.dnsAnchorName,
                report?.badge ?: "Verified 2-Tier", report?.algSuite, report?.zkPok, report?.certFirewall,
                report?.matchedIp, report?.matchedPort, report?.epSha3, report?.dnsQuorum, report?.ipfsLock ?: "Not Enabled",
                report?.ipfsCid, report?.ipfsEpoch, report?.issuedAt, report?.expiresAt, report?.genesis, report?.gateway, report?.reason,
            )
        }
        return LockInspection("UNIDIRECTIONAL", "maroon", fingerprint, tlsVersion, UNIDIRECTIONAL_LAYER, UNIDIRECTIONAL_WARNING, WRAPPER_REPO, "Unidirectional browser-side overlay", null, false, badge = "Browser-side PQC overlay only", ipfsLock = "Not Enabled")
    }

    @Synchronized
    fun ensure(client: OkHttpClient, origin: String, host: String, pkTls: ByteArray, keyring: AndroidKeyring, port: Int = 443, remoteAddress: String = "", tlsVersion: String = ""): WrapSession? {
        sessions[host]?.let { return it }
        if (modes[host] == "UNIDIRECTIONAL") return null
        // Per-host discovery flag: once THIS host advertised a valid wrapper, any later handshake
        // failure fails closed for THIS host only (never a silent downgrade to UNIDIRECTIONAL).
        var discovered = false
        return try {
            val discoveryUrl = origin.trimEnd('/') + WRAP_WELL_KNOWN
            client.newCall(Request.Builder().url(discoveryUrl).get().build()).execute().use { response ->
                if (!response.isSuccessful) {
                    modes[host] = "UNIDIRECTIONAL"
                    return null
                }
                val raw = response.body?.string() ?: ""
                val doc = try { JSONObject(raw) } catch (_: Exception) {
                    modes[host] = "UNIDIRECTIONAL"
                    return null
                }
                if (!isWrapProtocol(doc)) {
                    modes[host] = "UNIDIRECTIONAL"
                    return null
                }
                if (!verifyDiscovery(doc, pkTls)) {
                    modes[host] = "FAIL_CLOSED"
                    return null
                }
                discovered = true
                val baseReport = if (advertisesV2(doc)) {
                    val v2 = verifyV2(client, origin, host, pkTls, doc)
                    if (v2.childDelegation != "verified" || v2.zkPok != "verified" || v2.dnsAnchor == "mismatch") {
                        reports[host] = v2
                        modes[host] = "FAIL_CLOSED"
                        return null
                    }
                    v2
                } else {
                    WrapReport("v1", "verified", "not-advertised", "not-advertised", "not-checked", null)
                }
                val coherence = verifyCoherence(client, host, port, remoteAddress, tlsVersion, pkTls, doc, baseReport)
                reports[host] = coherence
                if (coherence.reason != null && coherence.badge?.startsWith("Verified") != true && coherence.badge != "IPFS Anchor Expired — awaiting renewal") {
                    modes[host] = "FAIL_CLOSED"
                    return null
                }
                val sid = PqcCrypto.random(32)
                val kemPk = fromHex(doc.getString("ml_kem_pk"))
                val kemSuite = doc.optString("ml_kem_suite").ifBlank { null }
                val encapsulated = encapsulateTo(kemSuite, kemPk)
                val sigma = keyring.sign(pkTls, sid)
                val slh = keyring.signBackup(pkTls, sid)
                // F16: Ephemeral X25519 + F3: directional_nonces + F23: endpoint_nonce
                val x25519Priv = ByteArray(X25519.SCALAR_SIZE)
                val x25519Pub = ByteArray(X25519.POINT_SIZE)
                X25519.generatePrivateKey(SecureRandom(), x25519Priv)
                X25519.generatePublicKey(x25519Priv, 0, x25519Pub, 0)
                val endpointNonce = hex(PqcCrypto.random(32))
                val handshakePath = doc.optString("handshake_path", "/.well-known/elysiumx2-pqc/handshake")
                val body = JSONObject()
                    .put("sid", hex(sid))
                    .put("pkBr", hex(keyring.dsaPublic.encoded))
                    .put("slhPk", hex(keyring.slhPublic.encoded))
                    .put("ct", hex(encapsulated.first))
                    .put("sigma", hex(sigma))
                    .put("slhSig", hex(slh))
                    .put("directional_nonces", true)
                    .put("client_x25519_pub", Base64.getEncoder().encodeToString(x25519Pub))
                    .put("endpoint_nonce", endpointNonce)
                    .toString()
                val handshakeUrl = origin.trimEnd('/') + handshakePath
                var respJson: JSONObject? = null
                val ok = client.newCall(
                    Request.Builder().url(handshakeUrl).post(body.toRequestBody("application/json".toMediaType())).build(),
                ).execute().use { resp ->
                    if (!resp.isSuccessful) {
                        false
                    } else {
                        val txt = resp.body?.string().orEmpty()
                        respJson = runCatching { JSONObject(txt) }.getOrNull()
                        // A 200 handshake reply that is not a JSON object is malformed: fail closed below.
                        respJson != null
                    }
                }
                if (!ok) {
                    // Non-200 or malformed handshake reply from an already-discovered wrapper: fail closed for this host only.
                    modes[host] = "FAIL_CLOSED"
                    reports[host] = (reports[host] ?: baseReport).copy(reason = "discovered wrapper handshake failed (non-200 or malformed reply)")
                    encapsulated.second.fill(0)
                    x25519Priv.fill(0)
                    return null
                }
                val directionalNonces = respJson?.optBoolean("directional_nonces", false) == true
                val serverX25519B64 = respJson?.optString("server_x25519_pub").orEmpty()
                // N10: once the server states its TLS secret mode, the newer handshake fields it implies are required.
                val ssTlsMode = respJson?.optString("ss_tls_mode").orEmpty().ifBlank { null }
                val hsReject: String? = when {
                    ssTlsMode == "x25519_ephemeral" && serverX25519B64.isBlank() -> "handshake reply omitted server_x25519_pub for ephemeral mode"
                    serverX25519B64.isNotBlank() && ssTlsMode != null && ssTlsMode != "x25519_ephemeral" -> "handshake reply ss_tls_mode mismatch"
                    respJson?.opt("sid") is String && !respJson!!.optString("sid").equals(hex(sid), ignoreCase = true) -> "handshake reply sid mismatch"
                    else -> null
                }
                if (hsReject != null) {
                    encapsulated.second.fill(0)
                    x25519Priv.fill(0)
                    modes[host] = "FAIL_CLOSED"
                    return null
                }
                var usedX25519 = false
                val ssTls = if (serverX25519B64.isNotBlank()) {
                    val serverPub = Base64.getDecoder().decode(serverX25519B64)
                    if (serverPub.size != X25519.POINT_SIZE) {
                        encapsulated.second.fill(0)
                        x25519Priv.fill(0)
                        modes[host] = "FAIL_CLOSED"
                        return null
                    }
                    val ssEph = ByteArray(X25519.POINT_SIZE)
                    val agreed = X25519.calculateAgreement(x25519Priv, 0, serverPub, 0, ssEph, 0)
                    x25519Priv.fill(0)
                    if (!agreed || ssEph.all { it == 0.toByte() }) {
                        encapsulated.second.fill(0)
                        ssEph.fill(0)
                        modes[host] = "FAIL_CLOSED"
                        return null
                    }
                    val mixed = PqcCrypto.sha3(PqcCrypto.concat(pkTls, sid, ssEph))
                    ssEph.fill(0)
                    usedX25519 = true
                    mixed
                } else {
                    x25519Priv.fill(0)
                    PqcCrypto.sha3(PqcCrypto.concat(pkTls, sid))
                }
                val keys = PqcCrypto.derive(sid, encapsulated.second, ssTls, pkTls, sigma)
                encapsulated.second.fill(0)
                // N10: verify sync_mac under kSync when the server offers it (older servers omit it).
                val offeredSyncMac = respJson?.optString("sync_mac").orEmpty()
                if (offeredSyncMac.isNotBlank()) {
                    val offered = runCatching { Base64.getDecoder().decode(offeredSyncMac) }.getOrNull()
                    val expected = PqcCrypto.hmacSha3(keys.kSync, PqcCrypto.concat(sid, PqcCrypto.uint64(0), PqcCrypto.sha3(pkTls)))
                    if (offered == null || !MessageDigest.isEqual(offered, expected)) {
                        modes[host] = "FAIL_CLOSED"
                        return null
                    }
                }
                // N10: verify the ML-DSA-65 server_hs_sig over the negotiated reply fields when advertised or present.
                val hsSig = respJson?.optString("server_hs_sig").orEmpty()
                val advertisesHsSig = doc.optJSONObject("handshake_capabilities")?.optBoolean("server_hs_sig", false) == true
                if (advertisesHsSig || hsSig.isNotBlank()) {
                    val dsaPk = runCatching { fromHex(doc.optString("ml_dsa_pk")) }.getOrNull()
                    val sigBytes = runCatching { Base64.getDecoder().decode(hsSig) }.getOrNull()
                    val canonical = listOf(
                        "ELYSIUMX2-SERVER-HS-V2",
                        hex(sid).lowercase(),
                        hex(PqcCrypto.sha3(pkTls)).lowercase(),
                        respJson?.optString("aead").orEmpty(),
                        ssTlsMode ?: "pk_tls_bind",
                        if (directionalNonces) "1" else "0",
                        serverX25519B64,
                        (respJson?.optInt("window", 64) ?: 64).toString(),
                    ).joinToString("|")
                    val okSig = hsSig.isNotBlank() && dsaPk != null && sigBytes != null &&
                        runCatching { verifyMlDsa(dsaPk, PqcCrypto.sha3(canonical.toByteArray(Charsets.UTF_8)), sigBytes) }.getOrDefault(false)
                    if (!okSig) {
                        modes[host] = "FAIL_CLOSED"
                        return null
                    }
                }
                val session = WrapSession(
                    host,
                    origin,
                    pkTls.copyOf(),
                    sid,
                    keys,
                    handshakePath,
                    doc.optString("tunnel_path", "/.well-known/elysiumx2-pqc/tunnel"),
                    directionalNonces = directionalNonces,
                    ephemeralX25519 = usedX25519,
                    endpointNonce = endpointNonce,
                )
                sessions[host] = session
                modes[host] = if (coherence.badge == "IPFS Anchor Expired — awaiting renewal") "IPFS_EXPIRED" else "TWO_PARTY_PQC"
                session
            }
        } catch (_: Exception) {
            if (modes[host] != "FAIL_CLOSED" && modes[host] != "IPFS_EXPIRED" && modes[host] != "TWO_PARTY_PQC") {
                // An exception after this host's wrapper was discovered fails closed for this host only;
                // other hosts/IPs/tabs keep their own independent mode.
                modes[host] = if (discovered) "FAIL_CLOSED" else "UNIDIRECTIONAL"
            }
            null
        }
    }

    private fun verifyCoherence(
        client: OkHttpClient,
        host: String,
        port: Int,
        remoteAddress: String,
        tlsVersion: String,
        pkTls: ByteArray,
        doc: JSONObject,
        base: WrapReport,
    ): WrapReport {
        val anchorName = CertbotWire.anchorName(host, doc.optString("dns_anchor_record").ifBlank { null })
        val v4 = DnsAnchor.lookupQuorum(anchorName, txtLookup)
        val v6 = DnsAnchor.lookupQuorum("_elysiumx2-pqc-v6.$host", txtLookup)
        val quorum = if (v4.quorum == "split" || v6.quorum == "split") "split" else if (v4.quorum == "ok" || v6.quorum == "ok") "majority" else "unconfigured"
        val fields = DnsAnchor.parseFields(v4.records) + DnsAnchor.parseFields(v6.records)
        val alg = doc.optString("alg_suite").ifBlank { if (tlsVersion.contains("1.3")) "X25519MLKEM768" else tlsVersion }
        fun failed(reason: String, title: String = "Tamper / Cert-Firewall Violation / Rogue Reinstall") = base.copy(
            badge = title, title = title, algSuite = alg, dnsQuorum = quorum, reason = reason, ipfsLock = if (fields["ipfs_cid"].isNullOrBlank()) "Not Enabled" else "Enabled", ipfsCid = fields["ipfs_cid"],
        )
        if (quorum == "split") return failed("DNS TXT quorum split")
        val ecdsaPk = HybridSig.compressed(
            HybridSig.decodeKey(doc.optString("parent_pub_b64").ifBlank { null })
                ?: HybridSig.decodeKey(doc.optString("parent_ecdsa_pk").ifBlank { null })
                ?: ByteArray(0),
        )
        val mldsaPk = HybridSig.decodeKey(doc.optString("parent_mldsa65_pub_b64").ifBlank { doc.optString("parent_mldsa_pk").ifBlank { null } })
        val parentFp = doc.optString("parent_pub_fp").ifBlank {
            when {
                ecdsaPk != null -> IpfsLock.parentFingerprint(ecdsaPk)
                mldsaPk != null -> IpfsLock.parentFingerprint(mldsaPk)
                else -> ""
            }
        }
        val childFp = CertbotWire.childHash(doc) ?: doc.optString("child_pub_fp")
        val ecdsaSig = doc.optString("parent_ecdsa_sig").ifBlank { doc.optJSONObject("child_delegation")?.optString("ecdsa_sig") }
        val childPkHex = doc.optJSONObject("child_delegation")?.optString("child_pk")?.ifBlank { null }
            ?: doc.optJSONObject("child_delegation")?.optString("zk_pub_y")?.ifBlank { null }
        if (!ecdsaSig.isNullOrBlank() && ecdsaPk != null && !childPkHex.isNullOrBlank()) {
            val childPk = fromHex(childPkHex)
            val digest = PqcCrypto.sha3(PqcCrypto.concat(pkTls, childPk, WRAP_V2_LABEL.toByteArray()))
            if (!HybridSig.verifyEcdsa(ecdsaPk, digest, ecdsaSig)) return failed("hybrid ECDSA delegation rejected")
        }
        val advertised = CertbotWire.discoveryFirewall(doc)
        if (!fields["ep_sha3"].isNullOrBlank() && advertised == null) return failed("endpoint_firewall missing")
        if (advertised != null && !fields["ep_sha3"].isNullOrBlank() &&
            !advertised.optString("ep_sha3").equals(fields["ep_sha3"], true)
        ) return failed("ep_sha3 DNS mismatch")
        val firewall = CertFirewall.verify(advertised, host, port, remoteAddress.ifBlank { host }, pkTls.let { hex(PqcCrypto.sha3(it)) })
        if (!firewall.ok) return failed("cert-firewall ${firewall.reason}").copy(certFirewall = "failed", matchedIp = firewall.matchedIp, matchedPort = firewall.matchedPort, epSha3 = firewall.epSha3)
        // F14: Reverse-compatible Taproot-style ECDSA P-384 curve merge verification
        val taprootMeta = doc.optJSONObject("taproot_merge")
        if (taprootMeta != null) {
            val liveLeafHex = TaprootMerge.extractP384UncompressedFromSpki(pkTls)
                ?: return failed("taproot_merge requires P-384 TLS leaf certificate").copy(certFirewall = firewall.status, matchedIp = firewall.matchedIp, matchedPort = firewall.matchedPort, epSha3 = firewall.epSha3)
            val normRemote = CertFirewall.normalizeIp(remoteAddress.ifBlank { host })
            val isV6 = normRemote.contains(":")
            val observedV4 = if (isV6) taprootMeta.optString("bound_ipv4") else normRemote
            val observedV6 = if (isV6) normRemote else taprootMeta.optString("bound_ipv6")
            val sha256 = MessageDigest.getInstance("SHA-256")
            val dsaSha256 = hex(sha256.digest(fromHex(doc.optString("ml_dsa_pk"))))
            val kemSha256 = hex(MessageDigest.getInstance("SHA-256").digest(fromHex(doc.optString("ml_kem_pk"))))
            val mergeRes = TaprootMerge.verify(
                taprootMeta,
                TaprootMergeObserved(
                    domain = host,
                    ipv4 = observedV4,
                    ipv6 = observedV6,
                    port = port,
                    pqcMldsa65PubSha256 = dsaSha256,
                    pqcMlkem768PubSha256 = kemSha256,
                    liveLeafPubKeyHex = liveLeafHex,
                ),
            )
            if (!mergeRes.valid) {
                val baseReason = mergeRes.reason ?: "taproot_merge curve check failed"
                val reason = if (baseReason.contains("taproot PQC key mismatch", ignoreCase = true)) {
                    baseReason
                } else {
                    "taproot PQC key mismatch: $baseReason"
                }
                return failed(reason).copy(certFirewall = firewall.status, matchedIp = firewall.matchedIp, matchedPort = firewall.matchedPort, epSha3 = firewall.epSha3)
            }
        }
        if (!fields["parent_pub_fp"].isNullOrBlank() && parentFp.isNotBlank() && !fields["parent_pub_fp"].equals(parentFp, true)) return failed("parent_pub_fp mismatch")
        if (!fields["child_pub_fp"].isNullOrBlank() && childFp.isNotBlank() && !fields["child_pub_fp"].equals(childFp, true)) return failed("child_pub_fp mismatch")
        val ipfs = IpfsLock.verify(client, fields, host, port, parentFp, childFp, firewall.epSha3 ?: fields["ep_sha3"].orEmpty(), ecdsaPk, mldsaPk)
        val common = base.copy(
            algSuite = alg,
            certFirewall = firewall.status,
            matchedIp = firewall.matchedIp,
            matchedPort = firewall.matchedPort,
            epSha3 = firewall.epSha3,
            dnsQuorum = quorum,
            ipfsLock = if (ipfs.enabled) "Enabled" else "Not Enabled",
            ipfsCid = ipfs.cid,
            ipfsEpoch = ipfs.epoch,
            issuedAt = ipfs.issuedAt,
            expiresAt = ipfs.expiresAt,
            genesis = ipfs.genesis,
            gateway = ipfs.gateway,
        )
        if (ipfs.outcome == "failed") return common.copy(badge = ipfs.reason ?: "Tamper / Cert-Firewall Violation / Rogue Reinstall", title = if (ipfs.reason == ROGUE_REINSTALL) ROGUE_REINSTALL else "Tamper / Cert-Firewall Violation / Rogue Reinstall", reason = ipfs.reason)
        if (ipfs.outcome == "expired") return common.copy(badge = "IPFS Anchor Expired — awaiting renewal", title = "IPFS Anchor Expired — awaiting renewal", reason = ipfs.reason)
        val dnsConfirmed = quorum == "majority" || base.dnsAnchor == "verified"
        val badge = when {
            ipfs.outcome == "verified" -> "Verified 3-Tier IPFS-Locked"
            dnsConfirmed -> "Verified 2-Tier"
            else -> "Verified (DNS not confirmed)"
        }
        return common.copy(badge = badge, title = TWO_PARTY_TITLE, reason = null)
    }

    @Synchronized
    fun tunnel(client: OkHttpClient, session: WrapSession, method: String, path: String, headers: Map<String, String>, body: String): JSONObject? {
        session.nTx += 1
        val plain = JSONObject()
            .put("method", method)
            .put("path", path)
            .put("headers", JSONObject(headers))
            .put("body", body)
            .toString()
            .toByteArray()
        val sealed = seal(session, plain, session.nTx)
        val payload = JSONObject().put("sid", hex(session.sid)).put("n", session.nTx).put("ciphertext", sealed.first).put("tag", sealed.second).toString()
        val url = session.origin.trimEnd('/') + session.tunnelPath
        client.newCall(Request.Builder().url(url).post(payload.toRequestBody("application/json".toMediaType())).build()).execute().use { response ->
            if (!response.isSuccessful) return null
            val envelope = JSONObject(response.body?.string() ?: return null)
            val opened = open(session, envelope) ?: return null
            return JSONObject(String(opened))
        }
    }

    fun isWrapProtocol(doc: JSONObject): Boolean {
        val protocol = doc.optString("protocol")
        if (protocol == "elysiumx2-pqc-v1" || protocol == "elysiumx2-pqc-v2") return true
        val versions = doc.optJSONArray("supported_versions") ?: return false
        for (i in 0 until versions.length()) {
            val version = versions.optString(i)
            if (version == "elysiumx2-pqc-v1" || version == "elysiumx2-pqc-v2") return true
        }
        return false
    }

    fun advertisesV2(doc: JSONObject): Boolean {
        if (doc.optString("protocol") == "elysiumx2-pqc-v2") return true
        val versions = doc.optJSONArray("supported_versions")
        if (versions != null) {
            for (i in 0 until versions.length()) if (versions.optString(i) == "elysiumx2-pqc-v2") return true
        }
        return doc.has("child_delegation") || doc.optString("zk_challenge_path").isNotBlank()
    }

    fun verifyDiscovery(doc: JSONObject, pkTls: ByteArray): Boolean {
        if (!isWrapProtocol(doc)) return false
        if (doc.optString("pk_tls_sha3_256") != hex(PqcCrypto.sha3(pkTls))) return false
        val suite = doc.optString("ml_kem_suite")
        if (suite.isNotBlank() && suite != "ML-KEM-768" && suite != "ML-KEM-1024") return false
        return try {
            verifyServerWrap(fromHex(doc.getString("ml_dsa_pk")), pkTls, fromHex(doc.getString("ml_kem_pk")), fromHex(doc.getString("binding_sig")))
        } catch (_: Exception) {
            false
        }
    }

    fun verifyChildDelegation(doc: JSONObject, pkTls: ByteArray): Boolean {
        val delegation = doc.optJSONObject("child_delegation")
        val certbot = !CertbotWire.field(doc, "parent_delegation_sig")?.toString().isNullOrBlank() ||
            !CertbotWire.field(doc, "pk_child_dsa_sha3_256")?.toString().isNullOrBlank()
        if (certbot) return verifyCertbotDelegation(doc, pkTls)
        if (delegation == null) return false
        return try {
            val childPk = fromHex(delegation.getString("child_pk"))
            if (delegation.optString("parent_pk_tls_sha3_256").isNotBlank() && delegation.optString("parent_pk_tls_sha3_256") != hex(PqcCrypto.sha3(pkTls))) return false
            if (delegation.optString("child_dsa_sha3") != hex(PqcCrypto.sha3(childPk))) return false
            val digest = PqcCrypto.sha3(PqcCrypto.concat(pkTls, childPk, WRAP_V2_LABEL.toByteArray()))
            verifyMlDsa(fromHex(doc.getString("ml_dsa_pk")), digest, fromHex(delegation.getString("sig")))
        } catch (_: Exception) {
            false
        }
    }

    private fun verifyCertbotDelegation(doc: JSONObject, pkTls: ByteArray): Boolean {
        return try {
            val payload = CertbotWire.delegationPayload(doc)
            val required = listOf("version", "domain", "pk_tls_sha3_256", "pk_child_dsa_sha3_256", "ml_kem_suite", "ml_kem_pk", "ml_dsa_pk", "zk_pub_y", "issued_at", "valid_until", "parent_alg")
            if (required.any { payload[it] == null || payload[it].toString().isBlank() }) return false
            if (payload["pk_tls_sha3_256"].toString().lowercase() != hex(PqcCrypto.sha3(pkTls))) return false
            val childBytes = CertbotWire.decodeKeyMaterial(payload["ml_dsa_pk"].toString()) ?: return false
            if (hex(PqcCrypto.sha3(childBytes)) != payload["pk_child_dsa_sha3_256"].toString().lowercase()) return false
            val untilText = payload["valid_until"]?.toString().orEmpty()
            val until = untilText.toLongOrNull() ?: runCatching { java.time.Instant.parse(untilText).epochSecond }.getOrNull()
            if (until != null && System.currentTimeMillis() / 1000 > until) return false
            val signature = CertbotWire.field(doc, "parent_delegation_sig")?.toString() ?: return false
            val spki = CertbotWire.decodeSpki(payload["parent_root_spki"]?.toString(), pkTls)
            CertbotWire.verifyParentSig(payload["parent_alg"].toString(), spki, CertbotWire.canonicalDelegationBytes(payload), signature)
        } catch (_: Exception) {
            false
        }
    }

    private fun verifyV2(client: OkHttpClient, origin: String, host: String, pkTls: ByteArray, doc: JSONObject): WrapReport {
        if (!verifyChildDelegation(doc, pkTls)) {
            return WrapReport("v2", if (doc.optString("pk_tls_sha3_256") == hex(PqcCrypto.sha3(pkTls))) "verified" else "failed", "failed", "not-advertised", "not-checked", null)
        }
        val zkOk = proveZk(client, origin, doc, pkTls)
        if (!zkOk) return WrapReport("v2", "verified", "verified", "failed", "not-checked", null)
        val childHash = CertbotWire.childHash(doc) ?: return WrapReport("v2", "verified", "verified", "verified", "mismatch", null)
        val advertised = doc.optString("dns_anchor_record").ifBlank { null }
        val anchor = DnsAnchor.lookup(host, childHash, advertised, txtLookup)
        return WrapReport("v2", "verified", "verified", "verified", anchor.status, anchor.name)
    }

    private fun decodeZkMaterial(text: String?): ByteArray? {
        val decoded = CertbotWire.decodeKeyMaterial(text) ?: return null
        return if (decoded.size in 16..64) decoded else null
    }

    private fun proveZk(client: OkHttpClient, origin: String, doc: JSONObject, pkTls: ByteArray): Boolean {
        val path = doc.optString("zk_challenge_path", "/.well-known/elysiumx2-pqc/zk-challenge")
        val sid = PqcCrypto.random(32)
        val challenge = PqcCrypto.random(32)
        val payload = JSONObject().put("sid", hex(sid)).put("challenge", hex(challenge)).toString()
        return try {
            client.newCall(
                Request.Builder().url(origin.trimEnd('/') + path).post(payload.toRequestBody("application/json".toMediaType())).build(),
            ).execute().use { response ->
                if (!response.isSuccessful) return false
                val body = JSONObject(response.body?.string() ?: return false)
                if (body.optString("commitment_R").isBlank()) {
                    val childPk = body.getString("child_pk")
                    val expected = doc.optJSONObject("child_delegation")?.optString("child_pk")
                    if (!expected.isNullOrBlank() && !childPk.equals(expected, true)) return false
                    val expectedHash = CertbotWire.childHash(doc)
                    val mlDsa = CertbotWire.decodeKeyMaterial(doc.optString("ml_dsa_pk").ifBlank { doc.optJSONObject("child_delegation")?.optString("ml_dsa_pk") })
                    val mlDsaHash = mlDsa?.let { hex(PqcCrypto.sha3(it)) }
                    if (!expectedHash.isNullOrBlank() && hex(PqcCrypto.sha3(fromHex(childPk))) != expectedHash && mlDsaHash != expectedHash) return false
                    return Schnorr.verify(fromHex(childPk), challenge, fromHex(body.getString("R")), fromHex(body.getString("s")))
                }
                if (body.optString("group") != "P-256") return false
                val rBytes = java.util.Base64.getDecoder().decode(body.getString("commitment_R"))
                val yBytes = java.util.Base64.getDecoder().decode(body.getString("pub_Y"))
                val sBytes = java.util.Base64.getDecoder().decode(body.getString("response_s"))
                if (sBytes.size != 32) return false
                val advertised = CertbotWire.decodeKeyMaterial(
                    doc.optJSONObject("child_delegation")?.optString("zk_pub_y")?.ifBlank { null } ?: doc.optString("zk_pub_y").ifBlank { null },
                ) ?: return false
                if (advertised.size != 33 || !advertised.contentEquals(yBytes)) return false
                val tlsHash = body.optString("pk_tls_sha3_256")
                if (tlsHash.isNotBlank() && !tlsHash.equals(hex(PqcCrypto.sha3(pkTls)), true)) return false
                val echoed = decodeZkMaterial(body.optString("sid").ifBlank { null })
                if (echoed != null && !echoed.contentEquals(sid)) return false
                Schnorr.verifyCertbot(rBytes, yBytes, sBytes, pkTls, challenge, sid)
            }
        } catch (_: Exception) {
            false
        }
    }

    private fun verifyServerWrap(publicKey: ByteArray, pkTls: ByteArray, mlKemPk: ByteArray, signature: ByteArray): Boolean {
        val digest = PqcCrypto.sha3(PqcCrypto.concat(pkTls, mlKemPk, WRAP_LABEL.toByteArray()))
        return verifyMlDsa(publicKey, digest, signature)
    }

    private fun verifyMlDsa(publicKey: ByteArray, digest: ByteArray, signature: ByteArray): Boolean {
        if (signature.size != 3309) return false
        val signer = MLDSASigner()
        signer.init(false, MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65, publicKey))
        signer.update(digest, 0, digest.size)
        return signer.verifySignature(signature)
    }

    /** F13: Dynamically dispatch ML-KEM-1024 or ML-KEM-768 based on advertised suite / key size. */
    fun encapsulateTo(suite: String?, pk: ByteArray): Pair<ByteArray, ByteArray> {
        val params = if (suite?.contains("1024") == true || pk.size == 1568) {
            MLKEMParameters.ml_kem_1024
        } else {
            MLKEMParameters.ml_kem_768
        }
        val generated = MLKEMGenerator(SecureRandom()).generateEncapsulated(MLKEMPublicKeyParameters(params, pk))
        return generated.encapsulation to generated.secret
    }

    fun envelopeNonce(kSess: ByteArray, n: Long, direction: String = "c2s"): ByteArray {
        val label = if (direction == "s2c") "ENV-NONCE-S2C" else "ENV-NONCE"
        return PqcCrypto.hkdfExpand(kSess, PqcCrypto.concat(label.toByteArray(), PqcCrypto.uint64(n)), 12)
    }

    private fun seal(session: WrapSession, plain: ByteArray, n: Long): Pair<String, String> {
        val nonce = envelopeNonce(session.keys.kSess, n, "c2s")
        val aad = PqcCrypto.concat(PqcCrypto.uint64(n), PqcCrypto.sha3(session.pkTls), session.sid, PqcCrypto.uint64(n))
        val blob = PqcCrypto.aesSeal(session.keys.kSess, nonce, plain, aad)
        return hex(blob.copyOfRange(0, blob.size - 16)) to hex(blob.copyOfRange(blob.size - 16, blob.size))
    }

    private fun open(session: WrapSession, envelope: JSONObject): ByteArray? {
        val n = envelope.getLong("n")
        if (n <= session.nRx) return null
        val dir = if (session.directionalNonces) "s2c" else "c2s"
        val nonce = envelopeNonce(session.keys.kSess, n, dir)
        val aad = PqcCrypto.concat(PqcCrypto.uint64(n), PqcCrypto.sha3(session.pkTls), session.sid, PqcCrypto.uint64(n))
        val blob = fromHex(envelope.getString("ciphertext")) + fromHex(envelope.getString("tag"))
        val plain = PqcCrypto.aesOpen(session.keys.kSess, nonce, blob, aad) ?: return null
        session.nRx = n
        return plain
    }

    fun hex(data: ByteArray): String = data.joinToString("") { "%02x".format(it) }

    fun fromHex(text: String): ByteArray {
        val clean = text.trim()
        return ByteArray(clean.length / 2) { i -> clean.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
    }
}
