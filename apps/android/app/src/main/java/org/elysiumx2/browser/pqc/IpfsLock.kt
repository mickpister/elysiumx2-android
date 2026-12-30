package org.elysiumx2.browser.pqc

import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject
import java.io.File
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

const val IPFS_MAX_LIFETIME_SEC = 63072000L
const val ROGUE_REINSTALL = "Rogue Reinstall / Root Mismatch Detected"
const val MAX_CHAIN_WALK_HOPS = 16

data class AnchorCacheEntry(
    val cid: String,
    val parentPubFp: String,
    val epoch: Int,
    val expiresAt: Long,
    val issuedAt: Long,
    val parentEcdsaPk: String? = null,
    val parentMlDsaPk: String? = null,
)

data class ExpiryTombstone(
    val lastExpiredAt: Long,
    val lastParentPubFp: String,
)

data class IpfsLockResult(
    val enabled: Boolean,
    val outcome: String,
    val cid: String?,
    val epoch: Int?,
    val issuedAt: Long?,
    val expiresAt: Long?,
    val gateway: String?,
    val genesis: String?,
    val reason: String?,
    val fetches: Int,
)

object AnchorCache {
    val entries = ConcurrentHashMap<String, AnchorCacheEntry>()
    val tombstones = ConcurrentHashMap<String, ExpiryTombstone>()
    @Volatile private var storageFile: File? = null
    private val ioLock = Any()

    /** F9: Persist IPFS anchors & tombstones to app filesDir so restarts do not wipe remembered anchors. */
    fun initStorage(file: File) {
        synchronized(ioLock) {
            storageFile = file
            loadFromDiskLocked(file)
        }
    }

    private fun loadFromDiskLocked(file: File) {
        if (!file.exists()) return
        try {
            val root = JSONObject(file.readText(Charsets.UTF_8))
            val ent = root.optJSONObject("entries")
            if (ent != null) {
                val keys = ent.keys()
                while (keys.hasNext()) {
                    val k = keys.next()
                    val o = ent.optJSONObject(k) ?: continue
                    entries[k.lowercase()] = AnchorCacheEntry(
                        cid = o.optString("cid"),
                        parentPubFp = o.optString("parent_pub_fp"),
                        epoch = o.optInt("epoch"),
                        expiresAt = o.optLong("expires_at"),
                        issuedAt = o.optLong("issued_at"),
                        parentEcdsaPk = o.optString("parent_ecdsa_pk").ifBlank { null },
                        parentMlDsaPk = o.optString("parent_mldsa_pk").ifBlank { null },
                    )
                }
            }
            val tomb = root.optJSONObject("tombstones")
            if (tomb != null) {
                val keys = tomb.keys()
                while (keys.hasNext()) {
                    val k = keys.next()
                    val o = tomb.optJSONObject(k) ?: continue
                    tombstones[k.lowercase()] = ExpiryTombstone(
                        lastExpiredAt = o.optLong("last_expired_at"),
                        lastParentPubFp = o.optString("last_parent_pub_fp"),
                    )
                }
            }
        } catch (_: Exception) {
            /* keep existing in-memory state if file is unreadable */
        }
    }

    private fun persistToDisk() {
        val target = storageFile ?: return
        synchronized(ioLock) {
            try {
                target.parentFile?.mkdirs()
                val ent = JSONObject()
                for ((k, v) in entries) {
                    val o = JSONObject()
                        .put("cid", v.cid)
                        .put("parent_pub_fp", v.parentPubFp)
                        .put("epoch", v.epoch)
                        .put("expires_at", v.expiresAt)
                        .put("issued_at", v.issuedAt)
                    if (v.parentEcdsaPk != null) o.put("parent_ecdsa_pk", v.parentEcdsaPk)
                    if (v.parentMlDsaPk != null) o.put("parent_mldsa_pk", v.parentMlDsaPk)
                    ent.put(k, o)
                }
                val tomb = JSONObject()
                for ((k, v) in tombstones) {
                    tomb.put(
                        k,
                        JSONObject()
                            .put("last_expired_at", v.lastExpiredAt)
                            .put("last_parent_pub_fp", v.lastParentPubFp),
                    )
                }
                val root = JSONObject().put("entries", ent).put("tombstones", tomb)
                val tmp = File(target.parentFile, target.name + ".tmp")
                tmp.writeText(root.toString(), Charsets.UTF_8)
                if (!tmp.renameTo(target)) {
                    target.writeText(root.toString(), Charsets.UTF_8)
                    tmp.delete()
                }
            } catch (_: Exception) {
                /* best-effort disk persistence */
            }
        }
    }

    fun get(domain: String) = entries[domain.lowercase()]
    fun set(domain: String, entry: AnchorCacheEntry) {
        entries[domain.lowercase()] = entry
        persistToDisk()
    }
    fun delete(domain: String) {
        entries.remove(domain.lowercase())
        persistToDisk()
    }
    fun getTombstone(domain: String) = tombstones[domain.lowercase()]
    fun setTombstone(domain: String, tombstone: ExpiryTombstone) {
        tombstones[domain.lowercase()] = tombstone
        persistToDisk()
    }
    fun clearTombstone(domain: String) {
        tombstones.remove(domain.lowercase())
        persistToDisk()
    }
    fun evictExpired(domain: String, entry: AnchorCacheEntry) {
        setTombstone(domain, ExpiryTombstone(entry.expiresAt, entry.parentPubFp.lowercase()))
        delete(domain)
    }
}

object IpfsLock {
    private val gateways = listOf(
        "https://dweb.link/ipfs/",
        "https://ipfs.io/ipfs/",
        "https://gateway.pinata.cloud/ipfs/",
    )
    var fetcher: ((String) -> ByteArray?)? = null
    var nowSeconds: (() -> Long)? = null

    fun parentFingerprint(publicKey: ByteArray): String = WrapRuntime.hex(PqcCrypto.sha3(HybridSig.compressed(publicKey) ?: publicKey))

    fun parseAnchorTime(value: Any?): Long? {
        when (value) {
            null, JSONObject.NULL -> return null
            is Number -> {
                val numeric = value.toLong()
                return if (numeric > 1_000_000_000_000L) numeric / 1000 else numeric
            }
            is String -> {
                val text = value.trim()
                if (text.isEmpty()) return null
                text.toLongOrNull()?.let { return if (it > 1_000_000_000_000L) it / 1000 else it }
                return try {
                    java.time.Instant.parse(text).epochSecond
                } catch (_: Exception) {
                    null
                }
            }
            else -> return null
        }
    }

    fun verify(
        client: OkHttpClient?,
        dns: Map<String, String>,
        domain: String,
        port: Int,
        parentPubFp: String,
        childPubFp: String,
        epSha3: String,
        ecdsaPk: ByteArray?,
        mldsaPk: ByteArray?,
    ): IpfsLockResult {
        val now = nowSeconds?.invoke() ?: (System.currentTimeMillis() / 1000)
        var fetches = 0
        val cid = dns["ipfs_cid"]
        val cached = AnchorCache.get(domain)
        if (cached != null && now > cached.expiresAt) AnchorCache.evictExpired(domain, cached)
        val active = AnchorCache.get(domain)
        val tombstone = AnchorCache.getTombstone(domain)
        fun result(outcome: String, reason: String?, extraFetches: Int = fetches, gateway: String? = null, genesis: String? = null, issued: Long? = null, expires: Long? = parseAnchorTime(dns["ipfs_exp"]), epoch: Int? = dns["ipfs_epoch"]?.toIntOrNull()) =
            IpfsLockResult(outcome != "not-enabled", outcome, cid, epoch, issued, expires, gateway, genesis, reason, extraFetches)

        // F9: Fail closed if DNS strips ipfs_cid while an unexpired anchor is cached
        if (cid.isNullOrBlank()) {
            if (active != null && now <= active.expiresAt) {
                return IpfsLockResult(
                    true,
                    "failed",
                    active.cid,
                    active.epoch,
                    active.issuedAt,
                    active.expiresAt,
                    null,
                    null,
                    "IPFS Lock stripped from DNS before expiry",
                    0,
                )
            }
            return result("not-enabled", null)
        }
        val dnsExp = parseAnchorTime(dns["ipfs_exp"])
        if ((dnsExp != null && now > dnsExp) || (cached != null && now > cached.expiresAt && cached.cid == cid)) {
            if (dnsExp != null && now > dnsExp && tombstone == null) {
                AnchorCache.setTombstone(domain, ExpiryTombstone(dnsExp, (cached?.parentPubFp ?: parentPubFp).lowercase()))
            }
            return result("expired", "IPFS Anchor Expired — awaiting renewal")
        }
        val host = if (port != 443) "$domain:$port" else domain
        val urls = gateways.map { it + cid } + "https://$host/.well-known/elysiumx2-anchor"
        var bytes: ByteArray? = null
        var gateway: String? = null
        for (url in urls) {
            fetches += 1
            val got = fetcher?.invoke(url) ?: client?.let { fetch(it, url) }
            if (got != null && got.isNotEmpty()) {
                bytes = got
                gateway = url
                break
            }
        }
        if (bytes == null || gateway == null) return result("failed", "anchor fetch failed")
        if (!Cid.matches(cid, bytes)) return result("failed", "CIDv1 mismatch")
        val text = String(bytes, Charsets.UTF_8)
        if (text.endsWith("\n") || text.endsWith("\r")) return result("failed", "anchor envelope rejected")
        val envelope = try { JSONObject(text) } catch (_: Exception) { return result("failed", "anchor envelope rejected") }
        if (CanonicalJson.encode(envelope) != text) return result("failed", "anchor envelope rejected")
        val envelopeKeys = envelope.keys().asSequence().toList().sorted()
        if (envelopeKeys != listOf("ecdsa_sig_b64", "mldsa65_sig_b64", "payload", "sig_alg")) return result("failed", "anchor envelope rejected")
        if (envelope.optString("sig_alg") != HybridSig.CERTBOT_SIG_ALG) return result("failed", "anchor envelope rejected")
        val payload = envelope.optJSONObject("payload") ?: return result("failed", "anchor envelope rejected")
        val payloadKeys = payload.keys().asSequence().toList().sorted()
        if (payloadKeys != listOf("alg_suite", "child_pub_fp", "domain", "ep_sha3", "ep_v6_sha3", "epoch", "expires_at", "issued_at", "parent_mldsa65_pub_b64", "parent_pub_b64", "parent_pub_fp", "prev_cid", "private_ports_salted_hash", "protocol_version", "subdomains")) {
            return result("failed", "anchor envelope rejected")
        }
        val issued = parseAnchorTime(payload.opt("issued_at")) ?: return result("failed", "anchor envelope rejected")
        val expires = parseAnchorTime(payload.opt("expires_at")) ?: return result("failed", "anchor envelope rejected")
        val epoch = payload.optInt("epoch")
        val payloadParent = HybridSig.decodeKey(payload.optString("parent_pub_b64"))
        val payloadMl = HybridSig.decodeKey(payload.optString("parent_mldsa65_pub_b64"))
        if (payloadParent == null || payloadParent.size != 33 || payloadMl == null || payloadMl.size != 1952) return result("failed", "anchor envelope rejected")
        if (parentFingerprint(payloadParent) != payload.optString("parent_pub_fp").lowercase()) return result("failed", "anchor envelope rejected")
        if (expires <= issued || expires - issued > IPFS_MAX_LIFETIME_SEC) return result("failed", "anchor lifetime exceeds 730 days", issued = issued, expires = expires, epoch = epoch)
        if (now > expires) {
            AnchorCache.evictExpired(domain, AnchorCacheEntry(cid, payload.optString("parent_pub_fp").lowercase(), epoch, expires, issued))
            return result("expired", "IPFS Anchor Expired — awaiting renewal", issued = issued, expires = expires, epoch = epoch)
        }
        if (dnsExp != null && dnsExp != expires) return result("failed", "ipfs_exp mismatch")
        val dnsEpoch = dns["ipfs_epoch"]?.toIntOrNull()
        if (dnsEpoch != null && dnsEpoch != epoch) return result("failed", "ipfs_epoch mismatch")
        if (!dns["alg"].isNullOrBlank() && dns["alg"] != HybridSig.CERTBOT_SIG_ALG) return result("failed", "anchor envelope rejected")
        val message = CanonicalJson.encode(payload).toByteArray()
        // F19: Match root domain OR signed payload.subdomains (exact or single-label wildcard)
        val visitedHost = domain.trim().trimEnd('.').lowercase()
        val anchorRoot = payload.optString("domain").trim().trimEnd('.').lowercase()
        val subArray = payload.optJSONArray("subdomains")
        var subMatched = false
        if (subArray != null) {
            for (i in 0 until subArray.length()) {
                val sub = subArray.optString(i).trim().trimEnd('.').lowercase()
                if (sub.isEmpty()) continue
                if (sub == visitedHost) {
                    subMatched = true
                    break
                }
                if (sub.startsWith("*.")) {
                    val suffix = sub.removePrefix("*.")
                    if (visitedHost.endsWith(".$suffix") && visitedHost.length > suffix.length + 1) {
                        val prefix = visitedHost.substring(0, visitedHost.length - suffix.length - 1)
                        if (!prefix.contains('.')) {
                            subMatched = true
                            break
                        }
                    }
                }
            }
        }
        val domainOk = visitedHost == anchorRoot || subMatched
        val fieldsOk = domainOk &&
            payload.optString("parent_pub_fp").equals(parentPubFp, true) &&
            payload.optString("child_pub_fp").equals(childPubFp, true) &&
            payload.optString("ep_sha3").equals(epSha3, true)
        if (!fieldsOk) return result("failed", "broadcast coherence mismatch")
        val liveCompressed = ecdsaPk?.let { HybridSig.compressed(it) }
        val liveOk = liveCompressed != null && liveCompressed.contentEquals(payloadParent) && mldsaPk != null && mldsaPk.contentEquals(payloadMl) &&
            HybridSig.verifyCertbotHybrid(message, envelope.optString("ecdsa_sig_b64"), envelope.optString("mldsa65_sig_b64"), envelope.optString("sig_alg"), ecdsaPk, mldsaPk)
        // F10 + Claim #4: Enforce strict epoch monotonicity and anti-equivocation while unexpired anchor is active,
        // allowing skipped-epoch advances (e.g. epoch 1 -> 3 or 1 -> 5) for the same parent key with an opportunistic
        // bounded prev_cid walk (max 16 hops), while requiring a full verified chain walk on parent key rotation.
        if (active != null && now <= active.expiresAt) {
            if (epoch < active.epoch) {
                return result("failed", "IPFS anchor epoch rollback rejected", issued = issued, expires = expires, epoch = epoch)
            }
            if (epoch == active.epoch && cid != active.cid) {
                return result("failed", "IPFS anchor epoch equivocation rejected", issued = issued, expires = expires, epoch = epoch)
            }
            val cachedEcdsa = HybridSig.decodeKey(active.parentEcdsaPk)
            val cachedMl = HybridSig.decodeKey(active.parentMlDsaPk)
            val sameParentKeys = active.parentPubFp.equals(payload.optString("parent_pub_fp"), true) &&
                (cachedEcdsa == null || cachedEcdsa.contentEquals(payloadParent)) &&
                (cachedMl == null || cachedMl.contentEquals(payloadMl))
            if (sameParentKeys) {
                if (!liveOk) return result("failed", "parent signature rejected")
                val prevCid = payload.optString("prev_cid")
                if (cid != active.cid && prevCid.isNotBlank() && prevCid != active.cid) {
                    walkAnchorChain(
                        client = client,
                        domain = domain,
                        port = port,
                        startPrevCid = prevCid,
                        startEpoch = epoch,
                        targetCid = active.cid,
                        targetEpoch = active.epoch,
                        targetEcdsa = cachedEcdsa,
                        targetMl = cachedMl,
                        requireComplete = false,
                        currentParentEcdsa = payloadParent,
                        currentParentMl = payloadMl,
                        onFetch = { fetches += 1 },
                    )
                    // Same parent: the walk is opportunistic; a walk failure never rejects a live-signed same-parent advance.
                }
            } else {
                // Parent key rotated while unexpired anchor is active: require full verified chain walk to active.cid
                val prevCid = payload.optString("prev_cid")
                if (prevCid == active.cid) {
                    val directSigned = HybridSig.verifyCertbotHybrid(
                        message,
                        envelope.optString("ecdsa_sig_b64"),
                        envelope.optString("mldsa65_sig_b64"),
                        envelope.optString("sig_alg"),
                        cachedEcdsa,
                        cachedMl,
                    )
                    if (!directSigned) return result("failed", ROGUE_REINSTALL)
                } else {
                    if (prevCid.isBlank()) return result("failed", ROGUE_REINSTALL)
                    // Require live signature OR predecessor-signed chain; walk back to active.cid
                    val walkErr = walkAnchorChain(
                        client = client,
                        domain = domain,
                        port = port,
                        startPrevCid = prevCid,
                        startEpoch = epoch,
                        targetCid = active.cid,
                        targetEpoch = active.epoch,
                        targetEcdsa = cachedEcdsa,
                        targetMl = cachedMl,
                        requireComplete = true,
                        currentParentEcdsa = payloadParent,
                        currentParentMl = payloadMl,
                        headEnvelope = envelope,
                        headMessage = message,
                        onFetch = { fetches += 1 },
                    )
                    if (walkErr != null) return result("failed", ROGUE_REINSTALL, issued = issued, expires = expires, epoch = epoch)
                }
            }
        } else if (!liveOk) {
            return result("failed", "parent signature rejected")
        }
        val expiredAt = tombstone?.lastExpiredAt ?: if (cached != null && now > cached.expiresAt) cached.expiresAt else null
        if (expiredAt != null && issued < expiredAt) return result("failed", "epoch handoff rejected")
        AnchorCache.set(
            domain,
            AnchorCacheEntry(cid, payload.optString("parent_pub_fp").lowercase(), epoch, expires, issued, payloadParent.let { WrapRuntime.hex(it) }, payloadMl.let { WrapRuntime.hex(it) }),
        )
        AnchorCache.clearTombstone(domain)
        val genesis = payload.optString("prev_cid").ifBlank { "genesis" }.let { if (it == "genesis") it else "chain $it" }
        return IpfsLockResult(true, "verified", cid, epoch, issued, expires, gateway, genesis, null, fetches)
    }


    private fun walkAnchorChain(
        client: OkHttpClient?,
        domain: String,
        port: Int,
        startPrevCid: String,
        startEpoch: Int,
        targetCid: String,
        targetEpoch: Int,
        targetEcdsa: ByteArray?,
        targetMl: ByteArray?,
        requireComplete: Boolean,
        currentParentEcdsa: ByteArray,
        currentParentMl: ByteArray,
        headEnvelope: JSONObject? = null,
        headMessage: ByteArray? = null,
        onFetch: () -> Unit,
    ): String? {
        val host = if (port != 443) "$domain:$port" else domain
        val visited = HashSet<String>()
        var nextCid = startPrevCid
        var prevEpoch = startEpoch
        var childEnvelope = headEnvelope
        var childMessage = headMessage
        var childParentEcdsa = currentParentEcdsa
        var childParentMl = currentParentMl

        for (hop in 0 until MAX_CHAIN_WALK_HOPS) {
            if (nextCid.isBlank() || !visited.add(nextCid)) {
                return if (requireComplete) ROGUE_REINSTALL else null
            }
            if (nextCid == targetCid) {
                // T5: reached the cached anchor directly.
                return null
            }
            val urls = gateways.map { it + nextCid } + "https://$host/.well-known/elysiumx2-anchor"
            var raw: ByteArray? = null
            for (url in urls) {
                onFetch()
                val got = fetcher?.invoke(url) ?: client?.let { fetch(it, url) }
                // T5: the origin well-known path serves only the CURRENT anchor, so accept a reply
                // only when it matches the requested older CID; otherwise try the next source.
                if (got != null && got.isNotEmpty() && Cid.matches(nextCid, got)) {
                    raw = got
                    break
                }
            }
            if (raw == null) {
                return if (requireComplete) ROGUE_REINSTALL else null
            }
            val text = String(raw, Charsets.UTF_8)
            if (text.endsWith("\n") || text.endsWith("\r")) return "anchor envelope rejected"
            val env = try { JSONObject(text) } catch (_: Exception) { return "anchor envelope rejected" }
            if (CanonicalJson.encode(env) != text) return "anchor envelope rejected"
            val pay = env.optJSONObject("payload") ?: return "anchor envelope rejected"
            val hopEpoch = pay.optInt("epoch", -1)
            if (hopEpoch <= targetEpoch || hopEpoch >= prevEpoch) {
                return "IPFS anchor epoch rollback rejected"
            }
            val hopEcdsa = HybridSig.decodeKey(pay.optString("parent_pub_b64")) ?: return "anchor envelope rejected"
            val hopMl = HybridSig.decodeKey(pay.optString("parent_mldsa65_pub_b64")) ?: return "anchor envelope rejected"
            val hopMsg = CanonicalJson.encode(pay).toByteArray()

            // Verify child hop was signed by either its own parent (if same parent) or this predecessor's parent
            if (childEnvelope != null && childMessage != null) {
                val childSignedByHop = HybridSig.verifyCertbotHybrid(
                    childMessage,
                    childEnvelope.optString("ecdsa_sig_b64"),
                    childEnvelope.optString("mldsa65_sig_b64"),
                    childEnvelope.optString("sig_alg"),
                    hopEcdsa,
                    hopMl,
                )
                val sameParentAsHop = hopEcdsa.contentEquals(childParentEcdsa) && hopMl.contentEquals(childParentMl)
                if (!childSignedByHop && (!sameParentAsHop || !HybridSig.verifyCertbotHybrid(
                        childMessage,
                        childEnvelope.optString("ecdsa_sig_b64"),
                        childEnvelope.optString("mldsa65_sig_b64"),
                        childEnvelope.optString("sig_alg"),
                        childParentEcdsa,
                        childParentMl,
                    ))
                ) {
                    return if (requireComplete) ROGUE_REINSTALL else "parent signature rejected"
                }
            }

            // Verify this hop's own signature (either self-signed or signed by target if it links directly to targetCid)
            val hopPrev = pay.optString("prev_cid")
            if (hopPrev == targetCid) {
                val targetKeyOk = HybridSig.verifyCertbotHybrid(
                    hopMsg,
                    env.optString("ecdsa_sig_b64"),
                    env.optString("mldsa65_sig_b64"),
                    env.optString("sig_alg"),
                    targetEcdsa ?: hopEcdsa,
                    targetMl ?: hopMl,
                )
                if (!targetKeyOk) return if (requireComplete) ROGUE_REINSTALL else "parent signature rejected"
                return null
            }

            val selfSigned = HybridSig.verifyCertbotHybrid(
                hopMsg,
                env.optString("ecdsa_sig_b64"),
                env.optString("mldsa65_sig_b64"),
                env.optString("sig_alg"),
                hopEcdsa,
                hopMl,
            )
            if (!selfSigned && !requireComplete) return "parent signature rejected"

            prevEpoch = hopEpoch
            childEnvelope = env
            childMessage = hopMsg
            childParentEcdsa = hopEcdsa
            childParentMl = hopMl
            nextCid = hopPrev
        }
        return if (requireComplete) ROGUE_REINSTALL else null
    }

    private fun fetch(client: OkHttpClient, url: String): ByteArray? {
        return try {
            val timed = client.newBuilder().callTimeout(4, TimeUnit.SECONDS).build()
            timed.newCall(Request.Builder().url(url).get().build()).execute().use { response ->
                if (!response.isSuccessful) null else response.body?.bytes()
            }
        } catch (_: Exception) {
            null
        }
    }
}
