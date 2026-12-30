package org.elysiumx2.browser.dnis

import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.PrivateKey

/**
 * Signed Container Role Record & Chain (CONTRACT-v2 §1).
 *
 * One unified container per label with a hybrid Ed25519+ML-DSA-65 signed role record:
 *  - role: "linux-kernel" | "irc-forum"
 *  - mode: "web-server" | "private-desktop" | "irc-forum"
 *  - visibility: "public" | "private" (private-desktop MUST be "private")
 *  - append-only chain with monotonic sequence + previousDigest (rollback/replay rejected fail-closed)
 *  - IRC forum role requires ircCrossSignature from IRC root Ed25519 key (+ optional ML-DSA-65)
 *  - Reformat requires root-cert challenge signature, confirmation, key backup, and sequence+1.
 */
object ContainerRole {
    const val SCHEMA = "elysiumx2-dnis-container-role/1"
    val ZERO_DIGEST = "0".repeat(64)

    data class ValidationResult(
        val valid: Boolean,
        val reason: String,
        val recordDigestHex: String = "",
        val role: String = "",
        val mode: String = "",
        val visibility: String = "",
        val nodeAddress: String = "",
        val sequence: Int = 0,
    )

    fun isAllowedCombination(role: String, mode: String, visibility: String): Boolean {
        if (visibility != "public" && visibility != "private") return false
        return when (role) {
            "linux-kernel" -> when (mode) {
                "web-server" -> true
                "private-desktop" -> visibility == "private"
                else -> false
            }
            "irc-forum" -> mode == "irc-forum"
            else -> false
        }
    }

    fun normalizePem(pem: String): String = pem.replace("\r\n", "\n").trim() + "\n"

    /** Normative CONTRACT-v2 §1.3 signing transcript. */
    fun signingTranscript(record: JSONObject): ByteArray {
        return DnisCrypto.domainHash(
            "ElysiumX2/DNIS/ContainerRole/v1",
            record.getString("schema"),
            record.getString("role"),
            record.getString("mode"),
            record.getString("visibility"),
            record.getInt("sequence").toString(),
            record.getString("previousDigest").lowercase(),
            record.getString("genesisAnchor").lowercase(),
            record.getString("nodeAddress"),
            record.getString("ceremonyDigest").lowercase(),
            record.getLong("issuedAt").toString(),
            normalizePem(record.getString("issuerClassicalPublicKeyPem")),
            record.getString("issuerPqcPublicKeyHex").lowercase(),
        )
    }

    /** Normative CONTRACT-v2 §1.3 IRC cross-signature transcript. */
    fun ircCrossTranscript(
        signingTranscriptHex: String,
        ircHostAddress: String,
        ircRootClassicalPublicKeyPem: String,
    ): ByteArray {
        return DnisCrypto.domainHash(
            "ElysiumX2/DNIS/ContainerRoleIrcCrossSig/v1",
            signingTranscriptHex.lowercase(),
            ircHostAddress,
            normalizePem(ircRootClassicalPublicKeyPem),
        )
    }

    /** Normative CONTRACT-v2 §1.3 full record digest. */
    fun computeRecordDigestHex(record: JSONObject): String {
        val tsHex = DnisCrypto.hex(signingTranscript(record))
        val sig = record.getJSONObject("signature")
        val irc = record.optJSONObject("ircCrossSignature")
        val ircEd = irc?.optString("ed25519SignatureBase64", "") ?: ""
        val ircMl = irc?.optString("mlDsaSignatureHex", "") ?: ""
        return DnisCrypto.hex(
            DnisCrypto.domainHash(
                "ElysiumX2/DNIS/ContainerRoleDigest/v1",
                tsHex,
                sig.getString("classicalSigBase64"),
                sig.getString("pqcSignatureHex"),
                ircEd,
                ircMl,
            ),
        )
    }

    /** Normative CONTRACT-v2 §1.4 reformat challenge transcript. */
    fun reformatChallengeTranscript(
        nodeAddress: String,
        currentRecordDigestHex: String,
        nonceHex: String,
        newRole: String,
        newMode: String,
        newVisibility: String,
    ): ByteArray {
        return DnisCrypto.domainHash(
            "ElysiumX2/DNIS/RoleReformatChallenge/v1",
            nodeAddress,
            currentRecordDigestHex.lowercase(),
            nonceHex.lowercase(),
            newRole,
            newMode,
            newVisibility,
        )
    }

    /** Issue a new signed ContainerRoleRecord (sequence 1 or sequence+1). */
    fun issueRecord(
        role: String,
        mode: String,
        visibility: String,
        nodeAddress: String,
        ceremonyDigest: String,
        issuerClassicalPublicKeyPem: String,
        issuerPqcPublicKeyHex: String,
        signHybrid: (ByteArray) -> JSONObject,
        sequence: Int = 1,
        previousDigest: String = ZERO_DIGEST,
        issuedAt: Long = System.currentTimeMillis(),
        ircHostAddress: String? = null,
        ircRootEd25519Priv: PrivateKey? = null,
        ircRootClassicalPublicKeyPem: String? = null,
        ircRootEd25519PublicKeyHex: String? = null,
    ): JSONObject {
        require(isAllowedCombination(role, mode, visibility)) {
            "Invalid container role/mode/visibility combination: $role / $mode / $visibility"
        }
        val canonical = DnisAddress.parse(nodeAddress)?.canonical
            ?: throw IllegalArgumentException("Invalid canonical nodeAddress: $nodeAddress")
        require(sequence >= 1) { "sequence must be >= 1" }
        if (sequence == 1) require(previousDigest == ZERO_DIGEST) { "sequence 1 requires zero previousDigest" }

        val normPem = normalizePem(issuerClassicalPublicKeyPem)
        val record = JSONObject()
            .put("schema", SCHEMA)
            .put("role", role)
            .put("mode", mode)
            .put("visibility", visibility)
            .put("sequence", sequence)
            .put("previousDigest", previousDigest.lowercase())
            .put("genesisAnchor", DnisGenesis.GENESIS_ANCHOR_HEX)
            .put("nodeAddress", canonical)
            .put("ceremonyDigest", ceremonyDigest.lowercase())
            .put("issuedAt", issuedAt)
            .put("issuerClassicalPublicKeyPem", normPem)
            .put("issuerPqcPublicKeyHex", issuerPqcPublicKeyHex.lowercase())

        val ts = signingTranscript(record)
        val sig = signHybrid(ts)
        record.put("signature", sig)

        if (role == "irc-forum" || mode == "irc-forum") {
            val host = DnisAddress.parse(ircHostAddress ?: canonical)?.canonical
                ?: throw IllegalArgumentException("Valid ircHostAddress required for irc-forum role")
            val priv = ircRootEd25519Priv ?: throw IllegalArgumentException("IRC root Ed25519 private key required")
            val pubPem = normalizePem(ircRootClassicalPublicKeyPem ?: normPem)
            val crossTs = ircCrossTranscript(DnisCrypto.hex(ts), host, pubPem)
            val edSig = DnisCrypto.ed25519Sign(crossTs, priv)
            val crossObj = JSONObject()
                .put("ircHostAddress", host)
                .put("ircRootEd25519PublicKeyHex", (ircRootEd25519PublicKeyHex ?: "").lowercase())
                .put("ircRootClassicalPublicKeyPem", pubPem)
                .put("ed25519SignatureBase64", DnisCrypto.b64(edSig))
            record.put("ircCrossSignature", crossObj)
        }

        record.put("recordDigestHex", computeRecordDigestHex(record))
        return record
    }

    /** Verify a single ContainerRoleRecord (hybrid Ed25519+ML-DSA-65 + IRC cross-sig + digest). */
    fun verifyRecord(
        record: JSONObject?,
        expectedNodeAddress: String? = null,
        expectedIssuerClassicalPubPem: String? = null,
        expectedIssuerPqcPubHex: String? = null,
    ): ValidationResult {
        if (record == null) return ValidationResult(false, "Missing container-role.json")
        return try {
            if (record.optString("schema") != SCHEMA) return ValidationResult(false, "Invalid role schema")
            val role = record.optString("role", "")
            val mode = record.optString("mode", "")
            val visibility = record.optString("visibility", "")
            if (!isAllowedCombination(role, mode, visibility)) {
                return ValidationResult(false, "Disallowed role/mode/visibility: $role/$mode/$visibility")
            }
            val rawSeq = record.opt("sequence")
            if (rawSeq !is Int && rawSeq !is Long) return ValidationResult(false, "sequence must be an integer")
            val seq = (rawSeq as Number).toInt()
            if (seq < 1) return ValidationResult(false, "Invalid sequence $seq")
            val prev = record.optString("previousDigest", "").lowercase()
            if (prev.length != 64 || !prev.all { it in '0'..'9' || it in 'a'..'f' }) {
                return ValidationResult(false, "Invalid previousDigest hex")
            }
            if (seq == 1 && prev != ZERO_DIGEST) return ValidationResult(false, "sequence 1 must have zero previousDigest")
            if (seq > 1 && prev == ZERO_DIGEST) return ValidationResult(false, "sequence > 1 cannot have zero previousDigest")
            val genesis = record.optString("genesisAnchor", "").lowercase()
            if (genesis != DnisGenesis.GENESIS_ANCHOR_HEX) {
                return ValidationResult(false, "Genesis anchor mismatch")
            }
            val nodeAddr = record.optString("nodeAddress", "")
            val parsed = DnisAddress.parse(nodeAddr)
            if (parsed == null || parsed.canonical != nodeAddr || parsed.hadElysiumSuffix) {
                return ValidationResult(false, "Invalid canonical nodeAddress in role record")
            }
            if (expectedNodeAddress != null && !DnisAddress.sameCanonical(nodeAddr, expectedNodeAddress)) {
                return ValidationResult(false, "Role nodeAddress $nodeAddr does not match expected $expectedNodeAddress")
            }
            val pubPem = record.optString("issuerClassicalPublicKeyPem", "")
            val pqcHex = record.optString("issuerPqcPublicKeyHex", "").lowercase()
            if (expectedIssuerClassicalPubPem != null && normalizePem(pubPem) != normalizePem(expectedIssuerClassicalPubPem)) {
                return ValidationResult(false, "Role issuerClassicalPublicKeyPem does not match pinned node identity")
            }
            if (expectedIssuerPqcPubHex != null && !pqcHex.equals(expectedIssuerPqcPubHex, ignoreCase = true)) {
                return ValidationResult(false, "Role issuerPqcPublicKeyHex does not match pinned node identity")
            }
            val sig = record.optJSONObject("signature") ?: return ValidationResult(false, "Missing role signature")
            val ts = signingTranscript(record)
            if (!InAppDnisDaemon.verifyExternalHybridMlDsa65(ts, sig, pubPem, pqcHex)) {
                return ValidationResult(false, "Role hybrid Ed25519+ML-DSA-65 signature verification failed")
            }
            if (role == "irc-forum" || mode == "irc-forum") {
                val cross = record.optJSONObject("ircCrossSignature")
                    ?: return ValidationResult(false, "Missing ircCrossSignature for irc-forum role")
                val ircHost = cross.optString("ircHostAddress", "")
                if (DnisAddress.parse(ircHost)?.canonical != ircHost) {
                    return ValidationResult(false, "Invalid ircHostAddress in ircCrossSignature")
                }
                val ircPubPem = cross.optString("ircRootClassicalPublicKeyPem", "")
                val edSigB64 = cross.optString("ed25519SignatureBase64", "")
                if (ircPubPem.isBlank() || edSigB64.isBlank()) {
                    return ValidationResult(false, "Incomplete ircCrossSignature")
                }
                val crossTs = ircCrossTranscript(DnisCrypto.hex(ts), ircHost, ircPubPem)
                val edOk = DnisCrypto.ed25519Verify(crossTs, DnisCrypto.unb64(edSigB64), DnisCrypto.ed25519PublicFromPem(ircPubPem))
                if (!edOk) return ValidationResult(false, "IRC root Ed25519 cross-signature verification failed")
                val mlPk = cross.optString("mlDsaPublicKeyHex", "").lowercase()
                val mlSig = cross.optString("mlDsaSignatureHex", "").lowercase()
                if (mlPk.isNotEmpty() || mlSig.isNotEmpty()) {
                    if (mlPk.isEmpty() || mlSig.isEmpty()) return ValidationResult(false, "Incomplete optional IRC ML-DSA cross-signature")
                    val rawPk = DnisCrypto.unhexOrNull(mlPk.removePrefix(InAppDnisDaemon.ML_DSA_65_SPKI_PREFIX_HEX))
                        ?: return ValidationResult(false, "Invalid IRC ML-DSA public key hex")
                    val rawSig = DnisCrypto.unhexOrNull(mlSig) ?: return ValidationResult(false, "Invalid IRC ML-DSA signature hex")
                    if (rawPk.size != 1952) return ValidationResult(false, "Invalid IRC ML-DSA-65 public key length")
                    val verifier = org.bouncycastle.pqc.crypto.mldsa.MLDSASigner()
                    verifier.init(false, org.bouncycastle.pqc.crypto.mldsa.MLDSAPublicKeyParameters(org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters.ml_dsa_65, rawPk))
                    verifier.update(crossTs, 0, crossTs.size)
                    if (!verifier.verifySignature(rawSig)) return ValidationResult(false, "Optional IRC ML-DSA cross-signature verification failed")
                }
            }
            val digest = computeRecordDigestHex(record)
            val claimed = record.optString("recordDigestHex", "").lowercase()
            if (claimed.length != 64 || claimed != digest) {
                return ValidationResult(false, "Missing or mismatched recordDigestHex")
            }
            ValidationResult(true, "Verified", digest, role, mode, visibility, nodeAddr, seq)
        } catch (e: Exception) {
            ValidationResult(false, "Role verification error: " + (e.message ?: "invalid"))
        }
    }

    /** Verify full append-only chain + active record equality (rejects rollback & replay). */
    fun verifyChain(
        chain: JSONArray?,
        active: JSONObject?,
        expectedNodeAddress: String? = null,
        expectedIssuerClassicalPubPem: String? = null,
        expectedIssuerPqcPubHex: String? = null,
    ): ValidationResult {
        if (chain == null || chain.length() == 0) return ValidationResult(false, "Empty container-role-chain.json")
        if (active == null) return ValidationResult(false, "Missing active container-role.json")
        var prevDigest = ZERO_DIGEST
        var prevIssuedAt = 0L
        var firstAddr: String? = null
        var lastResult = ValidationResult(false, "Unverified")
        for (i in 0 until chain.length()) {
            val entry = chain.optJSONObject(i) ?: return ValidationResult(false, "Non-object entry at chain[$i]")
            val res = verifyRecord(entry, expectedNodeAddress, expectedIssuerClassicalPubPem, expectedIssuerPqcPubHex)
            if (!res.valid) return ValidationResult(false, "Chain[$i] invalid: " + res.reason)
            val expectedSeq = i + 1
            if (res.sequence != expectedSeq) {
                return ValidationResult(false, "Chain[$i] sequence ${res.sequence} != expected $expectedSeq")
            }
            val entryPrev = entry.optString("previousDigest", "").lowercase()
            if (entryPrev != prevDigest) {
                return ValidationResult(false, "Chain[$i] previousDigest mismatch (possible fork/rollback)")
            }
            if (firstAddr == null) firstAddr = res.nodeAddress
            else if (firstAddr != res.nodeAddress) return ValidationResult(false, "Chain[$i] nodeAddress changed")
            val issuedAt = entry.optLong("issuedAt", 0L)
            if (i > 0 && issuedAt < prevIssuedAt) {
                return ValidationResult(false, "Chain[$i] issuedAt regressed")
            }
            prevDigest = res.recordDigestHex
            prevIssuedAt = issuedAt
            lastResult = res
        }
        val activeRes = verifyRecord(active, expectedNodeAddress, expectedIssuerClassicalPubPem, expectedIssuerPqcPubHex)
        if (!activeRes.valid) return activeRes
        if (activeRes.recordDigestHex != lastResult.recordDigestHex || activeRes.sequence != lastResult.sequence) {
            return ValidationResult(false, "Active container-role.json does not match chain head (rollback rejected)")
        }
        return activeRes
    }

    /** Exact CONTRACT-v2 §1.4 already-assigned notice string. */
    fun alreadyAssignedNotice(role: String, mode: String, nodeAddress: String): String =
        "This container is cryptographically already assigned: $role/$mode at $nodeAddress"

    fun saveRoleAndChain(storageDir: File, record: JSONObject, existingChain: JSONArray? = null): JSONArray {
        val chain = JSONArray()
        if (existingChain != null) {
            for (i in 0 until existingChain.length()) chain.put(existingChain.getJSONObject(i))
        }
        chain.put(record)
        val roleTmp = File(storageDir, "container-role.json.tmp")
        val roleFile = File(storageDir, "container-role.json")
        roleTmp.writeText(record.toString(2), Charsets.UTF_8)
        roleTmp.renameTo(roleFile)
        val chainTmp = File(storageDir, "container-role-chain.json.tmp")
        val chainFile = File(storageDir, "container-role-chain.json")
        chainTmp.writeText(chain.toString(2), Charsets.UTF_8)
        chainTmp.renameTo(chainFile)
        return chain
    }
}
