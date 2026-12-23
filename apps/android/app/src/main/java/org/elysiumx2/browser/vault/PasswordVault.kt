package org.elysiumx2.browser.vault

import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.modes.ChaCha20Poly1305
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.Argon2Parameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyGenerationParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyPairGenerator
import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPublicKeyParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSASigner
import org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor
import org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters
import org.elysiumx2.browser.pqc.PqcCrypto
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.security.SecureRandom
import java.time.Instant

data class VaultEntry(val origin: String, val password: String, val updatedAt: String)

class PasswordVault(private val file: File) {
    private var raw: ByteArray? = if (file.exists()) file.readBytes() else null
    private var master: String? = null
    private var entries: MutableList<VaultEntry> = mutableListOf()

    val locked: Boolean get() = master == null
    val exists: Boolean get() = raw != null

    fun create(masterPassword: String) {
        require(masterPassword.isNotEmpty())
        entries = mutableListOf()
        raw = seal(masterPassword, entries)
        file.writeBytes(raw!!)
        master = masterPassword
    }

    fun unlock(masterPassword: String): Boolean {
        val bytes = raw ?: return false
        val opened = open(masterPassword, bytes) ?: run {
            lock()
            return false
        }
        master = masterPassword
        entries = opened.toMutableList()
        return true
    }

    fun lock() {
        master = null
        for (entry in entries) {
            val secret = entry.password.toByteArray(Charsets.UTF_8)
            secret.fill(0)
        }
        entries.clear()
        entries = mutableListOf()
    }

    fun list(): List<VaultEntry> = if (locked) emptyList() else entries.map { it.copy(password = "") }

    fun lookup(siteUrl: String): VaultEntry? {
        if (locked) return null
        val origin = VaultDerive.normalizeOrigin(siteUrl)
        return entries.firstOrNull { it.origin == origin }
    }

    fun saveDerived(siteUrl: String, password: String): VaultEntry {
        val key = master ?: error("vault is locked")
        val origin = VaultDerive.normalizeOrigin(siteUrl)
        val entry = VaultEntry(origin, VaultDerive.deriveSitePassword(password, origin), Instant.now().toString())
        entries.removeAll { it.origin == origin }
        entries.add(entry)
        raw = seal(key, entries)
        file.writeBytes(raw!!)
        return entry
    }

    fun remove(siteUrl: String) {
        val key = master ?: error("vault is locked")
        val origin = VaultDerive.normalizeOrigin(siteUrl)
        entries.removeAll { it.origin == origin }
        raw = seal(key, entries)
        file.writeBytes(raw!!)
    }

    fun rawBytes(): ByteArray? = raw?.copyOf()

    companion object {
        private val MAGIC = byteArrayOf(0x45, 0x58, 0x32, 0x56)
        private const val VERSION: Byte = 1
        private const val KDF_T = 2
        private const val KDF_M = 19456
        private const val KDF_P = 1

        fun seal(masterPassword: String, entries: List<VaultEntry>): ByteArray {
            val salt = PqcCrypto.random(16)
            val material = argon(masterPassword, salt, KDF_T, KDF_M, KDF_P)
            val wrap = PqcCrypto.hkdfExpand(PqcCrypto.hkdfExtract(salt, material), "ELYSIUMX2-VAULT-WRAP-V1".toByteArray(), 32)
            val dsa = dsaKeys(material, salt)
            val kem768 = kemKeygen(MLKEMParameters.ml_kem_768)
            val kem1024 = kemKeygen(MLKEMParameters.ml_kem_1024)
            val enc768 = MLKEMGenerator(SecureRandom()).generateEncapsulated(kem768.public as MLKEMPublicKeyParameters)
            val enc1024 = MLKEMGenerator(SecureRandom()).generateEncapsulated(kem1024.public as MLKEMPublicKeyParameters)
            val wrapNonce768 = PqcCrypto.random(12)
            val wrapNonce1024 = PqcCrypto.random(12)
            val aadWrap = MAGIC + byteArrayOf(VERSION) + salt
            val wrapped768 = PqcCrypto.aesSeal(wrap, wrapNonce768, (kem768.private as MLKEMPrivateKeyParameters).encoded, aadWrap)
            val wrapped1024 = PqcCrypto.aesSeal(wrap, wrapNonce1024, (kem1024.private as MLKEMPrivateKeyParameters).encoded, aadWrap)
            val keys = contentKeys(enc768.secret, enc1024.secret, salt)
            val aesNonce = PqcCrypto.random(12)
            val chaNonce = PqcCrypto.random(12)
            val header = ByteArrayOutputStream()
            header.write(MAGIC)
            header.write(byteArrayOf(VERSION, KDF_T.toByte()))
            header.write(u32(KDF_M))
            header.write(byteArrayOf(KDF_P.toByte()))
            header.write(salt)
            writeChunk(header, enc768.encapsulation)
            writeChunk(header, enc1024.encapsulation)
            header.write(wrapNonce768)
            writeChunk(header, wrapped768)
            header.write(wrapNonce1024)
            writeChunk(header, wrapped1024)
            header.write(aesNonce)
            header.write(chaNonce)
            val headerBytes = header.toByteArray()
            val payload = encode(entries)
            val inner = PqcCrypto.aesSeal(keys.first, aesNonce, payload, headerBytes)
            val outer = chaSeal(keys.second, chaNonce, inner, headerBytes)
            val body = headerBytes + u32(outer.size) + outer
            val signature = sign(dsa.first, body)
            PqcCrypto.zeroize(material, wrap, keys.first, keys.second, payload)
            return body + u32(signature.size) + signature
        }

        fun open(masterPassword: String, raw: ByteArray): List<VaultEntry>? { try {
            if (raw.size < 64 || !raw.copyOfRange(0, 4).contentEquals(MAGIC) || raw[4] != VERSION) return null
            var offset = 5
            val t = raw[offset++].toInt() and 0xff
            val m = readU32(raw, offset); offset += 4
            val p = raw[offset++].toInt() and 0xff
            if (!argonBoundsOk(t, m, p)) return null
            val salt = raw.copyOfRange(offset, offset + 16); offset += 16
            val ct768 = readChunk(raw, offset); offset = ct768.second
            val ct1024 = readChunk(raw, offset); offset = ct1024.second
            val wrapNonce768 = raw.copyOfRange(offset, offset + 12); offset += 12
            val wrapped768 = readChunk(raw, offset); offset = wrapped768.second
            val wrapNonce1024 = raw.copyOfRange(offset, offset + 12); offset += 12
            val wrapped1024 = readChunk(raw, offset); offset = wrapped1024.second
            val aesNonce = raw.copyOfRange(offset, offset + 12); offset += 12
            val chaNonce = raw.copyOfRange(offset, offset + 12); offset += 12
            val outer = readChunk(raw, offset); offset = outer.second
            val signature = readChunk(raw, offset); offset = signature.second
            if (offset != raw.size) return null
            val material = argon(masterPassword, salt, t, m, p)
            val dsa = dsaKeys(material, salt)
            val body = raw.copyOfRange(0, raw.size - 4 - signature.first.size)
            if (!verify(dsa.second, signature.first, body)) {
                material.fill(0)
                return null
            }
            val wrap = PqcCrypto.hkdfExpand(PqcCrypto.hkdfExtract(salt, material), "ELYSIUMX2-VAULT-WRAP-V1".toByteArray(), 32)
            val aadWrap = MAGIC + byteArrayOf(VERSION) + salt
            val sk768 = PqcCrypto.aesOpen(wrap, wrapNonce768, wrapped768.first, aadWrap)
            val sk1024 = PqcCrypto.aesOpen(wrap, wrapNonce1024, wrapped1024.first, aadWrap)
            wrap.fill(0)
            material.fill(0)
            if (sk768 == null || sk1024 == null) return null
            val priv768 = MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, sk768)
            val priv1024 = MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_1024, sk1024)
            val ss768 = MLKEMExtractor(priv768).extractSecret(ct768.first)
            val ss1024 = MLKEMExtractor(priv1024).extractSecret(ct1024.first)
            val keys = contentKeys(ss768, ss1024, salt)
            val header = raw.copyOfRange(0, raw.size - 4 - outer.first.size - 4 - signature.first.size)
            val inner = chaOpen(keys.second, chaNonce, outer.first, header)
            if (inner == null) {
                keys.first.fill(0); keys.second.fill(0)
                return null
            }
            val plain = PqcCrypto.aesOpen(keys.first, aesNonce, inner, header)
            keys.first.fill(0); keys.second.fill(0)
            sk768.fill(0); sk1024.fill(0); ss768.fill(0); ss1024.fill(0)
            return if (plain == null) null else decode(plain)
        } catch (_: Exception) {
            return null
        } }

        fun argonBoundsOk(t: Int, m: Int, p: Int): Boolean =
            t in 1..16 && m in 1024..262144 && p in 1..16

        private fun argon(password: String, salt: ByteArray, t: Int, m: Int, p: Int): ByteArray {
            require(argonBoundsOk(t, m, p)) { "argon2 parameters out of bounds" }
            val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withIterations(t)
                .withMemoryAsKB(m)
                .withParallelism(p)
                .withSalt(salt)
                .build()
            val out = ByteArray(64)
            Argon2BytesGenerator().apply { init(params) }.generateBytes(password.toByteArray(Charsets.UTF_8), out)
            return out
        }

        internal fun dsaKeys(material: ByteArray, salt: ByteArray): Pair<MLDSAPrivateKeyParameters, MLDSAPublicKeyParameters> {
            val seed = PqcCrypto.hkdfExpand(PqcCrypto.hkdfExtract(salt, material), "ELYSIUMX2-VAULT-MLDSA-V1".toByteArray(), 32)
            val keys = dsaKeysFromSeed(seed)
            seed.fill(0)
            return keys
        }

        /** FIPS 204 ML-DSA.KeyGen from the 32-byte seed, matching noble ml_dsa65.keygen(seed). */
        internal fun dsaKeysFromSeed(seed: ByteArray): Pair<MLDSAPrivateKeyParameters, MLDSAPublicKeyParameters> {
            require(seed.size == 32)
            val generator = MLDSAKeyPairGenerator()
            generator.init(MLDSAKeyGenerationParameters(SeedSecureRandom(seed), MLDSAParameters.ml_dsa_65))
            val pair = generator.generateKeyPair()
            return (pair.private as MLDSAPrivateKeyParameters) to (pair.public as MLDSAPublicKeyParameters)
        }

        private fun kemKeygen(params: MLKEMParameters) = MLKEMKeyPairGenerator().apply {
            init(MLKEMKeyGenerationParameters(SecureRandom(), params))
        }.generateKeyPair()

        private fun contentKeys(ss768: ByteArray, ss1024: ByteArray, salt: ByteArray): Pair<ByteArray, ByteArray> {
            val ikm = ss768 + ss1024
            val prk = PqcCrypto.hkdfExtract(salt, ikm)
            return PqcCrypto.hkdfExpand(prk, "ELYSIUMX2-VAULT-AES-V1".toByteArray(), 32) to
                PqcCrypto.hkdfExpand(prk, "ELYSIUMX2-VAULT-CHA-V1".toByteArray(), 32)
        }

        private fun chaSeal(key: ByteArray, nonce: ByteArray, plain: ByteArray, aad: ByteArray): ByteArray {
            val cipher = ChaCha20Poly1305()
            cipher.init(true, AEADParameters(KeyParameter(key), 128, nonce, aad))
            val out = ByteArray(cipher.getOutputSize(plain.size))
            val n = cipher.processBytes(plain, 0, plain.size, out, 0)
            val m = cipher.doFinal(out, n)
            return out.copyOf(n + m)
        }

        private fun chaOpen(key: ByteArray, nonce: ByteArray, sealed: ByteArray, aad: ByteArray): ByteArray? = try {
            val cipher = ChaCha20Poly1305()
            cipher.init(false, AEADParameters(KeyParameter(key), 128, nonce, aad))
            val out = ByteArray(cipher.getOutputSize(sealed.size))
            val n = cipher.processBytes(sealed, 0, sealed.size, out, 0)
            val m = cipher.doFinal(out, n)
            out.copyOf(n + m)
        } catch (_: Exception) {
            null
        }

        private fun sign(privateKey: MLDSAPrivateKeyParameters, body: ByteArray): ByteArray {
            val signer = MLDSASigner()
            signer.init(true, privateKey)
            signer.update(body, 0, body.size)
            return signer.generateSignature()
        }

        private fun verify(publicKey: MLDSAPublicKeyParameters, signature: ByteArray, body: ByteArray): Boolean {
            val signer = MLDSASigner()
            signer.init(false, publicKey)
            signer.update(body, 0, body.size)
            return signer.verifySignature(signature)
        }

        private fun encode(entries: List<VaultEntry>): ByteArray {
            val array = JSONArray()
            for (entry in entries) {
                array.put(JSONObject().put("origin", entry.origin).put("password", entry.password).put("updatedAt", entry.updatedAt))
            }
            return JSONObject().put("entries", array).toString().toByteArray(Charsets.UTF_8)
        }

        private fun decode(bytes: ByteArray): List<VaultEntry> {
            val array = JSONObject(String(bytes, Charsets.UTF_8)).getJSONArray("entries")
            return (0 until array.length()).map {
                val item = array.getJSONObject(it)
                VaultEntry(item.getString("origin"), item.getString("password"), item.getString("updatedAt"))
            }
        }

        private fun u32(value: Int): ByteArray = ByteBuffer.allocate(4).putInt(value).array()
        private fun readU32(raw: ByteArray, offset: Int): Int = ByteBuffer.wrap(raw, offset, 4).int
        private fun writeChunk(out: ByteArrayOutputStream, bytes: ByteArray) {
            out.write(u32(bytes.size))
            out.write(bytes)
        }
        private fun readChunk(raw: ByteArray, offset: Int): Pair<ByteArray, Int> {
            val size = readU32(raw, offset)
            val start = offset + 4
            return raw.copyOfRange(start, start + size) to (start + size)
        }
    }
}

/** Feeds the FIPS 204 32-byte seed to ML-DSA.KeyGen without hashing it. */
private class SeedSecureRandom(seed: ByteArray) : SecureRandom() {
    private val seedBytes = seed.copyOf()
    override fun nextBytes(bytes: ByteArray) {
        require(bytes.size == seedBytes.size) { "ML-DSA seed request must be 32 bytes" }
        System.arraycopy(seedBytes, 0, bytes, 0, seedBytes.size)
    }
}
