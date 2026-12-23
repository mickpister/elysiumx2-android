package org.elysiumx2.browser.pqc

import org.bouncycastle.crypto.digests.SHA3Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.macs.HMac
import org.bouncycastle.crypto.params.HKDFParameters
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
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAKeyGenerationParameters
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAKeyPairGenerator
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAParameters
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAPrivateKeyParameters
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAPublicKeyParameters
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSASigner
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

object PqcCrypto {
    private val random = SecureRandom()

    fun sha3(data: ByteArray): ByteArray {
        val digest = SHA3Digest(256)
        digest.update(data, 0, data.size)
        val out = ByteArray(32)
        digest.doFinal(out, 0)
        return out
    }

    fun concat(vararg parts: ByteArray): ByteArray {
        val out = ByteArray(parts.sumOf { it.size })
        var offset = 0
        for (part in parts) {
            System.arraycopy(part, 0, out, offset, part.size)
            offset += part.size
        }
        return out
    }

    fun uint64(value: Long): ByteArray {
        val out = ByteArray(8)
        var rest = value
        for (i in 7 downTo 0) {
            out[i] = (rest and 0xff).toByte()
            rest = rest ushr 8
        }
        return out
    }

    fun random(size: Int): ByteArray = ByteArray(size).also { random.nextBytes(it) }

    fun hkdfExtract(salt: ByteArray, ikm: ByteArray): ByteArray {
        val mac = HMac(SHA3Digest(256))
        mac.init(KeyParameter(salt))
        mac.update(ikm, 0, ikm.size)
        val out = ByteArray(32)
        mac.doFinal(out, 0)
        return out
    }

    fun hkdfExpand(prk: ByteArray, info: ByteArray, length: Int): ByteArray {
        val hkdf = HKDFBytesGenerator(SHA3Digest(256))
        hkdf.init(HKDFParameters.skipExtractParameters(prk, info))
        val out = ByteArray(length)
        hkdf.generateBytes(out, 0, length)
        return out
    }

    fun hmacSha3(key: ByteArray, data: ByteArray): ByteArray {
        val mac = HMac(SHA3Digest(256))
        mac.init(KeyParameter(key))
        mac.update(data, 0, data.size)
        val out = ByteArray(32)
        mac.doFinal(out, 0)
        return out
    }

    fun derive(sid: ByteArray, ssPqc: ByteArray, ssTls: ByteArray, pkTls: ByteArray, sigma: ByteArray): TripleKeys {
        val ikm = concat(ssPqc, ssTls, sha3(pkTls), sha3(sigma))
        val prk = hkdfExtract(sid, ikm)
        return TripleKeys(
            prk,
            hkdfExpand(prk, "ELYSIUMX2-SESS-V1".toByteArray(), 32),
            hkdfExpand(prk, "ELYSIUMX2-COOKIE-V1".toByteArray(), 32),
            hkdfExpand(prk, "ELYSIUMX2-SYNC-V1".toByteArray(), 32),
        )
    }

    fun aesSeal(key: ByteArray, nonce: ByteArray, plain: ByteArray, aad: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(aad)
        return cipher.doFinal(plain)
    }

    fun aesOpen(key: ByteArray, nonce: ByteArray, sealed: ByteArray, aad: ByteArray): ByteArray? = try {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(aad)
        cipher.doFinal(sealed)
    } catch (_: Exception) {
        null
    }

    fun zeroize(vararg buffers: ByteArray?) {
        for (buffer in buffers) buffer?.fill(0)
    }
}

data class TripleKeys(val prk: ByteArray, val kSess: ByteArray, val kCookie: ByteArray, val kSync: ByteArray)

class AndroidKeyring {
    val dsaPublic: MLDSAPublicKeyParameters
    private val dsaPrivate: MLDSAPrivateKeyParameters
    val slhPublic: SLHDSAPublicKeyParameters
    private val slhPrivate: SLHDSAPrivateKeyParameters
    val kemPublic: MLKEMPublicKeyParameters
    private val kemPrivate: MLKEMPrivateKeyParameters
    val fingerprint: String

    init {
        val dsaGen = MLDSAKeyPairGenerator()
        dsaGen.init(MLDSAKeyGenerationParameters(SecureRandom(), MLDSAParameters.ml_dsa_65))
        val dsa = dsaGen.generateKeyPair()
        dsaPublic = dsa.public as MLDSAPublicKeyParameters
        dsaPrivate = dsa.private as MLDSAPrivateKeyParameters
        val slhGen = SLHDSAKeyPairGenerator()
        slhGen.init(SLHDSAKeyGenerationParameters(SecureRandom(), SLHDSAParameters.shake_128s))
        val slh = slhGen.generateKeyPair()
        slhPublic = slh.public as SLHDSAPublicKeyParameters
        slhPrivate = slh.private as SLHDSAPrivateKeyParameters
        val kemGen = MLKEMKeyPairGenerator()
        kemGen.init(MLKEMKeyGenerationParameters(SecureRandom(), MLKEMParameters.ml_kem_768))
        val kem = kemGen.generateKeyPair()
        kemPublic = kem.public as MLKEMPublicKeyParameters
        kemPrivate = kem.private as MLKEMPrivateKeyParameters
        fingerprint = PqcCrypto.sha3(dsaPublic.encoded).joinToString("") { "%02x".format(it) }.take(32)
    }

    fun sign(pkTls: ByteArray, sid: ByteArray): ByteArray {
        val digest = PqcCrypto.sha3(PqcCrypto.concat(pkTls, sid))
        val signer = MLDSASigner()
        signer.init(true, dsaPrivate)
        signer.update(digest, 0, digest.size)
        return signer.generateSignature()
    }

    fun verify(signature: ByteArray, pkTls: ByteArray, sid: ByteArray): Boolean {
        val digest = PqcCrypto.sha3(PqcCrypto.concat(pkTls, sid))
        val signer = MLDSASigner()
        signer.init(false, dsaPublic)
        signer.update(digest, 0, digest.size)
        return signer.verifySignature(signature)
    }

    fun signBackup(pkTls: ByteArray, sid: ByteArray): ByteArray {
        val digest = PqcCrypto.sha3(PqcCrypto.concat(pkTls, sid))
        val signer = SLHDSASigner()
        signer.init(true, slhPrivate)
        return signer.generateSignature(digest)
    }

    fun verifyBackup(signature: ByteArray, pkTls: ByteArray, sid: ByteArray): Boolean {
        val digest = PqcCrypto.sha3(PqcCrypto.concat(pkTls, sid))
        val signer = SLHDSASigner()
        signer.init(false, slhPublic)
        return signer.verifySignature(digest, signature)
    }

    fun encapsulateLocal(): Pair<ByteArray, ByteArray> {
        val generated = MLKEMGenerator(SecureRandom()).generateEncapsulated(kemPublic)
        val recovered = MLKEMExtractor(kemPrivate).extractSecret(generated.encapsulation)
        check(generated.secret.contentEquals(recovered)) { "ML-KEM-768 decapsulation mismatch" }
        return generated.encapsulation to generated.secret
    }
}
