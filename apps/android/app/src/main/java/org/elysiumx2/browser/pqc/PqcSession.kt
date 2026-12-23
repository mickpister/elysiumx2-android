package org.elysiumx2.browser.pqc

data class CookieAttributes(
    val sameSite: String = "Lax",
    val secure: Boolean = false,
    val path: String = "/",
    val domain: String? = null,
    val httpOnly: Boolean = false,
)

data class SealedCookie(
    val origin: String,
    val name: String,
    val n: Long,
    val blob: ByteArray,
    val sameSite: String = "Lax",
    val secure: Boolean = false,
    val path: String = "/",
    val domain: String? = null,
    val httpOnly: Boolean = false,
)

class PqcSession(private val keyring: AndroidKeyring = AndroidKeyring()) {
    var state: String = "INIT"
        private set
    var nTx: Long = 0
        private set
    var nRx: Long = 0
        private set
    var failReason: String? = null
        private set
    var host: String = ""
        private set
    var tlsVersion: String = ""
        private set
    var pkTls: ByteArray? = null
        private set
    var sid: ByteArray? = null
        private set
    var keys: TripleKeys? = null
        private set
    var sigma: ByteArray? = null
        private set
    val cookies = mutableListOf<SealedCookie>()
    private var cookieSeq = 0L
    val window = 64

    fun bind(host: String, tlsVersion: String, pkTls: ByteArray, ssTls: ByteArray, sid: ByteArray = PqcCrypto.random(32)) {
        val (_, ssPqc) = keyring.encapsulateLocal()
        val signature = keyring.sign(pkTls, sid)
        check(signature.size == 3309) { "ML-DSA-65 signature length ${signature.size}" }
        check(keyring.verify(signature, pkTls, sid)) { "ML-DSA-65 verify failed" }
        val backup = keyring.signBackup(pkTls, sid)
        check(keyring.verifyBackup(backup, pkTls, sid)) { "SLH-DSA verify failed" }
        this.host = host
        this.tlsVersion = tlsVersion
        this.pkTls = pkTls.copyOf()
        this.sid = sid.copyOf()
        this.sigma = signature
        this.keys = PqcCrypto.derive(sid, ssPqc, ssTls, pkTls, signature)
        ssPqc.fill(0)
        state = "ACTIVE"
        nTx = 0
        nRx = 0
    }

    fun fingerprint(): String = pkTls?.let { PqcCrypto.sha3(it).joinToString("") { b -> "%02x".format(b) } } ?: ""

    fun observeCertificate(next: ByteArray): Boolean {
        val current = pkTls ?: return false
        if (current.contentEquals(next)) return true
        failClosed("certificate mismatch")
        return false
    }

    fun sealCookie(origin: String, name: String, value: String, attrs: CookieAttributes = CookieAttributes()) {
        val material = keys ?: error("vault closed")
        val cert = pkTls ?: error("vault closed")
        val session = sid ?: error("vault closed")
        if (state != "ACTIVE") error("vault closed")
        cookieSeq += 1
        val nonce = PqcCrypto.hkdfExpand(material.kCookie, PqcCrypto.concat("NONCE".toByteArray(), PqcCrypto.uint64(cookieSeq)), 12)
        val aad = PqcCrypto.concat(PqcCrypto.sha3(cert), session, PqcCrypto.uint64(cookieSeq))
        val blob = PqcCrypto.aesSeal(material.kCookie, nonce, value.toByteArray(), aad)
        cookies.removeAll { it.origin == origin && it.name == name && it.path == attrs.path && it.domain == attrs.domain }
        cookies += SealedCookie(
            origin = origin,
            name = name,
            n = cookieSeq,
            blob = blob,
            sameSite = attrs.sameSite,
            secure = attrs.secure,
            path = attrs.path,
            domain = attrs.domain,
            httpOnly = attrs.httpOnly,
        )
    }

    fun openCookie(origin: String, name: String, pk: ByteArray, sessionId: ByteArray): String? {
        val material = keys ?: return null
        val cert = pkTls ?: return null
        val session = sid ?: return null
        if (!cert.contentEquals(pk) || !session.contentEquals(sessionId)) {
            failClosed("certificate mismatch")
            return null
        }
        val record = cookies.find { it.origin == origin && it.name == name } ?: return null
        val nonce = PqcCrypto.hkdfExpand(material.kCookie, PqcCrypto.concat("NONCE".toByteArray(), PqcCrypto.uint64(record.n)), 12)
        val aad = PqcCrypto.concat(PqcCrypto.sha3(pk), sessionId, PqcCrypto.uint64(record.n))
        val plain = PqcCrypto.aesOpen(material.kCookie, nonce, record.blob, aad) ?: return null
        return String(plain)
    }

    fun accept(n: Long, tagValid: Boolean): Boolean {
        if (!tagValid || n <= nRx) {
            failClosed(if (!tagValid) "invalid MAC" else "replay")
            return false
        }
        if (n > nRx + window) {
            state = "DROP_DETECTED"
            return false
        }
        nRx = n
        state = "ACTIVE"
        return true
    }

    fun failClosed(reason: String) {
        state = "FAIL_CLOSED"
        failReason = reason
        keys?.let { PqcCrypto.zeroize(it.prk, it.kSess, it.kCookie, it.kSync) }
        keys = null
        cookies.clear()
    }
}

object PqcRuntime {
    val keyring = AndroidKeyring()
    val sessions = mutableMapOf<String, PqcSession>()

    @Synchronized
    fun bindOrigin(host: String, tlsVersion: String, pkTls: ByteArray, ssTls: ByteArray, allowWebPkiRotation: Boolean = false): PqcSession {
        val existing = sessions[host]
        if (existing != null && existing.state != "FAIL_CLOSED") {
            if (existing.pkTls?.contentEquals(pkTls) == true) return existing
            if (!allowWebPkiRotation) {
                existing.observeCertificate(pkTls)
                return existing
            }
        }
        val session = PqcSession(keyring)
        session.bind(host, tlsVersion, pkTls, ssTls)
        sessions[host] = session
        return session
    }
}
