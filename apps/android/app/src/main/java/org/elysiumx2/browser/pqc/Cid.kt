package org.elysiumx2.browser.pqc

import java.security.MessageDigest

object Cid {
    private const val ALPHABET = "abcdefghijklmnopqrstuvwxyz234567"

    fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

    fun base32Encode(data: ByteArray): String {
        var bits = 0
        var value = 0
        val out = StringBuilder()
        for (byte in data) {
            value = (value shl 8) or (byte.toInt() and 0xff)
            bits += 8
            while (bits >= 5) {
                out.append(ALPHABET[(value ushr (bits - 5)) and 31])
                bits -= 5
            }
        }
        if (bits > 0) out.append(ALPHABET[(value shl (5 - bits)) and 31])
        return out.toString()
    }

    fun cidV1RawSha256(content: ByteArray): String {
        val digest = sha256(content)
        val bytes = ByteArray(4 + digest.size)
        bytes[0] = 0x01
        bytes[1] = 0x55
        bytes[2] = 0x12
        bytes[3] = 0x20
        digest.copyInto(bytes, 4)
        return "b" + base32Encode(bytes)
    }

    fun matches(cid: String, content: ByteArray): Boolean {
        if (cid.length != 59 || !Regex("^b[a-z2-7]{58}$").matches(cid)) return false
        return cidV1RawSha256(content) == cid
    }
}
