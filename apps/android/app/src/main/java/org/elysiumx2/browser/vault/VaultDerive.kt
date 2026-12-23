package org.elysiumx2.browser.vault

import java.net.IDN
import java.security.MessageDigest

object VaultDerive {
    private val splitA = byteArrayOf(
        0x9c.toByte(), 0x14, 0x7a, 0xe1.toByte(), 0x03, 0xb8.toByte(), 0x55, 0x2d,
        0x6f, 0xc0.toByte(), 0x91.toByte(), 0x48, 0xda.toByte(), 0x27, 0xbe.toByte(), 0x73,
        0x0e, 0xf4.toByte(), 0x39, 0x86.toByte(), 0x5b, 0xa2.toByte(), 0x1d, 0xc7.toByte(),
        0x68, 0x30, 0xef.toByte(), 0x94.toByte(), 0x4a, 0xd1.toByte(), 0x07, 0xbc.toByte(),
    )
    private val splitB = byteArrayOf(
        0x51, 0xaa.toByte(), 0x0c, 0x37, 0xe8.toByte(), 0x6d, 0x92.toByte(), 0xf0.toByte(),
        0x1b, 0x74, 0xc5.toByte(), 0x29, 0x83.toByte(), 0xde.toByte(), 0x46, 0x0f,
        0xb3.toByte(), 0x58, 0xe2.toByte(), 0x1a, 0x97.toByte(), 0x40, 0xcd.toByte(), 0x65,
        0x2e, 0xf9.toByte(), 0x14, 0x8b.toByte(), 0x70, 0x36, 0xa9.toByte(), 0x5d,
    )
    private val splitC = byteArrayOf(
        0x2f, 0x63, 0xd8.toByte(), 0x04, 0xbb.toByte(), 0x19, 0x7e, 0xc4.toByte(),
        0x80.toByte(), 0x3a, 0x56, 0xed.toByte(), 0x11, 0x98.toByte(), 0x4c, 0xa7.toByte(),
        0x75, 0x0b, 0xe6.toByte(), 0x32, 0xc9.toByte(), 0x5f, 0x18, 0x84.toByte(),
        0xd0.toByte(), 0x47, 0x9a.toByte(), 0x21, 0x6c, 0xf5.toByte(), 0x0d, 0xb2.toByte(),
    )

    fun normalizeOrigin(input: String): String {
        var raw = input.trim()
        require(raw.isNotEmpty()) { "site URL is empty" }
        if (!raw.contains("://")) raw = "https://$raw"
        val schemeSplit = raw.indexOf("://")
        require(schemeSplit > 0) { "site URL must be http or https" }
        val scheme = raw.substring(0, schemeSplit).lowercase()
        require(scheme == "http" || scheme == "https") { "site URL must be http or https" }
        val rest = raw.substring(schemeSplit + 3)
        val authority = rest.substringBefore("/").substringBefore("?").substringBefore("#")
        val hostPort = authority.substringAfter("@")
        val parsed = splitHostPort(hostPort)
        var host = parsed.first.lowercase().trimEnd('.')
        if (host.startsWith("[") && host.endsWith("]")) host = host.substring(1, host.length - 1)
        require(host.isNotEmpty()) { "site URL has no host" }
        if (host.any { it.code > 127 }) host = IDN.toASCII(host).lowercase()
        val bracketed = if (host.contains(":")) "[$host]" else host
        val port = parsed.second
        val drop = (scheme == "https" && (port == -1 || port == 443)) || (scheme == "http" && (port == -1 || port == 80))
        return if (drop) "$scheme://$bracketed" else "$scheme://$bracketed:$port"
    }

    private fun splitHostPort(hostPort: String): Pair<String, Int> {
        if (hostPort.startsWith("[")) {
            val end = hostPort.indexOf(']')
            require(end > 1) { "site URL has no host" }
            val host = hostPort.substring(0, end + 1)
            val port = if (end + 1 < hostPort.length && hostPort[end + 1] == ':') hostPort.substring(end + 2).toInt() else -1
            return host to port
        }
        val colon = hostPort.lastIndexOf(':')
        if (colon > 0 && hostPort.indexOf(':') == colon) {
            return hostPort.substring(0, colon) to hostPort.substring(colon + 1).toInt()
        }
        return hostPort to -1
    }

    fun deriveSitePassword(password: String, siteUrl: String): String {
        val origin = normalizeOrigin(siteUrl)
        val salt = siteSalt(origin)
        val passwordBytes = password.toByteArray(Charsets.UTF_8)
        val originBytes = origin.toByteArray(Charsets.UTF_8)
        val salted = ByteArray(passwordBytes.size + 1 + salt.size + 1 + originBytes.size)
        System.arraycopy(passwordBytes, 0, salted, 0, passwordBytes.size)
        salted[passwordBytes.size] = 0x1e
        System.arraycopy(salt, 0, salted, passwordBytes.size + 1, salt.size)
        salted[passwordBytes.size + 1 + salt.size] = 0x1e
        System.arraycopy(originBytes, 0, salted, passwordBytes.size + 2 + salt.size, originBytes.size)
        var digest = sha512(salted)
        for (round in 2..50) digest = sha512(digest)
        val hex = Md6.hash128Hex(digest)
        salted.fill(0)
        digest.fill(0)
        salt.fill(0)
        passwordBytes.fill(0)
        return hex
    }

    private fun siteSalt(origin: String): ByteArray {
        val secret = ByteArray(32) { i -> (splitA[i].toInt() xor splitB[i].toInt() xor splitC[i].toInt()).toByte() }
        val reversed = secret.reversedArray()
        val originBytes = origin.toByteArray(Charsets.UTF_8)
        val material = ByteArray(secret.size + originBytes.size + reversed.size + 1)
        System.arraycopy(secret, 0, material, 0, secret.size)
        System.arraycopy(originBytes, 0, material, secret.size, originBytes.size)
        System.arraycopy(reversed, 0, material, secret.size + originBytes.size, reversed.size)
        material[material.lastIndex] = (originBytes.size and 0xff).toByte()
        val salt = sha512(material)
        secret.fill(0)
        reversed.fill(0)
        material.fill(0)
        return salt
    }

    private fun sha512(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-512").digest(data)
}
