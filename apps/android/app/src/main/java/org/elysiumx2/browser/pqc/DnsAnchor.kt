package org.elysiumx2.browser.pqc

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.URL
import java.nio.ByteBuffer
import java.security.SecureRandom
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

data class DnsAnchorResult(
    val name: String,
    val status: String,
    val records: List<String>,
)

data class DnsQuorum(
    val records: List<String>,
    val quorum: String,
    val answered: Int,
)

object DnsAnchor {
    private val random = SecureRandom()
    private val dohEndpoints = listOf(
        "https://cloudflare-dns.com/dns-query",
        "https://dns.google/dns-query",
        "https://dns.quad9.net:5053/dns-query",
    )
    private val resolvers = listOf(
        "1.1.1.1", "8.8.8.8", "9.9.9.9", "208.67.222.222", "94.140.14.14",
        "76.76.2.0", "45.90.28.0", "194.242.2.2", "185.228.168.9", "8.26.56.26",
        "64.6.64.6", "84.200.69.80", "4.2.2.1", "76.76.19.19", "156.154.70.1",
    )

    fun lookup(
        host: String,
        expectedChildSha3: String,
        advertised: String?,
        override: ((String) -> List<String>)? = null,
    ): DnsAnchorResult {
        val name = CertbotWire.anchorName(host, advertised)
        val records = override?.invoke(name) ?: lookupTxt(name)
        if (records.isEmpty()) return DnsAnchorResult(name, "unconfigured", records)
        val hashes = records.mapNotNull { childHash(it) }
        if (hashes.isEmpty()) return DnsAnchorResult(name, "unconfigured", records)
        val expected = expectedChildSha3.lowercase()
        val mismatch = hashes.any { it != expected }
        return DnsAnchorResult(name, if (mismatch) "mismatch" else "verified", records)
    }

    fun parseFields(records: List<String>): Map<String, String> {
        val fields = linkedMapOf<String, String>()
        for (record in records) {
            val bare = childHash(record)
            if (bare != null && !record.contains("=")) fields["child_dsa_sha3"] = bare
            for (token in record.trim().split(Regex("[;\\s]+"))) {
                val idx = token.indexOf("=")
                if (idx <= 0) continue
                val value = token.substring(idx + 1).trim().trimEnd(';')
                if (value.isNotEmpty()) fields[token.substring(0, idx).lowercase()] = value
            }
        }
        return fields
    }

    fun quorumFromAnswers(answers: List<List<String>>): DnsQuorum {
        val nonempty = answers.filter { it.isNotEmpty() }
        if (nonempty.isEmpty()) return DnsQuorum(emptyList(), "none", 0)
        val counts = linkedMapOf<String, Pair<Int, List<String>>>()
        for (records in nonempty) {
            val key = records.map { it.trim() }.filter { it.isNotEmpty() }.sorted().joinToString("\n")
            val current = counts[key]
            counts[key] = if (current == null) 1 to records else (current.first + 1) to current.second
        }
        val best = counts.values.maxBy { it.first }
        if (best.first * 2 <= nonempty.size) return DnsQuorum(emptyList(), "split", nonempty.size)
        return DnsQuorum(best.second, "ok", nonempty.size)
    }

    private fun queryDoh(endpoint: String, name: String): Pair<Boolean, List<String>> {
        val txid = random.nextInt(0x10000)
        val packet = encodeTxtQuery(name, txid)
        return try {
            val conn = (URL(endpoint).openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                connectTimeout = 1500
                readTimeout = 1500
                doOutput = true
                setRequestProperty("Content-Type", "application/dns-message")
                setRequestProperty("Accept", "application/dns-message")
            }
            conn.outputStream.use { it.write(packet) }
            if (conn.responseCode !in 200..299) return false to emptyList()
            val body = conn.inputStream.use { it.readBytes() }
            true to parseTxt(body, body.size, txid)
        } catch (_: Exception) {
            false to emptyList()
        }
    }

    private fun queryUdpValidated(ip: String, name: String): List<String> {
        val txid = random.nextInt(0x10000)
        val packet = encodeTxtQuery(name, txid)
        val target = InetAddress.getByName(ip)
        return try {
            DatagramSocket().use { socket ->
                socket.soTimeout = 1500
                socket.send(DatagramPacket(packet, packet.size, target, 53))
                val buf = ByteArray(512)
                val response = DatagramPacket(buf, buf.size)
                socket.receive(response)
                // F12: Strictly validate sender address, port 53, and matching random 16-bit TXID
                if (response.address != target || response.port != 53) return emptyList()
                parseTxt(buf, response.length, txid)
            }
        } catch (_: Exception) {
            emptyList()
        }
    }

    fun lookupQuorum(name: String, override: ((String) -> List<String>)? = null): DnsQuorum {
        if (override != null) {
            val records = override(name)
            return DnsQuorum(records, if (records.isEmpty()) "none" else "ok", if (records.isEmpty()) 0 else 1)
        }
        // F12: Authenticated DoH primary with TXID-validated UDP fallback only when DoH is unreachable
        val dohPool = Executors.newFixedThreadPool(dohEndpoints.size)
        val dohResults = dohPool.invokeAll(dohEndpoints.map { ep -> Callable { queryDoh(ep, name) } }, 2, TimeUnit.SECONDS).map {
            try { it.get() } catch (_: Exception) { false to emptyList() }
        }
        dohPool.shutdownNow()
        if (dohResults.any { it.first }) {
            return quorumFromAnswers(dohResults.map { it.second })
        }
        val pool = Executors.newFixedThreadPool(resolvers.size)
        val tasks = resolvers.map { ip -> Callable { queryUdpValidated(ip, name) } }
        val answers = pool.invokeAll(tasks, 2, TimeUnit.SECONDS).map {
            try { it.get() } catch (_: Exception) { emptyList() }
        }
        pool.shutdownNow()
        return quorumFromAnswers(answers)
    }

    fun childHash(record: String): String? {
        val keyed = Regex("(?:child_dsa_sha3|sha3)=([0-9a-f]{64})", RegexOption.IGNORE_CASE).find(record)
        if (keyed != null) return keyed.groupValues[1].lowercase()
        val bare = Regex("^([0-9a-f]{64})$", RegexOption.IGNORE_CASE).find(record.trim())
        return bare?.groupValues?.get(1)?.lowercase()
    }

    fun lookupTxt(name: String): List<String> = lookupQuorum(name).records

    fun encodeTxtQuery(name: String, txid: Int = random.nextInt(0x10000)): ByteArray {
        val out = ArrayList<Byte>()
        fun u16(v: Int) {
            out.add(((v shr 8) and 0xff).toByte())
            out.add((v and 0xff).toByte())
        }
        u16(txid and 0xffff); u16(0x0100); u16(1); u16(0); u16(0); u16(0)
        for (label in name.split('.').filter { it.isNotEmpty() }) {
            out.add(label.length.toByte())
            label.forEach { out.add(it.code.toByte()) }
        }
        out.add(0)
        u16(16); u16(1)
        return out.toByteArray()
    }

    fun parseTxt(buf: ByteArray, length: Int, expectedTxid: Int? = null): List<String> {
        if (length < 12) return emptyList()
        val bb = ByteBuffer.wrap(buf, 0, length)
        val rxTxid = bb.short.toInt() and 0xffff
        if (expectedTxid != null && rxTxid != (expectedTxid and 0xffff)) return emptyList()
        bb.short
        val qd = bb.short.toInt() and 0xffff
        val an = bb.short.toInt() and 0xffff
        bb.short; bb.short
        repeat(qd) { skipName(bb); bb.short; bb.short }
        val answers = mutableListOf<String>()
        repeat(an) {
            skipName(bb)
            val type = bb.short.toInt() and 0xffff
            bb.short
            bb.int
            val rdlen = bb.short.toInt() and 0xffff
            val end = bb.position() + rdlen
            if (type == 16) {
                val parts = StringBuilder()
                while (bb.position() < end) {
                    val len = bb.get().toInt() and 0xff
                    val bytes = ByteArray(len)
                    bb.get(bytes)
                    parts.append(String(bytes, Charsets.UTF_8))
                }
                if (parts.isNotEmpty()) answers += parts.toString()
            }
            bb.position(end)
        }
        return answers
    }

    private fun skipName(bb: ByteBuffer) {
        while (bb.hasRemaining()) {
            val len = bb.get().toInt() and 0xff
            if (len == 0) return
            if (len and 0xc0 == 0xc0) {
                bb.get()
                return
            }
            bb.position(bb.position() + len)
        }
    }
}
