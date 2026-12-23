package org.elysiumx2.browser

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.ByteBuffer
import java.util.concurrent.Callable
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorCompletionService
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.TimeUnit

data class Resolver(val name: String, val ip: String, val adFilter: Boolean, val doh: String = "")

data class ResolverResult(val resolver: Resolver, val addresses: List<String>, val latencyMs: Long, val ok: Boolean)

data class DnsLookup(
    val hostname: String,
    val mode: String,
    val chosen: String?,
    val results: List<ResolverResult>,
    val sinkholed: Boolean,
    val note: String = "Public DNS resolvers resolve domain names to IP addresses. ElysiumX² search stays on device.",
)

class DnsEngine(
    private val shield: ShieldEngine,
    private val queryOverride: ((Resolver, String) -> ResolverResult)? = null,
) {
    private data class CachedEntry(val lookup: DnsLookup, val expiresAtMs: Long)

    val resolvers = listOf(
        Resolver("Cloudflare", "1.1.1.1", false, "https://cloudflare-dns.com/dns-query"),
        Resolver("Google Public DNS", "8.8.8.8", false, "https://dns.google/dns-query"),
        Resolver("Quad9", "9.9.9.9", true, "https://dns.quad9.net/dns-query"),
        Resolver("OpenDNS", "208.67.222.222", false, "https://doh.opendns.com/dns-query"),
        Resolver("AdGuard DNS", "94.140.14.14", true, "https://dns.adguard-dns.com/dns-query"),
        Resolver("Control D", "76.76.2.0", true, "https://freedns.controld.com/p0"),
        Resolver("NextDNS", "45.90.28.0", true, "https://dns.nextdns.io/dns-query"),
        Resolver("Mullvad DNS", "194.242.2.2", true, "https://dns.mullvad.net/dns-query"),
        Resolver("CleanBrowsing", "185.228.168.9", true, "https://doh.cleanbrowsing.org/doh/security-filter/"),
        Resolver("Comodo Secure DNS", "8.26.56.26", true, "https://dns.comodo.com/dns-query"),
        Resolver("Verisign", "64.6.64.6", false, "https://dns.verisign.com/dns-query"),
        Resolver("DNS.WATCH", "84.200.69.80", false, "https://resolver2.dns.watch/dns-query"),
        Resolver("Level3 / Lumen", "4.2.2.1", false, ""),
        Resolver("Alternate DNS", "76.76.19.19", true, "https://dns.alternate-dns.com/dns-query"),
        Resolver("Neustar / UltraDNS", "156.154.70.1", false, "https://dns.ultradns.com/dns-query"),
    )
    val health = ConcurrentHashMap<String, Health>()
    private val cache = ConcurrentHashMap<String, CachedEntry>()
    var last: DnsLookup? = null
        private set

    data class Health(var ok: Int = 0, var fail: Int = 0)

    companion object {
        private const val CACHE_TTL_MS = 60_000L
        private val sharedPool = Executors.newCachedThreadPool { r ->
            Thread(r, "elysium-dns").apply { isDaemon = true }
        }
    }


    private val dohRotationCounter = java.util.concurrent.atomic.AtomicInteger(0)

    /** Returns the next DoH-capable resolver from the 15-resolver pool in strict per-search rotation. */
    fun nextRotatedDohResolver(): Resolver {
        val dohCapable = resolvers.filter { it.doh.isNotBlank() }
        val pool = if (dohCapable.isNotEmpty()) dohCapable else resolvers
        val idx = Math.floorMod(dohRotationCounter.getAndIncrement(), pool.size)
        return pool[idx]
    }

    /**
     * Resolves a hostname by rotating across the 15-resolver pool using encrypted DoH (RFC 8484)
     * with zero disk cache and normalized privacy headers, falling back to standard lookup if unreachable.
     */
    fun lookupWithRotatedDoh(hostname: String): DnsLookup {
        val host = hostname.lowercase().trim('.')
        if (shield.isBlockedHost(host)) {
            return DnsLookup(host, "doh-rotate", "0.0.0.0", emptyList(), true)
        }
        val resolver = nextRotatedDohResolver()
        val res = queryOverride?.invoke(resolver, host) ?: queryDoh(resolver, host)
        recordHealth(listOf(res))
        if (res.ok && res.addresses.isNotEmpty()) {
            val out = DnsLookup(host, "doh-rotate", res.addresses.first(), listOf(res), false)
            last = out
            return out
        }
        return lookup(host, "race")
    }

    private fun queryDoh(resolver: Resolver, hostname: String): ResolverResult {
        if (resolver.doh.isBlank()) return query(resolver, hostname)
        val start = System.nanoTime()
        return try {
            val packet = encodeQuery(hostname)
            val b64 = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(packet)
            val sep = if (resolver.doh.contains('?')) '&' else '?'
            val url = "${resolver.doh}${sep}dns=$b64"
            val conn = org.elysiumx2.browser.core.PrivacyNetwork.openConnection(url).apply {
                connectTimeout = 1500
                readTimeout = 1500
                instanceFollowRedirects = false
                org.elysiumx2.browser.core.PrivacyNetwork.applyPrivacyHeaders(this)
                setRequestProperty("Accept", "application/dns-message")
            }
            try {
                if (conn.responseCode in 200..299) {
                    val reply = conn.inputStream.use { it.readBytes() }
                    val addresses = decodeAddresses(reply, reply.size)
                    val ms = (System.nanoTime() - start) / 1_000_000
                    ResolverResult(resolver, addresses, ms, addresses.isNotEmpty())
                } else {
                    val ms = (System.nanoTime() - start) / 1_000_000
                    ResolverResult(resolver, emptyList(), ms, false)
                }
            } finally {
                conn.disconnect()
            }
        } catch (_: Exception) {
            val ms = (System.nanoTime() - start) / 1_000_000
            ResolverResult(resolver, emptyList(), ms, false)
        }
    }

    fun clearCache() {
        cache.clear()
    }

    fun lookup(hostname: String, mode: String = "race", bypassCache: Boolean = false): DnsLookup {
        val host = hostname.lowercase().trim('.')
        if (shield.isBlockedHost(host)) {
            return DnsLookup(host, mode, "0.0.0.0", emptyList(), true)
        }
        val cacheKey = "$mode:$host"
        val now = System.currentTimeMillis()
        if (!bypassCache) {
            cache[cacheKey]?.let { entry ->
                if (entry.expiresAtMs > now && entry.lookup.chosen != null) {
                    last = entry.lookup
                    return entry.lookup
                }
            }
        }
        if (mode == "race") {
            return lookupRaceFast(host, cacheKey)
        }
        val futures = resolvers.map { resolver ->
            sharedPool.submit(Callable { query(resolver, host) })
        }
        val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(1800)
        val results = futures.mapIndexed { index, future ->
            val remainingMs = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime()).coerceAtLeast(1)
            try {
                future.get(remainingMs, TimeUnit.MILLISECONDS)
            } catch (_: Exception) {
                future.cancel(true)
                ResolverResult(resolvers[index], emptyList(), 1800, false)
            }
        }
        recordHealth(results)
        val valid = results.filter { it.ok && it.addresses.isNotEmpty() }
        val chosen = when (mode) {
            "consensus" -> majority(valid)
            "ad-filter" -> majority(valid.filter { it.resolver.adFilter }.ifEmpty { valid })
            else -> valid.minByOrNull { it.latencyMs }?.addresses?.firstOrNull()
        } ?: valid.firstOrNull()?.addresses?.firstOrNull()
        val lookup = DnsLookup(host, mode, chosen, results, false)
        if (chosen != null) cache[cacheKey] = CachedEntry(lookup, System.currentTimeMillis() + CACHE_TTL_MS)
        last = lookup
        return lookup
    }

    private fun lookupRaceFast(host: String, cacheKey: String): DnsLookup {
        val completion = ExecutorCompletionService<ResolverResult>(sharedPool)
        val futures = mutableListOf<Future<ResolverResult>>()
        for (resolver in resolvers) {
            futures += completion.submit(Callable { query(resolver, host) })
        }
        val collected = mutableListOf<ResolverResult>()
        var chosen: String? = null
        val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(2000)
        try {
            for (i in 0 until resolvers.size) {
                val remaining = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime())
                if (remaining <= 0) break
                val done = completion.poll(remaining, TimeUnit.MILLISECONDS) ?: break
                val res = try {
                    done.get()
                } catch (_: Exception) {
                    null
                }
                if (res != null) {
                    collected += res
                    if (res.ok && res.addresses.isNotEmpty()) {
                        chosen = res.addresses.first()
                        break
                    }
                }
            }
        } finally {
            for (f in futures) {
                if (!f.isDone) f.cancel(true)
            }
        }
        recordHealth(collected)
        val lookup = DnsLookup(host, "race", chosen, collected, false)
        if (chosen != null) cache[cacheKey] = CachedEntry(lookup, System.currentTimeMillis() + CACHE_TTL_MS)
        last = lookup
        return lookup
    }

    private fun recordHealth(results: List<ResolverResult>) {
        for (result in results) {
            val h = health.getOrPut(result.resolver.ip) { Health() }
            synchronized(h) {
                if (result.ok) h.ok++ else h.fail++
            }
        }
    }

    private fun majority(results: List<ResolverResult>): String? {
        return results.mapNotNull { it.addresses.firstOrNull() }
            .groupingBy { it }
            .eachCount()
            .maxByOrNull { it.value }
            ?.key
    }

    private fun query(resolver: Resolver, hostname: String): ResolverResult {
        queryOverride?.let { return it(resolver, hostname) }
        val start = System.nanoTime()
        return try {
            val packet = encodeQuery(hostname)
            DatagramSocket().use { socket ->
                socket.soTimeout = 1500
                socket.send(DatagramPacket(packet, packet.size, InetAddress.getByName(resolver.ip), 53))
                val buf = ByteArray(512)
                val reply = DatagramPacket(buf, buf.size)
                socket.receive(reply)
                val addresses = decodeAddresses(buf, reply.length)
                val ms = (System.nanoTime() - start) / 1_000_000
                ResolverResult(resolver, addresses, ms, addresses.isNotEmpty())
            }
        } catch (_: Exception) {
            val ms = (System.nanoTime() - start) / 1_000_000
            ResolverResult(resolver, emptyList(), ms, false)
        }
    }

    internal fun encodeQuery(hostname: String): ByteArray {
        val labels = hostname.split('.').filter { it.isNotEmpty() }
        val size = 12 + labels.sumOf { it.length + 1 } + 1 + 4
        val buf = ByteBuffer.allocate(size)
        buf.putShort(((System.nanoTime() and 0xFFFF).toInt()).toShort())
        buf.putShort(0x0100.toShort())
        buf.putShort(1)
        buf.putShort(0)
        buf.putShort(0)
        buf.putShort(0)
        for (label in labels) {
            val bytes = label.toByteArray()
            buf.put(bytes.size.toByte())
            buf.put(bytes)
        }
        buf.put(0)
        buf.putShort(1)
        buf.putShort(1)
        return buf.array()
    }

    private fun decodeAddresses(buf: ByteArray, len: Int): List<String> {
        if (len < 12) return emptyList()
        val answers = ((buf[6].toInt() and 0xFF) shl 8) or (buf[7].toInt() and 0xFF)
        var offset = 12
        while (offset < len && buf[offset].toInt() != 0) {
            val size = buf[offset].toInt() and 0xFF
            if ((size and 0xC0) == 0xC0) { offset += 2; break }
            offset += size + 1
        }
        if (offset < len && buf[offset].toInt() == 0) offset++
        offset += 4
        val out = mutableListOf<String>()
        repeat(answers) {
            if (offset + 12 > len) return out
            if ((buf[offset].toInt() and 0xC0) == 0xC0) {
                offset += 2
            } else {
                while (offset < len && buf[offset].toInt() != 0) offset += (buf[offset].toInt() and 0xFF) + 1
                offset++
            }
            if (offset + 10 > len) return out
            val type = ((buf[offset].toInt() and 0xFF) shl 8) or (buf[offset + 1].toInt() and 0xFF)
            val rdlen = ((buf[offset + 8].toInt() and 0xFF) shl 8) or (buf[offset + 9].toInt() and 0xFF)
            offset += 10
            if (type == 1 && rdlen == 4 && offset + 4 <= len) {
                out += "${buf[offset].toInt() and 0xFF}.${buf[offset + 1].toInt() and 0xFF}.${buf[offset + 2].toInt() and 0xFF}.${buf[offset + 3].toInt() and 0xFF}"
            }
            offset += rdlen
        }
        return out
    }
}
