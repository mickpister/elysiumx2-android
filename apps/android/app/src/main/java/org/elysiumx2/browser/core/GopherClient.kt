package org.elysiumx2.browser.core

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.charset.StandardCharsets

data class GopherAddress(
    val host: String,
    val port: Int,
    val itemType: Char,
    val selector: String,
)

data class GopherItem(
    val itemType: Char,
    val display: String,
    val selector: String,
    val host: String,
    val port: Int,
    val resolvedUrl: String?,
)

data class GopherResponse(
    val url: String,
    val host: String,
    val port: Int,
    val selector: String,
    val itemType: Char,
    val items: List<GopherItem>,
    val text: String,
    val elapsedMs: Long,
)

/**
 * Real RFC 1436 Gopher TCP/70 socket client.
 * Connects directly over TCP, sends "<selector>\r\n", and parses RFC 1436 menus and text files.
 */
object GopherClient {
    const val DEFAULT_PORT = 70
    const val MAX_BYTES = 256 * 1024

    fun parseUrl(rawUrl: String): GopherAddress? {
        val trimmed = rawUrl.trim()
        if (!trimmed.startsWith("gopher://", ignoreCase = true)) return null
        val rest = trimmed.substring(9)
        if (rest.isEmpty()) return null
        val slashIdx = rest.indexOf('/')
        val authority = if (slashIdx < 0) rest else rest.substring(0, slashIdx)
        val pathPart = if (slashIdx < 0) "" else rest.substring(slashIdx + 1)
        if (authority.isBlank()) return null

        val colonIdx = authority.lastIndexOf(':')
        val host: String
        val port: Int
        if (colonIdx > 0 && !authority.endsWith("]")) {
            host = authority.substring(0, colonIdx).trim()
            port = authority.substring(colonIdx + 1).toIntOrNull()?.takeIf { it in 1..65535 } ?: DEFAULT_PORT
        } else {
            host = authority.trim()
            port = DEFAULT_PORT
        }
        if (host.isBlank()) return null

        val itemType: Char
        val selector: String
        if (pathPart.isEmpty()) {
            itemType = '1'
            selector = ""
        } else {
            itemType = pathPart[0]
            selector = pathPart.substring(1)
        }
        return GopherAddress(host = host, port = port, itemType = itemType, selector = selector)
    }

    fun formatUrl(host: String, port: Int, itemType: Char, selector: String): String {
        val portPart = if (port == DEFAULT_PORT) "" else ":$port"
        val cleanSelector = if (selector.startsWith("/")) selector else if (selector.isEmpty()) "" else "/$selector"
        return "gopher://$host$portPart/$itemType$cleanSelector"
    }

    fun fetch(
        rawUrl: String,
        connectTimeoutMs: Int = 4500,
        readTimeoutMs: Int = 4500,
        maxBytes: Int = MAX_BYTES,
    ): GopherResponse {
        val addr = parseUrl(rawUrl) ?: throw IllegalArgumentException("Invalid gopher URL: $rawUrl")
        val started = System.currentTimeMillis()
        val rawBytes = ByteArrayOutputStream()

        Socket().use { socket ->
            socket.connect(InetSocketAddress(addr.host, addr.port), connectTimeoutMs)
            socket.soTimeout = readTimeoutMs
            val out = socket.getOutputStream()
            out.write((addr.selector + "\r\n").toByteArray(StandardCharsets.UTF_8))
            out.flush()

            val input = BufferedInputStream(socket.getInputStream())
            val buf = ByteArray(4096)
            var total = 0
            while (total < maxBytes) {
                val read = input.read(buf, 0, minOf(buf.size, maxBytes - total))
                if (read <= 0) break
                rawBytes.write(buf, 0, read)
                total += read
            }
        }

        val payload = rawBytes.toString(StandardCharsets.UTF_8.name())
        val elapsed = System.currentTimeMillis() - started

        return if (addr.itemType == '1' || addr.itemType == '7') {
            val items = parseMenu(payload)
            val textSummary = items.joinToString("\n") { it.display }.trim()
            GopherResponse(
                url = rawUrl,
                host = addr.host,
                port = addr.port,
                selector = addr.selector,
                itemType = addr.itemType,
                items = items,
                text = textSummary,
                elapsedMs = elapsed,
            )
        } else {
            val cleaned = payload
                .replace("\r\n", "\n")
                .removeSuffix("\n.\n")
                .removeSuffix("\n.")
                .trim()
            GopherResponse(
                url = rawUrl,
                host = addr.host,
                port = addr.port,
                selector = addr.selector,
                itemType = addr.itemType,
                items = emptyList(),
                text = cleaned,
                elapsedMs = elapsed,
            )
        }
    }

    fun parseMenu(payload: String): List<GopherItem> {
        val out = mutableListOf<GopherItem>()
        for (rawLine in payload.replace("\r\n", "\n").split('\n')) {
            if (rawLine == ".") break
            if (rawLine.isEmpty()) continue
            val itemType = rawLine[0]
            val parts = rawLine.substring(1).split('\t')
            if (parts.size < 4) {
                if (itemType == 'i') {
                    out += GopherItem('i', parts.firstOrNull().orEmpty(), "", "", DEFAULT_PORT, null)
                }
                continue
            }
            val display = parts[0]
            val selector = parts[1]
            val host = parts[2].trim()
            val port = parts[3].trim().toIntOrNull()?.takeIf { it in 1..65535 } ?: DEFAULT_PORT
            val resolvedUrl = when {
                itemType == 'i' || host.isEmpty() || host == "null.host" || host == "error.host" -> null
                itemType == 'h' && selector.startsWith("URL:", ignoreCase = true) -> selector.substring(4).trim()
                itemType == 'h' && (selector.startsWith("http://", true) || selector.startsWith("https://", true)) -> selector.trim()
                itemType in setOf('0', '1', '7', 'h') -> formatUrl(host, port, itemType, selector)
                else -> null
            }
            out += GopherItem(
                itemType = itemType,
                display = display,
                selector = selector,
                host = host,
                port = port,
                resolvedUrl = resolvedUrl,
            )
        }
        return out
    }

    fun toDocuments(response: GopherResponse, field: String = "networking"): List<Doc> {
        val docs = mutableListOf<Doc>()
        val rootId = docIdForUrl(response.url)
        val childIds = mutableListOf<String>()

        for (item in response.items) {
            val targetUrl = item.resolvedUrl ?: continue
            if (item.display.isBlank()) continue
            val childId = docIdForUrl(targetUrl)
            childIds += childId
            docs += Doc(
                id = childId,
                title = item.display.trim().take(180),
                path = "Directory/${response.host}",
                url = targetUrl,
                field = field,
                source = "organic-gopher",
                authority = 0.72,
                citations = listOf(rootId),
                text = "${item.display.trim()} (${item.host}:${item.port} ${item.selector})".trim(),
                expiresAt = System.currentTimeMillis() + 30L * 24 * 3600 * 1000,
            )
        }

        val rootTitle = response.items.firstOrNull { it.itemType == 'i' && it.display.isNotBlank() }?.display?.trim()
            ?: "${response.host}${if (response.selector.isNotBlank()) " ${response.selector}" else ""}"
        val rootText = response.text.ifBlank { rootTitle }.take(3500)
        docs.add(
            0,
            Doc(
                id = rootId,
                title = rootTitle.take(180),
                path = "Directory/${response.host}",
                url = response.url,
                field = field,
                source = "organic-gopher",
                authority = 0.76,
                citations = childIds.distinct().take(24),
                text = rootText,
                expiresAt = System.currentTimeMillis() + 30L * 24 * 3600 * 1000,
            ),
        )
        return docs
    }

    fun docIdForUrl(url: String): String = "org-" + url.hashCode().toUInt().toString(16)
}
