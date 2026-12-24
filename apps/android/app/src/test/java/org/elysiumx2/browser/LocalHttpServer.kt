package org.elysiumx2.browser

import java.io.BufferedInputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import kotlin.concurrent.thread

/**
 * Minimal loopback HTTP/1.1 server for JVM unit tests.
 * Android's unit-test compile classpath (android.jar) does not ship com.sun.net.httpserver,
 * so the redirect tests use this ServerSocket-based stand-in instead.
 */
class LocalHttpServer {
    class Exchange(val method: String, val path: String, val requestHeaders: Map<String, String> = emptyMap()) {
        val responseHeaders = Headers()
        var status = 200
        var body: ByteArray = ByteArray(0)
        fun sendResponseHeaders(code: Int, length: Long) {
            status = code
            if (length < 0) body = ByteArray(0)
        }
        val responseBody = BodySink { body = it }
    }

    class Headers {
        private val list = mutableListOf<Pair<String, String>>()
        fun add(name: String, value: String) { list += name to value }
        fun all(): List<Pair<String, String>> = list
    }

    class BodySink(private val set: (ByteArray) -> Unit) : java.io.OutputStream() {
        private val buf = java.io.ByteArrayOutputStream()
        override fun write(b: Int) { buf.write(b) }
        override fun write(b: ByteArray, off: Int, len: Int) { buf.write(b, off, len) }
        override fun close() { set(buf.toByteArray()) }
    }

    private val routes = ConcurrentHashMap<String, (Exchange) -> Unit>()
    private val socket = ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))
    val port: Int get() = socket.localPort
    @Volatile private var running = false

    fun createContext(path: String, handler: (Exchange) -> Unit) { routes[path] = handler }

    fun start() {
        running = true
        thread(isDaemon = true, name = "local-http-server") {
            while (running) {
                val client = try { socket.accept() } catch (_: Exception) { break }
                thread(isDaemon = true) { handle(client) }
            }
        }
    }

    fun stop() {
        running = false
        try { socket.close() } catch (_: Exception) {}
    }

    private fun handle(client: Socket) {
        client.use { s ->
            val input = BufferedInputStream(s.getInputStream())
            val head = StringBuilder()
            var prev = -1
            while (true) {
                val b = input.read()
                if (b < 0) return
                head.append(b.toChar())
                if (head.endsWith("\r\n\r\n")) break
                prev = b
            }
            val lines = head.toString().split("\r\n")
            val parts = lines[0].split(" ")
            if (parts.size < 2) return
            val method = parts[0]
            val target = parts[1]
            var length = 0
            val reqHeaders = LinkedHashMap<String, String>()
            for (line in lines.drop(1)) {
                val idx = line.indexOf(':')
                if (idx > 0) {
                    val k = line.substring(0, idx).trim()
                    val v = line.substring(idx + 1).trim()
                    reqHeaders[k.lowercase()] = v
                    if (k.equals("Content-Length", true)) {
                        length = v.toIntOrNull() ?: 0
                    }
                }
            }
            if (length > 0) {
                val skip = ByteArray(length)
                var read = 0
                while (read < length) {
                    val n = input.read(skip, read, length - read)
                    if (n < 0) break
                    read += n
                }
            }
            val path = target.substringBefore('?')
            val handler = routes[path]
            val ex = Exchange(method, target, reqHeaders)
            if (handler == null) {
                ex.status = 404
            } else {
                handler(ex)
            }
            val out = StringBuilder()
            out.append("HTTP/1.1 ").append(ex.status).append(" X\r\n")
            for ((k, v) in ex.responseHeaders.all()) out.append(k).append(": ").append(v).append("\r\n")
            out.append("Content-Length: ").append(ex.body.size).append("\r\n")
            out.append("Connection: close\r\n\r\n")
            val os = s.getOutputStream()
            os.write(out.toString().toByteArray(Charsets.ISO_8859_1))
            if (method != "HEAD") os.write(ex.body)
            os.flush()
        }
    }
}
