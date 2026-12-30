package org.elysiumx2.browser.dnis

import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder

/**
 * Live DNIS gateway client for the local DNIS router on 127.0.0.1:17777 (and the separate
 * isolated BusyBox / in-app IRC container on 127.0.0.1:17780).
 *
 * Identity model (3 separate layers, never conflated):
 * 1. Network ID: PCHMessageStart + Genesis anchor (immutable across the whole network).
 * 2. Node address: dnis://<label>.<nodeId> / elysium-irc://<label>.<hostId> (persistent per key).
 * 3. Session / ZK liveness token: temporary, renewed per window.
 *
 * - Fail-closed state is kept PER node address: one failing node address never affects another.
 * - Never falls back to clearnet DNS or IP for a distributed address.
 * - All network I/O must run off the main UI thread (enforced by mainThreadCheck).
 */
object DnisGateway {
    const val ROUTER_PORT = 17777
    const val PEER_PORT = 17778
    const val IRC_PORT = 17780
    const val DISCOVERABILITY_WIKI_URL =
        "https://github.com/mickpister/elysiumx2-dnis-container/wiki/Zero-Knowledge-Discoverability-and-Gossip"
    const val DISCOVERABILITY_TOGGLE_LABEL = "Approve Network Discoverability over Zero-Knowledge: Yes / No"
    const val VPN_WARNING_TEXT =
        "If a VPN, proxy or web forwarding is active, the daemon may not configure or sync with your container (Termux, iSH or local). Pause it, or exclude Termux and ElysiumX² from it (split tunneling), then press Confirm Daemon again."

    @Volatile var routerBaseOverride: String? = null
    @Volatile var ircBaseOverride: String? = null

    /** StrictMode-style guard: wired in MainActivity to { Looper.myLooper() == Looper.getMainLooper() }. */
    @Volatile var mainThreadCheck: () -> Boolean = { false }

    fun assertOffMainThread(operation: String) {
        if (mainThreadCheck()) {
            throw IllegalStateException("DnisGateway." + operation + " must not run on the main UI thread")
        }
    }

    fun routerBase(): String = routerBaseOverride ?: ("http://127.0.0.1:" + ROUTER_PORT)
    fun ircBase(): String = ircBaseOverride ?: ("http://127.0.0.1:" + IRC_PORT)

    data class GatewayResponse(
        val status: Int,
        val headers: Map<String, String>,
        val body: ByteArray,
    ) {
        fun header(name: String): String? = headers.entries.firstOrNull { it.key.equals(name, ignoreCase = true) }?.value
        fun text(): String = String(body, Charsets.UTF_8)
        val dnisHeaders: Map<String, String>
            get() = headers.filterKeys { it.lowercase().startsWith("x-elysium-dnis-") }
        val viewOnly: Boolean
            get() = header("x-elysium-dnis-view-only")?.trim().equals("true", ignoreCase = true)
    }

    data class HealthResult(
        val ok: Boolean,
        val status: Int?,
        val service: String,
        val payload: JSONObject?,
        val error: String?,
        val checkedAtMs: Long = System.currentTimeMillis(),
    )

    @Volatile var transport: ((method: String, url: String, body: String?) -> GatewayResponse?)? = null

    enum class TargetState { LIVE, VIEW_ONLY, FAIL_CLOSED }

    data class TargetStatus(val state: TargetState, val reason: String, val atMs: Long)

    /** Per-node-address status (key = service + ":" + canonical id). */
    private val targetStatus = HashMap<String, TargetStatus>()

    fun targetKey(service: String, canonical: String): String = service + ":" + DnisAddress.normalizeCanonicalKey(canonical)

    @Synchronized
    fun statusFor(service: String, canonical: String): TargetStatus? = targetStatus[targetKey(service, canonical)]

    @Synchronized
    fun recordStatus(service: String, canonical: String, state: TargetState, reason: String) {
        targetStatus[targetKey(service, canonical)] = TargetStatus(state, reason, System.currentTimeMillis())
    }

    @Synchronized
    fun clearStatuses() = targetStatus.clear()

    @Synchronized
    fun failedTargets(): List<String> = targetStatus.filterValues { it.state == TargetState.FAIL_CLOSED }.keys.sorted()

    private fun defaultTransport(method: String, url: String, body: String?): GatewayResponse? =
        defaultTransportWithHeaders(method, url, body, emptyMap())

    private fun defaultTransportWithHeaders(method: String, url: String, body: String?, extraHeaders: Map<String, String>): GatewayResponse? {
        assertOffMainThread("request(" + method + " " + url + ")")
        val u = URL(url)
        val host = u.host.lowercase()
        if (host != "127.0.0.1" && host != "localhost") return null
        var conn: HttpURLConnection? = null
        return try {
            conn = (u.openConnection() as HttpURLConnection).apply {
                requestMethod = method
                connectTimeout = 3000
                readTimeout = 10000
                instanceFollowRedirects = false
                useCaches = false
                setRequestProperty("Accept", "*/*")
                for ((k, v) in extraHeaders) setRequestProperty(k, v)
            }
            if (body != null) {
                conn.doOutput = true
                conn.setRequestProperty("Content-Type", "application/json")
                conn.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
            }
            val status = conn.responseCode
            val headers = LinkedHashMap<String, String>()
            for ((k, v) in conn.headerFields) {
                if (k != null && v != null) headers[k] = v.joinToString(", ")
            }
            val stream = if (status >= 400) conn.errorStream else conn.inputStream
            val out = ByteArrayOutputStream()
            stream?.use { input ->
                val buf = ByteArray(16 * 1024)
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    out.write(buf, 0, n)
                    if (out.size() > 32 * 1024 * 1024) break
                }
            }
            GatewayResponse(status, headers, out.toByteArray())
        } catch (_: Exception) {
            null
        } finally {
            conn?.disconnect()
        }
    }

    fun request(method: String, url: String, body: String? = null): GatewayResponse? {
        assertOffMainThread("request")
        return (transport ?: ::defaultTransport).invoke(method, url, body)
    }

    private fun enc(s: String) = URLEncoder.encode(s, "UTF-8").replace("+", "%20")

    fun requestWithHeaders(method: String, url: String, body: String? = null, extraHeaders: Map<String, String> = emptyMap()): GatewayResponse? {
        assertOffMainThread("requestWithHeaders")
        return if (transport != null) transport!!.invoke(method, url, body) else defaultTransportWithHeaders(method, url, body, extraHeaders)
    }

    fun gatewayUrlFor(parsed: ParsedDistributedAddress): String {
        val prefix = when (parsed.scheme) {
            "elysium-irc" -> "/dnis-irc/"
            "gopher" -> "/dnis-gopher/"
            else -> "/dnis/"
        }
        val path = parsed.pathAndQuery.ifBlank { "/" }.let { if (it.startsWith("/")) it else "/" + it }
        return routerBase() + prefix + enc(parsed.canonical) + path
    }

    fun serviceFor(parsed: ParsedDistributedAddress): String = when (parsed.scheme) {
        "elysium-irc" -> "irc"
        "gopher" -> "gopher"
        else -> "site"
    }

    data class LiveLoad(
        val parsed: ParsedDistributedAddress,
        val gatewayUrl: String,
        val response: GatewayResponse?,
        val state: TargetState,
        val reason: String,
    )

    fun loadLive(parsed: ParsedDistributedAddress): LiveLoad {
        val service = serviceFor(parsed)
        val url = gatewayUrlFor(parsed)
        val extraHeaders = LinkedHashMap<String, String>()
        if (InAppDnisDaemon.isRunning() &&
            DnisAddress.sameCanonical(parsed.canonical, InAppDnisDaemon.canonicalAddress) &&
            InAppDnisDaemon.isPrivateContainer()
        ) {
            InAppDnisDaemon.createOwnerPrivateSession()?.let { tok ->
                extraHeaders["X-Elysium-Private-Session"] = tok
            }
        }
        val resp = if (extraHeaders.isEmpty()) request("GET", url) else requestWithHeaders("GET", url, null, extraHeaders)
        val (state, reason) = when {
            resp == null -> TargetState.FAIL_CLOSED to
                "Local DNIS router at 127.0.0.1:17777 is not reachable; this node address fails closed (no clearnet DNS or IP fallback)."
            resp.status == 403 -> TargetState.FAIL_CLOSED to
                "Private container — owner only (blocked for this node only)."
            resp.status in 200..299 && resp.header("x-elysium-dnis-verified").equals("true", ignoreCase = true) ->
                (if (resp.viewOnly) TargetState.VIEW_ONLY else TargetState.LIVE) to "Loaded live from the local DNIS router."
            resp.status in 300..399 && resp.header("x-elysium-dnis-verified").equals("true", ignoreCase = true) ->
                TargetState.LIVE to "Redirect from the DNIS gateway."
            else -> TargetState.FAIL_CLOSED to
                ("DNIS gateway returned HTTP " + resp.status + " for this node address; fail-closed for this node address only.")
        }
        recordStatus(service, parsed.canonical, state, reason)
        return LiveLoad(parsed, url, resp, state, reason)
    }

    /** CONTRACT-v2 §4: per-node 10-step verification from local daemon. */
    fun verifyNode(address: String): JSONObject? {
        val resp = request("GET", routerBase() + "/api/verify-node?address=" + enc(address)) ?: return null
        if (resp.status != 200) return null
        val j = json(resp) ?: return null
        if (!j.optBoolean("ok", false)) return null
        return j
    }

    /** CONTRACT-v2 §5.2: aggregated gopher relay search across local node + verified garlic peers. */
    fun gopherSearch(query: String, maxPeers: Int = 8, timeoutMs: Long = 4000): JSONObject? =
        json(request("GET", routerBase() + "/api/gopher-search?q=" + enc(query) + "&maxPeers=" + maxPeers + "&timeoutMs=" + timeoutMs))

    private fun json(resp: GatewayResponse?): JSONObject? =
        resp?.let { runCatching { JSONObject(it.text()) }.getOrNull() }

    fun dnisHealth(): HealthResult {
        val resp = request("GET", routerBase() + "/health")
            ?: return HealthResult(false, null, "dnis-container", null, "Connection refused or timed out on 127.0.0.1:" + ROUTER_PORT)
        val j = json(resp)
        val ok = resp.status == 200 && j != null && j.optBoolean("ok", false)
        val err = if (ok) null else (j?.optString("error")?.takeIf { it.isNotBlank() } ?: ("HTTP " + resp.status))
        return HealthResult(ok, resp.status, j?.optString("service")?.takeIf { it.isNotBlank() } ?: "dnis-container", j, err)
    }

    fun ircHealth(): HealthResult {
        val resp = request("GET", ircBase() + "/health")
            ?: return HealthResult(false, null, "dnis-irc", null, "Connection refused or timed out on 127.0.0.1:" + IRC_PORT)
        val j = json(resp)
        val ok = resp.status == 200 && j != null && j.optBoolean("ok", false)
        val err = if (ok) null else (j?.optString("error")?.takeIf { it.isNotBlank() } ?: ("HTTP " + resp.status))
        return HealthResult(ok, resp.status, j?.optString("service")?.takeIf { it.isNotBlank() } ?: "dnis-irc", j, err)
    }

    data class RouterChecks(
        val registration: JSONObject?,
        val gossip: JSONObject?,
        val replacementTable: JSONObject?,
    )

    fun routerChecks(canonical: String?): RouterChecks {
        val reg = json(request("GET", routerBase() + "/api/verify-registration"))
        val gossip = json(request("GET", routerBase() + "/api/gossip-ping" + (canonical?.let { "?address=" + enc(it) } ?: "")))
        val table = json(request("GET", routerBase() + "/api/ip-replacement-table"))
        return RouterChecks(reg, gossip, table)
    }

    fun getDiscoverability(): Boolean? {
        val resp = request("GET", routerBase() + "/api/discoverability") ?: return null
        if (resp.status != 200) return null
        val j = json(resp) ?: return null
        return if (j.has("zkDiscoverable")) j.optBoolean("zkDiscoverable") else null
    }

    fun setDiscoverability(approved: Boolean): Boolean? {
        val resp = request("POST", routerBase() + "/api/discoverability", JSONObject().put("approved", approved).toString()) ?: return null
        if (resp.status != 200) return null
        val j = json(resp) ?: return null
        return if (j.has("zkDiscoverable")) j.optBoolean("zkDiscoverable") else approved
    }

    data class IrcStatus(
        val service: JSONObject?,
        val router: JSONObject?,
        val health: HealthResult? = null,
    ) {
        val running: Boolean get() = (health?.ok == true) || service != null
    }

    fun ircContainerStatus(): IrcStatus {
        val h = ircHealth()
        val svc = json(request("GET", ircBase() + "/api/dnis-service"))
        val rtr = json(request("GET", ircBase() + "/api/dnis-router-status"))
        return IrcStatus(svc, rtr, h)
    }
}
