package org.elysiumx2.browser

import org.elysiumx2.browser.dnis.DnisActionGuard
import org.elysiumx2.browser.dnis.DnisAddress
import org.elysiumx2.browser.dnis.DnisGateway
import org.elysiumx2.browser.dnis.DnisPages
import org.elysiumx2.browser.dnis.DnisRuntime
import org.elysiumx2.browser.dnis.IrcWizard
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** Wave 2: live DNIS gateway loading, per-Network-ID isolation, discoverability toggle, IRC wizard, external Allow. */
class Wave2DnisGatewayTest {
    private data class Call(val method: String, val url: String, val body: String?)

    private val calls = ArrayList<Call>()

    @After
    fun tearDown() {
        DnisGateway.transport = null
        DnisGateway.clearStatuses()
        DnisRuntime.reset()
        DnisRuntime.activeTabId = DnisRuntime.MAIN_TAB
    }

    private fun resp(status: Int, body: String, headers: Map<String, String> = emptyMap()) =
        DnisGateway.GatewayResponse(status, headers + ("content-type" to "text/html; charset=utf-8"), body.toByteArray())

    private fun id(label: String, c: Char) = label + "." + c.toString().repeat(14)

    @Test
    fun dnisAndBareIdsLoadFromRouterDnisRouteAndIrcFromDnisIrcRoute() {
        val web = DnisAddress.parse("dnis://" + id("alpha", 'A'))!!
        assertEquals("http://127.0.0.1:17777/dnis/" + id("alpha", 'A') + "/", DnisGateway.gatewayUrlFor(web))
        val bare = DnisAddress.parse(id("alpha", 'A') + "/page?x=1")!!
        assertEquals("http://127.0.0.1:17777/dnis/" + id("alpha", 'A') + "/page?x=1", DnisGateway.gatewayUrlFor(bare))
        val irc = DnisAddress.parse("elysium-irc://" + id("hub", 'B'))!!
        assertEquals("http://127.0.0.1:17777/dnis-irc/" + id("hub", 'B') + "/", DnisGateway.gatewayUrlFor(irc))
    }

    @Test
    fun liveLoadSurfacesDnisHeadersAndViewOnlyDefaultPage() {
        DnisGateway.transport = { m, url, b ->
            calls += Call(m, url, b)
            resp(200, "<html><body><h1>It works!</h1></body></html>", mapOf(
                "X-Elysium-DNIS-Verified" to "true",
                "X-Elysium-DNIS-Mode" to "self-served",
                "x-elysium-dnis-view-only" to "true",
            ))
        }
        val parsed = DnisAddress.parse("dnis://" + id("alpha", 'A'))!!
        val load = DnisGateway.loadLive(parsed)
        assertEquals(DnisGateway.TargetState.VIEW_ONLY, load.state)
        assertTrue(load.response!!.viewOnly)
        assertEquals(3, load.response!!.dnisHeaders.size)
        val endUserHtml = DnisPages.renderLiveDistributedAddress(load, null, true, developerMode = false)
        assertTrue(endUserHtml.contains("It works!"))
        assertFalse(endUserHtml.contains("X-Elysium-DNIS-Verified: true"))
        val devHtml = DnisPages.renderLiveDistributedAddress(load, null, true, developerMode = true)
        assertTrue(devHtml.contains("It works!"))
        assertTrue(devHtml.contains("X-Elysium-DNIS-Verified: true"))
        assertTrue(devHtml.contains("View-only default network page"))
    }

    @Test
    fun failingNetworkIdFailsClosedAloneWithoutAffectingOtherNetworkIds() {
        val bad = id("bad", 'C')
        DnisGateway.transport = { m, url, b ->
            calls += Call(m, url, b)
            when {
                url.contains("/api/") -> DnisGateway.GatewayResponse(200, mapOf("content-type" to "application/json"), "{\"ok\":true}".toByteArray())
                url.contains(bad) -> resp(502, "{\"ok\":false,\"error\":\"peer unreachable\"}", mapOf("content-type" to "application/json"))
                else -> resp(200, "<html><body>good</body></html>", mapOf("x-elysium-dnis-verified" to "true"))
            }
        }
        val goodParsed = DnisAddress.parse("dnis://" + id("good", 'D'))!!
        val badParsed = DnisAddress.parse("dnis://" + bad)!!
        assertEquals(DnisGateway.TargetState.LIVE, DnisGateway.loadLive(goodParsed).state)
        val badLoad = DnisGateway.loadLive(badParsed)
        assertEquals(DnisGateway.TargetState.FAIL_CLOSED, badLoad.state)
        assertEquals(DnisGateway.TargetState.LIVE, DnisGateway.statusFor("site", goodParsed.canonical)!!.state)
        assertEquals(listOf(DnisGateway.targetKey("site", bad)), DnisGateway.failedTargets())
        // Good Network ID still loads after the other failed.
        assertEquals(DnisGateway.TargetState.LIVE, DnisGateway.loadLive(goodParsed).state)
        val checks = DnisGateway.routerChecks(bad)
        val html = DnisPages.renderLiveDistributedAddress(badLoad, checks, false)
        assertTrue(html.contains("Blocked for this node only"))
        assertTrue(html.contains("Only this node address is affected"))
        assertTrue(calls.any { it.url == "http://127.0.0.1:17777/api/verify-registration" })
        assertTrue(calls.any { it.url.startsWith("http://127.0.0.1:17777/api/gossip-ping?address=") })
        assertTrue(calls.any { it.url == "http://127.0.0.1:17777/api/ip-replacement-table" })
    }

    @Test
    fun unreachableRouterFailsClosedForThatNetworkId() {
        DnisGateway.transport = { _, _, _ -> null }
        val load = DnisGateway.loadLive(DnisAddress.parse(id("gone", 'E'))!!)
        assertEquals(DnisGateway.TargetState.FAIL_CLOSED, load.state)
    }

    @Test
    fun discoverabilityToggleReadsAndWritesRouterApi() {
        var approved = false
        DnisGateway.transport = { m, url, b ->
            calls += Call(m, url, b)
            if (m == "POST") approved = org.json.JSONObject(b!!).getBoolean("approved")
            DnisGateway.GatewayResponse(200, mapOf("content-type" to "application/json"), ("{\"ok\":true,\"zkDiscoverable\":" + approved + "}").toByteArray())
        }
        assertEquals(false, DnisGateway.getDiscoverability())
        val token = DnisActionGuard.token()
        DnisActionGuard.applyIfAuthorized("elysium://dnis?token=" + token + "&action=discoverability&approved=1", DnisActionGuard.Source(userInitiated = true))
        assertEquals(true, DnisRuntime.zkDiscoverable)
        val post = calls.first { it.method == "POST" }
        assertEquals("http://127.0.0.1:17777/api/discoverability", post.url)
        assertEquals("{\"approved\":true}", post.body)
        DnisActionGuard.applyIfAuthorized("elysium://dnis?token=" + token + "&action=discoverability&approved=0", DnisActionGuard.Source(userInitiated = true))
        assertEquals(false, DnisRuntime.zkDiscoverable)
        val page = DnisPages.renderOnboarding(true)
        assertTrue(page.contains("Approve Network Discoverability over Zero-Knowledge: Yes / No"))
        assertTrue(page.contains("href='https://github.com/mickpister/elysiumx2-dnis-container/wiki/Zero-Knowledge-Discoverability-and-Gossip'"))
        assertTrue(page.contains("elysium://irc"))
    }

    @Test
    fun ircWizardPageAndTermuxScriptDescribeIsolatedBusyBoxContainer() {
        DnisGateway.transport = { _, url, _ ->
            calls += Call("GET", url, null)
            DnisGateway.GatewayResponse(200, mapOf("content-type" to "application/json"), "{\"service\":\"irc\",\"port\":17780}".toByteArray())
        }
        val status = DnisGateway.ircContainerStatus()
        assertTrue(status.running)
        assertTrue(calls.any { it.url == "http://127.0.0.1:17780/api/dnis-service" })
        val html = DnisPages.renderIrcWizard(true, status)
        assertTrue(html.contains("Sole root-certificate host admin only"))
        assertTrue(html.contains("10 MB per file"))
        assertTrue(html.contains(".elysiumx2-dnis-irc-container"))
        val script = IrcWizard.buildTermuxScript("My Hub", null)
        assertTrue(script.contains("busybox-root"))
        assertTrue(script.contains("/api/register-service"))
        assertTrue(script.contains("LABEL=\"my-hub\""))
        assertFalse(script.contains("@@"))
        val f = File.createTempFile("irc-wizard", ".sh")
        try {
            f.writeText(script)
            val p = ProcessBuilder("sh", "-n", f.absolutePath).redirectErrorStream(true).start()
            val out = p.inputStream.bufferedReader().readText()
            assertEquals(out, 0, p.waitFor())
        } finally {
            f.delete()
        }
    }

    @Test
    fun externalAllowPromptStripsConfirmedAndStaysPerTab() {
        val token = DnisActionGuard.token()
        val url = "elysium://dnis?action=reset&confirmed=1&x=2"
        assertEquals("elysium://dnis?action=reset&x=2", DnisActionGuard.stripExternalConfirmation(url))
        DnisActionGuard.applyIfAuthorized(url, DnisActionGuard.Source(initiatorUrl = "https://evil.example/page"))
        val prompt = DnisRuntime.pendingExternalPrompt
        assertNotNull(prompt)
        assertFalse(prompt!!.url.contains("confirmed"))
        DnisRuntime.activeTabId = "tab-2"
        assertNull(DnisRuntime.pendingExternalPrompt)
        assertNotNull(DnisRuntime.pendingExternalPromptFor(DnisRuntime.MAIN_TAB))
        DnisRuntime.handleAction("elysium://dnis?token=" + token + "&action=approve-external")
        // tab-2 had no prompt; the main tab prompt is still pending.
        assertNotNull(DnisRuntime.pendingExternalPromptFor(DnisRuntime.MAIN_TAB))
        DnisRuntime.activeTabId = DnisRuntime.MAIN_TAB
        DnisRuntime.handleAction("elysium://dnis?token=" + token + "&action=deny-external")
        assertNull(DnisRuntime.pendingExternalPrompt)
    }
}
