package org.elysiumx2.browser

import org.elysiumx2.browser.dnis.DnisActionGuard
import org.elysiumx2.browser.dnis.DnisGateway
import org.elysiumx2.browser.dnis.DnisPages
import org.elysiumx2.browser.dnis.DnisRuntime
import org.elysiumx2.browser.dnis.DnisWizard
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class DnisWizardOverhaulTest {
    private val internalPage = DnisActionGuard.Source(isMainFrame = true, initiatorUrl = "elysium://dnis")

    @org.junit.After
    fun tearDown() { DnisGateway.transport = null }

    @Before
    fun setUp() {
        DnisGateway.transport = { _, _, _ -> null }
        DnisRuntime.reset()
        DnisRuntime.lastActionRejected = null
        DnisActionGuard.rotate()
    }

    private fun act(extra: String, token: String? = DnisActionGuard.token()) =
        "elysium://dnis?" + (token?.let { "token=$it&" } ?: "") + extra

    private fun prepare() {
        DnisActionGuard.applyIfAuthorized(act("action=daemon&enabled=1"), internalPage)
        DnisActionGuard.applyIfAuthorized(act("action=register&label=mickpister&tier=250"), internalPage)
        assertNotNull(DnisRuntime.onboarding)
    }

    @Test
    fun honestCopyStatesBrowserPreparesParametersOnly() {
        prepare()
        val html = DnisPages.renderOnboarding(true)
        assertTrue(html.contains("The browser prepares parameters only"))
        assertTrue(html.contains("Nothing is installed, built or listening on 127.0.0.1:2222"))
        assertTrue(html.contains("paste and run the Wizard Complete Script"))
        assertTrue(html.contains("in Termux"))
        assertTrue(html.contains("Parameters prepared — not yet built on device"))
        assertTrue(html.contains("SSH keys &amp; config prepared — run the Wizard Complete Script below to install, build, and start"))
        assertFalse(html.lowercase().contains("onion"))
    }

    @Test
    fun exportButtonsPlacementGuideChecklistAndScriptRender() {
        val before = DnisPages.renderOnboarding(false)
        assertTrue(before.contains("Wizard Complete Script"))
        assertTrue(before.contains("Module Checklist"))
        assertTrue(before.contains("Connect (locked"))
        prepare()
        val html = DnisPages.renderOnboarding(false)
        val token = DnisActionGuard.token()
        assertTrue(html.contains("Export Private Key"))
        assertTrue(html.contains("token=$token&amp;action=export&amp;what=private"))
        assertTrue(html.contains("Export Public Key (.pub)"))
        assertTrue(html.contains("Export Complete Script (.sh)"))
        assertTrue(html.contains("Where each key and file goes in Termux"))
        assertTrue(html.contains("~/.ssh/elysium_mickpister_ed25519"))
        assertTrue(html.contains("~/.ssh/elysium_mickpister_ed25519.pub"))
        assertTrue(html.contains("~/.elysiumx2-dnis/mickpister/authorized_keys"))
        assertTrue(html.contains("~/.ssh/config.d/elysium-mickpister.conf"))
        assertTrue(html.contains("Include config.d/*.conf"))
        assertTrue(html.contains("chmod 700 ~/.ssh ~/.ssh/config.d"))
        for (m in DnisWizard.MODULES) assertTrue(html.contains(DnisPages.escape(m)))
        assertTrue(html.contains("id='wizard-complete-script'"))
        assertTrue(html.contains("Copy Complete Script"))
        assertTrue(html.contains("Export .sh"))
        assertTrue(html.contains("Security Warning: This script auto-installs your private and public SSH key pair."))
        assertTrue(html.contains("immediately clear your clipboard cache after pasting into Termux"))
        assertTrue(html.contains("pkg install -y openssh git nodejs-lts proot busybox curl tar"))
    }

    @Test
    fun completeScriptIsAllInclusiveTermuxBootstrap() {
        prepare()
        val p = DnisRuntime.wizardParams()!!
        val s = DnisWizard.buildScript(p)
        assertTrue(s.startsWith("#!/usr/bin/env sh"))
        assertTrue(s.contains("pkg update -y"))
        assertTrue(s.contains("pkg install -y openssh git nodejs-lts proot busybox curl tar"))
        assertTrue(s.contains("mkdir -p \"\$SSH_DIR/config.d\" \"\$DNIS_DIR\""))
        assertTrue(s.contains("chmod 700 \"\$SSH_DIR\" \"\$SSH_DIR/config.d\""))
        assertTrue(s.contains("KEY=\"\$SSH_DIR/elysium_\${LABEL}_ed25519\""))
        assertTrue(s.contains("chmod 600 \"\$KEY\""))
        assertTrue(s.contains("chmod 644 \"\$PUB\""))
        assertTrue(s.contains("authorized_keys"))
        assertTrue(s.contains("Include config.d/*.conf"))
        assertTrue(s.contains("git clone \"\$REPO_URL\" \"\$REPO_DIR\""))
        assertTrue(s.contains("https://github.com/mickpister/elysiumx2-dnis-container.git"))
        assertTrue(s.contains("npm install"))
        assertTrue(s.contains("npm run build"))
        assertTrue(s.contains("container-params.json"))
        assertTrue(s.contains("\"distributedId\": \"" + DnisRuntime.onboarding!!.distributedId + "\""))
        assertTrue(s.contains("./scripts/elysium-local-sshd.sh --port \"\$PORT\" --label \"\$LABEL\" --authorized-keys \"\$DNIS_DIR/authorized_keys\" --state-dir \"\$DNIS_DIR/sshd\""))
        assertTrue(s.contains("built-in localhost sshd fallback"))
        assertTrue(s.contains("ListenAddress 127.0.0.1"))
        assertTrue(s.contains("./scripts/elysium-install.sh alpine nginx none"))
        assertTrue(s.contains("ssh -F \"\$CONF\" \"elysium-\$LABEL\""))
        assertTrue(s.contains("command -v termux-clipboard-set >/dev/null 2>&1 && printf '' | termux-clipboard-set || true"))
        assertTrue(s.contains(DnisRuntime.onboarding!!.step5BusyBoxSshCredentials.clientPrivateKeyPem.trim()))
        assertTrue(s.contains("ssh-ed25519 "))
        assertFalse(s.lowercase().contains("onion"))
        assertEquals("elysium-termux-setup-mickpister.sh", DnisWizard.scriptFilename("mickpister"))
        assertEquals("elysium_mickpister_ed25519", DnisWizard.exportFile("private", DnisRuntime.onboarding, "alpine", 250)!!.filename)
        assertEquals("elysium_mickpister_ed25519.pub", DnisWizard.exportFile("public", DnisRuntime.onboarding, "alpine", 250)!!.filename)
        assertTrue(DnisWizard.exportFile("public", DnisRuntime.onboarding, "alpine", 250)!!.content.startsWith("ssh-ed25519 "))
    }

    @Test
    fun connectGateRequiresEveryUserCheckmark() {
        prepare()
        DnisActionGuard.applyIfAuthorized(act("action=connect"), internalPage)
        assertNull(DnisRuntime.connectStatus)
        assertNull(DnisRuntime.takePendingClipboardScript())
        assertNotNull(DnisRuntime.lastError)
        for (m in 1..4) DnisActionGuard.applyIfAuthorized(act("action=module&m=$m&checked=1"), internalPage)
        assertFalse(DnisRuntime.allModulesChecked())
        assertTrue(DnisPages.renderOnboarding(true).contains("Connect (locked — 4/5 modules checked)"))
        DnisActionGuard.applyIfAuthorized(act("action=connect"), internalPage)
        assertNull(DnisRuntime.connectStatus)
        DnisActionGuard.applyIfAuthorized(act("action=module&m=5&checked=1"), internalPage)
        assertTrue(DnisRuntime.allModulesChecked())
        assertTrue(DnisPages.renderOnboarding(true).contains("All Modules Go — Connect"))
        DnisActionGuard.applyIfAuthorized(act("action=connect"), internalPage)
        assertNotNull(DnisRuntime.connectStatus)
        assertTrue(DnisRuntime.connectStatus!!.startsWith("All modules go — paste into Termux to build, start 127.0.0.1:"))
        assertNotNull(DnisRuntime.takePendingClipboardScript())
    }

    @Test
    fun exportAndConnectActionsStayBehindT11TokenGuard() {
        prepare()
        for (m in 1..5) DnisActionGuard.applyIfAuthorized(act("action=module&m=$m&checked=1"), internalPage)
        val token = DnisActionGuard.token()
        // missing token
        assertEquals(false, DnisActionGuard.applyIfAuthorized(act("action=export&what=private", null), internalPage)!!.allowed)
        // external page
        assertEquals(false, DnisActionGuard.applyIfAuthorized(act("action=export&what=private", token), DnisActionGuard.Source(initiatorUrl = "https://evil.example/"))!!.allowed)
        assertEquals(false, DnisActionGuard.applyIfAuthorized(act("action=connect", token), DnisActionGuard.Source(referrer = "https://evil.example/"))!!.allowed)
        // embedded
        assertEquals(false, DnisActionGuard.applyIfAuthorized(act("action=module&m=1&checked=0", token), DnisActionGuard.Source(isMainFrame = false, initiatorUrl = "elysium://dnis"))!!.allowed)
        assertNull(DnisRuntime.takePendingExport())
        assertNull(DnisRuntime.connectStatus)
        assertTrue(DnisRuntime.allModulesChecked())
        // valid export
        assertEquals(true, DnisActionGuard.applyIfAuthorized(act("action=export&what=private", token), internalPage)!!.allowed)
        val f = DnisRuntime.takePendingExport()
        assertNotNull(f)
        assertTrue(f!!.content.contains("PRIVATE KEY"))
        // session-scoped token stays valid across Back / second view, while invalid token is rejected
        assertEquals(true, DnisActionGuard.applyIfAuthorized(act("action=export&what=private", token), internalPage)!!.allowed)
        assertNotNull(DnisRuntime.takePendingExport())
        assertEquals(false, DnisActionGuard.applyIfAuthorized(act("action=export&what=private", "wrong-token"), internalPage)!!.allowed)
        assertNull(DnisRuntime.takePendingExport())
        assertTrue(DnisActionGuard.isActionUrl("elysium://dnis?action=connect"))
    }
}
