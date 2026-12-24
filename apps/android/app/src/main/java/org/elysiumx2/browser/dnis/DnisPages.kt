package org.elysiumx2.browser.dnis

/** HTML for the guided DNIS onboarding page and fail-closed distributed-address pages. */
object DnisPages {
    fun escape(s: String): String = s
        .replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        .replace("\"", "&quot;").replace("'", "&#39;")

    private fun shell(title: String, body: String, darkMode: Boolean): String {
        val bg = if (darkMode) "#121316" else "#FFFFFF"
        val surface = if (darkMode) "#1E1F24" else "#F8F9FA"
        val border = if (darkMode) "#2D3039" else "#E2E5E9"
        val text = if (darkMode) "#F1F3F5" else "#202124"
        val muted = if (darkMode) "#9AA0A6" else "#5F6368"
        val accent = if (darkMode) "#8AB4F8" else "#1A73E8"
        return """<!doctype html>
<html><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/><meta name="referrer" content="no-referrer"/><meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'; form-action elysium:"/>
<title>@@TITLE@@ · ElysiumX² Browser</title>
<style>
*{box-sizing:border-box}
body{margin:0;background:@@BG@@;color:@@TEXT@@;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;line-height:1.5;font-size:14px}
a{color:@@ACCENT@@;text-decoration:none}
main{max-width:860px;margin:0 auto;padding:8px 14px 32px}
h1{font-size:18px;margin:12px 0}
.card{background:@@SURFACE@@;border:1px solid @@BORDER@@;border-radius:10px;padding:12px 14px;margin-bottom:10px}
.card h2{margin:0 0 6px;font-size:15px}
.muted{color:@@MUTED@@}
pre{font-family:monospace;font-size:12px;white-space:pre-wrap;word-break:break-all;background:@@BG@@;border:1px solid @@BORDER@@;border-radius:8px;padding:8px;margin:6px 0}
.btn{display:inline-block;padding:7px 14px;border-radius:999px;font-size:13px;font-weight:600;background:@@ACCENT@@;color:#121316;border:1px solid @@BORDER@@;margin:3px 4px 3px 0}
.btn.off{background:@@SURFACE@@;color:@@TEXT@@}
input,select{padding:8px 10px;border-radius:8px;border:1px solid @@BORDER@@;background:@@BG@@;color:@@TEXT@@;font-size:14px;margin:3px 4px 3px 0}
.dot{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:6px}
.err{color:#C62828}
.done{color:#1F8A3B;font-weight:600}
</style></head><body><main><h1>@@TITLE@@</h1>@@BODY@@</main></body></html>"""
            .replace("@@TITLE@@", escape(title)).replace("@@BG@@", bg).replace("@@TEXT@@", text)
            .replace("@@ACCENT@@", accent).replace("@@SURFACE@@", surface).replace("@@BORDER@@", border)
            .replace("@@MUTED@@", muted).replace("@@BODY@@", body)
    }

    private fun stepBadge(step: Int): String =
        if (DnisRuntime.completedStep >= step) {
            if (step >= 4) "<span class='done'>✓ parameters prepared — not yet built on device</span>" else "<span class='done'>✓ complete</span>"
        } else "<span class='muted'>pending</span>"

    private fun act(actionToken: String, query: String): String =
        "elysium://dnis?token=" + escape(actionToken) + "&amp;" + query

    /** Honest notice: the browser prepares parameters only. */
    private fun preparationBanner(): String =
        "<div class='card' style='border:2px solid #C47B00'><h2 style='color:#C47B00'>⚠ The browser prepares parameters only — it does not build the container</h2>" +
            "<p><strong>" + escape(DnisWizard.UPFRONT_BANNER) + "</strong></p>" +
            "<p class='muted'>" + escape(DnisWizard.PREPARATION_NOTICE) + "</p></div>"

    private fun exportButtons(actionToken: String): String =
        "<a class='btn' href='" + act(actionToken, "action=export&amp;what=private") + "'>Export Private Key</a>" +
            "<a class='btn off' href='" + act(actionToken, "action=export&amp;what=public") + "'>Export Public Key (.pub)</a>" +
            "<a class='btn off' href='" + act(actionToken, "action=export&amp;what=script") + "'>Export Complete Script (.sh)</a>"

    private fun placementGuide(label: String): String {
        val sb = StringBuilder()
        sb.append("<h2 style='font-size:14px;margin-top:10px'>Where each key and file goes in Termux</h2>")
        sb.append("<p class='muted'>The Wizard Complete Script places all of these automatically. If you exported the files yourself, put them here:</p>")
        sb.append("<table style='width:100%;border-collapse:collapse;font-size:12px'>")
        for (g in DnisWizard.keyPlacementGuide(label)) {
            sb.append("<tr><td style='vertical-align:top;padding:4px 6px 4px 0'><strong>" + escape(g.title) + "</strong><br><span class='muted'>" + escape(g.purpose) + "</span></td>")
            sb.append("<td style='vertical-align:top;padding:4px 0'><code>" + escape(g.path) + "</code><br><span class='muted'>" + escape(g.permissions) + "</span></td></tr>")
        }
        sb.append("</table>")
        sb.append("<p class='muted'>Also run <code>chmod 700 ~/.ssh ~/.ssh/config.d</code>. Private key → <code>~/.ssh/elysium_" + escape(DnisWizard.sanitizeLabel(label)) + "_ed25519</code>; public key → <code>~/.ssh/elysium_" + escape(DnisWizard.sanitizeLabel(label)) + "_ed25519.pub</code> and the container's <code>authorized_keys</code>.</p>")
        return sb.toString()
    }

    private fun moduleChecklist(actionToken: String): String {
        val rt = DnisRuntime
        val sb = StringBuilder()
        sb.append("<div class='card' id='modules'><h2>Module Checklist · All Modules Go</h2>")
        sb.append("<p class='muted'>Check off each module yourself. The Connect button unlocks only when every module is checkmarked. Checking modules does not build anything: the local container is built only when you run the Wizard Complete Script in Termux.</p>")
        DnisWizard.MODULES.forEachIndexed { i, m ->
            val checked = rt.moduleChecks[i]
            val n = i + 1
            if (checked) {
                sb.append("<p><a class='btn' style='background:#1F8A3B;color:#fff' href='" + act(actionToken, "action=module&amp;m=" + n + "&amp;checked=0") + "'>☑</a> " + escape(m) + "</p>")
            } else {
                sb.append("<p><a class='btn off' href='" + act(actionToken, "action=module&amp;m=" + n + "&amp;checked=1") + "'>☐</a> " + escape(m) + "</p>")
            }
        }
        val count = rt.moduleChecks.count { it }
        if (rt.allModulesChecked() && rt.onboarding != null) {
            sb.append("<p><a class='btn' style='background:#1F8A3B;color:#fff' href='" + act(actionToken, "action=connect") + "'>All Modules Go — Connect</a></p>")
        } else {
            sb.append("<p><span class='btn off' aria-disabled='true' style='opacity:.5'>Connect (locked — " + count + "/" + DnisWizard.MODULES.size + " modules checked)</span></p>")
        }
        rt.connectStatus?.let { sb.append("<p class='done'>" + escape(it) + "</p><p class='muted'>The Wizard Complete Script was copied to the clipboard and is shown below. Nothing is listening on 127.0.0.1:" + (rt.onboarding?.step5BusyBoxSshCredentials?.binding?.port ?: 2222) + " until the script has run in Termux.</p>") }
        sb.append("</div>")
        return sb.toString()
    }

    private fun wizardCompleteScript(actionToken: String): String {
        val rt = DnisRuntime
        val sb = StringBuilder()
        val scroll = rt.scrollToWizardScript
        rt.scrollToWizardScript = false
        sb.append("<div class='card' id='wizard-complete-script'" + (if (scroll || rt.connectStatus != null) " style='border:2px solid #1F8A3B'" else "") + "><h2>Wizard Complete Script · Termux (Android)</h2>")
        sb.append("<div style='border:2px solid #C62828;border-radius:8px;padding:8px;margin:6px 0'><strong class='err'>" + escape(DnisWizard.CLIPBOARD_WARNING) + "</strong></div>")
        val o = rt.onboarding
        if (o == null) {
            sb.append("<p class='muted'>Available after Step 3. Once your DNIS identity, SSH keys and container parameters are prepared, the single all-inclusive Termux script appears here for copy-paste.</p></div>")
            return sb.toString()
        }
        val params = DnisWizard.paramsFor(o, rt.selectedFlavor, rt.selectedTierMb)
        val script = DnisWizard.buildScript(params)
        sb.append("<p>This one script installs Termux dependencies (<code>openssh git nodejs-lts proot busybox curl tar</code>), places your SSH keys and config, clones and builds <code>elysiumx2-dnis-container</code>, writes your prepared container parameters, starts the localhost <code>127.0.0.1:" + params.port + "</code> SSH listener, and connects. Copy it and paste it into Termux, or export it as <code>" + escape(DnisWizard.scriptFilename(params.label)) + "</code>.</p>")
        sb.append("<p><a class='btn' href='" + act(actionToken, "action=copy-script") + "'>Copy Complete Script</a>")
        sb.append("<a class='btn off' href='" + act(actionToken, "action=export&amp;what=script") + "'>Export .sh</a></p>")
        rt.lastExportNote?.let { sb.append("<p class='done'>" + escape(it) + "</p>") }
        sb.append("<pre id='wizard-script-text'>" + escape(script) + "</pre>")
        sb.append("<p class='muted'>Prefer files? Save <code>" + escape(DnisWizard.scriptFilename(params.label)) + "</code> with Export .sh (for example into Termux's shared storage), then in Termux run <code>termux-setup-storage</code> once and <code>sh ~/storage/downloads/" + escape(DnisWizard.scriptFilename(params.label)) + "</code>.</p>")
        sb.append("</div>")
        if (scroll) sb.append("<p><a id='wizard-scroll-target' href='#wizard-complete-script'>↓ Wizard Complete Script</a></p>")
        return sb.toString()
    }

    fun renderOnboarding(darkMode: Boolean, actionToken: String = DnisActionGuard.token()): String {
        val rt = DnisRuntime
        val status = rt.daemonStatus()
        val o = rt.onboarding
        val sb = StringBuilder()
        sb.append("<p class='muted'>Optional Distributed Address Network ID (DNIS) hosting with the internal High-Level ZK-TLS Green Padlock. Additive to normal web surfing, the PQC overlay, Certbot lock tiers, and the password vault. Works with zero persistent network nodes.</p>")
        rt.lastError?.let { sb.append("<div class='card err'>" + escape(it) + "</div>") }
        rt.lastActionRejected?.let { sb.append("<div class='card err'>DNIS action refused (" + escape(it) + "): state-changing DNIS actions are accepted only from this internal page with its session action token.</div>") }
        rt.pendingExternalPrompt?.let { prompt ->
            sb.append("<div class='card' id='dnis-external-prompt' style='border:2px solid #C47B00'><h2 style='color:#C47B00'>External website requested a DNIS action</h2>")
            sb.append("<p>Website <code>" + escape(prompt.origin) + "</code> asked to run DNIS action <strong>" + escape(prompt.action) + "</strong>. Key export is never allowed from websites.</p>")
            sb.append("<p><a class='btn' href='" + act(actionToken, "action=approve-external") + "'>Allow</a>")
            sb.append("<a class='btn off' href='" + act(actionToken, "action=deny-external") + "'>Cancel</a></p></div>")
        }
        rt.pendingConfirmation?.let { conf ->
            val currentId = o?.distributedId ?: "current identity"
            val verb = if (conf.action == "reset") "reset and clear" else "replace"
            val confirmQuery = if (conf.action == "reset") {
                "action=reset&amp;confirmed=1"
            } else {
                val encLabel = java.net.URLEncoder.encode(conf.label ?: "", "UTF-8")
                "action=register&amp;label=" + escape(encLabel) + "&amp;tier=" + (conf.tierMb ?: rt.selectedTierMb) + "&amp;flavor=" + escape(conf.flavor ?: rt.selectedFlavor) + "&amp;confirmed=1"
            }
            sb.append("<div class='card' id='dnis-replace-confirm' style='border:2px solid #C62828'><h2 class='err'>Confirm replacing existing DNIS identity</h2>")
            sb.append("<p>You already have an active DNIS identity (<code>" + escape(currentId) + "</code>). Continuing will " + verb + " your existing keys and credentials. Export your keys first if you want to keep a backup.</p>")
            sb.append("<p>" + exportButtons(actionToken) + "</p>")
            sb.append("<p><a class='btn' href='" + act(actionToken, confirmQuery) + "'>Confirm " + (if (conf.action == "reset") "Reset Identity" else "Replace Identity") + "</a>")
            sb.append("<a class='btn off' href='" + act(actionToken, "action=cancel-confirm") + "'>Cancel</a></p></div>")
        }
        sb.append(preparationBanner())

        val g = DnisGenesis.canonical
        sb.append("<div class='card'><h2>Genesis Anchor · Dec 23, 2026</h2>")
        sb.append("<p>" + escape(DnisGenesis.GENESIS_STATEMENT) + "</p>")
        sb.append("<p class='muted'>Genesis Anchor</p><pre>" + g.genesisAnchorHex + "</pre>")
        sb.append("<p class='muted'>Merkle Genesis Root (Leaf 0)</p><pre>" + g.merkleGenesisRootHex + "</pre>")
        sb.append("<p>" + (if (DnisGenesis.verifyCanonicalConstants()) "<span class='done'>✓ Verified offline</span>" else "<span class='err'>Genesis mismatch</span>") + "</p></div>")

        sb.append("<div class='card'><h2>Step 1 · Optional DNIS Daemon " + stepBadge(1) + "</h2>")
        sb.append("<p>" + escape(status.message) + "</p>")
        sb.append("<p>Daemon: <strong>" + (if (rt.daemonEnabled) "ON" else "OFF (default)") + "</strong> · Live: <strong>" + (if (status.running) "confirmed running" else "not running") + "</strong> · Clearnet IP fallback: <strong>disabled</strong></p>")
        if (rt.daemonEnabled) sb.append("<a class='btn off' href='elysium://dnis?token=" + escape(actionToken) + "&amp;action=daemon&amp;enabled=0'>Turn DNIS daemon off</a>")
        else sb.append("<a class='btn' href='elysium://dnis?token=" + escape(actionToken) + "&amp;action=daemon&amp;enabled=1'>Turn DNIS daemon on</a>")
        sb.append("</div>")

        sb.append("<div class='card'><h2>Step 2 · Network-Wide Token (Browser Handshake Certificate) " + stepBadge(2) + "</h2>")
        if (o != null) {
            val b = o.step2NetworkToken.certificate
            sb.append("<p>BHC ID: <code>" + escape(b.bhcId) + "</code></p><p class='muted'>Bound to PCHMessageStart (PCH_GLOBAL)</p><pre>" + b.pchGlobalHex + "</pre>")
            sb.append("<p class='muted'>Private keys stay inside this browser and never enter the container.</p>")
        } else {
            sb.append("<p class='muted'>The network-wide token is minted inside the browser when you register a name in Step 3.</p>")
            sb.append("<a class='btn" + (if (rt.daemonEnabled) "" else " off") + "' href='elysium://dnis?token=" + escape(actionToken) + "&amp;action=token'>Prepare network-wide token</a>")
        }
        sb.append("</div>")

        sb.append("<div class='card'><h2>Step 3 · Cryptographic DNIS Name Registration " + stepBadge(3) + "</h2>")
        sb.append("<p class='muted'>Your full address <code>&lt;label&gt;.&lt;14-char-Base58-ID&gt;</code> is bound to your keys, proof-of-work, and PCHMessageStart, so it is self-unique. There is no central or persistent registry to query.</p>")
        sb.append("<form action='elysium://dnis' method='get'><input type='hidden' name='token' value='" + escape(actionToken) + "'/><input type='hidden' name='action' value='register'/>")
        sb.append("<input name='label' placeholder='name label, e.g. johnsmith' maxlength='32' value='" + escape(o?.distributedId?.substringBefore(".") ?: "") + "'/>")
        sb.append("<select name='tier'>" + listOf(150, 250, 500).joinToString("") { "<option value='" + it + "'" + (if (it == rt.selectedTierMb) " selected" else "") + ">" + it + " MB</option>" } + "</select>")
        sb.append("<button class='btn' type='submit'>Register cryptographic name</button></form>")
        if (o != null) {
            sb.append("<p>Distributed Address Network ID: <strong>" + escape(o.distributedId) + "</strong></p>")
            sb.append("<p class='muted'>IC_container (512-bit)</p><pre>" + o.icFingerprintHex + "</pre>")
            sb.append("<p>Central registry queried: <strong>no</strong> · Persistent nodes required: <strong>no</strong></p>")
            val pad = DnisZkTls.verifyHighLevelZkTlsCert(o.certificate, o.distributedId, o.rollup)
            sb.append("<p>Internal High-Level ZK-TLS padlock: " + padlockHtml(pad.lockState) + " <span class='muted'>" + escape(pad.reason) + "</span></p>")
        }
        sb.append("</div>")

        sb.append("<div class='card'><h2>Step 4 · Container Repository Parameters (elysiumx2-dnis-container) " + stepBadge(4) + "</h2>")
        if (o != null) {
            val d = o.step4ImportDescriptor
            sb.append("<p>Repository: <a href='" + d.repositoryUrl + "'>" + d.repository + "</a> · branch <code>" + d.branch + "</code></p>")
            sb.append("<p class='muted'>Signed import descriptor digest</p><pre>" + d.descriptorDigestHex + "</pre>")
            sb.append("<p>Signature valid: <strong>" + (if (DnisOnboarding.verifyImportDescriptor(d, o.step2NetworkToken.certificate)) "yes" else "no") + "</strong></p>")
            sb.append("<p class='muted'>Parameters prepared — not yet built on device. The repository is cloned and built only when the Wizard Complete Script runs in Termux.</p><a class='btn' href='elysium://dnis?token=" + escape(actionToken) + "&amp;action=import'>Confirm signed container import parameters</a>")
        } else sb.append("<p class='muted'>Available after Step 3.</p>")
        sb.append("</div>")

        sb.append("<div class='card'><h2>Step 5 · BusyBox localhost SSH Credential Pack (parameters) " + stepBadge(5) + "</h2>")
        if (o != null) {
            val c = o.step5BusyBoxSshCredentials
            val card = c.nameCard
            sb.append("<p>Container Name Card: <strong>" + escape(card.containerHandle) + "</strong> · " + escape(card.distributedId) + " · IC " + escape(card.icShortFingerprint) + " · " + card.tierMb + " MB</p>")
            sb.append("<p>Endpoint: <code>" + escape(card.localhostEndpoint) + "</code> (localhost only, key-only, password auth disabled)</p>")
            sb.append("<p class='muted'>Pinned BusyBox host key fingerprint</p><pre>" + escape(c.pinnedHostKeyFingerprint) + "</pre>")
            sb.append("<p class='muted'>Ed25519 client public key</p><pre>" + escape(c.clientPublicKeyPem) + "</pre>")
            sb.append("<p class='muted'>Ed25519 client private key (keep private)</p>" + exportButtons(actionToken) + "<pre>" + escape(c.clientPrivateKeyPem) + "</pre>")
            sb.append("<p class='muted'>SSH keys &amp; config prepared — run the Wizard Complete Script below to install, build, and start <code>127.0.0.1:" + c.binding.port + "</code>. Nothing is listening on that port yet.</p>")
            sb.append("<p class='muted'>SSH config (" + escape(c.binding.configFilePath) + ")</p><pre>" + escape(c.sshConfigSnippet) + "</pre>")
            sb.append("<p class='muted'>Connect</p><pre>" + escape(card.sshCommand) + "</pre>")
            sb.append("<p class='muted'>Termux ProxyCommand</p><pre>" + escape(card.termuxCommand) + "</pre>")
            sb.append(placementGuide(o.distributedId.substringBefore(".")))
            sb.append("<a class='btn' href='elysium://dnis?token=" + escape(actionToken) + "&amp;action=ssh'>Confirm SSH credential pack parameters saved</a>")
        } else sb.append("<p class='muted'>Available after Step 3.</p>")
        sb.append("</div>")

        sb.append("<div class='card'><h2>Step 6 · Install Your Linux Flavor inside BusyBox SSH " + stepBadge(6) + "</h2>")
        sb.append("<p>" + DnisOnboarding.FLAVOR_ALIASES.joinToString("") { f -> "<a class='btn" + (if (f == rt.selectedFlavor) "" else " off") + "' href='elysium://dnis?token=" + escape(actionToken) + "&amp;action=flavor&amp;flavor=" + f + "'>" + f + "</a>" } + "</p>")
        val cmd = DnisOnboarding.buildElysiumInstallCommand(rt.selectedFlavor)
        sb.append("<p class='muted'>Copy and paste inside the BusyBox SSH shell:</p><pre>" + escape(cmd.command) + "</pre></div>")

        sb.append("<div class='card'><h2>Zero-IP-Leak Intermittent Reconnect</h2>")
        sb.append("<p>Reconnect state: <strong>" + rt.reconnect.getState().name + "</strong> · epoch " + rt.reconnect.getCurrentEpoch() + "</p>")
        rt.lastReconnect?.let { r ->
            sb.append("<p class='muted'>" + escape(r.stateHistory.joinToString(" → ") { it.name }) + "</p>")
            sb.append("<p>" + escape(r.reason) + "</p>")
            sb.append("<p class='muted'>Sockets opened before local validation: " + r.socketsOpenedBeforeValidation + " · clearnet probes: " + r.clearnetProbesAttempted + " · clearnet fallback: " + r.clearnetFallbackUsed + (if (r.backoffMs > 0) " · next backoff " + r.backoffMs + " ms" else "") + "</p>")
            r.localhostSsh?.let { sb.append("<p class='muted'>Rebound BusyBox SSH: " + it.bindHost + ":" + it.port + " · synthetic bridge " + escape(r.syntheticIpv4 ?: "") + "</p>") }
        }
        if (o != null) {
            sb.append("<a class='btn off' href='elysium://dnis?token=" + escape(actionToken) + "&amp;action=idle'>Simulate idle / offline</a>")
            sb.append("<a class='btn' href='elysium://dnis?token=" + escape(actionToken) + "&amp;action=reconnect&amp;peers=0'>Resume (solo)</a>")
            sb.append("<a class='btn' href='elysium://dnis?token=" + escape(actionToken) + "&amp;action=reconnect&amp;peers=3'>Resume (peers online)</a>")
        }
        sb.append("</div>")
        sb.append(moduleChecklist(actionToken))
        sb.append(wizardCompleteScript(actionToken))
        sb.append("<p><a class='btn off' href='elysium://dnis?token=" + escape(actionToken) + "&amp;action=reset'>Reset DNIS onboarding</a> · <a href='https://github.com/mickpister/elysiumx2-dnis-container'>DNIS container repository</a></p>")
        return shell("DNIS & BusyBox Container", sb.toString(), darkMode)
    }

    fun padlockHtml(state: String): String {
        val color = when (state) { "green" -> "#1F8A3B"; "amber" -> "#C47B00"; else -> "#C62828" }
        return "<span class='dot' style='background:" + color + "'></span><strong style='color:" + color + "'>" + state.uppercase() + " padlock</strong>"
    }

    /** Fail-closed page for a distributed address (never falls back to clearnet DNS/IP). */
    fun renderDistributedAddress(parsed: ParsedDistributedAddress, pad: PadlockVerificationResult, darkMode: Boolean): String {
        val sb = StringBuilder()
        sb.append("<div class='card'><h2>" + escape(parsed.navigationUrl) + "</h2>")
        sb.append("<p>" + padlockHtml(pad.lockState) + "</p>")
        sb.append("<p>" + escape(pad.reason) + "</p>")
        sb.append("<p class='muted'>Scheme: " + escape(parsed.scheme) + " · Label: " + escape(parsed.label) + " · Base58 ID: " + escape(parsed.nodeIdB58) + "</p>")
        if (pad.icFingerprint.isNotEmpty()) sb.append("<p class='muted'>IC_container</p><pre>" + escape(pad.icFingerprint) + "</pre>")
        sb.append("<p class='muted'>Pure distributed network ID: no ICANN TLD, no external certificate authority, no clearnet DNS or IP lookup.</p></div>")
        sb.append("<p><a class='btn' href='elysium://dnis'>Open DNIS &amp; BusyBox onboarding</a></p>")
        return shell("DNIS Distributed Address", sb.toString(), darkMode)
    }
}
