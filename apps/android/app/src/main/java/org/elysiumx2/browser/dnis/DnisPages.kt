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

    fun renderOnboarding(darkMode: Boolean, actionToken: String = DnisActionGuard.token(), developerMode: Boolean = false): String {
        val rt = DnisRuntime
        val status = rt.daemonStatus()
        val o = rt.onboarding
        val sb = StringBuilder()
        sb.append(vpnWarningCard(rt.vpnActive, rt.proxyActive))
        sb.append(discoverabilityToggle(actionToken, rt.zkDiscoverable))
        sb.append("<p><a class='btn off' href='elysium://irc'>Open isolated BusyBox IRC container wizard (elysium://irc)</a></p>")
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

        val liveOk = rt.dnisHealth?.ok == true
        sb.append("<div class='card'><h2>Step 1 · DNIS Daemon (In-App + Termux Fallback) " + stepBadge(1) + "</h2>")
        sb.append("<p>" + escape(status.message) + "</p>")
        sb.append("<p>Live /health (127.0.0.1:17777): <strong class='" + (if (liveOk) "done" else "err") + "'>" + (if (liveOk) "CONFIRMED RUNNING (HTTP 200)" else "NOT REACHABLE") + "</strong> · Clearnet IP fallback: <strong>disabled</strong></p>")
        rt.daemonStatusNote?.let { sb.append("<p class='muted'>" + escape(it) + "</p>") }
        sb.append("<p><a class='btn' href='" + act(actionToken, "action=run-daemon") + "'>Run Daemon</a>")
        sb.append("<a class='btn off' href='" + act(actionToken, "action=confirm-daemon") + "'>Confirm Daemon</a>")
        sb.append("<a class='btn off' href='" + act(actionToken, "action=refresh-status") + "'>Refresh status</a>")
        sb.append("<a class='btn off' href='" + act(actionToken, "action=request-battery") + "'>" + (if (rt.batteryUnrestricted) "✓ Unrestricted battery" else "Allow unrestricted battery") + "</a></p>")
        sb.append("<p><a class='btn off' href='" + act(actionToken, "action=run-daemon-termux") + "'>Run in Termux (fallback)</a>")
        sb.append("<a class='btn off' href='" + act(actionToken, "action=export&amp;what=script") + "'>Export install.sh</a>")
        sb.append("<a class='btn off' href='" + act(actionToken, "action=copy-script") + "'>Copy script</a></p>")
        sb.append("<p class='muted'>Primary mode runs the DNIS &amp; IRC daemon automatically inside ElysiumX² (Foreground Service + auto-start on boot). Termux fallback (" + (if (rt.termuxInstalled) "Termux detected" else "install Termux &amp; Termux:Boot from F-Droid") + "): enable <code>allow-external-apps=true</code> in <code>~/.termux/termux.properties</code> once, or paste/export <code>install.sh</code> and run: <code>nano install.sh</code>, paste, save, then <code>bash install.sh</code>.</p>")
        sb.append("</div>")

        sb.append("<div class='card'><h2>Step 2 · Network-Wide Token (Browser Handshake Certificate) " + stepBadge(2) + "</h2>")
        if (o != null) {
            val b = o.step2NetworkToken.certificate
            sb.append("<p>BHC ID: <code>" + escape(b.bhcId) + "</code></p><p class='muted'>Bound to PCHMessageStart (PCH_GLOBAL)</p><pre>" + b.pchGlobalHex + "</pre>")
            sb.append("<p class='muted'>Private keys stay inside this browser and never enter the container.</p>")
        } else {
            sb.append("<p class='muted'>The network-wide token is minted inside the browser when you register a name in Step 3.</p>")
            sb.append("<a class='btn" + (if (liveOk || rt.daemonEnabled) "" else " off") + "' href='elysium://dnis?token=" + escape(actionToken) + "&amp;action=token'>Verify registration &amp; ZK liveness token</a>")
            rt.lastTokenChecks?.registration?.let { reg -> sb.append("<p class='done'>Router registration verified: <code>" + escape(reg.optString("canonicalAddress", "")) + "</code> · token <code>" + escape(reg.optString("registrationTokenFingerprint", "")) + "</code></p>") }
        }
        sb.append("</div>")

        // CONTRACT-v2 §1: Unified container role, mode, visibility & already-assigned auto-detection
        val assignedNotice = InAppDnisDaemon.alreadyAssignedNotice()
        sb.append("<div class='card' id='container-role-setup'><h2>Format Container Role &amp; Visibility</h2>")
        if (assignedNotice != null) {
            sb.append("<p class='done' id='already-assigned-notice'>" + escape(assignedNotice) + "</p>")
        }
        rt.roleActionNote?.let { sb.append("<p class='muted'>" + escape(it) + "</p>") }
        sb.append("<p><strong>Format container as:</strong></p><p>")
        sb.append("<a class='btn" + (if (rt.selectedContainerRole == "irc-forum") "" else " off") + "' href='" + act(actionToken, "action=set-container-role&amp;role=irc-forum") + "'>1) IRC chat forum</a>")
        sb.append("<a class='btn" + (if (rt.selectedContainerRole == "linux-kernel") "" else " off") + "' href='" + act(actionToken, "action=set-container-role&amp;role=linux-kernel") + "'>2) Linux kernel</a></p>")
        if (rt.selectedContainerRole == "linux-kernel") {
            sb.append("<p><strong>Linux kernel container mode:</strong></p><p>")
            sb.append("<a class='btn" + (if (rt.selectedContainerMode == "web-server") "" else " off") + "' href='" + act(actionToken, "action=set-container-mode&amp;mode=web-server") + "'>" + (if (rt.selectedContainerMode == "web-server") "☑ " else "☐ ") + "Web server (public site)</a>")
            sb.append("<a class='btn" + (if (rt.selectedContainerMode == "private-desktop") "" else " off") + "' href='" + act(actionToken, "action=set-container-mode&amp;mode=private-desktop") + "'>" + (if (rt.selectedContainerMode == "private-desktop") "☑ " else "☐ ") + "Private container (desktop environment, owner-only, VNC-style)</a></p>")
        }
        sb.append("<p><strong>Visibility:</strong> ")
        sb.append("<a class='btn" + (if (rt.selectedVisibility == "public") "" else " off") + "' href='" + act(actionToken, "action=set-visibility&amp;visibility=public") + "'>Public</a>")
        sb.append("<a class='btn" + (if (rt.selectedVisibility == "private") "" else " off") + "' href='" + act(actionToken, "action=set-visibility&amp;visibility=private") + "'>Private (owner-only)</a></p>")
        if (InAppDnisDaemon.isRunning()) {
            sb.append("<p><a class='btn' href='" + act(actionToken, "action=open-own-node") + "'>Open My Container (elysium://" + escape(InAppDnisDaemon.canonicalAddress) + ".elysium)</a>")
            sb.append("<a class='btn off' href='" + act(actionToken, "action=reformat-role") + "'>Reformat Container Role...</a></p>")
            if (rt.pendingReformatConfirm) {
                sb.append("<div class='card' id='reformat-confirm-card' style='border:2px solid #C62828'><h3 class='err'>Confirm Container Role Reformat</h3>")
                sb.append("<p>Reformatting will issue a new signed role record at sequence+1 for <strong>" + escape(rt.selectedContainerRole + "/" + rt.selectedContainerMode + " (" + rt.selectedVisibility + ")") + "</strong>. Export your keys first to keep a backup.</p>")
                sb.append("<p>" + exportButtons(actionToken) + "</p>")
                sb.append("<p><a class='btn' href='" + act(actionToken, "action=reformat-role&amp;confirm=1&amp;challenge=" + DnisRuntime.enc(rt.pendingReformatChallengeId ?: "")) + "'>Confirm Reformat &amp; Sign (Root Challenge)</a>")
                sb.append("<a class='btn off' href='" + act(actionToken, "action=cancel-reformat") + "'>Cancel</a></p></div>")
            }
        }
        sb.append("</div>")

        // PLAN-v2 §1b: Persistent Assigned Containers, auto-restart status & per-container Delete button
        val pRoot = rt.persistentRootDir
        if (pRoot != null) {
            val saved = ContainerPersistence.listContainers(pRoot)
            if (saved.isNotEmpty()) {
                sb.append("<div class='card' id='persistent-containers'><h2>Assigned Persistent Containers</h2>")
                for (c in saved) {
                    val st = ContainerPersistence.runtimeStatusByLabel[c.label.lowercase()]
                    val isRun = st?.running == true || (InAppDnisDaemon.isRunning() && DnisAddress.sameCanonical(InAppDnisDaemon.canonicalAddress, c.nodeAddress))
                    val statusStr = if (isRun) "<span class='done'>Running</span>" else "<span class='muted'>" + escape(st?.statusMessage ?: "Stopped") + "</span>"
                    sb.append("<p><strong>" + escape(c.role + "/" + c.mode) + "</strong> (" + escape(c.visibility) + ") · <code>elysium://" + escape(c.nodeAddress) + ".elysium</code> · " + statusStr + " ")
                    sb.append("<a class='btn off' href='" + act(actionToken, "action=delete-container-prompt&amp;label=" + DnisRuntime.enc(c.label)) + "'>Delete container</a></p>")
                    if (rt.pendingDeleteContainerLabel.equals(c.label, ignoreCase = true)) {
                        sb.append("<div class='card' id='delete-container-warning' style='border:2px solid #C62828'><h3 class='err'>Delete Container Warning</h3>")
                        sb.append("<p>This permanently deletes <strong>" + escape(c.role + "/" + c.mode) + "</strong> at <code>" + escape(c.nodeAddress) + "</code>, its keys and data. Export keys first?</p>")
                        sb.append("<p>" + exportButtons(actionToken) + "</p>")
                        sb.append("<p><a class='btn' style='background:#C62828' href='" + act(actionToken, "action=delete-container-confirm&amp;label=" + DnisRuntime.enc(c.label) + "&amp;confirm=1") + "'>Delete permanently</a>")
                        sb.append("<a class='btn off' href='" + act(actionToken, "action=cancel-delete-container") + "'>Cancel</a></p></div>")
                    }
                }
                sb.append("</div>")
            }
        }

        sb.append("<div class='card'><h2>Step 3 · Cryptographic DNIS Name Registration " + stepBadge(3) + "</h2>")
        sb.append("<p class='muted'>Your full address <code>&lt;label&gt;.&lt;14-char-Base58-ID&gt;</code> is bound to your keys, proof-of-work, and PCHMessageStart, so it is self-unique. There is no central or persistent registry to query.</p>")
        sb.append("<form action='elysium://dnis' method='get'><input type='hidden' name='token' value='" + escape(actionToken) + "'/><input type='hidden' name='action' value='register'/>")
        sb.append("<input name='label' placeholder='name label, e.g. johnsmith' maxlength='32' value='" + escape(o?.distributedId?.substringBefore(".") ?: "") + "'/>")
        sb.append("<select name='tier'>" + listOf(150, 250, 500).joinToString("") { "<option value='" + it + "'" + (if (it == rt.selectedTierMb) " selected" else "") + ">" + it + " MB</option>" } + "</select>")
        sb.append("<button class='btn' type='submit'>Register cryptographic name</button></form>")
        if (o != null) {
            sb.append("<p>Node address: <strong>elysium://" + escape(o.distributedId) + ".elysium</strong></p>")
            if (developerMode) sb.append("<p class='muted'>IC_container (512-bit)</p><pre>" + o.icFingerprintHex + "</pre>")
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
            sb.append("<p class='muted'>Ed25519 client private key (keep private)</p>" + exportButtons(actionToken) + (if (developerMode) "<pre>" + escape(c.clientPrivateKeyPem) + "</pre>" else "<p class='muted'>Enable Developer Mode to inspect raw private key PEM inline, or use Export Private Key above.</p>"))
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
        sb.append("<p><a class='btn off' href='" + act(actionToken, "action=refresh-status") + "'>Refresh live daemon status</a></p>")
        sb.append("</div>")
        sb.append(moduleChecklist(actionToken))
        sb.append(wizardCompleteScript(actionToken))
        sb.append("<p><a class='btn off' href='elysium://dnis?token=" + escape(actionToken) + "&amp;action=reset'>Reset DNIS onboarding</a> · <a href='https://github.com/mickpister/elysiumx2-dnis-container'>DNIS container repository</a></p>")
        return shell("DNIS & BusyBox Container", sb.toString(), darkMode)
    }

    /** Exact locked-contract VPN / proxy warning shown on both elysium://dnis and elysium://irc. */
    fun vpnWarningCard(vpnActive: Boolean, proxyActive: Boolean): String {
        val active = vpnActive || proxyActive
        val border = if (active) "2px solid #C62828" else "1px solid #C47B00"
        val title = when {
            vpnActive && proxyActive -> "⚠ VPN and Proxy Detected"
            vpnActive -> "⚠ Active VPN Detected"
            proxyActive -> "⚠ Active Proxy Detected"
            else -> "VPN / Proxy Notice"
        }
        return "<div class='card' id='vpn-proxy-warning' style='border:" + border + "'><h2 style='color:" + (if (active) "#C62828" else "#C47B00") + "'>" + title + "</h2>" +
            "<p>" + escape(DnisGateway.VPN_WARNING_TEXT) + "</p></div>"
    }

    /** "Approve Network Discoverability over Zero-Knowledge: Yes / No" toggle wired to GET/POST /api/discoverability. */
    fun discoverabilityToggle(actionToken: String, current: Boolean?): String {
        val rt = DnisRuntime
        val sb = StringBuilder()
        sb.append("<div class='card' id='zk-discoverability'><h2>" + escape(DnisGateway.DISCOVERABILITY_TOGGLE_LABEL) + "</h2>")
        sb.append("<p>Current state: <strong>" + (when (current) { true -> "Yes (discoverable)"; false -> "No (local / direct-invite only)"; null -> "unknown (local DNIS router not reachable)" }) + "</strong></p>")
        sb.append("<p><a class='btn" + (if (current == true) "" else " off") + "' href='" + act(actionToken, "action=discoverability&amp;approved=1") + "'>Yes</a>")
        sb.append("<a class='btn" + (if (current == false) "" else " off") + "' href='" + act(actionToken, "action=discoverability&amp;approved=0") + "'>No</a>")
        sb.append("<a class='btn off' href='" + act(actionToken, "action=discoverability-refresh") + "'>Refresh</a></p>")
        rt.discoverabilityNote?.let { sb.append("<p class='muted'>" + escape(it) + "</p>") }
        sb.append("<p class='muted'>Choosing Yes lets this node broadcast ZK-verified liveness and its node address through gossip; choosing No keeps it local / direct-invite only. ")
        sb.append("<a href='" + DnisGateway.DISCOVERABILITY_WIKI_URL + "'>Learn more: Zero-Knowledge Discoverability and Gossip</a></p></div>")
        return sb.toString()
    }

    private fun routerChecksHtml(checks: DnisGateway.RouterChecks): String {
        val sb = StringBuilder()
        sb.append("<div class='card'><h2>Local DNIS router checks (127.0.0.1:17777)</h2>")
        fun row(name: String, j: org.json.JSONObject?) {
            sb.append("<p><code>" + name + "</code>: " + (if (j == null) "<span class='muted'>unreachable</span>" else "<code>" + escape(j.toString().take(600)) + "</code>") + "</p>")
        }
        row("/api/verify-registration", checks.registration)
        row("/api/gossip-ping", checks.gossip)
        row("/api/ip-replacement-table", checks.replacementTable)
        sb.append("</div>")
        return sb.toString()
    }

    private fun dnisHeaderStrip(load: DnisGateway.LiveLoad): String {
        val sb = StringBuilder()
        sb.append("<div class='card' id='dnis-gateway-headers'><p><strong>" + escape(load.parsed.navigationUrl) + "</strong> · loaded live via <code>" + escape(load.gatewayUrl) + "</code></p>")
        val hs = load.response?.dnisHeaders ?: emptyMap()
        if (hs.isEmpty()) sb.append("<p class='muted'>No X-Elysium-DNIS-* headers returned.</p>")
        for ((k, v) in hs) sb.append("<p class='muted'><code>" + escape(k) + ": " + escape(v) + "</code></p>")
        if (load.response?.viewOnly == true) sb.append("<p class='muted'>View-only default network page (read-only: no writes, no forms, no admin).</p>")
        sb.append("</div>")
        return sb.toString()
    }

    private fun injectAfterBody(html: String, strip: String): String {
        val idx = html.indexOf("<body", ignoreCase = true)
        if (idx < 0) return strip + html
        val end = html.indexOf('>', idx)
        if (end < 0) return strip + html
        return html.substring(0, end + 1) + strip + html.substring(end + 1)
    }

    /**
     * Renders a live distributed-address load from the local DNIS router. When the gateway marks the
     * response view-only, the Apache-style read-only default page is rendered as served. A failure
     * fails closed for this Network ID only.
     */
    private fun verifyNodeDevRowsHtml(verifyNode: org.json.JSONObject): String {
        val steps = verifyNode.optJSONObject("steps") ?: return ""
        val order = listOf("normalization", "networkId", "identityBinding", "mlDsa", "zkLiveness", "role", "lease", "garlicPath", "padlock", "failClosedScope")
        val sb = StringBuilder()
        sb.append("<div class='card' id='dnis-verify-dev-rows'><h2>Developer Mode · 10-Step Per-Node Verification</h2>")
        for (k in order) {
            val s = steps.optJSONObject(k) ?: continue
            val passed = s.optBoolean("passed", false)
            val badge = if (passed) "<span class='done'>PASS</span>" else "<span class='err'>" + escape(s.optString("status", "fail").uppercase()) + "</span>"
            sb.append("<p><code>" + escape(k) + "</code>: " + badge + " · " + escape(s.optString("summary", "")) + "</p>")
        }
        sb.append("</div>")
        return sb.toString()
    }

    private fun endUserVerificationBanner(load: DnisGateway.LiveLoad, verifyNode: org.json.JSONObject?): String {
        val padState = when {
            verifyNode != null -> verifyNode.optString("padlock", "amber")
            load.state == DnisGateway.TargetState.FAIL_CLOSED -> "red"
            else -> "amber"
        }
        val statusText = when (padState) {
            "green" -> "Verified"
            "red" -> "Blocked for this node only"
            else -> "Not verified"
        }
        val role = verifyNode?.optString("containerRole", "")?.takeIf { it.isNotBlank() && it != "null" }
        val mode = verifyNode?.optString("containerMode", "")?.takeIf { it.isNotBlank() && it != "null" }
        val roleMode = if (role != null && mode != null) "$role / $mode" else (load.response?.header("x-elysium-dnis-container-mode") ?: "node")
        return "<div class='card' id='dnis-end-user-status' style='padding:10px 14px;margin:8px;font-family:system-ui,sans-serif'>" +
            "<strong>" + escape(load.parsed.displayAddress) + "</strong> · " +
            padlockHtml(padState) + " <strong>" + escape(statusText) + "</strong> · " +
            "<span class='muted'>" + escape(roleMode) + "</span></div>"
    }

    /**
     * Renders a live distributed-address load from the local DNIS router.
     * End-user view: address, Verified / Not verified / Blocked for this node only, padlock, role/mode.
     * Developer Mode: adds the X-Elysium-DNIS-* header strip, 10 /api/verify-node rows, and router checks.
     */
    fun renderLiveDistributedAddress(
        load: DnisGateway.LiveLoad,
        checks: DnisGateway.RouterChecks?,
        darkMode: Boolean,
        developerMode: Boolean = false,
        verifyNode: org.json.JSONObject? = null,
    ): String {
        val resp = load.response
        val banner = endUserVerificationBanner(load, verifyNode)
        val devBlocks = if (developerMode) {
            dnisHeaderStrip(load) + (verifyNode?.let { verifyNodeDevRowsHtml(it) } ?: "")
        } else ""

        if (load.state != DnisGateway.TargetState.FAIL_CLOSED && resp != null) {
            val ct = resp.header("content-type").orEmpty().lowercase()
            if (ct.contains("text/html") || ct.isBlank()) {
                return injectAfterBody(resp.text(), banner + devBlocks)
            }
            val sb = StringBuilder()
            sb.append(banner)
            if (developerMode) sb.append(devBlocks)
            sb.append("<div class='card'><pre>" + escape(resp.text()) + "</pre></div>")
            return shell("DNIS Node", sb.toString(), darkMode)
        }
        val sb = StringBuilder()
        sb.append(banner)
        sb.append("<div class='card' id='dnis-fail-closed' style='border:2px solid #C62828'><h2 class='err'>Blocked for this node only: " + escape(load.parsed.displayAddress) + "</h2>")
        sb.append("<p>" + escape(load.reason) + "</p>")
        if (developerMode) {
            resp?.let { sb.append("<p class='muted'>Gateway HTTP status: " + it.status + "</p><pre>" + escape(it.text().take(2000)) + "</pre>") }
            sb.append(devBlocks)
            checks?.let { sb.append(routerChecksHtml(it)) }
        }
        sb.append("<p class='muted'>Only this node address is affected; every other DNIS node, IRC container and normal website keeps working.</p></div>")
        sb.append("<p><a class='btn' href='elysium://dnis'>Open DNIS &amp; BusyBox setup</a></p>")
        return shell("DNIS Node · Blocked", sb.toString(), darkMode)
    }

    fun renderBlockedInvalidAddress(raw: String, reason: String, darkMode: Boolean): String {
        val sb = StringBuilder()
        sb.append("<div class='card' id='dnis-invalid-address' style='border:2px solid #C62828'><h2 class='err'>Blocked for this node only</h2>")
        sb.append("<p>Address: <code>" + escape(raw) + "</code></p>")
        sb.append("<p>" + escape(reason) + "</p>")
        sb.append("<p class='muted'>Explicit elysium://, dnis://, or elysium-irc:// addresses with an invalid 14-character Base58 nodeId fail closed for this target only and never fall back to clearnet DNS or search.</p></div>")
        return shell("Blocked Node Address", sb.toString(), darkMode)
    }
    private fun ircAct(actionToken: String, query: String): String =
        "elysium://irc?token=" + escape(actionToken) + "&amp;" + query

    /** elysium://irc — isolated volatile BusyBox / in-app IRC container wizard. */
    fun renderIrcWizard(darkMode: Boolean, irc: DnisGateway.IrcStatus, actionToken: String = DnisActionGuard.token()): String {
        val rt = DnisRuntime
        val label = rt.ircLabel
        val port = rt.ircPort
        val healthy = (irc.health?.ok == true) || irc.running
        val sb = StringBuilder()
        sb.append(vpnWarningCard(rt.vpnActive, rt.proxyActive))
        rt.lastError?.let { sb.append("<div class='card err'>" + escape(it) + "</div>") }
        rt.lastExportNote?.let { sb.append("<div class='card done'>" + escape(it) + "</div>") }
        sb.append("<div class='card' style='border:2px solid #C47B00'><h2 style='color:#C47B00'>⚠ " + escape(IrcWizard.PREPARATION_NOTICE) + "</h2></div>")
        sb.append("<div class='card'><h2>Isolated BusyBox IRC container</h2>")
        sb.append("<p>Container root: <code>~/" + IrcWizard.CONTAINER_DIRNAME + "/" + escape(label) + "/</code> with its own <code>busybox-root/</code> BusyBox environment, completely separate from the Linux/web DNIS container <code>~/.elysiumx2-dnis/&lt;label&gt;</code>.</p>")
        sb.append("<p>Node address: <code>" + escape(IrcWizard.hostAddress(label)) + "</code></p>")
        sb.append("<p><strong>" + escape(IrcWizard.SOLE_ADMIN_NOTICE) + "</strong></p>")
        sb.append("<p>" + escape(IrcWizard.VOLATILE_FILES_NOTICE) + "</p></div>")
        sb.append("<div class='card'><h2>IRC Daemon Control &amp; Status (127.0.0.1:" + port + ")</h2>")
        if (healthy) {
            sb.append("<p class='done'>✓ IRC container confirmed running (HTTP 200 on 127.0.0.1:" + port + ").</p>")
            irc.service?.let { sb.append("<pre>" + escape(it.toString().take(800)) + "</pre>") }
            irc.router?.let { sb.append("<p class='muted'>DNIS router registration: <code>" + escape(it.toString().take(400)) + "</code></p>") }
        } else {
            val errText = irc.health?.error ?: "No IRC container is responding on 127.0.0.1:" + port + " yet."
            sb.append("<p class='err'>" + escape(errText) + "</p>")
        }
        rt.ircStatusNote?.let { sb.append("<p class='muted'>" + escape(it) + "</p>") }
        sb.append("<p><a class='btn' href='" + ircAct(actionToken, "action=irc-run-daemon") + "'>Run Daemon</a>")
        sb.append("<a class='btn off' href='" + ircAct(actionToken, "action=irc-confirm-daemon") + "'>Confirm Daemon</a>")
        sb.append("<a class='btn off' href='" + ircAct(actionToken, "action=irc-refresh") + "'>Refresh status</a>")
        if (healthy) {
            sb.append("<a class='btn' href='" + ircAct(actionToken, "action=irc-open-chat") + "'>Open IRC Chat</a>")
        }
        sb.append("</p>")
        sb.append("<p><a class='btn off' href='" + ircAct(actionToken, "action=irc-run-termux") + "'>Run in Termux (fallback)</a>")
        sb.append("<a class='btn off' href='" + ircAct(actionToken, "action=irc-export-script") + "'>Export install.sh</a>")
        sb.append("<a class='btn off' href='" + ircAct(actionToken, "action=irc-copy-script") + "'>Copy script</a></p>")
        sb.append("<ol class='muted'><li>Primary mode runs the isolated IRC daemon automatically inside ElysiumX² (Foreground Service).</li><li>Termux fallback (" + (if (rt.termuxInstalled) "Termux detected" else "install Termux &amp; Termux:Boot from F-Droid") + "): enable <code>allow-external-apps=true</code> in <code>~/.termux/termux.properties</code> once for Run in Termux.</li><li>Or tap Export install.sh / Copy script, then in Termux run: <code>nano install.sh</code>, paste, save, then <code>bash install.sh</code>.</li></ol></div>")
        sb.append("<div class='card'><h2>Prepare IRC parameters</h2><form action='elysium://irc' method='get'>")
        sb.append("<input type='hidden' name='token' value='" + escape(actionToken) + "'/><input type='hidden' name='action' value='irc-prepare'/>")
        sb.append("<input name='label' value='" + escape(label) + "' placeholder='label'/><input name='port' value='" + port + "' inputmode='numeric'/>")
        sb.append("<button class='btn' type='submit'>Prepare</button></form></div>")
        sb.append("<div class='card'><h2>IRC install.sh (Android - Termux Fallback)</h2><pre>" + escape(IrcWizard.buildTermuxScript(label, port)) + "</pre>")
        sb.append("<p class='muted'>Security: after pasting, clear your clipboard and keyboard / OS clipboard history.</p></div>")
        sb.append("<p><a class='btn off' href='elysium://dnis'>Back to DNIS &amp; BusyBox onboarding</a></p>")
        return shell("DNIS IRC — Isolated BusyBox Container Wizard", sb.toString(), darkMode)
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
