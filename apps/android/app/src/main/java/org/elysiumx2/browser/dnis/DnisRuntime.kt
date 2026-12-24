package org.elysiumx2.browser.dnis

import java.net.URLDecoder
import java.net.URLEncoder

/**
 * In-browser DNIS runtime: optional daemon toggle (off by default), reconnect manager,
 * locally held High-Level ZK-TLS certificates, and the guided 6-step onboarding state.
 * Pure Kotlin/JVM so it is unit-testable without Android.
 */
object DnisRuntime {
    @Volatile var daemonEnabled: Boolean = false
        private set
    @Volatile private var daemonAlive: Boolean = false
    @Volatile var onboarding: GuidedOnboardingResult? = null
        private set
    @Volatile var completedStep: Int = 0
        private set
    @Volatile var selectedFlavor: String = "alpine"
        private set
    @Volatile var selectedTierMb: Int = 250
        private set
    @Volatile var lastError: String? = null
        private set
    /** T11: reason the last elysium://dnis action was refused by the one-time action guard (null if accepted). */
    @Volatile var lastActionRejected: String? = null
    @Volatile var lastReconnect: ReconnectAuditRecord? = null
        private set

    /** Wizard overhaul: user checkmarks for the "All Modules Go" Connect gate (5 modules). */
    val moduleChecks: BooleanArray = BooleanArray(DnisWizard.MODULES.size)
    /** Status shown after the user presses the gated Connect button. */
    @Volatile var connectStatus: String? = null
    /** Set when an authorized export action asks the native UI to open the Android save dialog. */
    @Volatile var pendingExport: DnisWizard.ExportFile? = null
    /** Set when an authorized Connect / Copy Complete Script action asks the native UI to copy the script. */
    @Volatile var pendingClipboardScript: String? = null
    /** Set when Connect asks the page to scroll to the Wizard Complete Script. */
    @Volatile var scrollToWizardScript: Boolean = false
    @Volatile var lastExportNote: String? = null

    data class PendingConfirmation(
        val action: String,
        val label: String? = null,
        val tierMb: Int? = null,
        val flavor: String? = null,
    )

    data class PendingExternalPrompt(
        val origin: String,
        val action: String,
        val url: String,
    )

    /** Shown when Register or Reset would replace an existing DNIS identity; offers key export first. */
    @Volatile var pendingConfirmation: PendingConfirmation? = null
    /** Shown when a visible top-level navigation from an external website asks for a non-export DNIS action. */
    @Volatile var pendingExternalPrompt: PendingExternalPrompt? = null

    @Synchronized
    fun requestExternalPrompt(origin: String, action: String, url: String) {
        if (DnisActionGuard.isExportAction(url)) return
        pendingExternalPrompt = PendingExternalPrompt(origin, action, url)
    }

    fun allModulesChecked(): Boolean = moduleChecks.all { it }

    fun wizardParams(): DnisWizard.Params? = onboarding?.let { DnisWizard.paramsFor(it, selectedFlavor, selectedTierMb) }

    /** Consumes the pending export request (native UI only). */
    @Synchronized
    fun takePendingExport(): DnisWizard.ExportFile? = pendingExport.also { pendingExport = null }

    @Synchronized
    fun takePendingClipboardScript(): String? = pendingClipboardScript.also { pendingClipboardScript = null }

    val reconnect = DnisReconnectManager()
    private val sshMux = LocalhostSshMultiplexer()
    private val certificates = HashMap<String, Pair<HighLevelZkTlsCertificate, EpochRollupEngine?>>()

    @Synchronized
    fun reset() {
        daemonEnabled = false
        daemonAlive = false
        onboarding = null
        completedStep = 0
        selectedFlavor = "alpine"
        selectedTierMb = 250
        lastError = null
        lastReconnect = null
        certificates.clear()
        reconnect.goOffline()
        moduleChecks.fill(false)
        connectStatus = null
        pendingExport = null
        pendingClipboardScript = null
        scrollToWizardScript = false
        lastExportNote = null
        pendingConfirmation = null
        pendingExternalPrompt = null
    }

    @Synchronized
    fun setDaemonEnabled(enabled: Boolean) {
        daemonEnabled = enabled
        daemonAlive = enabled
        if (!enabled) {
            reconnect.goOffline()
            lastReconnect = null
        } else {
            onboarding?.let { resume(it, onlinePeerCount = 0) }
        }
        if (completedStep < 1 && enabled) completedStep = 1
    }

    fun daemonStatus(): DaemonConfirmationStatus = DnisOnboarding.confirmDaemonRunning(daemonEnabled, daemonAlive)

    @Synchronized
    fun storeCertificate(cert: HighLevelZkTlsCertificate, rollup: EpochRollupEngine?) {
        certificates[cert.distributedId] = cert to rollup
    }

    @Synchronized
    fun certificateFor(distributedId: String): Pair<HighLevelZkTlsCertificate, EpochRollupEngine?>? = certificates[distributedId]

    private fun localState(o: GuidedOnboardingResult) = EncryptedLocalDaemonState(
        o.distributedId, o.distributedId.substringBefore("."), o.icFingerprintHex, o.step2NetworkToken.certificate,
        o.ceremonyBundle.ceremony, o.ceremonyBundle.containerKeyPair, o.genesisAnchorHex, o.merkleGenesisRootHex,
        o.rollupHeader.epochNumber,
    )

    @Synchronized
    fun resume(o: GuidedOnboardingResult, onlinePeerCount: Int): ReconnectAuditRecord {
        val rec = reconnect.resumeFromLocalState(localState(o), onlinePeerCount)
        lastReconnect = rec
        return rec
    }

    @Synchronized
    fun goIdle() {
        reconnect.goOffline()
    }

    /** Padlock state for a distributed address as shown in the address bar / security inspector. */
    fun padlockFor(parsed: ParsedDistributedAddress, nowMs: Long = System.currentTimeMillis()): PadlockVerificationResult {
        val held = certificateFor(parsed.canonical)
        if (held != null) return DnisZkTls.verifyHighLevelZkTlsCert(held.first, parsed.canonical, held.second, nowMs = nowMs)
        val reason = if (!daemonEnabled) {
            "DNIS offline: optional DNIS daemon is off; distributed address unreachable (fail-closed, zero clearnet IP fallback)"
        } else {
            "No High-Level ZK-TLS certificate for this distributed address is held locally yet"
        }
        return PadlockVerificationResult(
            if (!daemonEnabled) "red" else "amber", reason, parsed.canonical, "", "",
            PadlockChecks(false, false, false, false, false, false, DnisGenesis.verifyCanonicalConstants()),
        )
    }

    private fun queryParams(url: String): Map<String, String> {
        val q = url.substringAfter("?", "")
        if (q.isEmpty()) return emptyMap()
        val out = LinkedHashMap<String, String>()
        for (pair in q.split("&")) {
            if (pair.isEmpty()) continue
            val k = URLDecoder.decode(pair.substringBefore("="), "UTF-8")
            val v = if (pair.contains("=")) URLDecoder.decode(pair.substringAfter("="), "UTF-8") else ""
            out[k] = v
        }
        return out
    }

    /** Applies an elysium://dnis?... action from the guided onboarding page. */
    @Synchronized
    fun handleAction(url: String) {
        val p = queryParams(url)
        val action = p["action"] ?: return
        lastError = null
        try {
            when (action) {
                "daemon" -> setDaemonEnabled(p["enabled"] == "1")
                "token" -> {
                    if (!daemonEnabled) { lastError = "Turn on the optional DNIS daemon first (Step 1)."; return }
                    pendingLabel = p["label"]?.trim()?.lowercase() ?: pendingLabel
                    completedStep = maxOf(completedStep, 1)
                    // Token is minted together with registration so the private key stays bound to this session.
                    completedStep = maxOf(completedStep, 2)
                }
                "register" -> {
                    if (!daemonEnabled) { lastError = "Turn on the optional DNIS daemon first (Step 1)."; return }
                    val label = (p["label"] ?: pendingLabel ?: "").trim().lowercase()
                    if (!DnisPch.isValidLabel(label)) { lastError = "Invalid name label. Use 1-32 chars: a-z, 0-9, hyphen."; return }
                    val requestedTier = p["tier"]?.toIntOrNull()?.takeIf { it in listOf(150, 250, 500) } ?: selectedTierMb
                    val requestedFlavor = p["flavor"]?.lowercase()?.takeIf { it in DnisOnboarding.FLAVOR_ALIASES } ?: selectedFlavor
                    if (onboarding != null && p["confirmed"] != "1") {
                        pendingConfirmation = PendingConfirmation("register", label, requestedTier, requestedFlavor)
                        return
                    }
                    pendingConfirmation = null
                    selectedTierMb = requestedTier
                    selectedFlavor = requestedFlavor
                    val result = DnisOnboarding.runGuidedBrowserOnboarding(
                        label, selectedTierMb, selectedFlavor, daemonEnabled = daemonEnabled, daemonAlive = daemonAlive, sshMux = sshMux,
                    )
                    onboarding = result
                    storeCertificate(result.certificate, result.rollup)
                    completedStep = maxOf(completedStep, 3)
                    resume(result, onlinePeerCount = 0)
                }
                "import" -> {
                    val o = onboarding ?: run { lastError = "Register a cryptographic DNIS name first (Step 3)."; return }
                    if (!DnisOnboarding.verifyImportDescriptor(o.step4ImportDescriptor, o.step2NetworkToken.certificate)) {
                        lastError = "Signed container import descriptor failed verification."
                        return
                    }
                    completedStep = maxOf(completedStep, 4)
                }
                "ssh" -> {
                    if (onboarding == null) { lastError = "Register a cryptographic DNIS name first (Step 3)."; return }
                    completedStep = maxOf(completedStep, 5)
                }
                "flavor" -> {
                    val f = p["flavor"]?.lowercase() ?: return
                    if (f !in DnisOnboarding.FLAVOR_ALIASES) { lastError = "Unknown flavor."; return }
                    selectedFlavor = f
                    onboarding?.let { completedStep = maxOf(completedStep, 6) }
                }
                "module" -> {
                    val idx = (p["m"]?.toIntOrNull() ?: 0) - 1
                    if (idx in moduleChecks.indices) {
                        moduleChecks[idx] = p["checked"] != "0"
                        connectStatus = null
                    }
                }
                "connect" -> {
                    val o = onboarding
                    when {
                        o == null -> lastError = "Register a cryptographic DNIS name first (Step 3) so the container parameters can be prepared."
                        !allModulesChecked() -> lastError = "Check off every module first. Connect unlocks only when all modules are checkmarked."
                        else -> {
                            pendingClipboardScript = DnisWizard.buildScript(DnisWizard.paramsFor(o, selectedFlavor, selectedTierMb))
                            scrollToWizardScript = true
                            connectStatus = "All modules go — paste into Termux to build, start 127.0.0.1:" + o.step5BusyBoxSshCredentials.binding.port + ", and connect"
                        }
                    }
                }
                "copy-script" -> {
                    val o = onboarding ?: run { lastError = "Register a cryptographic DNIS name first (Step 3)."; return }
                    pendingClipboardScript = DnisWizard.buildScript(DnisWizard.paramsFor(o, selectedFlavor, selectedTierMb))
                    lastExportNote = "Wizard Complete Script copied. Paste it into Termux, then clear your clipboard and keyboard / OS clipboard history."
                }
                "export" -> {
                    val file = DnisWizard.exportFile(p["what"], onboarding, selectedFlavor, selectedTierMb)
                    if (file == null) { lastError = "Nothing to export yet. Register a cryptographic DNIS name first (Step 3)."; return }
                    pendingExport = file
                    lastExportNote = "Choose where to save " + file.filename + " in the Android file picker."
                }
                "reconnect" -> onboarding?.let { resume(it, p["peers"]?.toIntOrNull() ?: 0) }
                "idle" -> goIdle()
                "reset" -> {
                    if (onboarding != null && p["confirmed"] != "1") {
                        pendingConfirmation = PendingConfirmation("reset")
                        return
                    }
                    reset()
                }
                "cancel-confirm" -> {
                    pendingConfirmation = null
                }
                "approve-external" -> {
                    val prompt = pendingExternalPrompt
                    pendingExternalPrompt = null
                    if (prompt != null && !DnisActionGuard.isExportAction(prompt.url)) {
                        handleAction(prompt.url)
                    }
                }
                "deny-external" -> {
                    pendingExternalPrompt = null
                }
            }
        } catch (e: Exception) {
            lastError = e.message ?: "DNIS action failed"
        }
    }

    private var pendingLabel: String? = null

    fun enc(s: String): String = URLEncoder.encode(s, "UTF-8").replace("+", "%20")
}
