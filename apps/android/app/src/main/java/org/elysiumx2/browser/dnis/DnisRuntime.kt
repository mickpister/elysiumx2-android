package org.elysiumx2.browser.dnis

import java.net.URLDecoder
import java.net.URLEncoder

/**
 * In-browser DNIS runtime: real live /health state (no cosmetic booleans), in-app daemon
 * foreground service triggers, Termux RUN_COMMAND fallback, VPN/proxy awareness, ZK discoverability,
 * locally held High-Level ZK-TLS certificates, and guided onboarding state.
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
    @Volatile var lastActionRejected: String? = null
    @Volatile var lastReconnect: ReconnectAuditRecord? = null
        private set

    val moduleChecks: BooleanArray = BooleanArray(DnisWizard.MODULES.size)
    @Volatile var connectStatus: String? = null
    @Volatile var pendingExport: DnisWizard.ExportFile? = null
    @Volatile var pendingClipboardScript: String? = null
    @Volatile var scrollToWizardScript: Boolean = false
    @Volatile var lastExportNote: String? = null

    /** Real live /health probe results (green ONLY on real HTTP 200). */
    @Volatile var dnisHealth: DnisGateway.HealthResult? = null
    @Volatile var ircHealth: DnisGateway.HealthResult? = null
    @Volatile var lastTokenChecks: DnisGateway.RouterChecks? = null
    @Volatile var daemonStatusNote: String? = null
    @Volatile var ircStatusNote: String? = null

    /** Live VPN / proxy detection updated by MainActivity via ConnectivityManager. */
    @Volatile var vpnActive: Boolean = false
    @Volatile var proxyActive: Boolean = false
    @Volatile var termuxInstalled: Boolean = false
    @Volatile var batteryUnrestricted: Boolean = false

    /** Native side-effect requests consumed by MainActivity on the UI thread. */
    @Volatile var pendingStartInAppDaemon: Boolean = false
    @Volatile var pendingStartInAppIrc: Boolean = false
    @Volatile var pendingTermuxScript: String? = null
    @Volatile var pendingPollTarget: String? = null // "dnis" | "irc"
    @Volatile var pendingRequestBatteryUnrestricted: Boolean = false
    @Volatile var pendingOpenUrl: String? = null

    @Volatile var zkDiscoverable: Boolean? = null
    @Volatile var discoverabilityNote: String? = null
    @Volatile var ircLabel: String = IrcWizard.DEFAULT_LABEL
    @Volatile var ircPort: Int = DnisGateway.IRC_PORT

    // CONTRACT-v2 container role, mode & visibility wizard state
    @Volatile var selectedContainerRole: String = "linux-kernel" // "linux-kernel" | "irc-forum"
    @Volatile var selectedContainerMode: String = "web-server"   // "web-server" | "private-desktop" | "irc-forum"
    @Volatile var selectedVisibility: String = "public"          // "public" | "private"
    @Volatile var roleActionNote: String? = null
    @Volatile var pendingReformatConfirm: Boolean = false
    @Volatile var pendingReformatChallengeId: String? = null
    @Volatile var persistentRootDir: java.io.File? = null
    @Volatile var pendingDeleteContainerLabel: String? = null
    private val lastVerifyNode = java.util.concurrent.ConcurrentHashMap<String, org.json.JSONObject>()

    data class PendingConfirmation(
        val action: String,
        val label: String? = null,
        val tierMb: Int? = null,
        val flavor: String? = null,
    )

    const val MAIN_TAB = "main"

    data class PendingExternalPrompt(
        val origin: String,
        val action: String,
        val url: String,
        val tabId: String = MAIN_TAB,
    )

    @Volatile var activeTabId: String = MAIN_TAB
    @Volatile var pendingConfirmation: PendingConfirmation? = null
    private val pendingExternalPrompts = LinkedHashMap<String, PendingExternalPrompt>()

    val pendingExternalPrompt: PendingExternalPrompt?
        get() = synchronized(this) { pendingExternalPrompts[activeTabId] }

    @Synchronized
    fun pendingExternalPromptFor(tabId: String): PendingExternalPrompt? = pendingExternalPrompts[tabId]

    @Synchronized
    fun requestExternalPrompt(origin: String, action: String, url: String, tabId: String = activeTabId) {
        val sanitized = DnisActionGuard.stripExternalConfirmation(url)
        if (DnisActionGuard.isExportAction(sanitized)) return
        pendingExternalPrompts[tabId] = PendingExternalPrompt(origin, action, sanitized, tabId)
    }

    @Synchronized
    private fun clearPendingExternalPrompts() {
        pendingExternalPrompts.clear()
    }

    fun allModulesChecked(): Boolean = moduleChecks.all { it }

    fun wizardParams(): DnisWizard.Params? = onboarding?.let { DnisWizard.paramsFor(it, selectedFlavor, selectedTierMb) }

    @Synchronized fun takePendingExport(): DnisWizard.ExportFile? = pendingExport.also { pendingExport = null }
    @Synchronized fun takePendingClipboardScript(): String? = pendingClipboardScript.also { pendingClipboardScript = null }
    @Synchronized fun takePendingTermuxScript(): String? = pendingTermuxScript.also { pendingTermuxScript = null }
    @Synchronized fun takePendingPollTarget(): String? = pendingPollTarget.also { pendingPollTarget = null }
    @Synchronized fun takePendingOpenUrl(): String? = pendingOpenUrl.also { pendingOpenUrl = null }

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
        dnisHealth = null
        ircHealth = null
        lastTokenChecks = null
        daemonStatusNote = null
        ircStatusNote = null
        pendingStartInAppDaemon = false
        pendingStartInAppIrc = false
        pendingTermuxScript = null
        pendingPollTarget = null
        pendingRequestBatteryUnrestricted = false
        pendingOpenUrl = null
        clearPendingExternalPrompts()
    }

    /** Must be called off the main UI thread. Probes /health on 17777 and updates live state. */
    fun probeDnisHealth(): DnisGateway.HealthResult {
        val h = DnisGateway.dnisHealth()
        dnisHealth = h
        daemonAlive = h.ok
        if (h.ok) {
            daemonEnabled = true
            if (completedStep < 1) completedStep = 1
            h.payload?.let { p ->
                if (p.has("zkDiscoverable")) zkDiscoverable = p.optBoolean("zkDiscoverable")
            }
            daemonStatusNote = "Confirmed live on 127.0.0.1:" + DnisGateway.ROUTER_PORT + " (HTTP 200)."
        } else {
            daemonStatusNote = "Daemon not reachable on 127.0.0.1:" + DnisGateway.ROUTER_PORT + ": " + (h.error ?: "no response")
        }
        return h
    }

    /** Must be called off the main UI thread. Probes /health on 17780 and updates live IRC state. */
    fun probeIrcHealth(): DnisGateway.HealthResult {
        val h = DnisGateway.ircHealth()
        ircHealth = h
        ircStatusNote = if (h.ok) {
            "Confirmed live on 127.0.0.1:" + DnisGateway.IRC_PORT + " (HTTP 200)."
        } else {
            "IRC daemon not reachable on 127.0.0.1:" + DnisGateway.IRC_PORT + ": " + (h.error ?: "no response")
        }
        return h
    }

    /** Refreshes DNIS /health, discoverability, and registration off the main thread. */
    fun refreshGatewayState() {
        val h = probeDnisHealth()
        if (h.ok && zkDiscoverable == null) {
            zkDiscoverable = DnisGateway.getDiscoverability()
        }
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

    fun daemonStatus(): DaemonConfirmationStatus {
        val h = dnisHealth
        if (h != null) {
            val base = DnisOnboarding.confirmDaemonRunning(h.ok, h.ok)
            return base.copy(
                message = if (h.ok) {
                    "DNIS daemon confirmed running on 127.0.0.1:" + DnisGateway.ROUTER_PORT + " (HTTP 200)."
                } else {
                    "DNIS daemon not responding on 127.0.0.1:" + DnisGateway.ROUTER_PORT + " (" + (h.error ?: "unreachable") + ")."
                },
            )
        }
        return DnisOnboarding.confirmDaemonRunning(daemonEnabled, daemonAlive)
    }

    @Synchronized
    fun storeCertificate(cert: HighLevelZkTlsCertificate, rollup: EpochRollupEngine?) {
        certificates[DnisAddress.normalizeCanonicalKey(cert.distributedId)] = cert to rollup
    }

    @Synchronized
    fun rememberSite(distributedId: String, cert: HighLevelZkTlsCertificate, rollup: EpochRollupEngine?) {
        certificates[DnisAddress.normalizeCanonicalKey(distributedId)] = cert to rollup
    }

    @Synchronized
    fun rememberRemoteCert(distributedId: String, cert: HighLevelZkTlsCertificate) {
        certificates[DnisAddress.normalizeCanonicalKey(distributedId)] = cert to InAppDnisDaemon.localRollup
    }

    fun recordVerifyNode(canonical: String, payload: org.json.JSONObject) {
        lastVerifyNode[DnisAddress.normalizeCanonicalKey(canonical)] = payload
    }

    fun verifyNodeFor(canonical: String): org.json.JSONObject? =
        lastVerifyNode[DnisAddress.normalizeCanonicalKey(canonical)]

    @Synchronized
    fun certificateFor(distributedId: String): Pair<HighLevelZkTlsCertificate, EpochRollupEngine?>? =
        certificates[DnisAddress.normalizeCanonicalKey(distributedId)]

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

    fun padlockFor(parsed: ParsedDistributedAddress, nowMs: Long = System.currentTimeMillis()): PadlockVerificationResult {
        val held = certificateFor(parsed.canonical)
        val vn = verifyNodeFor(parsed.canonical)
        if (vn != null && vn.optBoolean("ok", false)) {
            val allPassed = vn.optBoolean("verified", false)
            val padState = if (allPassed) "green" else vn.optString("padlock", "amber")
            val steps = vn.optJSONObject("steps")
            val certRes = held?.let { DnisZkTls.verifyHighLevelZkTlsCert(it.first, parsed.canonical, it.second, nowMs = nowMs) }
            val reason = when (padState) {
                "green" -> "Verified: all 10 cryptographic checks passed for " + parsed.displayAddress
                "red" -> "Blocked for this node only: " + (steps?.optJSONObject("padlock")?.optString("summary")?.ifBlank { null }
                    ?: steps?.optJSONObject("role")?.optString("summary")?.ifBlank { null }
                    ?: "cryptographic verification failed")
                else -> "Not verified yet for " + parsed.displayAddress + " (missing proof or peer offline)"
            }
            val checks = certRes?.checks ?: PadlockChecks(
                ecdsaP384Valid = steps?.optJSONObject("padlock")?.optBoolean("passed", false) == true,
                hybridBindingValid = steps?.optJSONObject("mlDsa")?.optBoolean("passed", false) == true,
                dualMatchValid = steps?.optJSONObject("networkId")?.optBoolean("passed", false) == true,
                icPinValid = steps?.optJSONObject("identityBinding")?.optBoolean("passed", false) == true,
                timeWindowValid = steps?.optJSONObject("lease")?.optBoolean("passed", false) == true,
                zkRollupSettled = steps?.optJSONObject("zkLiveness")?.optBoolean("passed", false) == true,
                genesisRootValid = steps?.optJSONObject("networkId")?.optBoolean("passed", false) == true,
            )
            return PadlockVerificationResult(
                lockState = padState,
                reason = reason,
                distributedId = parsed.canonical,
                icFingerprint = held?.first?.icFingerprintHex ?: "",
                certFingerprint = held?.first?.certFingerprintHex ?: "",
                checks = checks,
            )
        }
        if (held != null) return DnisZkTls.verifyHighLevelZkTlsCert(held.first, parsed.canonical, held.second, nowMs = nowMs)
        val alive = dnisHealth?.ok == true || daemonEnabled
        val reason = if (!alive) {
            "DNIS offline: local DNIS daemon is not running; distributed node address unreachable (fail-closed, zero clearnet IP fallback)"
        } else {
            "No High-Level ZK-TLS certificate for this distributed node address is held locally yet"
        }
        return PadlockVerificationResult(
            if (!alive) "red" else "amber", reason, parsed.canonical, "", "",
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

    /** Applies an elysium://dnis?... or elysium://irc?... action. Must be called off the main UI thread when executing network actions. */
    @Synchronized
    fun handleAction(url: String) {
        val p = queryParams(url)
        val action = p["action"] ?: return
        lastError = null
        try {
            when (action) {
                "daemon" -> setDaemonEnabled(p["enabled"] == "1")
                "run-daemon" -> {
                    pendingStartInAppDaemon = true
                    pendingPollTarget = "dnis"
                    daemonStatusNote = "Starting in-app DNIS & IRC daemon (127.0.0.1:17777 / 17780) and polling /health..."
                }
                "run-daemon-termux" -> {
                    val o = onboarding
                    val script = if (o != null) DnisWizard.buildScript(DnisWizard.paramsFor(o, selectedFlavor, selectedTierMb))
                        else "curl -fsSL https://raw.githubusercontent.com/mickpister/elysiumx2-dnis-container/main/scripts/install.sh | bash"
                    pendingTermuxScript = script
                    pendingPollTarget = "dnis"
                    daemonStatusNote = "Launching Termux fallback via RUN_COMMAND and polling 127.0.0.1:17777/health..."
                }
                "confirm-daemon", "refresh-status" -> {
                    probeDnisHealth()
                }
                "request-battery" -> {
                    pendingRequestBatteryUnrestricted = true
                }
                "token" -> {
                    val h = probeDnisHealth()
                    if (!h.ok && !daemonEnabled) {
                        lastError = "Start and confirm the DNIS daemon first (Step 1) before verifying the network token."
                        return
                    }
                    val checks = DnisGateway.routerChecks(onboarding?.distributedId)
                    lastTokenChecks = checks
                    if (checks.registration != null && checks.registration.optBoolean("registered", false)) {
                        completedStep = maxOf(completedStep, 2)
                        daemonStatusNote = "Registration verified: " + checks.registration.optString("canonicalAddress", "")
                    } else if (daemonEnabled) {
                        completedStep = maxOf(completedStep, 2)
                    } else {
                        lastError = "Router /api/verify-registration did not confirm registration."
                    }
                }
                "register" -> {
                    if (dnisHealth?.ok != true && !daemonEnabled) { lastError = "Start and confirm the DNIS daemon first (Step 1)."; return }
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
                        label, selectedTierMb, selectedFlavor, daemonEnabled = true, daemonAlive = (dnisHealth?.ok == true || daemonAlive), sshMux = sshMux,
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
                            val h = probeDnisHealth()
                            pendingClipboardScript = DnisWizard.buildScript(DnisWizard.paramsFor(o, selectedFlavor, selectedTierMb))
                            scrollToWizardScript = true
                            connectStatus = if (h.ok) {
                                "All modules go — DNIS daemon confirmed healthy on 127.0.0.1:" + DnisGateway.ROUTER_PORT + " (HTTP 200)."
                            } else {
                                "All modules go — paste into Termux to build, start 127.0.0.1:" + o.step5BusyBoxSshCredentials.binding.port + ", or press Run Daemon (in-app)"
                            }
                        }
                    }
                }
                "copy-script" -> {
                    val o = onboarding ?: run { lastError = "Register a cryptographic DNIS name first (Step 3)."; return }
                    pendingClipboardScript = DnisWizard.buildScript(DnisWizard.paramsFor(o, selectedFlavor, selectedTierMb))
                    lastExportNote = "install.sh copied. Paste into Termux if using the external fallback, then clear your clipboard."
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
                    val prompt = pendingExternalPrompts.remove(activeTabId)
                    if (prompt != null && !DnisActionGuard.isExportAction(prompt.url)) {
                        handleAction(DnisActionGuard.stripExternalConfirmation(prompt.url))
                    }
                }
                "deny-external" -> {
                    pendingExternalPrompts.remove(activeTabId)
                }
                "discoverability" -> {
                    val approved = p["approved"] == "1"
                    val result = DnisGateway.setDiscoverability(approved)
                    zkDiscoverable = result ?: DnisGateway.getDiscoverability()
                    discoverabilityNote = when {
                        result == null -> "Local DNIS router at 127.0.0.1:17777 is not reachable; discoverability was not changed."
                        result -> "Approved Network Discoverability over Zero-Knowledge: Yes"
                        else -> "Approved Network Discoverability over Zero-Knowledge: No"
                    }
                }
                "discoverability-refresh" -> {
                    zkDiscoverable = DnisGateway.getDiscoverability()
                    discoverabilityNote = if (zkDiscoverable == null) "Local DNIS router at 127.0.0.1:17777 is not reachable." else null
                }
                "irc-prepare" -> {
                    ircLabel = IrcWizard.sanitizeLabel(p["label"] ?: ircLabel)
                    ircPort = IrcWizard.normalizePort(p["port"]?.toIntOrNull())
                }
                "irc-run-daemon" -> {
                    pendingStartInAppIrc = true
                    pendingPollTarget = "irc"
                    ircStatusNote = "Starting in-app isolated IRC daemon (127.0.0.1:" + ircPort + ") and polling /health..."
                }
                "irc-run-termux" -> {
                    pendingTermuxScript = IrcWizard.buildTermuxScript(ircLabel, ircPort)
                    pendingPollTarget = "irc"
                    ircStatusNote = "Launching Termux IRC fallback via RUN_COMMAND and polling 127.0.0.1:" + ircPort + "/health..."
                }
                "irc-confirm-daemon", "irc-refresh" -> {
                    probeIrcHealth()
                }
                "irc-copy-script" -> {
                    pendingClipboardScript = IrcWizard.buildTermuxScript(ircLabel, ircPort)
                    lastExportNote = "IRC install.sh copied. Paste into Termux if using the external fallback, then clear your clipboard."
                }
                "irc-export-script" -> {
                    pendingExport = IrcWizard.exportInstallScript(ircLabel, ircPort)
                    lastExportNote = "Choose where to save the IRC install.sh in the Android file picker."
                }
                "set-container-role" -> {
                    val r = p["role"]?.trim().orEmpty()
                    if (r == "irc-forum") {
                        selectedContainerRole = "irc-forum"
                        selectedContainerMode = "irc-forum"
                        roleActionNote = "Container format set to IRC chat forum (" + selectedVisibility + ")."
                    } else if (r == "linux-kernel") {
                        selectedContainerRole = "linux-kernel"
                        if (selectedContainerMode == "irc-forum") selectedContainerMode = "web-server"
                        roleActionNote = "Container format set to Linux kernel (" + selectedContainerMode + ", " + selectedVisibility + ")."
                    }
                }
                "set-container-mode" -> {
                    val m = p["mode"]?.trim().orEmpty()
                    if (m == "web-server") {
                        selectedContainerRole = "linux-kernel"
                        selectedContainerMode = "web-server"
                        roleActionNote = "Selected Web server (" + selectedVisibility + ")."
                    } else if (m == "private-desktop") {
                        selectedContainerRole = "linux-kernel"
                        selectedContainerMode = "private-desktop"
                        selectedVisibility = "private"
                        roleActionNote = "Selected Private container (desktop environment, owner-only, VNC-style)."
                    }
                }
                "set-visibility" -> {
                    val v = p["visibility"]?.trim().orEmpty()
                    if (v == "private") {
                        selectedVisibility = "private"
                        roleActionNote = "Container visibility set to Private (owner-only)."
                    } else if (v == "public") {
                        if (selectedContainerMode == "private-desktop") {
                            lastError = "Private container (desktop) must stay Private (owner-only)."
                        } else {
                            selectedVisibility = "public"
                            roleActionNote = "Container visibility set to Public."
                        }
                    }
                }
                "reformat-role" -> {
                    val confirm = p["confirm"] == "1"
                    val vis = if (selectedContainerMode == "private-desktop") "private" else selectedVisibility
                    if (!confirm) {
                        InAppDnisDaemon.cancelReformatChallenge(pendingReformatChallengeId)
                        pendingReformatChallengeId = null
                        try {
                            val ch = InAppDnisDaemon.createReformatChallenge(selectedContainerRole, selectedContainerMode, vis)
                            pendingReformatChallengeId = ch.challengeId
                            pendingReformatConfirm = true
                            roleActionNote = "Please export your keys first, then confirm reformatting below."
                        } catch (e: Exception) {
                            pendingReformatConfirm = false
                            lastError = e.message ?: "Could not start reformatting"
                        }
                    } else {
                        val expectedId = pendingReformatChallengeId
                        val suppliedId = p["challenge"]
                        pendingReformatConfirm = false
                        pendingReformatChallengeId = null
                        if (expectedId.isNullOrBlank() || suppliedId != expectedId) {
                            InAppDnisDaemon.cancelReformatChallenge(expectedId)
                            lastError = "Reformat confirmation is missing or does not match. Start again."
                        } else {
                            val sig = InAppDnisDaemon.signReformatChallengeAsOwner(expectedId)
                            val (ok, msg) = InAppDnisDaemon.reformatContainerRole(
                                selectedContainerRole,
                                selectedContainerMode,
                                vis,
                                true,
                                expectedId,
                                sig,
                            )
                            if (ok) roleActionNote = msg else lastError = msg
                        }
                    }
                }
                "cancel-reformat" -> {
                    InAppDnisDaemon.cancelReformatChallenge(pendingReformatChallengeId)
                    pendingReformatChallengeId = null
                    pendingReformatConfirm = false
                    roleActionNote = "Reformat cancelled."
                }
                "delete-container-prompt" -> {
                    val lbl = p["label"]?.trim().orEmpty()
                    if (lbl.isNotEmpty()) pendingDeleteContainerLabel = lbl
                }
                "cancel-delete-container" -> {
                    pendingDeleteContainerLabel = null
                    roleActionNote = "Container deletion cancelled."
                }
                "delete-container-confirm" -> {
                    val lbl = p["label"]?.trim().orEmpty()
                    val confirm = p["confirm"] == "1"
                    val root = persistentRootDir
                    if (root == null || lbl.isEmpty()) {
                        lastError = "Persistent container storage not initialized."
                    } else if (!confirm) {
                        pendingDeleteContainerLabel = lbl
                    } else {
                        pendingDeleteContainerLabel = null
                        val (ok, msg) = ContainerPersistence.deleteContainer(
                            rootDir = root,
                            label = lbl,
                            confirmDelete = true,
                            issuerClassicalPublicKeyPem = InAppDnisDaemon.edPubPem,
                            issuerPqcPublicKeyHex = InAppDnisDaemon.mlDsaPubHex,
                            signHybrid = { ts -> InAppDnisDaemon.signHybridMlDsa65(ts) },
                        )
                        if (ok) roleActionNote = msg else lastError = msg
                    }
                }
                "open-own-node" -> {
                    val own = InAppDnisDaemon.canonicalAddress.ifBlank { onboarding?.distributedId.orEmpty() }
                    if (own.isNotBlank()) {
                        pendingOpenUrl = "elysium://" + own + ".elysium"
                    } else {
                        lastError = "Start the DNIS daemon first to open your container."
                    }
                }
                "irc-open-chat" -> {
                    val h = probeIrcHealth()
                    if (h.ok) {
                        val hostAddr = h.payload?.optString("hostAddress")?.takeIf { it.isNotBlank() }
                        pendingOpenUrl = if (hostAddr != null) "elysium-irc://" + hostAddr + "/" else "http://127.0.0.1:" + ircPort + "/"
                    } else {
                        lastError = "IRC daemon is not responding on 127.0.0.1:" + ircPort + ". Press Run Daemon first."
                    }
                }
            }
        } catch (e: Exception) {
            lastError = e.message ?: "DNIS action failed"
        }
    }

    private var pendingLabel: String? = null

    fun enc(s: String): String = URLEncoder.encode(s, "UTF-8").replace("+", "%20")
}
