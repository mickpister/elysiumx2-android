package org.elysiumx2.browser

import android.annotation.SuppressLint
import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.util.Log
import android.view.View
import android.webkit.CookieManager
import android.webkit.JavascriptInterface
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebChromeClient
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.EditText
import android.widget.ImageButton
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import org.elysiumx2.browser.core.ElysiumCore
import org.elysiumx2.browser.core.GopherClient
import org.elysiumx2.browser.core.Maintenance
import org.elysiumx2.browser.core.MetadataCorrelationEngine
import org.elysiumx2.browser.core.Prediction
import org.elysiumx2.browser.core.PredictiveTextRuntime
import org.elysiumx2.browser.core.OrganicCrawler
import org.elysiumx2.browser.core.PersistentIndex
import org.elysiumx2.browser.core.PrivacyNetwork
import org.elysiumx2.browser.core.UrlSanitizer
import org.elysiumx2.browser.pqc.AnchorCache
import org.elysiumx2.browser.pqc.PqcRuntime
import org.elysiumx2.browser.pqc.WrapRuntime
import org.elysiumx2.browser.vault.PasswordVault
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.File
import java.net.URLEncoder
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

class MainActivity : AppCompatActivity() {
    private lateinit var webView: WebView
    private lateinit var omnibox: EditText
    private lateinit var core: ElysiumCore
    private lateinit var coreDir: File
    private lateinit var indexFile: File
    private val shield = ShieldEngine()
    private val dns = DnsEngine(shield)
    private val intercept = InterceptClient(dns)
    @Volatile private var pageUrl: String = "elysium://newtab"
    @Volatile private var darkMode: Boolean = true
    @Volatile private var resultsPerPage: Int = 50
    @Volatile private var mixScrapedEngines: Boolean = false
    @Volatile private var privateMode: Boolean = false
    @Volatile private var developerMode: Boolean = false
    @Volatile private var proxyRelaySpec: String = ""
    @Volatile private var lastSearchQuery: String = ""
    @Volatile private var pendingBareDomainRaw: String? = null
    @Volatile private var pendingBareDomainUrl: String? = null
    private val pendingMainFrameRedirect = ConcurrentHashMap<String, InterceptedResponse>()
    private val searchGeneration = AtomicLong(0L)
    private val searchIndicatorState = SearchLoadingIndicatorState()
    private var searchSpinAnimator: android.animation.ObjectAnimator? = null
    private val searchDotAnimators = mutableListOf<android.animation.Animator>()
    private lateinit var vault: PasswordVault
    private var recoveredPassword: String = ""
    private var recoveredOrigin: String = ""

    private fun searchPrefs(): SearchPreferences = SearchPreferences(resultsPerPage, mixScrapedEngines, developerMode)

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        val prefs = getSharedPreferences("elysium_prefs", MODE_PRIVATE)
        darkMode = prefs.getString("theme", "dark") != "light"
        resultsPerPage = prefs.getInt("results_per_page", 50).takeIf { it in setOf(10, 25, 50, 100) } ?: 50
        mixScrapedEngines = prefs.getBoolean("mix_scraped_engines", false)
        developerMode = prefs.getBoolean("developer_mode", false)
        proxyRelaySpec = prefs.getString("proxy_relay", "").orEmpty()
        PrivacyNetwork.configureProxy(proxyRelaySpec)
        org.elysiumx2.browser.dnis.DnisGateway.mainThreadCheck = {
            android.os.Looper.myLooper() == android.os.Looper.getMainLooper()
        }
        updateDnisEnvironmentFlags()
        val persistentDnisRoot = java.io.File(filesDir, "elysium-dnis-persistent").apply { mkdirs() }
        org.elysiumx2.browser.dnis.DnisRuntime.persistentRootDir = persistentDnisRoot
        Thread { runCatching { org.elysiumx2.browser.dnis.ContainerPersistence.autoRestartAll(persistentDnisRoot) } }.apply { isDaemon = true }.start()
        runCatching { org.elysiumx2.browser.dnis.DnisForegroundService.start(this) }
        webView = findViewById(R.id.webview)
        omnibox = findViewById(R.id.omnibox)
        AnchorCache.initStorage(File(filesDir, "elysium_ipfs_anchors.json"))
        coreDir = copyCoreAssets()
        indexFile = File(coreDir, PersistentIndex.DEFAULT_FILENAME)
        core = ElysiumCore.fromDirectory(coreDir)
        MetadataCorrelationEngine.attachStorage(coreDir)
        LiveSearch.configureMetadataHarvest(core, indexFile)
        LiveSearch.privateMode = privateMode
        MetadataCorrelationEngine.setPredictiveSink { phrases, domain -> PredictiveTextRuntime.engine.addPhrases(phrases, domain) }
        Thread { PredictiveTextRuntime.engine.rebuildFromLocalStores(core) }.apply { isDaemon = true }.start()
        shield.loadBlocklist(assets.open("core/blocklist.json").bufferedReader().readText())
        Thread {
            Maintenance.runFromDirectory(core, coreDir)
            try { Thread.sleep(4000) } catch (_: InterruptedException) { }
            OrganicCrawler.runIdleSpiderPass(core, indexFile, maxPages = 3, privateMode = privateMode)
        }.apply { isDaemon = true }.start()
        WebViewSecurityPolicy.applyTo(webView.settings)
        WebView.setWebContentsDebuggingEnabled(WebViewSecurityPolicy.webContentsDebuggingEnabled(BuildConfig.DEBUG))
        CookieManager.getInstance().setAcceptCookie(true)
        CookieManager.getInstance().setAcceptThirdPartyCookies(webView, false)
        webView.addJavascriptInterface(object {
            @JavascriptInterface
            fun request(url: String, method: String, headersJson: String, body: String): String {
                if (!CookieProtection.isInternalOrigin(pageUrl)) {
                    return JSONObject()
                        .put("status", 403)
                        .put("body", "Untrusted or cross-origin native bridge request blocked")
                        .put("headers", JSONObject())
                        .toString()
                }
                return try {
                    CookieProtection.requestJson(intercept, url, method, headersJson, body, pageUrl, isMainFrame = true)
                } catch (error: Exception) {
                    JSONObject()
                        .put("status", 502)
                        .put("body", error.message ?: "request failed")
                        .put("headers", JSONObject())
                        .toString()
                }
            }

            @JavascriptInterface
            fun suggest(prefix: String): String {
                if (!CookieProtection.isInternalOrigin(pageUrl)) return "[]"
                val items = try {
                    core.autocomplete(prefix).take(8)
                } catch (_: Exception) {
                    emptyList()
                }
                return JSONArray(items).toString()
            }

            @JavascriptInterface
            fun setTheme(mode: String) {
                if (!CookieProtection.isInternalOrigin(pageUrl)) return
                val nextDark = mode.lowercase() != "light"
                runOnUiThread { applyTheme(nextDark, reloadInternal = true) }
            }

            @JavascriptInterface
            fun navigate(raw: String) {
                if (!CookieProtection.isInternalOrigin(pageUrl)) return
                runOnUiThread { this@MainActivity.navigate(raw) }
            }
        }, "ElysiumNative")

        webView.webChromeClient = object : WebChromeClient() {
            override fun onReceivedIcon(view: WebView?, icon: android.graphics.Bitmap?) {
                runOnUiThread {
                    val fav = findViewById<ImageView>(R.id.favicon)
                    if (icon != null && !pageUrl.startsWith("elysium:")) {
                        fav.setImageBitmap(icon)
                        fav.visibility = View.VISIBLE
                    } else {
                        fav.setImageDrawable(null)
                        fav.visibility = View.GONE
                    }
                }
            }
        }

        webView.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
                val url = request.url.toString()
                // T10: native POST navigations are sent by WebView directly; record wrapped-site bypass for the lock status.
                if (request.method.equals("POST", true) && request.isForMainFrame) {
                    val postHost = HeaderSanitizer.hostOf(url)
                    if (CookieProtection.isPqcWrappedOrigin(postHost)) CookieProtection.lastPostBypassHost = postHost
                }
                if (!UrlSanitizer.isSafeInternalOrWebHref(url)) return true
                if (org.elysiumx2.browser.dnis.DnisActionGuard.isDnisUrl(url)) {
                    // T11: page-initiated DNIS navigation; state-changing actions need the internal one-time token.
                    val referrer = request.requestHeaders.entries.firstOrNull { it.key.equals("Referer", true) }?.value
                    openInternal(
                        url,
                        dnisSource = org.elysiumx2.browser.dnis.DnisActionGuard.Source(
                            isMainFrame = request.isForMainFrame,
                            initiatorUrl = pageUrl,
                            referrer = referrer,
                        ),
                    )
                    return true
                }
                if (isIrcWizardUrl(url)) {
                    openIrcWizard(url)
                    return true
                }
                if (url.startsWith("elysium:")) {
                    if (url.startsWith("elysium://search")) {
                        val q = UriQuery.param(url, "q")
                        val classified = Address.classify(q)
                        if (!classified.startsWith("elysium:")) {
                            navigate(q)
                            return true
                        }
                    }
                    openInternal(url)
                    return true
                }
                if (url.startsWith("gopher://", ignoreCase = true)) {
                    if (org.elysiumx2.browser.dnis.DnisAddress.parse(url) != null) openDnisAddress(url) else openGopher(url)
                    return true
                }
                if (isDnisSchemeUrl(url)) {
                    if (org.elysiumx2.browser.dnis.DnisAddress.parse(url) != null) openDnisAddress(url)
                    return true
                }
                val unwrapped = UrlSanitizer.unwrapRedirectUrl(url).ifBlank { url }
                val cleaned = shield.stripTracking(unwrapped)
                val qForFeedback = lastSearchQuery
                if (pageUrl.startsWith("elysium://search") && qForFeedback.isNotBlank() && !privateMode) {
                    Thread { core.recordClickFeedback(qForFeedback, cleaned, privateMode = privateMode, ledgerTarget = File(coreDir, org.elysiumx2.browser.core.RankingLedger.DEFAULT_FILENAME)) }.apply { isDaemon = true }.start()
                }
                if (cleaned != url) {
                    view.loadUrl(cleaned)
                    return true
                }
                return false
            }

            override fun shouldInterceptRequest(view: WebView, request: WebResourceRequest): WebResourceResponse? {
                val url = request.url.toString()
                if (url.startsWith("elysium://dnis")) {
                    // T11: subresource / embedded loads never change DNIS state; main-frame loads still need the token.
                    val referrer = request.requestHeaders.entries.firstOrNull { it.key.equals("Referer", true) }?.value
                    org.elysiumx2.browser.dnis.DnisActionGuard.applyIfAuthorized(
                        url,
                        org.elysiumx2.browser.dnis.DnisActionGuard.Source(
                            isMainFrame = request.isForMainFrame,
                            initiatorUrl = pageUrl,
                            referrer = referrer,
                        ),
                    )
                    val html = org.elysiumx2.browser.dnis.DnisPages.renderOnboarding(darkMode, developerMode = developerMode)
                    return WebResourceResponse("text/html", "utf-8", ByteArrayInputStream(html.toByteArray()))
                }
                if (isIrcWizardUrl(url)) {
                    val html = org.elysiumx2.browser.dnis.DnisPages.renderIrcWizard(darkMode, org.elysiumx2.browser.dnis.DnisGateway.ircContainerStatus())
                    return WebResourceResponse("text/html", "utf-8", ByteArrayInputStream(html.toByteArray()))
                }
                org.elysiumx2.browser.dnis.DnisAddress.parse(url)?.let { parsed ->
                    val gw = org.elysiumx2.browser.dnis.DnisGateway
                    val load = gw.loadLive(parsed)
                    val verifyJson = gw.verifyNode(parsed.canonical)?.also { org.elysiumx2.browser.dnis.DnisRuntime.recordVerifyNode(parsed.canonical, it) }
                    val checks = if (load.state == org.elysiumx2.browser.dnis.DnisGateway.TargetState.FAIL_CLOSED) gw.routerChecks(parsed.canonical) else null
                    val html = org.elysiumx2.browser.dnis.DnisPages.renderLiveDistributedAddress(load, checks, darkMode, developerMode, verifyJson)
                    return WebResourceResponse("text/html", "utf-8", ByteArrayInputStream(html.toByteArray()))
                }
                if (url.startsWith("elysium:")) {
                    val tab = UriQuery.param(url, "tab").lowercase().takeIf { it == "compare" } ?: "organic"
                    val q = UriQuery.param(url, "q")
                    val page = UriQuery.param(url, "page").toIntOrNull()?.coerceAtLeast(1) ?: 1
                    if (url.contains("elysium://search") && q.isNotBlank()) {
                        if ((tab == "organic" || mixScrapedEngines) && OrganicCrawler.lastQueryCrawl?.query != q) {
                            OrganicCrawler.crawlForQuery(q, core, indexFile, deepCrawl = page > 1 || UriQuery.param(url, "deep") == "1", privateMode = privateMode)
                        }
                        if ((tab == "compare" || mixScrapedEngines) && LiveSearch.last?.query != q) {
                            LiveSearch.runEphemeral(q, dns)
                        }
                    }
                    val html = InternalPages.render(url, shield, dns, core, darkMode, searchPrefs())
                    return WebResourceResponse("text/html", "utf-8", ByteArrayInputStream(html.toByteArray()))
                }
                val cleaned = shield.stripTracking(url)
                if (shield.shouldBlock(cleaned)) {
                    return WebResourceResponse("text/plain", "utf-8", ByteArrayInputStream(ByteArray(0)))
                }
                val method = request.method.uppercase()
                val interceptable = (method == "GET" || method == "HEAD") &&
                    (cleaned.startsWith("http://") || cleaned.startsWith("https://"))
                if (!interceptable) return super.shouldInterceptRequest(view, request)

                if (request.isForMainFrame) {
                    val cached = pendingMainFrameRedirect.remove(cleaned)
                        ?: pendingMainFrameRedirect.remove(cleaned.trimEnd('/'))
                        ?: pendingMainFrameRedirect.remove("$cleaned/")
                    if (cached != null) {
                        return WebResourceResponse(
                            cached.mime,
                            cached.encoding,
                            cached.status,
                            cached.reason,
                            cached.headers,
                            intercept.bodyStream(cached.body),
                        )
                    }
                }

                return try {
                    val fetched = fetchWithWwwFallback(cleaned, method, request.requestHeaders, request.isForMainFrame)
                    val effectiveUrl = fetched.finalUrl.ifBlank { cleaned }
                    if (request.isForMainFrame && method == "GET") {
                        pendingBareDomainRaw = null
                        pendingBareDomainUrl = null
                        if (fetched.status in 200..299 && fetched.mime.contains("html", ignoreCase = true) && fetched.body.isNotEmpty()) {
                            val bodyCopy = String(fetched.body, Charsets.UTF_8)
                            val headersCopy = fetched.headers
                            Thread {
                                OrganicCrawler.indexVisitedPage(effectiveUrl, null, bodyCopy, headersCopy, core, indexFile, privateMode = privateMode)
                                if (!privateMode) {
                                    try {
                                        val title = Regex("<title[^>]*>([\\s\\S]*?)</title>", RegexOption.IGNORE_CASE).find(bodyCopy.take(65536))?.groupValues?.get(1)
                                        PredictiveTextRuntime.engine.recordVisitedUrl(effectiveUrl, title, privateMode = privateMode)
                                        MetadataCorrelationEngine.harvest(title ?: effectiveUrl, listOf(effectiveUrl), core, null, privateMode = false, maxUrls = 1, bodies = mapOf(UrlSanitizer.canonicalizeUrl(effectiveUrl) to bodyCopy))
                                    } catch (_: Exception) { }
                                }
                            }.apply { isDaemon = true }.start()
                        }
                    }
                    if (request.isForMainFrame && method == "GET" && fetched.finalUrl.isNotBlank() && fetched.finalUrl != cleaned) {
                        pendingMainFrameRedirect[fetched.finalUrl] = fetched
                        runOnUiThread {
                            pageUrl = fetched.finalUrl
                            omnibox.setText(fetched.finalUrl)
                            refreshLock(fetched.finalUrl)
                            view.loadUrl(fetched.finalUrl)
                        }
                        return WebResourceResponse("text/html", "utf-8", 200, "OK", emptyMap(), ByteArrayInputStream(ByteArray(0)))
                    }
                    WebResourceResponse(
                        fetched.mime,
                        fetched.encoding,
                        fetched.status,
                        fetched.reason,
                        fetched.headers,
                        intercept.bodyStream(fetched.body),
                    )
                } catch (err: Exception) {
                    Log.w("ElysiumX2", "Intercept fetch failed for $cleaned", err)
                    if (request.isForMainFrame) {
                        val bareRaw = pendingBareDomainRaw
                        val bareUrl = pendingBareDomainUrl
                        if (bareRaw != null && bareUrl != null && (cleaned == bareUrl || cleaned.trimEnd('/') == bareUrl.trimEnd('/'))) {
                            pendingBareDomainRaw = null
                            pendingBareDomainUrl = null
                            val fallbackUrl = "elysium://search?q=" + URLEncoder.encode(bareRaw, "UTF-8").replace("+", "%20") + "&tab=organic&page=1"
                            runOnUiThread { openInternal(fallbackUrl) }
                            return WebResourceResponse("text/html", "utf-8", 200, "OK", emptyMap(), ByteArrayInputStream(ByteArray(0)))
                        }
                        val html = InternalPages.renderErrorPage(cleaned, err.message ?: "Connection failed", darkMode)
                        WebResourceResponse("text/html", "utf-8", 502, "Bad Gateway", emptyMap(), ByteArrayInputStream(html.toByteArray()))
                    } else {
                        WebResourceResponse("text/plain", "utf-8", 502, "Bad Gateway", emptyMap(), ByteArrayInputStream(ByteArray(0)))
                    }
                }
            }

            override fun onPageStarted(view: WebView, url: String, favicon: android.graphics.Bitmap?) {
                val fav = findViewById<ImageView>(R.id.favicon)
                if (favicon != null && !url.startsWith("https://elysium.local") && !url.startsWith("elysium:")) {
                    fav.setImageBitmap(favicon)
                    fav.visibility = View.VISIBLE
                } else if (url.startsWith("https://elysium.local") || url.startsWith("elysium:")) {
                    fav.setImageDrawable(null)
                    fav.visibility = View.GONE
                }
                if (url.startsWith("http://") || url.startsWith("https://")) {
                    if (!url.startsWith("https://elysium.local")) pageUrl = url
                    CookieProtection.sealAndClear(url)
                }
            }

            override fun onPageFinished(view: WebView, url: String) {
                val isRealRemote = (url.startsWith("http://") || url.startsWith("https://")) && !url.startsWith("https://elysium.local")
                if (isRealRemote) {
                    pageUrl = url
                    omnibox.setText(url)
                }
                refreshLock(pageUrl)
                if (isRealRemote) {
                    CookieProtection.sealAndClear(url)
                }
            }
        }

        vault = PasswordVault(File(filesDir, "password-vault.bin"))
        bindVault()
        val menu = findViewById<ScrollView>(R.id.menuPanel)
        findViewById<Button>(R.id.back).setOnClickListener { menu.visibility = View.GONE; if (webView.canGoBack()) webView.goBack() }
        findViewById<Button>(R.id.forward).setOnClickListener { menu.visibility = View.GONE; if (webView.canGoForward()) webView.goForward() }
        findViewById<ImageButton>(R.id.home).setOnClickListener { menu.visibility = View.GONE; openInternal("elysium://newtab") }
        findViewById<Button>(R.id.menuHome).setOnClickListener { menu.visibility = View.GONE; openInternal("elysium://newtab") }
        findViewById<ImageButton>(R.id.reload).setOnClickListener { webView.reload() }
        findViewById<Button>(R.id.menuReload).setOnClickListener { menu.visibility = View.GONE; webView.reload() }
        findViewById<Button>(R.id.themeToggle).setOnClickListener { applyTheme(!darkMode, reloadInternal = true) }
        findViewById<Button>(R.id.menuTheme).setOnClickListener { menu.visibility = View.GONE; applyTheme(!darkMode, reloadInternal = true) }
        findViewById<ImageButton>(R.id.menu).setOnClickListener {
            val opening = menu.visibility != View.VISIBLE
            if (opening) {
                // Give the dropdown the full screen height: dismiss the soft keyboard first.
                val imm = getSystemService(android.content.Context.INPUT_METHOD_SERVICE) as android.view.inputmethod.InputMethodManager
                imm.hideSoftInputFromWindow(omnibox.windowToken, 0)
                if (omnibox.hasFocus()) omnibox.clearFocus()
                webView.clearFocus()
                fitMenuPanel(menu)
            }
            menu.visibility = if (opening) View.VISIBLE else View.GONE
        }
        findViewById<Button>(R.id.menuRpp10).setOnClickListener { menu.visibility = View.GONE; setResultsPerPage(10) }
        findViewById<Button>(R.id.menuRpp25).setOnClickListener { menu.visibility = View.GONE; setResultsPerPage(25) }
        findViewById<Button>(R.id.menuRpp50).setOnClickListener { menu.visibility = View.GONE; setResultsPerPage(50) }
        findViewById<Button>(R.id.menuRpp100).setOnClickListener { menu.visibility = View.GONE; setResultsPerPage(100) }
        findViewById<Button>(R.id.menuSearchMode).setOnClickListener {
            menu.visibility = View.GONE
            mixScrapedEngines = !mixScrapedEngines
            getSharedPreferences("elysium_prefs", MODE_PRIVATE).edit().putBoolean("mix_scraped_engines", mixScrapedEngines).apply()
            applyTheme(darkMode, reloadInternal = true)
        }
        findViewById<Button>(R.id.menuPrivateMode).setOnClickListener {
            menu.visibility = View.GONE
            privateMode = !privateMode
            LiveSearch.privateMode = privateMode
            applyTheme(darkMode, reloadInternal = true)
        }
        findViewById<Button>(R.id.menuWiki).setOnClickListener { menu.visibility = View.GONE; openInternal("elysium://wiki") }
        findViewById<Button>(R.id.menuSearch).setOnClickListener { menu.visibility = View.GONE; openInternal("elysium://model") }
        findViewById<Button>(R.id.menuDnis).setOnClickListener { menu.visibility = View.GONE; openInternal("elysium://dnis") }
        findViewById<Button>(R.id.menuIrc).setOnClickListener { menu.visibility = View.GONE; openIrcWizard("elysium://irc") }
        findViewById<Button>(R.id.menuDns).setOnClickListener { menu.visibility = View.GONE; openInternal("elysium://dns") }
        findViewById<Button>(R.id.menuPqc).setOnClickListener { menu.visibility = View.GONE; openInternal("elysium://pqc") }
        findViewById<Button>(R.id.menuShield).setOnClickListener { menu.visibility = View.GONE; openInternal("elysium://shield") }
        findViewById<Button>(R.id.menuVault).setOnClickListener { menu.visibility = View.GONE; toggleVault() }
        findViewById<Button>(R.id.menuCookies).setOnClickListener { menu.visibility = View.GONE; openInternal("elysium://cookies") }
        findViewById<Button>(R.id.menuProxy).setOnClickListener { menu.visibility = View.GONE; showProxyDialog() }
        findViewById<Button>(R.id.menuDevMode).setOnClickListener {
            menu.visibility = View.GONE
            developerMode = !developerMode
            getSharedPreferences("elysium_prefs", MODE_PRIVATE).edit().putBoolean("developer_mode", developerMode).apply()
            applyTheme(darkMode, reloadInternal = true)
        }
        findViewById<ImageButton>(R.id.lock).setOnClickListener { showLock() }
        omnibox.setOnEditorActionListener { _, _, _ ->
            hidePredictions()
            navigate(omnibox.text.toString())
            true
        }
        bindPredictiveText()
        applyTheme(darkMode, reloadInternal = false)
        openInternal("elysium://newtab")
        handleDeepLinkIntent(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleDeepLinkIntent(intent)
    }

    /** Deep links: dnis://, elysium-irc://, gopher://, elysium://irc and external elysium://dnis action URLs. */
    private fun handleDeepLinkIntent(intent: Intent?) {
        if (intent == null || intent.action != Intent.ACTION_VIEW) return
        val url = intent.dataString?.trim().orEmpty()
        if (url.isEmpty()) return
        val lower = url.lowercase()
        when {
            lower.startsWith("elysium://dnis") && org.elysiumx2.browser.dnis.DnisActionGuard.isActionUrl(url) -> {
                // External app / website deep link asking for a DNIS action: explicit Allow prompt, confirmed stripped.
                openInternal(
                    url,
                    dnisSource = org.elysiumx2.browser.dnis.DnisActionGuard.Source(
                        isMainFrame = true,
                        initiatorUrl = "https://external-deep-link.invalid/",
                    ),
                )
            }
            lower == "elysium://irc" || lower.startsWith("elysium://irc?") || lower.startsWith("elysium://irc/") -> openIrcWizard(url)
            lower.startsWith("dnis://") || lower.startsWith("elysium-irc://") -> {
                if (org.elysiumx2.browser.dnis.DnisAddress.parse(url) != null) openDnisAddress(url)
            }
            lower.startsWith("gopher://") -> {
                if (org.elysiumx2.browser.dnis.DnisAddress.parse(url) != null) openDnisAddress(url) else openGopher(url)
            }
            lower.startsWith("elysium://") -> openInternal(url)
            lower.startsWith("http://") || lower.startsWith("https://") -> navigate(url)
        }
    }

    private fun isIrcWizardUrl(url: String): Boolean {
        val lower = url.trim().lowercase()
        return lower == "elysium://irc" || lower.startsWith("elysium://irc?") || lower.startsWith("elysium://irc/") || lower.startsWith("elysium://irc#")
    }

    /** elysium://irc wizard page; parameter preparation requires the internal session action token. */
    private fun openIrcWizard(url: String) {
        searchGeneration.incrementAndGet()
        stopSearchIndicator()
        val guard = org.elysiumx2.browser.dnis.DnisActionGuard
        val rt = org.elysiumx2.browser.dnis.DnisRuntime
        updateDnisEnvironmentFlags()
        pageUrl = "elysium://irc"
        omnibox.setText("elysium://irc")
        refreshLock(pageUrl)
        findViewById<ImageView>(R.id.favicon).apply { setImageDrawable(null); visibility = View.GONE }
        val action = UriQuery.param(url, "action")
        val loading = org.elysiumx2.browser.dnis.DnisPages.renderIrcWizard(darkMode, org.elysiumx2.browser.dnis.DnisGateway.IrcStatus(null, null, rt.ircHealth))
        webView.loadDataWithBaseURL("https://elysium.local/", loading, "text/html", "utf-8", pageUrl)
        Thread {
            if (action.isNotBlank()) {
                if (UriQuery.param(url, "token") == guard.token()) {
                    rt.handleAction(url)
                    rt.lastActionRejected = null
                } else {
                    rt.lastActionRejected = "invalid-token"
                }
            }
            val status = org.elysiumx2.browser.dnis.DnisGateway.ircContainerStatus()
            rt.ircHealth = status.health
            val html = org.elysiumx2.browser.dnis.DnisPages.renderIrcWizard(darkMode, status)
            runOnUiThread {
                handleDnisWizardNativeEffects()
                if (pageUrl == "elysium://irc") {
                    webView.loadDataWithBaseURL("https://elysium.local/", html, "text/html", "utf-8", pageUrl)
                }
            }
        }.apply { isDaemon = true }.start()
    }

    private fun setResultsPerPage(count: Int) {
        resultsPerPage = count
        getSharedPreferences("elysium_prefs", MODE_PRIVATE).edit().putInt("results_per_page", count).apply()
        applyTheme(darkMode, reloadInternal = true)
    }

    private fun fetchWithWwwFallback(
        url: String,
        method: String,
        headers: Map<String, String>,
        isMainFrame: Boolean,
    ): InterceptedResponse {
        return try {
            intercept.fetch(url, method, headers, pageUrl, isForMainFrame = isMainFrame)
        } catch (firstErr: Exception) {
            val host = hostOf(url)
            if (isMainFrame && method == "GET" && host != null && !host.startsWith("www.") && url.startsWith("https://")) {
                val wwwUrl = url.replaceFirst("https://$host", "https://www.$host")
                try {
                    intercept.fetch(wwwUrl, method, headers, pageUrl, isForMainFrame = true)
                } catch (_: Exception) {
                    throw firstErr
                }
            } else {
                throw firstErr
            }
        }
    }

    private fun applyTheme(nextDark: Boolean, reloadInternal: Boolean) {
        darkMode = nextDark
        getSharedPreferences("elysium_prefs", MODE_PRIVATE).edit().putString("theme", if (darkMode) "dark" else "light").apply()
        val bg = Color.parseColor(if (darkMode) "#121316" else "#FFFFFF")
        val surface = Color.parseColor(if (darkMode) "#1E1F24" else "#F8F9FA")
        val elevated = Color.parseColor(if (darkMode) "#282A31" else "#F1F3F4")
        val border = Color.parseColor(if (darkMode) "#343741" else "#DADCE0")
        val text = Color.parseColor(if (darkMode) "#F1F3F5" else "#202124")
        val muted = Color.parseColor(if (darkMode) "#9AA0A6" else "#5F6368")
        val accent = Color.parseColor(if (darkMode) "#4C8BF5" else "#1A73E8")
        val danger = Color.parseColor(if (darkMode) "#E5534B" else "#D93025")

        window.statusBarColor = surface
        window.navigationBarColor = bg
        findViewById<View>(R.id.rootContainer).setBackgroundColor(bg)
        findViewById<View>(R.id.toolbar).setBackgroundColor(surface)
        findViewById<View>(R.id.toolbarDivider).setBackgroundColor(border)
        val privatePurple = Color.parseColor("#7C3AED")
        findViewById<LinearLayout>(R.id.omniboxPill).background = pillDrawable(elevated, if (privateMode) privatePurple else border, 20f)
        findViewById<TextView>(R.id.privateBadge).apply {
            visibility = if (privateMode) View.VISIBLE else View.GONE
            background = pillDrawable(privatePurple, privatePurple, 10f)
            setTextColor(Color.WHITE)
        }
        omnibox.setTextColor(text)
        omnibox.setHintTextColor(muted)

        val toggleBtn = findViewById<Button>(R.id.themeToggle)
        toggleBtn.text = if (darkMode) "☀" else "🌙"
        toggleBtn.setTextColor(text)
        toggleBtn.background = pillDrawable(elevated, border, 18f)
        findViewById<ImageButton>(R.id.menu).setColorFilter(text)
        findViewById<ImageButton>(R.id.reload).setColorFilter(muted)
        for (id in searchingCaptionIds) findViewById<TextView>(id).setTextColor(text)

        findViewById<ScrollView>(R.id.vaultPanel).setBackgroundColor(surface)
        findViewById<TextView>(R.id.vaultStatus).setTextColor(text)
        findViewById<TextView>(R.id.vaultResult).setTextColor(accent)
        findViewById<TextView>(R.id.vaultEntries).setTextColor(muted)
        for (id in listOf(R.id.vaultMaster, R.id.vaultUrl, R.id.vaultPassword)) {
            findViewById<EditText>(id).apply {
                background = pillDrawable(elevated, border, 10f)
                setTextColor(text)
                setHintTextColor(muted)
            }
        }
        for (id in listOf(R.id.vaultCreate, R.id.vaultSave, R.id.vaultAutofill)) {
            styleButton(findViewById(id), accent, Color.WHITE, accent, 17f)
        }
        for (id in listOf(R.id.vaultUnlock, R.id.vaultLock, R.id.vaultLookup, R.id.vaultCopy)) {
            styleButton(findViewById(id), elevated, text, border, 17f)
        }
        styleButton(findViewById(R.id.vaultDelete), elevated, danger, border, 17f)
        styleButton(findViewById(R.id.vaultClose), Color.TRANSPARENT, muted, Color.TRANSPARENT, 16f)

        findViewById<ScrollView>(R.id.menuPanel).background = pillDrawable(surface, border, 14f)
        findViewById<TextView>(R.id.menuRppLabel).setTextColor(muted)
        findViewById<Button>(R.id.menuTheme).text = if (darkMode) "☀ Light Mode" else "🌙 Dark Mode"
        findViewById<Button>(R.id.menuSearchMode).text = if (mixScrapedEngines) "Mode: Mix Scraped Engines" else "Mode: ElysiumX² Only"
        findViewById<Button>(R.id.menuPrivateMode).text = if (privateMode) "Private Mode: On (No Disk Writes)" else "Private Mode: Off"
        findViewById<Button>(R.id.menuProxy).text = if (proxyRelaySpec.isNotBlank()) "Proxy Relay: Active" else "Proxy Relay: Off"
        findViewById<Button>(R.id.menuDevMode).text = if (developerMode) "Developer Mode: On" else "Developer Mode: Off"
        findViewById<Button>(R.id.menuSearch).visibility = if (developerMode) View.VISIBLE else View.GONE
        for ((id, value) in listOf(R.id.menuRpp10 to 10, R.id.menuRpp25 to 25, R.id.menuRpp50 to 50, R.id.menuRpp100 to 100)) {
            val selected = resultsPerPage == value
            styleButton(findViewById(id), if (selected) accent else elevated, if (selected) Color.WHITE else text, if (selected) accent else border, 10f)
        }
        for (id in listOf(R.id.back, R.id.forward, R.id.menuReload, R.id.menuHome, R.id.menuSearchMode, R.id.menuPrivateMode, R.id.menuWiki, R.id.menuTheme, R.id.menuVault, R.id.menuPqc, R.id.menuDnis, R.id.menuIrc, R.id.menuDns, R.id.menuShield, R.id.menuCookies, R.id.menuProxy, R.id.menuDevMode, R.id.menuSearch)) {
            styleButton(findViewById(id), elevated, text, border, 10f)
        }
        if (privateMode) {
            styleButton(findViewById(R.id.menuPrivateMode), privatePurple, Color.WHITE, privatePurple, 10f)
        }
        for (id in listOf(R.id.menuSearchMode, R.id.menuPrivateMode, R.id.menuWiki, R.id.menuTheme, R.id.menuVault, R.id.menuPqc, R.id.menuDnis, R.id.menuIrc, R.id.menuDns, R.id.menuShield, R.id.menuCookies, R.id.menuProxy, R.id.menuDevMode, R.id.menuSearch)) {
            styleMenuRow(findViewById(id))
        }

        if (reloadInternal && pageUrl.startsWith("elysium:")) {
            openInternal(pageUrl)
        }
    }

    private fun styleButton(button: Button, fill: Int, textColor: Int, stroke: Int, radiusDp: Float) {
        button.background = pillDrawable(fill, stroke, radiusDp)
        button.setTextColor(textColor)
        button.stateListAnimator = null
    }

    /** Keep the ⋮ dropdown inside the visible area (above the keyboard / nav bar) and scrollable. */
    private fun fitMenuPanel(menu: ScrollView) {
        val root = findViewById<View>(R.id.rootContainer)
        val density = resources.displayMetrics.density
        val apply = {
            val marginTop = (menu.layoutParams as? android.widget.FrameLayout.LayoutParams)?.topMargin ?: (56 * density).toInt()
            val available = root.height - marginTop - (12 * density).toInt()
            if (available > 0) {
                val container = findViewById<LinearLayout>(R.id.menuContainer)
                container.measure(
                    View.MeasureSpec.makeMeasureSpec(menu.layoutParams.width, View.MeasureSpec.EXACTLY),
                    View.MeasureSpec.makeMeasureSpec(0, View.MeasureSpec.UNSPECIFIED)
                )
                val desired = container.measuredHeight
                val lp = menu.layoutParams
                val target = if (desired > available) available else android.view.ViewGroup.LayoutParams.WRAP_CONTENT
                if (lp.height != target) {
                    lp.height = target
                    menu.layoutParams = lp
                }
            }
        }
        root.post { apply() }
        root.postDelayed({ apply() }, 250)
    }

    /** Dropdown rows: 13sp text, auto height (min 40dp), 12dp/10dp padding, vertically centered, no clipping. */
    private fun styleMenuRow(button: Button) {
        val density = resources.displayMetrics.density
        fun dp(v: Int) = (v * density).toInt()
        button.layoutParams = button.layoutParams.apply { height = android.view.ViewGroup.LayoutParams.WRAP_CONTENT }
        button.minHeight = dp(40)
        button.minimumHeight = dp(40)
        button.setTextSize(android.util.TypedValue.COMPLEX_UNIT_SP, 13f)
        button.includeFontPadding = false
        button.gravity = android.view.Gravity.CENTER_VERTICAL or android.view.Gravity.START
        button.setPadding(dp(12), dp(10), dp(12), dp(10))
        button.isSingleLine = false
        button.ellipsize = android.text.TextUtils.TruncateAt.END
        button.maxLines = 2
        button.setLineSpacing(0f, 1.35f)
    }

    private fun pillDrawable(fill: Int, stroke: Int, radiusDp: Float): GradientDrawable {
        val density = resources.displayMetrics.density
        return GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = radiusDp * density
            setColor(fill)
            if (stroke != Color.TRANSPARENT) setStroke((1f * density).toInt().coerceAtLeast(1), stroke)
        }
    }

    // ------------------------------------------------------------------ 100%-local predictive text
    private val predictionHandler = android.os.Handler(android.os.Looper.getMainLooper())
    private var predictionRunnable: Runnable? = null
    private val predictionExecutor = java.util.concurrent.Executors.newSingleThreadExecutor { r -> Thread(r, "elysium-predict").apply { isDaemon = true } }
    private val predictionSequence = AtomicLong(0L)
    @Volatile private var suppressPrediction = false
    private var currentPredictions: List<Prediction> = emptyList()

    private val predictionRowIds = intArrayOf(R.id.predictionRow0, R.id.predictionRow1, R.id.predictionRow2, R.id.predictionRow3, R.id.predictionRow4, R.id.predictionRow5)
    private val predictionTextIds = intArrayOf(R.id.predictionText0, R.id.predictionText1, R.id.predictionText2, R.id.predictionText3, R.id.predictionText4, R.id.predictionText5)
    private val predictionMetaIds = intArrayOf(R.id.predictionMeta0, R.id.predictionMeta1, R.id.predictionMeta2, R.id.predictionMeta3, R.id.predictionMeta4, R.id.predictionMeta5)
    private val predictionRefineIds = intArrayOf(R.id.predictionRefine0, R.id.predictionRefine1, R.id.predictionRefine2, R.id.predictionRefine3, R.id.predictionRefine4, R.id.predictionRefine5)

    private fun bindPredictiveText() {
        for (i in predictionRowIds.indices) {
            findViewById<LinearLayout>(predictionRowIds[i]).setOnClickListener {
                currentPredictions.getOrNull(i)?.let { p ->
                    hidePredictions()
                    navigate(p.text)
                }
            }
            findViewById<TextView>(predictionRefineIds[i]).setOnClickListener {
                currentPredictions.getOrNull(i)?.let { p ->
                    suppressPrediction = true
                    omnibox.setText(p.text)
                    omnibox.setSelection(omnibox.text.length)
                    suppressPrediction = false
                    schedulePredictions(p.text)
                }
            }
        }
        findViewById<TextView>(R.id.predictionInline).setOnClickListener {
            val typed = omnibox.text.toString()
            val inline = findViewById<TextView>(R.id.predictionInline).tag as? String
            if (!inline.isNullOrBlank()) {
                val refined = typed + inline
                suppressPrediction = true
                omnibox.setText(refined)
                omnibox.setSelection(omnibox.text.length)
                suppressPrediction = false
                schedulePredictions(refined)
            }
        }
        omnibox.addTextChangedListener(object : android.text.TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
            override fun afterTextChanged(e: android.text.Editable?) {
                if (suppressPrediction) return
                if (!omnibox.hasFocus()) { hidePredictions(); return }
                schedulePredictions(e?.toString().orEmpty())
            }
        })
        omnibox.setOnFocusChangeListener { _, hasFocus -> if (!hasFocus) hidePredictions() }
    }

    private fun schedulePredictions(text: String) {
        predictionRunnable?.let { predictionHandler.removeCallbacks(it) }
        val trimmed = text.trim()
        if (trimmed.isEmpty() || trimmed.startsWith("elysium:") || text.startsWith("http://") || text.startsWith("https://")) {
            hidePredictions()
            return
        }
        val seq = predictionSequence.incrementAndGet()
        val r = Runnable {
            val snapshot = text
            val priv = privateMode
            predictionExecutor.execute {
                val preds = try { PredictiveTextRuntime.engine.predict(snapshot, limit = 6, privateMode = priv) } catch (_: Exception) { emptyList() }
                runOnUiThread {
                    if (predictionSequence.get() == seq && omnibox.hasFocus() && omnibox.text.toString() == snapshot) renderPredictions(snapshot, preds)
                }
            }
        }
        predictionRunnable = r
        predictionHandler.postDelayed(r, 60L)
    }

    private fun renderPredictions(typed: String, preds: List<Prediction>) {
        val panel = findViewById<LinearLayout>(R.id.predictionPanel)
        currentPredictions = preds
        if (preds.isEmpty()) { panel.visibility = View.GONE; return }
        val text = Color.parseColor(if (darkMode) "#F1F3F5" else "#202124")
        val muted = Color.parseColor(if (darkMode) "#9AA0A6" else "#5F6368")
        val accent = Color.parseColor(if (darkMode) "#8AB4F8" else "#1A73E8")
        val surface = Color.parseColor(if (darkMode) "#1E1F24" else "#FFFFFF")
        val border = Color.parseColor(if (darkMode) "#2D3039" else "#E2E5E9")
        panel.background = pillDrawable(surface, border, 14f)
        val inline = findViewById<TextView>(R.id.predictionInline)
        val ghost = preds.firstOrNull { it.inlineSuffix.isNotEmpty() }
        if (ghost != null) {
            val span = android.text.SpannableString(typed.trim() + ghost.inlineSuffix)
            span.setSpan(android.text.style.ForegroundColorSpan(muted), 0, typed.trim().length.coerceAtMost(span.length), android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            span.setSpan(android.text.style.ForegroundColorSpan(accent), typed.trim().length.coerceAtMost(span.length), span.length, android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            inline.text = android.text.TextUtils.concat("Suggested: ", span)
            inline.tag = ghost.inlineSuffix
            inline.setTextColor(muted)
            inline.visibility = View.VISIBLE
        } else {
            inline.visibility = View.GONE
            inline.tag = null
        }
        val typedLower = typed.trim().lowercase()
        for (i in predictionRowIds.indices) {
            val row = findViewById<LinearLayout>(predictionRowIds[i])
            val p = preds.getOrNull(i)
            if (p == null) { row.visibility = View.GONE; continue }
            val tv = findViewById<TextView>(predictionTextIds[i])
            val display = p.text
            val sp = android.text.SpannableString(display)
            if (display.lowercase().startsWith(typedLower) && typedLower.isNotEmpty()) {
                sp.setSpan(android.text.style.StyleSpan(android.graphics.Typeface.BOLD), typedLower.length, display.length, android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            }
            tv.text = sp
            tv.setTextColor(text)
            val meta = findViewById<TextView>(predictionMetaIds[i])
            meta.text = when (p.type) {
                "url" -> p.sourceDomain ?: "site"
                "history" -> "history"
                "refinement" -> "refine"
                else -> p.sourceDomain ?: ""
            }
            meta.setTextColor(muted)
            findViewById<TextView>(predictionRefineIds[i]).setTextColor(accent)
            row.visibility = View.VISIBLE
        }
        panel.visibility = View.VISIBLE
    }

    private fun hidePredictions() {
        predictionSequence.incrementAndGet()
        predictionRunnable?.let { predictionHandler.removeCallbacks(it) }
        findViewById<LinearLayout>(R.id.predictionPanel).visibility = View.GONE
        currentPredictions = emptyList()
    }

    private fun recordLocalSearchHistory(query: String) {
        if (privateMode) return
        val q = query.trim()
        if (q.isEmpty() || q.startsWith("elysium:")) return
        Thread {
            try {
                PredictiveTextRuntime.engine.recordHistory(q, privateMode = privateMode)
                if (!Address.classify(q).let { it.startsWith("http") }) MetadataCorrelationEngine.recordSearchHistory(q, privateMode = privateMode)
            } catch (_: Exception) { }
        }.apply { isDaemon = true }.start()
    }

    private fun navigate(raw: String) {
        val trimmed = raw.trim()
        hidePredictions()
        recordLocalSearchHistory(trimmed)
        val next = Address.classify(trimmed)
        when {
            isIrcWizardUrl(next) -> {
                pendingBareDomainRaw = null
                pendingBareDomainUrl = null
                openIrcWizard(next)
            }
            org.elysiumx2.browser.dnis.DnisAddress.classifyInput(next) is org.elysiumx2.browser.dnis.AddressClassification.Node -> {
                pendingBareDomainRaw = null
                pendingBareDomainUrl = null
                openDnisAddress(next)
            }
            org.elysiumx2.browser.dnis.DnisAddress.classifyInput(next) is org.elysiumx2.browser.dnis.AddressClassification.BlockedInvalidNode -> {
                val blocked = org.elysiumx2.browser.dnis.DnisAddress.classifyInput(next) as org.elysiumx2.browser.dnis.AddressClassification.BlockedInvalidNode
                pendingBareDomainRaw = null
                pendingBareDomainUrl = null
                pageUrl = next
                omnibox.setText(next)
                refreshLock(next)
                renderDnisFavicon("red")
                webView.loadDataWithBaseURL(
                    "https://elysium.local/",
                    org.elysiumx2.browser.dnis.DnisPages.renderBlockedInvalidAddress(blocked.raw, blocked.reason, darkMode),
                    "text/html",
                    "utf-8",
                    next,
                )
            }
            next.startsWith("elysium:", ignoreCase = true) -> {
                pendingBareDomainRaw = null
                pendingBareDomainUrl = null
                openInternal(next)
            }
            next.startsWith("gopher://", ignoreCase = true) -> {
                pendingBareDomainRaw = null
                pendingBareDomainUrl = null
                openGopher(next)
            }
            else -> {
                searchGeneration.incrementAndGet()
                stopSearchIndicator()
                val cleaned = shield.stripTracking(next)
                if (Address.isBareDomain(trimmed)) {
                    pendingBareDomainRaw = trimmed
                    pendingBareDomainUrl = cleaned
                } else {
                    pendingBareDomainRaw = null
                    pendingBareDomainUrl = null
                }
                hostOf(cleaned)?.let { host -> Thread { dns.lookup(host, "race") }.start() }
                webView.loadUrl(cleaned)
            }
        }
    }

    private fun isDnisSchemeUrl(url: String): Boolean {
        val lower = url.trim().lowercase()
        return lower.startsWith("dnis://") || lower.startsWith("elysium-irc://") ||
            org.elysiumx2.browser.dnis.DnisAddress.parse(url) != null
    }

    /** Render the DNIS site favicon wrapped inside the verification padlock color ring (green only when verified, zero clearnet fetch). */
    private fun renderDnisFavicon(lockState: String) {
        val fav = findViewById<ImageView>(R.id.favicon)
        val ringColor = when (lockState) {
            "green" -> Color.parseColor("#1F8A3B")
            "amber" -> Color.parseColor("#C47B00")
            else -> Color.parseColor("#C62828")
        }
        val ring = GradientDrawable().apply {
            shape = GradientDrawable.OVAL
            setColor(Color.parseColor("#101318"))
            setStroke(5, ringColor)
        }
        fav.background = ring
        fav.setPadding(6, 6, 6, 6)
        fav.setImageResource(R.mipmap.ic_launcher)
        fav.visibility = View.VISIBLE
    }

    /**
     * DNIS: load a distributed address live from the local DNIS router at 127.0.0.1:17777
     * (/dnis/<id>/ or /dnis-irc/<id>/ for elysium-irc://). Fail-closed per Network ID only;
     * never falls back to clearnet DNS/IP.
     */
    private fun openDnisAddress(url: String) {
        val gen = searchGeneration.incrementAndGet()
        stopSearchIndicator()
        val parsed = org.elysiumx2.browser.dnis.DnisAddress.parse(url) ?: return
        pageUrl = parsed.displayUrl
        omnibox.setText(parsed.displayUrl)
        renderDnisFavicon("amber")
        refreshLock(pageUrl)
        val loading = InternalPages.renderLoadingSearch(parsed.displayUrl, "organic", darkMode)
        webView.loadDataWithBaseURL("https://elysium.local/", loading, "text/html", "utf-8", pageUrl)
        Thread {
            val gw = org.elysiumx2.browser.dnis.DnisGateway
            val verifyJson = gw.verifyNode(parsed.canonical)?.also {
                org.elysiumx2.browser.dnis.DnisRuntime.recordVerifyNode(parsed.canonical, it)
            }
            val load = gw.loadLive(parsed)
            val checks = if (load.state == org.elysiumx2.browser.dnis.DnisGateway.TargetState.FAIL_CLOSED) gw.routerChecks(parsed.canonical) else null
            var html = org.elysiumx2.browser.dnis.DnisPages.renderLiveDistributedAddress(load, checks, darkMode, developerMode, verifyJson)
            val resp = load.response
            if (load.state != org.elysiumx2.browser.dnis.DnisGateway.TargetState.FAIL_CLOSED && resp != null && resp.status in 300..399) {
                val loc = resp.header("location")
                html = org.elysiumx2.browser.dnis.DnisPages.renderLiveDistributedAddress(
                    load.copy(reason = "Redirect to " + (loc ?: "")), null, darkMode, developerMode, verifyJson,
                )
            }
            val padState = org.elysiumx2.browser.dnis.DnisRuntime.padlockFor(parsed).lockState
            runOnUiThread {
                if (searchGeneration.get() == gen) {
                    pageUrl = parsed.displayUrl
                    omnibox.setText(parsed.displayUrl)
                    renderDnisFavicon(padState)
                    refreshLock(pageUrl)
                    webView.loadDataWithBaseURL("https://elysium.local/", html, "text/html", "utf-8", pageUrl)
                }
            }
        }.apply { isDaemon = true }.start()
    }

    private fun openGopher(url: String) {
        val gen = searchGeneration.incrementAndGet()
        stopSearchIndicator()
        pageUrl = url
        omnibox.setText(url)
        refreshLock(url)
        val loading = InternalPages.renderLoadingSearch(url, "organic", darkMode)
        webView.loadDataWithBaseURL("https://elysium.local/", loading, "text/html", "utf-8", url)
        Thread {
            val html = try {
                val resp = GopherClient.fetch(url)
                for (doc in GopherClient.toDocuments(resp)) core.ingest(doc)
                PersistentIndex.save(indexFile, core.snapshotOrganicDocs())
                InternalPages.renderGopherResponse(resp, darkMode)
            } catch (err: Exception) {
                InternalPages.renderErrorPage(url, err.message ?: "Could not reach gopher host", darkMode)
            }
            runOnUiThread {
                if (searchGeneration.get() == gen) {
                    pageUrl = url
                    webView.loadDataWithBaseURL("https://elysium.local/", html, "text/html", "utf-8", url)
                }
            }
        }.apply { isDaemon = true }.start()
    }

    // ---- DNIS wizard export / clipboard (only reachable through T11-authorized elysium://dnis actions) ----
    private var pendingDnisExport: org.elysiumx2.browser.dnis.DnisWizard.ExportFile? = null

    private val dnisExportLauncher = registerForActivityResult(androidx.activity.result.contract.ActivityResultContracts.CreateDocument("*/*")) { uri ->
        val file = pendingDnisExport
        pendingDnisExport = null
        if (uri == null || file == null) {
            org.elysiumx2.browser.dnis.DnisRuntime.lastExportNote = "Export cancelled. Nothing was saved."
        } else {
            try {
                contentResolver.openOutputStream(uri, "wt")?.use { it.write(file.content.toByteArray(Charsets.UTF_8)) }
                    ?: throw java.io.IOException("Unable to open the chosen location")
                org.elysiumx2.browser.dnis.DnisRuntime.lastExportNote = "Saved " + file.filename + " to the location you chose."
            } catch (e: Exception) {
                org.elysiumx2.browser.dnis.DnisRuntime.lastExportNote = "Export failed: " + (e.message ?: "unknown error")
            }
        }
        if (pageUrl.startsWith("elysium://dnis")) openInternal("elysium://dnis")
    }

    private fun handleDnisWizardNativeEffects() {
        val rt = org.elysiumx2.browser.dnis.DnisRuntime
        rt.takePendingClipboardScript()?.let { script ->
            try {
                val cm = getSystemService(android.content.Context.CLIPBOARD_SERVICE) as android.content.ClipboardManager
                cm.setPrimaryClip(android.content.ClipData.newPlainText("ElysiumX2 DNIS Wizard Complete Script", script))
            } catch (_: Exception) {
            }
        }
        rt.takePendingExport()?.let { file ->
            pendingDnisExport = file
            try {
                dnisExportLauncher.launch(file.filename)
            } catch (e: Exception) {
                pendingDnisExport = null
                rt.lastExportNote = "Export failed: " + (e.message ?: "unknown error")
            }
        }
        if (rt.pendingStartInAppDaemon || rt.pendingStartInAppIrc) {
            rt.pendingStartInAppDaemon = false
            rt.pendingStartInAppIrc = false
            runCatching { org.elysiumx2.browser.dnis.DnisForegroundService.start(this) }
        }
        rt.takePendingTermuxScript()?.let { script ->
            launchTermuxRunCommand(script)
        }
        if (rt.pendingRequestBatteryUnrestricted) {
            rt.pendingRequestBatteryUnrestricted = false
            requestUnrestrictedBattery()
        }
        rt.takePendingOpenUrl()?.let { target ->
            navigate(target)
        }
        rt.takePendingPollTarget()?.let { target ->
            pollDaemonHealthAsync(target)
        }
        if (rt.scrollToWizardScript) {
            rt.scrollToWizardScript = false
            webView.postDelayed({
                try { webView.evaluateJavascript("(function(){var e=document.getElementById('wizard-complete-script');if(e){e.scrollIntoView();}})()", null) } catch (_: Exception) { }
            }, 400)
        }
    }

    private fun updateDnisEnvironmentFlags() {
        val rt = org.elysiumx2.browser.dnis.DnisRuntime
        try {
            val cm = getSystemService(android.content.Context.CONNECTIVITY_SERVICE) as? android.net.ConnectivityManager
            val active = cm?.activeNetwork
            val caps = active?.let { cm.getNetworkCapabilities(it) }
            rt.vpnActive = caps?.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN) == true
            rt.proxyActive = cm?.defaultProxy != null || !System.getProperty("http.proxyHost").isNullOrBlank()
        } catch (_: Exception) { }
        rt.termuxInstalled = try {
            packageManager.getPackageInfo("com.termux", 0)
            true
        } catch (_: Exception) { false }
        rt.batteryUnrestricted = try {
            val pm = getSystemService(android.content.Context.POWER_SERVICE) as? android.os.PowerManager
            pm?.isIgnoringBatteryOptimizations(packageName) == true
        } catch (_: Exception) { false }
    }

    private fun requestUnrestrictedBattery() {
        try {
            val intent = android.content.Intent(
                android.provider.Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                android.net.Uri.parse("package:" + packageName),
            )
            startActivity(intent)
        } catch (_: Exception) {
            runCatching { startActivity(android.content.Intent(android.provider.Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)) }
        }
    }

    private fun launchTermuxRunCommand(script: String) {
        val rt = org.elysiumx2.browser.dnis.DnisRuntime
        if (!rt.termuxInstalled) {
            rt.daemonStatusNote = "Termux is not installed. Install Termux and Termux:Boot from F-Droid, or use the built-in Run Daemon (in-app)."
            return
        }
        try {
            val intent = android.content.Intent("com.termux.RUN_COMMAND").apply {
                setClassName("com.termux", "com.termux.app.RunCommandService")
                putExtra("com.termux.RUN_COMMAND_PATH", "/data/data/com.termux/files/usr/bin/bash")
                putExtra("com.termux.RUN_COMMAND_ARGUMENTS", arrayOf("-lc", script))
                putExtra("com.termux.RUN_COMMAND_WORKDIR", "/data/data/com.termux/files/home")
                putExtra("com.termux.RUN_COMMAND_BACKGROUND", false)
            }
            if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O) {
                startForegroundService(intent)
            } else {
                startService(intent)
            }
        } catch (e: Exception) {
            rt.daemonStatusNote = "Termux RUN_COMMAND requires allow-external-apps=true in ~/.termux/termux.properties (" + (e.message ?: "blocked") + "). Use Export install.sh or Copy script as fallback."
        }
    }

    private fun pollDaemonHealthAsync(target: String) {
        Thread {
            val rt = org.elysiumx2.browser.dnis.DnisRuntime
            for (attempt in 1..10) {
                val h = if (target == "irc") rt.probeIrcHealth() else rt.probeDnisHealth()
                if (h.ok) {
                    if (target != "irc") rt.zkDiscoverable = org.elysiumx2.browser.dnis.DnisGateway.getDiscoverability()
                    val status = if (target == "irc") org.elysiumx2.browser.dnis.DnisGateway.ircContainerStatus() else null
                    runOnUiThread {
                        if (target == "irc" && pageUrl.startsWith("elysium://irc")) {
                            webView.loadDataWithBaseURL("https://elysium.local/", org.elysiumx2.browser.dnis.DnisPages.renderIrcWizard(darkMode, status!!), "text/html", "utf-8", pageUrl)
                        } else if (target != "irc" && pageUrl.startsWith("elysium://dnis")) {
                            webView.loadDataWithBaseURL("https://elysium.local/", org.elysiumx2.browser.dnis.DnisPages.renderOnboarding(darkMode, developerMode = developerMode), "text/html", "utf-8", pageUrl)
                        }
                    }
                    return@Thread
                }
                try { Thread.sleep(1500) } catch (_: InterruptedException) { return@Thread }
            }
        }.apply { isDaemon = true }.start()
    }

    private fun openInternal(
        url: String,
        dnisSource: org.elysiumx2.browser.dnis.DnisActionGuard.Source = org.elysiumx2.browser.dnis.DnisActionGuard.Source(userInitiated = true),
    ) {
        val gen = searchGeneration.incrementAndGet()
        pageUrl = url
        if (url.startsWith("elysium://dnis")) {
            updateDnisEnvironmentFlags()
            omnibox.setText("elysium://dnis")
            refreshLock(url)
            findViewById<ImageView>(R.id.favicon).apply { setImageDrawable(null); visibility = View.GONE }
            val immediateHtml = org.elysiumx2.browser.dnis.DnisPages.renderOnboarding(darkMode, developerMode = developerMode)
            webView.loadDataWithBaseURL("https://elysium.local/", immediateHtml, "text/html", "utf-8", url)
            Thread {
                org.elysiumx2.browser.dnis.DnisActionGuard.applyIfAuthorized(url, dnisSource)
                org.elysiumx2.browser.dnis.DnisRuntime.refreshGatewayState()
                val updatedHtml = org.elysiumx2.browser.dnis.DnisPages.renderOnboarding(darkMode, developerMode = developerMode)
                runOnUiThread {
                    handleDnisWizardNativeEffects()
                    if (pageUrl.startsWith("elysium://dnis")) {
                        webView.loadDataWithBaseURL("https://elysium.local/", updatedHtml, "text/html", "utf-8", url)
                    }
                }
            }.apply { isDaemon = true }.start()
            return
        }
        omnibox.setText(if (url.startsWith("elysium://search")) UriQuery.param(url, "q").ifBlank { "" } else if (url == "elysium://newtab") "" else url)
        refreshLock(url)
        findViewById<ImageView>(R.id.favicon).apply { setImageDrawable(null); visibility = View.GONE }
        if (url.contains("elysium://search") && UriQuery.param(url, "q").isNotBlank()) {
            val query = UriQuery.param(url, "q")
            lastSearchQuery = query
            val tab = UriQuery.param(url, "tab").lowercase().takeIf { it == "compare" } ?: "organic"
            val page = UriQuery.param(url, "page").toIntOrNull()?.coerceAtLeast(1) ?: 1
            val needsScrape = tab == "compare" || mixScrapedEngines
            val loadingHtml = InternalPages.renderLoadingSearch(query, tab, darkMode)
            startSearchIndicator(gen)
            webView.loadDataWithBaseURL("https://elysium.local/", loadingHtml, "text/html", "utf-8", url)
            Thread {
              try {
                if (tab == "organic" || mixScrapedEngines) {
                    // Live query-driven ElysiumX² organic web scouring + outbound link crawling — ZERO search-engine scraping!
                    OrganicCrawler.crawlForQuery(query, core, indexFile, deepCrawl = page > 1 || UriQuery.param(url, "deep") == "1", privateMode = privateMode)
                }
                if (needsScrape) {
                    LiveSearch.runEphemeral(query, dns)
                }
                val html = InternalPages.render(url, shield, dns, core, darkMode, searchPrefs())
                runOnUiThread {
                    if (searchGeneration.get() == gen) {
                        pageUrl = url
                        webView.loadDataWithBaseURL("https://elysium.local/", html, "text/html", "utf-8", url)
                        finishSearchIndicator(gen)
                    }
                }
              } catch (err: Exception) {
                Log.w("ElysiumX2", "Search failed for $query", err)
                runOnUiThread {
                    if (searchGeneration.get() == gen) {
                        webView.loadDataWithBaseURL("https://elysium.local/", InternalPages.renderErrorPage(url, err.message ?: "Search failed", darkMode), "text/html", "utf-8", url)
                        finishSearchIndicator(gen)
                    }
                }
              }
            }.apply { isDaemon = true }.start()
            return
        }
        stopSearchIndicator()
        webView.loadDataWithBaseURL("https://elysium.local/", InternalPages.render(url, shield, dns, core, darkMode, searchPrefs()), "text/html", "utf-8", url)
    }

    // ---- Top-left eX² search-loading indicator (spinning icon + tiny "crawling" with 3 bouncing dots) ----

    private val searchingDotIds = intArrayOf(R.id.searchingDot1, R.id.searchingDot2, R.id.searchingDot3)
    private val searchingCaptionIds = intArrayOf(R.id.searchingWord, R.id.searchingDot1, R.id.searchingDot2, R.id.searchingDot3)

    private fun dotBounceAnimators(dot: TextView, delayMs: Long): List<android.animation.ObjectAnimator> {
        val bounceUpPx = -SearchLoadingIndicator.DOT_BOUNCE_HEIGHT_DP * resources.displayMetrics.density
        val bounce = android.animation.ObjectAnimator.ofFloat(dot, View.TRANSLATION_Y, 0f, bounceUpPx, 0f)
        val pulse = android.animation.ObjectAnimator.ofFloat(
            dot, View.ALPHA, SearchLoadingIndicator.DOT_ALPHA_MIN, SearchLoadingIndicator.DOT_ALPHA_MAX, SearchLoadingIndicator.DOT_ALPHA_MIN,
        )
        return listOf(bounce, pulse).onEach { animator ->
            animator.duration = SearchLoadingIndicator.DOT_BOUNCE_DURATION_MS
            animator.startDelay = delayMs
            animator.repeatCount = android.animation.ValueAnimator.INFINITE
            animator.repeatMode = android.animation.ValueAnimator.RESTART
            animator.interpolator = android.view.animation.AccelerateDecelerateInterpolator()
        }
    }

    private fun startSearchIndicator(generation: Long) {
        val icon = findViewById<ImageButton>(R.id.home)
        val label = findViewById<LinearLayout>(R.id.searchingLabel)
        searchIndicatorState.start(generation)
        label.visibility = View.VISIBLE
        icon.contentDescription = "Searching"
        val dotsAlreadyBouncing = searchDotAnimators.isNotEmpty() && searchDotAnimators.all { it.isStarted }
        if (!dotsAlreadyBouncing) {
            stopDotAnimators()
            for ((index, id) in searchingDotIds.withIndex()) {
                val dot = findViewById<TextView>(id)
                dot.translationY = 0f
                dot.alpha = SearchLoadingIndicator.DOT_ALPHA_MIN
                for (animator in dotBounceAnimators(dot, SearchLoadingIndicator.DOT_STAGGER_DELAYS_MS[index])) {
                    searchDotAnimators.add(animator)
                    animator.start()
                }
            }
        }
        val running = searchSpinAnimator
        if (running == null || !running.isRunning) {
            searchSpinAnimator?.cancel()
            icon.rotation = 0f
            searchSpinAnimator = android.animation.ObjectAnimator.ofFloat(icon, View.ROTATION, 0f, 360f).apply {
                duration = SearchLoadingIndicator.SPIN_DURATION_MS
                repeatCount = android.animation.ValueAnimator.INFINITE
                repeatMode = android.animation.ValueAnimator.RESTART
                interpolator = android.view.animation.LinearInterpolator()
                start()
            }
        }
    }

    private fun finishSearchIndicator(generation: Long) {
        if (searchIndicatorState.finish(generation)) stopSearchIndicatorViews()
    }

    private fun stopSearchIndicator() {
        if (!searchIndicatorState.searching && searchSpinAnimator == null) return
        searchIndicatorState.reset()
        stopSearchIndicatorViews()
    }

    private fun stopDotAnimators() {
        for (animator in searchDotAnimators) {
            animator.cancel()
        }
        searchDotAnimators.clear()
        for (id in searchingDotIds) {
            findViewById<TextView>(id).apply {
                translationY = 0f
                alpha = 1f
            }
        }
    }

    private fun stopSearchIndicatorViews() {
        stopDotAnimators()
        searchSpinAnimator?.cancel()
        searchSpinAnimator = null
        findViewById<ImageButton>(R.id.home).apply {
            rotation = 0f
            contentDescription = "Home"
        }
        findViewById<LinearLayout>(R.id.searchingLabel).visibility = View.INVISIBLE
    }

    override fun onDestroy() {
        stopSearchIndicator()
        stopDotAnimators()
        super.onDestroy()
    }

    private fun refreshLock(url: String) {
        val button = findViewById<ImageButton>(R.id.lock)
        org.elysiumx2.browser.dnis.DnisAddress.parse(url)?.let { parsed ->
            val pad = org.elysiumx2.browser.dnis.DnisRuntime.padlockFor(parsed)
            button.visibility = View.VISIBLE
            button.background = GradientDrawable().apply {
                shape = GradientDrawable.OVAL
                setColor(
                    when (pad.lockState) {
                        "green" -> Color.parseColor("#1F8A3B")
                        "amber" -> Color.parseColor("#C47B00")
                        else -> Color.parseColor("#C62828")
                    },
                )
            }
            return
        }
        val host = hostOf(url)
        if (!url.startsWith("https://") || host == null || host == "elysium.local") {
            button.visibility = View.GONE
            return
        }
        val inspection = WrapRuntime.inspection(host, PqcRuntime.sessions[host])
        button.visibility = View.VISIBLE
        val color = when (inspection.lock) {
            "green" -> Color.parseColor("#1F8A3B")
            "red" -> Color.parseColor("#C62828")
            "amber" -> Color.parseColor("#C47B00")
            else -> Color.parseColor("#800000")
        }
        button.background = GradientDrawable().apply {
            shape = GradientDrawable.OVAL
            setColor(color)
        }
    }

    private fun showLock() {
        org.elysiumx2.browser.dnis.DnisAddress.parse(pageUrl)?.let { parsed ->
            val pad = org.elysiumx2.browser.dnis.DnisRuntime.padlockFor(parsed)
            val vn = org.elysiumx2.browser.dnis.DnisRuntime.verifyNodeFor(parsed.canonical)
            val statusLabel = when (pad.lockState) {
                "green" -> "Verified"
                "red" -> "Blocked for this node only"
                else -> "Not verified"
            }
            val role = vn?.optString("containerRole", "")?.takeIf { it.isNotBlank() && it != "null" }
            val mode = vn?.optString("containerMode", "")?.takeIf { it.isNotBlank() && it != "null" }
            val roleLine = if (role != null && mode != null) "$role / $mode" else "node"
            val msg = buildString {
                append("Address: ").append(parsed.displayAddress).append("\n")
                append("Status: ").append(statusLabel).append("\n")
                append("Padlock: ").append(pad.lockState.uppercase()).append("\n")
                append("Role / Mode: ").append(roleLine)
                if (developerMode) {
                    append("\n\n--- Developer Mode: 10-Step Verification ---\n")
                    val steps = vn?.optJSONObject("steps")
                    val order = listOf("normalization", "networkId", "identityBinding", "mlDsa", "zkLiveness", "role", "lease", "garlicPath", "padlock", "failClosedScope")
                    if (steps != null) {
                        for (k in order) {
                            val s = steps.optJSONObject(k) ?: continue
                            val st = if (s.optBoolean("passed", false)) "PASS" else s.optString("status", "FAIL").uppercase()
                            append(k).append(": ").append(st).append(" — ").append(s.optString("summary", "")).append("\n")
                        }
                    } else {
                        val c = pad.checks
                        append("ECDSA P-384: ").append(if (c.ecdsaP384Valid) "PASS" else "FAIL").append("\n")
                        append("Hybrid Ed25519 + ML-DSA-65: ").append(if (c.hybridBindingValid) "PASS" else "FAIL").append("\n")
                        append("Dual-matched PCH: ").append(if (c.dualMatchValid) "PASS" else "FAIL").append("\n")
                        append("IC pin: ").append(if (c.icPinValid) "PASS" else "FAIL").append("\n")
                        append("Validity window: ").append(if (c.timeWindowValid) "PASS" else "FAIL").append("\n")
                        append("ZK rollup settled: ").append(if (c.zkRollupSettled) "PASS" else "UNVERIFIED").append("\n")
                        append("Genesis Leaf 0 root: ").append(if (c.genesisRootValid) "PASS" else "FAIL")
                    }
                } else {
                    append("\n\nEnable Developer Mode in ⋮ menu for the 10 verification rows.")
                }
            }
            AlertDialog.Builder(this)
                .setTitle("DNIS Security · " + parsed.canonical)
                .setMessage(msg)
                .setNeutralButton("DNIS & BusyBox") { _, _ -> openInternal("elysium://dnis") }
                .setPositiveButton("OK", null)
                .show()
            return
        }
        val host = hostOf(pageUrl) ?: return
        val inspection = WrapRuntime.inspection(host, PqcRuntime.sessions[host])
        val message = buildString {
            append(inspection.title).append("\n")
            if (!inspection.badge.isNullOrBlank()) append(inspection.badge).append("\n\n")
            append("TLS: ").append(inspection.tlsVersion)
            if (developerMode) {
                append("\n\nLeaf certificate fingerprint (pk_TLS SHA3-256): ").append(inspection.fingerprint).append("\n")
                append("Protocol: ").append(inspection.protocolVersion ?: "n/a").append("\n")
                append("Tier 1: ").append(inspection.algSuite ?: "n/a").append(" · zk-challenge ").append(inspection.zkChallenge ?: inspection.zkPok ?: "n/a").append("\n")
                append("Tier 2: ").append(inspection.matchedIp ?: "n/a")
                if (inspection.matchedPort != null) append(":").append(inspection.matchedPort)
                append(" · ep_sha3 ").append(inspection.epSha3 ?: "n/a")
                append(" · quorum ").append(inspection.dnsQuorum ?: "n/a").append("\n")
                append("Tier 3: ").append(inspection.ipfsLock ?: "Not Enabled")
                if (!inspection.ipfsCid.isNullOrBlank()) append(" · ").append(inspection.ipfsCid)
                if (inspection.ipfsEpoch != null) append(" · epoch ").append(inspection.ipfsEpoch)
                append("\nK_sess suite: ").append(inspection.suite ?: "none")
            } else {
                append("\n\nEnable Developer Mode in ⋮ menu for cryptographic handshake diagnostics.")
            }
            // T10: make a native POST form submission that bypasses the PQC tunnel visible.
            CookieProtection.postBypassNotice(host)?.let { append("\n\n").append(it) }
        }
        AlertDialog.Builder(this)
            .setTitle("Connection Security · $host")
            .setMessage(message)
            .setPositiveButton("OK", null)
            .show()
    }

    private fun showProxyDialog() {
        val input = EditText(this).apply {
            hint = "socks5://127.0.0.1:9050 or http://host:port (blank = off)"
            setText(proxyRelaySpec)
            isSingleLine = true
        }
        AlertDialog.Builder(this)
            .setTitle("Proxy / Relay for Search & Scrape")
            .setMessage("Optional SOCKS5 or HTTP proxy applied to Organic crawler and Web Compare requests. Leave blank to disable.")
            .setView(input)
            .setPositiveButton("Save") { _, _ ->
                val spec = input.text.toString().trim()
                if (PrivacyNetwork.configureProxy(spec)) {
                    proxyRelaySpec = spec
                    getSharedPreferences("elysium_prefs", MODE_PRIVATE).edit().putString("proxy_relay", spec).apply()
                    applyTheme(darkMode, reloadInternal = false)
                }
            }
            .setNeutralButton("Clear") { _, _ ->
                PrivacyNetwork.configureProxy("")
                proxyRelaySpec = ""
                getSharedPreferences("elysium_prefs", MODE_PRIVATE).edit().remove("proxy_relay").apply()
                applyTheme(darkMode, reloadInternal = false)
            }
            .setNegativeButton("Cancel", null)
            .show()
    }
    private fun hostOf(url: String): String? = HeaderSanitizer.hostOf(url)

    private fun copyCoreAssets(): File {
        val dir = File(filesDir, "core")
        dir.mkdirs()
        for (name in listOf("corpus.json", "facts.json", "gopher.json", "seeds.json", "blocklist.json")) {
            val out = File(dir, name)
            if (!out.exists()) {
                assets.open("core/$name").use { input -> out.outputStream().use { input.copyTo(it) } }
            }
        }
        return dir
    }

    private fun toggleVault() {
        val panel = findViewById<ScrollView>(R.id.vaultPanel)
        val open = panel.visibility != View.VISIBLE
        panel.visibility = if (open) View.VISIBLE else View.GONE
        if (open) {
            if (pageUrl.startsWith("http://") || pageUrl.startsWith("https://")) {
                findViewById<EditText>(R.id.vaultUrl).setText(pageUrl)
            }
            refreshVault()
        }
    }

    private fun bindVault() {
        findViewById<Button>(R.id.vaultClose).setOnClickListener {
            findViewById<ScrollView>(R.id.vaultPanel).visibility = View.GONE
        }
        findViewById<Button>(R.id.vaultCreate).setOnClickListener {
            try {
                vault.create(findViewById<EditText>(R.id.vaultMaster).text.toString())
                refreshVault("Vault created")
            } catch (error: Exception) {
                refreshVault(error.message ?: "create failed")
            }
        }
        findViewById<Button>(R.id.vaultUnlock).setOnClickListener {
            try {
                vault.unlock(findViewById<EditText>(R.id.vaultMaster).text.toString())
                refreshVault("Unlocked")
            } catch (error: Exception) {
                refreshVault(error.message ?: "unlock failed")
            }
        }
        findViewById<Button>(R.id.vaultLock).setOnClickListener {
            vault.lock()
            recoveredPassword = ""
            recoveredOrigin = ""
            findViewById<TextView>(R.id.vaultResult).text = ""
            refreshVault("Locked")
        }
        findViewById<Button>(R.id.vaultSave).setOnClickListener {
            try {
                vault.saveDerived(
                    findViewById<EditText>(R.id.vaultUrl).text.toString(),
                    findViewById<EditText>(R.id.vaultPassword).text.toString(),
                )
                refreshVault("Saved")
            } catch (error: Exception) {
                refreshVault(error.message ?: "save failed")
            }
        }
        findViewById<Button>(R.id.vaultLookup).setOnClickListener {
            val requestedUrl = findViewById<EditText>(R.id.vaultUrl).text.toString()
            val entry = try { vault.lookup(requestedUrl) } catch (_: Exception) { null }
            recoveredPassword = entry?.password ?: ""
            recoveredOrigin = entry?.origin ?: ""
            findViewById<TextView>(R.id.vaultResult).text = entry?.password ?: "No entry"
        }
        findViewById<Button>(R.id.vaultCopy).setOnClickListener {
            if (recoveredPassword.isEmpty()) return@setOnClickListener
            val clipboard = getSystemService(CLIPBOARD_SERVICE) as ClipboardManager
            clipboard.setPrimaryClip(ClipData.newPlainText("site password", recoveredPassword))
            refreshVault("Copied site password")
        }
        findViewById<Button>(R.id.vaultDelete).setOnClickListener {
            try {
                vault.remove(findViewById<EditText>(R.id.vaultUrl).text.toString())
                recoveredPassword = ""
                recoveredOrigin = ""
                findViewById<TextView>(R.id.vaultResult).text = ""
                refreshVault("Deleted")
            } catch (error: Exception) {
                refreshVault(error.message ?: "delete failed")
            }
        }
        findViewById<Button>(R.id.vaultAutofill).setOnClickListener {
            if (recoveredPassword.isEmpty()) return@setOnClickListener
            val targetVaultUrl = recoveredOrigin.ifBlank { findViewById<EditText>(R.id.vaultUrl).text.toString() }
            if (!WebViewSecurityPolicy.canAutofillVault(targetVaultUrl, pageUrl)) {
                refreshVault("Autofill blocked: HTTPS exact-origin match required")
                return@setOnClickListener
            }
            val escaped = recoveredPassword.replace("\\", "\\\\").replace("'", "\\'")
            webView.evaluateJavascript(
                "document.querySelectorAll('input[type=password]').forEach(function(el){el.value='$escaped';el.dispatchEvent(new Event('input',{bubbles:true}));});",
                null,
            )
            refreshVault("Filled password fields")
        }
    }

    private fun refreshVault(message: String? = null) {
        val status = when {
            !vault.exists -> "No vault yet"
            vault.locked -> "Vault locked"
            else -> "Vault unlocked"
        }
        findViewById<TextView>(R.id.vaultStatus).text = if (message == null) status else "$status · $message"
        findViewById<TextView>(R.id.vaultEntries).text = vault.list().joinToString("\n") { it.origin }.ifBlank { "No saved sites" }
    }
}

