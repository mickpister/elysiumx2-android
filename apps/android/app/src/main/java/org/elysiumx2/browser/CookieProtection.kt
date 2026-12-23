package org.elysiumx2.browser

import android.webkit.CookieManager
import org.elysiumx2.browser.pqc.PqcRuntime
import org.json.JSONObject
import java.net.URI

object CookieProtection {
    fun sealAndClear(url: String) {
        val host = HeaderSanitizer.hostOf(url) ?: return
        val session = PqcRuntime.sessions[host] ?: return
        if (session.state != "ACTIVE") return
        val manager = try { CookieManager.getInstance() } catch (_: Exception) { return }
        val raw = manager.getCookie(url) ?: return
        val origin = originOf(url, host)
        for (part in raw.split(";")) {
            val pair = part.trim().split("=", limit = 2)
            if (pair.size == 2 && pair[0].isNotBlank()) {
                session.sealCookie(origin, pair[0].trim(), pair[1].trim())
            }
        }
        manager.removeAllCookies(null)
    }

    /** Splits a Cookie request header ("a=1; b=2") into ordered name/value pairs, skipping malformed parts. */
    fun parseCookieHeader(header: String?): List<Pair<String, String>> {
        if (header.isNullOrBlank()) return emptyList()
        val out = mutableListOf<Pair<String, String>>()
        for (part in header.split(";")) {
            val pair = part.trim().split("=", limit = 2)
            if (pair.size == 2 && pair[0].isNotBlank()) out += pair[0].trim() to pair[1].trim()
        }
        return out
    }

    fun isInternalOrigin(url: String?): Boolean {
        if (url.isNullOrBlank()) return false
        val lower = url.trim().lowercase()
        return lower.startsWith("elysium:") || lower.startsWith("https://elysium.local")
    }

    fun isAllowedBridgeRequest(requestUrl: String, pageUrl: String?): Boolean {
        if (pageUrl.isNullOrBlank()) return false
        if (isInternalOrigin(pageUrl)) return true
        return try {
            val req = URI(requestUrl)
            val page = URI(pageUrl)
            val reqScheme = req.scheme?.lowercase() ?: return false
            val pageScheme = page.scheme?.lowercase() ?: return false
            if (reqScheme != "http" && reqScheme != "https") return false
            val reqHost = req.host?.lowercase() ?: return false
            val pageHost = page.host?.lowercase() ?: return false
            val reqPort = effectivePort(reqScheme, req.port)
            val pagePort = effectivePort(pageScheme, page.port)
            reqScheme == pageScheme && reqHost == pageHost && reqPort == pagePort
        } catch (_: Exception) {
            false
        }
    }

    private fun effectivePort(scheme: String, port: Int): Int =
        if (port > 0) port else if (scheme == "https") 443 else 80

    fun bridgeScript(): String = """
        (function() {
          if (window.__elysiumBridgeInstalled) return;
          window.__elysiumBridgeInstalled = true;
          function sameOrigin(url) {
            try {
              var resolved = new URL(url, location.href);
              return resolved.origin === location.origin;
            } catch (e) {
              return false;
            }
          }
          function send(url, method, headers, body) {
            var resolved = new URL(url, location.href).toString();
            var raw = ElysiumNative.request(resolved, method || 'GET', JSON.stringify(headers || {}), body || '');
            return JSON.parse(raw);
          }
          var origFetch = window.fetch;
          if (origFetch) {
            window.fetch = function(input, init) {
              var url = typeof input === 'string' ? input : (input && input.url) || '';
              var method = ((init && init.method) || (input && input.method) || 'GET').toUpperCase();
              if (method === 'GET' || method === 'HEAD' || !sameOrigin(url)) return origFetch.apply(this, arguments);
              try {
                var headers = {};
                if (init && init.headers) {
                  if (typeof init.headers.forEach === 'function') init.headers.forEach(function(v, k) { headers[k] = v; });
                  else Object.assign(headers, init.headers);
                }
                var body = typeof (init && init.body) === 'string' ? init.body : '';
                var result = send(url, method, headers, body);
                return Promise.resolve(new Response(result.body, { status: result.status, headers: result.headers }));
              } catch (err) {
                return origFetch.apply(this, arguments);
              }
            };
          }
          var openXhr = XMLHttpRequest.prototype.open;
          var sendXhr = XMLHttpRequest.prototype.send;
          XMLHttpRequest.prototype.open = function(method, url) {
            this.__elysiumMethod = (method || 'GET').toUpperCase();
            this.__elysiumUrl = url;
            return openXhr.apply(this, arguments);
          };
          XMLHttpRequest.prototype.send = function(body) {
            if (!this.__elysiumMethod || this.__elysiumMethod === 'GET' || this.__elysiumMethod === 'HEAD' || !sameOrigin(this.__elysiumUrl)) {
              return sendXhr.apply(this, arguments);
            }
            try {
              var result = send(this.__elysiumUrl, this.__elysiumMethod, {}, typeof body === 'string' ? body : '');
              Object.defineProperty(this, 'status', { value: result.status });
              Object.defineProperty(this, 'responseText', { value: result.body });
              Object.defineProperty(this, 'response', { value: result.body });
              Object.defineProperty(this, 'readyState', { value: 4 });
              if (typeof this.onreadystatechange === 'function') this.onreadystatechange();
              if (typeof this.onload === 'function') this.onload();
            } catch (err) {
              return sendXhr.apply(this, arguments);
            }
          };
          document.addEventListener('submit', function(event) {
            var form = event.target;
            if (!form || !form.action) return;
            var method = (form.method || 'GET').toUpperCase();
            if (method === 'GET' || !sameOrigin(form.action)) return;
            event.preventDefault();
            var body = new URLSearchParams(new FormData(form)).toString();
            var result = send(form.action, method, { 'Content-Type': 'application/x-www-form-urlencoded' }, body);
            document.open();
            document.write(result.body);
            document.close();
          }, true);
        })();
    """.trimIndent()

    fun requestJson(intercept: InterceptClient, url: String, method: String, headersJson: String, body: String, pageUrl: String): String {
        if (!isAllowedBridgeRequest(url, pageUrl)) {
            return JSONObject()
                .put("status", 403)
                .put("body", "Cross-origin native bridge request blocked")
                .put("headers", JSONObject())
                .toString()
        }
        val headers = mutableMapOf<String, String>()
        if (headersJson.isNotBlank()) {
            val parsed = JSONObject(headersJson)
            for (key in parsed.keys()) headers[key] = parsed.getString(key)
        }
        val fetched = intercept.fetch(url, method, headers, pageUrl, body.toByteArray(Charsets.UTF_8))
        sealAndClear(fetched.finalUrl.ifBlank { url })
        val out = JSONObject()
        out.put("status", fetched.status)
        out.put("body", String(fetched.body, Charsets.UTF_8))
        val headerJson = JSONObject()
        for ((key, value) in fetched.headers) headerJson.put(key, value)
        out.put("headers", headerJson)
        return out.toString()
    }

    private fun originOf(url: String, host: String): String {
        val scheme = try { URI(url).scheme ?: "https" } catch (_: Exception) { "https" }
        return "$scheme://$host"
    }
}
