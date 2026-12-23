import {
  describeElysium,
  getSearchEngine,
  lastLiveReport,
  lastSearchResult,
  LOGO_DATA_URI,
  recordResultFeedback,
  runSearch,
  runSearchAsync,
  type DnsEngine,
  type ShieldEngine,
} from "@elysiumx2/core";

const ICON = LOGO_DATA_URI;

function shell(title: string, body: string, home = false): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8"/>
  <title>${title}</title>
  <link rel="icon" href="${ICON}"/>
  <style>
    :root { color-scheme: dark; }
    body { margin: 0; font: 15px/1.5 "Segoe UI", sans-serif; background: #07090f; color: #e8eefc; }
    header { display: flex; gap: 12px; align-items: center; padding: 18px 24px; border-bottom: 1px solid #1c2740; }
    header img, .hero img { width: 72px; height: 72px; }
    h1 { font-size: 28px; margin: 0; }
    main { padding: 24px; max-width: 980px; margin: 0 auto; overflow-x: auto; }
    table { display: block; overflow-x: auto; }
    .home { min-height: 70vh; display: flex; flex-direction: column; align-items: center; justify-content: center; text-align: center; gap: 10px; }
    .pill { display: flex; width: min(640px, 92vw); background: #10182a; border: 1px solid #2b3d66; border-radius: 28px; padding: 6px 8px 6px 16px; }
    .pill input { flex: 1; border: 0; background: transparent; color: inherit; outline: none; font-size: 16px; }
    .pill button, button { padding: 10px 16px; border: 0; border-radius: 18px; background: #3d7dff; color: white; cursor: pointer; }
    a { color: #8ec8ff; }
    .card { background: #10182a; border: 1px solid #223154; border-radius: 12px; padding: 14px 16px; margin: 10px 0; text-align: left; }
    .muted { color: #9aabc8; }
    input, select { font: inherit; }
    table { width: 100%; border-collapse: collapse; }
    td, th { text-align: left; padding: 6px 8px; border-bottom: 1px solid #1c2740; }
    .stages { display: flex; gap: 8px; flex-wrap: wrap; margin: 12px 0; }
    .stages a { background: #1a2744; padding: 6px 10px; border-radius: 8px; text-decoration: none; }
    #suggest div { padding: 8px 12px; cursor: pointer; text-align: left; }
  </style>
</head>
<body>
  ${home ? "" : `<header><img src="${ICON}" alt="ElysiumX²"/><div><h1>${title}</h1><div class="muted">ElysiumX² Browser</div></div></header>`}
  <main>${body}</main>
  <script>
    const logo = document.querySelector("img");
    if (logo) logo.addEventListener("load", () => { window.__logoOk = logo.complete && logo.naturalWidth > 0; });
  </script>
</body>
</html>`;
}

export interface PqcPageStatus {
  keyring: { fingerprint: string; mlDsa: string; slhDsa: string; kem: string };
  proxyPort: number | null;
  origins: Array<{
    host: string;
    tlsVersion: string;
    fingerprint: string;
    state: string;
    mode: string;
    sealed: number;
    lock?: {
      lock?: string | null;
      protocolVersion?: string | null;
      parentBinding?: string | null;
      childDelegation?: string | null;
      zkPok?: string | null;
      dnsAnchor?: string | null;
      dnsAnchorName?: string | null;
      suite?: string | null;
      badge?: string | null;
      algSuite?: string | null;
      zkChallenge?: string | null;
      certFirewall?: string | null;
      matchedIp?: string | null;
      matchedPort?: number | null;
      epSha3?: string | null;
      dnsQuorum?: string | null;
      ipfsLock?: string | null;
      ipfsCid?: string | null;
      ipfsEpoch?: number | null;
      issuedAt?: number | null;
      expiresAt?: number | null;
      genesis?: string | null;
      gateway?: string | null;
    };
  }>;
}

function homeSearch(): string {
  return `<div class="home">
    <img id="logo" src="${ICON}" alt="ElysiumX²"/>
    <h1>ElysiumX²</h1>
    <p class="muted">ElysiumX² Browser</p>
    <form class="pill" action="elysium://search" method="get">
      <input name="q" placeholder="Search or enter URL" autofocus autocomplete="off"/>
      <button>Search</button>
    </form>
    <div id="suggest"></div>
  </div>
  <script>
    const input = document.querySelector(".pill input");
    const box = document.getElementById("suggest");
    input.addEventListener("input", async () => {
      const q = input.value.trim();
      if (q.length < 2) { box.innerHTML = ""; return; }
      try {
        const res = await fetch("elysium://complete?q=" + encodeURIComponent(q));
        const items = await res.json();
        box.innerHTML = items.map((item) => "<div>" + item.replace(/[&<>]/g, "") + "</div>").join("");
        for (const row of box.children) row.onclick = () => { input.value = row.textContent; input.form.submit(); };
      } catch { box.innerHTML = ""; }
    });
  </script>`;
}

export async function renderInternalPage(url: URL, shield: ShieldEngine, dns: DnsEngine, pqc?: PqcPageStatus): Promise<string> {
  if (url.hostname === "complete") {
    const q = url.searchParams.get("q") || "";
    const ac = getSearchEngine().autocomplete(q);
    return JSON.stringify([...(ac.completions || []), ...(ac.expansions || [])].slice(0, 8));
  }
  if (url.hostname === "newtab" || url.hostname === "newtab/" || url.pathname === "/" && url.hostname === "newtab") {
    return shell("ElysiumX²", homeSearch(), true);
  }
  if (url.hostname === "search") {
    const q = url.searchParams.get("q") || "";
    if (!q) return shell("Search", homeSearch(), true);
    const result = await runSearchAsync({ inquiry: q }, { online: true, dns });
    const live = result.live || lastLiveReport();
    const engineCards = (result.results as Array<{ title: string; url: string; snippet: string; scores: { hybrid: number } }>) || [];
    const liveCards = (live?.hits || []).map((hit) => {
      const scored = engineCards.find((card) => card.url === hit.url);
      return { title: hit.title, url: hit.url, snippet: hit.snippet, score: scored?.scores.hybrid ?? 0, source: hit.source };
    });
    const cards = (liveCards.length ? liveCards : engineCards.filter((card) => /^https?:/i.test(card.url)).map((card) => ({
      title: card.title, url: card.url, snippet: card.snippet, score: card.scores.hybrid, source: "index",
    })))
      .map((card) => `<div class="card"><a href="${escapeHtml(card.url)}"><strong>${escapeHtml(card.title)}</strong></a><div class="muted">${escapeHtml(card.url)} · ${escapeHtml(card.source)} · score ${Number(card.score).toFixed(3)}</div><p>${escapeHtml(card.snippet)}</p></div>`)
      .join("");
    const dnsRows = (live?.dns || []).map((row) => `<tr><td>${escapeHtml(row.hostname)}</td><td>${escapeHtml(row.chosen || "—")}</td><td>${row.latencyMs} ms</td><td>${escapeHtml(row.records.join(", "))}</td></tr>`).join("");
    return shell(
      "Search",
      `<form class="pill" action="elysium://search" method="get"><input name="q" value="${escapeHtml(q)}"/> <button>Search</button></form>
       <p class="muted">Live results scored by the 1+5+55+2 engine. ${live ? `${live.hits.length} live URLs in ${live.elapsedMs} ms.` : ""}</p>
       ${cards || "<p>No live web results.</p>"}
       <h2>15-DNS telemetry</h2>
       <table><thead><tr><th>Host</th><th>Chosen</th><th>Latency</th><th>Records</th></tr></thead><tbody>${dnsRows}</tbody></table>`,
    );
  }
  if (url.hostname === "gopher") {
    const dir = decodeURIComponent(url.pathname.replace(/^\//, ""));
    const listing = getSearchEngine().gopher.list(dir);
    const menus = listing.menus.map((m) => `<div class="card"><a href="elysium://gopher/${m.path}">${escapeHtml(m.name)}</a></div>`).join("");
    const docs = listing.documents
      .map((d) => `<div class="card"><strong>${escapeHtml(d.title)}</strong><div class="muted">${escapeHtml(d.source)}</div><p>${escapeHtml(d.text)}</p></div>`)
      .join("");
    return shell("Gopher directory", `<p class="muted">/${escapeHtml(listing.path)}</p>${menus}${docs}`);
  }
  if (url.hostname === "model") {
    const q = url.searchParams.get("q") || lastSearchResult()?.inquiry || "How does TLS 1.3 protect an HTTP session?";
    const stage = url.searchParams.get("stage") || "Ranking";
    const result = lastSearchResult()?.inquiry === q ? lastSearchResult()! : runSearch({ inquiry: q });
    const live = result.live || lastLiveReport();
    const model = describeElysium();
    const stages = ["Ranking", "Directory", "Autocomplete", "Index", "Authority"];
    const stageLinks = stages.map((name) => `<a href="elysium://model?stage=${encodeURIComponent(name)}">${name}</a>`).join("");
    const stageBody = stagePanel(stage, result, live);
    const rows = result.trace
      .map((t) => `<tr><td>${escapeHtml(t.id)}</td><td>${escapeHtml(t.name)}</td><td>${t.ran ? "ran" : "skipped"}</td><td>${escapeHtml(t.summary)}</td></tr>`)
      .join("");
    const channels = result.trace.filter((t) => /^\d+$/.test(t.id) && Number(t.id) <= 55);
    return shell(
      "Search Engine",
      `<p>${escapeHtml(model.architecture)} · last query <strong>${escapeHtml(result.inquiry)}</strong></p>
       <p>Main orchestrator ran. Capstone 56 ${result.trace.find((t) => t.id === "56")?.ran ? "ran" : "skipped"} · Capstone 57 ${result.trace.find((t) => t.id === "57")?.ran ? "ran" : "skipped"}.</p>
       <div class="stages">${stageLinks}</div>
       ${stageBody}
       <p>Recursive channels: ${channels.filter((t) => t.ran).length} ran of ${channels.length}.</p>
       <table><thead><tr><th>ID</th><th>Algorithm</th><th>Status</th><th>Trace</th></tr></thead><tbody>${rows}</tbody></table>`,
    );
  }
  if (url.hostname === "feedback") {
    const id = url.searchParams.get("id") || "";
    const q = url.searchParams.get("q") || "";
    const useful = url.searchParams.get("useful") === "1";
    if (id) recordResultFeedback(q, id, useful);
    return shell("Feedback", `<p>Recorded ${useful ? "useful" : "not useful"} feedback for ${escapeHtml(id)}.</p>`);
  }
  if (url.hostname === "dns") {
    const host = url.searchParams.get("host") || "";
    let live = "";
    if (host) {
      const lookup = await dns.lookup(host);
      live = `<div class="card"><strong>${escapeHtml(lookup.hostname)}</strong> → ${escapeHtml(lookup.chosen || "none")}<div class="muted">${lookup.results.map((r) => `${r.resolver.name} ${r.latencyMs} ms ${r.addresses.join(",") || "—"}`).join(" · ")}</div></div>`;
    }
    const rows = dns.resolvers
      .map((r) => {
        const h = dns.health.get(r.id);
        return `<tr><td>${escapeHtml(r.name)}</td><td>${r.ip}</td><td>${r.adFilter ? "ad-filter" : "standard"}</td><td>${h ? `${h.ok}/${h.ok + h.fail}` : "—"}</td><td>${h ? h.lastLatencyMs + " ms" : "—"}</td></tr>`;
      })
      .join("");
    return shell(
      "15-DNS Resolvers",
      `<form action="elysium://dns" method="get"><input name="host" placeholder="example.com" value="${escapeHtml(host)}"/> <button>Test lookup</button></form>
       ${live}
       <table><thead><tr><th>Resolver</th><th>IP</th><th>Class</th><th>Health</th><th>Latency</th></tr></thead><tbody>${rows}</tbody></table>`,
    );
  }
  if (url.hostname === "shield") {
    if (url.searchParams.get("toggle") === "1") shield.enabled = !shield.enabled;
    const snap = shield.snapshot();
    const hosts = Object.entries(snap.byHost)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 20)
      .map(([h, n]) => `<tr><td>${escapeHtml(h)}</td><td>${n}</td></tr>`)
      .join("");
    return shell(
      "Shield",
      `<p>Blocked requests: <strong>${snap.blocked}</strong>. Allowed: ${snap.allowed}. Enabled: ${snap.enabled}.</p>
       <p><a href="elysium://shield?toggle=1">${snap.enabled ? "Disable" : "Enable"} Shield</a></p>
       <table><thead><tr><th>Host</th><th>Blocked</th></tr></thead><tbody>${hosts || "<tr><td colspan=2>None yet</td></tr>"}</tbody></table>`,
    );
  }
  if (url.hostname === "pqc" || url.hostname === "security") {
    const origins = (pqc?.origins || [])
      .map((o) => `<article class="card">
        <p><strong>${escapeHtml(o.host)}</strong> · ${escapeHtml(o.mode)} · lock ${escapeHtml(o.lock?.lock || "")}</p>
        <p>TLS: ${escapeHtml(o.tlsVersion)}</p>
        <p>pk_TLS SHA3-256: ${escapeHtml(o.fingerprint)}</p>
        <p>Protocol: ${escapeHtml(o.lock?.protocolVersion || "n/a")}</p>
        <p>Parent pk_TLS binding: ${escapeHtml(o.lock?.parentBinding || "n/a")}</p>
        <p>Child delegation: ${escapeHtml(o.lock?.childDelegation || "n/a")}</p>
        <p>ZK-PoK: ${escapeHtml(o.lock?.zkPok || "n/a")}</p>
        <p>DNS anchor: ${escapeHtml(o.lock?.dnsAnchor || "n/a")}${o.lock?.dnsAnchorName ? " (" + escapeHtml(o.lock.dnsAnchorName) + ")" : ""}</p>
        <p>Lock badge: ${escapeHtml(o.lock?.badge || "n/a")}</p>
        <p>Tier 1: ${escapeHtml(o.tlsVersion)} · ${escapeHtml(o.lock?.algSuite || "n/a")} · zk-challenge ${escapeHtml(o.lock?.zkChallenge || o.lock?.zkPok || "n/a")}</p>
        <p>Tier 2: ${escapeHtml(o.lock?.matchedIp || "n/a")}${o.lock?.matchedPort ? ":" + escapeHtml(String(o.lock.matchedPort)) : ""} · ep_sha3 ${escapeHtml(o.lock?.epSha3 || "n/a")} · quorum ${escapeHtml(o.lock?.dnsQuorum || "n/a")} · firewall ${escapeHtml(o.lock?.certFirewall || "n/a")}</p>
        <p>Tier 3: ${escapeHtml(o.lock?.ipfsLock || "Not Enabled")} · ${escapeHtml(o.lock?.ipfsCid || "n/a")} · epoch ${escapeHtml(o.lock?.ipfsEpoch == null ? "n/a" : String(o.lock.ipfsEpoch))} · ${escapeHtml(o.lock?.genesis || "n/a")} · ${escapeHtml(o.lock?.gateway || "n/a")}</p>
        <p>Active K_sess suite: ${escapeHtml(o.lock?.suite || "none")}</p>
        <p>Sealed cookies: ${o.sealed}</p>
      </article>`)
      .join("");
    return shell(
      "PQC Security & Lock Status",
      `<p>Dynamic keyring fingerprint: <strong>${escapeHtml(pqc?.keyring.fingerprint || "unavailable")}</strong></p>
       <p>ML-DSA: ${escapeHtml(pqc?.keyring.mlDsa || "ML-DSA-65")} · KEM: ${escapeHtml(pqc?.keyring.kem || "ML-KEM-768")} · active K_sess suite follows the bound origin.</p>
       ${origins || "<p>No HTTPS origin bound yet.</p>"}`,
    );
  }
  if (url.hostname === "cookies") {
    const origins = (pqc?.origins || [])
      .map((o) => `<tr><td>${escapeHtml(o.host)}</td><td>${o.sealed}</td><td>${escapeHtml(o.state)}</td></tr>`)
      .join("");
    return shell("Cookie Vault", `<p>Tier-2 AEAD cookie store for current and recent origins.</p><table><thead><tr><th>Origin</th><th>Sealed cookies</th><th>State</th></tr></thead><tbody>${origins || "<tr><td colspan=3>No sealed cookies yet.</td></tr>"}</tbody></table>`);
  }
  if (url.hostname === "vault") {
    return shell(
      "Password vault",
      `<p>URL-bound PQC-encrypted password vault.</p>`,
    );
  }
  if (url.hostname === "newtab") return shell("ElysiumX²", homeSearch(), true);
  return shell("ElysiumX²", `<p>Unknown internal page.</p>`);
}

function stagePanel(stage: string, result: NonNullable<ReturnType<typeof lastSearchResult>>, live: ReturnType<typeof lastLiveReport>): string {
  if (stage === "Directory") return `<div class="card">Gopher path: ${escapeHtml(result.gopher_path || "none")}</div>`;
  if (stage === "Autocomplete") return `<div class="card">Expansions: ${escapeHtml(JSON.stringify(result.query_expansion))}</div>`;
  if (stage === "Index") return `<div class="card">Live sources: ${(live?.sources || []).map((s) => `${s.name} ${s.count} hits ${s.ms} ms`).join(" · ") || "none"}</div>`;
  if (stage === "Authority") return `<div class="card">Authority: ${escapeHtml(JSON.stringify(result.authority))}</div>`;
  const cards = ((result.results as Array<{ title: string; url: string; scores: { hybrid: number; bm25: number } }>) || [])
    .map((card) => `<div class="card"><a href="${escapeHtml(card.url)}">${escapeHtml(card.title)}</a><div class="muted">hybrid ${card.scores.hybrid} · bm25 ${card.scores.bm25}</div></div>`)
    .join("");
  return cards || "<p>No ranking results yet.</p>";
}

function escapeHtml(s: string): string {
  return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
}
