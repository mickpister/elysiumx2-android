import type { DnsEngine } from "../dns/engine.js";
import type { CorpusDocument } from "./types.js";

export interface LiveHit {
  title: string;
  url: string;
  snippet: string;
  source: string;
}

export interface LiveSourceStatus {
  name: string;
  ok: boolean;
  status: number;
  ms: number;
  count: number;
  error?: string;
}

export interface LiveDnsSample {
  hostname: string;
  chosen: string | null;
  latencyMs: number;
  records: string[];
  resolvers: number;
}

export interface LiveScourReport {
  query: string;
  hits: LiveHit[];
  sources: LiveSourceStatus[];
  dns: LiveDnsSample[];
  elapsedMs: number;
}

export type LiveFetcher = (url: string, headers: Record<string, string>) => Promise<{ status: number; body: string }>;

const CHROME_UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36";
const ELYSIUM_UA = "ElysiumX2/1.2 (live search; +https://elysium.local)";

let lastReport: LiveScourReport | null = null;

export function lastLiveReport(): LiveScourReport | null {
  return lastReport;
}

export async function defaultLiveFetcher(url: string, headers: Record<string, string>): Promise<{ status: number; body: string }> {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 8000);
  try {
    const res = await fetch(url, { headers, redirect: "follow", signal: ctrl.signal });
    return { status: res.status, body: await res.text() };
  } finally {
    clearTimeout(timer);
  }
}

function decodeEntities(text: string): string {
  return text
    .replace(/&amp;/g, "&")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&apos;/g, "'")
    .replace(/&#(\d+);/g, (_, code) => String.fromCharCode(Number(code)))
    .replace(/&#x([0-9a-f]+);/gi, (_, code) => String.fromCharCode(parseInt(code, 16)))
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function absolutize(href: string): string | null {
  try {
    const decoded = href.includes("uddg=") ? decodeURIComponent(href.split("uddg=")[1].split("&")[0]) : href;
    const url = new URL(decoded, "https://duckduckgo.com");
    if (url.protocol !== "http:" && url.protocol !== "https:") return null;
    if (url.hostname.endsWith("duckduckgo.com")) return null;
    return url.toString();
  } catch {
    return null;
  }
}

export function parseWikipediaSearch(body: string): LiveHit[] {
  try {
    const json = JSON.parse(body) as { query?: { search?: Array<{ title: string; snippet?: string }> } };
    return (json.query?.search || []).map((row) => ({
      title: row.title,
      url: "https://en.wikipedia.org/wiki/" + encodeURIComponent(row.title.replace(/ /g, "_")),
      snippet: decodeEntities(row.snippet || row.title),
      source: "wikipedia",
    }));
  } catch {
    return [];
  }
}

export function parseDuckDuckGoHtml(body: string): LiveHit[] {
  const hits: LiveHit[] = [];
  const re = /class="result__a"[^>]*href="([^"]+)"[^>]*>([\s\S]*?)<\/a>[\s\S]*?(?:class="result__snippet"[^>]*>([\s\S]*?)<\/(?:a|td|div)>)?/gi;
  let match: RegExpExecArray | null;
  while ((match = re.exec(body))) {
    const url = absolutize(match[1].replace(/&amp;/g, "&"));
    if (!url) continue;
    hits.push({
      title: decodeEntities(match[2]) || url,
      url,
      snippet: decodeEntities(match[3] || ""),
      source: "duckduckgo",
    });
  }
  if (!hits.length) {
    for (const raw of body.match(/uddg=([^&"]+)/g) || []) {
      const url = absolutize(raw);
      if (url && !hits.some((h) => h.url === url)) hits.push({ title: url, url, snippet: "", source: "duckduckgo" });
    }
  }
  return hits;
}

export function parseGenericLinks(body: string, source: string, hostHint: string): LiveHit[] {
  const hits: LiveHit[] = [];
  const re = /<a[^>]+href="(https?:\/\/[^"]+)"[^>]*>([\s\S]*?)<\/a>/gi;
  let match: RegExpExecArray | null;
  while ((match = re.exec(body))) {
    const url = match[1].replace(/&amp;/g, "&");
    if (url.includes(hostHint)) continue;
    const title = decodeEntities(match[2]);
    if (title.length < 4) continue;
    if (!hits.some((h) => h.url === url)) hits.push({ title, url, snippet: title, source });
    if (hits.length >= 8) break;
  }
  return hits;
}

export function parseGopherMenu(body: string): LiveHit[] {
  const hits: LiveHit[] = [];
  for (const line of body.split(/\r?\n/)) {
    if (!line || line.startsWith("i") || line.startsWith(".")) continue;
    const parts = line.slice(1).split("\t");
    if (parts.length < 3) continue;
    const title = parts[0].trim();
    const selector = parts[1];
    const host = parts[2];
    const port = parts[3] || "70";
    if (!title || !host) continue;
    hits.push({
      title,
      url: `https://gopher.floodgap.com/gopher/gw?a=gopher://${host}:${port}/${line[0]}${selector}`,
      snippet: `Gopher ${host}${selector}`,
      source: "gopher",
    });
    if (hits.length >= 6) break;
  }
  return hits;
}

function hashId(url: string): string {
  let h = 2166136261;
  for (let i = 0; i < url.length; i++) h = Math.imul(h ^ url.charCodeAt(i), 16777619);
  return "live-" + (h >>> 0).toString(16);
}

export function liveHitsToDocs(hits: LiveHit[]): CorpusDocument[] {
  return hits.map((hit) => ({
    id: hashId(hit.url),
    title: hit.title,
    path: "Live/" + hit.source,
    url: hit.url,
    field: "web",
    source: hit.source,
    authority: hit.source === "wikipedia" ? 0.86 : 0.72,
    citations: [],
    text: `${hit.title}. ${hit.snippet}`,
  }));
}

async function probe(
  name: string,
  url: string,
  headers: Record<string, string>,
  fetcher: LiveFetcher,
  parse: (body: string) => LiveHit[],
): Promise<{ status: LiveSourceStatus; hits: LiveHit[] }> {
  const started = Date.now();
  try {
    const res = await fetcher(url, headers);
    const hits = res.status >= 200 && res.status < 400 ? parse(res.body) : [];
    return {
      status: { name, ok: hits.length > 0, status: res.status, ms: Date.now() - started, count: hits.length },
      hits,
    };
  } catch (error) {
    return {
      status: {
        name,
        ok: false,
        status: 0,
        ms: Date.now() - started,
        count: 0,
        error: error instanceof Error ? error.message : String(error),
      },
      hits: [],
    };
  }
}

async function sampleDns(dns: DnsEngine | undefined, hosts: string[]): Promise<LiveDnsSample[]> {
  if (!dns) return [];
  const unique = [...new Set(hosts.filter(Boolean))].slice(0, 8);
  return Promise.all(unique.map(async (hostname) => {
    const started = Date.now();
    try {
      const lookup = await dns.lookup(hostname);
      return {
        hostname,
        chosen: lookup.chosen,
        latencyMs: Date.now() - started,
        records: lookup.addresses,
        resolvers: lookup.results.length,
      };
    } catch {
      return { hostname, chosen: null, latencyMs: Date.now() - started, records: [], resolvers: 0 };
    }
  }));
}

export async function scourWeb(
  query: string,
  opts: { fetcher?: LiveFetcher; dns?: DnsEngine } = {},
): Promise<LiveScourReport> {
  const started = Date.now();
  const fetcher = opts.fetcher || defaultLiveFetcher;
  const q = encodeURIComponent(query);
  const wikiHeaders = { "User-Agent": ELYSIUM_UA, Accept: "application/json" };
  const webHeaders = { "User-Agent": CHROME_UA, Accept: "text/html,application/json" };
  const jobs = await Promise.all([
    probe(
      "wikipedia",
      `https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch=${q}&utf8=&format=json&srlimit=8`,
      wikiHeaders,
      fetcher,
      parseWikipediaSearch,
    ),
    probe("duckduckgo-html", `https://html.duckduckgo.com/html/?q=${q}`, webHeaders, fetcher, parseDuckDuckGoHtml),
    probe("mojeek", `https://www.mojeek.com/search?q=${q}`, webHeaders, fetcher, (body) => parseGenericLinks(body, "mojeek", "mojeek.com")),
    probe("brave", `https://search.brave.com/search?q=${q}`, webHeaders, fetcher, (body) => parseGenericLinks(body, "brave", "brave.com")),
    probe(
      "qwant",
      `https://api.qwant.com/v3/search/web?q=${q}&count=8&locale=en_US`,
      webHeaders,
      fetcher,
      (body) => {
        try {
          const json = JSON.parse(body) as { data?: { result?: { items?: Array<{ title?: string; url?: string; desc?: string }> } } };
          return (json.data?.result?.items || [])
            .filter((item) => item.url && item.title)
            .map((item) => ({ title: item.title!, url: item.url!, snippet: item.desc || "", source: "qwant" }));
        } catch {
          return [];
        }
      },
    ),
    probe(
      "gopher",
      `gopher://gopher.floodgap.com/7/v2/vs?${query}`,
      webHeaders,
      async (url) => {
        if (url.startsWith("gopher://") && fetcher === defaultLiveFetcher) {
          const { defaultFetcher } = await import("./crawler.js");
          const fetched = await defaultFetcher(url);
          return { status: fetched.status, body: fetched.body };
        }
        return fetcher(url, webHeaders);
      },
      parseGopherMenu,
    ),
  ]);

  const seen = new Set<string>();
  const hits: LiveHit[] = [];
  for (const job of jobs) {
    for (const hit of job.hits) {
      if (seen.has(hit.url)) continue;
      seen.add(hit.url);
      hits.push(hit);
    }
  }
  const hosts = [
    "en.wikipedia.org",
    "html.duckduckgo.com",
    "www.mojeek.com",
    "search.brave.com",
    ...hits.map((hit) => {
      try {
        return new URL(hit.url).hostname;
      } catch {
        return "";
      }
    }),
  ];
  const report: LiveScourReport = {
    query,
    hits,
    sources: jobs.map((job) => job.status),
    dns: await sampleDns(opts.dns, hosts),
    elapsedMs: Date.now() - started,
  };
  lastReport = report;
  return report;
}
