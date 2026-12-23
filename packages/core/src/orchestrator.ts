import { catalogSummary } from "./catalog.js";
import { compressShards, reverseRewrite } from "./capstone.js";
import { describeModel, integrate } from "./engine/integrate.js";
import { checkPremise } from "./protocol/premise.js";
import { extractParameters, relevantFields, topicOf } from "./protocol/parameters.js";
import { decide, guidance } from "./protocol/decide.js";
import { checkConstraints } from "./protocol/constraints.js";
import {
  asksBest,
  coverage,
  evaluateEvidence,
  evidenceRelations,
  normalizeEvidence,
  optionsFromQuestion,
  scoreEvidence,
  timeOptionsFromEvidence,
  timeStance,
} from "./protocol/evidence.js";
import { expandFacts, loadFacts, type CapabilityFact } from "./protocol/facts.js";
import { crawlSeeds, defaultFetcher, parseGopherMenu, parseRssOrAtom, parseRobots, type Fetcher } from "./search/crawler.js";
import { liveHitsToDocs, scourWeb, type LiveScourReport } from "./search/live.js";
import type { DnsEngine } from "./dns/engine.js";
import { LocalSearchEngine } from "./search/engine.js";
import type { SearchHit } from "./search/types.js";
import type { EvidenceItem } from "./engine/types.js";
import { factsFromCorpus, loadSeeds, runMaintenance, type MaintenanceReport } from "./maintenance.js";
import { beginTrace, endTrace, mark, skip, traceCoverage, type TraceEntry } from "./trace.js";

export interface SearchRequest {
  inquiry: string;
  context?: string;
  candidates?: string[];
  depth?: number;
  evidence?: unknown;
}

export interface SearchResult {
  product: string;
  architecture: string;
  inquiry: string;
  premise: Record<string, unknown>;
  parameters: Record<string, unknown>;
  fields: unknown;
  search_plan: unknown;
  gopher_path: string | null;
  query_expansion: unknown;
  results: unknown;
  second_pass: { query: string | null; reasons: string[]; results: unknown };
  five_stage: Record<string, unknown>;
  decision: Record<string, unknown>;
  evidence_ranked: unknown;
  evidence_relations: unknown;
  authority: unknown;
  shard_compression: unknown;
  guidance: string[];
  catalog: ReturnType<typeof catalogSummary>;
  trace: TraceEntry[];
  trace_coverage: ReturnType<typeof traceCoverage>;
  live?: LiveScourReport | null;
}

let sharedSearch: LocalSearchEngine | null = null;
let lastResult: SearchResult | null = null;
let lastMaintenance: MaintenanceReport | null = null;

export function getSearchEngine(): LocalSearchEngine {
  if (!sharedSearch) sharedSearch = LocalSearchEngine.loadDefault();
  return sharedSearch;
}

export function lastSearchResult(): SearchResult | null {
  return lastResult;
}

export function lastMaintenanceReport(): MaintenanceReport | null {
  return lastMaintenance;
}

export function planSearch(inquiry: string, context = "", candidates: string[] = []) {
  const premise = checkPremise(inquiry, context);
  const params = extractParameters(inquiry, context);
  const fields = relevantFields(inquiry, context);
  const topic = topicOf(inquiry);
  const search = getSearchEngine();
  const route = search.gopher.route(inquiry);
  const plan = fields.map((f) => ({
    field: f.field,
    relevance: f.relevance,
    queries: [`${topic} ${f.field}`, `${topic} specification ${f.field}`],
  }));
  return {
    premise,
    parameters: params,
    fields,
    gopher_path: route?.path || null,
    search_plan: premise.status === "premise_fails" ? [] : plan,
    autocomplete: search.autocomplete(inquiry),
    candidates,
  };
}

function hitsToEvidence(hits: SearchHit[]): EvidenceItem[] {
  return hits.map((h, i) => ({
    id: `V${String(i + 1).padStart(2, "0")}`,
    text: `${h.title}. ${h.snippet}`,
    field: h.field,
    source: h.source || h.url,
    kind: "report",
    supports: [],
    contradicts: [],
    date: "",
  }));
}

export function runSearch(req: SearchRequest): SearchResult {
  beginTrace();
  mark("M", `orchestrator started for: ${req.inquiry}`);
  const inquiry = req.inquiry;
  const context = req.context || "";
  const candidates = req.candidates || [];
  const depth = req.depth ?? 2;
  const search = getSearchEngine();

  mark("S1", "Perceive");
  const premise = checkPremise(inquiry, context, search.factStore || loadFacts());
  mark("10", `premise status ${String(premise.status)}`);
  const params = extractParameters(inquiry, context);
  mark("6", `parameters question_type ${String(params.question_type)}`);
  const expansion = search.autocomplete(inquiry);
  const expanded = search.expandQuery(inquiry);

  if (premise.status === "premise_fails" || premise.status === "capability_ruled_out") {
    mark("46", "premise gate short-circuit with zero options");
    const five = integrate(inquiry, context, candidates, depth, 8, []);
    const decision = decide(inquiry, context, candidates, premise, params, [], five.quantum_like as Record<string, unknown>);
    mark("S5", "Reflect abstained");
    mark("45", "missing-information audit empty because premise failed");
    skipRemaining("premise short-circuit");
    const result = assemble({
      inquiry,
      premise,
      params,
      fields: [],
      plan: [],
      expansion,
      firstHits: [],
      secondHits: [],
      five,
      decision,
      rewrite: { needed: false, reasons: ["premise failed"], query: null, terms: [] },
      gopherPath: null,
      shardCompression: null,
      authority: null,
    });
    lastResult = result;
    return result;
  }

  mark("S2", "Integrate");
  const fields = relevantFields(inquiry, context);
  mark("12", `routed to ${fields.map((f) => f.field).join(", ")}`);
  const planned = planSearch(inquiry, context, candidates);
  mark("13", `search plan has ${(planned.search_plan as unknown[]).length} field queries`);
  search.expireStale();
  const shardSearch = search.searchShards(expanded, 8);
  const firstHits = shardSearch.hits;
  const supplied = normalizeEvidence(req.evidence);
  mark("14", `normalized ${supplied.length} supplied evidence items and ${firstHits.length} local hits`);
  mark("18", `coverage of top hit ${firstHits[0] ? coverage(inquiry, firstHits[0].snippet).toFixed(3) : "0"}`);
  let evidence = supplied.length ? supplied : hitsToEvidence(firstHits);
  let five = integrate(inquiry, context, candidates, depth, 8, evidence);

  mark("S3", "Reason");
  const constraints = (params.constraints as string[]) || [];
  const optionProbe = candidates[0] || inquiry;
  const constraintCheck = checkConstraints(optionProbe, constraints);
  mark("25", `constraint check satisfies=${constraintCheck.satisfies}`);
  const graph = search.citationGraph();
  const authority = {
    scores: Object.fromEntries(graph.scores()),
    edges: graph.edges.length,
    provenance: firstHits.map((h) => graph.provenance(h.id)),
  };
  mark("33", `citation graph edges ${graph.edges.length}`);

  const shardCompression = compressShards(shardSearch.shards);
  mark("S4", "Generate");
  const named = optionsFromQuestion(inquiry);
  mark("34", `question options: ${named.join(" | ") || "none"}`);
  const evidenceOptions = evidence.flatMap((e) => [...e.supports, ...e.contradicts]);
  mark("35", `evidence options: ${evidenceOptions.join(" | ") || "none"}`);
  const times = timeOptionsFromEvidence(inquiry, evidence);
  const stance = timeStance(inquiry, evidence);
  mark("37", stance.stance);
  const optionNames = candidates.length ? candidates : named;
  const scored = scoreEvidence(inquiry, params, evidence, optionNames);
  mark("38", `scored ${scored.length} evidence items`);
  const relations = evidenceRelations(scored);
  mark("39", `evidence pairs ${relations.pairs.length}`);
  mark("40", `asks best: ${asksBest(inquiry, params)}`);
  const evaluated = evaluateEvidence(inquiry, params, evidence, optionNames);
  mark("42", `evaluated ${evaluated.ranked.length} evidence rows`);
  const cards = formatCards(firstHits);
  mark("44", `formatted ${cards.length} result cards`);

  let decision = decide(inquiry, context, candidates, premise, params, evidence, five.quantum_like as Record<string, unknown>);
  mark("S5", "Reflect");
  mark("45", `missing: ${((decision.missing as string[]) || []).join("; ") || "none"}`);
  mark("46", "premise held; no abstain");
  mark("49", "telemetry attached to result");

  const rewrite = reverseRewrite(
    inquiry,
    firstHits,
    evidence,
    decision,
    five.quantum_like as Record<string, unknown>,
    planned.gopher_path,
    (five.contradictions as unknown[]) || [],
  );
  let secondHits: SearchHit[] = [];
  if (rewrite.needed && rewrite.query) {
    secondHits = search.search(rewrite.query, 8);
    if (secondHits.length) {
      evidence = dedupeEvidence([...evidence, ...hitsToEvidence(secondHits)]);
      five = integrate(inquiry, context, candidates, depth, 8, evidence);
      decision = decide(inquiry, context, candidates, premise, params, evidence, five.quantum_like as Record<string, unknown>);
    }
  }

  const robots = parseRobots("User-agent: *\nAllow: /\nDisallow: /private\nCrawl-delay: 0\n", "/Standards");
  const feed = parseRssOrAtom(
    "<rss><channel><item><title>Local index</title><link>elysium://gopher</link><description>ElysiumX2 local corpus</description></item></channel></rss>",
    "elysium://gopher",
  );
  const menu = parseGopherMenu("1Standards\tStandards\tlocalhost\t70\r\n", "localhost");
  mark("51", `crawler parsers ready; robots allowed=${robots.allowed}; rss ${feed.length}; gopher ${menu.length}; live fetch runs in runSearchAsync`);
  mark("52", "stale entries expired before retrieval");
  mark("53", `fact store entries ${(search.factStore || loadFacts()).capabilities.length}`);
  mark("54", `feedback events applied: ${search.feedbackLog().length}`);
  mark("55", `shard compression weights ${Object.keys(shardCompression.weights).length}`);

  const result = assemble({
    inquiry,
    premise,
    params,
    fields,
    plan: planned.search_plan,
    expansion: { ...expansion, expanded_query: expanded },
    firstHits,
    secondHits,
    five,
    decision,
    rewrite,
    gopherPath: planned.gopher_path,
    shardCompression,
    authority,
  });
  lastResult = result;
  return result;
}

export async function runSearchAsync(
  req: SearchRequest,
  opts: { fetcher?: Fetcher; online?: boolean; dns?: DnsEngine } = {},
): Promise<SearchResult> {
  const engine = getSearchEngine();
  const online = opts.online === true;
  let live: LiveScourReport | null = null;
  if (online) {
    try {
      live = await scourWeb(req.inquiry, { dns: opts.dns });
      if (live.hits.length) engine.refresh(liveHitsToDocs(live.hits));
    } catch {
      /* live endpoints can fail independently; local scoring still runs */
    }
    const urlMatch = req.inquiry.match(/https?:\/\/\S+|gopher:\/\/\S+/i);
    const seeds = urlMatch ? [{ url: urlMatch[0], field: "web", path: "Crawl/Direct" }] : loadSeeds();
    try {
      const docs = await crawlSeeds(seeds, opts.fetcher || defaultFetcher);
      if (docs.length) engine.refresh(docs);
    } catch {
      /* local corpus remains searchable when the network fetch fails */
    }
  } else {
    parseRobots("User-agent: *\nDisallow: /private\n", "/public");
    parseRssOrAtom("<rss><channel><item><title>Local</title><link>elysium://local</link><description>index</description></item></channel></rss>", "elysium://local");
    parseGopherMenu("1Standards\t/Standards\tlocalhost\t70\r\n", "localhost");
  }
  const result = runSearch(req);
  result.live = live;
  lastResult = result;
  return result;
}

export async function maintainIndex(opts: { fetcher?: Fetcher; online?: boolean } = {}): Promise<MaintenanceReport> {
  lastMaintenance = await runMaintenance(getSearchEngine(), opts);
  return lastMaintenance;
}

export function recordResultFeedback(query: string, documentId: string, useful: boolean): void {
  getSearchEngine().recordFeedback({ query, document_id: documentId, useful });
}

function skipRemaining(reason: string): void {
  for (const id of ["11", "12", "13", "14", "18", "22", "25", "33", "34", "35", "37", "38", "39", "40", "42", "44", "51", "52", "53", "54", "55", "57", "S2", "S3", "S4"]) {
    skip(id, reason);
  }
}

function dedupeEvidence(items: EvidenceItem[]): EvidenceItem[] {
  const seen = new Set<string>();
  const out: EvidenceItem[] = [];
  for (const item of items) {
    const key = item.text.slice(0, 80);
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ ...item, id: `V${String(out.length + 1).padStart(2, "0")}` });
  }
  return out.slice(0, 16);
}

function assemble(input: {
  inquiry: string;
  premise: Record<string, unknown>;
  params: Record<string, unknown>;
  fields: unknown;
  plan: unknown;
  expansion: unknown;
  firstHits: SearchHit[];
  secondHits: SearchHit[];
  five: Record<string, unknown>;
  decision: Record<string, unknown>;
  rewrite: { needed: boolean; reasons: string[]; query: string | null; terms: string[] };
  gopherPath: string | null;
  shardCompression: unknown;
  authority: unknown;
}): SearchResult {
  const evidence = normalizeEvidence(
    [...input.firstHits, ...input.secondHits].map((h) => ({ text: `${h.title}. ${h.snippet}`, field: h.field, source: h.source })),
  );
  const scored = scoreEvidence(
    input.inquiry,
    input.params,
    evidence,
    ((input.decision.options as Array<{ option: string }>) || []).map((o) => o.option),
  );
  const trace = endTrace();
  return {
    product: "ElysiumX²",
    architecture: "1 + 5 + 55 + 2",
    inquiry: input.inquiry,
    premise: input.premise,
    parameters: input.params,
    fields: input.fields,
    search_plan: input.plan,
    gopher_path: input.gopherPath,
    query_expansion: input.expansion,
    results: formatCards(input.firstHits),
    second_pass: { query: input.rewrite.query, reasons: input.rewrite.reasons, results: formatCards(input.secondHits) },
    five_stage: input.five,
    decision: input.decision,
    evidence_ranked: scored,
    evidence_relations: scored.length ? evidenceRelations(scored) : { pairs: [], top_correlations: [], top_disparities: [] },
    authority: input.authority,
    shard_compression: input.shardCompression,
    guidance: guidance(input.decision),
    catalog: catalogSummary(),
    trace,
    trace_coverage: traceCoverage(trace),
  };
}

export function formatCards(hits: SearchHit[]) {
  return hits.map((h) => ({
    id: h.id,
    title: h.title,
    path: h.path,
    url: h.url,
    snippet: h.snippet,
    scores: { bm25: h.bm25, semantic: h.semantic, hybrid: h.hybrid, authority: h.authority },
    shard: h.shard,
    field: h.field,
    feedback: {
      useful: `elysium://feedback?q=${encodeURIComponent(h.title)}&id=${encodeURIComponent(h.id)}&useful=1`,
      unused: `elysium://feedback?q=${encodeURIComponent(h.title)}&id=${encodeURIComponent(h.id)}&useful=0`,
    },
  }));
}

export function describeElysium() {
  const model = describeModel();
  const last = lastResult;
  return {
    ...model,
    catalog: catalogSummary(),
    last_trace: last?.trace || [],
    last_inquiry: last?.inquiry || null,
    maintenance: lastMaintenance,
    dns_note:
      "Public DNS resolvers resolve domain names to IP addresses and may filter ad or tracker domains. Live web search uses those lookups while the 1+5+55+2 engine scores the fetched results.",
  };
}

export function expandCapabilityFacts(facts: CapabilityFact[]) {
  return expandFacts(loadFacts(), facts);
}

export { checkPremise, extractParameters, integrate, describeModel, factsFromCorpus };
