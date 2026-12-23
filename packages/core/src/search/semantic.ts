import { contentTerms, tokenize } from "../engine/nlp.js";
import type { CorpusDocument } from "./types.js";

export class SemanticIndex {
  private docs = new Map<string, CorpusDocument>();
  private vectors = new Map<string, Record<string, number>>();
  private df = new Map<string, number>();

  clear(): void {
    this.docs.clear();
    this.vectors.clear();
    this.df.clear();
  }

  add(doc: CorpusDocument): void {
    this.docs.set(doc.id, doc);
    this.rebuild();
  }

  remove(id: string): void {
    this.docs.delete(id);
    this.rebuild();
  }

  private rebuild(): void {
    this.df.clear();
    const termSets = new Map<string, string[]>();
    for (const doc of this.docs.values()) {
      const terms = [...contentTerms(tokenize(`${doc.title} ${doc.text}`))];
      termSets.set(doc.id, terms);
      for (const t of new Set(terms)) this.df.set(t, (this.df.get(t) || 0) + 1);
    }
    const n = this.docs.size || 1;
    this.vectors.clear();
    for (const [id, terms] of termSets) {
      const tf = new Map<string, number>();
      for (const t of terms) tf.set(t, (tf.get(t) || 0) + 1);
      const v: Record<string, number> = {};
      for (const [t, c] of tf) v[t] = (1 + Math.log(c)) * (Math.log((1 + n) / (1 + (this.df.get(t) || 0))) + 1);
      const norm = Math.sqrt(Object.values(v).reduce((s, x) => s + x * x, 0)) || 1;
      const nv: Record<string, number> = {};
      for (const [t, x] of Object.entries(v)) nv[t] = x / norm;
      this.vectors.set(id, nv);
    }
  }

  vectorize(text: string): Record<string, number> {
    const terms = [...contentTerms(tokenize(text))];
    const n = this.docs.size || 1;
    const tf = new Map<string, number>();
    for (const t of terms) tf.set(t, (tf.get(t) || 0) + 1);
    const v: Record<string, number> = {};
    for (const [t, c] of tf) v[t] = (1 + Math.log(c)) * (Math.log((1 + n) / (1 + (this.df.get(t) || 0))) + 1);
    const norm = Math.sqrt(Object.values(v).reduce((s, x) => s + x * x, 0)) || 1;
    const nv: Record<string, number> = {};
    for (const [t, x] of Object.entries(v)) nv[t] = x / norm;
    return nv;
  }

  cosine(a: Record<string, number>, b: Record<string, number>): number {
    let s = 0;
    const [small, large] = Object.keys(a).length < Object.keys(b).length ? [a, b] : [b, a];
    for (const [t, x] of Object.entries(small)) s += x * (large[t] || 0);
    return Math.max(0, s);
  }

  search(query: string, limit = 12): Array<{ id: string; score: number }> {
    const q = this.vectorize(query);
    return [...this.vectors.entries()]
      .map(([id, v]) => ({ id, score: this.cosine(q, v) }))
      .filter((x) => x.score > 0)
      .sort((a, b) => b.score - a.score || a.id.localeCompare(b.id))
      .slice(0, limit);
  }
}

export function hybridFuse(bm25: number, semantic: number, authority: number, alpha = 0.55): number {
  const bm = bm25 / (1 + bm25);
  return alpha * bm + (1 - alpha) * semantic + 0.08 * authority;
}
