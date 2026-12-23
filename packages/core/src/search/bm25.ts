import { contentTerms, tokenize } from "../engine/nlp.js";
import type { CorpusDocument } from "./types.js";

export class Bm25Index {
  readonly k1: number;
  readonly b: number;
  private docs = new Map<string, CorpusDocument>();
  private postings = new Map<string, Map<string, number>>();
  private lengths = new Map<string, number>();
  private avgLen = 0;

  constructor(k1 = 1.2, b = 0.75) {
    this.k1 = k1;
    this.b = b;
  }

  clear(): void {
    this.docs.clear();
    this.postings.clear();
    this.lengths.clear();
    this.avgLen = 0;
  }

  add(doc: CorpusDocument): void {
    this.remove(doc.id);
    const terms = [...contentTerms(tokenize(`${doc.title} ${doc.text} ${doc.path}`))];
    const tf = new Map<string, number>();
    for (const t of terms) tf.set(t, (tf.get(t) || 0) + 1);
    this.docs.set(doc.id, doc);
    this.lengths.set(doc.id, terms.length || 1);
    for (const [term, freq] of tf) {
      if (!this.postings.has(term)) this.postings.set(term, new Map());
      this.postings.get(term)!.set(doc.id, freq);
    }
    this.recomputeAvg();
  }

  remove(id: string): void {
    if (!this.docs.has(id)) return;
    this.docs.delete(id);
    this.lengths.delete(id);
    for (const map of this.postings.values()) map.delete(id);
    this.recomputeAvg();
  }

  private recomputeAvg(): void {
    const lens = [...this.lengths.values()];
    this.avgLen = lens.length ? lens.reduce((a, b) => a + b, 0) / lens.length : 0;
  }

  size(): number {
    return this.docs.size;
  }

  document(id: string): CorpusDocument | undefined {
    return this.docs.get(id);
  }

  all(): CorpusDocument[] {
    return [...this.docs.values()];
  }

  search(query: string, limit = 12): Array<{ id: string; score: number }> {
    const qTerms = [...contentTerms(tokenize(query))];
    const N = this.docs.size || 1;
    const scores = new Map<string, number>();
    for (const term of qTerms) {
      const posting = this.postings.get(term);
      if (!posting) continue;
      const df = posting.size;
      const idf = Math.log(1 + (N - df + 0.5) / (df + 0.5));
      for (const [id, tf] of posting) {
        const dl = this.lengths.get(id) || 1;
        const denom = tf + this.k1 * (1 - this.b + this.b * (dl / (this.avgLen || 1)));
        const add = idf * ((tf * (this.k1 + 1)) / denom);
        scores.set(id, (scores.get(id) || 0) + add);
      }
    }
    return [...scores.entries()]
      .map(([id, score]) => ({ id, score }))
      .sort((a, b) => b.score - a.score || a.id.localeCompare(b.id))
      .slice(0, limit);
  }
}
