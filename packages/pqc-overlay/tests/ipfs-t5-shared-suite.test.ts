import { describe, expect, it } from "vitest";
import { canonicalJson } from "../src/canonical.js";
import { generateParentEcdsa, signEcdsaP256, signMlDsa65 } from "../src/hybrid-sig.js";
import {
  buildAnchorEnvelope,
  completePayload,
  IPFS_GATEWAYS,
  memoryAnchorCache,
  parentFingerprint,
  ROGUE_REINSTALL,
  verifyIpfsLock,
} from "../src/ipfs-lock.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

/**
 * Shared 10-scenario IPFS T5 rotation suite (S1, S1b, S2, R1-R7), identical rules to the
 * authoritative macOS / iOS / Certbot behavior:
 *  - a hop reply that does not match the requested CID is skipped and the remaining sources are tried;
 *    if none match, the hop is unreachable;
 *  - a same-parent advance is never rejected because of a walk failure;
 *  - nextCid === active.cid means the cached anchor was reached;
 *  - every walked hop must satisfy hop.epoch > active.epoch (and hop.epoch < previous hop epoch).
 */
type Parent = { ec: ReturnType<typeof generateParentEcdsa>; ml: ReturnType<typeof ml_dsa65.keygen> };
const parent = (): Parent => ({ ec: generateParentEcdsa(), ml: ml_dsa65.keygen() });
const CHILD = "bb".repeat(32);
const EP = "cc".repeat(32);
const ISSUED = 1_900_000_000;
const EXPIRES = 1_950_000_000;
const MISSING = "b" + "7".repeat(58);

function anchor(domain: string, owner: Parent, epoch: number, prevCid: string | null, signer: Parent = owner) {
  const payload = completePayload({
    domain,
    parentPub: owner.ec.publicKey,
    parentMlDsa: owner.ml.publicKey,
    childPubFp: CHILD,
    epSha3: EP,
    epoch,
    issuedAt: ISSUED,
    expiresAt: EXPIRES,
    prevCid,
  });
  const message = new TextEncoder().encode(canonicalJson(payload));
  const built = buildAnchorEnvelope(payload, signEcdsaP256(signer.ec.privateKey, message), signMlDsa65(signer.ml.secretKey, message));
  return { ...built, epoch };
}
type Anchor = ReturnType<typeof anchor>;

function cacheActive(domain: string, a: Anchor, p: Parent) {
  const cache = memoryAnchorCache();
  cache.set(domain, {
    cid: a.cid,
    parent_pub_fp: JSON.parse(new TextDecoder().decode(a.bytes)).payload.parent_pub_fp,
    epoch: a.epoch,
    expires_at: EXPIRES,
    issued_at: ISSUED,
    parent_ecdsa_pk: Buffer.from(JSON.parse(new TextDecoder().decode(a.bytes)).payload.parent_pub_b64, "base64").toString("hex"),
    parent_mldsa_pk: Buffer.from(p.ml.publicKey).toString("hex"),
  });
  return cache;
}

async function verify(domain: string, published: Anchor, live: Parent, cache: ReturnType<typeof memoryAnchorCache>, hops: Record<string, (url: string) => Uint8Array | null>) {
  return verifyIpfsLock({
    dns: { ipfsCid: published.cid, ipfsExp: EXPIRES, ipfsEpoch: published.epoch },
    live: {
      domain,
      parentPubFp: parentFingerprint(live.ec.publicKey),
      childPubFp: CHILD,
      epSha3: EP,
      parent: { ecdsaPk: live.ec.publicKey, mldsaPk: live.ml.publicKey },
      port: 443,
    },
    cache,
    now: ISSUED + 500,
    fetchBytes: async (url: string) => {
      if (url.endsWith(published.cid)) return published.bytes;
      if (url.includes("/.well-known/elysiumx2-anchor")) return published.bytes; // origin serves only the CURRENT anchor
      const cid = url.substring(url.lastIndexOf("/") + 1);
      return hops[cid] ? hops[cid](url) : null;
    },
  });
}

describe("shared IPFS T5 rotation suite (S1, S1b, S2, R1-R7)", () => {
  it("S1: same parent skipped epoch with prev_cid = active is verified", async () => {
    const d = "s1.example.com";
    const p = parent();
    const e1 = anchor(d, p, 1, null);
    const e3 = anchor(d, p, 3, e1.cid);
    expect((await verify(d, e3, p, cacheActive(d, e1, p), {})).outcome).toBe("verified");
  });

  it("S1b: first source returning the non-matching current anchor falls through to remaining sources", async () => {
    const d = "s1b.example.com";
    const p = parent();
    const e1 = anchor(d, p, 1, null);
    const e2 = anchor(d, p, 2, e1.cid);
    const e3 = anchor(d, p, 3, e2.cid);
    const res = await verify(d, e3, p, cacheActive(d, e1, p), {
      [e2.cid]: (url) => (url.startsWith(IPFS_GATEWAYS[0]) ? e3.bytes : e2.bytes),
    });
    expect(res.outcome).toBe("verified");
  });

  it("S2: same parent with unreachable walk is never rejected", async () => {
    const d = "s2.example.com";
    const p = parent();
    const e1 = anchor(d, p, 1, null);
    const e5 = anchor(d, p, 5, MISSING);
    const rr = await verify(d, e5, p, cacheActive(d, e1, p), {});
    expect(rr.outcome).toBe("verified");
  });

  it("S2b: same parent hop whose sources only return non-matching bytes is unreachable and accepted", async () => {
    const d = "s2b.example.com";
    const p = parent();
    const e1 = anchor(d, p, 1, null);
    const e2 = anchor(d, p, 2, e1.cid);
    const e4 = anchor(d, p, 4, e2.cid);
    expect((await verify(d, e4, p, cacheActive(d, e1, p), { [e2.cid]: () => e4.bytes })).outcome).toBe("verified");
  });

  it("R1: rotation directly chained to active and signed by the cached parent is verified", async () => {
    const d = "r1.example.com";
    const a = parent();
    const b = parent();
    const e1 = anchor(d, a, 1, null);
    const e2 = anchor(d, b, 2, e1.cid, a);
    expect((await verify(d, e2, b, cacheActive(d, e1, a), {})).outcome).toBe("verified");
  });

  it("R2: rotation directly chained to active but not signed by the cached parent is rogue", async () => {
    const d = "r2.example.com";
    const a = parent();
    const b = parent();
    const e1 = anchor(d, a, 1, null);
    const e2 = anchor(d, b, 2, e1.cid);
    const res = await verify(d, e2, b, cacheActive(d, e1, a), {});
    expect(res.outcome).toBe("failed");
    expect(res.reason).toBe(ROGUE_REINSTALL);
  });

  it("R3: rotation through an intermediate hop signed by the old parent is verified", async () => {
    const d = "r3.example.com";
    const a = parent();
    const b = parent();
    const e1 = anchor(d, a, 1, null);
    const e2 = anchor(d, a, 2, e1.cid);
    const e3 = anchor(d, b, 3, e2.cid, a);
    expect((await verify(d, e3, b, cacheActive(d, e1, a), { [e2.cid]: () => e2.bytes })).outcome).toBe("verified");
  });

  it("R4: rotation with an unreachable chain is rogue", async () => {
    const d = "r4.example.com";
    const a = parent();
    const b = parent();
    const e1 = anchor(d, a, 1, null);
    const e3 = anchor(d, b, 3, MISSING);
    const res = await verify(d, e3, b, cacheActive(d, e1, a), {});
    expect(res.outcome).toBe("failed");
    expect(res.reason).toBe(ROGUE_REINSTALL);
  });

  it("R5: rotation hop whose sources only return non-matching bytes is unreachable and rogue", async () => {
    const d = "r5.example.com";
    const a = parent();
    const b = parent();
    const e1 = anchor(d, a, 1, null);
    const e2 = anchor(d, a, 2, e1.cid);
    const e3 = anchor(d, b, 3, e2.cid, a);
    const res = await verify(d, e3, b, cacheActive(d, e1, a), { [e2.cid]: () => e3.bytes });
    expect(res.outcome).toBe("failed");
    expect(res.reason).toBe(ROGUE_REINSTALL);
  });

  it("R6: epoch rollback is rejected", async () => {
    const d = "r6.example.com";
    const p = parent();
    const e1 = anchor(d, p, 1, null);
    const e3 = anchor(d, p, 3, e1.cid);
    const res = await verify(d, e1, p, cacheActive(d, e3, p), {});
    expect(res.outcome).toBe("failed");
    expect(res.reason).toMatch(/rollback/);
  });

  it("R7: same-epoch equivocation is rejected", async () => {
    const d = "r7.example.com";
    const p = parent();
    const e1 = anchor(d, p, 1, null);
    const e3 = anchor(d, p, 3, e1.cid);
    const e3b = anchor(d, p, 3, MISSING);
    const res = await verify(d, e3b, p, cacheActive(d, e3, p), {});
    expect(res.outcome).toBe("failed");
    expect(res.reason).toMatch(/equivocation/);
  });

  it("walked hops must satisfy hop.epoch > active.epoch", async () => {
    const d = "epoch.example.com";
    const a = parent();
    const b = parent();
    const e1 = anchor(d, a, 2, null);
    const hop = anchor(d, a, 2, e1.cid);
    const e3 = anchor(d, b, 3, hop.cid, a);
    const res = await verify(d, e3, b, cacheActive(d, e1, a), { [hop.cid]: () => hop.bytes });
    expect(res.outcome).toBe("failed");
    expect(res.reason).toBe(ROGUE_REINSTALL);
  });
});
