/**
 * The relaxed CIP-113 hold path's verifier (the notes CIP §7.2 rules 5 to 10), behind the
 * `Verifier` interface of cip113RelaxedSign.ts.
 *
 * From the evidence the controller retained at the CIP-30 entry and the viewing keys it derives
 * after the password, it opens the user's OWN notes and nothing else:
 *  - the request is decoded from `evidence.requestTxCbor`; own-output datums are read from
 *    those original bytes (cip113NoteOpening.extractInlineDatum, `kind: 'tx'`);
 *  - every input is resolved from `evidence.producing` only, after re-checking that the
 *    retained bytes hash to the input's transaction id; own-input datums come from those
 *    bytes (`kind: 'tx'` honouring `isValid`, or `kind: 'body'` for a body this wallet signed);
 *  - "own" is an output at a recognised PLB whose stake slot is this wallet's stake key (the
 *    sign gate's rule); an input at a recognised PLB under one of its payment keys blocks.
 *
 * Per (policy, recognised PLB) it reports how much the user's holdings drop or rise
 * (rule 5). A note counts only with exactly one unit of exactly one asset; any own
 * holding of a policy that is not a countable note means no figure for that policy
 * (never a lower bound). An own note being spent that no key opens refuses
 * (rule 5); own change that no key opens, or that opens to a value its commitment does
 * not bind, blocks (rule 6). Policies are never summed together. Recipients' notes are
 * never opened and never reported. Own notes in format 1 (with an issuer box, `classifyNote`'s v4) are verified exactly
 * as format 0, with the wallet's own keys; the box plays no part in it, and Gero never opens through it here.
 *
 * A shielded-pool Enter the chain ties to the token's own pool (poolLabel.ts: its registry node and GlobalState, read
 * from the hash-checked `evidence.references`) adds `pool` to the summary; anything less leaves it out (neutral wording).
 *
 * `blocked` is a fixed, secret-free vocabulary (CIP113_BLOCK_REASONS): no amount, no
 * blinding, no key and no error text ever reaches the panel through it. Synchronous and
 * pure; the caller owns the keys and wipes them.
 *
 * The panel helpers at the end (parse the hold reply, pick message keys, build the only
 * data response the panel may send) are pure too, so the side panel and its tests share
 * one implementation.
 */
import { Cardano, Serialization } from '@cardano-sdk/core';
import { HexBlob } from '@cardano-sdk/util';
import { blake2bHex } from 'blakejs';
import { addressCredentials, paymentKeyOwnedPlb, type Cip113SignContext, type Cip113SignEvidence, type ProducingTxBytes } from '@/services/cip9002/cip113SignGate';
import { classifyNote, extractInlineDatum, noteShape, openNote, type ClassifiedNote } from '@/services/cip9002/cip113NoteOpening';
import type { SkView, Verifier, VerifierResult } from '@/services/cip9002/cip113RelaxedSign';
import { poolEntryRefusal, type ResolvedHolding } from '@/services/cip9002/poolEnter';
import { poolEnterLabel, type PoolLabel } from '@/services/cip9002/poolLabel';

export const CIP113_BLOCK_REASONS = [
  'context-unavailable',
  'no-viewing-key',
  'request-unreadable',
  'input-unverifiable',
  'own-input-unreadable',
  'change-unreadable',
  // The shielded pool (poolEnter.ts): an Enter whose pool note is not this wallet's own, of its entry note's value.
  'pool-entry-unverified',
  // A PLB input whose stake slot holds one of this wallet's payment keys: not the user's note (only the stake key makes
  // a note own), refused at the entry too.
  'payment-key-owner',
] as const;
export type Cip113BlockReason = (typeof CIP113_BLOCK_REASONS)[number];

export interface Cip113VerifiedLine {
  /** Policy id (hex). */
  policyId: string;
  /** The recognised programmable_logic_base the holdings sit under. */
  plbHash: string;
  /** Own outputs minus own inputs, as a signed decimal; null when it cannot be stated. */
  delta: string | null;
  /**
   * Present on a rise in a policy the user spent no own note of in this transaction: the
   * panel marks it "new to you", so a lookalike policy cannot pass for the one that dropped.
   */
  newToYou?: true;
}

export interface Cip113VerifiedSummary {
  lines: Cip113VerifiedLine[];
  /**
   * Present only on a shielded-pool Enter that poolLabel.ts ties to the token's own pool (its registry node and
   * GlobalState name the core): the panel may then say the note goes into the pool of token `policyId`. Absent means
   * the neutral wording.
   */
  pool?: PoolLabel;
}

type Result = VerifierResult<Cip113VerifiedSummary>;

const blocked = (reason: Cip113BlockReason): Result => ({ ok: false, blocked: reason });

class Blocked extends Error {
  constructor(readonly reason: Cip113BlockReason) {
    super(reason);
  }
}

interface Holding {
  output: Cardano.TxOut;
  datum: Uint8Array | null;
  /** cardano-sdk sees a datum (inline, or a hash for outputs) on this output. */
  hasDatum: boolean;
}

// ── Request framing (B1) ───────────────────────────────────────────────────
// The witness covers only the body hash, so the bytes around the body are the dApp's to
// choose. Anything but a definite 4-element array [body, witnesses, true, aux] with nothing
// after it is refused: an `isValid = false` frame would hide every output datum (only the
// collateral return exists then), and cardano-sdk accepts a 3-element frame and trailing
// bytes that the original-CBOR extractor rejects.

const MAX_DEPTH = 64;

function argument(b: Uint8Array, pos: number, info: number): { value: number; next: number } {
  if (info < 24) return { value: info, next: pos };
  const size = info === 24 ? 1 : info === 25 ? 2 : info === 26 ? 4 : info === 27 ? 8 : -1;
  if (size < 0 || pos + size > b.length) throw new Error('cbor');
  let value = 0;
  for (let i = 0; i < size; i++) value = value * 256 + b[pos + i];
  if (!Number.isSafeInteger(value)) throw new Error('cbor');
  return { value, next: pos + size };
}

/** Position after the CBOR item at `pos`; throws on anything truncated or malformed. */
function skipItem(b: Uint8Array, pos: number, depth = 0): number {
  if (depth > MAX_DEPTH || pos >= b.length) throw new Error('cbor');
  const initial = b[pos];
  const major = initial >> 5;
  const info = initial & 0x1f;
  pos += 1;
  if (major === 7) {
    if (info < 24) return pos;
    if (info === 24) return pos + 1 <= b.length ? pos + 1 : (() => { throw new Error('cbor'); })();
    const size = info === 25 ? 2 : info === 26 ? 4 : info === 27 ? 8 : -1;
    if (size < 0 || pos + size > b.length) throw new Error('cbor');
    return pos + size;
  }
  if (info === 31) {
    if (major === 2 || major === 3) {
      while (b[pos] !== 0xff) {
        if (pos >= b.length || (b[pos] >> 5) !== major || (b[pos] & 0x1f) === 31) throw new Error('cbor');
        pos = skipItem(b, pos, depth + 1);
      }
      return pos + 1;
    }
    if (major === 4 || major === 5) {
      while (b[pos] !== 0xff) {
        if (pos >= b.length) throw new Error('cbor');
        pos = skipItem(b, pos, depth + 1);
        if (major === 5) pos = skipItem(b, pos, depth + 1);
      }
      return pos + 1;
    }
    throw new Error('cbor');
  }
  // An integer's argument is its value, not a length: any 1-8 byte uint is well formed, including one of 2^53 or more
  // (a shielded-pool Enter redeemer's 64-bit ct0), which a JS number cannot hold, so it is skipped, never converted.
  if (major === 0 || major === 1) {
    if (info < 24) return pos;
    const width = info === 24 ? 1 : info === 25 ? 2 : info === 26 ? 4 : info === 27 ? 8 : -1;
    if (width < 0 || pos + width > b.length) throw new Error('cbor');
    return pos + width;
  }
  const { value, next } = argument(b, pos, info);
  pos = next;
  if (major === 2 || major === 3) {
    if (pos + value > b.length) throw new Error('cbor');
    return pos + value;
  }
  if (major === 4 || major === 5) {
    const items = major === 5 ? value * 2 : value;
    for (let i = 0; i < items; i++) pos = skipItem(b, pos, depth + 1);
    return pos;
  }
  // major 6: a tag, then its item
  return skipItem(b, pos, depth + 1);
}

/** Whether `hex` is exactly a definite [body, witnesses, true, aux] and nothing else. */
export function isCanonicalTxFrame(hex: string): boolean {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) return false;
  try {
    const b = Uint8Array.from(Buffer.from(hex, 'hex'));
    if (b[0] !== 0x84) return false;
    let pos = skipItem(b, 1); // body
    pos = skipItem(b, pos); // witnesses
    if (b[pos] !== 0xf5) return false; // isValid = true
    pos = skipItem(b, pos + 1); // auxiliary data
    return pos === b.length;
  } catch {
    return false;
  }
}

/** The output an input spends and its inline datum, from retained bytes that hash to its tx id. */
function fromProducing(raw: ProducingTxBytes | undefined, input: Cardano.TxIn): Holding | null {
  if (!raw || typeof raw.hex !== 'string' || raw.hex === '') return null;
  const txId = String(input.txId).toLowerCase();
  const index = input.index;
  if (!Number.isInteger(index) || index < 0) return null;
  try {
    if (raw.kind === 'tx') {
      const tx = Serialization.Transaction.fromCbor(Serialization.TxCBOR(raw.hex)).toCore();
      if (String(tx.id).toLowerCase() !== txId) return null;
      // A phase-2-invalid transaction creates only its collateral return, at index = #outputs.
      const output = tx.isValid === false
        ? (index === tx.body.outputs.length ? tx.body.collateralReturn : undefined)
        : tx.body.outputs[index];
      if (!output) return null;
      return { output, datum: extractInlineDatum({ kind: 'tx', hex: raw.hex }, index), hasDatum: !!output.datum };
    }
    if (raw.kind === 'body') {
      if (blake2bHex(Buffer.from(raw.hex, 'hex'), undefined, 32) !== txId) return null;
      const outputs = Serialization.TransactionBody.fromCbor(HexBlob(raw.hex)).toCore().outputs;
      // outputs[i] only: a body never vouches for a collateral return.
      if (index >= outputs.length) return null;
      return { output: outputs[index], datum: extractInlineDatum({ kind: 'body', hex: raw.hex }, index), hasDatum: !!outputs[index].datum };
    }
  } catch {
    return null;
  }
  return null;
}

/** The recognised PLB an own holding sits under, or null when it is not this wallet's holding. */
function ownPlb(address: string, ctx: Cip113SignContext): string | null {
  const creds = addressCredentials(address);
  const payment = creds?.payment;
  if (payment?.type !== Cardano.CredentialType.ScriptHash || !ctx.plbHashes.has(payment.hash)) return null;
  const stake = creds?.stake;
  if (!stake || stake.type !== Cardano.CredentialType.KeyHash) return null;
  const own = !!ctx.ownStakeKeyHash && stake.hash === ctx.ownStakeKeyHash;
  return own ? payment.hash : null;
}

const policyOf = (unit: string): string => Cardano.AssetId.getPolicyId(Cardano.AssetId(unit));

/** The value a note opens to under any of the keys, or null when none opens it. */
function openWithAny(note: ClassifiedNote, keys: readonly SkView[]): bigint | null {
  for (const view of keys) {
    const opened = openNote(note, view.key);
    if (opened.kind === 'opened') return opened.v;
  }
  return null;
}

interface Tally {
  policyId: string;
  plbHash: string;
  delta: bigint;
  countable: boolean;
}

/**
 * One own holding into the tally. A datum cardano-sdk sees but the original-CBOR extractor
 * cannot read refuses/blocks (`unreadable`); so does a note-shaped datum that no key opens,
 * whatever its token shape and policy, and one Gero cannot classify (an unknown format, or a
 * ciphertext it does not open): that is unreadable, never "not a note" (notes CIP §2, rules 5,
 * 8 and 11). A note then counts only with exactly one unit of exactly one
 * asset. Anything else of a policy (two units, two assets, a datum that is not a note, none
 * at all) leaves that policy without a figure, except on the change side for a policy the
 * user spent a note of (`guarded`): that must be a countable note, or it blocks (B1).
 * Returns the policies the holding held as a note.
 */
function account(
  holding: Holding,
  plbHash: string,
  sign: 1n | -1n,
  keys: readonly SkView[],
  tally: Map<string, Tally>,
  unreadable: Cip113BlockReason,
  guarded: ReadonlySet<string>,
): string[] {
  const assets = [...(holding.output.value?.assets ?? new Map<Cardano.AssetId, bigint>())].filter(([, q]) => q !== 0n);
  const policies = [...new Set(assets.map(([assetId]) => policyOf(String(assetId))))];
  if (holding.hasDatum && !holding.datum) throw new Blocked(unreadable);
  const note = holding.datum ? classifyNote(holding.datum) : null;
  if (!note && holding.datum && noteShape(holding.datum)) throw new Blocked(unreadable);
  let value: bigint | null = null;
  if (note) {
    value = openWithAny(note, keys);
    if (value === null) throw new Blocked(unreadable);
  }
  const entry = (policyId: string): Tally => {
    const k = `${policyId}|${plbHash}`;
    let t = tally.get(k);
    if (!t) {
      t = { policyId, plbHash, delta: 0n, countable: true };
      tally.set(k, t);
    }
    return t;
  };
  if (value !== null && assets.length === 1 && assets[0][1] === 1n) {
    entry(policies[0]).delta += sign * value;
    return policies;
  }
  if (policies.some((policy) => guarded.has(policy))) throw new Blocked(unreadable);
  for (const policy of policies) entry(policy).countable = false;
  return note ? policies : [];
}

/** The verifier itself, for one signing wallet's context. */
export function verifyCip113Transfer(
  evidence: Cip113SignEvidence,
  skViews: readonly SkView[],
  ctx: Cip113SignContext | null,
): Result {
  try {
    if (!ctx || !(ctx.plbHashes instanceof Set) || ctx.plbHashes.size === 0) return blocked('context-unavailable');
    const keys = (Array.isArray(skViews) ? skViews : []).filter((v) => v?.key instanceof Uint8Array && v.key.length === 32);
    if (keys.length === 0) return blocked('no-viewing-key');

    const requestHex = evidence?.requestTxCbor;
    if (typeof requestHex !== 'string' || requestHex === '') return blocked('request-unreadable');
    // B1: only the canonical frame, never isValid = false (see isCanonicalTxFrame).
    if (!isCanonicalTxFrame(requestHex)) return blocked('request-unreadable');
    let request: Cardano.Tx;
    try {
      request = Serialization.Transaction.fromCbor(Serialization.TxCBOR(requestHex)).toCore();
    } catch {
      return blocked('request-unreadable');
    }
    if (request.isValid === false) return blocked('request-unreadable');
    // S2: the ledger spends an input once; counting it twice would inflate a drop.
    const refs = new Set(request.body.inputs.map((i) => `${String(i.txId).toLowerCase()}#${i.index}`));
    if (refs.size !== request.body.inputs.length) return blocked('request-unreadable');
    const producing = evidence.producing instanceof Map ? evidence.producing : new Map<string, ProducingTxBytes>();

    const tally = new Map<string, Tally>();
    /** Policies an own input of this transaction held as a note. */
    const spentNotePolicies = new Set<string>();
    const resolvedInputs: ResolvedHolding[] = [];
    for (const input of request.body.inputs) {
      const holding = fromProducing(producing.get(String(input.txId)) ?? producing.get(String(input.txId).toLowerCase()), input);
      if (!holding) return blocked('input-unverifiable');
      resolvedInputs.push(holding);
      if (paymentKeyOwnedPlb(String(holding.output.address), ctx)) return blocked('payment-key-owner');
      const plb = ownPlb(String(holding.output.address), ctx);
      if (!plb) continue;
      for (const policy of account(holding, plb, -1n, keys, tally, 'own-input-unreadable', new Set())) spentNotePolicies.add(policy);
    }
    request.body.outputs.forEach((output, index) => {
      const plb = ownPlb(String(output.address), ctx);
      if (!plb) return;
      const holding = {
        output,
        datum: extractInlineDatum({ kind: 'tx', hex: requestHex }, index),
        hasDatum: !!output.datum || !!output.datumHash,
      };
      account(holding, plb, 1n, keys, tally, 'change-unreadable', spentNotePolicies);
    });

    // The shielded pool's Enter (the notes CIP §9): the pool note must be this wallet's own, of the entry note's value.
    const poolRefusal = poolEntryRefusal(request, resolvedInputs, ctx, keys);
    if (poolRefusal) return blocked(poolRefusal);
    // The pool label, from the reference inputs' hash-checked bytes; any doubt keeps the neutral wording.
    const references = evidence.references instanceof Map ? evidence.references : new Map<string, ProducingTxBytes>();
    const referenceHoldings = (request.body.referenceInputs ?? []).map((input) =>
      fromProducing(references.get(String(input.txId)) ?? references.get(String(input.txId).toLowerCase()), input));
    const pool = poolEnterLabel(request, resolvedInputs, referenceHoldings, ctx, keys);

    const lines: Cip113VerifiedLine[] = [...tally.values()]
      .sort((a, b) => (a.policyId === b.policyId ? (a.plbHash < b.plbHash ? -1 : 1) : a.policyId < b.policyId ? -1 : 1))
      .map((t) => {
        const line: Cip113VerifiedLine = { policyId: t.policyId, plbHash: t.plbHash, delta: t.countable ? t.delta.toString() : null };
        if (t.countable && t.delta > 0n && !spentNotePolicies.has(t.policyId)) line.newToYou = true;
        return line;
      });
    return { ok: true, summary: { lines, ...(pool ? { pool } : {}) } };
  } catch (e) {
    if (e instanceof Blocked) return blocked(e.reason);
    // Anything unexpected is a refusal, with a fixed reason (never the error text).
    return blocked('request-unreadable');
  }
}

/**
 * The Verifier background.ts injects: the signing wallet's context is read at
 * verification time (`WalletBg.cip113SignContext`), so ownership is decided by the wallet
 * whose keys were just decrypted.
 */
export function createCip113Verifier(context: () => Cip113SignContext | null): Verifier<Cip113VerifiedSummary> {
  return (evidence, skViews) => {
    let ctx: Cip113SignContext | null = null;
    try {
      ctx = context();
    } catch {
      ctx = null;
    }
    return verifyCip113Transfer(evidence, skViews, ctx);
  };
}

// ── Panel helpers ──────────────────────────────────────────────────────────

export type Cip113PanelPhase = 'locked' | 'verifying' | 'verified' | 'blocked' | 'ended';

export type Cip113HoldReplyView =
  | { kind: 'held'; holdId: string; summary: Cip113VerifiedSummary }
  | { kind: 'blocked'; reason: Cip113BlockReason | 'generic' }
  | { kind: 'wrong-password' }
  | { kind: 'ended' };

const HEX56 = /^[0-9a-f]{56}$/;
const DECIMAL = /^-?(0|[1-9][0-9]*)$/;
const HOLD_ID = /^[0-9a-f]{32}$/;

/** A verified summary exactly as this verifier builds it, or null. */
export function parseCip113VerifiedSummary(value: unknown): Cip113VerifiedSummary | null {
  const lines = (value as { lines?: unknown } | null)?.lines;
  if (!Array.isArray(lines)) return null;
  const keys = Object.keys(value as object).sort().join(',');
  if (keys !== 'lines' && keys !== 'lines,pool') return null;
  let pool: PoolLabel | undefined;
  if (keys === 'lines,pool') {
    const p = (value as { pool?: unknown }).pool as { policyId?: unknown; core?: unknown } | null;
    if (!p || typeof p !== 'object' || Object.keys(p).sort().join(',') !== 'core,policyId') return null;
    if (typeof p.policyId !== 'string' || !HEX56.test(p.policyId) || typeof p.core !== 'string' || !HEX56.test(p.core)) return null;
    pool = { policyId: p.policyId, core: p.core };
  }
  const out: Cip113VerifiedLine[] = [];
  for (const line of lines) {
    const l = line as { policyId?: unknown; plbHash?: unknown; delta?: unknown; newToYou?: unknown } | null;
    if (!l || typeof l.policyId !== 'string' || !HEX56.test(l.policyId) || typeof l.plbHash !== 'string' || !HEX56.test(l.plbHash)) return null;
    if (l.delta !== null && (typeof l.delta !== 'string' || !DECIMAL.test(l.delta))) return null;
    if (l.newToYou !== undefined && l.newToYou !== true) return null;
    out.push({ policyId: l.policyId, plbHash: l.plbHash, delta: l.delta as string | null, ...(l.newToYou === true ? { newToYou: true as const } : {}) });
  }
  return { lines: out, ...(pool ? { pool } : {}) };
}

/**
 * What a CIP113_SIGN_HOLD reply means for the panel. Only the exact shapes the background
 * sends are accepted; anything else (including a reply that carries more than a hold id
 * and a summary) is treated as the request having ended, so Sign never unlocks on it.
 */
export function parseCip113HoldReply(reply: unknown): Cip113HoldReplyView {
  if (typeof reply !== 'object' || reply === null) return { kind: 'ended' };
  const r = reply as Record<string, unknown>;
  const keys = Object.keys(r).sort().join(',');
  if (keys === 'holdId,verifiedSummary') {
    const summary = parseCip113VerifiedSummary(r['verifiedSummary']);
    if (typeof r['holdId'] === 'string' && HOLD_ID.test(r['holdId']) && summary) return { kind: 'held', holdId: r['holdId'], summary };
    return { kind: 'ended' };
  }
  if (keys === 'blocked') {
    const reason = r['blocked'];
    return { kind: 'blocked', reason: (CIP113_BLOCK_REASONS as readonly unknown[]).includes(reason) ? reason as Cip113BlockReason : 'generic' };
  }
  if (keys === 'error' && r['error'] === 'Wrong password') return { kind: 'wrong-password' };
  return { kind: 'ended' };
}

const BLOCK_KEYS: Record<Cip113BlockReason | 'generic', string> = {
  'context-unavailable': 'cip113Sign.blocked.contextUnavailable',
  'no-viewing-key': 'cip113Sign.blocked.noViewingKey',
  'request-unreadable': 'cip113Sign.blocked.requestUnreadable',
  'input-unverifiable': 'cip113Sign.blocked.inputUnverifiable',
  'own-input-unreadable': 'cip113Sign.blocked.ownInputUnreadable',
  'change-unreadable': 'cip113Sign.blocked.changeUnreadable',
  'pool-entry-unverified': 'cip113Sign.blocked.poolEntryUnverified',
  'payment-key-owner': 'cip113Sign.blocked.paymentKeyOwner',
  generic: 'cip113Sign.blocked.generic',
};

/** The i18n key for a block reason; anything outside the vocabulary is generic. */
export function cip113BlockedMessageKey(reason: unknown): string {
  return Object.prototype.hasOwnProperty.call(BLOCK_KEYS, reason as string) ? BLOCK_KEYS[reason as Cip113BlockReason] : BLOCK_KEYS.generic;
}

/** The sentence for one verified line: drop, rise, unchanged, or no figure. */
export function cip113VerifiedLineMessage(line: Cip113VerifiedLine): { key: string; amount: string | null } {
  if (line.delta === null || !DECIMAL.test(line.delta)) return { key: 'cip113Sign.verifiedUnknown', amount: null };
  if (line.delta === '0') return { key: 'cip113Sign.verifiedUnchanged', amount: null };
  if (line.delta.startsWith('-')) return { key: 'cip113Sign.verifiedDrop', amount: line.delta.slice(1) };
  return { key: 'cip113Sign.verifiedRise', amount: line.delta };
}

/**
 * The only data response the panel may send for a relaxed request: `{holdId}`, and only
 * once verification succeeded and any acknowledgement was given. A block, an ended
 * request or anything unverified yields null: the panel then sends nothing but a decline.
 */
export function cip113SignResponse(state: { phase: Cip113PanelPhase; holdId: string | null | undefined; acknowledged: boolean }): { holdId: string } | null {
  if (state.phase !== 'verified' || !state.acknowledged) return null;
  if (typeof state.holdId !== 'string' || !HOLD_ID.test(state.holdId)) return null;
  return { holdId: state.holdId };
}
