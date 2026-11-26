/**
 * The `viewing` purpose of the encryption-keys extension (example CIP number 9001) as the CIP-113 confidential notes
 * define it (example CIP number 9002): what a `ref` names and which outputs are the wallet's own. The extension's
 * request flow (services/cip9001/encryptionKeysRequest.ts) asks this through the purpose table, so the generic code
 * knows nothing of notes.
 *
 * Scoping (the CIP-113 confidential notes CIP §7.3). Each request carries `ref: "<txId>#<index>"` (lowercase).
 * The wallet releases y(sk·Epk) for a ref only when the note there opens under that very answer.
 *
 * `scope`, before the grant lookup, the prompt or any password: every ref is resolved (this wallet's own-signed cache
 * by ref first, then the producing transactions' CBOR, hash-checked by cip113SignGate's resolver), its inline datum is
 * read from the ORIGINAL bytes, and each INDEX of the call's array becomes one of:
 *  - own: an output at a recognised PLB owned by this wallet (the sign gate's `ownerIsOwn` rule: its stake key in the
 *    stake slot, never one of its payment keys), whose datum classifies (cip113NoteOpening#classifyNote: v2, v3 or v4)
 *    with exactly the requested Epk;
 *  - candidate: another holder's format-1 note (v4) at a base address whose payment credential is a recognised PLB,
 *    with any stake credential, and exactly the requested Epk: its issuer box may be sealed to this wallet's key;
 *  - refused, before any prompt. With no ownership context (mainnet, CIP-113 off) there are no own notes and no
 *    candidates. Spent notes are fine: a note is identified by where it was created.
 * The per-index state is kept for the very `requests` object the request flow passes on (never per ref: refs may
 * repeat). `consentRevision` is 2 when the batch has a candidate (the consent must have named what an issuer's grant
 * reads), else 1, and 2 when there is no state.
 *
 * `confirm`, after the password and the key agreement, before anything is counted or released: every index must open
 * under its answer, an own note by the holder rule, a candidate through its issuer box (cip113NoteOpening#
 * opensUnderAnswer). Nothing is fetched again: the bytes `scope` read are bound to the transaction id. Without the
 * scope's state, or with lengths that differ, every index fails. Any failure refuses the whole batch.
 *
 * Refusals carry `info` with indices into THIS call's array:
 *  - `not-own-ref:[i,…]`: resolved, but neither an own note nor a candidate with that Epk (wins over…), or, from
 *    `confirm`, a note that does not open under the answer;
 *  - `unresolved-ref:[i,…]`: the producing transaction, or that output, was not found (yet).
 */
import { Cardano } from '@cardano-sdk/core';
import type { PurposeDefinition, PurposeRequest } from '@/services/cip9001/encryptionKeys';
import {
  addressCredentials,
  resolveInputsFromChainWithBytes,
  type Cip113SignContext,
  type ProducingTxBytes,
  type TransactionsCborFetcher,
} from '@/services/cip9002/cip113SignGate';
import { classifyNote, extractInlineDatum, opensUnderAnswer, type ClassifiedNote } from '@/services/cip9002/cip113NoteOpening';
import { viewingPurposeInfo } from '@/services/cip9002/viewingPurposeInfo';

/** The active wallet's CIP-113 ownership context. */
export type NoteOwnership = Pick<Cip113SignContext, 'plbHashes' | 'ownStakeKeyHash' | 'ownPaymentKeyHashes'>;

export interface OwnSignedEvidence {
  outputs: ReadonlyMap<string, Cardano.TxOut>;
  bodies: ReadonlyMap<string, string>;
}

/** What the scope reads, injected by the background (background.ts confidentialViewingDeps). */
export interface ViewingScopeDeps {
  /** `POST /api/transactions/cbor` for the active wallet's network (rows of `{ tx_hash, cbor }`). */
  fetchTransactionsCbor: TransactionsCborFetcher;
  /** `lookupOwnSignedEvidence` for the active wallet's scope (ownSignedOutputs.ts). */
  ownSignedOutputs(inputs: readonly Cardano.TxIn[]): Promise<OwnSignedEvidence>;
  /** The active wallet's CIP-113 ownership context, or null where CIP-113 is off for it. */
  noteOwnership(): NoteOwnership | null;
}

// The CIP's ref for viewing: lowercase, with no cap on the index beyond what an output can have.
const OUT_REF = /^([0-9a-f]{64})#(0|[1-9][0-9]*)$/;
const FETCH_CHUNK = 50;

interface NoteRef {
  point: Uint8Array;
  txId: string;
  index: number;
  ref: string;
}

/** A request whose ref `validRef` accepted. An index no output can have resolves to nothing (unresolved-ref), as the
 * CIP's grammar sets no bound. */
function toNoteRef(request: PurposeRequest): NoteRef {
  const m = OUT_REF.exec(request.ref)!;
  const index = Number(m[2]);
  return { point: request.point, txId: m[1], index: Number.isSafeInteger(index) && index < 0x80000000 ? index : -1, ref: request.ref };
}

interface ResolvedNote {
  output: Cardano.TxOut;
  bytes: ProducingTxBytes;
}

/**
 * Each ref to the output it names and the bytes it was created in: the own-signed cache
 * first (only with its body bytes), then the chain, where every producing transaction is
 * fetched once (in chunks of 50) and each ref is resolved by cip113SignGate's hash-checked
 * resolver over those rows. A ref left out is unresolved; a failing fetch resolves nothing.
 */
async function resolveNoteRefs(refs: readonly NoteRef[], deps: ViewingScopeDeps): Promise<Map<string, ResolvedNote>> {
  const resolved = new Map<string, ResolvedNote>();
  const unique = [...new Map(refs.filter((r) => r.index >= 0).map((r) => [r.ref, r])).values()];
  const inputs = unique.map((r) => ({ txId: Cardano.TransactionId(r.txId), index: r.index }));

  try {
    const cached = await deps.ownSignedOutputs(inputs);
    for (const r of unique) {
      const output = cached?.outputs?.get(r.ref);
      const body = cached?.bodies?.get(r.txId);
      if (output && typeof body === 'string' && body !== '') resolved.set(r.ref, { output, bytes: { kind: 'body', hex: body } });
    }
  } catch {
    // The cache only adds resolutions.
  }

  const missing = unique.filter((r) => !resolved.has(r.ref));
  const wanted = [...new Set(missing.map((r) => r.txId))];
  const rows = new Map<string, unknown[]>();
  for (let i = 0; i < wanted.length; i += FETCH_CHUNK) {
    let answer: unknown;
    try {
      answer = await deps.fetchTransactionsCbor(wanted.slice(i, i + FETCH_CHUNK));
    } catch {
      answer = null;
    }
    if (!Array.isArray(answer)) continue;
    for (const row of answer) {
      const claimed = String((row as { tx_hash?: unknown } | null)?.tx_hash ?? '').toLowerCase();
      if (!rows.has(claimed)) rows.set(claimed, []);
      rows.get(claimed)!.push(row);
    }
  }
  for (const r of missing) {
    const forTx = rows.get(r.txId);
    if (!forTx) continue;
    let hit: Awaited<ReturnType<typeof resolveInputsFromChainWithBytes>> = null;
    try {
      // The resolver keeps a row only under the id its own body hashes to.
      hit = await resolveInputsFromChainWithBytes([{ txId: Cardano.TransactionId(r.txId), index: r.index }], async () => forTx);
    } catch {
      hit = null;
    }
    const output = hit?.outputs.get(`${r.txId}#${r.index}`);
    const bytes = hit?.producing.get(r.txId);
    if (output && bytes) resolved.set(r.ref, { output, bytes });
  }
  return resolved;
}

/** The sign gate's ownerIsOwn rule (cip113SignGate.ts): this wallet's stake key in the stake slot, and only that. */
function ownNoteAddress(address: string, ownership: NoteOwnership): boolean {
  const creds = addressCredentials(address);
  const payment = creds?.payment;
  if (payment?.type !== Cardano.CredentialType.ScriptHash || !ownership.plbHashes.has(payment.hash)) return false;
  const stake = creds?.stake;
  if (!stake || stake.type !== Cardano.CredentialType.KeyHash) return false;
  return !!ownership.ownStakeKeyHash && stake.hash === ownership.ownStakeKeyHash;
}

/** A base address paying to a recognised PLB, with any stake credential (key or script): where another holder's
 * note can sit. Enterprise, pointer and key addresses never qualify. */
function plbBaseAddress(address: string, ownership: NoteOwnership): boolean {
  const creds = addressCredentials(address);
  const payment = creds?.payment;
  if (payment?.type !== Cardano.CredentialType.ScriptHash || !ownership.plbHashes.has(payment.hash)) return false;
  return !!creds?.stake;
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/** What `scope` found at one index of the call's array: how `confirm` must open it, and the note it read. */
interface IndexState {
  kind: 'own' | 'candidate';
  note: ClassifiedNote;
}

/** The consent revision a batch with another holder's note needs: the wording that names what an issuer's grant reads. */
const ISSUER_CONSENT_REVISION = 2;
/** A released answer: y(sk·Epk), 32 bytes of lowercase hex. */
const ANSWER = /^[0-9a-f]{64}$/;

const notOwnRef = (indices: readonly number[]) => `not-own-ref:${JSON.stringify(indices)}`;

/** One index: own, candidate, or null (refused). */
function indexState(r: NoteRef, hit: ResolvedNote, ownership: NoteOwnership): IndexState | null {
  const address = String(hit.output.address);
  const own = ownNoteAddress(address, ownership);
  if (!own && !plbBaseAddress(address, ownership)) return null;
  const datum = extractInlineDatum(hit.bytes, r.index);
  const note = datum ? classifyNote(datum) : null;
  if (!note || !sameBytes(note.ephemeralPublicKey, r.point)) return null;
  if (own) return { kind: 'own', note };
  return note.format === 'v4' ? { kind: 'candidate', note } : null;
}

/** The refusal's `info` for a batch of refs and, when there is none, the state of every index. */
async function scopeBatch(refs: readonly NoteRef[], deps: ViewingScopeDeps): Promise<{ info: string | null; state: IndexState[] }> {
  let ownership: NoteOwnership | null = null;
  try {
    ownership = deps.noteOwnership();
  } catch {
    ownership = null;
  }
  const resolved = await resolveNoteRefs(refs, deps);
  const notOwn: number[] = [];
  const unresolved: number[] = [];
  const state: IndexState[] = [];
  refs.forEach((r, i) => {
    const hit = resolved.get(r.ref);
    if (!hit) {
      unresolved.push(i);
      return;
    }
    const entry = ownership ? indexState(r, hit, ownership) : null;
    if (!entry) notOwn.push(i);
    else state[i] = entry;
  });
  if (notOwn.length > 0) return { info: notOwnRef(notOwn), state: [] };
  if (unresolved.length > 0) return { info: `unresolved-ref:${JSON.stringify(unresolved)}`, state: [] };
  return { info: null, state };
}

/** Whether index `i` opens under its answer. Any exception in this index's work makes it fail. */
function indexOpens(entry: IndexState | undefined, request: PurposeRequest | undefined, answer: unknown): boolean {
  try {
    if (!entry || !request) return false;
    const sameKey = sameBytes(entry.note.ephemeralPublicKey, request.point);
    const answerY = typeof answer === 'string' && ANSWER.test(answer) ? BigInt(`0x${answer}`) : null;
    if (answerY === null) return false;
    const opens = opensUnderAnswer(entry.note, answerY, entry.kind === 'own' ? 'holder' : 'issuer');
    return sameKey && opens === true;
  } catch {
    return false;
  }
}

/** `confirm`: null when every index opens under its answer, else `not-own-ref` with the failing indices (all of them
 * without the scope's state or with lengths that differ). */
function confirmBatch(state: readonly IndexState[] | undefined, requests: readonly PurposeRequest[], answers: readonly string[]): string | null {
  const n = requests.length;
  if (!state || state.length !== n || answers.length !== n) return notOwnRef(Array.from({ length: n }, (_, i) => i));
  const failing: number[] = [];
  for (let i = 0; i < n; i++) {
    if (!indexOpens(state[i], requests[i], answers[i])) failing.push(i);
  }
  return failing.length > 0 ? notOwnRef(failing) : null;
}

/** The `viewing` purpose for one request, reading the active wallet through `deps`. */
export function viewingPurpose(deps: ViewingScopeDeps): PurposeDefinition {
  // Per index, for the very `requests` object `scope` received (not the array it maps), so `confirm` checks exactly
  // what `scope` read.
  const scoped = new WeakMap<readonly PurposeRequest[], readonly IndexState[]>();
  return {
    ...viewingPurposeInfo,
    // The notes CIP's scheme registration (§4.1): its id, and the issuer as a second reader (format 1).
    schemes: ['cip113-confidential-notes'],
    secondReader: true,
    validRef: (ref) => OUT_REF.test(ref),
    scope: async (requests) => {
      scoped.delete(requests);
      const { info, state } = await scopeBatch(requests.map(toNoteRef), deps);
      if (info === null) scoped.set(requests, state);
      return info;
    },
    consentRevision: (requests) => {
      const state = scoped.get(requests);
      if (!state) return ISSUER_CONSENT_REVISION;
      return state.some((s) => s.kind === 'candidate') ? ISSUER_CONSENT_REVISION : 1;
    },
    confirm: (requests, answers) => confirmBatch(scoped.get(requests), requests, answers),
  };
}
