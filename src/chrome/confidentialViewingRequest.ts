/**
 * One `api.experimental.confidentialViewing` call, end to end, in the background:
 * validate → check the wallet can derive role 6 → ask the user in the side panel →
 * re-check consent → derive, compute, wipe → reply.
 *
 * Chrome-free: the whitelist, wallet, grant store, panel prompt and root-key decryption
 * are injected, so `confidentialViewingGrants.spec.ts` drives the real rules.
 *
 * Error contract (cip-113-private-rwa-tokens `docs/cip30-extension.md` §6): `Refused` (-3) for a denied or absent grant, a declined
 * prompt, wallets that cannot derive role 6, and mainnet (a hard-coded gate); `InvalidRequest`
 * (-1) for a malformed point, ref or index, failing the whole batch; `AccountChange` (-4) when
 * the active wallet changed while the prompt was open; `InternalError` (-2) otherwise.
 *
 * Ref-scoped ECDH (v2, user decision D4; plan inv. 20-22, 24). `viewingKeyEcdhBatch` takes
 * `[{ ephemeralPublicKeyHex, outRef: "<txId>#<index>" }]` and answers only for this wallet's
 * own notes. Before the grant lookup, the prompt or any password, every ref is resolved
 * (this wallet's own-signed cache by ref first, then the producing transactions' CBOR,
 * hash-checked by cip113SignGate's resolver) and must be an output at a recognised PLB,
 * owned by this wallet (the sign gate's `ownerIsOwn` rule: its stake key, or one of its
 * payment keys in the stake slot), whose inline datum, read from the ORIGINAL bytes,
 * is note-shaped (cip113NoteOpening#noteShape; the ciphertext is never looked at) with exactly the requested E. Spent notes are
 * fine: a note is identified by where it was created, not by whether it is still unspent.
 * Refusals carry `info` with indices into THIS call's array:
 *  - `refs-required`: the v1 form (bare key strings);
 *  - `not-own-note:[i,…]`: resolved, but not this wallet's note with that E (wins over…);
 *  - `unresolved-ref:[i,…]`: the producing transaction was not found (yet).
 * `getViewingKey` stays unscoped (inv. 21).
 */
import { Cardano } from '@cardano-sdk/core';
import type { Bip32PrivateKey } from '@cardano-sdk/crypto';
import { APIError } from '@/chrome/config';
import {
  ConfidentialViewingError,
  MAX_ECDH_BATCH,
  parseEphemeralPublicKeys,
  parseIndex,
  viewingKeyEcdhBatch,
  viewingKeyInfo,
  type ViewingKeyInfo,
} from '@/chrome/confidentialViewing';
import {
  addressCredentials,
  resolveInputsFromChainWithBytes,
  type Cip113SignContext,
  type ProducingTxBytes,
  type TransactionsCborFetcher,
} from '@/chrome/cip113SignGate';
import { extractInlineDatum, noteShape } from '@/chrome/cip113NoteOpening';
import { Network } from '@/models/types';
import type { ConfidentialViewingGrantScope } from '@/stores/confidentialViewingGrants';

export type ConfidentialViewingOp = 'getViewingKey' | 'ecdhBatch';

type CardanoApiError = (typeof APIError)[keyof typeof APIError];

export type ConfidentialViewingReply =
  | { data: ViewingKeyInfo | string[] }
  | { error: CardanoApiError }
  | { error: { code: number; info: string } };

/** What the side-panel prompt shows. Built from explicit fields only, never page data. */
export interface ConfidentialViewingPromptPayload {
  website: string;
  favIconUrl?: string;
  op: ConfidentialViewingOp;
  accountIndex: number;
  generation: number;
  /** Number of shared secrets requested (0 for getViewingKey). */
  count: number;
  /** True when no grant exists yet: the panel shows the consent wording. */
  consent: boolean;
}

export interface ActiveWallet {
  id: string;
  chain?: string;
  type?: string;
  encryptionMethod?: string;
  /** The wallet's network (`Network.*`). Mainnet, or unknown, is refused (hard-coded gate). */
  network?: string;
}

/** Which outputs are this wallet's notes: the sign gate's context, minus the rest. */
export type NoteOwnership = Pick<Cip113SignContext, 'plbHashes' | 'ownStakeKeyHash' | 'ownPaymentKeyHashes'>;

/** Own-signed outputs by ref, with the hash-checked body bytes they came from, by txId. */
export interface OwnSignedEvidence {
  outputs: ReadonlyMap<string, Cardano.TxOut>;
  bodies: ReadonlyMap<string, string>;
}

export interface ConfidentialViewingDeps {
  isWhitelisted(origin: string): boolean;
  isLocked(): boolean;
  activeWallet(): ActiveWallet | null;
  hasGrant(scope: ConfidentialViewingGrantScope): Promise<boolean>;
  addGrant(scope: ConfidentialViewingGrantScope): Promise<void>;
  /** Resolves with what the panel returned on approval; rejects on decline or a dead panel. */
  prompt(payload: ConfidentialViewingPromptPayload): Promise<unknown>;
  /** Decrypts the root key with the spending password, hands it to `use`, and drops it. */
  withRootKey<T>(password: string, use: (rootKey: Bip32PrivateKey) => T): Promise<T>;
  /** `POST /api/transactions/cbor` for the active wallet's network (rows of `{ tx_hash, cbor }`). */
  fetchTransactionsCbor: TransactionsCborFetcher;
  /** `lookupOwnSignedEvidence` for the active wallet's scope (ownSignedOutputs.ts). */
  ownSignedOutputs(inputs: readonly Cardano.TxIn[]): Promise<OwnSignedEvidence>;
  /** The active wallet's CIP-113 ownership context, or null where CIP-113 is off for it. */
  noteOwnership(): NoteOwnership | null;
}

/** The side panel's wallet-switch guard rejects with this message (background.ts). */
export const WALLET_CHANGED_DURING_REQUEST = 'wallet_changed_during_request';

/**
 * Software wallets with a password-encrypted root key only. Hardware wallets, MPC
 * (Sign in with Google) and watch wallets cannot derive role 6 in the background, and
 * must say so rather than derive from another key. PassKey (PRF) wallets are not wired up
 * yet and are refused as well.
 */
export function canDeriveConfidentialViewingKey(wallet: ActiveWallet | null): boolean {
  if (!wallet) return false;
  return wallet.chain === 'Cardano'
    && wallet.type === 'Normal'
    && wallet.encryptionMethod !== 'prf'
    && wallet.encryptionMethod !== 'mpc';
}

function errorReply(e: unknown): ConfidentialViewingReply {
  if (e instanceof ConfidentialViewingError) {
    return { error: e.kind === 'InvalidRequest' ? APIError.InvalidRequest : APIError.Refused };
  }
  return { error: APIError.InternalError };
}

const refusedWithInfo = (info: string): ConfidentialViewingReply => ({ error: { code: APIError.InvalidRequest.code, info } });

const OUT_REF = /^([0-9a-fA-F]{64})#(0|[1-9][0-9]{0,9})$/;
const FETCH_CHUNK = 50;

interface NoteRef {
  point: Uint8Array;
  txId: string;
  index: number;
  ref: string;
}

/** The v1 form: bare key strings (or the old `ephemeralPublicKeysHex` field). */
function isV1(args: Record<string, unknown>): boolean {
  if (args['notes'] === undefined && args['ephemeralPublicKeysHex'] !== undefined) return true;
  const notes = args['notes'];
  return Array.isArray(notes) && notes.some((n) => typeof n === 'string');
}

/** `[{ ephemeralPublicKeyHex, outRef }]`, 1 to 512, each key canonical and not small-order. */
function parseNoteRefs(value: unknown): NoteRef[] {
  if (!Array.isArray(value) || value.length === 0 || value.length > MAX_ECDH_BATCH) {
    throw new ConfidentialViewingError('InvalidRequest', `expected 1 to ${MAX_ECDH_BATCH} note references`);
  }
  const refs = value.map((entry) => {
    const n = entry as { ephemeralPublicKeyHex?: unknown; outRef?: unknown } | null;
    const m = typeof n?.outRef === 'string' ? OUT_REF.exec(n.outRef) : null;
    const index = m ? Number(m[2]) : NaN;
    if (!n || !m || !Number.isSafeInteger(index) || index >= 0x80000000) {
      throw new ConfidentialViewingError('InvalidRequest', 'outRef must be "<64 hex>#<index>"');
    }
    const txId = m[1].toLowerCase();
    return { key: n.ephemeralPublicKeyHex, txId, index, ref: `${txId}#${index}` };
  });
  const points = parseEphemeralPublicKeys(refs.map((r) => r.key));
  return refs.map((r, i) => ({ point: points[i], txId: r.txId, index: r.index, ref: r.ref }));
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
async function resolveNoteRefs(refs: readonly NoteRef[], deps: ConfidentialViewingDeps): Promise<Map<string, ResolvedNote>> {
  const resolved = new Map<string, ResolvedNote>();
  const unique = [...new Map(refs.map((r) => [r.ref, r])).values()];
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

/** The sign gate's ownerIsOwn rule (cip113SignGate.ts): this wallet's stake key, or one of its payment keys, in the stake slot. */
function ownNoteAddress(address: string, ownership: NoteOwnership): boolean {
  const creds = addressCredentials(address);
  const payment = creds?.payment;
  if (payment?.type !== Cardano.CredentialType.ScriptHash || !ownership.plbHashes.has(payment.hash)) return false;
  const stake = creds?.stake;
  if (!stake || stake.type !== Cardano.CredentialType.KeyHash) return false;
  return (!!ownership.ownStakeKeyHash && stake.hash === ownership.ownStakeKeyHash) || ownership.ownPaymentKeyHashes.has(stake.hash);
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/** The refusal for a batch of refs, or null when every ref is an own note with its E. */
async function scopedRefusal(refs: readonly NoteRef[], deps: ConfidentialViewingDeps): Promise<ConfidentialViewingReply | null> {
  let ownership: NoteOwnership | null = null;
  try {
    ownership = deps.noteOwnership();
  } catch {
    ownership = null;
  }
  const resolved = await resolveNoteRefs(refs, deps);
  const notOwn: number[] = [];
  const unresolved: number[] = [];
  refs.forEach((r, i) => {
    const hit = resolved.get(r.ref);
    if (!hit) {
      unresolved.push(i);
      return;
    }
    if (!ownership || !ownNoteAddress(String(hit.output.address), ownership)) {
      notOwn.push(i);
      return;
    }
    const datum = extractInlineDatum(hit.bytes, r.index);
    // the shape only: the ciphertext is the dApp's to interpret (the contract ends at S.y), so any note format passes
    const note = datum ? noteShape(datum) : null;
    if (!note || !sameBytes(note.ephemeralPublicKey, r.point)) notOwn.push(i);
  });
  if (notOwn.length > 0) return refusedWithInfo(`not-own-note:${JSON.stringify(notOwn)}`);
  if (unresolved.length > 0) return refusedWithInfo(`unresolved-ref:${JSON.stringify(unresolved)}`);
  return null;
}

export async function runConfidentialViewingRequest(
  op: ConfidentialViewingOp,
  origin: string | undefined,
  data: unknown,
  favIconUrl: string | undefined,
  deps: ConfidentialViewingDeps,
): Promise<ConfidentialViewingReply> {
  if (!origin || !deps.isWhitelisted(origin) || deps.isLocked()) return { error: APIError.Refused };

  const wallet = deps.activeWallet();
  if (!canDeriveConfidentialViewingKey(wallet)) return { error: APIError.Refused };
  // Hard-coded not-mainnet gate (inv. 24), independent of any deployment list; an unknown
  // network fails closed.
  if (typeof wallet!.network !== 'string' || wallet!.network === Network.MAINNET) return { error: APIError.Refused };

  const args = (typeof data === 'object' && data !== null ? data : {}) as Record<string, unknown>;
  let accountIndex: number;
  let generation: number;
  let points: Uint8Array[] = [];
  let refs: NoteRef[] = [];
  if (op === 'ecdhBatch' && isV1(args)) return refusedWithInfo('refs-required');
  try {
    accountIndex = parseIndex(args['accountIndex'], 'accountIndex');
    generation = parseIndex(args['generation'], 'generation');
    if (op === 'ecdhBatch') {
      refs = parseNoteRefs(args['notes']);
      points = refs.map((r) => r.point);
    }
  } catch (e) {
    return errorReply(e);
  }
  // A Gero wallet is one account (index 0, the account xpub the dApp is connected to).
  // Another index is well-formed but not something this connection may read.
  if (accountIndex !== 0) return { error: APIError.Refused };

  // Ref scoping, before any grant lookup, prompt or password (inv. 20).
  if (op === 'ecdhBatch') {
    const refusal = await scopedRefusal(refs, deps);
    if (refusal) return refusal;
  }

  const scope: ConfidentialViewingGrantScope = { walletId: wallet!.id, origin, accountIndex, generation };
  const consent = !(await deps.hasGrant(scope));

  let approval: unknown;
  try {
    approval = await deps.prompt({
      website: origin,
      favIconUrl,
      op,
      accountIndex,
      generation,
      count: points.length,
      consent,
    });
  } catch (e) {
    const message = e instanceof Error ? e.message : String(e);
    return { error: message === WALLET_CHANGED_DURING_REQUEST ? APIError.AccountChange : APIError.Refused };
  }

  // The consent behind the answer must still hold when it is released.
  if (deps.activeWallet()?.id !== wallet!.id) return { error: APIError.AccountChange };
  if (!deps.isWhitelisted(origin) || deps.isLocked()) return { error: APIError.Refused };

  const password = (approval as { password?: unknown } | null)?.password;
  if (typeof password !== 'string' || password === '') return { error: APIError.Refused };

  let result: ViewingKeyInfo | string[];
  try {
    result = await deps.withRootKey(password, (rootKey) => op === 'getViewingKey'
      ? viewingKeyInfo(rootKey, accountIndex, generation)
      : viewingKeyEcdhBatch(rootKey, accountIndex, generation, points));
  } catch (e) {
    return errorReply(e);
  }

  // Deriving takes a key decryption, during which the site may have been disconnected or
  // the wallet switched or locked. Nothing is released, and no grant recorded, unless the
  // consent behind the answer still holds now.
  if (deps.activeWallet()?.id !== wallet!.id) return { error: APIError.AccountChange };
  if (!deps.isWhitelisted(origin) || deps.isLocked()) return { error: APIError.Refused };

  if (consent) {
    try {
      await deps.addGrant(scope);
    } catch {
      // Not remembering the grant only means the consent wording shows again next time.
    }
  }
  return { data: result };
}
