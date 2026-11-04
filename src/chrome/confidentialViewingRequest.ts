/**
 * One `api.experimental.encryptionKeys` call (the "Web-Wallet Bridge - Encryption Keys" CIP: Permission, Encryption
 * Keys API, Errors), end to end, in the background: validate → check the wallet can derive role 6 → scope the refs →
 * ask the user in the side panel → re-check consent → derive, compute, wipe → re-check consent → count the outputs →
 * reply.
 *
 * Chrome-free: the whitelist, wallet, grant store, key cache, panel prompt and root-key decryption are
 * injected, so the specs drive the real rules.
 *
 * Error contract (the CIP's Errors table): `Refused` (-3) for a denied, absent or revoked grant, a declined prompt,
 * wallets that cannot derive role 6, a purpose or algorithm this wallet does not offer, an account other than 0, and
 * anything but Preprod or Preview (a hard-coded gate; the key is derived for the wallet's own networkId);
 * `InvalidRequest` (-1) for a malformed selector, a profile the purpose does not allow, a malformed request, `ref` or
 * `Epk`, or an empty or oversized batch, failing the whole batch; `AccountChange` (-4) when the active wallet changed
 * during the call; `InternalError` (-2) otherwise, including a failure to count the outputs against the grant
 * (nothing is released then).
 *
 * Scoping (`viewing`, user decision D4; plan inv. 20-22, 24). Each request carries
 * `ref: "<txId>#<index>"` (lowercase), and the wallet answers only for its own notes. Before the grant lookup, the
 * prompt or any password, every ref is resolved (this wallet's own-signed cache by ref first, then the producing
 * transactions' CBOR, hash-checked by cip113SignGate's resolver) and must be an output at a recognised PLB, owned by
 * this wallet (the sign gate's `ownerIsOwn` rule: its stake key, or one of its payment keys in the stake slot), whose
 * inline datum, read from the ORIGINAL bytes, is note-shaped (cip113NoteOpening#noteShape; the ciphertext is never
 * looked at) with exactly the requested Epk. Spent notes are fine: a note is identified by where it was created, not
 * by whether it is still unspent. Refusals carry `info` with indices into THIS call's array:
 *  - `not-own-ref:[i,…]`: resolved, but not this wallet's note with that Epk (wins over…);
 *  - `unresolved-ref:[i,…]`: the producing transaction, or that output, was not found (yet).
 * `getPublicKey` is unscoped (inv. 21); with a grant it is answered from the public-key cache without a prompt,
 * once the key has been derived once.
 */
import { Cardano } from '@cardano-sdk/core';
import type { Bip32PrivateKey } from '@cardano-sdk/crypto';
import { APIError } from '@/chrome/config';
import {
  ALGORITHMS,
  encryptionNetworkIdFor,
  ConfidentialViewingError,
  encryptionKeyEcdh,
  encryptionKeyInfo,
  ALLOWED_NETWORK_MAGICS,
  KNOWN_PURPOSES,
  MAX_ECDH_BATCH,
  parseEphemeralPublicKeys,
  parseIndex,
  type Algorithm,
  type EncryptionKeyInfo,
  type KeyScope,
} from '@/chrome/confidentialViewing';
import {
  addressCredentials,
  resolveInputsFromChainWithBytes,
  type Cip113SignContext,
  type ProducingTxBytes,
  type TransactionsCborFetcher,
} from '@/chrome/cip113SignGate';
import { extractInlineDatum, noteShape } from '@/chrome/cip113NoteOpening';
import type { ConfidentialViewingGrant, ConfidentialViewingGrantScope } from '@/stores/confidentialViewingGrants';
import { GRANT_OUTPUT_LIMIT } from '@/stores/confidentialViewingGrants';

export type ConfidentialViewingOp = 'getPublicKey' | 'ecdh' | 'ecdhBatch';

type CardanoApiError = (typeof APIError)[keyof typeof APIError];

export type ConfidentialViewingReply =
  | { data: EncryptionKeyInfo | string | string[] }
  | { error: CardanoApiError }
  | { error: { code: number; info: string } };

/** What the side-panel prompt shows. Built from explicit fields only, never page data. */
export interface ConfidentialViewingPromptPayload {
  website: string;
  favIconUrl?: string;
  op: 'getPublicKey' | 'ecdh';
  purpose: string;
  algorithm: Algorithm;
  /** The purpose's consent wording (the CIP's, in substance). */
  purposeName: string;
  generation: number;
  /** Number of shared values requested (0 for getPublicKey). */
  count: number;
  /** True when no usable grant exists (none, or lapsed): the panel shows the consent wording. */
  consent: boolean;
}

export interface ActiveWallet {
  id: string;
  chain?: string;
  type?: string;
  encryptionMethod?: string;
  /** The wallet's network (`Network.*`). */
  network?: string;
}

export { ALLOWED_NETWORK_MAGICS };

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
  /** The active wallet's network magic (the wallet's own, never the page's), or null when unknown. */
  networkMagic(): number | null;
  getGrant(scope: ConfidentialViewingGrantScope): Promise<ConfidentialViewingGrant | null>;
  /** A consent: the scope's grant, new or replacing a lapsed one, with `outputs` released. */
  addGrant(scope: ConfidentialViewingGrantScope, outputs: number): Promise<void>;
  /** Counts outputs against an existing grant; throws when it cannot (then nothing is released). */
  recordOutputs(scope: ConfidentialViewingGrantScope, count: number): Promise<void>;
  cachedKey(walletId: string, scope: KeyScope): Promise<EncryptionKeyInfo | null>;
  cacheKey(walletId: string, scope: KeyScope, info: EncryptionKeyInfo): Promise<void>;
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

// The CIP's ref for viewing: lowercase, with no cap on the index beyond what an output can have.
const OUT_REF = /^([0-9a-f]{64})#(0|[1-9][0-9]*)$/;
const FETCH_CHUNK = 50;

interface NoteRef {
  point: Uint8Array;
  txId: string;
  index: number;
  ref: string;
}

/** `viewing` requests `[{ ephemeralPublicKeyHex: Epk.y, ref }]`, 1 to 512, each key canonical and not small-order. */
function parseNoteRefs(value: unknown): NoteRef[] {
  if (!Array.isArray(value) || value.length === 0 || value.length > MAX_ECDH_BATCH) {
    throw new ConfidentialViewingError('InvalidRequest', `expected 1 to ${MAX_ECDH_BATCH} requests`);
  }
  const refs = value.map((entry) => {
    const r = entry as { ephemeralPublicKeyHex?: unknown; ref?: unknown } | null;
    const m = typeof r?.ref === 'string' ? OUT_REF.exec(r.ref) : null;
    if (!m) throw new ConfidentialViewingError('InvalidRequest', 'ref must be "<64 lowercase hex>#<index>"');
    // An index no output can have resolves to nothing (unresolved-ref), as the CIP's grammar sets no bound.
    const index = Number(m[2]);
    return { key: r?.ephemeralPublicKeyHex, txId: m[1], index: Number.isSafeInteger(index) && index < 0x80000000 ? index : -1, ref: r!.ref as string };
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
  if (notOwn.length > 0) return refusedWithInfo(`not-own-ref:${JSON.stringify(notOwn)}`);
  if (unresolved.length > 0) return refusedWithInfo(`unresolved-ref:${JSON.stringify(unresolved)}`);
  return null;
}

const NAME = /^[a-z0-9-]+$/;

/** The CIP's KeySelector: a malformed one is InvalidRequest; a purpose or algorithm this wallet does not offer, or another
 * account, is Refused; a known algorithm the purpose does not allow is InvalidRequest (profile not allowed). */
function parseSelector(value: unknown): { purpose: string; algorithm: Algorithm; generation: number } {
  const key = (typeof value === 'object' && value !== null ? value : {}) as Record<string, unknown>;
  const purpose = key['purpose'];
  const algorithm = key['algorithm'];
  if (typeof purpose !== 'string' || !NAME.test(purpose) || typeof algorithm !== 'string' || !NAME.test(algorithm)) {
    throw new ConfidentialViewingError('InvalidRequest', 'malformed KeySelector');
  }
  const accountIndex = parseIndex(key['accountIndex'], 'accountIndex');
  const generation = parseIndex(key['generation'], 'generation');
  const known = Object.prototype.hasOwnProperty.call(KNOWN_PURPOSES, purpose) ? KNOWN_PURPOSES[purpose] : undefined;
  if (!known) throw new ConfidentialViewingError('Refused', 'purpose not available');
  if (!(ALGORITHMS as readonly string[]).includes(algorithm)) throw new ConfidentialViewingError('Refused', 'profile not available');
  if (!known.algorithms.includes(algorithm as Algorithm)) throw new ConfidentialViewingError('InvalidRequest', 'profile not allowed for the purpose');
  // A Gero wallet is one account: account index 0 of the connected account xpub.
  if (accountIndex !== 0) throw new ConfidentialViewingError('Refused', 'account not available');
  return { purpose, algorithm: algorithm as Algorithm, generation };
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
  // Hard-coded testnet gate (inv. 24), independent of any deployment list: only Preprod and Preview are answered, and
  // the key is derived for their networkId, 0. An unknown network fails closed.
  const networkMagic = deps.networkMagic();
  if (networkMagic === null || !ALLOWED_NETWORK_MAGICS.has(networkMagic)) return { error: APIError.Refused };
  const networkId = encryptionNetworkIdFor(networkMagic);

  const args = (typeof data === 'object' && data !== null ? data : {}) as Record<string, unknown>;
  let selector: ReturnType<typeof parseSelector>;
  let points: Uint8Array[] = [];
  let refs: NoteRef[] = [];
  try {
    selector = parseSelector(args['key']);
    if (op === 'ecdh') refs = parseNoteRefs([args['request']]);
    else if (op === 'ecdhBatch') refs = parseNoteRefs(args['requests']);
    points = refs.map((r) => r.point);
  } catch (e) {
    return errorReply(e);
  }
  const { purpose, algorithm, generation } = selector;
  const known = KNOWN_PURPOSES[purpose];

  // Scoping, before any grant lookup, prompt or password (inv. 20).
  if (op !== 'getPublicKey' && known.scoped) {
    const refusal = await scopedRefusal(refs, deps);
    if (refusal) return refusal;
  }

  const keyScope: KeyScope = { purpose, algorithm, generation, networkId };
  const scope: ConfidentialViewingGrantScope = { walletId: wallet!.id, origin, purpose, accountIndex: 0, generation };
  const grant = await deps.getGrant(scope);
  const consent = !grant || grant.outputs + points.length > GRANT_OUTPUT_LIMIT;

  // A site holding a grant gets the public key without a prompt once it has been derived (the key is public).
  if (op === 'getPublicKey' && !consent) {
    const cached = await deps.cachedKey(wallet!.id, keyScope).catch(() => null);
    if (cached) return { data: cached };
  }

  let approval: unknown;
  try {
    approval = await deps.prompt({
      website: origin,
      favIconUrl,
      op: op === 'getPublicKey' ? 'getPublicKey' : 'ecdh',
      purpose,
      algorithm,
      purposeName: known.name,
      generation,
      count: points.length,
      consent,
    });
  } catch (e) {
    const message = e instanceof Error ? e.message : String(e);
    return { error: message === WALLET_CHANGED_DURING_REQUEST ? APIError.AccountChange : APIError.Refused };
  }

  // The consent behind the answer must still hold when it is released (the CIP's Permission): the active account,
  // the connection, and, when the answer rests on an existing grant, that grant.
  const stillGranted = async () => consent || !!(await deps.getGrant(scope).catch(() => null));
  if (deps.activeWallet()?.id !== wallet!.id) return { error: APIError.AccountChange };
  if (!deps.isWhitelisted(origin) || deps.isLocked() || !(await stillGranted())) return { error: APIError.Refused };

  const password = (approval as { password?: unknown } | null)?.password;
  if (typeof password !== 'string' || password === '') return { error: APIError.Refused };

  let result: EncryptionKeyInfo | string[];
  try {
    // A Gero wallet is one account: account index 0 of the connected account xpub.
    result = await deps.withRootKey(password, (rootKey) => op === 'getPublicKey'
      ? encryptionKeyInfo(rootKey, 0, keyScope)
      : encryptionKeyEcdh(rootKey, 0, keyScope, points));
  } catch (e) {
    return errorReply(e);
  }

  // Deriving takes a key decryption, during which the site may have been disconnected, the grant revoked or the
  // wallet switched or locked. Nothing is released, and no grant recorded, unless the consent still holds now.
  if (deps.activeWallet()?.id !== wallet!.id) return { error: APIError.AccountChange };
  if (!deps.isWhitelisted(origin) || deps.isLocked() || !(await stillGranted())) return { error: APIError.Refused };

  // Count the outputs against the grant before releasing them; if that can't be stored, release nothing. A grant
  // revoked in between is a refusal, not an internal error.
  try {
    if (consent) await deps.addGrant(scope, points.length);
    else if (points.length > 0) await deps.recordOutputs(scope, points.length);
  } catch {
    return { error: (await stillGranted()) ? APIError.InternalError : APIError.Refused };
  }
  if (op === 'getPublicKey') {
    await deps.cacheKey(wallet!.id, keyScope, result as EncryptionKeyInfo).catch(() => undefined);
    return { data: result };
  }
  return { data: op === 'ecdh' ? (result as string[])[0] : result };
}
