/**
 * One `api.cip9001` call (the "Web-Wallet Bridge - Encryption Keys" CIP: Permission, Encryption
 * Keys API, Errors), end to end, in the background: validate → check the wallet can derive role 6 → scope the refs →
 * the consent revision the batch needs → ask the user in the side panel → re-check consent → derive, compute, wipe →
 * re-check consent → confirm the answers with the purpose → count the outputs → reply.
 *
 * Chrome-free: the whitelist, wallet, grant store, key cache, panel prompt and root-key decryption are
 * injected, so the specs drive the real rules.
 *
 * Error contract (the CIP's Errors table): `Refused` (-3) for a denied, absent or revoked grant, a declined prompt,
 * wallets that cannot derive role 6, a purpose or algorithm this wallet does not offer, an account other than 0,
 * anything but Preprod or Preview (a hard-coded gate; the key is derived for the wallet's own networkId), and an origin
 * over its budget of scoped refs (`deps.scopeBudget`, scopeBudget.ts; taken before the scope, with a fixed `info`);
 * `InvalidRequest` (-1) for a malformed selector, a profile the purpose does not allow, a malformed request, `ref` or
 * `Epk`, or an empty or oversized batch, failing the whole batch; `AccountChange` (-4) when the active wallet changed
 * during the call; `InternalError` (-2) otherwise, including a failure to count the outputs against the grant
 * (nothing is released then).
 *
 * Purposes come from `deps.purpose(name)` (the background's purpose table, chrome/encryptionKeyPurposes.ts): one the
 * deps do not supply is not available (Refused). Each ecdh request carries a purpose-defined `ref`; a malformed one is
 * InvalidRequest. A purpose with a scope (the notes' `viewing`, services/cip9002/viewingPurpose.ts) decides, before the
 * grant lookup, the prompt or any password, which refs it may answer at all; its refusal is InvalidRequest with the
 * scope's `info`. Two optional hooks follow (used by the notes `viewing` purpose):
 *  - `consentRevision(requests)`, read after the scope and before the grant lookup: a grant whose recorded consent
 *    revision is lower (absent = 1) needs the consent screen again, and both consent re-checks require it too. A throw
 *    is InternalError before the grant lookup.
 *  - `confirm(requests, answers)`, synchronous, after the key agreement and the second re-check and before anything is
 *    counted or released: the purpose checks the answers themselves (the `viewing` purpose opens every note with its
 *    answer). Any `info !== null` is InvalidRequest with that info; a throw is InternalError. Either way no grant is
 *    added or upgraded, no output is counted and no answer leaves the background.
 * A purpose with neither hook runs exactly as before. `getPublicKey` is unscoped, needs revision 1 and is
 * never confirmed; with a grant it is answered from the public-key cache without a prompt, once the key has been
 * derived once.
 */
import type { Bip32PrivateKey } from '@cardano-sdk/crypto';
import { APIError } from '@/chrome/config';
import {
  ALGORITHMS,
  encryptionNetworkIdFor,
  ConfidentialViewingError,
  encryptionKeyEcdh,
  encryptionKeyInfo,
  ALLOWED_NETWORK_MAGICS,
  MAX_ECDH_BATCH,
  parseEphemeralPublicKeys,
  parseIndex,
  type Algorithm,
  type EncryptionKeyInfo,
  type KeyScope,
  type PurposeDefinition,
  type PurposeRequest,
} from '@/services/cip9001/encryptionKeys';
import type { ConfidentialViewingGrant, ConfidentialViewingGrantScope } from '@/services/cip9001/encryptionKeyGrants';
import { GRANT_OUTPUT_LIMIT } from '@/services/cip9001/encryptionKeyGrants';
import { SCOPE_BUDGET_EXCEEDED, type ScopeBudget } from '@/services/cip9001/scopeBudget';

export type ConfidentialViewingOp = 'getPublicKey' | 'ecdh' | 'ecdhBatch';

type CardanoApiError = (typeof APIError)[keyof typeof APIError];

/** The CIP's `Capabilities`: what this wallet does for a purpose, sent with its public key. */
export interface EncryptionKeyCapabilities {
  schemes: string[];
  scoping: boolean;
  confirming: boolean;
  secondReader: boolean;
  maxBatch: number;
}

/** `getPublicKey`'s answer: the key (as cached) and the purpose's capabilities. */
export type PublicKeyAnswer = EncryptionKeyInfo & { capabilities: EncryptionKeyCapabilities };

/**
 * The capabilities of a purpose, from the purpose itself: it scopes with a `scope` hook, confirms with `confirm` as well,
 * and serves a second reader only when it confirms (the CIP: secondReader implies confirming, confirming implies
 * scoping, and a wallet that does not scope reports no scheme).
 */
export function capabilitiesFor(known: PurposeDefinition): EncryptionKeyCapabilities {
  const scoping = typeof known.scope === 'function';
  const confirming = scoping && typeof known.confirm === 'function';
  return {
    schemes: scoping ? [...(known.schemes ?? [])] : [],
    scoping,
    confirming,
    secondReader: confirming && known.secondReader === true,
    maxBatch: MAX_ECDH_BATCH,
  };
}

export type ConfidentialViewingReply =
  | { data: PublicKeyAnswer | string | string[] }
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
  /** The record's CIP-1852 account (absent = 0). Confidential paths run on account 0 only. */
  accountIndex?: number;
}

export { ALLOWED_NETWORK_MAGICS };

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
  /** The purpose this wallet answers under `name` (the background's purpose table), or null: not available. */
  purpose(name: string): PurposeDefinition | null;
  /** The per-origin budget of scoped refs (scopeBudget.ts), taken before the scope runs. Absent: nothing is limited. */
  scopeBudget?: ScopeBudget;
}

/** The side panel's wallet-switch guard rejects with this message (background.ts). */
export const WALLET_CHANGED_DURING_REQUEST = 'wallet_changed_during_request';

/**
 * Software wallets with a password-encrypted root key only. Hardware wallets, MPC
 * (Sign in with Google) and watch wallets cannot derive role 6 in the background, and
 * must say so rather than derive from another key. PassKey (PRF) wallets are not wired up
 * yet and are refused as well. Account 0 only: the viewing and pool keys derive from account 0,
 * so a wallet record on another account refuses rather than answer with account 0's keys.
 */
export function canDeriveConfidentialViewingKey(wallet: ActiveWallet | null): boolean {
  if (!wallet) return false;
  return wallet.chain === 'Cardano'
    && wallet.type === 'Normal'
    && wallet.encryptionMethod !== 'prf'
    && wallet.encryptionMethod !== 'mpc'
    && (wallet.accountIndex ?? 0) === 0;
}

function errorReply(e: unknown): ConfidentialViewingReply {
  if (e instanceof ConfidentialViewingError) {
    return { error: e.kind === 'InvalidRequest' ? APIError.InvalidRequest : APIError.Refused };
  }
  return { error: APIError.InternalError };
}

const refusedWithInfo = (info: string): ConfidentialViewingReply => ({ error: { code: APIError.InvalidRequest.code, info } });

/** The ecdh requests `[{ ephemeralPublicKeyHex, ref }]`, 1 to 512: each ref in the purpose's format, each key
 * canonical and not small-order (the profile's rules). Any malformed entry fails the whole batch. */
function parseRequests(value: unknown, purpose: PurposeDefinition): PurposeRequest[] {
  if (!Array.isArray(value) || value.length === 0 || value.length > MAX_ECDH_BATCH) {
    throw new ConfidentialViewingError('InvalidRequest', `expected 1 to ${MAX_ECDH_BATCH} requests`);
  }
  const entries = value.map((entry) => {
    const r = (typeof entry === 'object' && entry !== null ? entry : {}) as { ephemeralPublicKeyHex?: unknown; ref?: unknown };
    if (typeof r.ref !== 'string' || !purpose.validRef(r.ref)) {
      throw new ConfidentialViewingError('InvalidRequest', 'ref is not in the purpose\'s format');
    }
    return { key: r.ephemeralPublicKeyHex, ref: r.ref };
  });
  const points = parseEphemeralPublicKeys(entries.map((e) => e.key));
  return entries.map((e, i) => ({ point: points[i], ref: e.ref }));
}

/** The purpose a selector names, if the deps supply a usable definition for it. */
function purposeFor(name: string, deps: ConfidentialViewingDeps): PurposeDefinition | null {
  let known: PurposeDefinition | null = null;
  try {
    known = deps.purpose(name);
  } catch {
    known = null;
  }
  return known && Array.isArray(known.algorithms) && typeof known.validRef === 'function' ? known : null;
}

const NAME = /^[a-z0-9-]+$/;

/** The CIP's KeySelector: a malformed one is InvalidRequest; a purpose or algorithm this wallet does not offer, or another
 * account, is Refused; a known algorithm the purpose does not allow is InvalidRequest (profile not allowed). */
function parseSelector(value: unknown, deps: ConfidentialViewingDeps): { purpose: string; known: PurposeDefinition; algorithm: Algorithm; generation: number } {
  const key = (typeof value === 'object' && value !== null ? value : {}) as Record<string, unknown>;
  const purpose = key['purpose'];
  const algorithm = key['algorithm'];
  if (typeof purpose !== 'string' || !NAME.test(purpose) || typeof algorithm !== 'string' || !NAME.test(algorithm)) {
    throw new ConfidentialViewingError('InvalidRequest', 'malformed KeySelector');
  }
  const accountIndex = parseIndex(key['accountIndex'], 'accountIndex');
  const generation = parseIndex(key['generation'], 'generation');
  const known = purposeFor(purpose, deps);
  if (!known) throw new ConfidentialViewingError('Refused', 'purpose not available');
  if (!(ALGORITHMS as readonly string[]).includes(algorithm)) throw new ConfidentialViewingError('Refused', 'profile not available');
  if (!known.algorithms.includes(algorithm as Algorithm)) throw new ConfidentialViewingError('InvalidRequest', 'profile not allowed for the purpose');
  // A Gero wallet is one account: account index 0 of the connected account xpub.
  if (accountIndex !== 0) throw new ConfidentialViewingError('Refused', 'account not available');
  return { purpose, known, algorithm: algorithm as Algorithm, generation };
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
  // Hard-coded testnet gate, independent of any deployment list: only Preprod and Preview are answered, and
  // the key is derived for their networkId, 0. An unknown network fails closed.
  const networkMagic = deps.networkMagic();
  if (networkMagic === null || !ALLOWED_NETWORK_MAGICS.has(networkMagic)) return { error: APIError.Refused };
  const networkId = encryptionNetworkIdFor(networkMagic);

  const args = (typeof data === 'object' && data !== null ? data : {}) as Record<string, unknown>;
  let selector: ReturnType<typeof parseSelector>;
  let points: Uint8Array[] = [];
  let requests: PurposeRequest[] = [];
  try {
    selector = parseSelector(args['key'], deps);
    if (op === 'ecdh') requests = parseRequests([args['request']], selector.known);
    else if (op === 'ecdhBatch') requests = parseRequests(args['requests'], selector.known);
    points = requests.map((r) => r.point);
  } catch (e) {
    return errorReply(e);
  }
  const { purpose, known, algorithm, generation } = selector;

  // Scoping, before any grant lookup, prompt or password.
  if (op !== 'getPublicKey' && known.scope) {
    // The scope resolves every ref from the chain: an origin's refs are budgeted first. A budget that throws refuses.
    if (deps.scopeBudget) {
      let withinBudget = false;
      try {
        withinBudget = deps.scopeBudget.take(origin, requests.length) === true;
      } catch {
        return { error: APIError.Refused };
      }
      if (!withinBudget) return { error: { code: APIError.Refused.code, info: SCOPE_BUDGET_EXCEEDED } };
    }
    let info: string | null;
    try {
      info = await known.scope(requests);
    } catch {
      return { error: APIError.InternalError };
    }
    if (info) return refusedWithInfo(info);
  }

  // The consent revision this batch needs (1 = any grant), before the grant lookup. A broken purpose stores nothing.
  let needed = 1;
  if (op !== 'getPublicKey' && known.consentRevision) {
    try {
      needed = known.consentRevision(requests);
    } catch {
      return { error: APIError.InternalError };
    }
    if (!Number.isInteger(needed) || needed < 1) return { error: APIError.InternalError };
  }
  const revisionOf = (g: ConfidentialViewingGrant) => g.consentRevision ?? 1;

  const keyScope: KeyScope = { purpose, algorithm, generation, networkId };
  const scope: ConfidentialViewingGrantScope = { walletId: wallet!.id, origin, purpose, accountIndex: 0, generation };
  const grant = await deps.getGrant(scope);
  const consent = !grant || grant.outputs + points.length > GRANT_OUTPUT_LIMIT || revisionOf(grant) < needed;

  // A site holding a grant gets the public key without a prompt once it has been derived (the key is public).
  if (op === 'getPublicKey' && !consent) {
    const cached = await deps.cachedKey(wallet!.id, keyScope).catch(() => null);
    if (cached) return { data: { ...cached, capabilities: capabilitiesFor(known) } };
  }

  let approval: unknown;
  try {
    approval = await deps.prompt({
      website: origin,
      favIconUrl,
      op: op === 'getPublicKey' ? 'getPublicKey' : 'ecdh',
      purpose,
      algorithm,
      purposeName: known.consentName,
      generation,
      count: points.length,
      consent,
    });
  } catch (e) {
    const message = e instanceof Error ? e.message : String(e);
    return { error: message === WALLET_CHANGED_DURING_REQUEST ? APIError.AccountChange : APIError.Refused };
  }

  // The consent behind the answer must still hold when it is released (the CIP's Permission): the active account,
  // the connection, and, when the answer rests on an existing grant, that grant at the revision the batch needs (a
  // record replaced meanwhile by one with a lower revision does not count).
  const stillGranted = async () => {
    if (consent) return true;
    const current = await deps.getGrant(scope).catch(() => null);
    return !!current && revisionOf(current) >= needed;
  };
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

  // The purpose's check of the answers themselves, synchronous so that nothing changes between the re-check above and
  // the counting below. Nothing has been stored, counted or released yet, so a refusal or a throw leaves no trace.
  if (op !== 'getPublicKey' && known.confirm) {
    let verdict: unknown;
    try {
      verdict = known.confirm(requests, result as string[]);
    } catch {
      return { error: APIError.InternalError };
    }
    if (verdict !== null) return typeof verdict === 'string' ? refusedWithInfo(verdict) : { error: APIError.InternalError };
  }

  // Count the outputs against the grant before releasing them; if that can't be stored, release nothing. A grant
  // revoked in between is a refusal, not an internal error.
  try {
    if (consent) await deps.addGrant(scope, points.length);
    else if (points.length > 0) await deps.recordOutputs(scope, points.length);
  } catch {
    return { error: (await stillGranted()) ? APIError.InternalError : APIError.Refused };
  }
  if (op === 'getPublicKey') {
    // The cache keeps the bare key; the capabilities are the purpose's, added to every answer.
    await deps.cacheKey(wallet!.id, keyScope, result as EncryptionKeyInfo).catch(() => undefined);
    return { data: { ...(result as EncryptionKeyInfo), capabilities: capabilitiesFor(known) } };
  }
  return { data: op === 'ecdh' ? (result as string[])[0] : (result as string[]) };
}
