/**
 * The shielded pool's two page calls, end to end in the background (experimental; dApp plan cip-113-private-rwa-tokens
 * docs/plans/2026-11-13-shielded-pool-experimental.md, WP-87/88/89):
 *
 *  - `cip9001.getPoolProvingKey({accountIndex?, generation?})` → {akX, akY, nk, ivk, owner, pkEncX, pkEncY} (decimal):
 *    the per-origin consent with the spending password, as the viewing key's ECDH grant (encryptionKeysRequest.ts):
 *    a consent screen while no `pool` grant exists for this wallet, origin, account and generation, the password
 *    otherwise, every time. `ask` never leaves the root-key closure.
 *  - `cip9002.signPoolSpend(statement)` → {rX, rY, s} (decimal): needs that grant (no consent, no signature). The
 *    statement is parsed and every recipient's Join verified on chain before any prompt (poolStatement.ts phase A); the
 *    password then unlocks the keys, Gero verifies the openings, computes m and signs inside the closure (phase B); the
 *    signature is released only after the user confirms the verified summary in a second panel step.
 *
 * Both refuse (Refused, -3) on any network outside CIP113_POOL_NETWORKS (Preprod) or mainnet, a locked wallet, a site
 * that is not connected, a wallet that cannot derive role 6, an account other than 0, a declined prompt; a malformed
 * argument is InvalidRequest (-1); a statement Gero will not sign is Refused with the reason as `info`
 * (poolStatement.ts#PoolRefusal); the active wallet changing during the call is AccountChange (-4).
 *
 * Chrome-free: everything is injected, so the specs drive the real rules.
 */
import type { Bip32PrivateKey } from '@cardano-sdk/crypto';
import { Cardano } from '@cardano-sdk/core';
import { APIError } from '@/chrome/config';
import {
  ALLOWED_NETWORK_MAGICS,
  encryptionNetworkIdFor,
  ConfidentialViewingError,
  parseIndex,
  withViewingScalarFor,
} from '@/services/cip9001/encryptionKeys';
import {
  canDeriveConfidentialViewingKey,
  WALLET_CHANGED_DURING_REQUEST,
  type ActiveWallet,
} from '@/services/cip9001/encryptionKeysRequest';
import type { ConfidentialViewingGrant, ConfidentialViewingGrantScope } from '@/services/cip9001/encryptionKeyGrants';
import type { TransactionsCborFetcher } from '@/services/cip9002/cip113SignGate';
import { openNote } from '@/services/cip9002/cip113NoteOpening';
import { beToBigint, publicKeyY } from '@/services/cip9002/confidentialNoteCipher';
import { isPoolNetwork, publicProvingKey, withPoolKeys, type PoolProvingKey } from '@/services/cip9002/poolKeys';
import {
  classifyExitNote,
  parsePoolStatement,
  prepareParsedStatement,
  PoolStatementError,
  verifyAndSignStatement,
  type ExitNote,
  type PoolSpendSummary,
  type PoolStatement,
  type PreparedStatement,
} from '@/services/cip9002/poolStatement';
import { CIP113_MAX_VIEWING_GENERATIONS } from '@/services/cip9002/cip113RelaxedSign';

/** The grant purpose of the pool's proving key (one grant per wallet, origin, account and generation). */
export const POOL_PURPOSE = 'pool';

type CardanoApiError = (typeof APIError)[keyof typeof APIError];
export type PoolReply<T> = { data: T } | { error: CardanoApiError } | { error: { code: number; info: string } };

/** What the side panel shows. Built from explicit fields only, never page data. */
export type PoolPromptPayload =
  | { website: string; favIconUrl?: string; op: 'provingKey'; generation: number; consent: boolean }
  | { website: string; favIconUrl?: string; op: 'spendUnlock'; kind: 'join' | 'pay' | 'exit'; generation: number }
  | { website: string; favIconUrl?: string; op: 'spendConfirm'; summary: PoolSpendSummary };

export interface PoolRequestDeps {
  isWhitelisted(origin: string): boolean;
  isLocked(): boolean;
  activeWallet(): ActiveWallet | null;
  /** The active wallet's network (`Network.*`), never the page's. */
  network(): string | null;
  /** The active wallet's network magic, or null when unknown. */
  networkMagic(): number | null;
  getGrant(scope: ConfidentialViewingGrantScope): Promise<ConfidentialViewingGrant | null>;
  addGrant(scope: ConfidentialViewingGrantScope, outputs: number): Promise<void>;
  /** Resolves with what the panel returned on approval; rejects on decline or a dead panel. */
  prompt(payload: PoolPromptPayload): Promise<unknown>;
  /** Decrypts the root key with the spending password, hands it to `use`, and drops it. */
  withRootKey<T>(password: string, use: (rootKey: Bip32PrivateKey) => T): Promise<T>;
  /** This account's stake key hash (blake2b-224, hex), derived by the wallet; null when unknown. */
  ownStakeKeyHash(): string | null;
  /** Gero's own chain provider (`POST /api/transactions/cbor`). */
  fetchTransactionsCbor: TransactionsCborFetcher;
}

const refused = { error: APIError.Refused } as const;
const invalid = { error: APIError.InvalidRequest } as const;
const refusedWithInfo = (info: string) => ({ error: { code: APIError.Refused.code, info } });

interface Gate { wallet: ActiveWallet; networkId: number }

/** The gates both calls share, before anything else. */
function gate(origin: string | undefined, deps: PoolRequestDeps): Gate | null {
  if (!origin || !deps.isWhitelisted(origin) || deps.isLocked()) return null;
  const wallet = deps.activeWallet();
  if (!canDeriveConfidentialViewingKey(wallet)) return null;
  if (!isPoolNetwork(deps.network())) return null;
  const magic = deps.networkMagic();
  if (magic === null || !ALLOWED_NETWORK_MAGICS.has(magic)) return null;
  return { wallet: wallet!, networkId: encryptionNetworkIdFor(magic) };
}

/** The consent still holds: same wallet, connected, unlocked, still on a pool network, and the grant (when one was relied on). */
async function stillHolds(origin: string, g: Gate, scope: ConfidentialViewingGrantScope, needGrant: boolean, deps: PoolRequestDeps):
  Promise<'ok' | 'account' | 'refused'> {
  if (deps.activeWallet()?.id !== g.wallet.id) return 'account';
  if (!deps.isWhitelisted(origin) || deps.isLocked() || !isPoolNetwork(deps.network())) return 'refused';
  if (needGrant && !(await deps.getGrant(scope).catch(() => null))) return 'refused';
  return 'ok';
}

const holdReply = (h: 'account' | 'refused') => ({ error: h === 'account' ? APIError.AccountChange : APIError.Refused });

async function ask(payload: PoolPromptPayload, deps: PoolRequestDeps): Promise<{ kind: 'answered'; value: unknown } | { kind: 'failed'; account: boolean }> {
  try {
    return { kind: 'answered', value: await deps.prompt(payload) };
  } catch (e) {
    const message = e instanceof Error ? e.message : String(e);
    return { kind: 'failed', account: message === WALLET_CHANGED_DURING_REQUEST };
  }
}

function selector(data: unknown): { generation: number } {
  const args = (typeof data === 'object' && data !== null ? data : {}) as Record<string, unknown>;
  const accountIndex = parseIndex(args['accountIndex'], 'accountIndex');
  const generation = parseIndex(args['generation'], 'generation');
  // A Gero wallet is one account: account index 0.
  if (accountIndex !== 0) throw new ConfidentialViewingError('Refused', 'account not available');
  return { generation };
}

/** `cip9001.getPoolProvingKey`. */
export async function runPoolProvingKeyRequest(
  origin: string | undefined,
  data: unknown,
  favIconUrl: string | undefined,
  deps: PoolRequestDeps,
): Promise<PoolReply<PoolProvingKey>> {
  const g = gate(origin, deps);
  if (!g) return refused;
  let generation: number;
  try {
    ({ generation } = selector(data));
  } catch (e) {
    return e instanceof ConfidentialViewingError && e.kind === 'Refused' ? refused : invalid;
  }
  const scope: ConfidentialViewingGrantScope = { walletId: g.wallet.id, origin: origin!, purpose: POOL_PURPOSE, accountIndex: 0, generation };
  const consent = !(await deps.getGrant(scope).catch(() => null));

  const answer = await ask({ website: origin!, favIconUrl, op: 'provingKey', generation, consent }, deps);
  if (answer.kind === 'failed') return { error: answer.account ? APIError.AccountChange : APIError.Refused };
  const before = await stillHolds(origin!, g, scope, !consent, deps);
  if (before !== 'ok') return holdReply(before);
  const password = (answer.value as { password?: unknown } | null)?.password;
  if (typeof password !== 'string' || password === '') return refused;

  let key: PoolProvingKey;
  try {
    key = await deps.withRootKey(password, (rootKey) => withPoolKeys(rootKey, 0, generation, g.networkId, publicProvingKey));
  } catch {
    return refused;
  }
  const after = await stillHolds(origin!, g, scope, !consent, deps);
  if (after !== 'ok') return holdReply(after);
  if (consent) {
    try {
      await deps.addGrant(scope, 0);
    } catch {
      return { error: APIError.InternalError };
    }
  }
  return { data: key };
}

/** The exit note's value under the wallet's viewing key whose public key's y is `pkY` (generations 0..3), or null. */
function exitNoteOpener(rootKey: Bip32PrivateKey, networkId: number): (note: ExitNote) => bigint | null {
  return (note) => {
    const classified = classifyExitNote(note);
    if (!classified) return null;
    for (let generation = 0; generation < CIP113_MAX_VIEWING_GENERATIONS; generation++) {
      const v = withViewingScalarFor(rootKey, 0, generation, networkId, (scalar) => {
        if (publicKeyY(beToBigint(scalar)) !== note.pkY) return undefined;
        const opened = openNote(classified, scalar);
        return opened.kind === 'opened' ? opened.v : null;
      });
      if (v !== undefined) return v;
    }
    return null;
  };
}

/** `cip9002.signPoolSpend`. */
export async function runPoolSpendRequest(
  origin: string | undefined,
  data: unknown,
  favIconUrl: string | undefined,
  deps: PoolRequestDeps,
): Promise<PoolReply<{ rX: string; rY: string; s: string }>> {
  const g = gate(origin, deps);
  if (!g) return refused;
  const statementArg = (typeof data === 'object' && data !== null ? (data as Record<string, unknown>)['statement'] : undefined);

  let statement: PoolStatement;
  try {
    statement = parsePoolStatement(statementArg);
  } catch (e) {
    return e instanceof PoolStatementError ? invalid : { error: APIError.InternalError };
  }
  const { generation, kind } = statement;
  const scope: ConfidentialViewingGrantScope = { walletId: g.wallet.id, origin: origin!, purpose: POOL_PURPOSE, accountIndex: 0, generation };
  // No consent, no signature: the site must hold the pool grant (getPoolProvingKey's consent). Checked before Gero
  // fetches anything for the site.
  if (!(await deps.getGrant(scope).catch(() => null))) return refused;

  // Phase A: verify the recipients' Joins through Gero's own provider, before any prompt or password.
  let prepared: PreparedStatement;
  try {
    prepared = await prepareParsedStatement(statement, deps.fetchTransactionsCbor);
  } catch (e) {
    if (e instanceof PoolStatementError) return e.reason === 'malformed' ? invalid : refusedWithInfo(e.reason);
    return { error: APIError.InternalError };
  }

  const unlock = await ask({ website: origin!, favIconUrl, op: 'spendUnlock', kind, generation }, deps);
  if (unlock.kind === 'failed') return { error: unlock.account ? APIError.AccountChange : APIError.Refused };
  const before = await stillHolds(origin!, g, scope, true, deps);
  if (before !== 'ok') return holdReply(before);
  const password = (unlock.value as { password?: unknown } | null)?.password;
  if (typeof password !== 'string' || password === '') return refused;

  const ownStakeKeyHash = deps.ownStakeKeyHash();
  // Phase B, inside the root-key closure: verify against the wallet's own keys, compute m, sign.
  type Outcome = { kind: 'signed'; summary: PoolSpendSummary; signature: { rX: string; rY: string; s: string } } | { kind: 'refused'; reason: string };
  let outcome: Outcome;
  try {
    outcome = await deps.withRootKey(password, (rootKey): Outcome => withPoolKeys(rootKey, 0, generation, g.networkId, (keys) => {
      try {
        const r = verifyAndSignStatement(prepared, keys, {
          ownStakeKeyHash: typeof ownStakeKeyHash === 'string' ? ownStakeKeyHash.toLowerCase() : null,
          networkId: g.networkId === 1 ? Cardano.NetworkId.Mainnet : Cardano.NetworkId.Testnet,
          openOwnExitNote: exitNoteOpener(rootKey, g.networkId),
        });
        return { kind: 'signed', summary: r.summary, signature: r.signature };
      } catch (e) {
        if (e instanceof PoolStatementError) return { kind: 'refused', reason: e.reason };
        throw e;
      }
    }));
  } catch {
    return refused;
  }
  const after = await stillHolds(origin!, g, scope, true, deps);
  if (after !== 'ok') return holdReply(after);
  if (outcome.kind === 'refused') return refusedWithInfo(outcome.reason);

  // The verified summary; the signature leaves only on the user's explicit confirmation.
  const confirm = await ask({ website: origin!, favIconUrl, op: 'spendConfirm', summary: outcome.summary }, deps);
  if (confirm.kind === 'failed') return { error: confirm.account ? APIError.AccountChange : APIError.Refused };
  if ((confirm.value as { confirmed?: unknown } | null)?.confirmed !== true) return refused;
  const last = await stillHolds(origin!, g, scope, true, deps);
  if (last !== 'ok') return holdReply(last);
  return { data: outcome.signature };
}
