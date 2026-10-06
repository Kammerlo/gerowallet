/**
 * One `api.experimental.confidentialViewing` call, end to end, in the background:
 * validate → check the wallet can derive role 6 → ask the user in the side panel →
 * re-check consent → derive, compute, wipe → reply.
 *
 * Chrome-free: the whitelist, wallet, grant store, panel prompt and root-key decryption
 * are injected, so `confidentialViewingGrants.spec.ts` drives the real rules.
 *
 * Error contract (cip-113-private-rwa-tokens `docs/cip30-extension.md` §6): `Refused` (-3) for a denied or absent grant, a declined
 * prompt, and wallets that cannot derive role 6; `InvalidRequest` (-1) for a malformed
 * point or index, failing the whole batch; `AccountChange` (-4) when the active wallet
 * changed while the prompt was open; `InternalError` (-2) otherwise.
 */
import type { Bip32PrivateKey } from '@cardano-sdk/crypto';
import { APIError } from '@/chrome/config';
import {
  ConfidentialViewingError,
  parseEphemeralPublicKeys,
  parseIndex,
  viewingKeyEcdhBatch,
  viewingKeyInfo,
  type ViewingKeyInfo,
} from '@/chrome/confidentialViewing';
import type { ConfidentialViewingGrantScope } from '@/stores/confidentialViewingGrants';

export type ConfidentialViewingOp = 'getViewingKey' | 'ecdhBatch';

type CardanoApiError = (typeof APIError)[keyof typeof APIError];

export type ConfidentialViewingReply =
  | { data: ViewingKeyInfo | string[] }
  | { error: CardanoApiError };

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

  const args = (typeof data === 'object' && data !== null ? data : {}) as Record<string, unknown>;
  let accountIndex: number;
  let generation: number;
  let points: Uint8Array[] = [];
  try {
    accountIndex = parseIndex(args['accountIndex'], 'accountIndex');
    generation = parseIndex(args['generation'], 'generation');
    if (op === 'ecdhBatch') points = parseEphemeralPublicKeys(args['ephemeralPublicKeysHex']);
  } catch (e) {
    return errorReply(e);
  }
  // A Gero wallet is one account (index 0, the account xpub the dApp is connected to).
  // Another index is well-formed but not something this connection may read.
  if (accountIndex !== 0) return { error: APIError.Refused };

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
