/**
 * Grants for the CIP-30 encryption-keys extension (example number 9001, `services/cip9001/encryptionKeys.ts`; the
 * "Web-Wallet Bridge - Encryption Keys" CIP, Permission).
 *
 * A grant is the user's answer to the purpose's consent wording for «origin», and it is scoped to exactly one
 * wallet, origin, purpose, account index and generation, as the CIP requires. Another purpose or generation is a
 * different question and needs its own consent. A record missing any of these fields authorizes nothing. The grants
 * of the earlier prototype (keyed by suite, label and index, under another storage key) are deleted once, at startup
 * ({@link dropLegacyEncryptionKeyState}): their keys no longer exist.
 *
 * A grant counts the shared values it has released (`outputs`) and lapses after {@link GRANT_OUTPUT_LIMIT}:
 * a static Diffie–Hellman oracle leaks at most about ½·log₂ q bits of the key after q outputs, so one grant is
 * bounded at about 10 bits. Consenting again resets the count.
 *
 * A grant is not a session: the wallet still needs the spending password for every key agreement, because
 * the key is derived from the root key and discarded each time.
 *
 * A grant records the revision of the consent wording the user saw (`consentRevision`, {@link CONSENT_REVISION}):
 * absent means 1, a grant given before the wording named what an issuer's grant reads (the Encryption Keys CIP, Permission: each grant records which wording it showed; the notes CIP §7.3 "Consequences"). A purpose may need a higher revision for
 * a batch (the `viewing` purpose needs 2 for another holder's note); the request flow then shows the consent screen
 * again, once, and the new consent replaces the record with the current revision. Old records need no migration.
 *
 * Stored in chrome.storage.local rather than background memory, so it survives MV3 worker restarts, and so
 * the Connected dApps screen can list and revoke grants directly. The background reads it on every request,
 * so a revoke takes effect on the next call.
 */

export interface ConfidentialViewingGrantScope {
  walletId: string;
  origin: string;
  purpose: string;
  accountIndex: number;
  generation: number;
}

export interface ConfidentialViewingGrant extends ConfidentialViewingGrantScope {
  grantedAt: number;
  /** Shared values released under this grant since it was given. */
  outputs: number;
  /** The revision of the consent wording the user saw: an integer >= 1; absent means 1. */
  consentRevision?: number;
}

/** After this many outputs a grant lapses and the next call asks for consent again (the Encryption Keys CIP, Permission). */
export const GRANT_OUTPUT_LIMIT = 2 ** 20;

/** The revision of the consent wording every consent screen shows now; {@link addGrant} records it. */
export const CONSENT_REVISION = 2;

export const CONFIDENTIAL_VIEWING_GRANTS_KEY = 'encryptionKeyGrants';

/** The storage keys of the earlier prototype's grants and public-key cache: derived under another tag, now dead. */
export const LEGACY_ENCRYPTION_KEY_STORAGE_KEYS = ['confidentialViewingGrants', 'encryptionKeyCache'] as const;

/** Deletes the earlier prototype's grants and cached public keys, once per startup (idempotent). Their keys were
 * derived under another tag, so a grant would match nothing and a cached key would be a key nobody can use. */
export async function dropLegacyEncryptionKeyState(
  remove: (keys: string[]) => Promise<void> = (keys) => chrome.storage.local.remove(keys),
): Promise<void> {
  await remove([...LEGACY_ENCRYPTION_KEY_STORAGE_KEYS]);
}

/** Where the grant list lives. Injected so the rules can be tested without chrome. */
export interface GrantStorage {
  read(): Promise<unknown>;
  write(grants: ConfidentialViewingGrant[]): Promise<void>;
}

export function chromeGrantStorage(): GrantStorage {
  return {
    async read() {
      const stored = await chrome.storage.local.get(CONFIDENTIAL_VIEWING_GRANTS_KEY);
      return stored?.[CONFIDENTIAL_VIEWING_GRANTS_KEY];
    },
    async write(grants) {
      await chrome.storage.local.set({ [CONFIDENTIAL_VIEWING_GRANTS_KEY]: grants });
    },
  };
}

const isIndex = (v: unknown): v is number => typeof v === 'number' && Number.isInteger(v) && v >= 0;
const isName = (v: unknown): v is string => typeof v === 'string' && /^[a-z0-9-]+$/.test(v);

/** A consent revision: absent (a grant given before revisions existed, 1) or an integer >= 1. */
const isRevision = (v: unknown): boolean => v === undefined || (typeof v === 'number' && Number.isInteger(v) && v >= 1);

/** Every scope field present with its exact type, and a revision absent or valid; anything less is not a grant. */
export function isGrant(value: unknown): value is ConfidentialViewingGrant {
  if (typeof value !== 'object' || value === null) return false;
  const g = value as Record<string, unknown>;
  return typeof g['walletId'] === 'string' && g['walletId'] !== ''
    && typeof g['origin'] === 'string' && g['origin'] !== ''
    && isName(g['purpose'])
    && isIndex(g['accountIndex'])
    && isIndex(g['generation'])
    && isIndex(g['outputs'])
    && typeof g['grantedAt'] === 'number'
    && isRevision(g['consentRevision']);
}

function sameScope(a: ConfidentialViewingGrantScope, b: ConfidentialViewingGrantScope): boolean {
  return a.walletId === b.walletId && a.origin === b.origin
    && a.purpose === b.purpose && a.accountIndex === b.accountIndex && a.generation === b.generation;
}

export async function listGrants(storage: GrantStorage = chromeGrantStorage()): Promise<ConfidentialViewingGrant[]> {
  try {
    const raw = await storage.read();
    return Array.isArray(raw) ? raw.filter(isGrant) : [];
  } catch {
    // An unreadable store grants nothing.
    return [];
  }
}

export async function getGrant(
  scope: ConfidentialViewingGrantScope,
  storage: GrantStorage = chromeGrantStorage(),
): Promise<ConfidentialViewingGrant | null> {
  return (await listGrants(storage)).find((g) => sameScope(g, scope)) ?? null;
}

/** Whether a grant exists for the scope and can still release `count` more outputs. */
export async function hasGrant(
  scope: ConfidentialViewingGrantScope,
  storage: GrantStorage = chromeGrantStorage(),
  count = 0,
): Promise<boolean> {
  const grant = await getGrant(scope, storage);
  return !!grant && grant.outputs + count <= GRANT_OUTPUT_LIMIT;
}

/**
 * Every change is a read-modify-write of one list, and the background (adding a grant
 * after a consent) and the UI (revoking one in Connected dApps, or on disconnect) write it
 * from different contexts. Without mutual exclusion a revoke that lands between an add's
 * read and its write is silently undone. The Web Locks API is shared by every context of
 * the extension's origin, service worker included; where it is missing (unit tests), an
 * in-context queue keeps the same ordering for callers in one context.
 */
const GRANTS_LOCK = 'gero.confidentialViewingGrants';
let localQueue: Promise<unknown> = Promise.resolve();

function withGrantsLock<T>(mutate: () => Promise<T>): Promise<T> {
  const locks = (globalThis as { navigator?: { locks?: LockManager } }).navigator?.locks;
  if (locks && typeof locks.request === 'function') {
    return locks.request(GRANTS_LOCK, mutate) as Promise<T>;
  }
  const run = localQueue.then(mutate, mutate);
  localQueue = run.catch(() => undefined);
  return run;
}

/** A consent: the scope's grant, new or replacing a lapsed or older one, with `outputs` released so far and the
 * current consent revision (every consent screen shows the current wording). */
export async function addGrant(
  scope: ConfidentialViewingGrantScope,
  storage: GrantStorage = chromeGrantStorage(),
  now: () => number = Date.now,
  outputs = 0,
): Promise<void> {
  await withGrantsLock(async () => {
    const grants = (await listGrants(storage)).filter((g) => !sameScope(g, scope));
    const { walletId, origin, purpose, accountIndex, generation } = scope;
    await storage.write([
      ...grants,
      { walletId, origin, purpose, accountIndex, generation, grantedAt: now(), outputs, consentRevision: CONSENT_REVISION },
    ]);
  });
}

/**
 * Counts `count` more outputs against the scope's grant. Throws when there is no grant or the write fails:
 * the caller then releases nothing, so the limit holds even when storage does not.
 */
export async function recordOutputs(
  scope: ConfidentialViewingGrantScope,
  count: number,
  storage: GrantStorage = chromeGrantStorage(),
): Promise<void> {
  await withGrantsLock(async () => {
    const grants = await listGrants(storage);
    const at = grants.findIndex((g) => sameScope(g, scope));
    if (at < 0) throw new Error('no grant to count against');
    grants[at] = { ...grants[at], outputs: grants[at].outputs + count };
    await storage.write(grants);
  });
}

/** Drop every grant `matches` selects, under the lock. */
async function revokeWhere(matches: (g: ConfidentialViewingGrant) => boolean, storage: GrantStorage): Promise<void> {
  await withGrantsLock(async () => {
    const grants = await listGrants(storage);
    const kept = grants.filter((g) => !matches(g));
    if (kept.length !== grants.length) await storage.write(kept);
  });
}

export async function revokeGrant(scope: ConfidentialViewingGrantScope, storage: GrantStorage = chromeGrantStorage()): Promise<void> {
  await revokeWhere((g) => sameScope(g, scope), storage);
}

/** Disconnecting a dApp takes its encryption-key grants with it. */
export async function revokeGrantsForOrigin(
  walletId: string,
  originMatches: (origin: string) => boolean,
  storage: GrantStorage = chromeGrantStorage(),
): Promise<void> {
  await revokeWhere((g) => g.walletId === walletId && originMatches(g.origin), storage);
}

/** Deleting a wallet takes all of its grants with it (gero-db deleteWalletLeftovers). */
export async function revokeGrantsForWallet(walletId: string, storage: GrantStorage = chromeGrantStorage()): Promise<void> {
  await revokeWhere((g) => g.walletId === walletId, storage);
}
