/**
 * Grants for the experimental CIP-30 confidential-viewing extension
 * (`src/chrome/confidentialViewing.ts`).
 *
 * A grant is the user's answer to "«origin» is asking to read the confidential amounts in
 * your account", and it is scoped to exactly one wallet, origin, account index and viewing
 * key generation. A different account or generation is a different question and needs its
 * own consent. A record missing any of the four fields authorizes nothing, so an
 * origin-only grant (the shape a looser design would store) never matches.
 *
 * A grant is not a session: the wallet still needs the spending password for every call,
 * because the viewing key is derived from the root key and discarded each time.
 *
 * Stored in chrome.storage.local rather than background memory, so it survives MV3 worker
 * restarts, and so the Connected dApps screen can list and revoke grants directly. The
 * background reads it on every request, so a revoke takes effect on the next call.
 */

export interface ConfidentialViewingGrantScope {
  walletId: string;
  origin: string;
  accountIndex: number;
  generation: number;
}

export interface ConfidentialViewingGrant extends ConfidentialViewingGrantScope {
  grantedAt: number;
}

export const CONFIDENTIAL_VIEWING_GRANTS_KEY = 'confidentialViewingGrants';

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

/** Every scope field present with its exact type; anything less is not a grant. */
export function isGrant(value: unknown): value is ConfidentialViewingGrant {
  if (typeof value !== 'object' || value === null) return false;
  const g = value as Record<string, unknown>;
  return typeof g['walletId'] === 'string' && g['walletId'] !== ''
    && typeof g['origin'] === 'string' && g['origin'] !== ''
    && isIndex(g['accountIndex'])
    && isIndex(g['generation'])
    && typeof g['grantedAt'] === 'number';
}

function sameScope(a: ConfidentialViewingGrantScope, b: ConfidentialViewingGrantScope): boolean {
  return a.walletId === b.walletId && a.origin === b.origin
    && a.accountIndex === b.accountIndex && a.generation === b.generation;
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

export async function hasGrant(scope: ConfidentialViewingGrantScope, storage: GrantStorage = chromeGrantStorage()): Promise<boolean> {
  return (await listGrants(storage)).some((g) => sameScope(g, scope));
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

export async function addGrant(
  scope: ConfidentialViewingGrantScope,
  storage: GrantStorage = chromeGrantStorage(),
  now: () => number = Date.now,
): Promise<void> {
  await withGrantsLock(async () => {
    const grants = await listGrants(storage);
    if (grants.some((g) => sameScope(g, scope))) return;
    const { walletId, origin, accountIndex, generation } = scope;
    await storage.write([...grants, { walletId, origin, accountIndex, generation, grantedAt: now() }]);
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

/** Disconnecting a dApp takes its confidential-viewing grants with it. */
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
