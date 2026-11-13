/**
 * Public encryption keys this wallet has derived, so `getPublicKey` can answer a site that holds a grant
 * without asking for the password again (plan cip-113-private-rwa-tokens
 * docs/plans/2026-11-02-cip-aligned-encryption-keys.md).
 *
 * Only public keys live here, keyed by wallet, purpose, algorithm, generation and networkId, under a storage key of
 * their own: the earlier prototype's cache (another tag, so other keys) is deleted at startup with its grants
 * (`dropLegacyEncryptionKeyState`). An entry is written only by
 * the background after a derivation that passed the password check, never from page data. Revoking a grant
 * keeps the entry (the key is not secret); deleting the wallet removes its entries (the key links the user
 * across sites).
 */
import type { EncryptionKeyInfo, KeyScope } from '@/services/cip9001/encryptionKeys';

export const ENCRYPTION_KEY_CACHE_KEY = 'encryptionPublicKeyCache';

export interface CacheStorage {
  read(): Promise<unknown>;
  write(entries: Record<string, EncryptionKeyInfo>): Promise<void>;
}

export function chromeCacheStorage(): CacheStorage {
  return {
    async read() {
      const stored = await chrome.storage.local.get(ENCRYPTION_KEY_CACHE_KEY);
      return stored?.[ENCRYPTION_KEY_CACHE_KEY];
    },
    async write(entries) {
      await chrome.storage.local.set({ [ENCRYPTION_KEY_CACHE_KEY]: entries });
    },
  };
}

function cacheKey(walletId: string, scope: KeyScope): string {
  return [walletId, scope.purpose, scope.algorithm, scope.generation, scope.networkId].join('|');
}

function isInfo(v: unknown, scope: KeyScope): v is EncryptionKeyInfo {
  const e = v as Partial<EncryptionKeyInfo> | null;
  return !!e && typeof e.publicKeyHex === 'string' && /^[0-9a-f]{64}$/.test(e.publicKeyHex)
    && typeof e.path === 'string' && e.purpose === scope.purpose && e.algorithm === scope.algorithm
    && e.generation === scope.generation && e.accountIndex === 0;
}

async function readAll(storage: CacheStorage): Promise<Record<string, EncryptionKeyInfo>> {
  try {
    const raw = await storage.read();
    return raw && typeof raw === 'object' && !Array.isArray(raw) ? { ...(raw as Record<string, EncryptionKeyInfo>) } : {};
  } catch {
    return {};
  }
}

export async function cachedEncryptionKey(
  walletId: string,
  scope: KeyScope,
  storage: CacheStorage = chromeCacheStorage(),
): Promise<EncryptionKeyInfo | null> {
  const entry = (await readAll(storage))[cacheKey(walletId, scope)];
  return isInfo(entry, scope) ? entry : null;
}

export async function cacheEncryptionKey(
  walletId: string,
  scope: KeyScope,
  info: EncryptionKeyInfo,
  storage: CacheStorage = chromeCacheStorage(),
): Promise<void> {
  const all = await readAll(storage);
  const { purpose, algorithm, publicKeyHex, accountIndex, generation, path } = info;
  all[cacheKey(walletId, scope)] = { purpose, algorithm, publicKeyHex, accountIndex, generation, path };
  await storage.write(all);
}

/** Deleting a wallet takes its cached public keys with it. */
export async function forgetEncryptionKeysForWallet(walletId: string, storage: CacheStorage = chromeCacheStorage()): Promise<void> {
  const all = await readAll(storage);
  const kept = Object.fromEntries(Object.entries(all).filter(([k]) => !k.startsWith(`${walletId}|`)));
  if (Object.keys(kept).length !== Object.keys(all).length) await storage.write(kept);
}
