// src/stores/encryptionKeyCache.spec.ts
//
// The public-key cache behind a prompt-free getPublicKey: entries are per wallet, purpose, algorithm, generation and
// networkId; an entry for another scope or a malformed one is never answered; deleting a wallet clears only its entries.
// Also: the signing hold path and Reveal refuse mainnet and any network without an allowed magic (fail closed).
import { describe, it, expect } from 'vitest';
import { cacheEncryptionKey, cachedEncryptionKey, forgetEncryptionKeysForWallet, type CacheStorage } from './encryptionKeyCache';
import { ALLOWED_NETWORK_MAGICS, encryptionNetworkIdFor } from '@/services/cip9001/encryptionKeys';
import type { KeyScope } from '@/services/cip9001/encryptionKeys';

function memory(initial: unknown = undefined): CacheStorage & { data: unknown } {
  const store = {
    data: initial,
    async read() { return store.data; },
    async write(entries: Record<string, unknown>) { store.data = JSON.parse(JSON.stringify(entries)); },
  };
  return store as CacheStorage & { data: unknown };
}

const SCOPE: KeyScope = { purpose: 'viewing', algorithm: 'jubjub', generation: 0, networkId: 0 };
const INFO = { purpose: 'viewing', algorithm: 'jubjub' as const, publicKeyHex: 'ab'.repeat(32), accountIndex: 0, generation: 0, path: "m/1852'/1815'/0'/6/0'" };

describe('encryption key cache', () => {
  it('answers the cached key for the same wallet and scope only', async () => {
    const s = memory();
    await cacheEncryptionKey('7', SCOPE, INFO, s);
    expect(await cachedEncryptionKey('7', SCOPE, s)).toEqual(INFO);
    expect(await cachedEncryptionKey('8', SCOPE, s)).toBeNull();
    expect(await cachedEncryptionKey('7', { ...SCOPE, networkId: 1 }, s)).toBeNull();
    expect(await cachedEncryptionKey('7', { ...SCOPE, purpose: 'msg-example' }, s)).toBeNull();
    expect(await cachedEncryptionKey('7', { ...SCOPE, generation: 1 }, s)).toBeNull();
  });

  it('never answers a malformed entry or one for another scope', async () => {
    const key = '7|viewing|jubjub|0|0';
    expect(await cachedEncryptionKey('7', SCOPE, memory({ [key]: INFO }))).toEqual(INFO); // control
    expect(await cachedEncryptionKey('7', SCOPE, memory({ [key]: { ...INFO, generation: 1 } }))).toBeNull();
    expect(await cachedEncryptionKey('7', SCOPE, memory({ [key]: { ...INFO, publicKeyHex: 'xyz' } }))).toBeNull();
    // the earlier prototype's entry shape is not an entry
    expect(await cachedEncryptionKey('7', SCOPE, memory({ [key]: { publicKey: 'ab'.repeat(32), path: INFO.path, network: 1 } }))).toBeNull();
    expect(await cachedEncryptionKey('7', SCOPE, memory('garbage'))).toBeNull();
  });

  it('deleting a wallet clears its entries and keeps the others', async () => {
    const s = memory();
    await cacheEncryptionKey('7', SCOPE, INFO, s);
    await cacheEncryptionKey('70', SCOPE, INFO, s);
    await forgetEncryptionKeysForWallet('7', s);
    expect(await cachedEncryptionKey('7', SCOPE, s)).toBeNull();
    expect(await cachedEncryptionKey('70', SCOPE, s)).toEqual(INFO);
  });

  it('gero-db deletes the cache with the wallet', async () => {
    const { readFileSync } = await import('node:fs');
    const src = readFileSync(require('node:path').join(__dirname, '../../db/gero-db.ts'), 'utf8');
    expect(src).toContain('await forgetEncryptionKeysForWallet(String(walletId))');
  });
});

describe('network gate for the wallet\'s own derivations', () => {
  it('allows only Preprod and Preview, both networkId 0; an unresolved network (magic 0) and mainnet are refused', async () => {
    expect([...ALLOWED_NETWORK_MAGICS].sort()).toEqual([1, 2]);
    expect(encryptionNetworkIdFor(1)).toBe(0);
    expect(encryptionNetworkIdFor(2)).toBe(0);
    for (const magic of [764824073, 0, 42, null]) expect(() => encryptionNetworkIdFor(magic)).toThrow(/not available/);
    const { readFileSync } = await import('node:fs');
    const src = readFileSync(require('node:path').join(__dirname, '../../chrome/walletBg.ts'), 'utf8');
    const fn = src.slice(src.indexOf('encryptionNetworkId(): number {'), src.indexOf('async revealConfidentialAmounts'));
    expect(fn).toContain('return encryptionNetworkIdFor(networks.resolveNetworkMagic(this.chain, this.network));');
    // Reveal and the hold path derive only through it, so both throw on mainnet.
    expect(src).toContain('const networkId = this.encryptionNetworkId();');
    expect(src).toContain('return viewingScalarFromKeyMaterial(material, this.encryptionNetworkId());');
  });
});

describe('legacy prototype state', () => {
  it('deletes the earlier prototype\'s grants and cached keys, and only those', async () => {
    const { dropLegacyEncryptionKeyState } = await import('./encryptionKeyGrants');
    let removed: string[] = [];
    await dropLegacyEncryptionKeyState(async (keys) => { removed = keys; });
    expect(removed.sort()).toEqual(['confidentialViewingGrants', 'encryptionKeyCache']);
    const { CONFIDENTIAL_VIEWING_GRANTS_KEY } = await import('./encryptionKeyGrants');
    const { ENCRYPTION_KEY_CACHE_KEY } = await import('./encryptionKeyCache');
    expect(removed).not.toContain(CONFIDENTIAL_VIEWING_GRANTS_KEY);
    expect(removed).not.toContain(ENCRYPTION_KEY_CACHE_KEY);
  });

  it('the background drops it once per worker start', async () => {
    const { readFileSync } = await import('node:fs');
    const src = readFileSync(require('node:path').join(__dirname, '../../chrome/background.ts'), 'utf8');
    expect(src).toContain('void dropLegacyEncryptionKeyState().catch(() => undefined);');
  });
});
