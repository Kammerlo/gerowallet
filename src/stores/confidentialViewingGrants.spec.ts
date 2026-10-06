// src/stores/confidentialViewingGrants.spec.ts
//
// Who may read a user's confidential amounts. A grant is scoped to wallet + origin +
// account + generation, revocable, and anything less specific authorizes nothing. The
// second half drives the background request flow (confidentialViewingRequest.ts) with
// the real grant store over in-memory storage and a real root key, stubbing only the
// side-panel prompt and the password decryption.
import { describe, it, expect, beforeAll, vi } from 'vitest';
import { ready } from '@cardano-sdk/crypto';
import { x25519 } from '@noble/curves/ed25519';
import { resolvePrivateKey } from '@/shared/utils/resolver';
import { APIError } from '@/chrome/config';
import {
  addGrant,
  hasGrant,
  listGrants,
  revokeGrant,
  revokeGrantsForOrigin,
  type ConfidentialViewingGrant,
  type GrantStorage,
} from './confidentialViewingGrants';
import {
  runConfidentialViewingRequest,
  WALLET_CHANGED_DURING_REQUEST,
  type ActiveWallet,
  type ConfidentialViewingDeps,
} from '@/chrome/confidentialViewingRequest';

function memoryStorage(initial: unknown = undefined): GrantStorage & { value: unknown } {
  const s = {
    value: initial,
    async read() { return s.value; },
    async write(grants: ConfidentialViewingGrant[]) { s.value = JSON.parse(JSON.stringify(grants)); },
  };
  return s;
}

const ORIGIN = 'https://cnote.example';
const scope = { walletId: '7', origin: ORIGIN, accountIndex: 0, generation: 0 };

describe('confidential-viewing grants', () => {
  it('matches only the exact wallet, origin, account and generation', async () => {
    const storage = memoryStorage();
    await addGrant(scope, storage);
    expect(await hasGrant(scope, storage)).toBe(true);
    expect(await hasGrant({ ...scope, generation: 1 }, storage)).toBe(false);
    expect(await hasGrant({ ...scope, accountIndex: 1 }, storage)).toBe(false);
    expect(await hasGrant({ ...scope, walletId: '8' }, storage)).toBe(false);
    expect(await hasGrant({ ...scope, origin: 'https://cnote.example.evil.com' }, storage)).toBe(false);
    expect(await hasGrant({ ...scope, origin: 'http://cnote.example' }, storage)).toBe(false);
  });

  it('does not accept an origin-only (or otherwise partial) grant record', async () => {
    const storage = memoryStorage([
      { origin: ORIGIN, grantedAt: 1 },
      { walletId: '7', origin: ORIGIN, grantedAt: 1 },
      { walletId: '7', origin: ORIGIN, accountIndex: 0, grantedAt: 1 },
      { walletId: 7, origin: ORIGIN, accountIndex: 0, generation: 0, grantedAt: 1 },
      { walletId: '7', origin: ORIGIN, accountIndex: '0', generation: 0, grantedAt: 1 },
      ORIGIN,
    ]);
    expect(await hasGrant(scope, storage)).toBe(false);
    expect(await listGrants(storage)).toEqual([]);
  });

  it('persists: a fresh reader over the same storage sees the grant', async () => {
    const storage = memoryStorage();
    await addGrant(scope, storage, () => 42);
    const reread = memoryStorage(storage.value);
    expect(await listGrants(reread)).toEqual([{ ...scope, grantedAt: 42 }]);
  });

  it('adding the same scope twice keeps one record', async () => {
    const storage = memoryStorage();
    await addGrant(scope, storage);
    await addGrant(scope, storage);
    expect(await listGrants(storage)).toHaveLength(1);
  });

  it('revokes one scope and leaves the others', async () => {
    const storage = memoryStorage();
    await addGrant(scope, storage);
    await addGrant({ ...scope, generation: 1 }, storage);
    await revokeGrant(scope, storage);
    expect(await hasGrant(scope, storage)).toBe(false);
    expect(await hasGrant({ ...scope, generation: 1 }, storage)).toBe(true);
  });

  it('disconnecting a dApp revokes all of its grants for that wallet only', async () => {
    const storage = memoryStorage();
    await addGrant(scope, storage);
    await addGrant({ ...scope, generation: 3 }, storage);
    await addGrant({ ...scope, walletId: '8' }, storage);
    await addGrant({ ...scope, origin: 'https://other.example' }, storage);
    await revokeGrantsForOrigin('7', (o) => o === ORIGIN, storage);
    const left = (await listGrants(storage)).map((g) => `${g.walletId}|${g.origin}|${g.generation}`);
    expect(left.sort()).toEqual(['7|https://other.example|0', '8|https://cnote.example|0']);
  });

  it('an unreadable store grants nothing', async () => {
    const storage: GrantStorage = { read: () => Promise.reject(new Error('gone')), write: async () => {} };
    expect(await hasGrant(scope, storage)).toBe(false);
  });
});

describe('confidential-viewing request flow', () => {
  const MNEMONIC = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
  const VIEW_PUB_GEN0 = '12a1cd8f17de4679a16376837fc3ce3e14cffbd5683ddb083cee3c60062c3a77';
  const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
  const E = hex(x25519.getPublicKey(new Uint8Array(32).fill(3)));

  beforeAll(async () => { await ready(); });

  interface Harness {
    deps: ConfidentialViewingDeps;
    storage: ReturnType<typeof memoryStorage>;
    prompt: ReturnType<typeof vi.fn>;
    withRootKey: ReturnType<typeof vi.fn>;
    state: { whitelisted: boolean; locked: boolean; wallet: ActiveWallet | null };
  }

  function harness(overrides: Partial<ConfidentialViewingDeps> = {}): Harness {
    const storage = memoryStorage();
    const state = {
      whitelisted: true,
      locked: false,
      wallet: { id: '7', chain: 'Cardano', type: 'Normal', encryptionMethod: 'password' } as ActiveWallet | null,
    };
    const prompt = vi.fn(async () => ({ password: 'pw' }));
    const withRootKey = vi.fn(async (password: string, use: (root: ReturnType<typeof resolvePrivateKey>) => unknown) => {
      if (password !== 'pw') throw new Error('wrong password');
      return use(resolvePrivateKey(MNEMONIC));
    });
    const deps: ConfidentialViewingDeps = {
      isWhitelisted: (o) => state.whitelisted && o === ORIGIN,
      isLocked: () => state.locked,
      activeWallet: () => state.wallet,
      hasGrant: (s) => hasGrant(s, storage),
      addGrant: (s) => addGrant(s, storage),
      prompt,
      withRootKey: withRootKey as ConfidentialViewingDeps['withRootKey'],
      ...overrides,
    };
    return { deps, storage, prompt, withRootKey, state };
  }

  it('first use shows the consent screen, then records a grant for that exact scope', async () => {
    const h = harness();
    const reply = await runConfidentialViewingRequest('getViewingKey', ORIGIN, { generation: 0 }, undefined, h.deps);
    expect(reply).toEqual({ data: expect.objectContaining({ publicKeyHex: VIEW_PUB_GEN0, path: "m/1852'/1815'/0'/6/0'" }) });
    expect(h.prompt).toHaveBeenCalledWith(expect.objectContaining({ consent: true, website: ORIGIN, generation: 0 }));
    expect(await listGrants(h.storage)).toEqual([expect.objectContaining(scope)]);

    await runConfidentialViewingRequest('ecdhBatch', ORIGIN, { ephemeralPublicKeysHex: [E] }, undefined, h.deps);
    expect(h.prompt).toHaveBeenLastCalledWith(expect.objectContaining({ consent: false, op: 'ecdhBatch', count: 1 }));
  });

  it('a new generation is a new consent', async () => {
    const h = harness();
    await runConfidentialViewingRequest('getViewingKey', ORIGIN, { generation: 0 }, undefined, h.deps);
    await runConfidentialViewingRequest('getViewingKey', ORIGIN, { generation: 1 }, undefined, h.deps);
    expect(h.prompt).toHaveBeenLastCalledWith(expect.objectContaining({ consent: true, generation: 1 }));
  });

  it('a declined prompt is Refused and records nothing', async () => {
    const h = harness({ prompt: async () => { throw new Error('user_rejected'); } });
    expect(await runConfidentialViewingRequest('getViewingKey', ORIGIN, {}, undefined, h.deps)).toEqual({ error: APIError.Refused });
    expect(await listGrants(h.storage)).toEqual([]);
  });

  it('a revoked grant brings the consent screen back', async () => {
    const h = harness();
    await runConfidentialViewingRequest('getViewingKey', ORIGIN, {}, undefined, h.deps);
    await revokeGrant(scope, h.storage);
    await runConfidentialViewingRequest('getViewingKey', ORIGIN, {}, undefined, h.deps);
    expect(h.prompt).toHaveBeenLastCalledWith(expect.objectContaining({ consent: true }));
  });

  it('refuses a non-connected origin, a locked wallet and another account before prompting', async () => {
    const h = harness();
    expect(await runConfidentialViewingRequest('getViewingKey', 'https://evil.example', {}, undefined, h.deps)).toEqual({ error: APIError.Refused });
    h.state.locked = true;
    expect(await runConfidentialViewingRequest('getViewingKey', ORIGIN, {}, undefined, h.deps)).toEqual({ error: APIError.Refused });
    h.state.locked = false;
    expect(await runConfidentialViewingRequest('getViewingKey', ORIGIN, { accountIndex: 1 }, undefined, h.deps)).toEqual({ error: APIError.Refused });
    expect(h.prompt).not.toHaveBeenCalled();
  });

  it('refuses wallets that cannot derive role 6, without prompting', async () => {
    for (const wallet of [
      { id: '7', chain: 'Cardano', type: 'Ledger' },
      { id: '7', chain: 'Cardano', type: 'Trezor' },
      { id: '7', chain: 'Cardano', type: 'Keystone' },
      { id: '7', chain: 'Cardano', type: 'Watch' },
      { id: '7', chain: 'Cardano', type: 'Google', encryptionMethod: 'mpc' },
      { id: '7', chain: 'Cardano', type: 'Normal', encryptionMethod: 'mpc' },
      { id: '7', chain: 'Cardano', type: 'Normal', encryptionMethod: 'prf' },
      { id: '7', chain: 'Midnight', type: 'Normal', encryptionMethod: 'password' },
      null,
    ]) {
      const h = harness();
      h.state.wallet = wallet;
      expect(await runConfidentialViewingRequest('getViewingKey', ORIGIN, {}, undefined, h.deps)).toEqual({ error: APIError.Refused });
      expect(h.prompt).not.toHaveBeenCalled();
      expect(h.withRootKey).not.toHaveBeenCalled();
    }
  });

  it('a malformed point or index is InvalidRequest, before any prompt or derivation', async () => {
    const h = harness();
    for (const data of [
      { ephemeralPublicKeysHex: [E, 'xyz'] },
      { ephemeralPublicKeysHex: [] },
      { ephemeralPublicKeysHex: [E], generation: -1 },
      { ephemeralPublicKeysHex: [E], accountIndex: 1.5 },
    ]) {
      expect(await runConfidentialViewingRequest('ecdhBatch', ORIGIN, data, undefined, h.deps)).toEqual({ error: APIError.InvalidRequest });
    }
    expect(h.prompt).not.toHaveBeenCalled();
  });

  it('a small-order point fails the whole batch with InvalidRequest and records no grant', async () => {
    const h = harness();
    const reply = await runConfidentialViewingRequest('ecdhBatch', ORIGIN, { ephemeralPublicKeysHex: [E, '00'.repeat(32)] }, undefined, h.deps);
    expect(reply).toEqual({ error: APIError.InvalidRequest });
    expect(await listGrants(h.storage)).toEqual([]);
  });

  it('a wallet switch during the prompt is AccountChange', async () => {
    const h = harness();
    h.prompt.mockImplementationOnce(async () => {
      h.state.wallet = { id: '8', chain: 'Cardano', type: 'Normal', encryptionMethod: 'password' };
      return { password: 'pw' };
    });
    expect(await runConfidentialViewingRequest('getViewingKey', ORIGIN, {}, undefined, h.deps)).toEqual({ error: APIError.AccountChange });
    const h2 = harness({ prompt: async () => { throw new Error(WALLET_CHANGED_DURING_REQUEST); } });
    expect(await runConfidentialViewingRequest('getViewingKey', ORIGIN, {}, undefined, h2.deps)).toEqual({ error: APIError.AccountChange });
    expect(h.withRootKey).not.toHaveBeenCalled();
  });

  it('a site disconnected during the prompt is Refused', async () => {
    const h = harness();
    h.prompt.mockImplementationOnce(async () => { h.state.whitelisted = false; return { password: 'pw' }; });
    expect(await runConfidentialViewingRequest('getViewingKey', ORIGIN, {}, undefined, h.deps)).toEqual({ error: APIError.Refused });
    expect(h.withRootKey).not.toHaveBeenCalled();
  });

  it('a failed decryption is an internal error and records no grant', async () => {
    const h = harness({ prompt: async () => ({ password: 'wrong' }) });
    expect(await runConfidentialViewingRequest('getViewingKey', ORIGIN, {}, undefined, h.deps)).toEqual({ error: APIError.InternalError });
    expect(await listGrants(h.storage)).toEqual([]);
  });

  it('an approval without a password is Refused', async () => {
    const h = harness({ prompt: async () => ({}) });
    expect(await runConfidentialViewingRequest('getViewingKey', ORIGIN, {}, undefined, h.deps)).toEqual({ error: APIError.Refused });
  });
});
