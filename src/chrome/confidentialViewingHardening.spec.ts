// src/chrome/confidentialViewingHardening.spec.ts
//
// Follow-ups to the confidential-viewing extension, from its review:
//  - small-order ephemeral keys are rejected by value at the request boundary, so a hostile
//    note costs the user no password prompt (the shared-secret check stays as a backstop);
//  - a revoke that races a grant being added is not undone;
//  - the consent screen names a non-https site with its scheme.
import { describe, it, expect, beforeAll, vi } from 'vitest';
import { ready } from '@cardano-sdk/crypto';
import { x25519 } from '@noble/curves/ed25519';
import { APIError } from '@/chrome/config';
import { MAX_ECDH_BATCH, parseEphemeralPublicKeys, SMALL_ORDER_POINTS } from './confidentialViewing';
import { runConfidentialViewingRequest, type ConfidentialViewingDeps } from './confidentialViewingRequest';
import {
  addGrant,
  hasGrant,
  revokeGrant,
  revokeGrantsForOrigin,
  type ConfidentialViewingGrant,
  type GrantStorage,
} from '@/stores/confidentialViewingGrants';
import { consentOriginLabel } from '@/shared/utils/consentOrigin';

const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const P = (1n << 255n) - 19n;
const encodeU = (u: bigint) => {
  const bytes = new Uint8Array(32);
  for (let i = 0; i < 32; i++) bytes[i] = Number((u >> BigInt(8 * i)) & 0xffn);
  return hex(bytes);
};
const good = hex(x25519.getPublicKey(new Uint8Array(32).fill(3)));

beforeAll(async () => { await ready(); });

describe('small-order ephemeral keys', () => {
  it('the blocklist is exactly the canonical encodings of u = 0, 1, the two order-8 points and p - 1', () => {
    expect(SMALL_ORDER_POINTS.has(encodeU(0n))).toBe(true);
    expect(SMALL_ORDER_POINTS.has(encodeU(1n))).toBe(true);
    expect(SMALL_ORDER_POINTS.has(encodeU(P - 1n))).toBe(true);
    expect(SMALL_ORDER_POINTS.size).toBe(5);
  });

  it('every listed point really is small-order: any scalar maps it to the all-zero secret', () => {
    for (const point of SMALL_ORDER_POINTS) {
      for (const fill of [1, 7, 200]) {
        let shared: Uint8Array | undefined;
        try {
          shared = x25519.getSharedSecret(new Uint8Array(32).fill(fill), Buffer.from(point, 'hex'));
        } catch {
          shared = new Uint8Array(32); // noble refuses the all-zero result itself
        }
        expect(shared.every((b) => b === 0), point).toBe(true);
      }
    }
  });

  it('parseEphemeralPublicKeys rejects each one, in any case, alone or inside a batch', () => {
    for (const point of SMALL_ORDER_POINTS) {
      for (const batch of [[point], [good, point.toUpperCase(), good]]) {
        expect(() => parseEphemeralPublicKeys(batch)).toThrow(expect.objectContaining({ kind: 'InvalidRequest' }));
      }
    }
    expect(parseEphemeralPublicKeys([good])).toHaveLength(1);
    expect(parseEphemeralPublicKeys(Array(MAX_ECDH_BATCH).fill(good))).toHaveLength(MAX_ECDH_BATCH);
  });

  it('a request with a small-order point is InvalidRequest before any password prompt', async () => {
    for (const point of SMALL_ORDER_POINTS) {
      const prompt = vi.fn(async () => ({ password: 'pw' }));
      const withRootKey = vi.fn();
      const deps: ConfidentialViewingDeps = {
        isWhitelisted: () => true,
        isLocked: () => false,
        activeWallet: () => ({ id: '7', chain: 'Cardano', type: 'Normal', encryptionMethod: 'password' }),
        hasGrant: async () => true,
        addGrant: async () => undefined,
        prompt,
        withRootKey: withRootKey as unknown as ConfidentialViewingDeps['withRootKey'],
      };
      const reply = await runConfidentialViewingRequest('ecdhBatch', 'https://cnote.example', { ephemeralPublicKeysHex: [good, point] }, undefined, deps);
      expect(reply).toEqual({ error: APIError.InvalidRequest });
      expect(prompt).not.toHaveBeenCalled();
      expect(withRootKey).not.toHaveBeenCalled();
    }
  });
});

describe('consent re-checked after the key is derived', () => {
  function deps(state: { whitelisted: boolean; locked: boolean; walletId: string }, during: () => void) {
    const addGrant = vi.fn(async () => undefined);
    const d: ConfidentialViewingDeps = {
      isWhitelisted: () => state.whitelisted,
      isLocked: () => state.locked,
      activeWallet: () => ({ id: state.walletId, chain: 'Cardano', type: 'Normal', encryptionMethod: 'password' }),
      hasGrant: async () => false,
      addGrant,
      prompt: async () => ({ password: 'pw' }),
      // Stands in for the decryption window: the world changes, then a result comes back.
      withRootKey: (async () => { during(); return { publicKeyHex: 'aa' }; }) as unknown as ConfidentialViewingDeps['withRootKey'],
    };
    return { d, addGrant };
  }

  it('a site disconnected while the key was derived gets Refused, no result and no grant', async () => {
    const state = { whitelisted: true, locked: false, walletId: '7' };
    const { d, addGrant } = deps(state, () => { state.whitelisted = false; });
    expect(await runConfidentialViewingRequest('getViewingKey', 'https://cnote.example', {}, undefined, d)).toEqual({ error: APIError.Refused });
    expect(addGrant).not.toHaveBeenCalled();
  });

  it('a wallet locked or switched meanwhile is refused the same way', async () => {
    const locked = { whitelisted: true, locked: false, walletId: '7' };
    const a = deps(locked, () => { locked.locked = true; });
    expect(await runConfidentialViewingRequest('getViewingKey', 'https://cnote.example', {}, undefined, a.d)).toEqual({ error: APIError.Refused });
    expect(a.addGrant).not.toHaveBeenCalled();
    const switched = { whitelisted: true, locked: false, walletId: '7' };
    const b = deps(switched, () => { switched.walletId = '8'; });
    expect(await runConfidentialViewingRequest('getViewingKey', 'https://cnote.example', {}, undefined, b.d)).toEqual({ error: APIError.AccountChange });
    expect(b.addGrant).not.toHaveBeenCalled();
  });

  it('otherwise the result is released and the consent recorded', async () => {
    const state = { whitelisted: true, locked: false, walletId: '7' };
    const { d, addGrant } = deps(state, () => undefined);
    expect(await runConfidentialViewingRequest('getViewingKey', 'https://cnote.example', {}, undefined, d)).toEqual({ data: { publicKeyHex: 'aa' } });
    expect(addGrant).toHaveBeenCalledTimes(1);
  });
});

describe('grant store under concurrent writers', () => {
  /** In-memory storage whose reads take a snapshot, then resolve after `delayMs`. */
  function slowStorage(initial: ConfidentialViewingGrant[], delayMs: number): GrantStorage & { value: unknown } {
    const s = {
      value: initial as unknown,
      async read() {
        const snapshot = JSON.parse(JSON.stringify(s.value));
        await new Promise((r) => setTimeout(r, delayMs));
        return snapshot;
      },
      async write(grants: ConfidentialViewingGrant[]) { s.value = JSON.parse(JSON.stringify(grants)); },
    };
    return s;
  }
  const A = { walletId: '7', origin: 'https://a.example', accountIndex: 0, generation: 0 };
  const B = { ...A, origin: 'https://b.example' };
  const C = { ...A, origin: 'https://c.example' };

  it('a revoke issued while an add is in flight is not undone by the add', async () => {
    const storage = slowStorage([{ ...A, grantedAt: 1 }, { ...B, grantedAt: 1 }], 20);
    await Promise.all([addGrant(C, storage), revokeGrant(B, storage)]);
    expect(await hasGrant(B, storage)).toBe(false);
    expect(await hasGrant(C, storage)).toBe(true);
    expect(await hasGrant(A, storage)).toBe(true);
  });

  it('a disconnect issued while an add is in flight is not undone either', async () => {
    const storage = slowStorage([{ ...B, grantedAt: 1 }], 20);
    await Promise.all([addGrant(C, storage), revokeGrantsForOrigin('7', (o) => o === B.origin, storage)]);
    expect(await hasGrant(B, storage)).toBe(false);
    expect(await hasGrant(C, storage)).toBe(true);
  });

  it('a failed write does not wedge later writers', async () => {
    const storage = slowStorage([], 1);
    const failing: GrantStorage = { read: storage.read, write: async () => { throw new Error('quota'); } };
    await expect(addGrant(A, failing)).rejects.toThrow('quota');
    await addGrant(A, storage);
    expect(await hasGrant(A, storage)).toBe(true);
  });
});

describe('consent screen origin label', () => {
  it('shows the host for https and the full origin, scheme included, otherwise', () => {
    expect(consentOriginLabel('https://cnote.example')).toBe('cnote.example');
    expect(consentOriginLabel('https://cnote.example:8443/path')).toBe('cnote.example:8443');
    expect(consentOriginLabel('http://cnote.example')).toBe('http://cnote.example');
    expect(consentOriginLabel('http://localhost:5173')).toBe('http://localhost:5173');
    expect(consentOriginLabel('not a url')).toBe('not a url');
  });
});
