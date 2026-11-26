// src/chrome/confidentialViewingHardening.spec.ts
//
// Follow-ups to the viewing extension, from its review:
//  - small-order ephemeral keys are rejected by value at the request boundary, so a hostile
//    note costs the user no password prompt (the shared-secret check stays as a backstop);
//  - a revoke that races a grant being added is not undone;
//  - the consent screen names a non-https site with its scheme.
import { describe, it, expect, beforeAll, vi } from 'vitest';
import { ready } from '@cardano-sdk/crypto';
import { jubjub } from '@noble/curves/misc';
import { APIError } from '@/chrome/config';
import { MAX_ECDH_BATCH, parseEphemeralPublicKeys, SMALL_ORDER_POINTS, VIEWING_PURPOSE } from './encryptionKeys';
import { bigintToBe32, FIELD_P, pointFromY, publicKeyY, sharedSecretY } from '../cip9002/confidentialNoteCipher';
import { curvePointFromY, ephemeralForTest } from '../cip9002/testing/cip113NoteFixtures';
import { runConfidentialViewingRequest, type ConfidentialViewingDeps } from './encryptionKeysRequest';
import { viewingPurpose } from '../cip9002/viewingPurpose';
import {
  addGrant,
  getGrant,
  GRANT_OUTPUT_LIMIT,
  revokeGrant,
  revokeGrantsForOrigin,
  type ConfidentialViewingGrant,
  type GrantStorage,
} from '@/services/cip9001/encryptionKeyGrants';
import { consentOriginLabel } from '@/shared/utils/consentOrigin';

/** The CIP's KeySelector for the notes' key, and the grant scope fields it maps to (purpose, account, generation). */
const KEY_REQUEST = { purpose: 'viewing', algorithm: 'jubjub' };
const GRANT_FIELDS = { purpose: 'viewing', accountIndex: 0, generation: 0 };
/** Whether the scope has a usable grant: present and not lapsed. */
const hasGrant = async (scope: Parameters<typeof getGrant>[0], storage: GrantStorage) => {
  const g = await getGrant(scope, storage);
  return !!g && g.outputs <= GRANT_OUTPUT_LIMIT;
};

const y32 = (y: bigint) => Buffer.from(bigintToBe32(y)).toString('hex');
/** A real ephemeral key: the y of e·G. */
const good = y32(publicKeyY(ephemeralForTest(3)));
// ECDH is ref-scoped (the notes CIP §7.3). A key is requested with a ref; these requests fail
// on the key before any ref is resolved, so the resolver deps never answer.
const REF = `${'ab'.repeat(32)}#0`;
const refDeps = {
  purpose: (name: string) => (name === VIEWING_PURPOSE ? viewingPurpose({
    fetchTransactionsCbor: async () => [],
    ownSignedOutputs: async () => ({ outputs: new Map(), bodies: new Map() }),
    noteOwnership: () => null,
  }) : null),
} satisfies Pick<ConfidentialViewingDeps, 'purpose'>;

beforeAll(async () => { await ready(); });

describe('small-order ephemeral keys', () => {
  it('the blocklist is exactly the y values of the Jubjub torsion points: the identity (1), 0, p - 1 and the two order-8 y values', () => {
    expect(SMALL_ORDER_POINTS.has(y32(1n))).toBe(true);
    expect(SMALL_ORDER_POINTS.has(y32(0n))).toBe(true);
    expect(SMALL_ORDER_POINTS.has(y32(FIELD_P - 1n))).toBe(true);
    expect(SMALL_ORDER_POINTS.size).toBe(5);
    // A real key is not on it (control).
    expect(SMALL_ORDER_POINTS.has(good)).toBe(false);
  });

  it('every listed point really is small-order: it has order dividing 8 and no scalar maps it to a usable secret', () => {
    for (const point of SMALL_ORDER_POINTS) {
      const y = BigInt(`0x${point}`);
      // The identity is its own case (no affine decompression needed); every other y is a torsion point.
      const p = y === 1n ? jubjub.Point.ZERO : curvePointFromY(y);
      expect(p, point).not.toBeNull();
      expect(p!.multiplyUnsafe(8n).is0(), point).toBe(true); // order divides 8
      expect(y === 1n || !p!.isTorsionFree(), point).toBe(true); // and it is not in the prime-order subgroup
      expect(pointFromY(y), point).toBeNull();
      for (const sk of [1n, 7n, 200n]) expect(sharedSecretY(sk, y), `${point}/${sk}`).toBeNull();
    }
    expect(sharedSecretY(7n, BigInt(`0x${good}`))).not.toBeNull(); // control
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
        activeWallet: () => ({ id: '7', chain: 'Cardano', type: 'Normal', encryptionMethod: 'password', network: 'Preview' }),
        networkMagic: () => 2,
        getGrant: async () => ({ walletId: '7', origin: 'https://cnote.example', ...GRANT_FIELDS, grantedAt: 1, outputs: 0 }),
        addGrant: async () => undefined,
        recordOutputs: async () => undefined,
        cachedKey: async () => null,
        cacheKey: async () => undefined,
        prompt,
        withRootKey: withRootKey as unknown as ConfidentialViewingDeps['withRootKey'],
        ...refDeps,
      };
      const requests = [good, point].map((ephemeralPublicKeyHex) => ({ ephemeralPublicKeyHex, ref: REF }));
      const reply = await runConfidentialViewingRequest('ecdhBatch', 'https://cnote.example', { requests, key: KEY_REQUEST }, undefined, deps);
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
      activeWallet: () => ({ id: state.walletId, chain: 'Cardano', type: 'Normal', encryptionMethod: 'password', network: 'Preview' }),
      networkMagic: () => 2,
      getGrant: async () => null,
      addGrant,
      recordOutputs: async () => undefined,
      cachedKey: async () => null,
      cacheKey: async () => undefined,
      prompt: async () => ({ password: 'pw' }),
      // Stands in for the decryption window: the world changes, then a result comes back.
      withRootKey: (async () => { during(); return { publicKey: 'aa' }; }) as unknown as ConfidentialViewingDeps['withRootKey'],
      ...refDeps,
    };
    return { d, addGrant };
  }

  it('a site disconnected while the key was derived gets Refused, no result and no grant', async () => {
    const state = { whitelisted: true, locked: false, walletId: '7' };
    const { d, addGrant } = deps(state, () => { state.whitelisted = false; });
    expect(await runConfidentialViewingRequest('getPublicKey', 'https://cnote.example', { key: KEY_REQUEST }, undefined, d)).toEqual({ error: APIError.Refused });
    expect(addGrant).not.toHaveBeenCalled();
  });

  it('a wallet locked or switched meanwhile is refused the same way', async () => {
    const locked = { whitelisted: true, locked: false, walletId: '7' };
    const a = deps(locked, () => { locked.locked = true; });
    expect(await runConfidentialViewingRequest('getPublicKey', 'https://cnote.example', { key: KEY_REQUEST }, undefined, a.d)).toEqual({ error: APIError.Refused });
    expect(a.addGrant).not.toHaveBeenCalled();
    const switched = { whitelisted: true, locked: false, walletId: '7' };
    const b = deps(switched, () => { switched.walletId = '8'; });
    expect(await runConfidentialViewingRequest('getPublicKey', 'https://cnote.example', { key: KEY_REQUEST }, undefined, b.d)).toEqual({ error: APIError.AccountChange });
    expect(b.addGrant).not.toHaveBeenCalled();
  });

  it('otherwise the result is released and the consent recorded', async () => {
    const state = { whitelisted: true, locked: false, walletId: '7' };
    const { d, addGrant } = deps(state, () => undefined);
    expect(await runConfidentialViewingRequest('getPublicKey', 'https://cnote.example', { key: KEY_REQUEST }, undefined, d)).toEqual({
      data: { publicKey: 'aa', capabilities: { schemes: ['cip113-confidential-notes'], scoping: true, confirming: true, secondReader: true, maxBatch: 512 } },
    });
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
  const A = { walletId: '7', origin: 'https://a.example', ...GRANT_FIELDS };
  const B = { ...A, origin: 'https://b.example' };
  const C = { ...A, origin: 'https://c.example' };

  it('a revoke issued while an add is in flight is not undone by the add', async () => {
    const storage = slowStorage([{ ...A, grantedAt: 1, outputs: 0 }, { ...B, grantedAt: 1, outputs: 0 }], 20);
    await Promise.all([addGrant(C, storage), revokeGrant(B, storage)]);
    expect(await hasGrant(B, storage)).toBe(false);
    expect(await hasGrant(C, storage)).toBe(true);
    expect(await hasGrant(A, storage)).toBe(true);
  });

  it('a disconnect issued while an add is in flight is not undone either', async () => {
    const storage = slowStorage([{ ...B, grantedAt: 1, outputs: 0 }], 20);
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
