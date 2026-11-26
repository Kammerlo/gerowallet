// src/services/cip9001/encryptionKeysCapabilities.spec.ts
//
// What `getPublicKey` reports about a purpose: the Encryption Keys CIP's `Capabilities`, computed from the purpose
// itself (its scope and confirm hooks, the schemes it serves, whether it serves a second reader), never from the page:
//  - the notes' `viewing` purpose reports its scheme, scoping, confirming, a second reader and the batch cap;
//  - a purpose without hooks reports no scheme and nothing it does not do; the CIP's implications hold
//    (confirming needs scoping, a second reader needs confirming, schemes need scoping);
//  - the derived and the cached answer both carry it, and the key cache keeps the bare key.
import { describe, it, expect, beforeAll } from 'vitest';
import { ready } from '@cardano-sdk/crypto';
import { resolvePrivateKey } from '@/shared/utils/resolver';
import { capabilitiesFor, runConfidentialViewingRequest, type ConfidentialViewingDeps } from './encryptionKeysRequest';
import { viewingPurpose } from '../cip9002/viewingPurpose';
import { VIEWING_PURPOSE, type EncryptionKeyInfo, type PurposeDefinition } from './encryptionKeys';
import file from './encryptionKeys.vectors.json';

const ORIGIN = 'https://app.example';
const WALLET = { id: '7', chain: 'Cardano', type: 'Normal', encryptionMethod: 'password', network: 'Preprod' };
const VECTOR = file.vectors.find((v) => v.networkId === 0 && v.account === 0 && v.generation === 0 && v.mnemonic.startsWith('abandon'))!;
const KEY = { purpose: VIEWING_PURPOSE, algorithm: 'jubjub' };

const VIEWING_CAPABILITIES = {
  schemes: ['cip113-confidential-notes'],
  scoping: true,
  confirming: true,
  secondReader: true,
  maxBatch: 512,
};

const viewing = () => viewingPurpose({
  fetchTransactionsCbor: async () => [],
  ownSignedOutputs: async () => ({ outputs: new Map(), bodies: new Map() }),
  noteOwnership: () => null,
});

const bare = (extra: Partial<PurposeDefinition> = {}): PurposeDefinition => ({
  algorithms: ['jubjub'],
  consentName: 'test',
  validRef: () => true,
  ...extra,
});

beforeAll(async () => {
  await ready();
});

describe('capabilitiesFor', () => {
  it('the notes viewing purpose: its scheme, scoping, confirming, a second reader, the batch cap', () => {
    expect(capabilitiesFor(viewing())).toEqual(VIEWING_CAPABILITIES);
  });

  it('a purpose with neither hook: no scheme and nothing it does not do', () => {
    expect(capabilitiesFor(bare({ schemes: ['x'], secondReader: true }))).toEqual({
      schemes: [], scoping: false, confirming: false, secondReader: false, maxBatch: 512,
    });
  });

  it('confirming needs scoping, a second reader needs confirming', () => {
    const confirmOnly = bare({ confirm: () => null, schemes: ['x'], secondReader: true });
    expect(capabilitiesFor(confirmOnly)).toEqual({ schemes: [], scoping: false, confirming: false, secondReader: false, maxBatch: 512 });
    const scopeOnly = bare({ scope: async () => null, schemes: ['x'], secondReader: true });
    expect(capabilitiesFor(scopeOnly)).toEqual({ schemes: ['x'], scoping: true, confirming: false, secondReader: false, maxBatch: 512 });
  });

  it('the schemes are a copy: changing the answer does not change the purpose', () => {
    const purpose = bare({ scope: async () => null, schemes: ['x'] });
    capabilitiesFor(purpose).schemes.push('y');
    expect(capabilitiesFor(purpose).schemes).toEqual(['x']);
  });
});

describe('getPublicKey carries the capabilities', () => {
  it('derived and cached alike; the cache keeps the bare key', async () => {
    const cache = new Map<string, EncryptionKeyInfo>();
    let granted = false;
    let prompts = 0;
    const deps: ConfidentialViewingDeps = {
      isWhitelisted: () => true,
      isLocked: () => false,
      activeWallet: () => WALLET,
      networkMagic: () => 1,
      getGrant: async (scope) => (granted ? { ...scope, grantedAt: 1, outputs: 0 } : null),
      addGrant: async () => { granted = true; },
      recordOutputs: async () => undefined,
      cachedKey: async () => cache.get('k') ?? null,
      cacheKey: async (_w, _s, info) => { cache.set('k', info); },
      prompt: async () => { prompts += 1; return { password: 'pw' }; },
      withRootKey: async (_pw, use) => use(resolvePrivateKey(VECTOR.mnemonic)),
      purpose: (name) => (name === VIEWING_PURPOSE ? viewing() : null),
    };
    const call = () => runConfidentialViewingRequest('getPublicKey', ORIGIN, { key: KEY }, undefined, deps);

    const first = await call();
    expect(prompts).toBe(1);
    expect(first).toEqual({ data: expect.objectContaining({ publicKeyHex: VECTOR.publicKeyHex, capabilities: VIEWING_CAPABILITIES }) });
    expect(cache.get('k')).not.toHaveProperty('capabilities');

    const second = await call();
    expect(prompts).toBe(1);
    expect(second).toEqual(first);
  });
});
