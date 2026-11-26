// src/chrome/encryptionKeysRequest.spec.ts
//
// api.experimental.encryptionKeys (the Web-Wallet Bridge - Encryption Keys CIP: Permission, Encryption Keys API, Errors)
// through runConfidentialViewingRequest with a real password wallet's root key and in-memory grant and key-cache stores:
//  - the key is derived for the wallet's own networkId; a `network` in the request changes nothing; mainnet or no magic
//    is refused;
//  - the KeySelector, refs, Epks and batch sizes are checked before any prompt, with the CIP's error codes: an unknown
//    purpose or an algorithm this wallet does not implement is Refused, a malformed selector or request InvalidRequest;
//  - peer keys (jubjub small/mixed order, uppercase) are refused before any prompt;
//  - a grant answers only its own purpose, account and generation; it lapses after 2^20 outputs and a new consent
//    restores it; a counter that can't be stored releases nothing; a grant revoked during the call releases nothing;
//    records of the old (suite, label, index) shape authorise nothing;
//  - with a grant, getPublicKey is answered from the public-key cache without a prompt; AccountChange mid-call.
import { describe, it, expect, beforeAll, vi } from 'vitest';
import { Cardano, Serialization } from '@cardano-sdk/core';
import { HexBlob } from '@cardano-sdk/util';
import { ready, Hash28ByteBase16 } from '@cardano-sdk/crypto';
import { bytesToHex } from '@noble/hashes/utils.js';
import { resolvePrivateKey } from '@/shared/utils/resolver';
import { APIError } from '@/chrome/config';
import { sealV3WithSecretForTest } from '../cip9002/testing/cip113NoteFixtures';
import {
  runConfidentialViewingRequest,
  type ConfidentialViewingDeps,
  type ConfidentialViewingOp,
  type ConfidentialViewingPromptPayload,
} from './encryptionKeysRequest';
import { viewingPurpose, type NoteOwnership } from '../cip9002/viewingPurpose';
import { GRANT_OUTPUT_LIMIT, isGrant, type ConfidentialViewingGrant, type ConfidentialViewingGrantScope } from '@/services/cip9001/encryptionKeyGrants';
import { VIEWING_PURPOSE, type EncryptionKeyInfo } from './encryptionKeys';
import file from './encryptionKeys.vectors.json';

const ORIGIN = 'https://app.example';
const WALLET = { id: '7', chain: 'Cardano', type: 'Normal', encryptionMethod: 'password', network: 'Preprod' };
// The harness wallet is on Preprod (magic 1), so its key is the networkId-0 vector's.
const VECTOR = file.vectors.find((v) => v.networkId === 0 && v.account === 0 && v.generation === 0 && v.mnemonic.startsWith('abandon'))!;
const MNEMONIC = VECTOR.mnemonic;
const KEY = { purpose: 'viewing', algorithm: 'jubjub' };
const PURPOSE_NAME = 'confidential token amounts (CIP-113 notes)';

// One note of this wallet, carrying the vector's peer key as its Epk, so a key exchange answers the vector's ecdhHex.
const PLB = '35622813d81ba2d6e068c7d52f6fdad5aa2a5d84b212ec3e28716c16';
const OWN_STAKE = 'a1'.repeat(28);
const OWNERSHIP: NoteOwnership = { plbHashes: new Set([PLB]), ownStakeKeyHash: OWN_STAKE, ownPaymentKeyHashes: new Set() };
const NOTE_UNIT = `${'c0'.repeat(28)}${'01'.repeat(32)}`;
const noteTx = (() => {
  const datum = bytesToHex(sealV3WithSecretForTest(5n, BigInt('0x' + VECTOR.ecdhHex), Buffer.from(VECTOR.peerPublicKeyHex, 'hex'), null).datum);
  const address = Cardano.BaseAddress.fromCredentials(
    Cardano.NetworkId.Testnet,
    { hash: Hash28ByteBase16(PLB), type: Cardano.CredentialType.ScriptHash },
    { hash: Hash28ByteBase16(OWN_STAKE), type: Cardano.CredentialType.KeyHash },
  ).toAddress().toBech32();
  const output = {
    address: address as Cardano.PaymentAddress,
    value: { coins: 1_500_000n, assets: new Map([[Cardano.AssetId(NOTE_UNIT), 1n]]) },
    datum: Serialization.PlutusData.fromCbor(HexBlob(datum)).toCore(),
  } as Cardano.TxOut;
  return Serialization.Transaction.fromCore({
    id: Cardano.TransactionId('00'.repeat(32)),
    body: { inputs: [{ txId: Cardano.TransactionId('01'.repeat(32)), index: 0 }], outputs: [output], fee: 170_000n },
    witness: { signatures: new Map() },
  } as unknown as Cardano.Tx).toCore();
})();
const NOTE_REF = `${noteTx.id}#0`;
const REQUEST = { ephemeralPublicKeyHex: VECTOR.peerPublicKeyHex, ref: NOTE_REF };
const chainWithNote = vi.fn(async (hashes: string[]) =>
  hashes.filter((h) => h === String(noteTx.id)).map((h) => ({ tx_hash: h, cbor: Serialization.Transaction.fromCore(noteTx).toCbor() })));

beforeAll(async () => {
  await ready();
});

const same = (a: ConfidentialViewingGrantScope, b: ConfidentialViewingGrantScope) =>
  a.walletId === b.walletId && a.origin === b.origin && a.purpose === b.purpose && a.accountIndex === b.accountIndex && a.generation === b.generation;

interface HarnessOptions {
  magic?: number | null;
  grants?: ConfidentialViewingGrant[];
  failCount?: boolean;
  switchWallet?: boolean;
  revokeDuringPrompt?: boolean;
  revokeDuringDerive?: boolean;
}

function harness(opts: HarnessOptions = {}) {
  const grants: ConfidentialViewingGrant[] = [...(opts.grants ?? [])];
  const cache = new Map<string, EncryptionKeyInfo>();
  const prompts: ConfidentialViewingPromptPayload[] = [];
  let active: typeof WALLET | null = WALLET;
  const deps: ConfidentialViewingDeps = {
    isWhitelisted: () => true,
    isLocked: () => false,
    activeWallet: () => active,
    networkMagic: () => (opts.magic === undefined ? 1 : opts.magic),
    getGrant: async (scope) => grants.find((g) => same(g, scope)) ?? null,
    addGrant: async (scope, outputs) => {
      const at = grants.findIndex((g) => same(g, scope));
      const g = { ...scope, grantedAt: 1, outputs };
      if (at >= 0) grants[at] = g;
      else grants.push(g);
    },
    recordOutputs: async (scope, count) => {
      if (opts.failCount) throw new Error('storage full');
      const g = grants.find((x) => same(x, scope));
      if (!g) throw new Error('no grant');
      g.outputs += count;
    },
    cachedKey: async (walletId, s) => cache.get(`${walletId}|${s.purpose}|${s.algorithm}|${s.generation}|${s.networkId}`) ?? null,
    cacheKey: async (walletId, s, info) => { cache.set(`${walletId}|${s.purpose}|${s.algorithm}|${s.generation}|${s.networkId}`, info); },
    prompt: async (payload) => {
      prompts.push(payload);
      if (opts.switchWallet) active = { ...WALLET, id: '8' };
      if (opts.revokeDuringPrompt) grants.length = 0;
      return { password: 'pw' };
    },
    withRootKey: async (_pw, use) => {
      const out = use(resolvePrivateKey(MNEMONIC));
      if (opts.revokeDuringDerive) grants.length = 0;
      return out;
    },
    purpose: (name) => (name === VIEWING_PURPOSE ? viewingPurpose({
      fetchTransactionsCbor: chainWithNote,
      ownSignedOutputs: async () => ({ outputs: new Map(), bodies: new Map() }),
      noteOwnership: () => OWNERSHIP,
    }) : null),
  };
  const call = (op: ConfidentialViewingOp, data: unknown) => runConfidentialViewingRequest(op, ORIGIN, data, undefined, deps);
  return { deps, grants, cache, prompts, call };
}

const grantFor = (generation = 0, outputs = 0): ConfidentialViewingGrant =>
  ({ walletId: WALLET.id, origin: ORIGIN, purpose: 'viewing', accountIndex: 0, generation, grantedAt: 1, outputs });
const batch = (requests: unknown[], key: unknown = KEY) => ({ requests, key });
const PUBLIC_KEY = {
  purpose: 'viewing', algorithm: 'jubjub', publicKeyHex: VECTOR.publicKeyHex, accountIndex: 0, generation: 0, path: VECTOR.path,
};
/** The `viewing` purpose's capabilities, sent with its public key (encryptionKeysCapabilities.spec.ts). */
const CAPABILITIES = { schemes: ['cip113-confidential-notes'], scoping: true, confirming: true, secondReader: true, maxBatch: 512 };

describe('network: the wallet\'s own', () => {
  it('derives for the wallet networkId and ignores a network field in the request', async () => {
    const h = harness();
    expect(await h.call('getPublicKey', { key: KEY, network: 764824073 })).toEqual({ data: { ...PUBLIC_KEY, capabilities: CAPABILITIES } });
  });

  it.each([[null], [764824073], [42]])('refuses network magic %s before any prompt', async (magic) => {
    const h = harness({ magic });
    expect(await h.call('getPublicKey', { key: KEY })).toEqual({ error: APIError.Refused });
    expect(h.prompts).toHaveLength(0);
  });
});

describe('request validation, before any prompt', () => {
  it.each([
    ['an unknown purpose', { purpose: 'msg-example', algorithm: 'jubjub' }, APIError.Refused],
    ['x25519, a profile this wallet does not implement', { purpose: 'viewing', algorithm: 'x25519' }, APIError.Refused],
    ['an account other than 0', { ...KEY, accountIndex: 1 }, APIError.Refused],
    ['a malformed purpose', { purpose: 'Bad/Purpose', algorithm: 'jubjub' }, APIError.InvalidRequest],
    ['a malformed algorithm', { purpose: 'viewing', algorithm: 'JUBJUB' }, APIError.InvalidRequest],
    ['a generation out of range', { ...KEY, generation: 2 ** 31 }, APIError.InvalidRequest],
    ['a negative generation', { ...KEY, generation: -1 }, APIError.InvalidRequest],
    ['no selector at all', undefined, APIError.InvalidRequest],
  ])('%s', async (_name, key, error) => {
    const h = harness();
    expect(await h.call('getPublicKey', { key })).toEqual({ error });
    expect(h.prompts).toHaveLength(0);
  });

  it('an unknown purpose is Refused, never shown to the user', async () => {
    const h = harness();
    expect(await h.call('getPublicKey', { key: { purpose: 'some-dapp', algorithm: 'jubjub' } })).toEqual({ error: APIError.Refused });
    expect(h.prompts).toHaveLength(0);
  });

  it('refuses an empty batch and one over 512', async () => {
    const h = harness();
    expect(await h.call('ecdhBatch', batch([]))).toEqual({ error: APIError.InvalidRequest });
    expect(await h.call('ecdhBatch', batch(Array(513).fill(REQUEST)))).toEqual({ error: APIError.InvalidRequest });
    expect(h.prompts).toHaveLength(0);
  });

  it.each(file.rejected.jubjub.map((r) => [r.reason, r.publicKeyHex] as const))('refuses the Epk %s before any prompt', async (_r, key) => {
    const h = harness();
    expect(await h.call('ecdhBatch', batch([REQUEST, { ephemeralPublicKeyHex: key, ref: NOTE_REF }]))).toEqual({ error: APIError.InvalidRequest });
    expect(h.prompts).toHaveLength(0);
  });

  it.each([
    ['a request without a ref', { ephemeralPublicKeyHex: VECTOR.peerPublicKeyHex }],
    ['a malformed ref', { ephemeralPublicKeyHex: VECTOR.peerPublicKeyHex, ref: 'zz#0' }],
    ['an uppercase ref', { ephemeralPublicKeyHex: VECTOR.peerPublicKeyHex, ref: `${'AB'.repeat(32)}#0` }],
    ['an uppercase Epk', { ephemeralPublicKeyHex: VECTOR.peerPublicKeyHex.toUpperCase(), ref: NOTE_REF }],
  ])('%s is a plain InvalidRequest', async (_name, request) => {
    const h = harness();
    expect(await h.call('ecdh', { request, key: KEY })).toEqual({ error: APIError.InvalidRequest });
    expect(h.prompts).toHaveLength(0);
  });
});

describe('key agreement', () => {
  it('ecdh returns the vector output for an own note and records the grant with its output count', async () => {
    const h = harness();
    expect(await h.call('ecdh', { request: REQUEST, key: KEY })).toEqual({ data: VECTOR.ecdhHex });
    expect(h.prompts[0]).toMatchObject({ op: 'ecdh', purpose: 'viewing', algorithm: 'jubjub', purposeName: PURPOSE_NAME, consent: true, count: 1 });
    expect(h.grants).toEqual([expect.objectContaining({ purpose: 'viewing', accountIndex: 0, generation: 0, outputs: 1 })]);
  });

  it('ecdhBatch answers in request order, one entry per request', async () => {
    const h = harness();
    expect(await h.call('ecdhBatch', batch([REQUEST, REQUEST]))).toEqual({ data: [VECTOR.ecdhHex, VECTOR.ecdhHex] });
  });
});

describe('grants', () => {
  it('a grant for one generation does not answer another: the prompt asks for consent', async () => {
    const h = harness({ grants: [grantFor(0)] });
    await h.call('getPublicKey', { key: { ...KEY, generation: 1 } });
    expect(h.prompts[0].consent).toBe(true);
    await h.call('ecdh', { request: REQUEST, key: KEY });
    expect(h.prompts[1].consent).toBe(false);
  });

  it('lapses after 2^20 outputs, and a new consent restores it with the count reset', async () => {
    const h = harness({ grants: [grantFor(0, GRANT_OUTPUT_LIMIT)] });
    await h.call('ecdh', { request: REQUEST, key: KEY });
    expect(h.prompts[0].consent).toBe(true);
    expect(h.grants[0].outputs).toBe(1);
    await h.call('ecdh', { request: REQUEST, key: KEY });
    expect(h.prompts[1].consent).toBe(false);
    expect(h.grants[0].outputs).toBe(2);
  });

  it('a counter that cannot be stored releases nothing', async () => {
    const h = harness({ grants: [grantFor()], failCount: true });
    expect(await h.call('ecdh', { request: REQUEST, key: KEY })).toEqual({ error: APIError.InternalError });
  });

  it('a grant revoked during the prompt releases nothing: Refused, for getPublicKey and for ecdh', async () => {
    const h1 = harness({ grants: [grantFor()], revokeDuringPrompt: true });
    expect(await h1.call('getPublicKey', { key: KEY })).toEqual({ error: APIError.Refused });
    expect(h1.cache.size).toBe(0);
    const h2 = harness({ grants: [grantFor()], revokeDuringPrompt: true });
    expect(await h2.call('ecdh', { request: REQUEST, key: KEY })).toEqual({ error: APIError.Refused });
  });

  it('a grant revoked while the key is derived releases nothing: Refused', async () => {
    const h = harness({ grants: [grantFor()], revokeDuringDerive: true });
    expect(await h.call('ecdh', { request: REQUEST, key: KEY })).toEqual({ error: APIError.Refused });
  });

  it('a record of the old (suite, label, index) shape is not a grant', () => {
    expect(isGrant({ walletId: '7', origin: ORIGIN, suite: 'jubjub', label: 'cip113-cnote', index: 0, grantedAt: 1, outputs: 0 })).toBe(false);
    expect(isGrant(grantFor())).toBe(true);
  });

  it('reports AccountChange when the wallet switches during the call, and releases nothing', async () => {
    const h = harness({ switchWallet: true });
    expect(await h.call('ecdh', { request: REQUEST, key: KEY })).toEqual({ error: APIError.AccountChange });
    expect(h.grants).toHaveLength(0);
  });
});

describe('public-key cache', () => {
  it('with a grant, a cached key is answered without a prompt; the first call derives and caches it', async () => {
    const h = harness({ grants: [grantFor()] });
    const first = await h.call('getPublicKey', { key: KEY });
    expect(h.prompts).toHaveLength(1);
    const second = await h.call('getPublicKey', { key: KEY });
    expect(h.prompts).toHaveLength(1);
    expect(second).toEqual(first);
    expect(first).toEqual({ data: { ...PUBLIC_KEY, capabilities: CAPABILITIES } });
  });

  it('without a grant, a cached key still needs consent', async () => {
    const h = harness();
    await h.call('getPublicKey', { key: KEY });
    h.grants.length = 0;
    await h.call('getPublicKey', { key: KEY });
    expect(h.prompts).toHaveLength(2);
    expect(h.prompts[1].consent).toBe(true);
  });
});
