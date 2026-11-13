// src/stores/confidentialViewingGrants.spec.ts
//
// Who may read a user's confidential amounts. A grant is scoped to wallet + origin +
// purpose + account + generation (the CIP's Permission), revocable, and anything less specific authorizes nothing. The
// second half drives the background request flow (confidentialViewingRequest.ts) with
// the real grant store over in-memory storage and a real root key, stubbing only the
// side-panel prompt and the password decryption.
import { describe, it, expect, beforeAll, vi } from 'vitest';
import { ready, Hash28ByteBase16 } from '@cardano-sdk/crypto';
import { Cardano, Serialization } from '@cardano-sdk/core';
import { HexBlob } from '@cardano-sdk/util';
import { commitmentBytes } from '@/services/cip9002/cip113NoteOpening';
import { bigintToBe32, publicKeyY } from '@/services/cip9002/confidentialNoteCipher';
import { ephemeralForTest, noteDatumBytes } from '@/services/cip9002/testing/cip113NoteFixtures';
import { resolvePrivateKey } from '@/shared/utils/resolver';
import { APIError } from '@/chrome/config';
import {
  addGrant,
  getGrant,
  GRANT_OUTPUT_LIMIT,
  listGrants,
  recordOutputs,
  revokeGrant,
  revokeGrantsForOrigin,
  type ConfidentialViewingGrant,
  type GrantStorage,
} from './encryptionKeyGrants';
import {
  runConfidentialViewingRequest,
  WALLET_CHANGED_DURING_REQUEST,
  type ActiveWallet,
  type ConfidentialViewingDeps,
} from '@/services/cip9001/encryptionKeysRequest';
import { VIEWING_PURPOSE } from '@/services/cip9001/encryptionKeys';
import { viewingPurpose } from '@/services/cip9002/viewingPurpose';

function memoryStorage(initial: unknown = undefined): GrantStorage & { value: unknown } {
  const s = {
    value: initial,
    async read() { return s.value; },
    async write(grants: ConfidentialViewingGrant[]) { s.value = JSON.parse(JSON.stringify(grants)); },
  };
  return s;
}

const ORIGIN = 'https://cnote.example';
const scope = { walletId: '7', origin: ORIGIN, purpose: 'viewing', accountIndex: 0, generation: 0 };
// whether the scope has a usable grant: present and not lapsed (the old store's hasGrant)
const hasGrant = async (s: typeof scope, storage: GrantStorage) => {
  const g = await getGrant(s, storage);
  return !!g && g.outputs <= GRANT_OUTPUT_LIMIT;
};

describe('viewing grants', () => {
  it('matches only the exact wallet, origin, purpose, account and generation', async () => {
    const storage = memoryStorage();
    await addGrant(scope, storage);
    expect(await hasGrant(scope, storage)).toBe(true);
    expect(await hasGrant({ ...scope, generation: 1 }, storage)).toBe(false);
    expect(await hasGrant({ ...scope, purpose: 'msg-example' }, storage)).toBe(false);
    expect(await hasGrant({ ...scope, accountIndex: 1 }, storage)).toBe(false);
    expect(await hasGrant({ ...scope, walletId: '8' }, storage)).toBe(false);
    expect(await hasGrant({ ...scope, origin: 'https://cnote.example.evil.com' }, storage)).toBe(false);
    expect(await hasGrant({ ...scope, origin: 'http://cnote.example' }, storage)).toBe(false);
  });

  it('does not accept an origin-only (or otherwise partial) grant record', async () => {
    const storage = memoryStorage([
      { origin: ORIGIN, grantedAt: 1 },
      { walletId: '7', origin: ORIGIN, grantedAt: 1 },
      { walletId: '7', origin: ORIGIN, purpose: 'viewing', accountIndex: 0, grantedAt: 1, outputs: 0 },
      { walletId: 7, origin: ORIGIN, purpose: 'viewing', accountIndex: 0, generation: 0, grantedAt: 1, outputs: 0 },
      { walletId: '7', origin: ORIGIN, purpose: 'viewing', accountIndex: 0, generation: '0', grantedAt: 1, outputs: 0 },
      // the earlier prototype's shape: suite, label and index instead of purpose, account and generation
      { walletId: '7', origin: ORIGIN, suite: 'jubjub', label: 'cip113-cnote', index: 0, grantedAt: 1, outputs: 0 },
      { walletId: '7', origin: ORIGIN, accountIndex: 0, generation: 0, grantedAt: 1 },
      ORIGIN,
    ]);
    expect(await hasGrant(scope, storage)).toBe(false);
    expect(await listGrants(storage)).toEqual([]);
  });

  it('persists: a fresh reader over the same storage sees the grant', async () => {
    const storage = memoryStorage();
    await addGrant(scope, storage, () => 42);
    const reread = memoryStorage(storage.value);
    expect(await listGrants(reread)).toEqual([{ ...scope, grantedAt: 42, outputs: 0, consentRevision: 2 }]);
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

describe('viewing request flow', () => {
  const MNEMONIC = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
  // viewing / jubjub / generation 0 of this mnemonic for networkId 0 (the harness wallet is on Preview)
  const VIEW_PUB_GEN0 = '1af10da99e3aa90549ab00a784071c013684e76c6905057f7d8c6688d58aa56a';
  const KEY_REQUEST = { purpose: 'viewing', algorithm: 'jubjub' };
  const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
  // A real Epk.y: the y (32 bytes big-endian) of the ephemeral key e·G.
  const E = hex(bigintToBe32(publicKeyY(ephemeralForTest(3))));
  // D5 inputs: ECDH is ref-scoped (WP-5a), so E is requested together with the ref of an own
  // note carrying it, which the resolver dep below serves from a producing transaction.
  const PLB = '35622813d81ba2d6e068c7d52f6fdad5aa2a5d84b212ec3e28716c16';
  const OWN_STAKE = 'a1'.repeat(28);
  const noteDatum = (e: string) => hex(noteDatumBytes(commitmentBytes(5n, 7n), Buffer.from(e, 'hex'), new Uint8Array(64).fill(9)));
  let producingCbor = '';
  let REF = '';
  const note = (e: string) => ({ ephemeralPublicKeyHex: e, ref: REF });
  const ecdhData = (requests: unknown[], extra: object = {}) => ({ requests, key: { ...KEY_REQUEST, ...extra } });
  const getKey = (extra: object = {}) => ({ key: { ...KEY_REQUEST, ...extra } });

  beforeAll(async () => {
    await ready();
    const address = Cardano.BaseAddress.fromCredentials(
      Cardano.NetworkId.Testnet,
      { hash: Hash28ByteBase16(PLB), type: Cardano.CredentialType.ScriptHash },
      { hash: Hash28ByteBase16(OWN_STAKE), type: Cardano.CredentialType.KeyHash },
    ).toAddress().toBech32() as Cardano.PaymentAddress;
    const tx = Serialization.Transaction.fromCore({
      id: Cardano.TransactionId('00'.repeat(32)),
      body: {
        inputs: [{ txId: Cardano.TransactionId('11'.repeat(32)), index: 0 }],
        outputs: [{ address, value: { coins: 1_500_000n, assets: new Map([[Cardano.AssetId(`${'c0'.repeat(28)}${'01'.repeat(32)}`), 1n]]) }, datum: Serialization.PlutusData.fromCbor(HexBlob(noteDatum(E))).toCore() }],
        fee: 170_000n,
      },
      witness: { signatures: new Map() },
    } as unknown as Cardano.Tx);
    producingCbor = tx.toCbor();
    REF = `${tx.toCore().id}#0`;
  });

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
      wallet: { id: '7', chain: 'Cardano', type: 'Normal', encryptionMethod: 'password', network: 'Preview' } as ActiveWallet | null,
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
      networkMagic: () => 2,
      getGrant: (s) => getGrant(s, storage),
      addGrant: (s, outputs) => addGrant(s, storage, undefined, outputs),
      recordOutputs: (s, count) => recordOutputs(s, count, storage),
      cachedKey: async () => null,
      cacheKey: async () => {},
      prompt,
      withRootKey: withRootKey as ConfidentialViewingDeps['withRootKey'],
      purpose: (name) => (name === VIEWING_PURPOSE ? viewingPurpose({
        fetchTransactionsCbor: async (hashes) => hashes.filter((h) => REF.startsWith(h)).map((h) => ({ tx_hash: h, cbor: producingCbor })),
        ownSignedOutputs: async () => ({ outputs: new Map(), bodies: new Map() }),
        noteOwnership: () => ({ plbHashes: new Set([PLB]), ownStakeKeyHash: OWN_STAKE, ownPaymentKeyHashes: new Set<string>() }),
      }) : null),
      ...overrides,
    };
    return { deps, storage, prompt, withRootKey, state };
  }

  it('first use shows the consent screen, then records a grant for that exact scope', async () => {
    const h = harness();
    const reply = await runConfidentialViewingRequest('getPublicKey', ORIGIN, getKey(), undefined, h.deps);
    expect(reply).toEqual({ data: expect.objectContaining({ publicKeyHex: VIEW_PUB_GEN0, path: "m/1852'/1815'/0'/6/0'", generation: 0 }) });
    expect(h.prompt).toHaveBeenCalledWith(expect.objectContaining({ consent: true, website: ORIGIN, purpose: 'viewing', algorithm: 'jubjub', generation: 0 }));
    expect(await listGrants(h.storage)).toEqual([expect.objectContaining(scope)]);

    await runConfidentialViewingRequest('ecdhBatch', ORIGIN, ecdhData([note(E)]), undefined, h.deps);
    expect(h.prompt).toHaveBeenLastCalledWith(expect.objectContaining({ consent: false, op: 'ecdh', count: 1 }));
  });

  it('a new generation is a new consent', async () => {
    const h = harness();
    await runConfidentialViewingRequest('getPublicKey', ORIGIN, getKey(), undefined, h.deps);
    await runConfidentialViewingRequest('getPublicKey', ORIGIN, getKey({ generation: 1 }), undefined, h.deps);
    expect(h.prompt).toHaveBeenLastCalledWith(expect.objectContaining({ consent: true, generation: 1 }));
  });

  it('a declined prompt is Refused and records nothing', async () => {
    const h = harness({ prompt: async () => { throw new Error('user_rejected'); } });
    expect(await runConfidentialViewingRequest('getPublicKey', ORIGIN, getKey(), undefined, h.deps)).toEqual({ error: APIError.Refused });
    expect(await listGrants(h.storage)).toEqual([]);
  });

  it('a revoked grant brings the consent screen back', async () => {
    const h = harness();
    await runConfidentialViewingRequest('getPublicKey', ORIGIN, getKey(), undefined, h.deps);
    await revokeGrant(scope, h.storage);
    await runConfidentialViewingRequest('getPublicKey', ORIGIN, getKey(), undefined, h.deps);
    expect(h.prompt).toHaveBeenLastCalledWith(expect.objectContaining({ consent: true }));
  });

  it('refuses a non-connected origin, a locked wallet and another account before prompting', async () => {
    const h = harness();
    expect(await runConfidentialViewingRequest('getPublicKey', 'https://evil.example', getKey(), undefined, h.deps)).toEqual({ error: APIError.Refused });
    h.state.locked = true;
    expect(await runConfidentialViewingRequest('getPublicKey', ORIGIN, getKey(), undefined, h.deps)).toEqual({ error: APIError.Refused });
    h.state.locked = false;
    // The v1 "another account" request no longer exists (accountIndex is gone, the wallet is account 0): the
    // closest equivalent is a request the wallet may not answer at all, here a mainnet wallet.
    const mainnet = harness({ networkMagic: () => 764824073 });
    expect(await runConfidentialViewingRequest('getPublicKey', ORIGIN, getKey(), undefined, mainnet.deps)).toEqual({ error: APIError.Refused });
    expect(mainnet.prompt).not.toHaveBeenCalled();
    expect(h.prompt).not.toHaveBeenCalled();
  });

  it('refuses wallets that cannot derive role 6, without prompting', async () => {
    // D5 inputs: each fixture is on Preview, so the not-mainnet gate passes and only the
    // role-6 capability check can refuse it.
    for (const wallet of [
      { id: '7', chain: 'Cardano', type: 'Ledger', network: 'Preview' },
      { id: '7', chain: 'Cardano', type: 'Trezor', network: 'Preview' },
      { id: '7', chain: 'Cardano', type: 'Keystone', network: 'Preview' },
      { id: '7', chain: 'Cardano', type: 'Watch', network: 'Preview' },
      { id: '7', chain: 'Cardano', type: 'Google', encryptionMethod: 'mpc', network: 'Preview' },
      { id: '7', chain: 'Cardano', type: 'Normal', encryptionMethod: 'mpc', network: 'Preview' },
      { id: '7', chain: 'Cardano', type: 'Normal', encryptionMethod: 'prf', network: 'Preview' },
      { id: '7', chain: 'Midnight', type: 'Normal', encryptionMethod: 'password', network: 'Preview' },
      null,
    ]) {
      const h = harness();
      h.state.wallet = wallet;
      expect(await runConfidentialViewingRequest('getPublicKey', ORIGIN, getKey(), undefined, h.deps)).toEqual({ error: APIError.Refused });
      expect(h.prompt).not.toHaveBeenCalled();
      expect(h.withRootKey).not.toHaveBeenCalled();
    }
  });

  it('a malformed point or generation is InvalidRequest, before any prompt or derivation', async () => {
    const h = harness();
    for (const data of [
      ecdhData([note(E), note('xyz')]),
      ecdhData([]),
      ecdhData([note(E)], { generation: -1 }),
      ecdhData([note(E)], { generation: 1.5 }),
    ]) {
      expect(await runConfidentialViewingRequest('ecdhBatch', ORIGIN, data, undefined, h.deps)).toEqual({ error: APIError.InvalidRequest });
    }
    expect(h.prompt).not.toHaveBeenCalled();
  });

  it('a small-order point fails the whole batch with InvalidRequest and records no grant', async () => {
    const h = harness();
    const reply = await runConfidentialViewingRequest('ecdhBatch', ORIGIN, ecdhData([note(E), note('00'.repeat(32))]), undefined, h.deps);
    expect(reply).toEqual({ error: APIError.InvalidRequest });
    expect(await listGrants(h.storage)).toEqual([]);
  });

  it('a wallet switch during the prompt is AccountChange', async () => {
    const h = harness();
    h.prompt.mockImplementationOnce(async () => {
      h.state.wallet = { id: '8', chain: 'Cardano', type: 'Normal', encryptionMethod: 'password', network: 'Preview' };
      return { password: 'pw' };
    });
    expect(await runConfidentialViewingRequest('getPublicKey', ORIGIN, getKey(), undefined, h.deps)).toEqual({ error: APIError.AccountChange });
    const h2 = harness({ prompt: async () => { throw new Error(WALLET_CHANGED_DURING_REQUEST); } });
    expect(await runConfidentialViewingRequest('getPublicKey', ORIGIN, getKey(), undefined, h2.deps)).toEqual({ error: APIError.AccountChange });
    expect(h.withRootKey).not.toHaveBeenCalled();
  });

  it('a site disconnected during the prompt is Refused', async () => {
    const h = harness();
    h.prompt.mockImplementationOnce(async () => { h.state.whitelisted = false; return { password: 'pw' }; });
    expect(await runConfidentialViewingRequest('getPublicKey', ORIGIN, getKey(), undefined, h.deps)).toEqual({ error: APIError.Refused });
    expect(h.withRootKey).not.toHaveBeenCalled();
  });

  it('a failed decryption is an internal error and records no grant', async () => {
    const h = harness({ prompt: async () => ({ password: 'wrong' }) });
    expect(await runConfidentialViewingRequest('getPublicKey', ORIGIN, getKey(), undefined, h.deps)).toEqual({ error: APIError.InternalError });
    expect(await listGrants(h.storage)).toEqual([]);
  });

  it('an approval without a password is Refused', async () => {
    const h = harness({ prompt: async () => ({}) });
    expect(await runConfidentialViewingRequest('getPublicKey', ORIGIN, getKey(), undefined, h.deps)).toEqual({ error: APIError.Refused });
  });
});
