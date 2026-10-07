// src/chrome/ownSignedOutputs.spec.ts
//
// Gero remembers the bodies of transactions it signed, so a dApp's chained transactions
// (tx2 spends tx1's change before tx1 confirms) resolve and get their payment witness.
// The cache can only ever say "txId#i is outputs[i] of the body that hashes to txId",
// scoped to one wallet and network, for ten minutes, and never the collateral return.
import { describe, it, expect, beforeAll, beforeEach } from 'vitest';
import { Cardano, Serialization } from '@cardano-sdk/core';
import { Hash28ByteBase16 } from '@cardano-sdk/crypto';
import { blake2bHex } from 'blakejs';
import { Network } from '@/models/types';
import {
  OWN_SIGNED_OUTPUTS_TTL_MS,
  clearOwnSignedOutputs,
  lookupOwnSignedOutputs,
  ownSignedOutputsScope,
  recordOwnSignedTx,
  withOwnSignedOutputs,
  type OwnSignedOutputsScope,
  type SessionStore,
} from './ownSignedOutputs';
import type { Cip113SignContext } from './cip113SignGate';

const OWN_PAYMENT = '0a'.repeat(28);
const OWN_STAKE = '0b'.repeat(28);
const FOREIGN = 'ab'.repeat(28);
const PLB = '35622813d81ba2d6e068c7d52f6fdad5aa2a5d84b212ec3e28716c16';

const keyCred = (hash: string) => ({ hash: Hash28ByteBase16(hash), type: Cardano.CredentialType.KeyHash });
const base = (payment: Cardano.Credential, stake = keyCred(OWN_STAKE)) =>
  Cardano.BaseAddress.fromCredentials(Cardano.NetworkId.Testnet, payment, stake).toAddress().toBech32();
const ownAddress = base(keyCred(OWN_PAYMENT));
const foreignAddress = base(keyCred(FOREIGN));
const plbAddress = base({ hash: Hash28ByteBase16(PLB), type: Cardano.CredentialType.ScriptHash });

const out = (address: string, coins: bigint): Cardano.TxOut => ({ address: address as Cardano.PaymentAddress, value: { coins } });

function txCbor(body: Partial<Cardano.TxBody>): string {
  const core = {
    id: Cardano.TransactionId('00'.repeat(32)),
    body: { inputs: [{ txId: Cardano.TransactionId('11'.repeat(32)), index: 0 }], outputs: [], fee: 170_000n, ...body },
    witness: { signatures: new Map() },
  } as unknown as Cardano.Tx;
  return Serialization.Transaction.fromCore(core).toCbor();
}
const idOf = (cbor: string) => String(Serialization.Transaction.fromCbor(Serialization.TxCBOR(cbor)).getId());
const bodyHash = (cbor: string) =>
  blake2bHex(Buffer.from(Serialization.Transaction.fromCbor(Serialization.TxCBOR(cbor)).body().toCbor(), 'hex'), undefined, 32);

function memoryStore(): SessionStore & { data: Map<string, unknown> } {
  const data = new Map<string, unknown>();
  return {
    data,
    async get(keys) {
      if (keys === null) return Object.fromEntries(data);
      const wanted = Array.isArray(keys) ? keys : [keys];
      return Object.fromEntries(wanted.filter((k) => data.has(k)).map((k) => [k, data.get(k)]));
    },
    async set(items) {
      for (const [k, v] of Object.entries(items)) data.set(k, JSON.parse(JSON.stringify(v)));
    },
    async remove(keys) {
      for (const k of Array.isArray(keys) ? keys : [keys]) data.delete(k);
    },
  };
}

const scope = (overrides: Partial<OwnSignedOutputsScope> = {}): OwnSignedOutputsScope => ({
  walletId: 7,
  network: Network.PREVIEW,
  ownPaymentKeyHashes: new Set([OWN_PAYMENT]),
  ...overrides,
});

let store: ReturnType<typeof memoryStore>;
let tx1: string;
let tx1Id: string;
const T0 = 1_700_000_000_000;

beforeAll(() => {
  tx1 = txCbor({
    outputs: [out(foreignAddress, 2_000_000n), out(ownAddress, 7_000_000n), out(plbAddress, 1_500_000n)],
    collaterals: [{ txId: Cardano.TransactionId('22'.repeat(32)), index: 0 }],
    collateralReturn: out(ownAddress, 4_000_000n),
    totalCollateral: 1_000_000n,
  });
  tx1Id = idOf(tx1);
});

beforeEach(() => {
  store = memoryStore();
});

const ref = (txId: string, index: number): Cardano.TxIn => ({ txId: Cardano.TransactionId(txId), index });

describe('recording', () => {
  it('records under the blake2b-256 of the body bytes as signed, and serves its outputs', async () => {
    expect(bodyHash(tx1)).toBe(tx1Id);
    expect(await recordOwnSignedTx(scope(), tx1, tx1Id, { store, now: T0 })).toBe(true);
    expect([...store.data.keys()]).toEqual([`ownSignedTx:7:${Network.PREVIEW}:${tx1Id}`]);
    // The entry is the body itself, not derived outputs.
    expect(store.data.get(`ownSignedTx:7:${Network.PREVIEW}:${tx1Id}`)).toMatchObject({ txId: tx1Id, walletId: 7, network: Network.PREVIEW });

    const hits = await lookupOwnSignedOutputs(scope(), [ref(tx1Id, 0), ref(tx1Id, 1), ref(tx1Id, 2)], { store, now: T0 + 1 });
    expect(hits.get(`${tx1Id}#1`)?.address).toBe(ownAddress);
    expect(hits.get(`${tx1Id}#1`)?.value.coins).toBe(7_000_000n);
    expect(hits.get(`${tx1Id}#0`)?.address).toBe(foreignAddress);
    expect(hits.get(`${tx1Id}#2`)?.address).toBe(plbAddress);
  });

  it('records nothing when the signed id is not the hash of the body, or there is no CBOR (the legacy object path)', async () => {
    expect(await recordOwnSignedTx(scope(), tx1, 'cd'.repeat(32), { store, now: T0 })).toBe(false);
    expect(await recordOwnSignedTx(scope(), { body: {} }, tx1Id, { store, now: T0 })).toBe(false);
    expect(await recordOwnSignedTx(scope(), undefined, tx1Id, { store, now: T0 })).toBe(false);
    expect(await recordOwnSignedTx(scope(), 'zz', tx1Id, { store, now: T0 })).toBe(false);
    expect(store.data.size).toBe(0);
  });

  it('a storage failure never throws into the signer', async () => {
    const broken: SessionStore = {
      get: async () => { throw new Error('quota'); },
      set: async () => { throw new Error('quota'); },
      remove: async () => { throw new Error('quota'); },
    };
    await expect(recordOwnSignedTx(scope(), tx1, tx1Id, { store: broken, now: T0 })).resolves.toBe(false);
    await expect(lookupOwnSignedOutputs(scope(), [ref(tx1Id, 1)], { store: broken, now: T0 })).resolves.toEqual(new Map());
  });

  it('prunes expired entries whenever it records', async () => {
    await recordOwnSignedTx(scope(), tx1, tx1Id, { store, now: T0 });
    const tx2 = txCbor({ inputs: [ref(tx1Id, 1)], outputs: [out(ownAddress, 6_000_000n)] });
    await recordOwnSignedTx(scope({ walletId: 8 }), tx2, idOf(tx2), { store, now: T0 + OWN_SIGNED_OUTPUTS_TTL_MS + 1 });
    expect([...store.data.keys()]).toEqual([`ownSignedTx:8:${Network.PREVIEW}:${idOf(tx2)}`]);
  });
});

describe('scope', () => {
  beforeEach(async () => {
    await recordOwnSignedTx(scope(), tx1, tx1Id, { store, now: T0 });
  });

  it('resolves only for the same wallet and network', async () => {
    const inputs = [ref(tx1Id, 1)];
    expect((await lookupOwnSignedOutputs(scope(), inputs, { store, now: T0 })).size).toBe(1);
    expect((await lookupOwnSignedOutputs(scope({ walletId: 8 }), inputs, { store, now: T0 })).size).toBe(0);
    expect((await lookupOwnSignedOutputs(scope({ network: Network.PREPROD }), inputs, { store, now: T0 })).size).toBe(0);
  });

  it('resolves only within ten minutes', async () => {
    const inputs = [ref(tx1Id, 1)];
    expect((await lookupOwnSignedOutputs(scope(), inputs, { store, now: T0 + OWN_SIGNED_OUTPUTS_TTL_MS })).size).toBe(1);
    expect((await lookupOwnSignedOutputs(scope(), inputs, { store, now: T0 + OWN_SIGNED_OUTPUTS_TTL_MS + 1 })).size).toBe(0);
    // A clock that went backwards does not stretch the window either.
    expect((await lookupOwnSignedOutputs(scope(), inputs, { store, now: T0 - 1 })).size).toBe(0);
  });

  it('never serves the collateral return, or any index past the outputs', async () => {
    const hits = await lookupOwnSignedOutputs(scope(), [ref(tx1Id, 3), ref(tx1Id, 4), ref(tx1Id, -1)], { store, now: T0 });
    expect(hits.size).toBe(0);
  });

  it('is self-checking: an entry whose body does not hash to its key, or whose scope differs, is ignored', async () => {
    const key = `ownSignedTx:7:${Network.PREVIEW}:${tx1Id}`;
    const entry = store.data.get(key) as Record<string, unknown>;
    const other = txCbor({ outputs: [out(foreignAddress, 9_000_000n)] });
    const otherBody = Serialization.Transaction.fromCbor(Serialization.TxCBOR(other)).body().toCbor();

    store.data.set(key, { ...entry, bodyCbor: otherBody });
    expect((await lookupOwnSignedOutputs(scope(), [ref(tx1Id, 0)], { store, now: T0 })).size).toBe(0);

    store.data.set(key, { ...entry, walletId: 8 });
    expect((await lookupOwnSignedOutputs(scope(), [ref(tx1Id, 0)], { store, now: T0 })).size).toBe(0);

    // The same body copied under another wallet's key does not carry that wallet's scope.
    store.data.set(`ownSignedTx:8:${Network.PREVIEW}:${tx1Id}`, entry);
    expect((await lookupOwnSignedOutputs(scope({ walletId: 8 }), [ref(tx1Id, 0)], { store, now: T0 })).size).toBe(0);
  });

  it('exists only for a wallet with CIP-113 on, and never on mainnet', () => {
    const ctx = {
      walletId: 7, network: Network.PREVIEW, walletType: 'Normal', encryptionMethod: 'password',
      plbHashes: new Set([PLB]), ownStakeKeyHash: OWN_STAKE, ownPaymentKeyHashes: new Set([OWN_PAYMENT]),
    } as Cip113SignContext;
    expect(ownSignedOutputsScope(ctx)).toEqual({ walletId: 7, network: Network.PREVIEW, ownPaymentKeyHashes: new Set([OWN_PAYMENT]) });
    expect(ownSignedOutputsScope({ ...ctx, network: Network.MAINNET })).toBeNull();
    expect(ownSignedOutputsScope(null)).toBeNull();
  });

  it('is cleared for one wallet on delete, leaving other wallets and unrelated keys', async () => {
    await recordOwnSignedTx(scope({ walletId: 70 }), tx1, tx1Id, { store, now: T0 });
    store.data.set('mpcLoginShare:7', 'keep');
    await clearOwnSignedOutputs(7, store);
    expect([...store.data.keys()].sort()).toEqual([`ownSignedTx:70:${Network.PREVIEW}:${tx1Id}`, 'mpcLoginShare:7'].sort());
  });
});

describe('withOwnSignedOutputs (signer analysis)', () => {
  /** The panel's key set: the exact addresses the signer can place (resolver.ts). */
  const panelKeys = (...addresses: string[]) => ({
    payment: addresses.map((address, i) => ({ address, cred: OWN_PAYMENT, path: `m/1852'/1815'/0'/0/${i}` })),
    change: [],
  });

  it("adds only this wallet's own payment-key outputs that the tx spends", async () => {
    await recordOwnSignedTx(scope(), tx1, tx1Id, { store, now: T0 });
    const tx2 = Serialization.Transaction.fromCbor(Serialization.TxCBOR(txCbor({
      inputs: [ref(tx1Id, 0), ref(tx1Id, 1), ref(tx1Id, 2), ref('33'.repeat(32), 0)],
      outputs: [out(ownAddress, 1_000_000n)],
    }))).toCore();
    const cached = await lookupOwnSignedOutputs(scope(), tx2.body.inputs, { store, now: T0 });
    expect(cached.size).toBe(3);

    // Even with every address listed, the foreign and the PLB output are never offered.
    const merged = withOwnSignedOutputs([], tx2, cached, scope().ownPaymentKeyHashes, panelKeys(ownAddress, foreignAddress, plbAddress));
    expect(merged.map(([i]) => `${i.txId}#${i.index}`)).toEqual([`${tx1Id}#1`]);
    expect(merged[0][0].address).toBe(ownAddress);
    expect(merged[0][1].value.coins).toBe(7_000_000n);

    // Not for another wallet's payment keys.
    expect(withOwnSignedOutputs([], tx2, cached, new Set(['0c'.repeat(28)]), panelKeys(ownAddress))).toEqual([]);
  });

  it("an own-key output at an address not in the panel's lists is NOT merged (it would get external/0)", () => {
    const enterprise = Cardano.EnterpriseAddress.fromCredentials(Cardano.NetworkId.Testnet, keyCred(OWN_PAYMENT)).toAddress().toBech32();
    const otherStake = base(keyCred(OWN_PAYMENT), keyCred(FOREIGN));
    const tx2 = Serialization.Transaction.fromCbor(Serialization.TxCBOR(txCbor({
      inputs: [ref(tx1Id, 0), ref(tx1Id, 1), ref(tx1Id, 2)],
      outputs: [out(ownAddress, 1n)],
    }))).toCore();
    const cached = new Map([
      [`${tx1Id}#0`, out(enterprise, 1_000_000n)],
      [`${tx1Id}#1`, out(otherStake, 2_000_000n)],
      [`${tx1Id}#2`, out(ownAddress, 3_000_000n)],
    ]);
    expect(withOwnSignedOutputs([], tx2, cached, scope().ownPaymentKeyHashes, panelKeys(ownAddress)).map(([i]) => i.index)).toEqual([2]);
    // Listed under change works the same as under payment; no key set merges nothing.
    expect(withOwnSignedOutputs([], tx2, cached, scope().ownPaymentKeyHashes, { payment: [], change: [{ address: enterprise }] }).map(([i]) => i.index)).toEqual([0]);
    expect(withOwnSignedOutputs([], tx2, cached, scope().ownPaymentKeyHashes, undefined)).toEqual([]);
  });

  it('keeps what the caller passed, never duplicates an input it already has, and passes a missing list through', () => {
    const tx2 = Serialization.Transaction.fromCbor(Serialization.TxCBOR(txCbor({ inputs: [ref(tx1Id, 1)], outputs: [out(ownAddress, 1n)] }))).toCore();
    const known = [[{ txId: Cardano.TransactionId(tx1Id), index: 1, address: ownAddress as Cardano.PaymentAddress }, out(ownAddress, 7_000_000n)]] as Cardano.Utxo[];
    const cached = new Map([[`${tx1Id}#1`, out(ownAddress, 7_000_000n)]]);
    expect(withOwnSignedOutputs(known, tx2, cached, scope().ownPaymentKeyHashes, panelKeys(ownAddress))).toBe(known);
    // No list from the caller: the signer gets exactly what it got before (undefined).
    expect(withOwnSignedOutputs(undefined, tx2, cached, scope().ownPaymentKeyHashes, panelKeys(ownAddress))).toBeUndefined();
  });
});
