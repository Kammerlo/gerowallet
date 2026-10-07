// src/chrome/stakeKeySigning.spec.ts
//
// The confidential-note dApp needs two things from Gero's existing signers, on ordinary
// (non-programmable) transactions and data:
//
//  - signData over a REWARD address signs with the stake key: the reward address goes in
//    the COSE `address` header and the stake public key in the COSE_Key, so anyone can
//    check blake2b-224(key) = stake credential (viewing-key registration, dApp docs/cip30-extension.md §4).
//  - signTx emits a stake-key witness when `required_signers` names this account's stake
//    key hash (e.g. an issue transaction), next to the payment-key witness for its input.
//
// A real WalletBg with a real password-encrypted root key; nothing in the signing path is
// stubbed. The stake credential is cross-checked against the dApp's own vector for the
// same mnemonic (confidentialViewing.vectors.json).
import 'fake-indexeddb/auto';
import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import { Cardano, Serialization } from '@cardano-sdk/core';
import { ready, type Ed25519KeyHashHex } from '@cardano-sdk/crypto';
import { bech32 } from 'bech32';
import { blake2bHex } from 'blakejs';
import * as ed25519 from '@noble/ed25519';
import { COSEKey, COSESign1 } from '@emurgo/cardano-message-signing-browser';

vi.mock('@/chrome/storeMessagingBg', () => ({ default: { broadcastUpdate: vi.fn() } }));
vi.mock('@/services/storeMessaging.service', () => ({ default: { subscribe: vi.fn() } }));
vi.mock('@/stores/priceStore', () => ({ default: { initialize: vi.fn(), disconnect: vi.fn() } }));

import { WalletBg } from './walletBg';
import { getAddress, getPaymentKeyExternal, getStakeKey } from './serialization';
import { resolvePrivateKey } from '@/shared/utils/resolver';
import { encryptWithPassword } from '@/shared/utils/crypto';
import { CoseLabel } from '@/shared/utils/converter';
import { Blockchain, Network, type Keys } from '@/models/types';
import vectorsFile from './confidentialViewing.vectors.json';
import { lookupOwnSignedOutputs, ownSignedOutputsScope, recordOwnSignedTx, withOwnSignedOutputs, type SessionStore } from './ownSignedOutputs';
import { setCip113EnabledForTest } from './cip113Flag';

const MNEMONIC = vectorsFile.vectors[0].mnemonic;
const EXPECTED_STAKE_CRED = vectorsFile.vectors[0].stakeCredHex;
const PW = 'correct horse battery staple';
const H = 0x80000000;

const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');

let bg: WalletBg;
let keys: Keys;
let stakeCred: string;
let stakePubHex: string;
let paymentPubHex: string;
let ownAddress: string;

beforeAll(async () => {
  await ready();
  const root = resolvePrivateKey(MNEMONIC);
  const accountPub = root.derive([H + 1852, H + 1815, H + 0]).toPublic();
  const xpub = bech32.encode('acct_xvk', bech32.toWords(Buffer.from(accountPub.bytes())), 1023);

  bg = new WalletBg({
    id: 990_001,
    name: 'stake-signing',
    chain: Blockchain.CARDANO,
    network: Network.PREVIEW,
    type: 'Normal',
    publicKey: xpub,
    encryptionMethod: 'password',
    encryptedPrivateKey: encryptWithPassword(PW, root.hex()),
    // eslint-disable-next-line @typescript-eslint/no-explicit-any -- test fixture stands in for the persisted Wallet record
  } as any);

  const stakeKey = getStakeKey(xpub, 0);
  stakeCred = stakeKey.hash().hex();
  stakePubHex = stakeKey.hex();
  paymentPubHex = getPaymentKeyExternal(xpub, 0).hex();
  ownAddress = getAddress(xpub, Blockchain.CARDANO, Network.PREVIEW, 0).toBech32();
  keys = {
    payment: [{ address: ownAddress, cred: getPaymentKeyExternal(xpub, 0).hash().hex(), path: "m/1852'/1815'/0'/0/0" }],
    change: [],
    stake: [{ address: bg.stakeAddress, cred: stakeCred, path: "m/1852'/1815'/0'/2/0" }],
    drep105: [], drep129: [], ccCold: [], ccHot: [], script: [],
  };
});

describe('signData with a reward address', () => {
  it('derives the same stake credential as the dApp for this mnemonic', () => {
    expect(stakeCred).toBe(EXPECTED_STAKE_CRED);
  });

  it('signs with the stake key and binds the reward address in the COSE headers', async () => {
    const rewardAddressHex = Cardano.Address.fromBech32(bg.stakeAddress).toBytes();
    const payloadHex = Buffer.from('cnote/viewing-key-registration/v1').toString('hex') + '11'.repeat(32) + '00000000';

    const { signature, key } = await bg.signData(rewardAddressHex, payloadHex, PW, 0, keys);

    const coseKey = COSEKey.from_bytes(Buffer.from(key, 'hex'));
    const x = coseKey.header(CoseLabel.x)!.as_bytes()!;
    expect(hex(x)).toBe(stakePubHex);
    expect(blake2bHex(x, undefined, 28)).toBe(EXPECTED_STAKE_CRED);

    const sign1 = COSESign1.from_bytes(Buffer.from(signature, 'hex'));
    const addrBytes = sign1.headers().protected().deserialized_headers().header(CoseLabel.address)!.as_bytes()!;
    expect(hex(addrBytes)).toBe(rewardAddressHex);
    expect(hex(sign1.payload()!)).toBe(payloadHex);
    expect(await ed25519.verifyAsync(sign1.signature(), sign1.signed_data().to_bytes(), x)).toBe(true);
  });

  it('refuses a reward address this wallet does not own', async () => {
    const foreign = Cardano.RewardAddress.fromCredentials(Cardano.NetworkId.Testnet, {
      hash: 'ab'.repeat(28) as Cardano.Credential['hash'],
      type: Cardano.CredentialType.KeyHash,
    }).toAddress().toBytes();
    await expect(bg.signData(foreign, '00', PW, 0, keys)).rejects.toThrow();
  });
});

describe('signTx with the stake key in required_signers (non-programmable tx)', () => {
  const TX_ID = 'c0'.repeat(32);
  const INPUT_TX = '4'.repeat(64);

  function issueLikeTx(requiredSigners: string[]): Cardano.Tx {
    return {
      id: Cardano.TransactionId(TX_ID),
      body: {
        inputs: [{ txId: Cardano.TransactionId(INPUT_TX), index: 0 }],
        outputs: [{ address: ownAddress as Cardano.PaymentAddress, value: { coins: 1_500_000n } }],
        fee: 200_000n,
        requiredExtraSignatures: requiredSigners as Ed25519KeyHashHex[],
      },
      witness: { signatures: new Map() },
    } as unknown as Cardano.Tx;
  }

  const utxos = () => [[
    { txId: Cardano.TransactionId(INPUT_TX), index: 0, address: ownAddress as Cardano.PaymentAddress },
    { address: ownAddress as Cardano.PaymentAddress, value: { coins: 5_000_000n } },
  ]] as Cardano.Utxo[];

  async function witnesses(tx: Cardano.Tx): Promise<Map<string, string>> {
    const { witnesses } = await bg.signTx(tx, PW, 0, utxos(), keys);
    const core = Serialization.TransactionWitnessSet.fromCbor(witnesses as never).toCore();
    return new Map([...(core.signatures ?? new Map())].map(([k, v]) => [String(k), String(v)]));
  }

  it('emits a valid stake-key witness next to the payment witness', async () => {
    const sigs = await witnesses(issueLikeTx([stakeCred]));
    expect([...sigs.keys()].sort()).toEqual([paymentPubHex, stakePubHex].sort());
    for (const [pub, sig] of sigs) {
      expect(await ed25519.verifyAsync(Buffer.from(sig, 'hex'), Buffer.from(TX_ID, 'hex'), Buffer.from(pub, 'hex'))).toBe(true);
    }
  });

  it('does not add a stake witness when required_signers does not name it', async () => {
    const sigs = await witnesses(issueLikeTx([]));
    expect([...sigs.keys()]).toEqual([paymentPubHex]);
    const foreign = await witnesses(issueLikeTx(['ab'.repeat(28)]));
    expect([...foreign.keys()]).toEqual([paymentPubHex]);
  });
});

describe('signTx of a chained transaction (tx2 spends tx1\'s unconfirmed change)', () => {
  // The cache exists only where CIP-113 is on for the wallet (task-3 gate T2).
  beforeAll(() => setCip113EnabledForTest(true));
  afterAll(() => setCip113EnabledForTest(false));

  const FOREIGN = Cardano.EnterpriseAddress.fromCredentials(Cardano.NetworkId.Testnet, {
    hash: 'ab'.repeat(28) as Cardano.Credential['hash'],
    type: Cardano.CredentialType.KeyHash,
  }).toAddress().toBech32();

  function cbor(inputs: Cardano.TxIn[], outputs: Cardano.TxOut[]): string {
    return Serialization.Transaction.fromCore({
      id: Cardano.TransactionId('00'.repeat(32)),
      body: { inputs, outputs, fee: 180_000n },
      witness: { signatures: new Map() },
    } as unknown as Cardano.Tx).toCbor();
  }

  function memoryStore(): SessionStore {
    const data = new Map<string, unknown>();
    return {
      get: async (k) => (k === null ? Object.fromEntries(data) : Object.fromEntries([k].flat().filter((x) => data.has(x)).map((x) => [x, data.get(x)]))),
      set: async (items) => { for (const [key, value] of Object.entries(items)) data.set(key, value); },
      remove: async (k) => { for (const x of [k].flat()) data.delete(x); },
    };
  }

  const signatureMap = (witnesses: string) => {
    const core = Serialization.TransactionWitnessSet.fromCbor(witnesses as never).toCore();
    return new Map([...(core.signatures ?? new Map())].map(([k, v]) => [String(k), String(v)]));
  };

  it("tx2's witness set contains the payment vkey for its cached own input", async () => {
    const store = memoryStore();
    // The scope SIGN_TX builds: from the wallet's own CIP-113 context, payment keys derived from its xpub.
    const scope = ownSignedOutputsScope(bg.cip113SignContext())!;
    expect(scope.ownPaymentKeyHashes.has(keys.payment[0].cred)).toBe(true);

    // tx1: signed by this wallet (as SIGN_TX does), not on chain; #1 is the change.
    const tx1Cbor = cbor(
      [{ txId: Cardano.TransactionId('5'.repeat(64)), index: 0 }],
      [{ address: FOREIGN as Cardano.PaymentAddress, value: { coins: 2_000_000n } }, { address: ownAddress as Cardano.PaymentAddress, value: { coins: 2_800_000n } }],
    );
    const tx1 = Serialization.Transaction.fromCbor(Serialization.TxCBOR(tx1Cbor)).toCore();
    expect(await recordOwnSignedTx(scope, tx1Cbor, String(tx1.id), { store })).toBe(true);

    const tx2Cbor = cbor([{ txId: tx1.id, index: 1 }], [{ address: FOREIGN as Cardano.PaymentAddress, value: { coins: 2_600_000n } }]);
    const tx2 = Serialization.Transaction.fromCbor(Serialization.TxCBOR(tx2Cbor)).toCore();
    const synced: Cardano.Utxo[] = []; // the wallet's synced view does not have tx1's change yet

    // Without the cache the signer finds nothing of its own to witness.
    expect([...signatureMap((await bg.signTx(tx2, PW, 0, synced, keys)).witnesses).keys()]).toEqual([]);

    const cached = await lookupOwnSignedOutputs(scope, tx2.body.inputs, { store });
    const { witnesses: w } = await bg.signTx(tx2, PW, 0, withOwnSignedOutputs(synced, tx2, cached, scope.ownPaymentKeyHashes, keys), keys);
    const sigs = signatureMap(w);
    expect([...sigs.keys()]).toEqual([paymentPubHex]);
    expect(await ed25519.verifyAsync(Buffer.from(sigs.get(paymentPubHex)!, 'hex'), Buffer.from(String(tx2.id), 'hex'), Buffer.from(paymentPubHex, 'hex'))).toBe(true);
  });

  it('a cached output of someone else is never witnessed', async () => {
    const store = memoryStore();
    // The scope SIGN_TX builds: from the wallet's own CIP-113 context, payment keys derived from its xpub.
    const scope = ownSignedOutputsScope(bg.cip113SignContext())!;
    expect(scope.ownPaymentKeyHashes.has(keys.payment[0].cred)).toBe(true);
    const tx1Cbor = cbor([{ txId: Cardano.TransactionId('6'.repeat(64)), index: 0 }], [{ address: FOREIGN as Cardano.PaymentAddress, value: { coins: 2_000_000n } }]);
    const tx1 = Serialization.Transaction.fromCbor(Serialization.TxCBOR(tx1Cbor)).toCore();
    await recordOwnSignedTx(scope, tx1Cbor, String(tx1.id), { store });
    const tx2 = Serialization.Transaction.fromCbor(Serialization.TxCBOR(cbor([{ txId: tx1.id, index: 0 }], [{ address: ownAddress as Cardano.PaymentAddress, value: { coins: 1_800_000n } }]))).toCore();
    const cached = await lookupOwnSignedOutputs(scope, tx2.body.inputs, { store });
    expect(cached.size).toBe(1);
    // The analyzer would sign external/0 for any listed input it cannot place; the merge never lists it.
    const { witnesses: w } = await bg.signTx(tx2, PW, 0, withOwnSignedOutputs([], tx2, cached, scope.ownPaymentKeyHashes, keys), keys);
    expect([...signatureMap(w).keys()]).toEqual([]);
  });
});
