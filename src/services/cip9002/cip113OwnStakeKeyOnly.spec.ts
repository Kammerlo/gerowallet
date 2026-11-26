// src/services/cip9002/cip113OwnStakeKeyOnly.spec.ts
//
// Only the account's stake key makes a CIP-113 note the wallet's own (the notes CIP §7.2 rule 12 and §7.3). An output at a
// recognised programmable_logic_base whose stake slot holds one of the wallet's PAYMENT keys is not own anywhere "own"
// is decided: the viewing scope (viewingPurpose), the signing summary (ownerIsOwn), the hold-path verifier (ownPlb),
// the shielded pool's entry note (poolEnter) and Reveal (WalletBg's note count and figures). Each case keeps a
// stake-key control, so it fails only on the payment-key half. The display partition stays broad (not changed here).
import 'fake-indexeddb/auto';
import { describe, it, expect, beforeAll, vi } from 'vitest';
import { Cardano, Serialization } from '@cardano-sdk/core';
import { HexBlob } from '@cardano-sdk/util';
import { ready, Hash28ByteBase16, type Ed25519KeyHashHex } from '@cardano-sdk/crypto';
import { bech32 } from 'bech32';
import { bytesToHex } from '@noble/hashes/utils.js';

vi.mock('@/chrome/storeMessagingBg', () => ({ default: { broadcastUpdate: vi.fn() } }));
vi.mock('@/services/storeMessaging.service', () => ({ default: { subscribe: vi.fn() } }));
vi.mock('@/stores/priceStore', () => ({ default: { initialize: vi.fn(), disconnect: vi.fn() } }));

import { WalletBg } from '@/chrome/walletBg';
import { getAddress, getPaymentKeyExternal, getStakeKey } from '@/chrome/serialization';
import WalletStore from '@/stores/walletStore';
import { resolvePrivateKey } from '@/shared/utils/resolver';
import { encryptWithPassword } from '@/shared/utils/crypto';
import { Blockchain, Network } from '@/models/types';
import networks from '@/utils/networks';
import { CIP113_BASE_PREPROD, CIP113_BASE_PREVIEW } from '@/utils/cip113Deployments';
import { buildCip113SignSummary, ownNoteUtxos, paymentKeyOwnedPlb, type Cip113SignContext, type ProducingTxBytes } from '@/services/cip9002/cip113SignGate';
import { verifyCip113Transfer, type Cip113VerifiedSummary } from '@/services/cip9002/cip113VerifiedSummary';
import { poolEntryRefusal } from '@/services/cip9002/poolEnter';
import { leafOf, poolKeysFromSecrets } from '@/services/cip9002/poolKeys';
import { viewingPurpose, type NoteOwnership } from '@/services/cip9002/viewingPurpose';
import { extractInlineDatum } from '@/services/cip9002/cip113NoteOpening';
import { ownSignedOutputsScope, recordOwnSignedTx } from '@/services/cip9002/ownSignedOutputs';
import { beToBigint, publicKeyY } from '@/services/cip9002/confidentialNoteCipher';
import { encryptionNetworkIdFor, viewingScalarFromKeyMaterial } from '@/services/cip9001/encryptionKeys';
import { ephemeralForTest, hexOf, publicKeyYOf, sealV2ForTest, sealV3ForTest, viewingKeyForTest } from '@/services/cip9002/testing/cip113NoteFixtures';
import { constr, CORE, ENTER_MODE, enterRedeemer, sealLeaf, withdrawalsWithRedeemers } from '@/services/cip9002/testing/poolFixtures';
import vectorsFile from '@/services/cip9001/confidentialViewing.vectors.json';

const sessionData = new Map<string, unknown>();
// eslint-disable-next-line @typescript-eslint/no-explicit-any -- minimal stand-in for the chrome namespace
(globalThis as any).chrome = {
  alarms: {
    getAll: (cb: (alarms: unknown[]) => void) => cb([]),
    clear: vi.fn(),
    create: vi.fn(),
    onAlarm: { addListener: vi.fn(), removeListener: vi.fn(), hasListener: () => false },
  },
  storage: {
    local: { set: vi.fn(), get: vi.fn() },
    // The own-signed outputs cache (ownSignedOutputs.ts) reads and writes chrome.storage.session.
    session: {
      get: vi.fn(async (keys: string | string[] | null) => (keys === null
        ? Object.fromEntries(sessionData)
        : Object.fromEntries([keys].flat().filter((k) => sessionData.has(k)).map((k) => [k, sessionData.get(k)])))),
      set: vi.fn(async (items: Record<string, unknown>) => { for (const [k, v] of Object.entries(items)) sessionData.set(k, v); }),
      remove: vi.fn(async (keys: string | string[]) => { for (const k of [keys].flat()) sessionData.delete(k); }),
    },
  },
  runtime: {},
};

const PLB = CIP113_BASE_PREVIEW[0];
const OWN_STAKE = 'a1'.repeat(28);
const OWN_PAYMENT = 'a2'.repeat(28);
const FOREIGN_STAKE = 'ab'.repeat(28);
const P = 'c0'.repeat(28);
const unit = (n: number) => `${P}${n.toString(16).padStart(64, '0')}`;
const SK0 = viewingKeyForTest(1);
const STRANGER = viewingKeyForTest(3);

const ctx = (over: Partial<Cip113SignContext> = {}): Cip113SignContext => ({
  walletId: 7, network: Network.PREVIEW, walletType: 'Normal', encryptionMethod: 'password',
  plbHashes: new Set([PLB]), ownStakeKeyHash: OWN_STAKE, ownPaymentKeyHashes: new Set([OWN_PAYMENT]), ...over,
});

const cred = (hash: string, type = Cardano.CredentialType.KeyHash) => ({ hash: Hash28ByteBase16(hash), type });
const plb = (stake: string, base = PLB, stakeType = Cardano.CredentialType.KeyHash) =>
  Cardano.BaseAddress.fromCredentials(Cardano.NetworkId.Testnet, cred(base, Cardano.CredentialType.ScriptHash), cred(stake, stakeType))
    .toAddress().toBech32();
const walletAddress = Cardano.BaseAddress.fromCredentials(Cardano.NetworkId.Testnet, cred(OWN_PAYMENT), cred(OWN_STAKE)).toAddress().toBech32();

const datumOf = (hex: string) => Serialization.PlutusData.fromCbor(HexBlob(hex)).toCore();
function out(address: string, assets: Array<[string, bigint]> = [], datumHex?: string): Cardano.TxOut {
  return {
    address: address as Cardano.PaymentAddress,
    value: { coins: 1_500_000n, ...(assets.length ? { assets: new Map(assets.map(([u, q]) => [Cardano.AssetId(u), q])) } : {}) },
    ...(datumHex ? { datum: datumOf(datumHex) } : {}),
  } as Cardano.TxOut;
}

let seq = 0;
function finalize(body: Partial<Cardano.TxBody>, redeemers: unknown[] = []): Cardano.Tx {
  seq += 1;
  const core = {
    id: Cardano.TransactionId('00'.repeat(32)),
    body: { inputs: [{ txId: Cardano.TransactionId((0x3600 + seq).toString(16).padStart(64, '0')), index: 0 }], outputs: [], fee: 170_000n, ...body },
    witness: { signatures: new Map(), redeemers },
  } as unknown as Cardano.Tx;
  return Serialization.Transaction.fromCore(core).toCore();
}
const cborOf = (tx: Cardano.Tx) => Serialization.Transaction.fromCore(tx).toCbor();
function chain(...txs: Cardano.Tx[]) {
  const byId = new Map(txs.map((t) => [String(t.id), cborOf(t)]));
  return vi.fn(async (hashes: string[]) => hashes.filter((h) => byId.has(h)).map((h) => ({ tx_hash: h, cbor: byId.get(h) })));
}

/** A v2 note datum (hex) sealed to `sk`'s key, opening to (v, r). */
const seal = (v: bigint, r: bigint, sk: Uint8Array) =>
  bytesToHex(sealV2ForTest(v, r, publicKeyYOf(sk), ephemeralForTest(Number(v % 251n) + 5)).datum);

beforeAll(async () => {
  await ready();
});

describe('own = the account\'s stake key only (C8)', () => {
  it('viewingPurpose: a note under an own payment key is not own, so its ref is refused before any prompt', async () => {
    const ownership: NoteOwnership = { plbHashes: new Set([PLB]), ownStakeKeyHash: OWN_STAKE, ownPaymentKeyHashes: new Set([OWN_PAYMENT]) };
    const pkY = publicKeyYOf(SK0);
    const underStake = sealV3ForTest(5n, pkY, ephemeralForTest(61), null);
    const underPayment = sealV3ForTest(6n, pkY, ephemeralForTest(62), null);
    const tx = finalize({ outputs: [out(plb(OWN_STAKE), [[unit(1), 1n]], hexOf(underStake.datum)), out(plb(OWN_PAYMENT), [[unit(2), 1n]], hexOf(underPayment.datum))] });
    const purpose = viewingPurpose({
      fetchTransactionsCbor: chain(tx),
      ownSignedOutputs: async () => ({ outputs: new Map(), bodies: new Map() }),
      noteOwnership: () => ownership,
    });
    // Control: the same kind of note under the stake key is own and passes the scope.
    expect(await purpose.scope!([{ point: underStake.epkY, ref: `${tx.id}#0` }])).toBeNull();
    // A format-0 note under a payment key is neither own nor an issuer candidate.
    expect(await purpose.scope!([{ point: underPayment.epkY, ref: `${tx.id}#1` }])).toBe('not-own-ref:[0]');
  });

  it('ownerIsOwn: a PLB holding under an own payment key is not own in the signing summary, and an own note sent there is flagged leaving', () => {
    const producing = finalize({ outputs: [out(plb(OWN_STAKE), [[unit(1), 1n]]), out(plb(OWN_PAYMENT), [[unit(4), 1n]])] });
    const stakeIn = { txId: producing.id, index: 0 };
    const paymentIn = { txId: producing.id, index: 1 };
    const resolved = new Map([[`${stakeIn.txId}#0`, producing.body.outputs[0]], [`${paymentIn.txId}#1`, producing.body.outputs[1]]]);
    const tx = finalize({ inputs: [stakeIn, paymentIn], outputs: [out(plb(OWN_PAYMENT), [[unit(1), 1n]]), out(plb(OWN_STAKE), [[unit(4), 1n]])] });
    const summary = buildCip113SignSummary(tx, resolved, ctx());
    expect(summary.programmableInputs.map((i) => [i.owner?.hash, i.ownerIsOwn])).toEqual([[OWN_STAKE, true], [OWN_PAYMENT, false]]);
    expect(summary.programmableOutputs.map((g) => [g.owner?.hash, g.ownerIsOwn])).toEqual([[OWN_PAYMENT, false], [OWN_STAKE, true]]);
    expect(summary.outgoing).toEqual([{ unit: unit(1), quantity: '1', destination: 'foreign-owner', address: plb(OWN_PAYMENT) }]);
  });

  it('ownPlb: change at a PLB under an own payment key is not own change in the hold-path verifier', () => {
    const verify = (changeOwner: string) => {
      const producing = new Map<string, ProducingTxBytes>();
      const source = finalize({ outputs: [out(plb(OWN_STAKE), [[unit(1), 1n]], seal(100n, 11n, SK0)), out(walletAddress)] });
      producing.set(String(source.id), { kind: 'tx', hex: cborOf(source) });
      const request = finalize({
        inputs: [{ txId: source.id, index: 0 }, { txId: source.id, index: 1 }],
        outputs: [
          out(plb(FOREIGN_STAKE), [[unit(2), 1n]], seal(60n, 22n, STRANGER)),
          out(plb(changeOwner), [[unit(3), 1n]], seal(40n, 33n, SK0)),
          out(walletAddress),
        ],
        requiredExtraSignatures: [OWN_STAKE as unknown as Ed25519KeyHashHex],
      });
      const r = verifyCip113Transfer({ requestTxCbor: cborOf(request), producing }, [{ generation: 0, key: new Uint8Array(SK0) }], ctx());
      return r.ok ? (r.summary as Cip113VerifiedSummary).lines : r;
    };
    // Control: change under the stake key comes back to the user, so holdings drop by 60.
    expect(verify(OWN_STAKE)).toEqual([{ policyId: P, plbHash: PLB, delta: '-60' }]);
    // Under a payment key the 40 leave the user's own holdings: the drop is the whole 100.
    expect(verify(OWN_PAYMENT)).toEqual([{ policyId: P, plbHash: PLB, delta: '-100' }]);
  });

  it('poolEnter: an entry note under an own payment key is not this wallet\'s, so the Enter is refused', () => {
    const POOL_PLB = CIP113_BASE_PREPROD[0];
    const me = poolKeysFromSecrets(0x1234n, 0x5678n);
    const preprod = ctx({ network: Network.PREPROD, plbHashes: new Set([POOL_PLB]) });
    const keys = [{ key: new Uint8Array(SK0), pool: { owner: me.owner, ivk: me.ivk } }];
    const enterFrom = (entryOwner: string) => {
      const source = finalize({
        outputs: [
          out(plb(entryOwner, POOL_PLB), [[unit(1), 1n]], hexOf(sealV3ForTest(60n, publicKeyYOf(SK0), ephemeralForTest(11), 33n).datum)),
          out(plb(CORE, POOL_PLB, Cardano.CredentialType.ScriptHash), [[unit(2), 1n]], hexOf(sealV3ForTest(100n, publicKeyYOf(STRANGER), ephemeralForTest(12), 33n).datum)),
        ],
      });
      const sourceHex = cborOf(source);
      const rho = 0x4242n;
      const sealed = sealLeaf(60n, rho, 0x3131n, { x: me.pkEncX, y: me.pkEncY });
      const { withdrawals, redeemers } = withdrawalsWithRedeemers([
        { script: CORE, data: constr(2n, []) },
        { script: ENTER_MODE, data: enterRedeemer(CORE, { leaf: leafOf(60n, me.owner, rho), ...sealed }) },
      ]);
      const request = finalize({
        inputs: [{ txId: source.id, index: 0 }, { txId: source.id, index: 1 }],
        outputs: [out(plb(CORE, POOL_PLB, Cardano.CredentialType.ScriptHash), [[unit(2), 1n]], hexOf(sealV3ForTest(160n, publicKeyYOf(STRANGER), ephemeralForTest(14), 33n).datum))],
        withdrawals,
        requiredExtraSignatures: [OWN_STAKE as unknown as Ed25519KeyHashHex],
      }, redeemers);
      const decoded = Serialization.Transaction.fromCbor(cborOf(request)).toCore();
      const inputs = [0, 1].map((i) => ({ output: source.body.outputs[i], datum: extractInlineDatum({ kind: 'tx', hex: sourceHex }, i) }));
      return poolEntryRefusal(decoded, inputs, preprod, keys);
    };
    // Control: my note under my stake key enters my own pool note of the same value.
    expect(enterFrom(OWN_STAKE)).toBeNull();
    expect(enterFrom(OWN_PAYMENT)).toBe('pool-entry-unverified');
  });

  it('a SCRIPT stake credential equal to an own payment-key hash is neither payment-key-owned nor own', () => {
    const scriptOwned = plb(OWN_PAYMENT, PLB, Cardano.CredentialType.ScriptHash);
    expect(paymentKeyOwnedPlb(scriptOwned, ctx())).toBe(false);
    // Control: the same hash as a KEY credential is payment-key-owned.
    expect(paymentKeyOwnedPlb(plb(OWN_PAYMENT), ctx())).toBe(true);
    const source = finalize({ outputs: [out(scriptOwned, [[unit(1), 1n]], seal(100n, 11n, SK0)), out(walletAddress)] });
    const utxo = [{ txId: source.id, index: 0, address: scriptOwned }, source.body.outputs[0]] as unknown as Cardano.Utxo;
    expect(ownNoteUtxos([utxo], ctx())).toEqual([]);
    const summary = buildCip113SignSummary(
      finalize({ inputs: [{ txId: source.id, index: 0 }], outputs: [out(plb(FOREIGN_STAKE), [[unit(1), 1n]])] }),
      new Map([[`${source.id}#0`, source.body.outputs[0]]]),
      ctx(),
    );
    expect(summary.programmableInputs.map((i) => [i.owner?.type, i.ownerIsOwn])).toEqual([['script', false]]);
    const producing = new Map<string, ProducingTxBytes>([[String(source.id), { kind: 'tx', hex: cborOf(source) }]]);
    const request = finalize({
      inputs: [{ txId: source.id, index: 0 }, { txId: source.id, index: 1 }],
      outputs: [out(plb(FOREIGN_STAKE), [[unit(2), 1n]], seal(100n, 22n, STRANGER)), out(walletAddress)],
      requiredExtraSignatures: [OWN_STAKE as unknown as Ed25519KeyHashHex],
    });
    // Not own and not blocked: nothing of the user's is counted.
    const r = verifyCip113Transfer({ requestTxCbor: cborOf(request), producing }, [{ generation: 0, key: new Uint8Array(SK0) }], ctx());
    expect(r.ok && (r.summary as Cip113VerifiedSummary).lines).toEqual([]);
  });

  it('Reveal: a note under an own payment key is neither counted nor opened by WalletBg', async () => {
    const vectors = (vectorsFile as { vectors: Array<{ mnemonic: string; account: number; generation: number; keyMaterialHex: string }> }).vectors;
    const account0 = vectors.find((v) => v.account === 0 && v.generation === 0)!;
    const networkId = encryptionNetworkIdFor(networks.resolveNetworkMagic(Blockchain.CARDANO, Network.PREVIEW));
    const pkY = publicKeyY(beToBigint(viewingScalarFromKeyMaterial(Buffer.from(account0.keyMaterialHex, 'hex'), networkId)));
    const H = 0x80000000;
    const PW = 'correct horse battery staple';
    const root = resolvePrivateKey(account0.mnemonic);
    const xpub = bech32.encode('acct_xvk', bech32.toWords(Buffer.from(root.derive([H + 1852, H + 1815, H + 0]).toPublic().bytes())), 1023);
    const stakeAddress = plb(getStakeKey(xpub, 0).hash().hex());
    const paymentAddress = plb(getPaymentKeyExternal(xpub, 0).hash().hex());
    const NOTE = `${'d'.repeat(56)}${Buffer.from('note').toString('hex')}`;
    const utxo = (n: number, address: string, v: bigint): Cardano.Utxo => [
      { txId: Cardano.TransactionId(n.toString(16).padStart(64, '0')), index: 0, address: address as Cardano.PaymentAddress },
      {
        address: address as Cardano.PaymentAddress,
        value: { coins: 2_000_000n, assets: new Map([[Cardano.AssetId(NOTE), 1n]]) },
        datum: { cbor: hexOf(sealV3ForTest(v, pkY, ephemeralForTest(n), null).datum) },
      },
    ] as unknown as Cardano.Utxo;
    const bg = new WalletBg({
      id: 993_601,
      name: 'own-stake-key-only',
      chain: Blockchain.CARDANO,
      network: Network.PREVIEW,
      type: 'Normal',
      publicKey: xpub,
      encryptionMethod: 'password',
      encryptedPrivateKey: encryptWithPassword(PW, root.hex()),
      // eslint-disable-next-line @typescript-eslint/no-explicit-any -- test fixture stands in for the persisted Wallet record
    } as any);
    bg.syncService.syncAssets = vi.fn().mockResolvedValue(undefined);
    const tokens = vi.spyOn(WalletStore, 'setProgrammableTokens');
    await bg.applyUtxos([utxo(1, stakeAddress, 100n), utxo(2, paymentAddress, 250n)], false);
    // The display partition stays broad: both UTxOs are held (and shown as locked) ...
    expect(bg.cip113TransferCandidates()).toHaveLength(2);
    // ... but only the stake-key note counts as a confidential note (soft: the figure below is checked either way), and
    // only it is opened.
    const shown = tokens.mock.calls.at(-1)![0] as Record<string, { confidentialNotes?: number }>;
    expect.soft(shown[NOTE]?.confidentialNotes).toBe(1);
    expect((await bg.revealConfidentialAmounts(PW))[NOTE]).toMatchObject({ total: '100', opened: 1, unreadable: 0 });
  });
  it('the hold-path signer never witnesses a key outside the context: an own-signed output past the synced range does not extend its scan', async () => {
    const H = 0x80000000;
    const PW = 'correct horse battery staple';
    const mnemonic = (vectorsFile as { vectors: Array<{ mnemonic: string }> }).vectors[0].mnemonic;
    const root = resolvePrivateKey(mnemonic);
    const xpub = bech32.encode('acct_xvk', bech32.toWords(Buffer.from(root.derive([H + 1852, H + 1815, H + 0]).toPublic().bytes())), 1023);
    const stakeCred = getStakeKey(xpub, 0).hash().hex();
    const external = (i: number) => getAddress(xpub, Blockchain.CARDANO, Network.PREVIEW, i).toBech32();
    const pub = (i: number) => getPaymentKeyExternal(xpub, i).hex();
    const bg = new WalletBg({
      id: 993_602,
      name: 'own-signed-bound',
      chain: Blockchain.CARDANO,
      network: Network.PREVIEW,
      type: 'Normal',
      publicKey: xpub,
      encryptionMethod: 'password',
      encryptedPrivateKey: encryptWithPassword(PW, root.hex()),
      // eslint-disable-next-line @typescript-eslint/no-explicit-any -- test fixture stands in for the persisted Wallet record
    } as any);
    bg.syncService.syncAssets = vi.fn().mockResolvedValue(undefined);
    const range = 20; // the default credentialRange; the context covers external and internal 0..range+19
    // Synced: the last address the synced range can hold (external #19).
    const syncedIn = { txId: Cardano.TransactionId('37'.repeat(32)), index: 0 };
    await bg.applyUtxos([[{ ...syncedIn, address: external(range - 1) as Cardano.PaymentAddress }, out(external(range - 1))]] as Cardano.Utxo[], false);
    // A transaction this wallet signed, not on chain yet, paid external #39 (the context's last key) and #40 (past it).
    const tx1 = finalize({ outputs: [out(external(range + 19)), out(external(range + 20))] });
    expect(await recordOwnSignedTx(ownSignedOutputsScope(bg.cip113SignContext())!, cborOf(tx1), String(tx1.id))).toBe(true);
    const own = bg.cip113SignContext()!.ownPaymentKeyHashes;
    const key55 = getPaymentKeyExternal(xpub, range + 35).hash().hex();
    expect(own.has(getPaymentKeyExternal(xpub, range + 20).hash().hex()) || own.has(key55)).toBe(false);
    const tx = finalize({
      inputs: [syncedIn, { txId: tx1.id, index: 0 }, { txId: tx1.id, index: 1 }],
      outputs: [out(external(0))],
      requiredExtraSignatures: [stakeCred as unknown as Ed25519KeyHashHex, key55 as unknown as Ed25519KeyHashHex],
    });
    const { witnesses } = await bg.signHoldPath(PW, tx, async () => true);
    const signed = [...(Serialization.TransactionWitnessSet.fromCbor(witnesses as never).toCore().signatures ?? new Map()).keys()].map(String);
    // #19 (synced) and #39 (own-signed, inside the context) are witnessed with the stake key; #40's input is not, and the
    // required signer #55 is a key the signer no longer derives.
    expect(signed.sort()).toEqual([pub(range - 1), pub(range + 19), getStakeKey(xpub, 0).hex()].sort());
  });
});
