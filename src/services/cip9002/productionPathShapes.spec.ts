// src/services/cip9002/productionPathShapes.spec.ts
//
// WP-119 (dApp plan cip-113-private-rwa-tokens docs/plans/2026-11-23-production-path.md): the note transactions of the
// production path, which Gero must keep signing and opening:
//  1. every transaction that creates notes also withdraws 0 from the proof checker `transfer_proof_logic` (a script
//     credential, the same for every token; redeemer: the list of ProofEntry{publics, pi_a, pi_b, pi_c}), and it may
//     create up to 8 notes, so the sign gate must count neither withdrawals nor outputs;
//  2. new notes come in groups of four, each group's LAST note a balancing note (40-byte Ct0 ‖ Ct1), so one
//     transaction can carry several 40-byte notes, each opening to its own owner.
import { describe, it, expect, beforeAll } from 'vitest';
import { Cardano, Serialization } from '@cardano-sdk/core';
import { HexBlob } from '@cardano-sdk/util';
import { ready, Hash28ByteBase16, type Ed25519KeyHashHex } from '@cardano-sdk/crypto';
import { bytesToHex } from '@noble/hashes/utils.js';
import { Network } from '@/models/types';
import { CIP113_BASE_PREPROD } from '@/utils/cip113Deployments';
import { cip113RelaxationRefusal, decideCip113SignEntry, type Cip113SignContext, type ProducingTxBytes } from '@/services/cip9002/cip113SignGate';
import { classifyNote, extractInlineDatum, openNote } from '@/services/cip9002/cip113NoteOpening';
import { verifyCip113Transfer } from '@/services/cip9002/cip113VerifiedSummary';
import { ephemeralForTest, publicKeyYOf, sealV3ForTest, viewingKeyForTest } from '@/services/cip9002/testing/cip113NoteFixtures';
import { bytes, chainOf, constr, withdrawalsWithRedeemers } from '@/services/cip9002/testing/poolFixtures';

beforeAll(async () => {
  await ready();
});

const PLB = CIP113_BASE_PREPROD[0];
const OWN_STAKE = 'a1'.repeat(28);
const OWN_PAY = 'a2'.repeat(28);
const BOB_STAKE = 'b1'.repeat(28);
const CAROL_STAKE = 'b2'.repeat(28);
const CHECKER = '7c'.repeat(28); // transfer_proof_logic: one hash for every token
const GLOBAL = 'b4'.repeat(28);
const TRANSFER_LOGIC = '3b'.repeat(28);
const P = 'e0'.repeat(28);
const SK_ME = viewingKeyForTest(1);
const SK_BOB = viewingKeyForTest(3);
const SK_CAROL = viewingKeyForTest(5);

const ctx = (over: Partial<Cip113SignContext> = {}): Cip113SignContext => ({
  walletId: 1, network: Network.PREPROD, walletType: 'Normal', encryptionMethod: 'password',
  plbHashes: new Set([PLB]), ownStakeKeyHash: OWN_STAKE, ownPaymentKeyHashes: new Set([OWN_PAY]), ...over,
});

const cred = (hash: string, type: Cardano.CredentialType) => ({ hash: Hash28ByteBase16(hash), type });
const plb = (stake: string) =>
  Cardano.BaseAddress.fromCredentials(Cardano.NetworkId.Testnet, cred(PLB, Cardano.CredentialType.ScriptHash), cred(stake, Cardano.CredentialType.KeyHash)).toAddress().toBech32();
const wallet = Cardano.EnterpriseAddress.fromCredentials(Cardano.NetworkId.Testnet, cred(OWN_PAY, Cardano.CredentialType.KeyHash)).toAddress().toBech32();
const unit = (n: number) => `${P}${n.toString(16).padStart(8, '0')}`;

/** A v3 note of v to `sk`: 8 bytes, or 40 bytes (a balancing note carrying Ct1) when `balancing`. */
function sealed(v: bigint, sk: Uint8Array, seed: number, balancing: boolean) {
  const n = sealV3ForTest(v, publicKeyYOf(sk), ephemeralForTest(seed), balancing ? BigInt(seed) * 7919n : null);
  return { ...n, data: Serialization.PlutusData.fromCbor(HexBlob(bytesToHex(n.datum))).toCore() };
}
const noteOut = (stake: string, n: number, datum: Cardano.PlutusData): Cardano.TxOut => ({
  address: plb(stake) as Cardano.PaymentAddress,
  value: { coins: 1_500_000n, assets: new Map([[Cardano.AssetId(unit(n)), 1n]]) },
  datum,
} as Cardano.TxOut);

let seq = 0;
function finalize(body: Partial<Cardano.TxBody>, redeemers: unknown[] = []): Cardano.Tx {
  seq += 1;
  const core = {
    id: Cardano.TransactionId('00'.repeat(32)),
    body: { inputs: [{ txId: Cardano.TransactionId((0x9000 + seq).toString(16).padStart(64, '0')), index: 0 }], outputs: [], fee: 200_000n, ...body },
    witness: { signatures: new Map(), redeemers },
  } as unknown as Cardano.Tx;
  return Serialization.Transaction.fromCore(core).toCore();
}
const cborOf = (tx: Cardano.Tx) => Serialization.Transaction.fromCore(tx).toCbor();

/** The checker's redeemer: a list of ProofEntry{publics (20 ints), pi_a, pi_b, pi_c}, one per group. */
const proofEntry = (seed: bigint) => constr(0n, [
  { items: Array.from({ length: 20 }, (_, i) => seed * 100n + BigInt(i)) } as unknown as Cardano.PlutusData,
  bytes('aa'.repeat(48)), bytes('bb'.repeat(96)), bytes('cc'.repeat(48)),
]);

/**
 * A production-path send: my 100-unit note in, `count` new notes out in groups of four (each group's last note a
 * balancing note), the checker's withdrawal with one ProofEntry per group, and the CIP-113 logic withdrawals. The
 * balancing notes alternate between `balancingOwners`; the other notes go to Bob.
 */
function send(count: number, balancingOwners: Array<{ stake: string; sk: Uint8Array; v: bigint }>) {
  const source = finalize({ outputs: [noteOut(OWN_STAKE, 1, sealed(100n, SK_ME, 11, false).data), { address: wallet as Cardano.PaymentAddress, value: { coins: 9_000_000n } }] });
  const outputs: Cardano.TxOut[] = [];
  const notes: Array<{ index: number; v: bigint; sk: Uint8Array; balancing: boolean }> = [];
  let balancingSeen = 0;
  for (let i = 0; i < count; i++) {
    const groupLast = i % 4 === 3 || i === count - 1;
    const owner = groupLast ? balancingOwners[balancingSeen++ % balancingOwners.length] : { stake: BOB_STAKE, sk: SK_BOB, v: BigInt(5 + i) };
    const n = sealed(owner.v, owner.sk, 20 + i, groupLast);
    outputs.push(noteOut(owner.stake, 10 + i, n.data));
    notes.push({ index: i, v: owner.v, sk: owner.sk, balancing: groupLast });
  }
  outputs.push({ address: wallet as Cardano.PaymentAddress, value: { coins: 8_000_000n } });
  const groups = Math.ceil(count / 4);
  const { withdrawals, redeemers } = withdrawalsWithRedeemers([
    { script: CHECKER, data: { items: Array.from({ length: groups }, (_, g) => proofEntry(BigInt(g + 1))) } as unknown as Cardano.PlutusData },
    { script: GLOBAL, data: constr(0n, []) },
    { script: TRANSFER_LOGIC, data: constr(0n, [{ items: [] } as unknown as Cardano.PlutusData, { items: [] } as unknown as Cardano.PlutusData]) },
  ]);
  const tx = finalize({
    inputs: [{ txId: source.id, index: 0 }, { txId: source.id, index: 1 }],
    outputs,
    withdrawals,
    requiredExtraSignatures: [OWN_STAKE as unknown as Ed25519KeyHashHex],
  }, redeemers);
  return { tx, source, notes };
}

describe('1. the sign gate takes the checker\'s withdrawal and 5 to 8 new notes (WP-119)', () => {
  it('passes the gate with the checker withdrawal and eight (or five) note outputs', async () => {
    for (const count of [5, 8]) {
      const { tx, source } = send(count, [{ stake: CAROL_STAKE, sk: SK_CAROL, v: 40n }]);
      expect(tx.body.withdrawals).toHaveLength(3);
      expect(tx.body.outputs.length).toBe(count + 1);
      expect(cip113RelaxationRefusal(tx, ctx())).toBeNull();
      const chain = chainOf([{ cbor: cborOf(source), id: String(source.id) }]);
      const d = await decideCip113SignEntry(cborOf(tx), ctx(), { indexedHits: () => [], fetchTransactionsCbor: chain });
      expect(d.kind).toBe('relaxed');
    }
  });

  it('still refuses a key-credential withdrawal beside the checker (the rule is unchanged)', () => {
    const { tx } = send(8, [{ stake: CAROL_STAKE, sk: SK_CAROL, v: 40n }]);
    const keyReward = Cardano.RewardAddress.fromCredentials(Cardano.NetworkId.Testnet, cred(OWN_STAKE, Cardano.CredentialType.KeyHash))
      .toAddress().toBech32() as Cardano.RewardAccount;
    const withKey = { ...tx, body: { ...tx.body, withdrawals: [...(tx.body.withdrawals ?? []), { stakeAddress: keyReward, quantity: 0n }] } };
    expect(cip113RelaxationRefusal(withKey, ctx())).toBe('withdrawal');
  });
});

describe('2. several 40-byte balancing notes in one transaction open, each to its own owner (WP-119)', () => {
  it('opens the balancing note of each group (outputs 3 and 7) with its own owner\'s key, and with no other', () => {
    const { tx, notes } = send(8, [{ stake: CAROL_STAKE, sk: SK_CAROL, v: 40n }, { stake: OWN_STAKE, sk: SK_ME, v: 25n }]);
    const hex = cborOf(tx);
    const balancing = notes.filter((n) => n.balancing);
    expect(balancing.map((n) => n.index)).toEqual([3, 7]);
    for (const n of balancing) {
      const datum = extractInlineDatum({ kind: 'tx', hex }, n.index);
      const note = classifyNote(datum!);
      expect(note?.format).toBe('v3');
      expect(note?.ciphertext.length).toBe(40);
      expect(openNote(note!, n.sk)).toMatchObject({ kind: 'opened', v: n.v });
      const other = n.sk === SK_ME ? SK_CAROL : SK_ME;
      expect(openNote(note!, other).kind).toBe('unreadable');
    }
  });

  it('verifies a send whose change is two balancing notes, one in each group, both mine', () => {
    const { tx, source } = send(8, [{ stake: OWN_STAKE, sk: SK_ME, v: 30n }, { stake: OWN_STAKE, sk: SK_ME, v: 20n }]);
    const producing = new Map<string, ProducingTxBytes>([[String(source.id), { kind: 'tx', hex: cborOf(source) }]]);
    const r = verifyCip113Transfer({ requestTxCbor: cborOf(tx), producing }, [{ generation: 0, key: new Uint8Array(SK_ME) }], ctx());
    // 100 in, 30 + 20 back: my holdings of P drop by 50.
    expect(r).toEqual({ ok: true, summary: { lines: [{ policyId: P, plbHash: PLB, delta: '-50' }] } });
  });
});
