// src/chrome/cip113VerifiedSummary.spec.ts
//
// The real hold-path verifier (the notes CIP §7.2 rules 5 to 9): from
// the evidence the controller retains (the request's own CBOR and the hash-checked bytes of every
// producing transaction) and the viewing keys it derives, it opens the user's OWN notes
// only, and reports per (policy, PLB) how much the user's holdings drop or rise. A change
// note the user cannot open blocks; so does an own note being spent that cannot be opened.
//
// Notes are sealed here exactly as the dApp seals them (v2: Jubjub S = e·PK, Poseidon keystream,
// Ct = (v, r) + k, C = v·G + r·H; `testing/cip113NoteFixtures.ts`), against the note opener.
import { describe, it, expect, beforeAll } from 'vitest';
import { Cardano, Serialization } from '@cardano-sdk/core';
import { HexBlob } from '@cardano-sdk/util';
import { Hash28ByteBase16, Hash32ByteBase16 } from '@cardano-sdk/crypto';
import { bytesToHex } from '@noble/hashes/utils.js';
import { commitmentBytes } from './cip113NoteOpening';
import { bigintToBe32, publicKeyY } from './confidentialNoteCipher';
import { ephemeralForTest, noteDatumBytes, publicKeyYOf, sealV2ForTest, viewingKeyForTest } from './testing/cip113NoteFixtures';
import { Cip113SignAuthorizations, type Cip113SignContext, type Cip113SignEvidence, type ProducingTxBytes } from './cip113SignGate';
import { Cip113HoldNotSigned, Cip113RelaxedSign, cip113ReleaseAnswer, type SkView } from './cip113RelaxedSign';
import { APIError, CIP113_SIGN_REFUSAL_MESSAGE } from '@/chrome/config';
import { Network } from '@/models/types';
import { CIP113_BASE_PREPROD } from '@/utils/cip113Deployments';
import {
  CIP113_BLOCK_REASONS,
  cip113BlockedMessageKey,
  cip113SignResponse,
  cip113VerifiedLineMessage,
  createCip113Verifier,
  parseCip113HoldReply,
  verifyCip113Transfer,
  type Cip113VerifiedSummary,
} from './cip113VerifiedSummary';

const PLB = '35622813d81ba2d6e068c7d52f6fdad5aa2a5d84b212ec3e28716c16';
const PLB2 = '44'.repeat(28);
const UNKNOWN_PLB = '55'.repeat(28);
const OWN_STAKE = 'a1'.repeat(28);
const OWN_PAYMENT = 'a2'.repeat(28);
const FOREIGN_STAKE = 'ab'.repeat(28);
const P = 'c0'.repeat(28);
const J = 'c1'.repeat(28);
const K = 'c2'.repeat(28);
const unit = (policy: string, n: number) => `${policy}${n.toString(16).padStart(64, '0')}`;

/** A valid Jubjub viewing scalar (32 bytes big-endian) per seed. */
const key = (seed: number): Uint8Array => viewingKeyForTest(seed);
const SK0 = key(1);
const SK2 = key(2);
const STRANGER = key(3);
const views = (...pairs: Array<[number, Uint8Array]>): SkView[] => pairs.map(([generation, k]) => ({ generation, key: new Uint8Array(k) }));

function ctx(overrides: Partial<Cip113SignContext> = {}): Cip113SignContext {
  return {
    walletId: 7,
    network: Network.PREVIEW,
    walletType: 'Normal',
    encryptionMethod: 'password',
    plbHashes: new Set([PLB, PLB2]),
    ownStakeKeyHash: OWN_STAKE,
    ownPaymentKeyHashes: new Set([OWN_PAYMENT]),
    ...overrides,
  };
}

function plbAddress(stake: string, plb = PLB): string {
  return Cardano.BaseAddress.fromCredentials(
    Cardano.NetworkId.Testnet,
    { hash: Hash28ByteBase16(plb), type: Cardano.CredentialType.ScriptHash },
    { hash: Hash28ByteBase16(stake), type: Cardano.CredentialType.KeyHash },
  ).toAddress().toBech32();
}
const walletAddress = () => Cardano.BaseAddress.fromCredentials(
  Cardano.NetworkId.Testnet,
  { hash: Hash28ByteBase16(OWN_PAYMENT), type: Cardano.CredentialType.KeyHash },
  { hash: Hash28ByteBase16(OWN_STAKE), type: Cardano.CredentialType.KeyHash },
).toAddress().toBech32();

/** A note datum sealed to `sk`'s public key, opening to (v, r); `lieV` commits to another value. */
function seal(v: bigint, r: bigint, sk: Uint8Array, lieV?: bigint): string {
  const e = ephemeralForTest(Number(v % 251n) + 5);
  return bytesToHex(sealV2ForTest(v, r, publicKeyYOf(sk), e, lieV === undefined ? undefined : [lieV, r]).datum);
}

const datumOf = (hex: string) => Serialization.PlutusData.fromCbor(HexBlob(hex)).toCore();
/** An output; with `datum`, an inline datum. */
function out(address: string, assets: Array<[string, bigint]> = [], datum?: string): Cardano.TxOut {
  return {
    address: address as Cardano.PaymentAddress,
    value: { coins: 1_500_000n, ...(assets.length ? { assets: new Map(assets.map(([u, q]) => [Cardano.AssetId(u), q])) } : {}) },
    ...(datum ? { datum: datumOf(datum) } : {}),
  } as Cardano.TxOut;
}

let seq = 0;
function finalize(body: Partial<Cardano.TxBody>, isValid?: boolean): Cardano.Tx {
  seq += 1;
  const core = {
    id: Cardano.TransactionId('00'.repeat(32)),
    body: { inputs: [{ txId: Cardano.TransactionId(seq.toString(16).padStart(64, '0')), index: 0 }], outputs: [], fee: 170_000n, ...body },
    witness: { signatures: new Map() },
    ...(isValid === false ? { isValid: false } : {}),
  } as unknown as Cardano.Tx;
  return Serialization.Transaction.fromCore(core).toCore();
}
const cborOf = (tx: Cardano.Tx) => Serialization.Transaction.fromCore(tx).toCbor();

/** A producing transaction holding `outputs`; returns the input that spends output `index`. */
function produce(outputs: Cardano.TxOut[], producing: Map<string, ProducingTxBytes>, index = 0, form: 'tx' | 'body' = 'tx'): Cardano.TxIn {
  const tx = finalize({ outputs });
  const hex = form === 'tx' ? cborOf(tx) : Serialization.Transaction.fromCore(tx).body().toCbor();
  producing.set(String(tx.id), { kind: form, hex });
  return { txId: tx.id, index };
}

interface Scenario {
  inputs: Cardano.TxIn[];
  outputs: Cardano.TxOut[];
  producing: Map<string, ProducingTxBytes>;
}
function evidenceOf(s: Scenario): { evidence: Cip113SignEvidence; tx: Cardano.Tx } {
  const tx = finalize({ inputs: s.inputs, outputs: s.outputs, requiredExtraSignatures: [OWN_STAKE as never] });
  return { evidence: { requestTxCbor: cborOf(tx), producing: s.producing }, tx };
}

/** The dApp transfer: one own note of P (v=100) in; recipient note and change note (v=40) out. */
function transfer(opts: { inSk?: Uint8Array; changeSk?: Uint8Array; changeLie?: bigint; changeV?: bigint } = {}): Scenario {
  const producing = new Map<string, ProducingTxBytes>();
  const noteIn = produce([out(plbAddress(OWN_STAKE), [[unit(P, 1), 1n]], seal(100n, 11n, opts.inSk ?? SK0))], producing);
  const feeIn = produce([out(walletAddress())], producing);
  return {
    producing,
    inputs: [noteIn, feeIn],
    outputs: [
      out(plbAddress(FOREIGN_STAKE), [[unit(P, 2), 1n]], seal(60n, 22n, STRANGER)),
      out(plbAddress(OWN_STAKE), [[unit(P, 3), 1n]], seal(opts.changeV ?? 40n, 33n, opts.changeSk ?? SK0, opts.changeLie)),
      out(walletAddress()),
    ],
  };
}

const verify = (s: Scenario, keys = views([0, SK0]), c: Cip113SignContext | null = ctx()) =>
  verifyCip113Transfer(evidenceOf(s).evidence, keys, c);
const linesOf = (r: ReturnType<typeof verify>) => (r.ok ? (r.summary as Cip113VerifiedSummary).lines : r);

beforeAll(() => {
  // Sanity: the sealing helper produces a note the note opener accepts (checked by the happy path).
  expect(seal(1n, 1n, SK0).startsWith('d87983')).toBe(true);
});

describe('verifyCip113Transfer', () => {
  it('verifies the dApp transfer from the user\'s own notes only: holdings of P drop by 60', () => {
    expect(linesOf(verify(transfer()))).toEqual([{ policyId: P, plbHash: PLB, delta: '-60' }]);
  });

  it('blocksChangeSealedToStranger: change at the user\'s own address that the user cannot open blocks (the notes CIP §7.2 rule 6)', () => {
    expect(verify(transfer({ changeSk: STRANGER }))).toEqual({ ok: false, blocked: 'change-unreadable' });
    // A change note whose box says one value and whose commitment another: mismatched, blocks too.
    expect(verify(transfer({ changeLie: 41n }))).toEqual({ ok: false, blocked: 'change-unreadable' });
  });

  it('an own note being spent that cannot be opened refuses (the notes CIP §7.2 rule 5)', () => {
    expect(verify(transfer({ inSk: STRANGER }))).toEqual({ ok: false, blocked: 'own-input-unreadable' });
  });

  // Gero keeps its generation plumbing (grants per generation, the verifier tries every supplied key): migrated, not retired.
  it('triesGrantedGenerations: every supplied viewing key is tried, inputs and change alike', () => {
    const s = transfer({ inSk: SK2, changeSk: SK0 });
    expect(linesOf(verify(s, views([0, SK0], [2, SK2])))).toEqual([{ policyId: P, plbHash: PLB, delta: '-60' }]);
    expect(linesOf(verify(transfer({ inSk: SK0, changeSk: SK2 }), views([0, SK0], [2, SK2])))).toEqual([{ policyId: P, plbHash: PLB, delta: '-60' }]);
    // Without the generation-2 key the input cannot be opened, so it refuses.
    expect(verify(s, views([0, SK0]))).toEqual({ ok: false, blocked: 'own-input-unreadable' });
  });

  it('twoUnitNoteNotCounted: a note counts only with exactly one unit; otherwise that policy gets no figure', () => {
    const s = transfer();
    const producing = s.producing;
    const twoUnits = produce([out(plbAddress(OWN_STAKE), [[unit(P, 9), 2n]], seal(500n, 5n, SK0))], producing);
    expect(linesOf(verify({ ...s, inputs: [...s.inputs, twoUnits] }))).toEqual([{ policyId: P, plbHash: PLB, delta: null }]);
    // On the change side too, for a policy no own input held as a note.
    const outputs = [...s.outputs, out(plbAddress(OWN_STAKE), [[unit(J, 8), 2n]], seal(7n, 7n, SK0))];
    expect(linesOf(verify({ ...s, outputs }))).toEqual([
      { policyId: P, plbHash: PLB, delta: '-60' },
      { policyId: J, plbHash: PLB, delta: null },
    ]);
    // A note output carrying two different assets is not counted either.
    const mixed = [...s.outputs, out(plbAddress(OWN_STAKE), [[unit(J, 8), 1n], [unit(K, 1), 1n]], seal(7n, 7n, SK0))];
    expect(linesOf(verify({ ...s, outputs: mixed }))).toEqual([
      { policyId: P, plbHash: PLB, delta: '-60' },
      { policyId: J, plbHash: PLB, delta: null },
      { policyId: K, plbHash: PLB, delta: null },
    ]);
    // For the policy the user spent a note of, an uncountable own output is not "no figure": it blocks (B1 fix 3).
    const twoUnitChange = [...s.outputs, out(plbAddress(OWN_STAKE), [[unit(P, 8), 2n]], seal(7n, 7n, SK0))];
    expect(verify({ ...s, outputs: twoUnitChange })).toEqual({ ok: false, blocked: 'change-unreadable' });
    const mixedChange = [...s.outputs, out(plbAddress(OWN_STAKE), [[unit(P, 8), 1n], [unit(J, 1), 1n]], seal(7n, 7n, SK0))];
    expect(verify({ ...s, outputs: mixedChange })).toEqual({ ok: false, blocked: 'change-unreadable' });
  });

  it('noLowerBound: one unopened own input of a policy means no figure for it, not a partial one', () => {
    const s = transfer();
    const plain = produce([out(plbAddress(OWN_STAKE), [[unit(P, 7), 1n]])], s.producing);
    const otherDatum = produce([out(plbAddress(OWN_STAKE), [[unit(P, 6), 1n]], 'd87980')], s.producing);
    for (const extra of [plain, otherDatum]) {
      expect(linesOf(verify({ ...s, inputs: [...s.inputs, extra] }))).toEqual([{ policyId: P, plbHash: PLB, delta: null }]);
    }
  });

  it('perPlbSplit: deltas are per (policy, recognised PLB); another PLB is outgoing for the first', () => {
    const s = transfer();
    // The change goes to the same owner under the other recognised PLB.
    const outputs = [s.outputs[0], out(plbAddress(OWN_STAKE, PLB2), [[unit(P, 3), 1n]], seal(40n, 33n, SK0)), s.outputs[2]];
    expect(linesOf(verify({ ...s, outputs }))).toEqual([
      { policyId: P, plbHash: PLB, delta: '-100' },
      { policyId: P, plbHash: PLB2, delta: '40' },
    ]);
    // Under an unrecognised script it is not this wallet's holding at all: never opened, never counted.
    const away = [s.outputs[0], out(plbAddress(OWN_STAKE, UNKNOWN_PLB), [[unit(P, 3), 1n]], seal(40n, 33n, STRANGER)), s.outputs[2]];
    expect(linesOf(verify({ ...s, outputs: away }))).toEqual([{ policyId: P, plbHash: PLB, delta: '-100' }]);
  });

  it('junkPolicyDoesNotOffset: policies are never summed together', () => {
    const s = transfer();
    // The "change" is a note of a junk policy J with the full value: P still drops by 100.
    const outputs = [s.outputs[0], out(plbAddress(OWN_STAKE), [[unit(J, 1), 1n]], seal(100n, 1n, SK0)), s.outputs[2]];
    expect(linesOf(verify({ ...s, outputs }))).toEqual([
      { policyId: P, plbHash: PLB, delta: '-100' },
      // A rise in a policy the user spent no note of here is flagged as new to the user (S1).
      { policyId: J, plbHash: PLB, delta: '100', newToYou: true },
    ]);
  });

  it('a note owned by one of the wallet\'s payment keys in the stake slot is not the wallet\'s own: it blocks (payment-key-owner)', () => {
    const producing = new Map<string, ProducingTxBytes>();
    const noteIn = produce([out(plbAddress(OWN_PAYMENT), [[unit(P, 1), 1n]], seal(100n, 11n, SK0))], producing);
    expect(verify({ producing, inputs: [noteIn], outputs: [out(plbAddress(FOREIGN_STAKE), [[unit(P, 2), 1n]], seal(100n, 2n, STRANGER))] }))
      .toEqual({ ok: false, blocked: 'payment-key-owner' });
  });

  it('verifyCip113Transfer blocks a PLB input under one of the wallet\'s payment keys on Preprod (payment-key-owner)', () => {
    const producing = new Map<string, ProducingTxBytes>();
    const preprodPlb = CIP113_BASE_PREPROD[0];
    const noteIn = produce([out(plbAddress(OWN_PAYMENT, preprodPlb), [[unit(P, 1), 1n]], seal(100n, 11n, SK0))], producing);
    const preprod = ctx({ network: Network.PREPROD, plbHashes: new Set([preprodPlb]) });
    const outputs = [out(plbAddress(FOREIGN_STAKE, preprodPlb), [[unit(P, 2), 1n]], seal(100n, 2n, STRANGER))];
    expect(verify({ producing, inputs: [noteIn], outputs }, views([0, SK0]), preprod))
      .toEqual({ ok: false, blocked: 'payment-key-owner' });
  });

  it('blocks a payment-key note spent after an own note (payment-key-owner)', () => {
    const s = transfer();
    const paymentNoteIn = produce([out(plbAddress(OWN_PAYMENT), [[unit(P, 4), 1n]], seal(30n, 44n, SK0))], s.producing);
    expect(verify({ ...s, inputs: [...s.inputs, paymentNoteIn] })).toEqual({ ok: false, blocked: 'payment-key-owner' });
  });

  it('never opens or reports a foreign note, spent or received', () => {
    const producing = new Map<string, ProducingTxBytes>();
    // A foreign note spent alongside (sealed to someone else): not ours, not opened.
    const foreignIn = produce([out(plbAddress(FOREIGN_STAKE), [[unit(P, 1), 1n]], seal(9n, 9n, STRANGER))], producing);
    const s = transfer();
    for (const [k, v] of producing) s.producing.set(k, v);
    const r = verify({ ...s, inputs: [...s.inputs, foreignIn] });
    expect(linesOf(r)).toEqual([{ policyId: P, plbHash: PLB, delta: '-60' }]);
    // The recipient's 60 is nowhere in the summary.
    expect(JSON.stringify(r)).not.toMatch(/"60"|recipient/);
  });

  it('datumsOnlyFromEvidence: own-input datums only from the retained producing bytes, own-output datums only from the request', () => {
    const s = transfer();
    const [noteIn] = s.inputs;
    // No retained bytes for an input: nothing is fetched anywhere else, it is unverifiable.
    const missing = new Map(s.producing);
    missing.delete(String(noteIn.txId));
    expect(verify({ ...s, producing: missing })).toEqual({ ok: false, blocked: 'input-unverifiable' });
    // Bytes that do not hash to the input's transaction id are not evidence for it.
    const swapped = new Map(s.producing);
    const other = [...s.producing.entries()].find(([id]) => id !== String(noteIn.txId))!;
    swapped.set(String(noteIn.txId), other[1]);
    expect(verify({ ...s, producing: swapped })).toEqual({ ok: false, blocked: 'input-unverifiable' });
    // A bare body this wallet signed itself (kind 'body') is evidence too (chained spend).
    const chained = new Map<string, ProducingTxBytes>();
    const bodyIn = produce([out(plbAddress(OWN_STAKE), [[unit(P, 1), 1n]], seal(100n, 11n, SK0))], chained, 0, 'body');
    expect(linesOf(verify({ producing: chained, inputs: [bodyIn], outputs: [out(plbAddress(OWN_STAKE), [[unit(P, 3), 1n]], seal(30n, 3n, SK0))] })))
      .toEqual([{ policyId: P, plbHash: PLB, delta: '-70' }]);
    // A phase-2-invalid producer created only its collateral return: its outputs[0] does not exist.
    const invalid = new Map<string, ProducingTxBytes>();
    const tx = finalize({ outputs: [out(plbAddress(OWN_STAKE), [[unit(P, 1), 1n]], seal(100n, 11n, SK0))] }, false);
    invalid.set(String(tx.id), { kind: 'tx', hex: cborOf(tx) });
    expect(verifyCip113Transfer(evidenceOf({ producing: invalid, inputs: [{ txId: tx.id, index: 0 }], outputs: [] }).evidence, views([0, SK0]), ctx()))
      .toEqual({ ok: false, blocked: 'input-unverifiable' });
  });

  it('fails closed without a context, without keys, or on unreadable request bytes', () => {
    expect(verify(transfer(), views([0, SK0]), null)).toEqual({ ok: false, blocked: 'context-unavailable' });
    expect(verify(transfer(), [])).toEqual({ ok: false, blocked: 'no-viewing-key' });
    expect(verifyCip113Transfer({ requestTxCbor: 'zz', producing: new Map() }, views([0, SK0]), ctx())).toEqual({ ok: false, blocked: 'request-unreadable' });
  });

  it('blocked reasons are a fixed, secret-free vocabulary; the summary carries no r, no key and no recipient figure', () => {
    const cases = [
      verify(transfer({ changeSk: STRANGER })),
      verify(transfer({ inSk: STRANGER })),
      verify(transfer(), views([0, SK0]), null),
      verify(transfer(), []),
      verifyCip113Transfer({ requestTxCbor: '84a0', producing: new Map() }, views([0, SK0]), ctx()),
      verifyCip113Transfer({ requestTxCbor: 'zz', producing: new Map() }, views([0, SK0]), ctx()),
      verifyCip113Transfer(null as unknown as Cip113SignEvidence, views([0, SK0]), ctx()),
    ];
    for (const r of cases) {
      expect(r.ok).toBe(false);
      const reason = (r as { blocked?: string }).blocked;
      expect(CIP113_BLOCK_REASONS).toContain(reason);
      expect(reason).toMatch(/^[a-z-]+$/);
    }
    const ok = verify(transfer());
    const text = JSON.stringify(ok);
    for (const secret of ['"11"', '"22"', '"33"', bytesToHex(SK0), bytesToHex(STRANGER)]) expect(text).not.toContain(secret);
    expect(Object.keys((ok as { summary: object }).summary)).toEqual(['lines']);
  });

  it('createCip113Verifier reads the signing wallet\'s context at verification time', () => {
    let c: Cip113SignContext | null = null;
    const verifier = createCip113Verifier(() => c);
    const { evidence } = evidenceOf(transfer());
    expect(verifier(evidence, views([0, SK0]))).toEqual({ ok: false, blocked: 'context-unavailable' });
    c = ctx();
    expect(verifier(evidence, views([0, SK0]))).toEqual({ ok: true, summary: { lines: [{ policyId: P, plbHash: PLB, delta: '-60' }] } });
    // A context that throws fails closed.
    expect(createCip113Verifier(() => { throw new Error('boom'); })(evidence, views([0, SK0]))).toEqual({ ok: false, blocked: 'context-unavailable' });
  });
});

// ── B1: a request framed or shaped so that change escapes verification ──────

describe('own change cannot be hidden by framing or datum shape', () => {
  const cborHex = (s: Scenario) => evidenceOf(s).evidence;
  const withRequest = (s: Scenario, mutate: (hex: string) => string): Cip113SignEvidence => {
    const e = cborHex(s);
    return { ...e, requestTxCbor: mutate(e.requestTxCbor) };
  };
  const refuse = { ok: false, blocked: 'request-unreadable' };
  const block = { ok: false, blocked: 'change-unreadable' };

  it('a request framed isValid = false (f4) is refused', () => {
    const e = withRequest(transfer(), (hex) => {
      expect(hex.endsWith('f5f6')).toBe(true);
      return `${hex.slice(0, -4)}f4f6`;
    });
    expect(verifyCip113Transfer(e, views([0, SK0]), ctx())).toEqual(refuse);
  });

  it('a 3-element frame [body, witnesses, aux] is refused', () => {
    const e = withRequest(transfer(), (hex) => `83${hex.slice(2, -4)}f6`);
    // cardano-sdk itself accepts this frame (isValid defaults to true).
    expect(Serialization.Transaction.fromCbor(Serialization.TxCBOR(e.requestTxCbor)).toCore().isValid).not.toBe(false);
    expect(verifyCip113Transfer(e, views([0, SK0]), ctx())).toEqual(refuse);
  });

  it('trailing bytes after the transaction are refused', () => {
    for (const tail of ['00', 'f6', 'a0']) {
      const e = withRequest(transfer(), (hex) => hex + tail);
      expect(verifyCip113Transfer(e, views([0, SK0]), ctx()), tail).toEqual(refuse);
    }
  });

  it('an indefinite-length outer array is refused', () => {
    const e = withRequest(transfer(), (hex) => `9f${hex.slice(2)}ff`);
    expect(verifyCip113Transfer(e, views([0, SK0]), ctx())).toEqual(refuse);
  });

  /** Change for P whose datum carries a valid, balancing commitment but fails the note shape. */
  function shapedChange(datumHex: string): Scenario {
    const s = transfer();
    return { ...s, outputs: [s.outputs[0], out(plbAddress(OWN_STAKE), [[unit(P, 3), 1n]], datumHex), s.outputs[2]] };
  }
  const goodC = commitmentBytes(40n, 33n);
  const E32 = bigintToBe32(publicKeyY(ephemeralForTest(9)));
  const CT64 = new Uint8Array(64).fill(1);
  const honestChange = () => shapedChange(seal(40n, 33n, SK0));
  const honestLines = [{ policyId: P, plbHash: PLB, delta: '-60' }];

  it('change whose Epk.y is not 32 bytes blocks', () => {
    expect(linesOf(verify(honestChange()))).toEqual(honestLines); // control: the same change, well formed
    expect(verify(shapedChange(bytesToHex(noteDatumBytes(goodC, E32.subarray(0, 31), CT64))))).toEqual(block);
    expect(verify(shapedChange(bytesToHex(noteDatumBytes(goodC, new Uint8Array([...E32, 0]), CT64))))).toEqual(block);
  });

  it('change whose ciphertext is not exactly 64 bytes blocks', () => {
    expect(linesOf(verify(honestChange()))).toEqual(honestLines); // control
    for (const len of [0, 27, 28, 63, 65, 96]) {
      expect(verify(shapedChange(bytesToHex(noteDatumBytes(goodC, E32, new Uint8Array(len).fill(1))))), String(len)).toEqual(block);
    }
  });

  it('change carrying a datum hash instead of an inline note blocks', () => {
    const s = transfer();
    const hashed = { ...out(plbAddress(OWN_STAKE), [[unit(P, 3), 1n]]), datumHash: Hash32ByteBase16('dd'.repeat(32)) } as Cardano.TxOut;
    expect(verify({ ...s, outputs: [s.outputs[0], hashed, s.outputs[2]] })).toEqual(block);
    // Even for a policy no own note of was spent: a datum Gero cannot read on an own output blocks.
    const junkHashed = { ...out(plbAddress(OWN_STAKE), [[unit(J, 3), 1n]]), datumHash: Hash32ByteBase16('dd'.repeat(32)) } as Cardano.TxOut;
    expect(verify({ ...s, outputs: [...s.outputs, junkHashed] })).toEqual(block);
  });

  it('change for the spent policy without any datum blocks; a non-note datum blocks too', () => {
    const s = transfer();
    expect(linesOf(verify(s))).toEqual(honestLines); // control: the honest change note
    expect(verify({ ...s, outputs: [s.outputs[0], out(plbAddress(OWN_STAKE), [[unit(P, 3), 1n]]), s.outputs[2]] })).toEqual(block);
    expect(verify({ ...s, outputs: [s.outputs[0], out(plbAddress(OWN_STAKE), [[unit(P, 3), 1n]], 'd87980'), s.outputs[2]] })).toEqual(block);
  });

  it('S2: a request that spends the same input twice is refused', () => {
    const s = transfer();
    const e = cborHex({ ...s, inputs: [s.inputs[0], s.inputs[1]] });
    // Build the duplicate by hand: cardano-sdk keeps both entries of an inputs array.
    const tx = Serialization.Transaction.fromCbor(Serialization.TxCBOR(e.requestTxCbor)).toCore();
    const dup = { ...tx, body: { ...tx.body, inputs: [s.inputs[0], s.inputs[0], s.inputs[1]] } } as Cardano.Tx;
    const dupHex = Serialization.Transaction.fromCore(dup).toCbor();
    expect(Serialization.Transaction.fromCbor(Serialization.TxCBOR(dupHex)).toCore().body.inputs).toHaveLength(3);
    expect(verifyCip113Transfer({ ...e, requestTxCbor: dupHex }, views([0, SK0]), ctx())).toEqual(refuse);
  });

  it('the honest, canonically framed transfer still verifies', () => {
    expect(linesOf(verify(transfer()))).toEqual([{ policyId: P, plbHash: PLB, delta: '-60' }]);
  });
});

// ── With the hold controller ───────────────────────────────────────────────

describe('the real verifier behind the hold controller', () => {
  function controllerWith(s: Scenario) {
    const { evidence, tx } = evidenceOf(s);
    const auth = new Cip113SignAuthorizations();
    const txId = String(tx.id);
    const approvalId = auth.grant(txId, 7, 'https://cnote.example', evidence);
    const pendings = new Map([['p1', { method: 'signTx', tabId: 5, walletId: '7', payload: { website: 'https://cnote.example', cip113ApprovalId: approvalId, cip113: { txId } } }]]);
    const replies: Array<[string, unknown]> = [];
    const controller = new Cip113RelaxedSign({
      pending: (id) => pendings.get(id),
      authorizations: auth,
      activeWalletId: () => 7,
      signHoldPath: async (_w, password, _t, authorize) => {
        if (password !== 'pw') throw 'Wrong password';
        if (!(await authorize({ viewingKey: () => new Uint8Array(SK0) }))) throw new Cip113HoldNotSigned();
        return { witnesses: 'a0' };
      },
      grantedGenerations: async () => [],
      verifier: createCip113Verifier(() => ctx()),
      reply: (id, payload) => { replies.push([id, payload]); pendings.delete(id); },
      sideEffects: { nexusMerge: async (_c, _t, w) => w, recordOwnSignedTx: async () => undefined },
      now: () => 1_000,
      setTimer: () => () => undefined,
    });
    const binding = { txId, walletId: 7, origin: 'https://cnote.example', approvalId, pendingId: 'p1' };
    return { controller, replies, approvalId, binding };
  }

  it('a verified transfer is held with its verified summary', async () => {
    const c = controllerWith(transfer());
    const held = await c.controller.holdFor({ password: 'pw', approvalId: c.approvalId, pendingId: 'p1' });
    expect(held).toMatchObject({ verifiedSummary: { lines: [{ policyId: P, plbHash: PLB, delta: '-60' }] } });
    expect(parseCip113HoldReply(held)).toMatchObject({ kind: 'held' });
  });

  it('a blocked request: a data response releases nothing and the dApp hears Refused (Sign must stay disabled)', async () => {
    const c = controllerWith(transfer({ changeSk: STRANGER }));
    const held = await c.controller.holdFor({ password: 'pw', approvalId: c.approvalId, pendingId: 'p1' });
    expect(held).toEqual({ blocked: 'change-unreadable' });
    for (const holdId of [undefined, '', 'p1', c.approvalId, 'f'.repeat(32)]) {
      expect(cip113ReleaseAnswer(await c.controller.release(holdId, c.binding)))
        .toEqual({ error: { code: APIError.Refused.code, info: CIP113_SIGN_REFUSAL_MESSAGE } });
    }
    // And the panel never builds one: no hold id, no data response.
    expect(cip113SignResponse({ phase: 'blocked', holdId: null, acknowledged: true })).toBeNull();
  });

  it('blockThenCloseRejects: closing the panel while a block is shown answers the dApp as a decline', async () => {
    const c = controllerWith(transfer({ changeSk: STRANGER }));
    await c.controller.holdFor({ password: 'pw', approvalId: c.approvalId, pendingId: 'p1' });
    expect(c.controller.wipeOnPortDisconnect(5)).toBe(1);
    expect(c.replies).toEqual([['p1', { error: 'user_rejected' }]]);
  });
});

// ── Panel helpers (pure; used by DAppOverlay and Cip113SignSummary) ────────

describe('panel helpers', () => {
  const HOLD = 'ab'.repeat(16);
  const summary = { lines: [{ policyId: P, plbHash: PLB, delta: '-60' }] };

  it('parseCip113HoldReply accepts only the shapes the background sends', () => {
    expect(parseCip113HoldReply({ holdId: HOLD, verifiedSummary: summary })).toEqual({ kind: 'held', holdId: HOLD, summary });
    const fresh = { lines: [{ policyId: J, plbHash: PLB, delta: '5', newToYou: true }] };
    expect(parseCip113HoldReply({ holdId: HOLD, verifiedSummary: fresh })).toEqual({ kind: 'held', holdId: HOLD, summary: fresh });
    expect(parseCip113HoldReply({ holdId: HOLD, verifiedSummary: { lines: [{ policyId: J, plbHash: PLB, delta: '5', newToYou: 'yes' }] } })).toEqual({ kind: 'ended' });
    expect(parseCip113HoldReply({ blocked: 'change-unreadable' })).toEqual({ kind: 'blocked', reason: 'change-unreadable' });
    // An unknown reason is shown generically, never verbatim.
    expect(parseCip113HoldReply({ blocked: 'v=100 r=33 key=abcd' })).toEqual({ kind: 'blocked', reason: 'generic' });
    expect(parseCip113HoldReply({ error: 'Wrong password' })).toEqual({ kind: 'wrong-password' });
    for (const ended of [{ error: CIP113_SIGN_REFUSAL_MESSAGE }, { success: false, error: 'Unauthorized sender' }, null, undefined, 'x',
      { holdId: 7, verifiedSummary: summary }, { holdId: HOLD, verifiedSummary: { lines: [{ policyId: P, plbHash: PLB, delta: '1e3' }] } },
      { holdId: HOLD, verifiedSummary: { lines: [{ policyId: 'zz', plbHash: PLB, delta: '1' }] } }, { holdId: HOLD, verifiedSummary: { lines: 'no' } },
      { holdId: HOLD, verifiedSummary: summary, witnesses: 'a0' }]) {
      expect(parseCip113HoldReply(ended), JSON.stringify(ended)).toEqual({ kind: 'ended' });
    }
  });

  it('cip113BlockedMessageKey maps the vocabulary to fixed i18n keys', () => {
    for (const reason of CIP113_BLOCK_REASONS) expect(cip113BlockedMessageKey(reason)).toMatch(/^cip113Sign\.blocked\.[a-zA-Z]+$/);
    expect(cip113BlockedMessageKey('anything else')).toBe('cip113Sign.blocked.generic');
  });

  it('cip113VerifiedLineMessage: drop, rise, unchanged, or no figure; never a total', () => {
    expect(cip113VerifiedLineMessage({ policyId: P, plbHash: PLB, delta: '-60' })).toEqual({ key: 'cip113Sign.verifiedDrop', amount: '60' });
    expect(cip113VerifiedLineMessage({ policyId: P, plbHash: PLB, delta: '40' })).toEqual({ key: 'cip113Sign.verifiedRise', amount: '40' });
    expect(cip113VerifiedLineMessage({ policyId: P, plbHash: PLB, delta: '0' })).toEqual({ key: 'cip113Sign.verifiedUnchanged', amount: null });
    expect(cip113VerifiedLineMessage({ policyId: P, plbHash: PLB, delta: null })).toEqual({ key: 'cip113Sign.verifiedUnknown', amount: null });
  });

  it('cip113SignResponse: the only data response the panel may send is {holdId}, after verification and acknowledgement', () => {
    expect(cip113SignResponse({ phase: 'verified', holdId: HOLD, acknowledged: true })).toEqual({ holdId: HOLD });
    for (const phase of ['locked', 'verifying', 'blocked', 'ended'] as const) {
      expect(cip113SignResponse({ phase, holdId: HOLD, acknowledged: true }), phase).toBeNull();
    }
    expect(cip113SignResponse({ phase: 'verified', holdId: null, acknowledged: true })).toBeNull();
    expect(cip113SignResponse({ phase: 'verified', holdId: HOLD, acknowledged: false })).toBeNull();
  });
});

describe('a note Gero cannot read is unreadable, never "not a note" (notes CIP §2, rules 5, 8 and 11)', () => {
  /** A note of format `k` (Constr k), otherwise exactly the sealed format-0 note. */
  const format = (k: 1 | 7, datumHex: string) => {
    expect(datumHex.startsWith('d879')).toBe(true);
    return `${k === 1 ? 'd87a' : 'd90500'}${datumHex.slice(4)}`;
  };

  it('an own output of a policy the user does not spend, holding a note of an unknown format, blocks (rule 11)', () => {
    const s = transfer();
    for (const k of [1, 7] as const) {
      const payout = out(plbAddress(OWN_STAKE), [[unit(J, 1), 1n]], format(k, seal(9n, 4n, SK0)));
      expect(verify({ ...s, outputs: [...s.outputs, payout] }), `format ${k}`).toEqual({ ok: false, blocked: 'change-unreadable' });
    }
  });

  it('so does one whose format-0 ciphertext has a width Gero does not open', () => {
    const s = transfer();
    const odd = bytesToHex(noteDatumBytes(commitmentBytes(9n, 4n), bigintToBe32(publicKeyY(ephemeralForTest(7))), new Uint8Array(39)));
    const payout = out(plbAddress(OWN_STAKE), [[unit(J, 1), 1n]], odd);
    expect(verify({ ...s, outputs: [...s.outputs, payout] })).toEqual({ ok: false, blocked: 'change-unreadable' });
  });

  it('an own note being spent in an unknown format refuses (rules 5 and 8)', () => {
    const s = transfer();
    const unknown = produce([out(plbAddress(OWN_STAKE), [[unit(P, 9), 1n]], format(1, seal(5n, 6n, SK0)))], s.producing);
    expect(verify({ ...s, inputs: [...s.inputs, unknown] })).toEqual({ ok: false, blocked: 'own-input-unreadable' });
  });

  it('a datum that is not note-shaped still leaves an unspent policy without a figure, unblocked', () => {
    const s = transfer();
    const plain = out(plbAddress(OWN_STAKE), [[unit(J, 1), 1n]], 'd87980');
    expect(linesOf(verify({ ...s, outputs: [...s.outputs, plain] }))).toEqual([
      { policyId: P, plbHash: PLB, delta: '-60' },
      { policyId: J, plbHash: PLB, delta: null },
    ]);
  });
});
