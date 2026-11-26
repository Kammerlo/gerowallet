// src/chrome/cip113VerifiedSummaryV3.spec.ts
//
// The signing summary on transfer-v3 notes (the notes CIP §7.2 rules 5 to 11, v3 formats §5.1 and §5.2).
// Before v3 support an own 8- or 40-byte output or input was "not a note" to Gero; now it is a note: counted when a key
// opens it, blocking or refusing when none does (the notes CIP §7.2 rules 5 and 6). Every case runs on an 8-byte (ordinary) and a 40-byte
// (balancing) note. The builders are the ones of cip113VerifiedSummary.spec.ts.
import { describe, it, expect } from 'vitest';
import { Cardano, Serialization } from '@cardano-sdk/core';
import { HexBlob } from '@cardano-sdk/util';
import { Hash28ByteBase16 } from '@cardano-sdk/crypto';
import { bytesToHex } from '@noble/hashes/utils.js';
import { ephemeralForTest, noteDatumBytes, publicKeyYOf, sealV2ForTest, sealV3ForTest, viewingKeyForTest } from './testing/cip113NoteFixtures';
import type { Cip113SignContext, Cip113SignEvidence, ProducingTxBytes } from './cip113SignGate';
import type { SkView } from './cip113RelaxedSign';
import { Network } from '@/models/types';
import { verifyCip113Transfer, type Cip113VerifiedSummary } from './cip113VerifiedSummary';

const PLB = '35622813d81ba2d6e068c7d52f6fdad5aa2a5d84b212ec3e28716c16';
const PLB2 = '44'.repeat(28);
const OWN_STAKE = 'a1'.repeat(28);
const OWN_PAYMENT = 'a2'.repeat(28);
const FOREIGN_STAKE = 'ab'.repeat(28);
const P = 'c0'.repeat(28);
const J = 'c1'.repeat(28);
const unit = (policy: string, n: number) => `${policy}${n.toString(16).padStart(64, '0')}`;

/** A valid Jubjub viewing scalar (32 bytes big-endian) per seed. */
const key = (seed: number): Uint8Array => viewingKeyForTest(seed);
const SK0 = key(1);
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

const verify = (s: Scenario, keys = views([0, SK0]), c: Cip113SignContext | null = ctx()) =>
  verifyCip113Transfer(evidenceOf(s).evidence, keys, c);
const linesOf = (r: ReturnType<typeof verify>) => (r.ok ? (r.summary as Cip113VerifiedSummary).lines : r);


type Width = 'ordinary (8 bytes)' | 'balancing (40 bytes)';
const WIDTHS: Width[] = ['ordinary (8 bytes)', 'balancing (40 bytes)'];
/** A v3 note of amount v sealed to `sk` (`lieV`: committing to another amount). */
function sealV3(v: bigint, sk: Uint8Array, width: Width, lieV?: bigint): string {
  const e = ephemeralForTest(Number(v % 251n) + 7);
  const balancing = width === 'balancing (40 bytes)' ? 33n : null;
  const probe = sealV3ForTest(v, publicKeyYOf(sk), e, balancing);
  return bytesToHex(sealV3ForTest(v, publicKeyYOf(sk), e, balancing, lieV === undefined ? undefined : [lieV, probe.r]).datum);
}

/** One own note of P in, a recipient's and the user's change out: the v3 shape of the dApp transfer. */
function transferV3(width: Width, opts: { inSk?: Uint8Array; changeSk?: Uint8Array; changePolicy?: string; changeLie?: bigint } = {}): Scenario {
  const producing = new Map<string, ProducingTxBytes>();
  const noteIn = produce([out(plbAddress(OWN_STAKE), [[unit(P, 1), 1n]], sealV3(100n, opts.inSk ?? SK0, width))], producing);
  const feeIn = produce([out(walletAddress())], producing);
  return {
    producing,
    inputs: [noteIn, feeIn],
    outputs: [
      out(plbAddress(FOREIGN_STAKE), [[unit(P, 2), 1n]], sealV3(60n, STRANGER, 'ordinary (8 bytes)')),
      out(plbAddress(OWN_STAKE), [[unit(opts.changePolicy ?? P, 3), 1n]], sealV3(40n, opts.changeSk ?? SK0, width, opts.changeLie)),
      out(walletAddress()),
    ],
  };
}

describe('the signing summary on v3 notes', () => {
  for (const width of WIDTHS) {
    describe(width, () => {
      it('counts an own spent v3 note and own v3 change: holdings of P drop by 60', () => {
        expect(linesOf(verify(transferV3(width)))).toEqual([{ policyId: P, plbHash: PLB, delta: '-60' }]);
      });

      it('own v3 change no key opens, in a policy with NO spent note, blocks (the notes CIP §7.2 rule 11)', () => {
        expect(verify(transferV3(width, { changeSk: STRANGER, changePolicy: J }))).toEqual({ ok: false, blocked: 'change-unreadable' });
        expect(verify(transferV3(width, { changeLie: 41n, changePolicy: J }))).toEqual({ ok: false, blocked: 'change-unreadable' });
      });

      it('an own spent v3 note no key opens refuses (the notes CIP §7.2 rule 5)', () => {
        expect(verify(transferV3(width, { inSk: STRANGER }))).toEqual({ ok: false, blocked: 'own-input-unreadable' });
      });

      it('own v3 change no key opens, in the spent policy, blocks', () => {
        expect(verify(transferV3(width, { changeSk: STRANGER }))).toEqual({ ok: false, blocked: 'change-unreadable' });
      });
    });
  }

  it('the guarded-policy rule still blocks an own output of a spent policy that is not a note Gero can open (9 bytes; 40 with Ct1 >= p)', () => {
    for (const ct of [new Uint8Array(9), Uint8Array.from([...new Uint8Array(8), ...new Uint8Array(32).fill(0xff)])]) {
      const s = transferV3('ordinary (8 bytes)');
      const real = Serialization.PlutusData.fromCore(s.outputs[1].datum!).toCbor();
      const fields = Serialization.PlutusData.fromCbor(HexBlob(real)).asConstrPlutusData()!.getData();
      const c = fields.get(0).asBoundedBytes()!;
      const e = fields.get(1).asBoundedBytes()!;
      s.outputs[1] = out(plbAddress(OWN_STAKE), [[unit(P, 3), 1n]], bytesToHex(noteDatumBytes(c, e, ct)));
      expect(verify(s), `${ct.length} bytes`).toEqual({ ok: false, blocked: 'change-unreadable' });
    }
  });

  it('a v2 note and a v3 note in one transfer add up in the same policy', () => {
    const producing = new Map<string, ProducingTxBytes>();
    const noteIn = produce([out(plbAddress(OWN_STAKE), [[unit(P, 1), 1n]], seal(100n, 11n, SK0))], producing);
    const s: Scenario = {
      producing, inputs: [noteIn],
      outputs: [
        out(plbAddress(FOREIGN_STAKE), [[unit(P, 2), 1n]], sealV3(60n, STRANGER, 'ordinary (8 bytes)')),
        out(plbAddress(OWN_STAKE), [[unit(P, 3), 1n]], sealV3(40n, SK0, 'balancing (40 bytes)')),
      ],
    };
    expect(linesOf(verify(s))).toEqual([{ policyId: P, plbHash: PLB, delta: '-60' }]);
  });

  it('a v2 transfer still verifies beside v3 support', () => {
    const producing = new Map<string, ProducingTxBytes>();
    const noteIn = produce([out(plbAddress(OWN_STAKE), [[unit(P, 1), 1n]], seal(100n, 11n, SK0))], producing);
    const s: Scenario = { producing, inputs: [noteIn], outputs: [out(plbAddress(OWN_STAKE), [[unit(P, 3), 1n]], seal(40n, 33n, SK0))] };
    expect(linesOf(verify(s))).toEqual([{ policyId: P, plbHash: PLB, delta: '-60' }]);
  });
});
