// src/services/cip9002/cip113VerifiedSummaryV4.spec.ts
//
// The signing summary on format-1 notes (the reference implementation's v4, with an issuer box; notes CIP §5.5 and §7.2). The wallet's own spent and change notes in format 1 are verified
// exactly as in format 0: counted when a key opens them, refusing or blocking when none does (the notes CIP §7.2 rules 5 and 6).
// A note-shaped format-1 datum Gero cannot open still blocks. Every case runs on an 8-byte and a 40-byte note. The
// builders are the ones of cip113VerifiedSummaryV3.spec.ts.
import { describe, it, expect } from 'vitest';
import { Cardano, Serialization } from '@cardano-sdk/core';
import { HexBlob } from '@cardano-sdk/util';
import { Hash28ByteBase16 } from '@cardano-sdk/crypto';
import { bytesToHex } from '@noble/hashes/utils.js';
import { bigintToBe32, FIELD_P } from './confidentialNoteCipher';
import { ephemeralForTest, noteDatumV4Bytes, publicKeyYOf, sealV3ForTest, sealV4ForTest, viewingKeyForTest } from './testing/cip113NoteFixtures';
import type { Cip113SignContext, ProducingTxBytes } from './cip113SignGate';
import type { SkView } from './cip113RelaxedSign';
import { Network } from '@/models/types';
import { verifyCip113Transfer, type Cip113VerifiedSummary } from './cip113VerifiedSummary';

const PLB = '35622813d81ba2d6e068c7d52f6fdad5aa2a5d84b212ec3e28716c16';
const OWN_STAKE = 'a1'.repeat(28);
const OWN_PAYMENT = 'a2'.repeat(28);
const FOREIGN_STAKE = 'ab'.repeat(28);
const P = 'c0'.repeat(28);
const J = 'c1'.repeat(28);
const unit = (policy: string, n: number) => `${policy}${n.toString(16).padStart(64, '0')}`;

const SK0 = viewingKeyForTest(1);
const STRANGER = viewingKeyForTest(3);
const ISSUER = viewingKeyForTest(4);
const views = (...pairs: Array<[number, Uint8Array]>): SkView[] => pairs.map(([generation, k]) => ({ generation, key: new Uint8Array(k) }));

const ctx = (): Cip113SignContext => ({
  walletId: 7,
  network: Network.PREVIEW,
  walletType: 'Normal',
  encryptionMethod: 'password',
  plbHashes: new Set([PLB]),
  ownStakeKeyHash: OWN_STAKE,
  ownPaymentKeyHashes: new Set([OWN_PAYMENT]),
});

const plbAddress = (stake: string) => Cardano.BaseAddress.fromCredentials(
  Cardano.NetworkId.Testnet,
  { hash: Hash28ByteBase16(PLB), type: Cardano.CredentialType.ScriptHash },
  { hash: Hash28ByteBase16(stake), type: Cardano.CredentialType.KeyHash },
).toAddress().toBech32();
const walletAddress = () => Cardano.BaseAddress.fromCredentials(
  Cardano.NetworkId.Testnet,
  { hash: Hash28ByteBase16(OWN_PAYMENT), type: Cardano.CredentialType.KeyHash },
  { hash: Hash28ByteBase16(OWN_STAKE), type: Cardano.CredentialType.KeyHash },
).toAddress().toBech32();

const datumOf = (hex: string) => Serialization.PlutusData.fromCbor(HexBlob(hex)).toCore();
function out(address: string, assets: Array<[string, bigint]> = [], datum?: string): Cardano.TxOut {
  return {
    address: address as Cardano.PaymentAddress,
    value: { coins: 1_500_000n, ...(assets.length ? { assets: new Map(assets.map(([u, q]) => [Cardano.AssetId(u), q])) } : {}) },
    ...(datum ? { datum: datumOf(datum) } : {}),
  } as Cardano.TxOut;
}

let seq = 0;
function finalize(body: Partial<Cardano.TxBody>): Cardano.Tx {
  seq += 1;
  return Serialization.Transaction.fromCore({
    id: Cardano.TransactionId('00'.repeat(32)),
    body: { inputs: [{ txId: Cardano.TransactionId(seq.toString(16).padStart(64, '0')), index: 0 }], outputs: [], fee: 170_000n, ...body },
    witness: { signatures: new Map() },
  } as unknown as Cardano.Tx).toCore();
}
const cborOf = (tx: Cardano.Tx) => Serialization.Transaction.fromCore(tx).toCbor();

function produce(outputs: Cardano.TxOut[], producing: Map<string, ProducingTxBytes>, form: 'tx' | 'body' = 'tx'): Cardano.TxIn {
  const tx = finalize({ outputs });
  producing.set(String(tx.id), { kind: form, hex: form === 'tx' ? cborOf(tx) : Serialization.Transaction.fromCore(tx).body().toCbor() });
  return { txId: tx.id, index: 0 };
}

interface Scenario {
  inputs: Cardano.TxIn[];
  outputs: Cardano.TxOut[];
  producing: Map<string, ProducingTxBytes>;
}
const verify = (s: Scenario, keys = views([0, SK0])) => {
  const tx = finalize({ inputs: s.inputs, outputs: s.outputs, requiredExtraSignatures: [OWN_STAKE as never] });
  return verifyCip113Transfer({ requestTxCbor: cborOf(tx), producing: s.producing }, keys, ctx());
};
const linesOf = (r: ReturnType<typeof verify>) => (r.ok ? (r.summary as Cip113VerifiedSummary).lines : r);

type Width = '8 bytes' | '40 bytes';
const WIDTHS: Width[] = ['8 bytes', '40 bytes'];
/** A format-1 note of amount v sealed to `sk`, with a box for the issuer (`lieV`: committing to another amount). */
function sealV4(v: bigint, sk: Uint8Array, width: Width, lieV?: bigint): string {
  const e = ephemeralForTest(Number(v % 251n) + 7);
  const balancing = width === '40 bytes' ? 33n : null;
  const probe = sealV3ForTest(v, publicKeyYOf(sk), e, balancing);
  const commitTo: [bigint, bigint] | undefined = lieV === undefined ? undefined : [lieV, probe.r];
  return bytesToHex(sealV4ForTest(v, publicKeyYOf(sk), e, balancing, publicKeyYOf(ISSUER), { commitTo }).datum);
}

/** One own format-1 note of P in, a recipient's and the user's change out: the v4 shape of the dApp transfer. */
function transferV4(width: Width, opts: { inSk?: Uint8Array; changeSk?: Uint8Array; changePolicy?: string; changeLie?: bigint; inForm?: 'tx' | 'body' } = {}): Scenario {
  const producing = new Map<string, ProducingTxBytes>();
  const noteIn = produce([out(plbAddress(OWN_STAKE), [[unit(P, 1), 1n]], sealV4(100n, opts.inSk ?? SK0, width))], producing, opts.inForm);
  const feeIn = produce([out(walletAddress())], producing);
  return {
    producing,
    inputs: [noteIn, feeIn],
    outputs: [
      out(plbAddress(FOREIGN_STAKE), [[unit(P, 2), 1n]], sealV4(60n, STRANGER, '8 bytes')),
      out(plbAddress(OWN_STAKE), [[unit(opts.changePolicy ?? P, 3), 1n]], sealV4(40n, opts.changeSk ?? SK0, width, opts.changeLie)),
      out(walletAddress()),
    ],
  };
}

describe('the signing summary on format-1 notes', () => {
  for (const width of WIDTHS) {
    describe(width, () => {
      it('counts an own spent format-1 note and own format-1 change: holdings of P drop by 60', () => {
        expect(linesOf(verify(transferV4(width)))).toEqual([{ policyId: P, plbHash: PLB, delta: '-60' }]);
        expect(linesOf(verify(transferV4(width, { inForm: 'body' })))).toEqual([{ policyId: P, plbHash: PLB, delta: '-60' }]);
      });

      it('own format-1 change no key opens, in a policy with no spent note, blocks (the notes CIP §7.2 rule 11)', () => {
        expect(verify(transferV4(width, { changeSk: STRANGER, changePolicy: J }))).toEqual({ ok: false, blocked: 'change-unreadable' });
        expect(verify(transferV4(width, { changeLie: 41n, changePolicy: J }))).toEqual({ ok: false, blocked: 'change-unreadable' });
      });

      it('an own spent format-1 note no key opens refuses (the notes CIP §7.2 rule 5)', () => {
        expect(verify(transferV4(width, { inSk: STRANGER }))).toEqual({ ok: false, blocked: 'own-input-unreadable' });
      });

      it('own format-1 change no key opens, in the spent policy, blocks', () => {
        expect(verify(transferV4(width, { changeSk: STRANGER }))).toEqual({ ok: false, blocked: 'change-unreadable' });
      });

      it('the issuer’s key is not the holder’s: notes it holds no key for still refuse and block, box or not', () => {
        expect(verify(transferV4(width, { inSk: STRANGER }), views([0, ISSUER]))).toEqual({ ok: false, blocked: 'own-input-unreadable' });
      });
    });
  }

  it('still blocks a note-shaped format-1 datum it cannot open: a 64-byte ciphertext, a box at p', () => {
    const sealed = sealV4ForTest(40n, publicKeyYOf(SK0), ephemeralForTest(9), null, publicKeyYOf(ISSUER));
    for (const datum of [
      noteDatumV4Bytes(sealed.commitment, sealed.epkY, new Uint8Array(64), sealed.box),
      noteDatumV4Bytes(sealed.commitment, sealed.epkY, sealed.ciphertext, bigintToBe32(FIELD_P)),
    ]) {
      const s = transferV4('8 bytes');
      s.outputs[1] = out(plbAddress(OWN_STAKE), [[unit(J, 3), 1n]], bytesToHex(datum));
      expect(verify(s)).toEqual({ ok: false, blocked: 'change-unreadable' });
    }
  });

  it('a format-0 and a format-1 note in one transfer add up in the same policy', () => {
    const producing = new Map<string, ProducingTxBytes>();
    const v3In = bytesToHex(sealV3ForTest(100n, publicKeyYOf(SK0), ephemeralForTest(3), null).datum);
    const noteIn = produce([out(plbAddress(OWN_STAKE), [[unit(P, 1), 1n]], v3In)], producing);
    const s: Scenario = {
      producing,
      inputs: [noteIn],
      outputs: [
        out(plbAddress(FOREIGN_STAKE), [[unit(P, 2), 1n]], sealV4(60n, STRANGER, '8 bytes')),
        out(plbAddress(OWN_STAKE), [[unit(P, 3), 1n]], sealV4(40n, SK0, '40 bytes')),
      ],
    };
    expect(linesOf(verify(s))).toEqual([{ policyId: P, plbHash: PLB, delta: '-60' }]);
  });
});
