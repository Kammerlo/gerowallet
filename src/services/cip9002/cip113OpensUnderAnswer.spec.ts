// src/services/cip9002/cip113OpensUnderAnswer.spec.ts
//
// `opensUnderAnswer` on its own (dApp plan cip-113-private-rwa-tokens docs/plans/2026-11-12-gero-issuer-scope.md §3):
//  - the range checks hold on their own: an opening that recommits to C only after reduction (r + n on a 40-byte v3
//    note, v + 2^64 on a v2 note) is not an opening;
//  - it agrees with `openNote` (holder) and `openNoteAsIssuer` (issuer) on every output of the dApp's v3 and v4
//    vectors, under the right answer and under wrong ones, so its copied v3 arithmetic cannot drift from the opening the
//    dashboard uses.
import { describe, it, expect } from 'vitest';
import { hexToBytes } from '@noble/hashes/utils.js';
import { classifyNote, opensUnderAnswer, openNote, openNoteAsIssuer, type ClassifiedNote } from './cip113NoteOpening';
import { beToBigint, bigintToBe32, FIELD_P, SUBGROUP_N, sharedSecretY } from './confidentialNoteCipher';
import { ephemeralForTest, noteDatumBytes, noteDatumV4Bytes, publicKeyYOf, sealV2ForTest, sealV3ForTest, viewingKeyForTest } from './testing/cip113NoteFixtures';
import v3 from './cip113NoteCipherV3.vectors.json';
import v4 from './cip113NoteCipherV4.vectors.json';

const SK = viewingKeyForTest(61);
const PK_Y = publicKeyYOf(SK);
const answerFor = (sk: Uint8Array, epkY: Uint8Array) => sharedSecretY(beToBigint(sk), beToBigint(epkY))!;
const classify = (datum: Uint8Array): ClassifiedNote => {
  const note = classifyNote(datum);
  if (!note) throw new Error('fixture does not classify');
  return note;
};

describe('the range checks hold on their own', () => {
  it('a 40-byte v3 note whose Ct1 is rewritten to (Ct1 + n) mod p recommits after reduction, and does not open', () => {
    const sealed = sealV3ForTest(1234n, PK_Y, ephemeralForTest(611), 77n);
    const answer = answerFor(SK, sealed.epkY);
    expect(opensUnderAnswer(classify(sealed.datum), answer, 'holder')).toBe(true);
    const ct = sealed.ciphertext.slice();
    ct.set(bigintToBe32((beToBigint(ct.subarray(8)) + SUBGROUP_N) % FIELD_P), 8);
    const shifted = classify(noteDatumBytes(sealed.commitment, sealed.epkY, ct));
    expect(shifted.format).toBe('v3');
    expect(opensUnderAnswer(shifted, answer, 'holder')).toBe(false);
    expect(openNote(shifted, SK)).toEqual({ kind: 'unreadable', reason: 'out-of-range' });
  });

  it('a v2 note whose Ct0 is rewritten to (Ct0 + 2^64) mod p recommits after reduction, and does not open', () => {
    const sealed = sealV2ForTest(4321n, 99n, PK_Y, ephemeralForTest(612));
    const answer = answerFor(SK, sealed.epkY);
    expect(opensUnderAnswer(classify(sealed.datum), answer, 'holder')).toBe(true);
    const ct = sealed.ciphertext.slice();
    ct.set(bigintToBe32((beToBigint(ct.subarray(0, 32)) + (1n << 64n)) % FIELD_P), 0);
    const shifted = classify(noteDatumBytes(sealed.commitment, sealed.epkY, ct));
    expect(shifted.format).toBe('v2');
    expect(opensUnderAnswer(shifted, answer, 'holder')).toBe(false);
    expect(openNote(shifted, SK)).toEqual({ kind: 'unreadable', reason: 'out-of-range' });
  });
});

describe('agreement with openNote and openNoteAsIssuer over the dApp’s vectors', () => {
  const opened = (o: { kind: string }) => o.kind === 'opened';

  it('v3 vectors: holder, under the owner’s answer and every other key’s', () => {
    const keys = Object.values(v3.keys).map((k) => hexToBytes(k.sk));
    let checked = 0;
    for (const c of v3.cases) {
      for (const o of c.outputs) {
        const note = classify(noteDatumBytes(hexToBytes(o.commitment), hexToBytes(o.ephPubkey), hexToBytes(o.ciphertext)));
        for (const sk of keys) {
          const expected = opened(openNote(note, sk));
          expect(opensUnderAnswer(note, answerFor(sk, note.ephemeralPublicKey), 'holder'), `${c.name}`).toBe(expected);
          checked += expected ? 1 : 0;
        }
      }
    }
    // every output opened under exactly its owner's key
    expect(checked).toBe(v3.cases.reduce((n, c) => n + c.outputs.length, 0));
  });

  it('v4 vectors: holder under every key, and issuer from the box under the issuer’s answer and the holders’', () => {
    const keys = Object.values(v4.keys).map((k) => hexToBytes(k.sk));
    const issuerSk = hexToBytes(v4.issuer.sk);
    let holderOpened = 0;
    let issuerOpened = 0;
    let boxedCount = 0;
    for (const c of v4.cases) {
      for (const o of c.outputs) {
        const [cm, e, ct] = [hexToBytes(o.commitment), hexToBytes(o.ephPubkey), hexToBytes(o.ciphertext)];
        const boxed = o.issuerBox !== '';
        const note = classify(boxed ? noteDatumV4Bytes(cm, e, ct, hexToBytes(o.issuerBox)) : noteDatumBytes(cm, e, ct));
        for (const sk of [...keys, issuerSk]) {
          const holder = opened(openNote(note, sk));
          expect(opensUnderAnswer(note, answerFor(sk, e), 'holder'), `${c.name} holder`).toBe(holder);
          holderOpened += holder ? 1 : 0;
          const issuer = opened(openNoteAsIssuer(note, answerFor(sk, e)));
          expect(opensUnderAnswer(note, answerFor(sk, e), 'issuer'), `${c.name} issuer`).toBe(issuer);
          issuerOpened += issuer ? 1 : 0;
        }
        boxedCount += boxed ? 1 : 0;
      }
    }
    expect(holderOpened).toBe(v4.cases.reduce((n, c) => n + c.outputs.length, 0));
    expect(boxedCount).toBeGreaterThan(0);
    expect(issuerOpened).toBe(boxedCount);
  });
});
