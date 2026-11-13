// src/chrome/cip113NoteOpening.spec.ts
//
// Gero must open a confidential note exactly as the dApp seals it (v2: Poseidon keystream over
// S.y = y(sk·Epk)), and must refuse to call anything "opened" that does not re-commit byte for
// byte. The vectors in cip113NoteOpening.vectors.json are the dApp's own note-cipher vectors
// (cip113NoteCipher.vectors.json) encoded as datums, plus an issued note and the refusal cases.
import { describe, it, expect } from 'vitest';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import {
  classifyNote,
  commitmentBytes,
  extractInlineDatum,
  isIssuedNote,
  NOTE_GROUP_ORDER,
  openNoteDatum,
} from './cip113NoteOpening';
import { bigintToBe32, FIELD_P, pointFromY } from './confidentialNoteCipher';
import { SMALL_ORDER_POINTS } from '../cip9001/encryptionKeys';
import { issuedNoteForTest, sealV2ForTest, viewingKeyForTest, publicKeyYOf } from './testing/cip113NoteFixtures';
import vectorsFile from './cip113NoteOpening.vectors.json';

type Vector = (typeof vectorsFile.vectors)[number];
const byName = (prefix: string): Vector => vectorsFile.vectors.find((v) => v.name.startsWith(prefix))!;
const skOf = (v: Vector) => hexToBytes(v.skHex);
const SK = skOf(vectorsFile.vectors[0]);

// ── A tiny CBOR writer, so every byte under test is chosen here ────────────

const cat = (...parts: Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
};
function head(major: number, n: number): Uint8Array {
  if (n < 24) return Uint8Array.of((major << 5) | n);
  if (n < 0x100) return Uint8Array.of((major << 5) | 24, n);
  if (n < 0x10000) return Uint8Array.of((major << 5) | 25, n >> 8, n & 0xff);
  return Uint8Array.of((major << 5) | 26, (n >>> 24) & 0xff, (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff);
}
const uint = (n: number) => head(0, n);
const bytes = (b: Uint8Array) => cat(head(2, b.length), b);
/** Plutus-style chunked byte string: indefinite, 32-byte chunks. */
function chunked(b: Uint8Array, size = 32): Uint8Array {
  const parts: Uint8Array[] = [Uint8Array.of(0x5f)];
  for (let i = 0; i < b.length; i += size) parts.push(bytes(b.subarray(i, i + size)));
  parts.push(Uint8Array.of(0xff));
  return cat(...parts);
}
const array = (...items: Uint8Array[]) => cat(head(4, items.length), ...items);
const indefArray = (...items: Uint8Array[]) => cat(Uint8Array.of(0x9f), ...items, Uint8Array.of(0xff));
const map = (...pairs: [number, Uint8Array][]) => cat(head(5, pairs.length), ...pairs.flatMap(([k, v]) => [uint(k), v]));
const tag = (t: number, item: Uint8Array) => cat(t < 24 ? head(6, t) : t < 0x100 ? Uint8Array.of(0xd8, t) : Uint8Array.of(0xd9, t >> 8, t & 0xff), item);

/** Constr 0 [C, Epk.y, Ct0 ‖ Ct1]: definite fields, or indefinite with every field chunked. */
function noteDatum(c: Uint8Array, e: Uint8Array, ct: Uint8Array, form: 'definite' | 'chunked' = 'definite'): Uint8Array {
  const field = (b: Uint8Array) => (form === 'chunked' ? chunked(b) : bytes(b));
  return tag(121, (form === 'chunked' ? indefArray : array)(field(c), field(e), field(ct)));
}
const datumOf = (v: Vector, form: 'definite' | 'chunked' = 'definite') =>
  hexToBytes(form === 'chunked' && 'datumChunkedHex' in v ? (v as { datumChunkedHex: string }).datumChunkedHex : v.datumHex);
/** The three datum fields of a vector (definite `d8799f 5840 C 5820 E 5840 Ct ff`). */
function partsOf(v: Vector): { c: Uint8Array; e: Uint8Array; ct: Uint8Array } {
  const h = v.datumHex;
  return { c: hexToBytes(h.slice(10, 138)), e: hexToBytes(h.slice(142, 206)), ct: hexToBytes(h.slice(210, 338)) };
}

const ADDR = hexToBytes(`10${'ab'.repeat(28)}${'cd'.repeat(28)}`);
const inlineOutput = (datum: Uint8Array) => map([0, bytes(ADDR)], [1, uint(2_000_000)], [2, array(uint(1), tag(24, bytes(datum)))]);
const legacyOutput = () => array(bytes(ADDR), uint(1_500_000));
const hashOutput = () => map([0, bytes(ADDR)], [1, uint(1_500_000)], [2, array(uint(0), bytes(new Uint8Array(32)))]);
const input = array(bytes(new Uint8Array(32).fill(7)), uint(0));
function body(outputs: Uint8Array[], collateralReturn?: Uint8Array): Uint8Array {
  const pairs: [number, Uint8Array][] = [[0, tag(258, array(input))], [1, array(...outputs)], [2, uint(200_000)]];
  if (collateralReturn) pairs.push([16, collateralReturn]);
  return map(...pairs);
}
const tx = (b: Uint8Array, isValid = true) => array(b, map(), Uint8Array.of(isValid ? 0xf5 : 0xf4), Uint8Array.of(0xf6));

// ── Tests ──────────────────────────────────────────────────────────────────

describe('cip113NoteOpening', () => {
  it('crossVectorsFromDapp: opens every dApp-sealed vector as expected, definite and chunked', () => {
    expect(vectorsFile.vectors.length).toBeGreaterThanOrEqual(7);
    for (const vector of vectorsFile.vectors) {
      for (const form of ['definite', 'chunked'] as const) {
        const result = openNoteDatum(datumOf(vector, form), skOf(vector));
        if (vector.expect.kind === 'opened') {
          expect(result, `${vector.name}/${form}`).toEqual({ kind: 'opened', v: BigInt(vector.expect.v), r: BigInt(vector.expect.r) });
        } else {
          expect(result, `${vector.name}/${form}`).toEqual({ kind: 'unreadable', reason: (vector.expect as { reason: string }).reason });
        }
      }
    }
  });

  it('names why a dApp vector is unreadable: lying ciphertext, wrong key, invalid Epk', () => {
    expect(openNoteDatum(datumOf(byName('small amounts')), SK)).toMatchObject({ kind: 'opened' }); // control
    expect(openNoteDatum(datumOf(byName('lyingCiphertext')), skOf(byName('lyingCiphertext')))).toEqual({ kind: 'unreadable', reason: 'commitment-mismatch' });
    // A wrong key gives a garbage opening, far outside v < 2^64 and r < n.
    expect(openNoteDatum(datumOf(byName('wrongKey')), skOf(byName('wrongKey')))).toEqual({ kind: 'unreadable', reason: 'out-of-range' });
    expect(openNoteDatum(datumOf(byName('smallOrderEpk')), skOf(byName('smallOrderEpk')))).toEqual({ kind: 'unreadable', reason: 'bad-ephemeral-key' });
  });

  it('issuedNoteOpensInPlainForm: Epk.y = 1 and v ‖ 0 open with any key; a tampered marker note does not', () => {
    const issued = byName('issued note');
    const note = classifyNote(datumOf(issued))!;
    expect(isIssuedNote(note)).toBe(true);
    for (const sk of [skOf(issued), skOf(vectorsFile.vectors[1]), viewingKeyForTest(99)]) {
      expect(openNoteDatum(datumOf(issued), sk)).toEqual({ kind: 'opened', v: 30n, r: 0n });
    }
    const real = classifyNote(datumOf(vectorsFile.vectors[0]))!;
    expect(isIssuedNote(real)).toBe(false);
    // The second ciphertext word must be 0: anything else is not a plain issuance.
    const dirty = issuedNoteForTest(30n);
    const ct = dirty.ciphertext.slice(); ct[63] = 1;
    expect(openNoteDatum(noteDatum(dirty.commitment, dirty.epkY, ct), SK)).toEqual({ kind: 'unreadable', reason: 'commitment-mismatch' });
    // A value that is not what C commits to is refused too.
    expect(openNoteDatum(noteDatum(commitmentBytes(31n, 0n), dirty.epkY, dirty.ciphertext), SK)).toEqual({ kind: 'unreadable', reason: 'commitment-mismatch' });
  });

  it('extractsFromOriginalCbor: returns the inline datum bytes exactly as stored, only for inline outputs', () => {
    const datum = datumOf(vectorsFile.vectors[0], 'chunked');
    const full = bytesToHex(tx(body([legacyOutput(), inlineOutput(datum), hashOutput()])));
    expect(extractInlineDatum({ kind: 'tx', hex: full }, 1)).toEqual(datum);
    expect(extractInlineDatum({ kind: 'tx', hex: full }, 0)).toBeNull();
    expect(extractInlineDatum({ kind: 'tx', hex: full }, 2)).toBeNull();
    expect(extractInlineDatum({ kind: 'tx', hex: full }, 3)).toBeNull();
    expect(extractInlineDatum({ kind: 'tx', hex: full }, -1)).toBeNull();
    // The chunked encoding survives: the extractor never re-encodes.
    expect(bytesToHex(extractInlineDatum({ kind: 'tx', hex: full }, 1)!)).toContain('5f');
  });

  it('extractsFromBareBody: reads a bare body map as ownSignedOutputs stores it', () => {
    const datum = datumOf(vectorsFile.vectors[1]);
    const b = bytesToHex(body([inlineOutput(datum)]));
    expect(extractInlineDatum({ kind: 'body', hex: b }, 0)).toEqual(datum);
    expect(extractInlineDatum({ kind: 'body', hex: b }, 1)).toBeNull();
    // A full tx is not a body, and a body is not a full tx.
    expect(extractInlineDatum({ kind: 'tx', hex: b }, 0)).toBeNull();
    expect(extractInlineDatum({ kind: 'body', hex: bytesToHex(tx(hexToBytes(b))) }, 0)).toBeNull();
  });

  it('invalidTxOnlyCollateralReturn: a phase-2-invalid tx yields only its collateral return, at index = #outputs', () => {
    const datum = datumOf(vectorsFile.vectors[0]);
    const other = datumOf(vectorsFile.vectors[1]);
    const b = body([inlineOutput(datum), inlineOutput(datum)], inlineOutput(other));
    const invalid = bytesToHex(tx(b, false));
    expect(extractInlineDatum({ kind: 'tx', hex: invalid }, 0)).toBeNull();
    expect(extractInlineDatum({ kind: 'tx', hex: invalid }, 1)).toBeNull();
    expect(extractInlineDatum({ kind: 'tx', hex: invalid }, 2)).toEqual(other);
    expect(extractInlineDatum({ kind: 'tx', hex: invalid }, 3)).toBeNull();
    // Valid: the collateral return does not exist.
    expect(extractInlineDatum({ kind: 'tx', hex: bytesToHex(tx(b, true)) }, 2)).toBeNull();
  });

  it('chainedSpendOfJustSignedNote: a note in a just-signed body opens from its body evidence', () => {
    const honest = vectorsFile.vectors[0];
    const evidence = { kind: 'body' as const, hex: bytesToHex(body([legacyOutput(), inlineOutput(datumOf(honest))])) };
    expect(openNoteDatum(extractInlineDatum(evidence, 1), skOf(honest))).toEqual({ kind: 'opened', v: 30n, r: BigInt(honest.expect.r!) });
  });

  it('extractInlineDatum rejects malformed input instead of guessing', () => {
    const good = bytesToHex(tx(body([inlineOutput(datumOf(vectorsFile.vectors[0]))])));
    for (const hex of ['', 'zz', good.slice(0, -2), `${good}00`, bytesToHex(array(uint(1))), '83a0a0f5']) {
      expect(extractInlineDatum({ kind: 'tx', hex }, 0), hex.slice(0, 16)).toBeNull();
    }
    expect(extractInlineDatum({ kind: 'nope' as never, hex: good }, 0)).toBeNull();
  });

  it('classifiesOnlyStrictShape: classifyNote is strict about the datum shape (inv. 13)', () => {
    const { c, e, ct } = partsOf(vectorsFile.vectors[0]);
    expect(classifyNote(noteDatum(c, e, ct))).not.toBeNull();
    expect(classifyNote(noteDatum(c, e, ct, 'chunked'))).not.toBeNull();
    expect(classifyNote(datumOf(byName('issued note')))).not.toBeNull();
    const offCurve = c.slice(); offCurve[63] ^= 1;
    // The same valid point with u + p: still on the curve mod p, but not canonical.
    const uPlusP = BigInt(`0x${bytesToHex(c.subarray(0, 32))}`) + FIELD_P;
    const tooBig = cat(hexToBytes(uPlusP.toString(16).padStart(64, '0')), c.subarray(32));
    const geP = (x: bigint) => bigintToBe32(x);
    const cases: [string, Uint8Array][] = [
      ['Constr 1', tag(122, array(bytes(c), bytes(e), bytes(ct)))],
      ['two fields', tag(121, array(bytes(c), bytes(e)))],
      ['four fields', tag(121, array(bytes(c), bytes(e), bytes(ct), bytes(ct)))],
      ['four fields, indefinite', tag(121, indefArray(bytes(c), bytes(e), bytes(ct), bytes(ct)))],
      ['C 63 bytes', tag(121, array(bytes(c.subarray(1)), bytes(e), bytes(ct)))],
      ['C off the curve', tag(121, array(bytes(offCurve), bytes(e), bytes(ct)))],
      ['C coordinate ≥ p', tag(121, array(bytes(tooBig), bytes(e), bytes(ct)))],
      ['Epk.y 31 bytes', tag(121, array(bytes(c), bytes(e.subarray(1)), bytes(ct)))],
      ['Epk.y 33 bytes', tag(121, array(bytes(c), bytes(cat(e, Uint8Array.of(0))), bytes(ct)))],
      ['Epk.y ≥ p', tag(121, array(bytes(c), bytes(geP(FIELD_P)), bytes(ct)))],
      ['Ct0 ≥ p', tag(121, array(bytes(c), bytes(e), bytes(cat(geP(FIELD_P), ct.subarray(32)))))],
      ['Ct1 ≥ p', tag(121, array(bytes(c), bytes(e), bytes(cat(ct.subarray(0, 32), geP(FIELD_P)))))],
      ['integer field', tag(121, array(bytes(c), bytes(e), uint(5)))],
      ['trailing byte', cat(noteDatum(c, e, ct), Uint8Array.of(0))],
      ['no tag', array(bytes(c), bytes(e), bytes(ct))],
    ];
    for (const [name, datum] of cases) expect(classifyNote(datum), name).toBeNull();
    expect(openNoteDatum(cases[0][1], SK)).toEqual({ kind: 'not-note' });
    expect(openNoteDatum(null, SK)).toEqual({ kind: 'not-note' });
  });

  it('ciphertextIsExactly64Bytes: a ciphertext of any other length is not a note (no chunked or IV-prefixed box)', () => {
    const { c, e, ct } = partsOf(vectorsFile.vectors[0]);
    expect(openNoteDatum(noteDatum(c, e, ct), SK)).toMatchObject({ kind: 'opened' }); // control
    for (const [name, box] of [
      ['63 bytes', ct.subarray(0, 63)],
      ['65 bytes', cat(ct, Uint8Array.of(0))],
      ['32 bytes', ct.subarray(0, 32)],
      ['empty', new Uint8Array(0)],
      ['IV ‖ ciphertext ‖ tag (v1 box, 96 bytes)', cat(ct, ct.subarray(0, 32))],
    ] as const) {
      expect(openNoteDatum(noteDatum(c, e, box), SK), name).toEqual({ kind: 'not-note' });
      expect(openNoteDatum(noteDatum(c, e, box, 'chunked'), SK), `${name}, chunked`).toEqual({ kind: 'not-note' });
    }
  });

  it('accepts r = 0, v = 0 and v at 2^64 − 1', () => {
    const pk = publicKeyYOf(SK);
    const max = (1n << 64n) - 1n;
    for (const [v, r, e] of [[5n, 0n, 11n], [0n, 9n, 12n], [max, 9n, 13n], [max, NOTE_GROUP_ORDER - 1n, 14n]] as const) {
      expect(openNoteDatum(sealV2ForTest(v, r, pk, e).datum, SK), `v=${v} r=${r}`).toEqual({ kind: 'opened', v, r });
    }
  });

  it('openedRangeIsEnforced: an opening with v ≥ 2^64 or r ≥ n is unreadable (v2 has no JSON plaintext)', () => {
    // retired in v2: plaintextStrictness (the JSON plaintext is gone); the opened values are range-checked instead.
    const pk = publicKeyYOf(SK);
    const max = (1n << 64n) - 1n;
    expect(openNoteDatum(sealV2ForTest(max, NOTE_GROUP_ORDER - 1n, pk, 21n).datum, SK)).toEqual({ kind: 'opened', v: max, r: NOTE_GROUP_ORDER - 1n }); // control
    for (const [name, v, r] of [['v = 2^64', 1n << 64n, 9n], ['r = n', 5n, NOTE_GROUP_ORDER], ['v = p − 1', FIELD_P - 1n, 9n]] as const) {
      expect(openNoteDatum(sealV2ForTest(v, r, pk, 22n, [5n, 9n]).datum, SK), name).toEqual({ kind: 'unreadable', reason: 'out-of-range' });
    }
  });

  it('byteCompareCommitment: a correct ciphertext under another C is a mismatch (inv. 16)', () => {
    const { c, e, ct } = partsOf(vectorsFile.vectors[0]);
    expect(openNoteDatum(noteDatum(c, e, ct), SK)).toMatchObject({ kind: 'opened' }); // control
    const otherC = commitmentBytes(31n, 1n);
    expect(openNoteDatum(noteDatum(otherC, e, ct), SK)).toEqual({ kind: 'unreadable', reason: 'commitment-mismatch' });
  });

  it('internalPathRejectsSmallOrderE: a small-order, off-curve or non-canonical Epk.y is never opened (inv. 17)', () => {
    const { c, e, ct } = partsOf(vectorsFile.vectors[0]);
    expect(openNoteDatum(noteDatum(c, e, ct), SK)).toMatchObject({ kind: 'opened' }); // control
    const noCurvePoint = (() => { for (let y = 2n; ; y++) if (pointFromY(y) === null && !SMALL_ORDER_POINTS.has(bytesToHex(bigintToBe32(y)))) return y; })();
    const bad = [
      // every small-order y but the identity (y = 1 is the issue marker, below)
      ...[...SMALL_ORDER_POINTS].filter((y) => BigInt(`0x${y}`) !== 1n).map((y) => hexToBytes(y)),
      bigintToBe32(noCurvePoint),
    ];
    for (const epk of bad) {
      expect(openNoteDatum(noteDatum(c, epk, ct), SK), bytesToHex(epk)).toEqual({ kind: 'unreadable', reason: 'bad-ephemeral-key' });
    }
    // y ≥ p is not a note at all (the validator's below-p rule); the identity is the issue marker: with a
    // transfer ciphertext it reads as a plain note whose C does not match.
    expect(openNoteDatum(noteDatum(c, bigintToBe32(FIELD_P), ct), SK)).toEqual({ kind: 'not-note' });
    expect(openNoteDatum(noteDatum(c, bigintToBe32(1n), ct), SK)).toEqual({ kind: 'unreadable', reason: 'commitment-mismatch' });
  });

  it('commitmentBytes matches Pedersen.java byte for byte (fixtures from the dApp\'s pedersen.crosscheck.test.ts)', () => {
    const java: [bigint, bigint, string][] = [
      [30n, 17n, '1f7900a06c73739f9a9fdaca855c92688a0fca06e92a81836f27b0872f2ff8a13c9c8fd424a8f177db9c32ec29f65ce381599676719b5ae15fc32d46a5da9740'],
      [1n, 0n, '11dafe5d23e1218086a365b99fbf3d3be72f6afd7d1f72623e6b071492d1122b1d523cf1ddab1a1793132e78c866c0c33e26ba5cc220fed7cc3f870e59d292aa'],
      [0n, 1n, '2911e6eabf9c2804c5f1844693711703b93babf8c3db7fcc7b899e70c4de02c466662014bb12b96d2f7e3ec512c1a3cfc56a858131da10dde4a5f920f1f2edb8'],
      [100n, 0n, '1ca5093b4379288f3d5ef516bfccd707bd4ab9334caac1a50389669a0cb49a164bfe4d56d32047705a00a5501659ed4e3d37a6c8043ddff12ad8f314e9a26388'],
      [(1n << 64n) - 1n, 0n, '56160ed8e9dd6647ad8283accde94c458a97bd9f36c335ea2c08882158539e9d04311aa48b9f3c5411848fc91a1d50019d0b49ec063f3521449a5f66694f63a6'],
    ];
    for (const [v, r, hex] of java) expect(bytesToHex(commitmentBytes(v, r)), `commit(${v},${r})`).toBe(hex);
  });

  // retired in v2: readsChunkedCiphertext (the ciphertext is exactly 64 bytes, never chunked; see ciphertextIsExactly64Bytes)

  it('picks the requested output among several different datums, and an invalid tx without a collateral return yields nothing', () => {
    const a = datumOf(vectorsFile.vectors[0]);
    const b = datumOf(vectorsFile.vectors[1]);
    const two = bytesToHex(tx(body([inlineOutput(a), inlineOutput(b)])));
    expect(extractInlineDatum({ kind: 'tx', hex: two }, 0)).toEqual(a);
    expect(extractInlineDatum({ kind: 'tx', hex: two }, 1)).toEqual(b);
    const noCollateral = bytesToHex(tx(body([inlineOutput(a)]), false));
    expect(extractInlineDatum({ kind: 'tx', hex: noCollateral }, 1)).toBeNull();
  });

  it('rejects duplicate map keys in an output or a body rather than picking one', () => {
    const a = datumOf(vectorsFile.vectors[0]);
    const dupOutput = cat(head(5, 4), uint(0), bytes(ADDR), uint(1), uint(2_000_000),
      uint(2), array(uint(1), tag(24, bytes(a))), uint(2), array(uint(0), bytes(new Uint8Array(32))));
    expect(extractInlineDatum({ kind: 'body', hex: bytesToHex(body([dupOutput])) }, 0)).toBeNull();
    const dupBody = cat(head(5, 3), uint(0), tag(258, array(input)), uint(1), array(legacyOutput(), inlineOutput(a)), uint(1), array(legacyOutput()));
    expect(extractInlineDatum({ kind: 'body', hex: bytesToHex(dupBody) }, 1)).toBeNull();
    expect(extractInlineDatum({ kind: 'tx', hex: bytesToHex(tx(dupBody)) }, 1)).toBeNull();
  });
});
