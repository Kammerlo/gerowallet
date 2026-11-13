// src/services/cip9002/cip113NoteFormatsV4.spec.ts
//
// Format 1 (the dApp's "v4" note, plan cip-113-private-rwa-tokens docs/plans/2026-11-11-issuer-field.md, WP-48):
// `Constr 1 [C, Epk.y, ciphertext, issuer box]`, the box exactly 32 bytes. noteShape accepts it beside the three-field
// shape of every format; classifyNote reads it as format 1 when the ciphertext has a v3 width (8 bytes, or 40 with
// Ct1 below p) and the box is below p (the transfer logic refuses any other box). A three-field `Constr 1` stays
// unclassified, and four fields under any other constructor are not note-shaped.
import { describe, it, expect } from 'vitest';
import { classifyNote, commitmentBytes, noteShape } from './cip113NoteOpening';
import { bigintToBe32, FIELD_P, publicKeyY } from './confidentialNoteCipher';
import { ephemeralForTest } from './testing/cip113NoteFixtures';

const cat = (...parts: Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
};
function head(major: number, n: number): Uint8Array {
  if (n < 24) return Uint8Array.of((major << 5) | n);
  if (n < 0x100) return Uint8Array.of((major << 5) | 24, n);
  return Uint8Array.of((major << 5) | 25, n >> 8, n & 0xff);
}
const bytes = (b: Uint8Array) => cat(head(2, b.length), b);
const chunked = (b: Uint8Array) => cat(Uint8Array.of(0x5f), bytes(b.subarray(0, 5)), bytes(b.subarray(5)), Uint8Array.of(0xff));
const array = (...items: Uint8Array[]) => cat(head(4, items.length), ...items);
const indefArray = (...items: Uint8Array[]) => cat(Uint8Array.of(0x9f), ...items, Uint8Array.of(0xff));
const tag = (t: number, item: Uint8Array) => cat(head(6, t), item);

const C = commitmentBytes(5n, 7n);
const E = bigintToBe32(publicKeyY(ephemeralForTest(3)));
const CT8 = new Uint8Array(8).fill(1);
const CT40 = cat(new Uint8Array(8).fill(2), bigintToBe32(FIELD_P - 1n));
const BOX = bigintToBe32(FIELD_P - 1n);

const four = (ct: Uint8Array = CT8, box: Uint8Array = BOX) => array(bytes(C), bytes(E), bytes(ct), bytes(box));
const constr1 = (fields = four()) => tag(122, fields);

describe('noteShape: format 1 has four fields', () => {
  it('accepts Constr 1 with four byte strings and a 32-byte box, and hands the box out', () => {
    const shape = noteShape(constr1());
    expect(shape?.constructorIndex).toBe(1);
    expect(shape?.ephemeralPublicKey).toEqual(E);
    expect(shape?.ciphertext).toEqual(CT8);
    expect(shape?.issuerBox).toEqual(BOX);
  });

  it('accepts it in the general encoding, indefinite lists and chunked byte strings', () => {
    expect(noteShape(tag(102, array(head(0, 1), four())))?.constructorIndex).toBe(1);
    expect(noteShape(tag(122, indefArray(bytes(C), bytes(E), bytes(CT8), bytes(BOX))))?.issuerBox).toEqual(BOX);
    expect(noteShape(tag(122, array(bytes(C), bytes(E), bytes(CT8), chunked(BOX))))?.issuerBox).toEqual(BOX);
  });

  it('a three-field note carries no box', () => {
    expect(noteShape(tag(122, array(bytes(C), bytes(E), bytes(CT8))))?.issuerBox).toBeUndefined();
    expect(noteShape(tag(121, array(bytes(C), bytes(E), bytes(CT8))))?.issuerBox).toBeUndefined();
  });

  it('refuses four fields under any constructor but 1, a box of another width, five fields and a non-bytes box', () => {
    const cases: [string, Uint8Array][] = [
      ['Constr 0, four fields', tag(121, four())],
      ['Constr 2, four fields', tag(123, four())],
      ['Constr 7, four fields', tag(1280, four())],
      ['102 [0, four fields]', tag(102, array(head(0, 0), four()))],
      ['box 31 bytes', constr1(four(CT8, BOX.subarray(1)))],
      ['box 33 bytes', constr1(four(CT8, cat(BOX, Uint8Array.of(0))))],
      ['box empty', constr1(four(CT8, new Uint8Array(0)))],
      ['five fields', constr1(array(bytes(C), bytes(E), bytes(CT8), bytes(BOX), bytes(BOX)))],
      ['box an integer', constr1(array(bytes(C), bytes(E), bytes(CT8), head(0, 5)))],
      ['trailing byte', cat(constr1(), Uint8Array.of(0))],
    ];
    for (const [name, datum] of cases) expect(noteShape(datum), name).toBeNull();
  });
});

describe('classifyNote: format 1', () => {
  it('classifies an 8-byte and a 40-byte format-1 note as v4 (the v3 cipher plus the box)', () => {
    expect(classifyNote(constr1(four(CT8)))?.format).toBe('v4');
    expect(classifyNote(constr1(four(CT40)))?.format).toBe('v4');
    expect(classifyNote(tag(102, array(head(0, 1), four(CT40))))?.format).toBe('v4');
    expect(classifyNote(constr1(four(CT8)))?.issuerBox).toEqual(BOX);
  });

  it('does not classify a format-1 note with a width the v3 cipher does not open, Ct1 or the box at p or above', () => {
    const cases: [string, Uint8Array][] = [
      ['64-byte ciphertext', constr1(four(new Uint8Array(64)))],
      ['9-byte ciphertext', constr1(four(new Uint8Array(9)))],
      ['empty ciphertext', constr1(four(new Uint8Array(0)))],
      ['Ct1 = p', constr1(four(cat(new Uint8Array(8), bigintToBe32(FIELD_P))))],
      ['box = p', constr1(four(CT8, bigintToBe32(FIELD_P)))],
      ['box all ones', constr1(four(CT8, new Uint8Array(32).fill(0xff)))],
    ];
    for (const [name, datum] of cases) {
      expect(noteShape(datum), `${name}: still note-shaped`).not.toBeNull();
      expect(classifyNote(datum), name).toBeNull();
    }
  });

  it('never classifies an issued note in format 1 (the chain refuses a Constr 1 issue)', () => {
    const one = bigintToBe32(1n);
    for (const ct of [CT8, CT40, new Uint8Array(64)]) {
      expect(classifyNote(constr1(array(bytes(commitmentBytes(5n, 0n)), bytes(one), bytes(ct), bytes(BOX)))), `${ct.length} bytes`).toBeNull();
    }
  });

  it('leaves a three-field Constr 1 unclassified, and format 0 as it was', () => {
    expect(classifyNote(tag(122, array(bytes(C), bytes(E), bytes(CT8))))).toBeNull();
    expect(classifyNote(tag(121, array(bytes(C), bytes(E), bytes(CT8))))?.format).toBe('v3');
  });
});
