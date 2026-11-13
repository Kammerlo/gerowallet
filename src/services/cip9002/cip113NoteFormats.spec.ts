// src/chrome/cip113NoteFormats.spec.ts
//
// The note datum's constructor index is its format (notes CIP §2; dApp plan cip-113-private-rwa-tokens
// docs/plans/2026-11-04-neutral-viewing-purpose-and-gero-gaps.md): `Constr k [C, Epk.y, ct]`, `k = 0` the format Gero
// knows, later formats `k = 1, 2, …`. noteShape answers for every `k`, in each of Plutus's encodings of a constructor
// (tags 121–127 for 0–6, 1280–1400 for 7–127, tag 102 `[k, fields]` for any), because scoping and the signing checks
// must recognise a note they cannot read. classifyNote opens only `k = 0`: anything else is unreadable, never a note
// of the known format.
import { describe, it, expect } from 'vitest';
import { classifyNote, commitmentBytes, noteShape } from './cip113NoteOpening';
import { bigintToBe32, publicKeyY } from './confidentialNoteCipher';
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
const array = (...items: Uint8Array[]) => cat(head(4, items.length), ...items);
const indefArray = (...items: Uint8Array[]) => cat(Uint8Array.of(0x9f), ...items, Uint8Array.of(0xff));
const tag = (t: number, item: Uint8Array) => cat(head(6, t), item);

const C = commitmentBytes(5n, 7n);
const E = bigintToBe32(publicKeyY(ephemeralForTest(3)));
const CT = new Uint8Array(8).fill(1);
const FIELDS = array(bytes(C), bytes(E), bytes(CT));

/** Plutus's compact constructor tag for `k` (0–127). */
const compactTag = (k: number) => (k <= 6 ? 121 + k : 1280 + k - 7);
const constr = (k: number, fields = FIELDS) => tag(compactTag(k), fields);
const general = (k: number, fields = FIELDS) => tag(102, array(head(0, k), fields));

describe('noteShape: every format', () => {
  it('reads the constructor index from the compact tags: 0, 1, 6, 7 and 127', () => {
    for (const [t, k] of [[121, 0], [122, 1], [127, 6], [1280, 7], [1400, 127]]) {
      const shape = noteShape(tag(t, FIELDS));
      expect(shape?.constructorIndex, `tag ${t}`).toBe(k);
      expect(shape?.ephemeralPublicKey, `tag ${t}`).toEqual(E);
    }
  });

  it('reads the general form, tag 102 [k, fields], as k: [0, …] is format 0, as the validator sees it', () => {
    expect(noteShape(general(0))?.constructorIndex).toBe(0);
    expect(noteShape(general(3))?.constructorIndex).toBe(3);
    expect(noteShape(general(200))?.constructorIndex).toBe(200);
    expect(noteShape(tag(102, indefArray(head(0, 9), indefArray(bytes(C), bytes(E), bytes(CT)))))?.constructorIndex).toBe(9);
  });

  it('is still strict about the fields and the framing in every encoding', () => {
    const offCurve = C.slice();
    offCurve[63] ^= 1;
    const cases: [string, Uint8Array][] = [
      ['tag 120', tag(120, FIELDS)],
      ['tag 128', tag(128, FIELDS)],
      ['tag 1279', tag(1279, FIELDS)],
      ['tag 1401', tag(1401, FIELDS)],
      ['k 7, two fields', constr(7, array(bytes(C), bytes(E)))],
      ['k 7, off-curve C', constr(7, array(bytes(offCurve), bytes(E), bytes(CT)))],
      ['102 without fields', tag(102, array(head(0, 1)))],
      ['102 with a third item', tag(102, array(head(0, 1), FIELDS, head(0, 0)))],
      ['102 with a negative index', tag(102, array(head(1, 0), FIELDS))],
      ['102 with fields not a list', tag(102, array(head(0, 1), bytes(C)))],
      ['102, trailing byte', cat(general(1), Uint8Array.of(0))],
    ];
    for (const [name, datum] of cases) expect(noteShape(datum), name).toBeNull();
  });
});

describe('classifyNote: format 0 only', () => {
  it('classifies format 0 in its compact and its general encoding', () => {
    expect(classifyNote(constr(0))?.format).toBe('v3');
    expect(classifyNote(general(0))?.format).toBe('v3');
  });

  it('does not classify any other format, however well-formed', () => {
    for (const k of [1, 6, 7, 127]) expect(classifyNote(constr(k)), `k ${k}`).toBeNull();
    for (const k of [1, 200]) expect(classifyNote(general(k)), `102 [${k}, …]`).toBeNull();
  });
});
