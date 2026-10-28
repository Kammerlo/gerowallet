// src/chrome/cip113NoteOpeningV3.spec.ts
//
// Transfer v3 notes (dApp plan cip-113-private-rwa-tokens docs/plans/2026-10-26-gero-v3-notes.md): Ct0 is 8 bytes on
// every output but a transfer's last, whose ciphertext is Ct0 ‖ Ct1 (40 bytes); the keystream tag is
// "cnote-note-ct-v3". Gero must open every output of the dApp's proved vectors exactly as the dApp seals it, and
// must still refuse anything that does not re-commit byte for byte. v2 notes (64 bytes) keep opening as before.
import { describe, it, expect } from 'vitest';
import { hexToBytes } from '@noble/hashes/utils.js';
import { classifyNote, noteShape, openNoteDatum } from './cip113NoteOpening';
import { beToBigint, bigintToBe32, FIELD_P, KEYSTREAM_DOMAIN_V3, keystreamV3, sharedSecretY, SUBGROUP_N } from './confidentialNoteCipher';
import v3 from './cip113NoteCipherV3.vectors.json';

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
  return Uint8Array.of((major << 5) | 25, n >> 8, n & 0xff);
}
const bytes = (b: Uint8Array) => cat(head(2, b.length), b);
const noteDatum = (c: Uint8Array, e: Uint8Array, ct: Uint8Array) => cat(Uint8Array.of(0xd8, 0x79, 0x9f), bytes(c), bytes(e), bytes(ct), Uint8Array.of(0xff));

type Case = (typeof v3.cases)[number];
type Out = Case['outputs'][number];
const keyOf = (owner: string) => hexToBytes(v3.keys[owner as keyof typeof v3.keys].sk);
const datumOf = (o: Out, ct: string = o.ciphertext) => noteDatum(hexToBytes(o.commitment), hexToBytes(o.ephPubkey), hexToBytes(ct));
const all = v3.cases.flatMap((c) => c.outputs.map((o, i) => ({ c, o, i, last: i === c.outputs.length - 1 })));
const short = all.find((x) => !x.last)!;
const long = all.find((x) => x.last)!;

describe('v3 notes open in Gero exactly as the dApp seals them', () => {
  it('uses the circuit’s v3 keystream tag', () => {
    expect(KEYSTREAM_DOMAIN_V3.toString(16)).toBe(v3.domainSeparator);
  });

  for (const { c, o, i, last } of all) {
    it(`${c.name} output ${i} (${last ? '40 bytes, balancing' : '8 bytes, derived r'})`, () => {
      expect(classifyNote(datumOf(o))?.format).toBe('v3');
      expect(openNoteDatum(datumOf(o), keyOf(o.owner))).toEqual({ kind: 'opened', v: BigInt(o.v), r: BigInt('0x' + o.r) });
    });
  }

  it('another key opens nothing: commitment-mismatch on an 8-byte note, unreadable on a 40-byte one (r is never reduced mod n)', () => {
    const other = (o: Out) => keyOf(o.owner === 'a' ? 'b' : 'a');
    expect(openNoteDatum(datumOf(short.o), other(short.o))).toEqual({ kind: 'unreadable', reason: 'commitment-mismatch' });
    expect(openNoteDatum(datumOf(long.o), other(long.o))).toMatchObject({ kind: 'unreadable' });
  });

  it('a 40-byte note whose Ct1 carries r + n is out of range: r is never reduced mod n (as the dApp and the circuit)', () => {
    const o = long.o;
    const sk = beToBigint(keyOf(o.owner));
    const epkY = BigInt('0x' + o.ephPubkey);
    const [, k1] = keystreamV3(sharedSecretY(sk, epkY)!, epkY);
    const r = BigInt('0x' + o.r);
    const ct1 = (((r + SUBGROUP_N + k1) % FIELD_P) + FIELD_P) % FIELD_P; // opens to r + n < p, which commits to the same C mod n
    const ct = cat(hexToBytes(o.ciphertext).subarray(0, 8), bigintToBe32(ct1));
    expect(openNoteDatum(datumOf(o, Buffer.from(ct).toString('hex')), keyOf(o.owner))).toEqual({ kind: 'unreadable', reason: 'out-of-range' });
  });

  it('a flipped ciphertext byte opens nothing', () => {
    for (const { o } of [short, long]) {
      const ct = hexToBytes(o.ciphertext);
      ct[0] ^= 1;
      expect(openNoteDatum(noteDatum(hexToBytes(o.commitment), hexToBytes(o.ephPubkey), ct), keyOf(o.owner))).toMatchObject({ kind: 'unreadable' });
    }
  });
});

describe('v3 classification', () => {
  const c = hexToBytes(short.o.commitment);
  const e = hexToBytes(short.o.ephPubkey);

  it('a transfer ciphertext is 8 bytes, or 40 with Ct1 below p; other widths are not notes', () => {
    expect(classifyNote(noteDatum(c, e, new Uint8Array(8)))?.format).toBe('v3');
    expect(classifyNote(noteDatum(c, e, cat(new Uint8Array(8), bigintToBe32(FIELD_P - 1n))))?.format).toBe('v3');
    expect(classifyNote(noteDatum(c, e, cat(new Uint8Array(8), bigintToBe32(FIELD_P))))).toBeNull();
    for (const n of [7, 9, 39, 41]) expect(classifyNote(noteDatum(c, e, new Uint8Array(n))), `${n} bytes`).toBeNull();
  });

  it('an issue marker (Epk.y = 1) is a note only at 64 bytes', () => {
    const one = bigintToBe32(1n);
    expect(classifyNote(noteDatum(c, one, cat(bigintToBe32(5n), bigintToBe32(0n))))?.format).toBe('v2');
    expect(classifyNote(noteDatum(c, one, bigintToBe32(5n).subarray(24)))).toBeNull();
    expect(classifyNote(noteDatum(c, one, cat(bigintToBe32(5n).subarray(24), bigintToBe32(0n))))).toBeNull();
  });

  it('a v2 note (64 bytes) still classifies as v2', () => {
    expect(classifyNote(noteDatum(c, e, cat(bigintToBe32(3n), bigintToBe32(4n))))?.format).toBe('v2');
  });

  it('noteShape ignores the ciphertext entirely: any width, but still a 64-byte valid commitment and a 32-byte key below p', () => {
    for (const n of [0, 7, 8, 39, 40, 64, 100]) expect(noteShape(noteDatum(c, e, new Uint8Array(n))), `${n} bytes`).not.toBeNull();
    const offCurve = c.slice();
    offCurve[63] ^= 1;
    expect(noteShape(noteDatum(offCurve, e, new Uint8Array(8)))).toBeNull();
    expect(noteShape(noteDatum(c.subarray(1), e, new Uint8Array(8)))).toBeNull();
    expect(noteShape(noteDatum(c, e.subarray(1), new Uint8Array(8)))).toBeNull();
    expect(noteShape(noteDatum(c, bigintToBe32(FIELD_P), new Uint8Array(8)))).toBeNull();
    expect(noteShape(Uint8Array.of(0xd8, 0x79, 0x80))).toBeNull();
  });
});
