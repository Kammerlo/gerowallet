// src/services/cip9002/cip113NoteOpeningV4.spec.ts
//
// Format 1 notes (the dApp's v4; plan cip-113-private-rwa-tokens docs/plans/2026-11-11-issuer-field.md, WP-48) open in
// Gero exactly as the dApp seals them, against the dApp's own vectors (`cip113NoteCipherV4.vectors.json`, a copy of the
// dApp's `frontend/src/lib/__fixtures__/note-cipher-v4.json`, written by `zk/scripts/vectors_v4.mjs`):
//  - the holder opens a format-1 note with its key, exactly as a v3 note (the box changes nothing for the holder);
//  - the issuer's key agreement y(sk_I·Epk) removes the box's pad and gives the holder's S.y, which opens the note
//    (`openNoteAsIssuer`): that, and nothing weaker, is what the issuer scope of key use rests on;
//  - a wrong issuer key, a tampered box and a note with no box open nothing.
// Cases with issuer access off carry no box and stay format 0 (Constr 0, three fields).
import { describe, it, expect } from 'vitest';
import { hexToBytes } from '@noble/hashes/utils.js';
import { classifyNote, openNoteAsIssuer, openNoteDatum } from './cip113NoteOpening';
import { beToBigint, bigintToBe32, FIELD_P, ISSUER_BOX_DOMAIN, KEYSTREAM_DOMAIN_V3, sharedSecretY } from './confidentialNoteCipher';
import { noteDatumBytes, noteDatumV4Bytes, sealV4ForTest } from './testing/cip113NoteFixtures';
import v4 from './cip113NoteCipherV4.vectors.json';

type Case = (typeof v4.cases)[number];
type Out = Case['outputs'][number];
/** The box of an output, or undefined where the case had issuer access off (the vectors write "" then). */
const boxOf = (o: Out): string | undefined => (o.issuerBox === '' ? undefined : o.issuerBox);
const keyOf = (owner: string) => hexToBytes(v4.keys[owner as keyof typeof v4.keys].sk);
const ISSUER_SK = beToBigint(hexToBytes(v4.issuer.sk));
const ISSUER_PK_Y = BigInt('0x' + v4.issuer.pkY);

/** The note datum as the chain holds it: format 1 with the box when the case had issuer access on, format 0 without. */
function datumOf(o: Out, box: string | undefined = boxOf(o)): Uint8Array {
  const [c, e, ct] = [hexToBytes(o.commitment), hexToBytes(o.ephPubkey), hexToBytes(o.ciphertext)];
  return box === undefined ? noteDatumBytes(c, e, ct) : noteDatumV4Bytes(c, e, ct, hexToBytes(box));
}
/** What the issuer's wallet answers for the note's Epk: y(sk_I·Epk). */
const issuerAnswer = (o: Out, sk = ISSUER_SK) => sharedSecretY(sk, BigInt('0x' + o.ephPubkey))!;

const all = v4.cases.flatMap((c) => (c.outputs as Out[]).map((o, i) => ({ c, o, i, last: o.ciphertext.length === 80 })));
const boxed = all.filter((x) => boxOf(x.o) !== undefined);
const unboxed = all.filter((x) => boxOf(x.o) === undefined);

describe('format 1 notes open in Gero exactly as the dApp seals them', () => {
  it('the vectors cover issuer access on and off, 8- and 40-byte notes', () => {
    expect(boxed.length).toBeGreaterThan(0);
    expect(unboxed.length).toBeGreaterThan(0);
    expect(new Set(boxed.map((x) => x.o.ciphertext.length / 2))).toEqual(new Set([8, 40]));
  });

  it('uses the circuit’s domain tags: "cnote-note-ct-v3" for the keystream, "cnote-issuer-box" for the box', () => {
    expect(KEYSTREAM_DOMAIN_V3.toString(16)).toBe(v4.domainSeparator);
    expect(ISSUER_BOX_DOMAIN.toString(16)).toBe(v4.issuerDomainSeparator);
  });

  for (const { c, o, i, last } of all) {
    const label = `${c.name} output ${i} (${last ? '40 bytes' : '8 bytes'}, ${boxOf(o) ? 'format 1' : 'format 0'})`;

    it(`${label}: the holder opens it`, () => {
      expect(classifyNote(datumOf(o))?.format).toBe(boxOf(o) ? 'v4' : 'v3');
      expect(openNoteDatum(datumOf(o), keyOf(o.owner))).toEqual({ kind: 'opened', v: BigInt(o.v), r: BigInt('0x' + o.r) });
    });

    if (boxOf(o)) {
      it(`${label}: the issuer opens it from the box`, () => {
        const note = classifyNote(datumOf(o))!;
        expect(openNoteAsIssuer(note, issuerAnswer(o))).toEqual({ kind: 'opened', v: BigInt(o.v), r: BigInt('0x' + o.r) });
      });

      it(`${label}: the test sealer reproduces the dApp's ciphertext and box from e`, () => {
        const sealed = sealV4ForTest(BigInt(o.v), BigInt('0x' + o.pkY), BigInt('0x' + o.e), last ? BigInt('0x' + o.r) : null, ISSUER_PK_Y);
        expect(Buffer.from(sealed.ciphertext).toString('hex')).toBe(o.ciphertext);
        expect(Buffer.from(sealed.box).toString('hex')).toBe(o.issuerBox);
      });
    }
  }
});

describe('opening as the issuer refuses everything else', () => {
  it('another key agreement opens nothing (a holder’s key, a stranger’s key)', () => {
    for (const { o } of boxed) {
      const note = classifyNote(datumOf(o))!;
      for (const owner of ['a', 'b', 'c', 's']) {
        expect(openNoteAsIssuer(note, issuerAnswer(o, beToBigint(keyOf(owner)))), `${owner}`).toMatchObject({ kind: 'unreadable' });
      }
      expect(openNoteAsIssuer(note, issuerAnswer(o) ^ 1n)).toMatchObject({ kind: 'unreadable' });
    }
  });

  it('a tampered box opens nothing for the issuer; the holder, who does not read the box, still opens the note', () => {
    for (const { o } of boxed) {
      const box = BigInt('0x' + boxOf(o)!);
      for (const tampered of [(box + 1n) % FIELD_P, (box + FIELD_P - 1n) % FIELD_P, box ^ (1n << 200n)]) {
        const hex = Buffer.from(bigintToBe32(tampered)).toString('hex');
        const note = classifyNote(datumOf(o, hex));
        expect(note, 'still a note').not.toBeNull();
        expect(openNoteAsIssuer(note!, issuerAnswer(o))).toMatchObject({ kind: 'unreadable' });
        expect(openNoteDatum(datumOf(o, hex), keyOf(o.owner))).toMatchObject({ kind: 'opened' });
      }
    }
  });

  it('a box that seals another S.y opens nothing', () => {
    const { o, last } = boxed[0];
    const lying = sealV4ForTest(BigInt(o.v), BigInt('0x' + o.pkY), BigInt('0x' + o.e), last ? BigInt('0x' + o.r) : null, ISSUER_PK_Y, { boxSY: 12345n });
    expect(openNoteAsIssuer(classifyNote(lying.datum)!, issuerAnswer(o))).toMatchObject({ kind: 'unreadable' });
  });

  it('a format-0 note has no box: the issuer’s answer opens nothing, even the holder’s own S.y', () => {
    for (const { o } of unboxed) {
      const note = classifyNote(datumOf(o))!;
      expect(note.format).toBe('v3');
      expect(openNoteAsIssuer(note, issuerAnswer(o))).toMatchObject({ kind: 'unreadable' });
      expect(openNoteAsIssuer(note, issuerAnswer(o, beToBigint(keyOf(o.owner))))).toMatchObject({ kind: 'unreadable' });
    }
  });
});
