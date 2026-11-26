// src/chrome/confidentialNoteCipher.spec.ts
//
// Gero's v2 note cipher must be byte-identical to the dApp's (frontend noteCipher.ts) and to the
// circuit. Pinned here against the dApp's own vectors (cip113NoteCipher.vectors.json, from
// the notes CIP's reference implementation) and the Poseidon reference output (poseidon_bls12381_t3.json).
import { describe, it, expect } from 'vitest';
import { hexToBytes } from '@noble/hashes/utils.js';
import {
  beToBigint,
  bigintToBe32,
  FIELD_P,
  ISSUE_MARKER_Y,
  KEYSTREAM_DOMAIN,
  keystream,
  pointFromY,
  POSEIDON_PERM012,
  poseidonPermute,
  publicKeyY,
  sharedSecretY,
  SUBGROUP_N,
} from './confidentialNoteCipher';
import { SMALL_ORDER_POINTS } from '../cip9001/encryptionKeys';
import { commitmentBytes, openNote, classifyNote } from './cip113NoteOpening';
import { curvePointFromY } from './testing/cip113NoteFixtures';
import cipherVectors from './cip113NoteCipher.vectors.json';

const big = (hex: string) => BigInt(`0x${hex}`);
const hex32 = (x: bigint) => Buffer.from(bigintToBe32(x)).toString('hex');
const { vectors } = cipherVectors;

describe('Poseidon (BLS12-381 Fr, t = 3)', () => {
  it('poseidonPermute([0, 1, 2]) is the published reference output', () => {
    expect(poseidonPermute([0n, 1n, 2n])).toEqual([...POSEIDON_PERM012]);
  });

  it('the keystream domain separator is "cnote-note-ct-v1" as a field element', () => {
    expect(hex32(KEYSTREAM_DOMAIN)).toBe(`${'00'.repeat(16)}${cipherVectors.domainSeparator}`);
  });
});

describe('the dApp note-cipher vectors', () => {
  it('has the pinned vectors', () => {
    expect(vectors.length).toBeGreaterThanOrEqual(3);
  });

  for (const v of vectors) {
    it(`${v.name}: publicKeyY(sk) = PK.y, and the sealing reproduces S.y, k0, k1, ct0, ct1`, () => {
      const sk = big(v.sk);
      expect(hex32(publicKeyY(sk))).toBe(v.pkY);
      expect(hex32(publicKeyY(big(v.e)))).toBe(v.epkY);
      // The sender's side (e·PK) and the wallet's side (sk·Epk) agree on S.y.
      const senderS = pointFromY(big(v.pkY))!.multiply(big(v.e)).toAffine().y;
      const walletS = sharedSecretY(sk, big(v.epkY));
      expect(hex32(senderS)).toBe(v.sY);
      expect(walletS !== null && hex32(walletS)).toBe(v.sY);
      const [k0, k1] = keystream(big(v.sY), big(v.epkY));
      expect(hex32(k0)).toBe(v.k0);
      expect(hex32(k1)).toBe(v.k1);
      const ct0 = (BigInt(v.v) + k0) % FIELD_P;
      const ct1 = (big(v.r) + k1) % FIELD_P;
      expect(hex32(ct0)).toBe(v.ct0);
      expect(hex32(ct1)).toBe(v.ct1);
      expect(v.datum.ciphertext).toBe(v.ct0 + v.ct1);
      expect(v.datum.ephPubkey).toBe(v.epkY);
    });

    it(`${v.name}: the datum opens back to (v, r) with sk and commits to C`, () => {
      expect(Buffer.from(commitmentBytes(BigInt(v.v), big(v.r))).toString('hex')).toBe(v.commitment);
      const note = classifyNote(hexToBytes(`d8799f5840${v.commitment}5820${v.datum.ephPubkey}5840${v.datum.ciphertext}ff`));
      expect(note).not.toBeNull();
      expect(openNote(note!, hexToBytes(v.sk))).toEqual({ kind: 'opened', v: BigInt(v.v), r: big(v.r) });
    });
  }
});

describe('pointFromY', () => {
  it('returns the subgroup point for a real key, whose y it is', () => {
    for (const v of vectors) {
      const p = pointFromY(big(v.pkY));
      expect(p, v.name).not.toBeNull();
      expect(hex32(p!.toAffine().y)).toBe(v.pkY);
      expect(p!.isTorsionFree()).toBe(true);
    }
  });

  it('refuses every small-order y, including the identity (the issue marker)', () => {
    expect(pointFromY(big(vectors[0].pkY))).not.toBeNull(); // control
    for (const y of SMALL_ORDER_POINTS) expect(pointFromY(big(y)), y).toBeNull();
    expect(pointFromY(ISSUE_MARKER_Y)).toBeNull();
  });

  it('refuses y ≥ p and negative y', () => {
    expect(pointFromY(big(vectors[0].pkY))).not.toBeNull(); // control
    for (const y of [FIELD_P, FIELD_P + 1n, (1n << 256n) - 1n, -1n]) expect(pointFromY(y), String(y)).toBeNull();
  });

  it('refuses a y with no point on the curve', () => {
    expect(pointFromY(big(vectors[0].pkY))).not.toBeNull(); // control
    let found = 0;
    for (let y = 2n; found < 3 && y < 200n; y++) {
      if (SMALL_ORDER_POINTS.has(hex32(y))) continue;
      // y has no curve point exactly when the quotient (y² − 1) / (d·y² + 1) is a non-residue.
      if (pointFromY(y) === null) found++;
    }
    expect(found).toBe(3);
  });

  it('refuses a mixed-order point: a subgroup point plus a torsion point', () => {
    const v = vectors[0];
    const p = pointFromY(big(v.pkY))!;
    // The order-8 point whose y is in SMALL_ORDER_POINTS, rebuilt from its y.
    const torsionY = [...SMALL_ORDER_POINTS].map(big).find((y) => y !== 0n && y !== 1n && y !== FIELD_P - 1n)!;
    const t = curvePointFromY(torsionY)!;
    expect(t.isTorsionFree()).toBe(false);
    const mixed = p.add(t).toAffine().y;
    expect(pointFromY(mixed)).toBeNull();
  });

  it('is the identity on both signs of x: sk·(−Epk) has the same y as sk·Epk', () => {
    const v = vectors[1];
    const epk = pointFromY(big(v.epkY))!;
    const sk = big(v.sk);
    expect(epk.negate().multiply(sk).toAffine().y).toBe(epk.multiply(sk).toAffine().y);
  });
});

describe('sharedSecretY / publicKeyY', () => {
  it('sharedSecretY refuses an unusable Epk (and gives S.y for a usable one)', () => {
    const v = vectors[0];
    expect(sharedSecretY(big(v.sk), big(v.epkY))).not.toBeNull(); // control
    for (const y of [...SMALL_ORDER_POINTS].map(big)) expect(sharedSecretY(big(v.sk), y), String(y)).toBeNull();
    expect(sharedSecretY(big(v.sk), FIELD_P)).toBeNull();
  });

  it('publicKeyY(sk) agrees with the vectors and is below p; the subgroup order is Jubjub\'s', () => {
    for (const v of vectors) expect(publicKeyY(big(v.sk))).toBe(big(v.pkY));
    expect(SUBGROUP_N).toBe(6554484396890773809930967563523245729705921265872317281365359162392183254199n);
    expect(beToBigint(bigintToBe32(SUBGROUP_N))).toBe(SUBGROUP_N);
  });
});
