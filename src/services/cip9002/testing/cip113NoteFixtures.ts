// src/chrome/testing/cip113NoteFixtures.ts
//
// Test support only (never imported by production code): v2 and v3 confidential notes sealed the way
// the dApp's noteCipher.ts seals them, built from the production cipher primitives, so a spec can
// choose every byte of a note datum (Constr 0 [C, Epk.y, ciphertext]: 64/32/64 bytes in v2; in v3 the
// ciphertext is Ct0, 8 bytes, or Ct0 ‖ Ct1, 40 bytes, on a transfer's balancing note; format 1 (v4) is
// Constr 1 [C, Epk.y, v3 ciphertext, issuer box (32 bytes)]).
import { jubjub } from '@noble/curves/misc';
import { bytesToHex } from '@noble/hashes/utils.js';
import { commitmentBytes } from '@/services/cip9002/cip113NoteOpening';
import {
  beToBigint,
  bigintToBe32,
  FIELD_P,
  ISSUE_MARKER_Y,
  keystream,
  keystreamV3,
  pointFromY,
  poseidonPermute,
  publicKeyY,
  SUBGROUP_N,
} from '@/services/cip9002/confidentialNoteCipher';

const mod = (x: bigint) => ((x % FIELD_P) + FIELD_P) % FIELD_P;

/** A deterministic viewing scalar in [1, n), 32 bytes big-endian, from a small seed. */
export function viewingKeyForTest(seed: number): Uint8Array {
  return bigintToBe32((BigInt(seed) * 0x9e3779b97f4a7c15f39cc0605cedc834n + 12345n) % (SUBGROUP_N - 1n) + 1n);
}

/** PK.y of a viewing scalar (32 bytes big-endian). */
export const publicKeyYOf = (sk: Uint8Array): bigint => publicKeyY(beToBigint(sk));

/** A deterministic ephemeral scalar in [1, n) from a small seed (distinct stream from the viewing keys). */
export const ephemeralForTest = (seed: number): bigint =>
  (BigInt(seed) * 0xc2b2ae3d27d4eb4fn + 987654321n) % (SUBGROUP_N - 1n) + 1n;

/** CBOR byte string (definite) of up to 65535 bytes. */
export function cborBytes(b: Uint8Array): Uint8Array {
  const head = b.length < 24 ? [0x40 + b.length] : b.length < 256 ? [0x58, b.length] : [0x59, b.length >> 8, b.length & 0xff];
  return Uint8Array.of(...head, ...b);
}

/** `Constr 0 [C, Epk.y, ciphertext]` with every field exactly as given (definite CBOR). */
export function noteDatumBytes(c: Uint8Array, epk: Uint8Array, ct: Uint8Array): Uint8Array {
  const parts = [Uint8Array.of(0xd8, 0x79, 0x83), cborBytes(c), cborBytes(epk), cborBytes(ct)];
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
}

export interface SealedNote {
  commitment: Uint8Array;
  epkY: Uint8Array;
  ciphertext: Uint8Array;
  datum: Uint8Array;
}

/**
 * Seal (v, r) to the viewing key published as `pkY` with ephemeral scalar `e`:
 * Epk = e·G, S = e·PK, Ct = (v, r) + Poseidon keystream. `commitTo` commits to other values than
 * the ciphertext opens to (a lying note).
 */
export function sealV2ForTest(v: bigint, r: bigint, pkY: bigint, e: bigint, commitTo?: [bigint, bigint]): SealedNote {
  const pk = pointFromY(pkY);
  if (!pk) throw new Error('sealV2ForTest: pkY is not a usable viewing key');
  const epkY = publicKeyY(e);
  const sY = pk.multiply(e).toAffine().y;
  const [k0, k1] = keystream(sY, epkY);
  const ciphertext = new Uint8Array(64);
  ciphertext.set(bigintToBe32(mod(v + k0)), 0);
  ciphertext.set(bigintToBe32(mod(r + k1)), 32);
  const commitment = commitmentBytes(...(commitTo ?? [v, r]));
  const epk = bigintToBe32(epkY);
  return { commitment, epkY: epk, ciphertext, datum: noteDatumBytes(commitment, epk, ciphertext) };
}

/**
 * Seal amount v as a v3 note to `pkY` with ephemeral scalar `e`: Ct0 = (v + (k0 mod 2^64)) mod 2^64; with
 * `balancingR` null an ordinary note (8 bytes, r = k1 mod n), else a balancing note carrying Ct1 = r + k1 (40 bytes).
 * `commitTo` commits to other values than the ciphertext opens to (a lying note).
 */
export function sealV3ForTest(v: bigint, pkY: bigint, e: bigint, balancingR: bigint | null, commitTo?: [bigint, bigint]): SealedNote & { r: bigint } {
  const pk = pointFromY(pkY);
  if (!pk) throw new Error('sealV3ForTest: pkY is not a usable viewing key');
  const epkY = publicKeyY(e);
  const sY = pk.multiply(e).toAffine().y;
  const [k0, k1] = keystreamV3(sY, epkY);
  const m64 = (1n << 64n) - 1n;
  const ct0 = bigintToBe32((v + (k0 & m64)) & m64).subarray(24);
  const r = balancingR ?? k1 % SUBGROUP_N;
  const ciphertext = balancingR === null ? Uint8Array.from(ct0) : Uint8Array.from([...ct0, ...bigintToBe32(mod(balancingR + k1))]);
  const commitment = commitmentBytes(...(commitTo ?? [v, r]));
  const epk = bigintToBe32(epkY);
  return { commitment, epkY: epk, ciphertext, datum: noteDatumBytes(commitment, epk, ciphertext), r };
}

/**
 * Seal amount v as a v3 note to a known holder's S.y (`sY`, e.g. the answer a wallet gives for `epkY`) under the
 * ephemeral key `epkY` (32 bytes big-endian): the same ciphertext as {@link sealV3ForTest}, without needing e or the
 * holder's key. With `balancingR` null an ordinary note (8 bytes, r = k1 mod n), else a balancing note (40 bytes).
 * Returns the parts and the finished `Constr 0` datum.
 */
export function sealV3WithSecretForTest(v: bigint, sY: bigint, epkY: Uint8Array, balancingR: bigint | null): SealedNote & { r: bigint } {
  const epk = Uint8Array.from(epkY);
  const [k0, k1] = keystreamV3(sY, beToBigint(epk));
  const m64 = (1n << 64n) - 1n;
  const ct0 = bigintToBe32((v + (k0 & m64)) & m64).subarray(24);
  const r = balancingR ?? k1 % SUBGROUP_N;
  const ciphertext = balancingR === null ? Uint8Array.from(ct0) : Uint8Array.from([...ct0, ...bigintToBe32(mod(balancingR + k1))]);
  const commitment = commitmentBytes(v, r);
  return { commitment, epkY: epk, ciphertext, datum: noteDatumBytes(commitment, epk, ciphertext), r };
}

/** `Constr 1 [C, Epk.y, ciphertext, issuer box]`: a format-1 (v4) note datum, every field exactly as given. */
export function noteDatumV4Bytes(c: Uint8Array, epk: Uint8Array, ct: Uint8Array, box: Uint8Array): Uint8Array {
  const parts = [Uint8Array.of(0xd8, 0x7a, 0x84), cborBytes(c), cborBytes(epk), cborBytes(ct), cborBytes(box)];
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
}

/** "cnote-issuer-box" as a field element, computed here independently of the production constant. */
const ISSUER_DS_FOR_TEST = BigInt('0x' + Buffer.from('cnote-issuer-box', 'ascii').toString('hex'));

/**
 * Seal amount v as a format-1 (v4) note: the v3 note of {@link sealV3ForTest} plus the issuer box sealed under the same
 * e to the issuer key `issuerPkY`, box = S.y + Poseidon([DS_I, y(e·PK_I), Epk.y])[1] mod p (the dApp's
 * `noteCipher.ts#sealIssuerBox`). `boxSY` seals another S.y than the holder's (a box that lies).
 */
export function sealV4ForTest(
  v: bigint,
  pkY: bigint,
  e: bigint,
  balancingR: bigint | null,
  issuerPkY: bigint,
  opts: { commitTo?: [bigint, bigint]; boxSY?: bigint } = {},
): SealedNote & { r: bigint; box: Uint8Array } {
  const v3 = sealV3ForTest(v, pkY, e, balancingR, opts.commitTo);
  const pk = pointFromY(pkY)!;
  const pkI = pointFromY(issuerPkY);
  if (!pkI) throw new Error('sealV4ForTest: issuerPkY is not a usable key');
  const sY = opts.boxSY ?? pk.multiply(e).toAffine().y;
  const pad = poseidonPermute([ISSUER_DS_FOR_TEST, pkI.multiply(e).toAffine().y, beToBigint(v3.epkY)])[1];
  const box = bigintToBe32(mod(sY + pad));
  return { ...v3, box, datum: noteDatumV4Bytes(v3.commitment, v3.epkY, v3.ciphertext, box) };
}

/** An issued note: Epk.y = 1 (the plaintext marker), ciphertext = v ‖ 0, opens with any key. */
export function issuedNoteForTest(v: bigint): SealedNote {
  const commitment = commitmentBytes(v, 0n);
  const epk = bigintToBe32(ISSUE_MARKER_Y);
  const ciphertext = new Uint8Array(64);
  ciphertext.set(bigintToBe32(v), 0);
  return { commitment, epkY: epk, ciphertext, datum: noteDatumBytes(commitment, epk, ciphertext) };
}

export const hexOf = bytesToHex;

const D = 19257038036680949359750312669786877991949435402254120286184196891950884077233n;
function powmod(b: bigint, e: bigint): bigint {
  let r = 1n;
  b = mod(b);
  while (e > 0n) { if (e & 1n) r = (r * b) % FIELD_P; b = (b * b) % FIELD_P; e >>= 1n; }
  return r;
}

/**
 * A Jubjub point with this y WITHOUT the subgroup or identity checks `pointFromY` applies (so a torsion or
 * mixed-order point comes back too), or null when y has no curve point. Test-only independent decompression.
 */
export function curvePointFromY(y: bigint): ReturnType<typeof jubjub.Point.fromAffine> | null {
  const y2 = mod(y * y);
  const x2 = mod((y2 - 1n) * powmod(D * y2 + 1n, FIELD_P - 2n));
  if (x2 !== 0n && powmod(x2, (FIELD_P - 1n) / 2n) !== 1n) return null;
  // Tonelli–Shanks (p − 1 = 2^32 · q).
  let q = FIELD_P - 1n; let s = 0n;
  while ((q & 1n) === 0n) { q >>= 1n; s++; }
  let z = 2n;
  while (powmod(z, (FIELD_P - 1n) / 2n) !== FIELD_P - 1n) z++;
  let m = s; let c = powmod(z, q); let t = powmod(x2, q); let r = powmod(x2, (q + 1n) / 2n);
  while (t !== 1n && t !== 0n) {
    let i = 0n; let t2 = t;
    while (t2 !== 1n) { t2 = (t2 * t2) % FIELD_P; i++; }
    const b = powmod(c, 1n << (m - i - 1n));
    m = i; c = (b * b) % FIELD_P; t = (t * c) % FIELD_P; r = (r * b) % FIELD_P;
  }
  try {
    const pt = jubjub.Point.fromAffine({ x: r, y });
    pt.assertValidity();
    return pt;
  } catch {
    return null;
  }
}
