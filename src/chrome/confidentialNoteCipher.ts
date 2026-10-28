/**
 * The Confidential Note Token's note cipher, as the wallet needs it — v2 (dApp plan
 * cip-113-private-rwa-tokens `docs/plans/2026-10-19-verifiable-note-encryption.md`) and v3
 * (`docs/plans/2026-10-24-multi-input-multi-output-send.md`; Gero's side: `docs/plans/2026-10-26-gero-v3-notes.md`):
 *
 *   viewing key   sk ∈ [1, n), PK = sk·G on Jubjub, published as PK.y (32 bytes, big-endian)
 *   a note        Epk = e·G (its y in the datum), S = e·PK, (k0, k1) = Poseidon(DS, S.y, Epk.y)[1..2],
 *                 ciphertext Ct0 = v + k0, Ct1 = r + k1 (mod p, the BLS12-381 scalar field)
 *   the wallet    S.y = y(sk·Epk) — the only thing it hands a page; the page subtracts the keystream
 *                 and checks v·G + r·H against the commitment. The dApp's transfer proof shows the
 *                 chain each ciphertext decrypts to its commitment, so an honest wallet always can.
 *
 *
 * v3 keeps the key exchange and the Poseidon keystream, under the tag "cnote-note-ct-v3", and changes the ciphertext:
 * Ct0 = (v + (k0 mod 2^64)) mod 2^64 (8 bytes); the blinding is derived, r = k1 mod n, except on a transfer's last
 * (balancing) note, which also carries Ct1 = r + k1 mod p (Ct0 ‖ Ct1, 40 bytes). The opening is in
 * cip113NoteOpening.ts#openNote.
 *
 * Only y coordinates cross any boundary: sk·(±Epk) has the same y, so the sign of x never matters.
 * Byte-identical to the dApp's `frontend/src/lib/noteCipher.ts` and `poseidon.ts`; the shared vectors
 * (`cip113NoteCipher.vectors.json`, written by the dApp's `zk/scripts/vectors_v2.mjs`) pin it, and the
 * Poseidon parameters (`poseidon_bls12381_t3.json`, ZeroJ's `PoseidonParamsBLS12_381T3`) are the same
 * file the circuit's template was generated from.
 *
 * Pure: no chrome APIs, no logging.
 */
import { jubjub } from '@noble/curves/misc';
import params from '@/chrome/poseidon_bls12381_t3.json';

const Point = jubjub.Point;
type JubjubPoint = InstanceType<typeof Point>;

/** The BLS12-381 scalar field p = Jubjub's base field. Every datum value is below it. */
export const FIELD_P: bigint = BigInt(params.p);
/** The prime order n of the subgroup G generates. */
export const SUBGROUP_N: bigint = Point.Fn.ORDER;
const D = 19257038036680949359750312669786877991949435402254120286184196891950884077233n;
/** "cnote-note-ct-v1" as a field element: the keystream's domain separator. */
export const KEYSTREAM_DOMAIN = BigInt('0x' + Array.from(new TextEncoder().encode('cnote-note-ct-v1'), (b) => b.toString(16).padStart(2, '0')).join(''));
/** "cnote-note-ct-v3" as a field element: the v3 keystream's domain separator. */
export const KEYSTREAM_DOMAIN_V3 = BigInt('0x' + Array.from(new TextEncoder().encode('cnote-note-ct-v3'), (b) => b.toString(16).padStart(2, '0')).join(''));
/** Epk.y of an issued note: the identity point (0, 1). Never a real ephemeral key. */
export const ISSUE_MARKER_Y = 1n;

const C: bigint[] = params.roundConstants.map((x: string) => BigInt(x));
const M: bigint[] = params.mds.map((x: string) => BigInt(x));
const RF: number = params.roundsFull;
const RP: number = params.roundsPartial;

const mod = (x: bigint, m: bigint = FIELD_P) => ((x % m) + m) % m;

/** The Poseidon permutation over BLS12-381 Fr (t = 3, alpha = 5, 8 full + 57 partial rounds). */
export function poseidonPermute(input: readonly [bigint, bigint, bigint]): [bigint, bigint, bigint] {
  const pow5 = (x: bigint) => {
    const x2 = (x * x) % FIELD_P;
    return (((x2 * x2) % FIELD_P) * x) % FIELD_P;
  };
  let s = input.map((x) => mod(x));
  for (let r = 0; r < RF + RP; r++) {
    s = s.map((x, i) => mod(x + C[r * 3 + i]));
    const full = r < RF / 2 || r >= RF / 2 + RP;
    s = s.map((x, i) => (full || i === 0 ? pow5(x) : x));
    s = [0, 1, 2].map((i) => mod(M[i * 3] * s[0] + M[i * 3 + 1] * s[1] + M[i * 3 + 2] * s[2]));
  }
  return [s[0], s[1], s[2]];
}

/** The published reference output for permute([0, 1, 2]). */
export const POSEIDON_PERM012: readonly bigint[] = params.perm012.map((x: string) => BigInt(x));

export function keystream(sY: bigint, epkY: bigint): [bigint, bigint] {
  const [, k0, k1] = poseidonPermute([KEYSTREAM_DOMAIN, mod(sY), mod(epkY)]);
  return [k0, k1];
}

/** The v3 keystream: the same permutation under the v3 tag. */
export function keystreamV3(sY: bigint, epkY: bigint): [bigint, bigint] {
  const [, k0, k1] = poseidonPermute([KEYSTREAM_DOMAIN_V3, mod(sY), mod(epkY)]);
  return [k0, k1];
}

function powmod(b: bigint, e: bigint): bigint {
  let r = 1n;
  b = mod(b);
  while (e > 0n) {
    if (e & 1n) r = (r * b) % FIELD_P;
    b = (b * b) % FIELD_P;
    e >>= 1n;
  }
  return r;
}

/** Tonelli–Shanks in Fr (p − 1 = 2^32 · q), or null for a non-residue. */
function sqrtMod(a: bigint): bigint | null {
  if (a === 0n) return 0n;
  if (powmod(a, (FIELD_P - 1n) / 2n) !== 1n) return null;
  let q = FIELD_P - 1n;
  let s = 0n;
  while ((q & 1n) === 0n) {
    q >>= 1n;
    s++;
  }
  let z = 2n;
  while (powmod(z, (FIELD_P - 1n) / 2n) !== FIELD_P - 1n) z++;
  let m = s;
  let c = powmod(z, q);
  let t = powmod(a, q);
  let r = powmod(a, (q + 1n) / 2n);
  while (t !== 1n) {
    let i = 0n;
    let t2 = t;
    while (t2 !== 1n) {
      t2 = (t2 * t2) % FIELD_P;
      i++;
    }
    const b = powmod(c, 1n << (m - i - 1n));
    m = i;
    c = (b * b) % FIELD_P;
    t = (t * c) % FIELD_P;
    r = (r * b) % FIELD_P;
  }
  return r;
}

/**
 * The curve point with this y (either x), if it is a usable public or ephemeral key: y < p, not the
 * identity, on the curve, and in the prime-order subgroup — so never a small-order or mixed-order point.
 */
export function pointFromY(y: bigint): JubjubPoint | null {
  if (y < 0n || y >= FIELD_P || y === ISSUE_MARKER_Y) return null;
  const y2 = mod(y * y);
  const den = mod(D * y2 + 1n);
  if (den === 0n) return null;
  const x = sqrtMod(mod((y2 - 1n) * powmod(den, FIELD_P - 2n)));
  if (x === null) return null;
  let pt: JubjubPoint;
  try {
    pt = Point.fromAffine({ x, y });
    pt.assertValidity();
  } catch {
    return null;
  }
  if (pt.equals(Point.ZERO) || !pt.isTorsionFree()) return null;
  return pt;
}

/** S.y = y(sk·Epk) for a usable Epk; null when Epk is not usable. */
export function sharedSecretY(sk: bigint, epkY: bigint): bigint | null {
  const epk = pointFromY(epkY);
  return epk ? epk.multiply(sk).toAffine().y : null;
}

/** y(sk·G): the viewing key's public half. */
export function publicKeyY(sk: bigint): bigint {
  return Point.BASE.multiply(sk).toAffine().y;
}

export const beToBigint = (bytes: Uint8Array): bigint => bytes.reduce((n, b) => (n << 8n) | BigInt(b), 0n);

export function bigintToBe32(x: bigint): Uint8Array {
  const out = new Uint8Array(32);
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}
