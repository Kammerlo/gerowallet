/**
 * Jubjub, as the encryption-keys extension's `jubjub` profile needs it (the "Web-Wallet Bridge - Encryption Keys" CIP,
 * Appendix A): key validation by `y` alone, the shared secret's `y`, and the public key's `y`. Moved out of the notes'
 * cipher (services/cip9002/confidentialNoteCipher.ts, which re-exports these names) so the generic extension depends
 * on no notes code.
 *
 * Only y coordinates cross any boundary: sk·(±P) has the same y, so the sign of x never matters.
 *
 * Pure: no chrome APIs, no logging.
 */
import { jubjub } from '@noble/curves/misc';

const Point = jubjub.Point;
type JubjubPoint = InstanceType<typeof Point>;

/** The BLS12-381 scalar field p = Jubjub's base field. Every key and datum value is below it. */
export const FIELD_P: bigint = Point.Fp.ORDER;
/** The prime order n of the subgroup G generates. */
export const SUBGROUP_N: bigint = Point.Fn.ORDER;
/** The identity point's y, (0, 1): never a usable key. */
export const IDENTITY_Y = 1n;
const D = 19257038036680949359750312669786877991949435402254120286184196891950884077233n;

const mod = (x: bigint, m: bigint = FIELD_P) => ((x % m) + m) % m;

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
  if (y < 0n || y >= FIELD_P || y === IDENTITY_Y) return null;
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

/** y(sk·G): a key's public half. */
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
