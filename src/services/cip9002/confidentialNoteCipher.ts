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
 * Format 1 (the dApp's v4, `docs/plans/2026-11-11-issuer-field.md`) keeps the v3 ciphertext and adds an issuer box,
 * S.y sealed under the same e to the token's issuer key PK_I: box = S.y + Poseidon([DS_I, y(e·PK_I), Epk.y])[1] mod p,
 * DS_I = "cnote-issuer-box". The issuer's key agreement y(sk_I·Epk) = y(e·PK_I) removes the pad (`openIssuerBox`).
 *
 * Only y coordinates cross any boundary: sk·(±Epk) has the same y, so the sign of x never matters.
 * Byte-identical to the dApp's `frontend/src/lib/noteCipher.ts` and `poseidon.ts`; the shared vectors
 * (`cip113NoteCipher.vectors.json`, written by the dApp's `zk/scripts/vectors_v2.mjs`) pin it, and the
 * Poseidon parameters (`poseidon_bls12381_t3.json`, ZeroJ's `PoseidonParamsBLS12_381T3`) are the same
 * file the circuit's template was generated from.
 *
 * Pure: no chrome APIs, no logging.
 */
import params from '@/services/cip9002/poseidon_bls12381_t3.json';
import { FIELD_P, IDENTITY_Y } from '@/services/cip9001/jubjub';

// The Jubjub primitives live with the encryption-keys extension; re-exported for the notes' code.
export { FIELD_P, SUBGROUP_N, pointFromY, sharedSecretY, publicKeyY, beToBigint, bigintToBe32 } from '@/services/cip9001/jubjub';
/** "cnote-note-ct-v1" as a field element: the keystream's domain separator. */
export const KEYSTREAM_DOMAIN = BigInt('0x' + Array.from(new TextEncoder().encode('cnote-note-ct-v1'), (b) => b.toString(16).padStart(2, '0')).join(''));
/** "cnote-note-ct-v3" as a field element: the v3 keystream's domain separator. */
export const KEYSTREAM_DOMAIN_V3 = BigInt('0x' + Array.from(new TextEncoder().encode('cnote-note-ct-v3'), (b) => b.toString(16).padStart(2, '0')).join(''));
/** "cnote-issuer-box" as a field element: the domain separator of a format-1 note's issuer box (`DS_I`). */
export const ISSUER_BOX_DOMAIN = BigInt('0x' + Array.from(new TextEncoder().encode('cnote-issuer-box'), (b) => b.toString(16).padStart(2, '0')).join(''));
/** Epk.y of an issued note: the identity point (0, 1). Never a real ephemeral key. */
export const ISSUE_MARKER_Y = 1n;

// The two copies of these values must never drift: the Poseidon parameters are for Jubjub's base field, and the
// issue marker is the identity point that jubjub.ts refuses as a key.
if (FIELD_P !== BigInt(params.p)) throw new Error('confidentialNoteCipher: the Poseidon parameters are for another field');
if (ISSUE_MARKER_Y !== IDENTITY_Y) throw new Error('confidentialNoteCipher: the issue marker is not the identity');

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

/** The issuer box's pad: Poseidon([DS_I, S_I.y, Epk.y])[1], with S_I = e·PK_I = sk_I·Epk. */
export function issuerPad(sIY: bigint, epkY: bigint): bigint {
  return poseidonPermute([ISSUER_BOX_DOMAIN, mod(sIY), mod(epkY)])[1];
}

/** The holder's S.y a format-1 note's box carries, given the issuer's key agreement `sIY` = y(sk_I·Epk). */
export function openIssuerBox(box: bigint, sIY: bigint, epkY: bigint): bigint {
  return mod(box - issuerPad(sIY, epkY));
}
