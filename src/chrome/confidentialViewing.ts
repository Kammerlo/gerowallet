/**
 * Confidential viewing key: CIP-1852 role 6, Jubjub key exchange, background only (v2).
 *
 * Experimental CIP-30 extension `api.experimental.confidentialViewing` (no CIP number yet).
 * A dApp holding confidential CIP-113 notes asks the wallet for `S.y = y(sk_view · Epk)` per note
 * ephemeral key `Epk.y` and opens the note itself (Poseidon keystream, `confidentialNoteCipher.ts`);
 * the wallet never returns `sk_view`, and there is deliberately no export call. The contract is the
 * dApp repo's CIP-30 amendment document (cip-113-private-rwa-tokens `docs/cip30-extension.md`) and
 * its plan `docs/plans/2026-10-19-verifiable-note-encryption.md`.
 *
 * Derivation: `m / 1852' / 1815' / account' / 6 / generation'` (hardened generation; the dApp uses
 * generation 0 only), then `sk_view = HKDF-SHA256(ikm = 64-byte extended key, salt = none,
 * info = VIEWING_KEY_DST, 64 bytes) mod n` (n the Jubjub subgroup order), never 0, and the public key
 * is `PK.y = y(sk_view · G)`. The scalar travels as 32 big-endian bytes. Byte-identical to the dApp's
 * `frontend/src/lib/cip1852.ts`; `confidentialViewing.spec.ts` pins its vectors.
 *
 * Key hygiene: everything here takes the root key, derives, uses and wipes in one
 * synchronous call. Nothing is cached, nothing is persisted, nothing is logged. The
 * `Bip32PrivateKey` objects the SDK hands back hold their own copies that JavaScript
 * cannot zero; the copies this module makes are zeroed before it returns or throws.
 */
import type { Bip32PrivateKey } from '@cardano-sdk/crypto';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import {
  beToBigint,
  bigintToBe32,
  FIELD_P,
  pointFromY,
  publicKeyY,
  sharedSecretY,
  SUBGROUP_N,
} from '@/chrome/confidentialNoteCipher';

const HARDENED = 0x80000000;
const PURPOSE_1852 = 1852;
const COIN_TYPE_1815 = 1815;

/** CIP-1233's proposed CIP-1852 role for the confidential viewing key. */
export const ROLE_CONFIDENTIAL_VIEWING = 6;

/** Domain-separation tag of the scalar mapping, used as HKDF `info`. Versioned. */
export const VIEWING_KEY_DST = 'cip1233-poc/viewing-key/jubjub-v1';

export const VIEWING_KEY_ALGORITHM = 'jubjub';

/** Upper bound on one batch, so a page cannot pin the worker on one request. */
export const MAX_ECDH_BATCH = 512;

export interface ViewingKeyInfo {
  publicKeyHex: string;
  algorithm: string;
  accountIndex: number;
  generation: number;
  path: string;
}

/**
 * The two refusal kinds this module raises; the handler maps them onto CIP-30 `APIError`
 * (`InvalidRequest` -1, `Refused` -3). Anything else that escapes is an internal error.
 */
export class ConfidentialViewingError extends Error {
  constructor(readonly kind: 'InvalidRequest' | 'Refused', message: string) {
    super(message);
    this.name = 'ConfidentialViewingError';
  }
}

const invalid = (message: string) => new ConfidentialViewingError('InvalidRequest', message);

/** An account or generation index: absent means 0, otherwise an integer in [0, 2^31). */
export function parseIndex(value: unknown, name: string): number {
  if (value === undefined || value === null) return 0;
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 0 || value >= HARDENED) {
    throw invalid(`${name} must be an integer in [0, 2^31)`);
  }
  return value;
}

export function viewingKeyPath(accountIndex: number, generation: number): string {
  return `m/${PURPOSE_1852}'/${COIN_TYPE_1815}'/${accountIndex}'/${ROLE_CONFIDENTIAL_VIEWING}/${generation}'`;
}

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function bytesToHex(bytes: Uint8Array): string {
  let hex = '';
  for (const b of bytes) hex += b.toString(16).padStart(2, '0');
  return hex;
}

/**
 * An ephemeral key Epk.y in its one valid encoding: 64 hex characters, big-endian, below p. Anything
 * else is malformed; a value that is not the y of a prime-order-subgroup point (the identity — the
 * issue marker —, a small-order or mixed-order point, or no curve point at all) is refused too
 * (`isUsableKeyY`). Returns the 32 bytes.
 */
export function parseEphemeralPublicKey(value: unknown): Uint8Array {
  if (typeof value !== 'string' || !/^[0-9a-fA-F]{64}$/.test(value)) {
    throw invalid('ephemeral public key must be 32 bytes of hex');
  }
  const bytes = hexToBytes(value);
  if (beToBigint(bytes) >= FIELD_P) throw invalid('ephemeral public key is not canonically encoded');
  return bytes;
}

/** Whether a 32-byte big-endian y is the y of a point of the prime-order subgroup (never the identity). */
export function isUsableKeyY(bytes: Uint8Array): boolean {
  return bytes.length === 32 && pointFromY(beToBigint(bytes)) !== null;
}

/**
 * The y coordinates (32-byte big-endian hex) of every Jubjub point of order 1, 2, 4 or 8: the
 * identity (y = 1), (0, −1) (y = p − 1), the two order-4 points (y = 0) and the four order-8 points
 * (two y values). Refused by value before any key is touched; `isUsableKeyY` refuses them, and every
 * mixed-order point, by computation as well.
 */
export const SMALL_ORDER_POINTS: ReadonlySet<string> = new Set([
  '0000000000000000000000000000000000000000000000000000000000000001',
  '0000000000000000000000000000000000000000000000000000000000000000',
  '73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000000',
  '4958bdb21966982e16a13035ad4d72669106ee90f384a4a1ff0d2068eff496dd',
  '2a94e9a11036e51a1c98a7d25c54659ec2b6b5720c79b75d00f2df96100b6924',
]);

/**
 * Validates a whole batch before any key is touched, so a bad entry costs no derivation
 * and, at the request boundary, no password prompt either: a small-order point is
 * rejected here, by value, before the side panel opens. `viewingKeyEcdhBatch` still checks
 * the shared secret itself, for any caller that skips this parser.
 */
export function parseEphemeralPublicKeys(value: unknown): Uint8Array[] {
  if (!Array.isArray(value) || value.length === 0) {
    throw invalid('expected a non-empty array of ephemeral public keys');
  }
  if (value.length > MAX_ECDH_BATCH) {
    throw invalid(`at most ${MAX_ECDH_BATCH} ephemeral public keys per batch`);
  }
  return value.map((entry) => {
    const point = parseEphemeralPublicKey(entry);
    if (SMALL_ORDER_POINTS.has(bytesToHex(point))) throw invalid('ephemeral public key is a small-order point');
    if (!isUsableKeyY(point)) throw invalid('ephemeral public key is not a point of the prime-order subgroup');
    return point;
  });
}

/**
 * The scalar-mapping half on its own: 64-byte extended key material → the Jubjub viewing scalar
 * `HKDF-SHA256(material, info = VIEWING_KEY_DST, 64 bytes) mod n`, as 32 big-endian bytes. The
 * 64-byte HKDF output it reduces is wiped here; the caller wipes the result.
 */
export function viewingScalarFromKeyMaterial(keyMaterial: Uint8Array): Uint8Array {
  const okm = hkdf(sha256, keyMaterial, undefined, new TextEncoder().encode(VIEWING_KEY_DST), 64);
  try {
    const sk = beToBigint(okm) % SUBGROUP_N;
    if (sk === 0n) throw new Error('viewing key derivation produced 0');
    return bigintToBe32(sk);
  } finally {
    okm.fill(0);
  }
}

/**
 * Root key → viewing scalar (32 bytes, big-endian) at the role-6 path, handed to `use` and zeroed afterwards,
 * whether `use` returns or throws. The caller must not keep a reference to the scalar.
 */
function withViewingScalar<T>(
  rootKey: Bip32PrivateKey,
  accountIndex: number,
  generation: number,
  use: (scalar: Uint8Array) => T,
): T {
  const accountKey = rootKey.derive([HARDENED + PURPOSE_1852, HARDENED + COIN_TYPE_1815, HARDENED + accountIndex]);
  const viewingKey = accountKey.derive([ROLE_CONFIDENTIAL_VIEWING, HARDENED + generation]);
  const keyMaterial = new Uint8Array(viewingKey.toRawKey().bytes());
  let scalar: Uint8Array | undefined;
  try {
    scalar = viewingScalarFromKeyMaterial(keyMaterial);
    return use(scalar);
  } finally {
    keyMaterial.fill(0);
    scalar?.fill(0);
  }
}

/**
 * The viewing scalar for the wallet's own use (the dashboard's Reveal, `WalletBg.revealConfidentialAmounts`): the same
 * derivation and the same wipe as every dApp-facing call. `use` must be synchronous and must not keep the scalar.
 */
export function withViewingScalarFor<T>(
  rootKey: Bip32PrivateKey,
  accountIndex: number,
  generation: number,
  use: (scalar: Uint8Array) => T,
): T {
  return withViewingScalar(rootKey, accountIndex, generation, use);
}

export function viewingKeyInfo(rootKey: Bip32PrivateKey, accountIndex: number, generation: number): ViewingKeyInfo {
  const publicKey = withViewingScalar(rootKey, accountIndex, generation, (scalar) => bigintToBe32(publicKeyY(beToBigint(scalar))));
  return {
    publicKeyHex: bytesToHex(publicKey),
    algorithm: VIEWING_KEY_ALGORITHM,
    accountIndex,
    generation,
    path: viewingKeyPath(accountIndex, generation),
  };
}

/**
 * `S.y_i = y(sk_view · Epk_i)` for every `Epk_i` (32-byte big-endian y each), all or nothing. An
 * unusable `Epk` (the identity, a small-order or mixed-order point, no curve point) fails the whole
 * batch and no secret is released.
 */
export function viewingKeyEcdhBatch(
  rootKey: Bip32PrivateKey,
  accountIndex: number,
  generation: number,
  ephemeralPublicKeys: Uint8Array[],
): string[] {
  return withViewingScalar(rootKey, accountIndex, generation, (scalar) => {
    const sk = beToBigint(scalar);
    const secrets: Uint8Array[] = [];
    try {
      for (const point of ephemeralPublicKeys) {
        const sY = sharedSecretY(sk, beToBigint(point));
        if (sY === null) throw invalid('ephemeral public key is not a point of the prime-order subgroup');
        secrets.push(bigintToBe32(sY));
      }
      return secrets.map(bytesToHex);
    } finally {
      for (const s of secrets) s.fill(0);
    }
  });
}
