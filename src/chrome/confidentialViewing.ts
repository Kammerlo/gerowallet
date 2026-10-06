/**
 * Confidential viewing key: CIP-1852 role 6, X25519 ECDH, background only.
 *
 * Experimental CIP-30 extension `api.experimental.confidentialViewing` (no CIP number yet).
 * A dApp holding confidential CIP-113 notes asks the wallet for `sk_view · E` per note
 * ephemeral key `E` and decrypts the note itself; the wallet never returns `sk_view`, and
 * there is deliberately no export call. The contract is the dApp repo's CIP-30 amendment
 * document (cip-113-private-rwa-tokens `docs/cip30-extension.md` §1, §3, §6).
 *
 * Derivation: `m / 1852' / 1815' / account' / 6 / generation'` (hardened generation), then
 * `sk_view = HKDF-SHA256(ikm = 64-byte extended key, salt = none, info = VIEWING_KEY_DST, 32)`,
 * used as an X25519 scalar (noble clamps it per RFC 7748). Byte-identical to the dApp's
 * `frontend/src/lib/cip1852.ts`; `confidentialViewing.spec.ts` pins its vectors.
 *
 * Key hygiene: everything here takes the root key, derives, uses and wipes in one
 * synchronous call. Nothing is cached, nothing is persisted, nothing is logged. The
 * `Bip32PrivateKey` objects the SDK hands back hold their own copies that JavaScript
 * cannot zero; the copies this module makes are zeroed before it returns or throws.
 */
import type { Bip32PrivateKey } from '@cardano-sdk/crypto';
import { x25519 } from '@noble/curves/ed25519';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';

const HARDENED = 0x80000000;
const PURPOSE_1852 = 1852;
const COIN_TYPE_1815 = 1815;

/** CIP-1233's proposed CIP-1852 role for the confidential viewing key. */
export const ROLE_CONFIDENTIAL_VIEWING = 6;

/** Domain-separation tag of the scalar mapping, used as HKDF `info`. Versioned. */
export const VIEWING_KEY_DST = 'cip1233-poc/viewing-key/x25519-v1';

export const VIEWING_KEY_ALGORITHM = 'x25519';

/** Upper bound on one batch, so a page cannot pin the worker on one request. */
export const MAX_ECDH_BATCH = 512;

/** 2^255 - 19, the Curve25519 field prime. */
const FIELD_PRIME = (1n << 255n) - 19n;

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
 * A 32-byte X25519 public key in its canonical encoding: 64 hex characters, the unused top
 * bit clear, and the little-endian u-coordinate below the field prime. RFC 7748 decoders
 * silently mask or reduce those encodings, which would let two different inputs name the
 * same point; `docs/cip30-extension.md` §1 asks the wallet to reject them instead.
 */
export function parseEphemeralPublicKey(value: unknown): Uint8Array {
  if (typeof value !== 'string' || !/^[0-9a-fA-F]{64}$/.test(value)) {
    throw invalid('ephemeral public key must be 32 bytes of hex');
  }
  const bytes = hexToBytes(value);
  if (bytes[31] & 0x80) throw invalid('ephemeral public key is not canonically encoded');
  let u = 0n;
  for (let i = 31; i >= 0; i--) u = (u << 8n) | BigInt(bytes[i]);
  if (u >= FIELD_PRIME) throw invalid('ephemeral public key is not canonically encoded');
  return bytes;
}

/**
 * The canonical encodings (32-byte little-endian hex) of every Curve25519 point of order
 * 1, 2, 4 or 8: u = 0, 1, the two order-8 u-coordinates, and p - 1 (libsodium's blocklist
 * without its non-canonical entries, which `parseEphemeralPublicKey` already rejects).
 * Each one maps every clamped scalar to the all-zero shared secret.
 */
export const SMALL_ORDER_POINTS: ReadonlySet<string> = new Set([
  '0000000000000000000000000000000000000000000000000000000000000000',
  '0100000000000000000000000000000000000000000000000000000000000000',
  'e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800',
  '5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157',
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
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
    return point;
  });
}

/** The scalar-mapping half on its own: 64-byte extended key material → X25519 scalar. */
export function viewingScalarFromKeyMaterial(keyMaterial: Uint8Array): Uint8Array {
  return hkdf(sha256, keyMaterial, undefined, new TextEncoder().encode(VIEWING_KEY_DST), 32);
}

/**
 * Root key → X25519 scalar at the role-6 path, handed to `use` and zeroed afterwards,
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

export function viewingKeyInfo(rootKey: Bip32PrivateKey, accountIndex: number, generation: number): ViewingKeyInfo {
  const publicKey = withViewingScalar(rootKey, accountIndex, generation, (scalar) => x25519.getPublicKey(scalar));
  return {
    publicKeyHex: bytesToHex(publicKey),
    algorithm: VIEWING_KEY_ALGORITHM,
    accountIndex,
    generation,
    path: viewingKeyPath(accountIndex, generation),
  };
}

/**
 * `sk_view · E_i` for every `E_i`, all or nothing. A small-order `E` yields the all-zero
 * shared secret (every clamped scalar is a multiple of the cofactor 8), which is how it is
 * detected; one such point fails the whole batch and no secret is released.
 */
export function viewingKeyEcdhBatch(
  rootKey: Bip32PrivateKey,
  accountIndex: number,
  generation: number,
  ephemeralPublicKeys: Uint8Array[],
): string[] {
  return withViewingScalar(rootKey, accountIndex, generation, (scalar) => {
    const secrets: Uint8Array[] = [];
    try {
      for (const point of ephemeralPublicKeys) {
        let shared: Uint8Array;
        try {
          shared = x25519.getSharedSecret(scalar, point);
        } catch {
          // noble refuses an all-zero result itself; same verdict as the check below.
          throw invalid('ephemeral public key is a small-order point');
        }
        secrets.push(shared);
        if (shared.every((b) => b === 0)) throw invalid('ephemeral public key is a small-order point');
      }
      return secrets.map(bytesToHex);
    } finally {
      for (const s of secrets) s.fill(0);
    }
  });
}
