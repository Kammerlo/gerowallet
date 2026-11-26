/**
 * Wallet encryption keys: CIP-1852 role 6, background only — the "Web-Wallet Bridge - Encryption Keys" CIP (PR
 * cardano-foundation/CIPs#1309), exposed as the CIP-30 extension `api.cip9001` under the example number 9001 until the CIP has
 * a number. This wallet implements one purpose, `viewing`, with the `jubjub` profile.
 *
 * Role 6 holds key material; a purpose's key is derived from it by purpose, algorithm and the wallet's own networkId
 * (CIP Key Derivation): `sk = HKDF-SHA256(ikm = 64-byte extended key at m/1852'/1815'/account'/6/generation',
 * salt = none, info = "cip????/" ‖ purpose ‖ "/" ‖ algorithm ‖ "/net" ‖ networkId ‖ "/v1", 64 bytes)` read big-endian
 * mod n (never 0); public key PK.y = y(sk·G); ecdh y(sk·P). `cip????` is the CIP's placeholder: once the CIP has a
 * number, the tag and every key change. The wallet never returns a secret, and there is deliberately no export call.
 * Confidential CIP-113 notes: a dApp asks for `S.y = y(sk · Epk)` per note and opens the note itself; what a note
 * `ref` is and which notes are the wallet's own is the notes' purpose definition (services/cip9002/viewingPurpose.ts,
 * plugged in through the purpose table). Byte-identical to the notes CIP's reference implementation; the shared vectors
 * (`encryptionKeys.vectors.json`) pin both.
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
} from '@/services/cip9001/jubjub';

const HARDENED = 0x80000000;
const PURPOSE_1852 = 1852;
const COIN_TYPE_1815 = 1815;

/** The CIP-1852 role of encryption key material (CIP Key Derivation). */
export const ROLE_CONFIDENTIAL_VIEWING = 6;

/** The algorithm profiles this wallet implements (CIP Algorithm Profiles). */
export type Algorithm = 'jubjub';
export const ALGORITHMS: readonly Algorithm[] = ['jubjub'];

/** The purpose of confidential CIP-113 notes. */
export const VIEWING_PURPOSE = 'viewing';

/** The network magics encryption keys are derived for and answered on: Preprod and Preview. Mainnet, and anything
 * unknown (a network with no magic resolves to 0), is refused everywhere. */
export const ALLOWED_NETWORK_MAGICS: ReadonlySet<number> = new Set([1, 2]);

/** The CIP-30 networkId keys are derived for, once the network is one of {@link ALLOWED_NETWORK_MAGICS}: every allowed
 * network is a test network, so 0. Throws for anything else, so nothing derives a key there. */
export function encryptionNetworkIdFor(networkMagic: number | null): 0 {
  if (networkMagic === null || !ALLOWED_NETWORK_MAGICS.has(networkMagic)) {
    throw new Error('CIP-113: encryption keys are not available on this network');
  }
  return 0;
}

/** Upper bound on one batch, so a page cannot pin the worker on one request (the CIP's floor for a cap). */
export const MAX_ECDH_BATCH = 512;

/** What a purpose shows: the algorithms it allows and the name its consent uses. */
export interface PurposeInfo {
  algorithms: readonly Algorithm[];
  consentName: string;
}

/** One requested key agreement: the peer key, already validated, and the purpose-defined `ref`. */
export interface PurposeRequest {
  point: Uint8Array;
  ref: string;
}

/**
 * A purpose this wallet answers (the CIP's Purposes: the `ref` format and any scoping are the purpose's). The request
 * flow gets these from the background's purpose table (chrome/encryptionKeyPurposes.ts); a purpose it does not get is
 * not available (Refused).
 */
export interface PurposeDefinition extends PurposeInfo {
  /** The purpose's `ref` format; a malformed ref is InvalidRequest, before any prompt. */
  validRef(ref: string): boolean;
  /** Scoping, before any grant lookup or prompt: null to answer, or the refusal's `info` (sent as InvalidRequest). */
  scope?(requests: readonly PurposeRequest[]): Promise<string | null>;
  /** After the key agreement and the second consent re-check, before anything is counted or released: null to release,
   * or the refusal's `info` (sent as InvalidRequest). `answers[i]` is the 32-byte hex answer for `requests[i]`, and
   * `requests` is the very object `scope` received. Synchronous and pure: it must not await. */
  confirm?(requests: readonly PurposeRequest[], answers: readonly string[]): string | null;
  /** After `scope` accepted the batch: the consent revision this batch needs (1 = any grant). Synchronous. */
  consentRevision?(requests: readonly PurposeRequest[]): number;
  /** The registered scheme ids this purpose scopes (and confirms, with `confirm`); reported in `getPublicKey`'s
   * capabilities (encryptionKeysRequest.ts#capabilitiesFor). */
  schemes?: readonly string[];
  /** Whether `scope` and `confirm` also answer for outputs sealed to the account as a second reader. */
  secondReader?: boolean;
}

const NAME = /^[a-z0-9-]+$/;

/** A purpose, algorithm, generation and the wallet's networkId: what one key is derived for. */
export interface KeyScope {
  purpose: string;
  algorithm: Algorithm;
  generation: number;
  networkId: number;
}

/** The CIP's `PublicKeyInfo`. */
export interface EncryptionKeyInfo {
  purpose: string;
  algorithm: Algorithm;
  publicKeyHex: string;
  accountIndex: number;
  generation: number;
  path: string;
}

/** The CIP's derivation tag; refuses a purpose outside [a-z0-9-]+, another algorithm and a networkId other than 0 or 1. */
export function encryptionKeyInfoString(purpose: string, algorithm: Algorithm, networkId: number): string {
  if (!ALGORITHMS.includes(algorithm)) throw new ConfidentialViewingError('Refused', 'profile not available');
  if (!NAME.test(purpose)) throw invalid('purpose must match [a-z0-9-]+');
  if (networkId !== 0 && networkId !== 1) throw new Error('bad networkId');
  return `cip????/${purpose}/${algorithm}/net${networkId}/v1`;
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

/** An account index or generation: absent means 0, otherwise an integer in [0, 2^31). */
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
 * An ephemeral key Epk.y in its one valid encoding: 64 lowercase hex characters (the CIP's HexString), big-endian,
 * below p. Anything else is malformed; a value that is not the y of a prime-order-subgroup point (the identity — the
 * issue marker —, a small-order or mixed-order point, or no curve point at all) is refused too (`isUsableKeyY`).
 * Returns the 32 bytes.
 */
export function parseEphemeralPublicKey(value: unknown): Uint8Array {
  if (typeof value !== 'string' || !/^[0-9a-f]{64}$/.test(value)) {
    throw invalid('ephemeral public key must be 32 bytes of lowercase hex');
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
 * rejected here, by value, before the side panel opens. `encryptionKeyEcdh` still checks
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
 * The key-material half on its own: 64-byte extended key material → the scope's scalar, 32 bytes big-endian. The
 * 64-byte HKDF output is wiped here; the caller wipes the result.
 */
export function encryptionScalarFromKeyMaterial(keyMaterial: Uint8Array, purpose: string, algorithm: Algorithm, networkId: number): Uint8Array {
  const okm = hkdf(sha256, keyMaterial, undefined, new TextEncoder().encode(encryptionKeyInfoString(purpose, algorithm, networkId)), 64);
  try {
    const sk = beToBigint(okm) % SUBGROUP_N;
    if (sk === 0n) throw new Error('encryption key derivation produced 0');
    return bigintToBe32(sk);
  } finally {
    okm.fill(0);
  }
}

/** The CIP-113 notes' viewing scalar (viewing, jubjub) for a networkId, 32 bytes big-endian; the caller wipes it. */
export function viewingScalarFromKeyMaterial(keyMaterial: Uint8Array, networkId: number): Uint8Array {
  return encryptionScalarFromKeyMaterial(keyMaterial, VIEWING_PURPOSE, 'jubjub', networkId);
}

/** Role-6 key material at `account'/6/generation'`, handed to `use` and zeroed afterwards. Exported for keys a profile
 * derives from the same material under its own HKDF info (the shielded pool's keys, services/cip9002/poolKeys.ts); `use`
 * must be synchronous and must not keep the material. */
export function withKeyMaterial<T>(rootKey: Bip32PrivateKey, accountIndex: number, generation: number, use: (keyMaterial: Uint8Array) => T): T {
  const accountKey = rootKey.derive([HARDENED + PURPOSE_1852, HARDENED + COIN_TYPE_1815, HARDENED + accountIndex]);
  const key = accountKey.derive([ROLE_CONFIDENTIAL_VIEWING, HARDENED + generation]);
  const keyMaterial = new Uint8Array(key.toRawKey().bytes());
  try {
    return use(keyMaterial);
  } finally {
    keyMaterial.fill(0);
  }
}

/** Root key → the scope's scalar, handed to `use` and zeroed afterwards, whether `use` returns or throws. */
function withSecret<T>(rootKey: Bip32PrivateKey, accountIndex: number, scope: KeyScope, use: (secret: Uint8Array) => T): T {
  return withKeyMaterial(rootKey, accountIndex, scope.generation, (keyMaterial) => {
    let secret: Uint8Array | undefined;
    try {
      secret = encryptionScalarFromKeyMaterial(keyMaterial, scope.purpose, scope.algorithm, scope.networkId);
      return use(secret);
    } finally {
      secret?.fill(0);
    }
  });
}

/**
 * The CIP-113 notes' viewing scalar for the wallet's own use (the dashboard's Reveal, `WalletBg.revealConfidentialAmounts`):
 * the same derivation and the same wipe as every dApp-facing call. `use` must be synchronous and must not keep the scalar.
 */
export function withViewingScalarFor<T>(
  rootKey: Bip32PrivateKey,
  accountIndex: number,
  generation: number,
  networkId: number,
  use: (scalar: Uint8Array) => T,
): T {
  return withSecret(rootKey, accountIndex, { purpose: VIEWING_PURPOSE, algorithm: 'jubjub', generation, networkId }, use);
}

export function encryptionKeyInfo(rootKey: Bip32PrivateKey, accountIndex: number, scope: KeyScope): EncryptionKeyInfo {
  const publicKeyHex = withSecret(rootKey, accountIndex, scope, (secret) => bytesToHex(bigintToBe32(publicKeyY(beToBigint(secret)))));
  return {
    purpose: scope.purpose,
    algorithm: scope.algorithm,
    publicKeyHex,
    accountIndex,
    generation: scope.generation,
    path: viewingKeyPath(accountIndex, scope.generation),
  };
}

/**
 * The raw shared value `y(sk·P)` for every peer key, all or nothing: an unusable peer (a point outside the prime-order
 * subgroup) fails the whole batch and no value is released.
 */
export function encryptionKeyEcdh(rootKey: Bip32PrivateKey, accountIndex: number, scope: KeyScope, peers: Uint8Array[]): string[] {
  return withSecret(rootKey, accountIndex, scope, (secret) => {
    const outputs: Uint8Array[] = [];
    try {
      const sk = beToBigint(secret);
      for (const point of peers) {
        const sY = sharedSecretY(sk, beToBigint(point));
        if (sY === null) throw invalid('peer key is not a point of the prime-order subgroup');
        outputs.push(bigintToBe32(sY));
      }
      return outputs.map(bytesToHex);
    } finally {
      for (const o of outputs) o.fill(0);
    }
  });
}
