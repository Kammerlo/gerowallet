/**
 * The shielded pool's keys and statements, as Gero holds them (experimental; dApp plan cip-113-private-rwa-tokens
 * docs/plans/2026-11-13-shielded-pool-experimental.md, "Keys (Gero)", "Pool notes", WP-87/88). The JS twin the circuits
 * are tested against is the dApp's `zk/scripts/pool/pool.mjs`; the shared vectors (`pool_vectors.json`) pin both.
 *
 *   ask      = HKDF-SHA256(role-6 key material, no salt, "cip????/pool/spend/jubjub/net{n}/v1", 64 bytes) mod n, ≠ 0
 *   nk       = HKDF-SHA256(role-6 key material, no salt, "cip????/pool/nullifier/net{n}/v1", 64 bytes) mod p
 *   ak       = ask·G
 *   owner    = H3(owner; ak.x, ak.y, nk)
 *   ivk      = H2(ivk; ak.y, nk) mod n          pkEnc = ivk·G
 *   leaf     = H3(leaf; v, owner, ρ)            nf = H3(nf; nk, leaf, pos)
 *   message  = H2(msg; …H2(msg; H2(msg; f0, f1), f2)…, fk)
 *   Schnorr  R = k·G, c = H2(chal; H2(chal; H2(chal; H2(chal; R.x, R.y), ak.x), ak.y), m), s = k + (c mod n)·ask mod n
 *   nonce    k = HKDF-SHA256(ask ‖ m (32 bytes each, big-endian), no salt, "cip????/pool/nonce/v1", 64 bytes) mod n, ≠ 0
 * with H2(tag; a, b) = Poseidon([tag, a, b])[0] (t = 3, the notes' parameters) and H3(tag; a, b, c) = H2(tag; H2(tag; a, b), c).
 *
 * The role-6 key material is the viewing key's (`m/1852'/1815'/acct'/6/gen'`, services/cip9001/encryptionKeys.ts); only
 * the HKDF info differs. `ask` never leaves this module's callers in the background: the page gets (ak, nk, ivk), owner and
 * pkEnc (`publicProvingKey`) and signatures. `cip????` is the CIP placeholder, as in every other tag here.
 *
 * Key hygiene: the 64-byte HKDF outputs are wiped; the scalars are bigints, which JavaScript cannot zero, and are dropped
 * when the synchronous `use` returns. Nothing is cached, persisted or logged.
 *
 * Pure: no chrome APIs.
 */
import type { Bip32PrivateKey } from '@cardano-sdk/crypto';
import { jubjub } from '@noble/curves/misc';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { withKeyMaterial } from '@/services/cip9001/encryptionKeys';
import { beToBigint, bigintToBe32, FIELD_P, poseidonPermute, SUBGROUP_N } from '@/services/cip9002/confidentialNoteCipher';
import { Network } from '@/models/types';
import { CIP113_POOL_NETWORKS } from '@/utils/cip113Deployments';

const Point = jubjub.Point;
type JubjubPoint = InstanceType<typeof Point>;

const tag = (s: string): bigint => beToBigint(new TextEncoder().encode(s));

/** The domain tags (pool.mjs `DS`): each hash use has its own. */
export const POOL_DS = {
  leaf: tag('cnote-pool-leaf'),
  node: tag('cnote-pool-node'),
  nf: tag('cnote-pool-nf'),
  owner: tag('cnote-pool-owner'),
  ivk: tag('cnote-pool-ivk'),
  member: tag('cnote-pool-member'),
  frz: tag('cnote-pool-frz'),
  msg: tag('cnote-pool-msg'),
  chal: tag('cnote-pool-chal'),
  ct: tag('cnote-pool-ct'),
} as const;

/** The statement kinds a message names (pool.mjs `KIND`). */
export const POOL_KIND = { join: 1n, pay: 2n, exit: 3n } as const;

export const POOL_V_LIMIT = 1n << 64n;
/** 2^224: a packed credential is type·2^224 + hash (0 a key, 1 a script). */
export const CRED_TYPE_BIT = 1n << 224n;

export const h2 = (ds: bigint, a: bigint, b: bigint): bigint => poseidonPermute([ds, a, b])[0];
export const h3 = (ds: bigint, a: bigint, b: bigint, c: bigint): bigint => h2(ds, h2(ds, a, b), c);

/** H(msg; f0, …, fk), folded left: the message a statement's signature covers. */
export function poolMessage(fields: readonly bigint[]): bigint {
  if (fields.length < 2) throw new Error('a message has at least two fields');
  return fields.slice(2).reduce((h, f) => h2(POOL_DS.msg, h, f), h2(POOL_DS.msg, fields[0], fields[1]));
}

export const leafOf = (v: bigint, owner: bigint, rho: bigint): bigint => h3(POOL_DS.leaf, v, owner, rho);
export const nullifierOf = (nk: bigint, leaf: bigint, pos: bigint): bigint => h3(POOL_DS.nf, nk, leaf, pos);
export const memberLeafOf = (owner: bigint, pkEncY: bigint, expiry: bigint): bigint => h3(POOL_DS.member, owner, pkEncY, expiry);

export interface JoinMessageFields { poolId: bigint; stakeCred: bigint; pkEncY: bigint; expiry: bigint; validUntil: bigint }
export interface PayMessageFields { poolId: bigint; nf1: bigint; nf2: bigint; leaf1: bigint; leaf2: bigint; validUntil: bigint }
export interface ExitMessageFields {
  poolId: bigint; nf: bigint; coutY: bigint; word: bigint; epkY: bigint; ct1: bigint; pkY: bigint; recipientCred: bigint; validUntil: bigint;
}

/** pool.mjs registerMessage. */
export const joinMessage = (p: JoinMessageFields): bigint =>
  poolMessage([p.poolId, POOL_KIND.join, p.stakeCred, p.pkEncY, p.expiry, p.validUntil]);
/** pool.mjs spendMessage: leaf1, leaf2 are the two OUTPUT leaves. */
export const payMessage = (p: PayMessageFields): bigint =>
  poolMessage([p.poolId, POOL_KIND.pay, p.nf1, p.nf2, p.leaf1, p.leaf2, p.validUntil]);
/** pool.mjs exitMessage. */
export const exitMessage = (p: ExitMessageFields): bigint =>
  poolMessage([p.poolId, POOL_KIND.exit, p.nf, p.coutY, p.word, p.epkY, p.ct1, p.pkY, p.recipientCred, p.validUntil]);

/** A holder's pool keys. `ask` is the spending key and stays in the background. */
export interface PoolKeys {
  ask: bigint;
  nk: bigint;
  akX: bigint;
  akY: bigint;
  owner: bigint;
  ivkFull: bigint;
  ivk: bigint;
  pkEncX: bigint;
  pkEncY: bigint;
}

/** pool.mjs poolKeys, from the two secrets. */
export function poolKeysFromSecrets(ask: bigint, nk: bigint): PoolKeys {
  if (ask <= 0n || ask >= SUBGROUP_N) throw new Error('pool spending key out of range');
  if (nk < 0n || nk >= FIELD_P) throw new Error('pool nullifier key out of range');
  const ak = Point.BASE.multiply(ask).toAffine();
  const owner = h3(POOL_DS.owner, ak.x, ak.y, nk);
  const ivkFull = h2(POOL_DS.ivk, ak.y, nk);
  const ivk = ivkFull % SUBGROUP_N;
  if (ivk === 0n) throw new Error('pool incoming viewing key derivation produced 0');
  const pkEnc = Point.BASE.multiply(ivk).toAffine();
  return { ask, nk, akX: ak.x, akY: ak.y, owner, ivkFull, ivk, pkEncX: pkEnc.x, pkEncY: pkEnc.y };
}

/** The HKDF info of the pool's spending key, nullifier key and signing nonce. */
export function poolSpendInfo(networkId: number): string {
  if (networkId !== 0 && networkId !== 1) throw new Error('bad networkId');
  return `cip????/pool/spend/jubjub/net${networkId}/v1`;
}
export function poolNullifierInfo(networkId: number): string {
  if (networkId !== 0 && networkId !== 1) throw new Error('bad networkId');
  return `cip????/pool/nullifier/net${networkId}/v1`;
}
export const POOL_NONCE_INFO = 'cip????/pool/nonce/v1';

/** One 64-byte HKDF-SHA256 output (no salt) read big-endian mod `m`; the output is wiped here. */
function hkdfMod(ikm: Uint8Array, info: string, m: bigint): bigint {
  const okm = hkdf(sha256, ikm, undefined, new TextEncoder().encode(info), 64);
  try {
    return beToBigint(okm) % m;
  } finally {
    okm.fill(0);
  }
}

/** The key-material half: 64-byte role-6 key material → (ask, nk) for a networkId. */
export function poolSecretsFromKeyMaterial(keyMaterial: Uint8Array, networkId: number): { ask: bigint; nk: bigint } {
  const ask = hkdfMod(keyMaterial, poolSpendInfo(networkId), SUBGROUP_N);
  if (ask === 0n) throw new Error('pool key derivation produced 0');
  const nk = hkdfMod(keyMaterial, poolNullifierInfo(networkId), FIELD_P);
  return { ask, nk };
}

/** Root key → this account's and generation's pool keys, handed to `use` (synchronous; it must not keep them). */
export function withPoolKeys<T>(
  rootKey: Bip32PrivateKey,
  accountIndex: number,
  generation: number,
  networkId: number,
  use: (keys: PoolKeys) => T,
): T {
  const keys = withKeyMaterial(rootKey, accountIndex, generation, (material) => {
    const { ask, nk } = poolSecretsFromKeyMaterial(material, networkId);
    return poolKeysFromSecrets(ask, nk);
  });
  return use(keys);
}

/** What `cip9001.getPoolProvingKey` returns: decimal strings, never `ask`. */
export interface PoolProvingKey {
  akX: string;
  akY: string;
  nk: string;
  ivk: string;
  owner: string;
  pkEncX: string;
  pkEncY: string;
}

export function publicProvingKey(keys: PoolKeys): PoolProvingKey {
  return {
    akX: keys.akX.toString(),
    akY: keys.akY.toString(),
    nk: keys.nk.toString(),
    ivk: keys.ivk.toString(),
    owner: keys.owner.toString(),
    pkEncX: keys.pkEncX.toString(),
    pkEncY: keys.pkEncY.toString(),
  };
}

/** The deterministic nonce: HKDF(ask ‖ m) mod n, never 0. */
export function poolNonce(ask: bigint, m: bigint): bigint {
  if (m < 0n || m >= FIELD_P) throw new Error('message out of range');
  const ikm = new Uint8Array(64);
  ikm.set(bigintToBe32(ask), 0);
  ikm.set(bigintToBe32(m), 32);
  try {
    const k = hkdfMod(ikm, POOL_NONCE_INFO, SUBGROUP_N);
    if (k === 0n) throw new Error('pool signing nonce is 0');
    return k;
  } finally {
    ikm.fill(0);
  }
}

export interface PoolSignature {
  rX: bigint;
  rY: bigint;
  s: bigint;
  /** The full-field challenge (for tests and the vectors; never needed by the page). */
  c: bigint;
}

/** The Schnorr challenge over the full field element (pool.mjs `sign`). */
export function poolChallenge(rX: bigint, rY: bigint, akX: bigint, akY: bigint, m: bigint): bigint {
  return h2(POOL_DS.chal, h2(POOL_DS.chal, h2(POOL_DS.chal, h2(POOL_DS.chal, rX, rY), akX), akY), m);
}

/**
 * Signs `m` with `ask`. The nonce is deterministic (`poolNonce`); `nonceOverride` exists only so the shared vector's
 * fixed nonce can be checked (the request flow never passes it).
 */
export function signPoolMessage(keys: PoolKeys, m: bigint, nonceOverride?: bigint): PoolSignature {
  const k = nonceOverride ?? poolNonce(keys.ask, m);
  if (k <= 0n || k >= SUBGROUP_N) throw new Error('nonce out of range');
  const R = Point.BASE.multiply(k).toAffine();
  const c = poolChallenge(R.x, R.y, keys.akX, keys.akY, m);
  const s = (k + (c % SUBGROUP_N) * keys.ask) % SUBGROUP_N;
  return { rX: R.x, rY: R.y, s, c };
}

/** s·G == R + (c mod n)·ak: what the circuits check (used by the specs). */
export function verifyPoolSignature(akX: bigint, akY: bigint, m: bigint, sig: { rX: bigint; rY: bigint; s: bigint }): boolean {
  try {
    const ak: JubjubPoint = Point.fromAffine({ x: akX, y: akY });
    const R: JubjubPoint = Point.fromAffine({ x: sig.rX, y: sig.rY });
    const c = poolChallenge(sig.rX, sig.rY, akX, akY, m) % SUBGROUP_N;
    const lhs = sig.s === 0n ? Point.ZERO : Point.BASE.multiply(sig.s);
    const rhs = c === 0n ? R : R.add(ak.multiply(c));
    return lhs.equals(rhs);
  } catch {
    return false;
  }
}

/**
 * The pool's network gate (WP-89): only CIP113_POOL_NETWORKS, and never mainnet whatever that list says (a second,
 * hard-coded barrier, as the CIP-113 sign gate keeps one).
 */
export function isPoolNetwork(network: string | null | undefined): boolean {
  if (typeof network !== 'string' || network === Network.MAINNET) return false;
  return CIP113_POOL_NETWORKS.includes(network);
}
