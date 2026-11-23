// src/services/cip9002/poolKeys.spec.ts
//
// The shielded pool's keys, hashes, messages and Schnorr signature against the vectors the dApp's circuits are tested
// with (pool_vectors.json, written by the dApp's zk/scripts/pool/gen_pool_vectors.mjs from pool.mjs; copied verbatim),
// and the derivation from role-6 key material (WP-87/88).
import { describe, it, expect } from 'vitest';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import vectors from '@/services/cip9002/pool_vectors.json';
import { beToBigint, FIELD_P, SUBGROUP_N } from '@/services/cip9002/confidentialNoteCipher';
import {
  exitMessage,
  isPoolNetwork,
  joinMessage,
  leafOf,
  memberLeafOf,
  nullifierOf,
  payMessage,
  POOL_DS,
  POOL_KIND,
  POOL_NONCE_INFO,
  poolChallenge,
  poolKeysFromSecrets,
  poolNonce,
  poolNullifierInfo,
  poolSecretsFromKeyMaterial,
  poolSpendInfo,
  publicProvingKey,
  signPoolMessage,
  verifyPoolSignature,
} from '@/services/cip9002/poolKeys';
import { Network } from '@/models/types';
import { CIP113_POOL_NETWORKS } from '@/utils/cip113Deployments';

const B = (s: string | number) => BigInt(s);
const keysV = vectors.keys;
const keys = poolKeysFromSecrets(B(keysV.ask), B(keysV.nk));

describe('pool keys: the shared vectors', () => {
  it('has the domain tags and kinds of pool.mjs', () => {
    for (const [name, value] of Object.entries(vectors.domainTags)) {
      expect(POOL_DS[name as keyof typeof POOL_DS]).toBe(B(value));
    }
    expect(Object.keys(POOL_DS).sort()).toEqual(Object.keys(vectors.domainTags).sort());
    expect(POOL_KIND).toEqual({ join: B(vectors.kinds.join), pay: B(vectors.kinds.pay), exit: B(vectors.kinds.exit) });
  });

  it('derives ak, owner, ivk and pkEnc from (ask, nk) exactly as the vectors', () => {
    expect(keys.akX).toBe(B(keysV.akX));
    expect(keys.akY).toBe(B(keysV.akY));
    expect(keys.owner).toBe(B(keysV.owner));
    expect(keys.ivkFull).toBe(B(keysV.ivkFull));
    expect(keys.ivk).toBe(B(keysV.ivk));
    expect(keys.pkEncX).toBe(B(keysV.pkEncX));
    expect(keys.pkEncY).toBe(B(keysV.pkEncY));
  });

  it('gives the page (ak, nk, ivk, owner, pkEnc) as decimals and never ask', () => {
    const pub = publicProvingKey(keys);
    expect(pub).toEqual({
      akX: keysV.akX, akY: keysV.akY, nk: keysV.nk, ivk: keysV.ivk, owner: keysV.owner, pkEncX: keysV.pkEncX, pkEncY: keysV.pkEncY,
    });
    expect(Object.values(pub)).not.toContain(keysV.ask);
    expect(Object.keys(pub)).not.toContain('ask');
  });

  it('signs the vector message with the vector nonce to the vector R, s and c', () => {
    const sig = signPoolMessage(keys, B(vectors.signature.m), B(vectors.signature.k));
    expect(sig.rX).toBe(B(vectors.signature.rX));
    expect(sig.rY).toBe(B(vectors.signature.rY));
    expect(sig.s).toBe(B(vectors.signature.s));
    expect(sig.c).toBe(B(vectors.signature.c));
    expect(poolChallenge(sig.rX, sig.rY, keys.akX, keys.akY, B(vectors.signature.m))).toBe(B(vectors.signature.c));
    expect(verifyPoolSignature(keys.akX, keys.akY, B(vectors.signature.m), sig)).toBe(true);
    expect(verifyPoolSignature(keys.akX, keys.akY, B(vectors.signature.m) + 1n, sig)).toBe(false);
  });

  it('computes the leaf, its nullifier and the member leaf of the vectors', () => {
    const l = vectors.leaf;
    expect(leafOf(B(l.v), B(l.owner), B(l.rho))).toBe(B(l.leaf));
    expect(nullifierOf(keys.nk, B(l.leaf), B(l.pos))).toBe(B(l.nullifier));
    const mb = vectors.member;
    expect(memberLeafOf(B(mb.owner), B(mb.pkEncY), B(mb.expiry))).toBe(B(mb.leaf));
  });

  it('computes the three statement messages of the vectors', () => {
    const j = vectors.messages.join;
    expect(joinMessage({ poolId: B(j.poolId), stakeCred: B(j.stakeCred), pkEncY: B(j.pkEncY), expiry: B(j.expiry), validUntil: B(j.validUntil) }))
      .toBe(B(j.m));
    const p = vectors.messages.pay;
    expect(payMessage({ poolId: B(p.poolId), nf1: B(p.nf1), nf2: B(p.nf2), leaf1: B(p.leaf1), leaf2: B(p.leaf2), validUntil: B(p.validUntil) }))
      .toBe(B(p.m));
    const e = vectors.messages.exit;
    expect(exitMessage({
      poolId: B(e.poolId), nf: B(e.nf), coutY: B(e.coutY), word: B(e.word), epkY: B(e.epkY), ct1: B(e.ct1), pkY: B(e.pkY),
      recipientCred: B(e.recipientCred), validUntil: B(e.validUntil),
    })).toBe(B(e.m));
  });
});

describe('pool keys: derivation from role-6 key material', () => {
  const material = Uint8Array.from({ length: 64 }, (_, i) => (i * 37 + 11) & 0xff);
  const okm = (info: string) => beToBigint(hkdf(sha256, material, undefined, new TextEncoder().encode(info), 64));

  it('uses the plan\'s HKDF info labels, per networkId', () => {
    expect(poolSpendInfo(0)).toBe('cip????/pool/spend/jubjub/net0/v1');
    expect(poolSpendInfo(1)).toBe('cip????/pool/spend/jubjub/net1/v1');
    expect(poolNullifierInfo(0)).toBe('cip????/pool/nullifier/net0/v1');
    expect(poolNullifierInfo(1)).toBe('cip????/pool/nullifier/net1/v1');
    expect(POOL_NONCE_INFO).toBe('cip????/pool/nonce/v1');
    expect(() => poolSpendInfo(2)).toThrow();
    expect(() => poolNullifierInfo(-1)).toThrow();
  });

  it('reads ask mod n and nk mod p from 64-byte HKDF-SHA256 outputs without salt', () => {
    const { ask, nk } = poolSecretsFromKeyMaterial(material, 0);
    expect(ask).toBe(okm('cip????/pool/spend/jubjub/net0/v1') % SUBGROUP_N);
    expect(nk).toBe(okm('cip????/pool/nullifier/net0/v1') % FIELD_P);
    expect(ask).not.toBe(0n);
    // Another networkId is another key; neither is the viewing key's derivation.
    expect(poolSecretsFromKeyMaterial(material, 1).ask).not.toBe(ask);
    expect(ask).not.toBe(okm('cip????/viewing/jubjub/net0/v1') % SUBGROUP_N);
  });

  it('derives the nonce deterministically from ask ‖ m, never 0, and distinct per message', () => {
    const ikm = new Uint8Array(64);
    const be32 = (x: bigint) => Uint8Array.from({ length: 32 }, (_, i) => Number((x >> BigInt(8 * (31 - i))) & 0xffn));
    ikm.set(be32(keys.ask), 0);
    ikm.set(be32(5n), 32);
    const expected = beToBigint(hkdf(sha256, ikm, undefined, new TextEncoder().encode('cip????/pool/nonce/v1'), 64)) % SUBGROUP_N;
    expect(poolNonce(keys.ask, 5n)).toBe(expected);
    expect(poolNonce(keys.ask, 5n)).toBe(poolNonce(keys.ask, 5n));
    expect(poolNonce(keys.ask, 6n)).not.toBe(poolNonce(keys.ask, 5n));
    expect(() => poolNonce(keys.ask, FIELD_P)).toThrow();
  });

  it('signs with the deterministic nonce by default, and the signature verifies', () => {
    const m = B(vectors.messages.pay.m);
    const a = signPoolMessage(keys, m);
    const b = signPoolMessage(keys, m);
    expect(a).toEqual(b);
    expect(verifyPoolSignature(keys.akX, keys.akY, m, a)).toBe(true);
    const R = signPoolMessage(keys, m, poolNonce(keys.ask, m));
    expect(R).toEqual(a);
  });

  it('refuses out-of-range secrets', () => {
    expect(() => poolKeysFromSecrets(0n, 1n)).toThrow();
    expect(() => poolKeysFromSecrets(SUBGROUP_N, 1n)).toThrow();
    expect(() => poolKeysFromSecrets(1n, FIELD_P)).toThrow();
  });
});

describe('pool network gate (WP-89)', () => {
  it('ships Preprod only', () => {
    expect([...CIP113_POOL_NETWORKS]).toEqual([Network.PREPROD]);
  });

  it('answers on Preprod and refuses Preview, mainnet and anything unknown', () => {
    expect(isPoolNetwork(Network.PREPROD)).toBe(true);
    expect(isPoolNetwork(Network.PREVIEW)).toBe(false);
    expect(isPoolNetwork(Network.MAINNET)).toBe(false);
    expect(isPoolNetwork('')).toBe(false);
    expect(isPoolNetwork(null)).toBe(false);
    expect(isPoolNetwork(undefined)).toBe(false);
  });
});
