// src/chrome/confidentialViewing.spec.ts
//
// The confidential-viewing key is only useful if it is byte-identical to what the dApp
// derives from the same mnemonic, so the vectors are the dApp's own
// (cip-113-private-rwa-tokens `frontend/src/lib/cip1852.vectors.json`, verified there
// against @cardano-sdk/crypto), copied verbatim. The root key comes from Gero's own
// `resolvePrivateKey`, the function that produced every stored software-wallet root key.
import { describe, it, expect, beforeAll } from 'vitest';
import { ready } from '@cardano-sdk/crypto';
import { x25519 } from '@noble/curves/ed25519';
import { resolvePrivateKey } from '@/shared/utils/resolver';
import * as cv from './confidentialViewing';
import vectorsFile from './confidentialViewing.vectors.json';

interface Vector {
  note: string;
  mnemonic: string;
  account: number;
  generation: number;
  path: string;
  keyMaterialHex: string;
  viewingPubKeyHex: string;
}

const { vectors, dst } = vectorsFile as { dst: string; vectors: Vector[] };

const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const P = (1n << 255n) - 19n;
/** Little-endian 32-byte encoding of a u-coordinate, without any canonicality check. */
const encodeU = (u: bigint) => {
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = Number((u >> BigInt(8 * i)) & 0xffn);
  return hex(out);
};

// The order-1/2/4/8 points of Curve25519 in canonical encoding (libsodium's blocklist).
const SMALL_ORDER = [
  encodeU(0n),
  encodeU(1n),
  'e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800',
  '5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157',
  encodeU(P - 1n),
];

beforeAll(async () => {
  await ready();
});

describe('confidential viewing key — dApp conformance vectors', () => {
  it('uses the same domain-separation tag as the dApp', () => {
    expect(cv.VIEWING_KEY_DST).toBe(dst);
  });

  for (const v of vectors) {
    it(`reproduces: ${v.note} (account ${v.account}, generation ${v.generation})`, () => {
      const root = resolvePrivateKey(v.mnemonic);
      const info = cv.viewingKeyInfo(root, v.account, v.generation);
      expect(info).toEqual({
        publicKeyHex: v.viewingPubKeyHex,
        algorithm: 'x25519',
        accountIndex: v.account,
        generation: v.generation,
        path: v.path,
      });
    });
  }

  it('maps the pinned key material to the pinned public key (scalar mapping alone)', () => {
    for (const v of vectors) {
      const scalar = cv.viewingScalarFromKeyMaterial(Buffer.from(v.keyMaterialHex, 'hex'));
      expect(hex(x25519.getPublicKey(scalar))).toBe(v.viewingPubKeyHex);
    }
  });
});

describe('viewingKeyEcdhBatch', () => {
  const v = vectors[0];
  const root = () => resolvePrivateKey(v.mnemonic);
  const scalar = () => cv.viewingScalarFromKeyMaterial(Buffer.from(v.keyMaterialHex, 'hex'));

  it('returns sk_view · E, which the sender reproduces from its ephemeral secret', () => {
    const ephSecret = new Uint8Array(32).fill(7);
    const E = x25519.getPublicKey(ephSecret);
    const [shared] = cv.viewingKeyEcdhBatch(root(), 0, 0, [cv.parseEphemeralPublicKey(hex(E))]);
    expect(shared).toBe(hex(x25519.getSharedSecret(ephSecret, Buffer.from(v.viewingPubKeyHex, 'hex'))));
    expect(shared).toBe(hex(x25519.getSharedSecret(scalar(), E)));
  });

  it('answers in request order', () => {
    const Es = [1, 2, 3].map((n) => x25519.getPublicKey(new Uint8Array(32).fill(n)));
    const out = cv.viewingKeyEcdhBatch(root(), 0, 0, Es);
    expect(out).toEqual(Es.map((E) => hex(x25519.getSharedSecret(scalar(), E))));
  });

  for (const point of SMALL_ORDER) {
    it(`rejects the small-order point ${point.slice(0, 8)}…`, () => {
      expect(() => cv.viewingKeyEcdhBatch(root(), 0, 0, [cv.parseEphemeralPublicKey(point)]))
        .toThrow(expect.objectContaining({ kind: 'InvalidRequest' }));
    });
  }

  it('fails the whole batch when one entry is small-order (all or nothing)', () => {
    const good = x25519.getPublicKey(new Uint8Array(32).fill(9));
    const batch = [good, cv.parseEphemeralPublicKey(SMALL_ORDER[2]), good];
    let result: string[] | undefined;
    expect(() => { result = cv.viewingKeyEcdhBatch(root(), 0, 0, batch); })
      .toThrow(expect.objectContaining({ kind: 'InvalidRequest' }));
    expect(result).toBeUndefined();
  });

  it('never exposes the scalar or the key material', () => {
    const info = cv.viewingKeyInfo(root(), 0, 0);
    const outputs = JSON.stringify([info, cv.viewingKeyEcdhBatch(root(), 0, 0, [x25519.getPublicKey(new Uint8Array(32).fill(5))])]);
    expect(outputs).not.toContain(hex(scalar()));
    expect(outputs).not.toContain(v.keyMaterialHex);
    expect(outputs).not.toContain(v.keyMaterialHex.slice(0, 64));
    // No export call exists, by design.
    expect(Object.keys(cv).filter((k) => /export|secret|private/i.test(k))).toEqual([]);
  });
});

describe('input validation', () => {
  it('rejects malformed points', () => {
    for (const bad of [undefined, 42, '', 'zz'.repeat(32), 'ab'.repeat(31), 'ab'.repeat(33)]) {
      expect(() => cv.parseEphemeralPublicKey(bad)).toThrow(expect.objectContaining({ kind: 'InvalidRequest' }));
    }
  });

  it('rejects non-canonical encodings (top bit set, or u ≥ p)', () => {
    const topBit = '00'.repeat(31) + '80';
    for (const bad of [topBit, encodeU(P), encodeU(P + 1n), encodeU((1n << 255n) - 1n)]) {
      expect(() => cv.parseEphemeralPublicKey(bad)).toThrow(expect.objectContaining({ kind: 'InvalidRequest' }));
    }
    expect(() => cv.parseEphemeralPublicKey(encodeU(P - 2n))).not.toThrow();
  });

  it('rejects an empty or oversized batch', () => {
    const one = hex(x25519.getPublicKey(new Uint8Array(32).fill(1)));
    expect(() => cv.parseEphemeralPublicKeys([])).toThrow(expect.objectContaining({ kind: 'InvalidRequest' }));
    expect(() => cv.parseEphemeralPublicKeys(one)).toThrow(expect.objectContaining({ kind: 'InvalidRequest' }));
    expect(() => cv.parseEphemeralPublicKeys(Array(cv.MAX_ECDH_BATCH + 1).fill(one)))
      .toThrow(expect.objectContaining({ kind: 'InvalidRequest' }));
    expect(cv.parseEphemeralPublicKeys(Array(cv.MAX_ECDH_BATCH).fill(one))).toHaveLength(cv.MAX_ECDH_BATCH);
  });

  it('validates the batch before deriving anything: one bad entry rejects it all', () => {
    const one = hex(x25519.getPublicKey(new Uint8Array(32).fill(1)));
    expect(() => cv.parseEphemeralPublicKeys([one, 'nothex', one])).toThrow(expect.objectContaining({ kind: 'InvalidRequest' }));
  });

  it('parses indices: absent is 0, otherwise a non-negative integer below 2^31', () => {
    expect(cv.parseIndex(undefined, 'generation')).toBe(0);
    expect(cv.parseIndex(3, 'generation')).toBe(3);
    for (const bad of [-1, 1.5, 2 ** 31, '0', NaN]) {
      expect(() => cv.parseIndex(bad, 'generation')).toThrow(expect.objectContaining({ kind: 'InvalidRequest' }));
    }
  });
});
