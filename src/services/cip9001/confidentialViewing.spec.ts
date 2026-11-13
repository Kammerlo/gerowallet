// src/chrome/confidentialViewing.spec.ts
//
// The viewing key is only useful if it is byte-identical to what the dApp
// derives from the same mnemonic, so the vectors are the dApp's own (a Jubjub scalar
// and PK.y per account, key index 0, on the file's network; cip-113-private-rwa-tokens `frontend/src/lib/cip1852.vectors.json`,
// verified there against @cardano-sdk/crypto), copied verbatim. The root key comes from Gero's own
// `resolvePrivateKey`, the function that produced every stored software-wallet root key.
import { describe, it, expect, beforeAll } from 'vitest';
import { ready } from '@cardano-sdk/crypto';
import { resolvePrivateKey } from '@/shared/utils/resolver';
import * as cv from './encryptionKeys';
import { beToBigint, bigintToBe32, FIELD_P, pointFromY, publicKeyY, sharedSecretY } from '../cip9002/confidentialNoteCipher';
import { curvePointFromY, ephemeralForTest } from '../cip9002/testing/cip113NoteFixtures';
import vectorsFile from './confidentialViewing.vectors.json';

interface Vector {
  note: string;
  mnemonic: string;
  account: number;
  generation: number;
  path: string;
  keyMaterialHex: string;
  viewingPubKeyHex: string;
  viewingSkHex: string;
}

const { vectors, dst, network } = vectorsFile as { dst: string; network: number; vectors: Vector[] };
/** What the file's vectors are derived for: the CIP-113 notes' key (viewing, jubjub) for the file's networkId. */
const scopeOf = (generation: number): cv.KeyScope => ({ purpose: cv.VIEWING_PURPOSE, algorithm: 'jubjub', generation, networkId: network });

const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const y32 = (y: bigint) => hex(bigintToBe32(y));
/** The Epk.y a sender publishes for ephemeral scalar `e`: y(e·G). */
const epkYHex = (seed: number) => y32(publicKeyY(ephemeralForTest(seed)));
// A y with no point on the curve at all, and the order-8 / order-4 points: all refused as an Epk.y.
const NO_CURVE_POINT = y32((() => { for (let y = 2n; ; y++) if (curvePointFromY(y) === null) return y; })());
const SMALL_ORDER = [...cv.SMALL_ORDER_POINTS];

beforeAll(async () => {
  await ready();
});

describe('confidential viewing key — dApp conformance vectors', () => {
  it('uses the same domain-separation tag as the dApp, the CIP\'s, typed here from the CIP', () => {
    expect(cv.encryptionKeyInfoString(cv.VIEWING_PURPOSE, 'jubjub', network)).toBe(dst);
    expect(dst).toBe('cip????/viewing/jubjub/net0/v1');
    expect(cv.encryptionKeyInfoString('viewing', 'jubjub', 1)).toBe('cip????/viewing/jubjub/net1/v1');
  });

  for (const v of vectors) {
    it(`reproduces: ${v.note} (account ${v.account}, generation ${v.generation})`, () => {
      const root = resolvePrivateKey(v.mnemonic);
      const info = cv.encryptionKeyInfo(root, v.account, scopeOf(v.generation));
      expect(info).toEqual({
        purpose: 'viewing',
        algorithm: 'jubjub',
        publicKeyHex: v.viewingPubKeyHex,
        accountIndex: v.account,
        generation: v.generation,
        path: v.path,
      });
    });
  }

  it('maps the pinned key material to the pinned scalar and public key (scalar mapping alone)', () => {
    for (const v of vectors) {
      const scalar = cv.viewingScalarFromKeyMaterial(Buffer.from(v.keyMaterialHex, 'hex'), network);
      expect(scalar).toHaveLength(32);
      expect(hex(scalar)).toBe(v.viewingSkHex);
      expect(y32(publicKeyY(beToBigint(scalar)))).toBe(v.viewingPubKeyHex);
    }
  });
});

describe('encryptionKeyEcdh', () => {
  const v = vectors[0];
  const root = () => resolvePrivateKey(v.mnemonic);
  const scalar = () => cv.viewingScalarFromKeyMaterial(Buffer.from(v.keyMaterialHex, 'hex'), network);

  it('returns S.y = y(sk_view · Epk), which the sender reproduces from its ephemeral secret', () => {
    const e = ephemeralForTest(7);
    const epk = epkYHex(7);
    const [shared] = cv.encryptionKeyEcdh(root(), 0, scopeOf(0), [cv.parseEphemeralPublicKey(epk)]);
    // The sender computes y(e · PK) from the published PK.y.
    const senderS = pointFromY(BigInt(`0x${v.viewingPubKeyHex}`))!.multiply(e).toAffine().y;
    expect(shared).toBe(y32(senderS));
    expect(shared).toBe(y32(sharedSecretY(beToBigint(scalar()), BigInt(`0x${epk}`))!));
  });

  it('answers in request order', () => {
    const Es = [1, 2, 3].map(epkYHex);
    const out = cv.encryptionKeyEcdh(root(), 0, scopeOf(0), Es.map((e) => cv.parseEphemeralPublicKey(e)));
    expect(out).toEqual(Es.map((e) => y32(sharedSecretY(beToBigint(scalar()), BigInt(`0x${e}`))!)));
    expect(new Set(out).size).toBe(3);
  });

  for (const point of SMALL_ORDER) {
    it(`rejects the small-order point ${point.slice(0, 8)}…`, () => {
      expect(() => cv.encryptionKeyEcdh(root(), 0, scopeOf(0), [cv.parseEphemeralPublicKey(point)]))
        .toThrow(expect.objectContaining({ kind: 'InvalidRequest' }));
    });
  }

  it('rejects a y with no curve point', () => {
    expect(cv.encryptionKeyEcdh(root(), 0, scopeOf(0), [cv.parseEphemeralPublicKey(epkYHex(4))])).toHaveLength(1); // control
    expect(() => cv.encryptionKeyEcdh(root(), 0, scopeOf(0), [cv.parseEphemeralPublicKey(NO_CURVE_POINT)]))
      .toThrow(expect.objectContaining({ kind: 'InvalidRequest' }));
  });

  it('fails the whole batch when one entry is small-order (all or nothing)', () => {
    const good = cv.parseEphemeralPublicKey(epkYHex(9));
    expect(cv.encryptionKeyEcdh(root(), 0, scopeOf(0), [good, good])).toHaveLength(2); // control
    const batch = [good, cv.parseEphemeralPublicKey(SMALL_ORDER[2]), good];
    let result: string[] | undefined;
    expect(() => { result = cv.encryptionKeyEcdh(root(), 0, scopeOf(0), batch); })
      .toThrow(expect.objectContaining({ kind: 'InvalidRequest' }));
    expect(result).toBeUndefined();
  });

  it('never exposes the scalar or the key material', () => {
    const info = cv.encryptionKeyInfo(root(), 0, scopeOf(0));
    const outputs = JSON.stringify([info, cv.encryptionKeyEcdh(root(), 0, scopeOf(0), [cv.parseEphemeralPublicKey(epkYHex(5))])]);
    expect(outputs).not.toContain(hex(scalar()));
    expect(outputs).not.toContain(v.keyMaterialHex);
    expect(outputs).not.toContain(v.keyMaterialHex.slice(0, 64));
    // No export call exists, by design.
    expect(Object.keys(cv).filter((k) => /export|secret|private/i.test(k))).toEqual([]);
  });
});

describe('input validation', () => {
  it('rejects malformed points', () => {
    expect(() => cv.parseEphemeralPublicKey(epkYHex(1))).not.toThrow(); // control
    for (const bad of [undefined, 42, '', 'zz'.repeat(32), 'ab'.repeat(31), 'ab'.repeat(33)]) {
      expect(() => cv.parseEphemeralPublicKey(bad)).toThrow(expect.objectContaining({ kind: 'InvalidRequest' }));
    }
  });

  it('rejects uppercase hex: the CIP\'s HexString is lowercase', () => {
    const lower = epkYHex(1);
    expect(() => cv.parseEphemeralPublicKey(lower)).not.toThrow(); // control
    expect(() => cv.parseEphemeralPublicKey(lower.toUpperCase())).toThrow(expect.objectContaining({ kind: 'InvalidRequest' }));
  });

  it('rejects non-canonical encodings (y ≥ p)', () => {
    for (const bad of [y32(FIELD_P), y32(FIELD_P + 1n), 'ff'.repeat(32)]) {
      expect(() => cv.parseEphemeralPublicKey(bad)).toThrow(expect.objectContaining({ kind: 'InvalidRequest' }));
    }
    expect(() => cv.parseEphemeralPublicKey(y32(FIELD_P - 2n))).not.toThrow();
  });

  it('rejects an empty or oversized batch', () => {
    const one = epkYHex(1);
    expect(cv.parseEphemeralPublicKeys([one])).toHaveLength(1); // control
    expect(() => cv.parseEphemeralPublicKeys([])).toThrow(expect.objectContaining({ kind: 'InvalidRequest' }));
    expect(() => cv.parseEphemeralPublicKeys(one)).toThrow(expect.objectContaining({ kind: 'InvalidRequest' }));
    expect(() => cv.parseEphemeralPublicKeys(Array(cv.MAX_ECDH_BATCH + 1).fill(one)))
      .toThrow(expect.objectContaining({ kind: 'InvalidRequest' }));
    expect(cv.parseEphemeralPublicKeys(Array(cv.MAX_ECDH_BATCH).fill(one))).toHaveLength(cv.MAX_ECDH_BATCH);
  });

  it('validates the batch before deriving anything: one bad entry rejects it all', () => {
    const one = epkYHex(1);
    expect(cv.parseEphemeralPublicKeys([one, one])).toHaveLength(2); // control
    expect(() => cv.parseEphemeralPublicKeys([one, 'nothex', one])).toThrow(expect.objectContaining({ kind: 'InvalidRequest' }));
    expect(() => cv.parseEphemeralPublicKeys([one, NO_CURVE_POINT, one])).toThrow(expect.objectContaining({ kind: 'InvalidRequest' }));
  });

  it('parses indices: absent is 0, otherwise a non-negative integer below 2^31', () => {
    expect(cv.parseIndex(undefined, 'generation')).toBe(0);
    expect(cv.parseIndex(3, 'generation')).toBe(3);
    for (const bad of [-1, 1.5, 2 ** 31, '0', NaN]) {
      expect(() => cv.parseIndex(bad, 'generation')).toThrow(expect.objectContaining({ kind: 'InvalidRequest' }));
    }
  });
});
