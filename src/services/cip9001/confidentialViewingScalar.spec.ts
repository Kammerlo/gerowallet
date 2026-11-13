// src/chrome/confidentialViewingScalar.spec.ts
//
// The wallet's own use of the viewing scalar (the dashboard's Reveal): the same role-6 derivation as the dApp-facing
// calls, and the real scalar buffer zeroed after `use`, whether it returns or throws.
import { describe, it, expect, beforeAll } from 'vitest';
import { ready } from '@cardano-sdk/crypto';
import { resolvePrivateKey } from '@/shared/utils/resolver';
import { withViewingScalarFor, encryptionKeyInfo, VIEWING_PURPOSE } from './encryptionKeys';
import { beToBigint, bigintToBe32, publicKeyY } from '../cip9002/confidentialNoteCipher';
import vectorsFile from './confidentialViewing.vectors.json';

const { vectors, network } = vectorsFile as { network: number; vectors: { mnemonic: string; account: number; generation: number; viewingSkHex: string }[] };
const v = vectors.find((x) => x.account === 0 && x.generation === 0) ?? vectors[0];

beforeAll(async () => {
  await ready();
});

describe('withViewingScalarFor', () => {
  it('hands out the role-6 scalar the conformance vectors pin', () => {
    const root = resolvePrivateKey(v.mnemonic);
    const hex = withViewingScalarFor(root, v.account, v.generation, network, (s) => Buffer.from(s).toString('hex'));
    expect(hex).toBe(v.viewingSkHex);
    const info = encryptionKeyInfo(root, v.account, { purpose: VIEWING_PURPOSE, algorithm: 'jubjub', generation: v.generation, networkId: network });
    const pk = withViewingScalarFor(root, v.account, v.generation, network, (s) => Buffer.from(bigintToBe32(publicKeyY(beToBigint(s)))).toString('hex'));
    expect(pk).toBe(info.publicKeyHex);
  });

  it('zeroes the scalar buffer after use returns', () => {
    let seen: Uint8Array | undefined;
    withViewingScalarFor(resolvePrivateKey(v.mnemonic), 0, 0, network, (s) => {
      seen = s;
      expect(s.some((b) => b !== 0)).toBe(true);
    });
    expect(seen).toBeDefined();
    expect(seen!.every((b) => b === 0)).toBe(true);
  });

  it('zeroes the scalar buffer when use throws, and rethrows', () => {
    let seen: Uint8Array | undefined;
    expect(() => withViewingScalarFor(resolvePrivateKey(v.mnemonic), 0, 0, network, (s) => {
      seen = s;
      throw new Error('boom');
    })).toThrow('boom');
    expect(seen!.every((b) => b === 0)).toBe(true);
  });
});
