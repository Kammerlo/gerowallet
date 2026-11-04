// src/chrome/encryptionKeysVectors.spec.ts
//
// Gero reproduces the Web-Wallet Bridge - Encryption Keys CIP's vectors (encryptionKeys.vectors.json, a byte-identical
// copy of the CIP's test-vectors.json, PR cardano-foundation/CIPs#1309 Appendix B): the scalar from the key
// material, the public key and the shared value from the mnemonic, for viewing with jubjub; and it refuses
// every listed peer key. The CIP-113 notes' scalar used by the signing hold path and the dashboard Reveal
// (viewingScalarFromKeyMaterial, withViewingScalarFor) is the vector's scalar for the networkId it is given.
import { readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { describe, it, expect, beforeAll } from 'vitest';
import { ready } from '@cardano-sdk/crypto';
import { resolvePrivateKey } from '@/shared/utils/resolver';
import {
  encryptionKeyEcdh,
  encryptionKeyInfo,
  encryptionKeyInfoString,
  encryptionScalarFromKeyMaterial,
  parseEphemeralPublicKeys,
  viewingScalarFromKeyMaterial,
  withViewingScalarFor,
  type Algorithm,
} from './confidentialViewing';
import file from './encryptionKeys.vectors.json';

type Vector = (typeof file.vectors)[number];
const unhex = (h: string) => Uint8Array.from(h.match(/../g)!.map((x) => parseInt(x, 16)));
const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

const LOCAL_COPY = join(__dirname, 'encryptionKeys.vectors.json');
/** The CIP's own file, in the CIPs checkout (PR cardano-foundation/CIPs#1309); this worktree sits next to it on the developer's machine. */
const DOCS_COPY = join(__dirname, '../../../../markdown/CIPs/CIP-wallet-encryption-keys/test-vectors.json');
/** SHA-256 of the copy this spec was written against, for a checkout without the CIPs checkout next to it. */
const PINNED_SHA256 = '1280fe87ee1f8a4c004e40d7553ecb1e7411d8759ea8b8b42826ad29bcf8c47d';

beforeAll(async () => {
  await ready();
});

describe('encryption keys: the CIP vectors', () => {
  it('is the CIP\'s vector file, byte for byte', () => {
    const local = readFileSync(LOCAL_COPY);
    expect(createHash('sha256').update(local).digest('hex')).toBe(PINNED_SHA256);
    if (existsSync(DOCS_COPY)) expect(local.equals(readFileSync(DOCS_COPY))).toBe(true);
  });

  it('derives with the CIP tag, typed here from the CIP', () => {
    expect(encryptionKeyInfoString('viewing', 'jubjub', 0)).toBe('cip????/viewing/jubjub/net0/v1');
  });

  it.each(file.vectors.map((v) => [v.note, v] as const))('%s', (_note, v: Vector) => {
    const algorithm = v.algorithm as Algorithm;
    expect(encryptionKeyInfoString(v.purpose, algorithm, v.networkId)).toBe(v.tag);
    expect(hex(encryptionScalarFromKeyMaterial(unhex(v.keyMaterialHex), v.purpose, algorithm, v.networkId))).toBe(v.secretHex);

    const root = resolvePrivateKey(v.mnemonic);
    const scope = { purpose: v.purpose, algorithm, generation: v.generation, networkId: v.networkId };
    expect(encryptionKeyInfo(root, v.account, scope)).toEqual({
      purpose: v.purpose, algorithm, publicKeyHex: v.publicKeyHex, accountIndex: v.account, generation: v.generation, path: v.path,
    });
    expect(encryptionKeyEcdh(root, v.account, scope, [unhex(v.peerPublicKeyHex)])).toEqual([v.ecdhHex]);
  });

  it('the CIP-113 notes scalar (hold path, Reveal) is the vector scalar for the given networkId', () => {
    const notes = file.vectors.filter((v) => v.purpose === 'viewing' && v.account === 0 && v.generation === 0);
    expect(new Set(notes.map((v) => v.networkId)).size).toBeGreaterThanOrEqual(2);
    for (const v of notes) {
      expect(hex(viewingScalarFromKeyMaterial(unhex(v.keyMaterialHex), v.networkId))).toBe(v.secretHex);
      const root = resolvePrivateKey(v.mnemonic);
      expect(withViewingScalarFor(root, 0, 0, v.networkId, (scalar) => hex(scalar))).toBe(v.secretHex);
    }
  });

  it.each(file.rejected.jubjub.map((r) => [r.reason, r.publicKeyHex] as const))('jubjub: refuses a peer key (%s)', (_reason, key) => {
    expect(() => parseEphemeralPublicKeys([key])).toThrow();
  });
});
