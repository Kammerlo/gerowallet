// src/services/cip9001/boundary.spec.ts
//
// The encryption-keys extension (example CIP number 9001, the "Web-Wallet Bridge - Encryption Keys" CIP) is generic:
// another wallet can take this folder without the CIP-113 notes. So no module in it imports the notes' folder
// (services/cip9002, by alias or relative path), a cip113* module, the notes' cipher or the composition module that
// joins them; the notes plug in through the purpose table instead
// (the Encryption Keys CIP keeps its purposes pluggable; the notes profile is a separate extension).
import { describe, it, expect } from 'vitest';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

const DIR = __dirname;
const SPECIFIER = /(?:\bfrom\s+|\bimport\s+|\bimport\(\s*)['"]([^'"]+)['"]/g;

const modules = readdirSync(DIR).filter((f) => f.endsWith('.ts') && !f.endsWith('.spec.ts'));

describe('services/cip9001 stands alone', () => {
  it('scans the modules it is about (a wrong directory or filter fails here instead of passing)', () => {
    for (const f of ['encryptionKeys.ts', 'encryptionKeysRequest.ts', 'encryptionKeyGrants.ts', 'encryptionKeyCache.ts']) {
      expect(modules).toContain(f);
    }
  });

  it('imports nothing from the notes', () => {
    const offending: string[] = [];
    for (const f of modules) {
      const text = readFileSync(join(DIR, f), 'utf8');
      for (const m of text.matchAll(SPECIFIER)) {
        const spec = m[1];
        if (/cip9002|cip113|confidentialNoteCipher|encryptionKeyPurposes/i.test(spec)) offending.push(`${f}: ${spec}`);
      }
    }
    expect(offending).toEqual([]);
  });
});
