// src/chrome/encryptionKeyPurposes.spec.ts
//
// The purposes the encryption-keys extension answers come from one composition point (encryptionKeyPurposes.ts for the
// background, encryptionKeyPurposeInfo.ts for the dashboard), never from a table inside the generic request flow
// (dApp plan cip-113-private-rwa-tokens docs/plans/2026-11-04-gero-numbered-extensions.md, test G):
//  - a purpose the deps do not supply is Refused, before any prompt, so a missing registration fails closed;
//  - a name that is an Object.prototype property is Refused too, not an internal error;
//  - the composition maps `viewing`, and the background and the dashboard read it from there.
import { describe, it, expect, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { APIError } from '@/chrome/config';
import { Network } from '@/models/types';
import { VIEWING_PURPOSE } from '@/services/cip9001/encryptionKeys';
import { runConfidentialViewingRequest, type ConfidentialViewingDeps } from '@/services/cip9001/encryptionKeysRequest';
import { encryptionKeyPurposes, purposeFrom } from './encryptionKeyPurposes';
import { PURPOSE_INFO } from './encryptionKeyPurposeInfo';

const ORIGIN = 'https://cnote.example';

function deps(purpose: ConfidentialViewingDeps['purpose']) {
  const prompt = vi.fn(async () => ({ password: 'pw' }));
  const unexpected = vi.fn(async () => {
    throw new Error('not reached');
  });
  const d = {
    isWhitelisted: () => true,
    isLocked: () => false,
    activeWallet: () => ({ id: '7', chain: 'Cardano', type: 'Normal', encryptionMethod: 'password', network: Network.PREVIEW }),
    networkMagic: () => 2,
    getGrant: unexpected,
    addGrant: unexpected,
    recordOutputs: unexpected,
    cachedKey: unexpected,
    cacheKey: unexpected,
    prompt,
    withRootKey: unexpected,
    purpose,
  } as unknown as ConfidentialViewingDeps;
  return { d, prompt };
}

describe('purposes come from the composition point', () => {
  it('refuses a purpose the deps do not supply, before any prompt (fails closed)', async () => {
    const { d, prompt } = deps(() => null);
    const reply = await runConfidentialViewingRequest('getPublicKey', ORIGIN, { key: { purpose: VIEWING_PURPOSE, algorithm: 'jubjub' } }, undefined, d);
    expect(reply).toEqual({ error: APIError.Refused });
    expect(prompt).not.toHaveBeenCalled();
  });

  it('refuses an Object.prototype name as an unknown purpose, not as an internal error', async () => {
    const table = encryptionKeyPurposes({
      fetchTransactionsCbor: async () => [],
      ownSignedOutputs: async () => ({ outputs: new Map(), bodies: new Map() }),
      noteOwnership: () => null,
    });
    const { d, prompt } = deps((name) => purposeFrom(table, name));
    // `constructor` is the Object.prototype member the selector's grammar ([a-z0-9-]+) lets through; the others are
    // malformed selectors (InvalidRequest) before any purpose lookup.
    const reply = await runConfidentialViewingRequest('getPublicKey', ORIGIN, { key: { purpose: 'constructor', algorithm: 'jubjub' } }, undefined, d);
    expect(reply).toEqual({ error: APIError.Refused });
    expect(prompt).not.toHaveBeenCalled();
  });

  it('maps `viewing` in both the table and the static info', () => {
    const table = encryptionKeyPurposes({
      fetchTransactionsCbor: async () => [],
      ownSignedOutputs: async () => ({ outputs: new Map(), bodies: new Map() }),
      noteOwnership: () => null,
    });
    expect(table[VIEWING_PURPOSE]?.algorithms).toEqual(['jubjub']);
    expect(PURPOSE_INFO[VIEWING_PURPOSE]?.algorithms).toEqual(['jubjub']);
    expect(PURPOSE_INFO[VIEWING_PURPOSE]?.consentName).toBe(table[VIEWING_PURPOSE]?.consentName);
  });

  it('the background and the dashboard read the purposes from the composition point', () => {
    const background = readFileSync(join(__dirname, 'background.ts'), 'utf8');
    const start = background.indexOf('function confidentialViewingDeps(');
    const end = background.indexOf('function openPanelWhileGestureLive(', start);
    expect(start).toBeGreaterThan(-1);
    expect(background.slice(start, end)).toContain('encryptionKeyPurposes(deps)');
    const tab = readFileSync(join(__dirname, '../modules/dashboard/components/ConnectedDappsTab.vue'), 'utf8');
    expect(tab).toContain("import { PURPOSE_INFO } from '@/chrome/encryptionKeyPurposeInfo';");
    expect(tab).not.toContain('KNOWN_PURPOSES');
  });
});
