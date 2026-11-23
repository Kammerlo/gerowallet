import { describe, it, expect, beforeAll, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { Cardano, WalletInstance } from '@/models/types';
import { METHOD } from './config';
import * as webpage from './webpage';

/**
 * Our two features as numbered CIP-30 extensions, wired like CIP-95/104/142 (dApp plan cip-113-private-rwa-tokens
 * docs/plans/2026-11-04-gero-numbered-extensions.md, test D): example number 9001 is the "Web-Wallet Bridge -
 * Encryption Keys" CIP (`api.cip9001.getPublicKey/ecdh/ecdhBatch`), 9002 the CIP-113 confidential notes profile
 * (`api.cip9002.signTx`, which applies the notes' signing rules; the base `api.signTx` refuses note spends). Each is
 * attached and reported only when the dApp asks for it; there is no `api.experimental` any more. The harness is
 * injectCip30Extensions.spec.ts's, with the page calls spied on.
 */
vi.mock('./webpage', async (importOriginal) => ({
  ...(await importOriginal<typeof import('./webpage')>()),
  enable: vi.fn(async () => true),
  signTx: vi.fn(async () => 'base-witnesses'),
  cip9002SignTx: vi.fn(async () => 'notes-witnesses'),
  encryptionKeysEcdhBatch: vi.fn(async () => ['s']),
}));
vi.mock('./injectMidnight', () => ({}));

let provider: Cardano[string];

beforeAll(async () => {
  await import('./inject');
  provider = window.cardano['gerowallet'];
});

const reported = async (api: WalletInstance) => (await api.getExtensions()).map((e) => e.cip).sort((a, b) => a - b);
const ns = (api: WalletInstance, cip: number) => (api as unknown as Record<string, Record<string, (...a: unknown[]) => Promise<unknown>> | undefined>)[`cip${cip}`];

describe('the numbered extensions 9001 and 9002', () => {
  it('advertises both', () => {
    const cips = provider.supportedExtensions.map((e) => e.cip);
    expect(cips).toContain(9001);
    expect(cips).toContain(9002);
  });

  it('attaches and reports 9001 only when asked, with the three encryption-keys calls', async () => {
    const api = await provider.enable({ extensions: [{ cip: 9001 }] });
    expect(await reported(api)).toEqual([9001]);
    expect(Object.keys(ns(api, 9001) ?? {}).sort()).toEqual(['ecdh', 'ecdhBatch', 'getPoolProvingKey', 'getPublicKey']);
    expect(ns(api, 9002)).toBeUndefined();
    await ns(api, 9001)!['ecdhBatch']([{ ephemeralPublicKeyHex: 'aa', ref: 'r' }], { purpose: 'viewing', algorithm: 'jubjub' });
    expect(webpage.encryptionKeysEcdhBatch).toHaveBeenCalled();
  });

  it('attaches and reports 9002 only when asked; its signTx is its own method, not the base one', async () => {
    const api = await provider.enable({ extensions: [{ cip: 9002 }] });
    expect(await reported(api)).toEqual([9002]);
    expect(Object.keys(ns(api, 9002) ?? {})).toEqual(['signTx', 'signPoolSpend']);
    expect(ns(api, 9001)).toBeUndefined();
    vi.mocked(webpage.signTx).mockClear();
    expect(await ns(api, 9002)!['signTx']('84a0', true)).toBe('notes-witnesses');
    expect(webpage.cip9002SignTx).toHaveBeenCalledWith('84a0', true);
    expect(webpage.signTx).not.toHaveBeenCalled();
  });

  it('CIP-95 keeps the base signTx', async () => {
    const api = await provider.enable({ extensions: [{ cip: 95 }] });
    vi.mocked(webpage.cip9002SignTx).mockClear();
    expect(await ns(api, 95)!['signTx']('84a0', false)).toBe('base-witnesses');
    expect(webpage.cip9002SignTx).not.toHaveBeenCalled();
  });

  it('both together, and never an experimental namespace', async () => {
    const both = await provider.enable({ extensions: [{ cip: 9001 }, { cip: 9002 }] });
    expect(await reported(both)).toEqual([9001, 9002]);
    for (const api of [both, await provider.enable()]) {
      expect((api as unknown as Record<string, unknown>)['experimental']).toBeUndefined();
    }
  });

  it('the page wrapper sends the notes signTx under its own method, with the user gesture', () => {
    expect(METHOD.cip9002SignTx).toBe('cip9002_signTx');
    expect(Object.values(METHOD).filter((m) => m === 'cip9002_signTx')).toHaveLength(1);
    const source = readFileSync(join(__dirname, 'webpage.ts'), 'utf8');
    const start = source.indexOf('export const cip9002SignTx = async');
    expect(start).toBeGreaterThan(-1);
    const body = source.slice(start, source.indexOf('};', start));
    expect(body).toContain('method: METHOD.cip9002SignTx');
    expect(body).toContain('userGesture: navigator.userActivation?.isActive');
  });

  it('the content relay keeps the user gesture for cip9002_signTx (fast path, like signTx)', () => {
    const messaging = readFileSync(join(__dirname, 'messaging.ts'), 'utf8');
    const start = messaging.indexOf('request.method === METHOD.enable ||');
    const block = messaging.slice(start, messaging.indexOf(') {', start));
    expect(block).toContain('request.method === METHOD.signTx ||');
    expect(block).toContain('request.method === METHOD.cip9002SignTx ||');
  });
});
