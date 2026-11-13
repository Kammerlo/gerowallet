// src/chrome/cip113RevealMessage.spec.ts
//
// CIP113_REVEAL_AMOUNTS: the side panel's and the dashboard's Reveal. What may leave the background (aggregates only,
// stamped with the wallet they came from), what is refused before any decrypt, and that only the wallet's own pages
// can reach it.
import { describe, it, expect, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { runRevealRequest, type RevealWallet } from '../services/cip9002/cip113RevealRequest';
import { CONTENT_SCRIPT_OPTIONS_METHODS, EXTENSION_PAGE_ONLY_METHODS, isOptionsSenderAllowed, type OwnExtension } from './senderTrust';
import { MessageTypes } from '@/models/MessageTypes';
import { METHOD } from './config';
import { ERROR, Network } from '@/models/types';

const AMOUNTS = { unit1: { total: '350', opened: 2, unreadable: 1, refsDigest: 'ab' } };

function wallet(over: Partial<RevealWallet> = {}): RevealWallet {
  return {
    id: 7,
    chain: 'Cardano',
    type: 'Normal',
    encryptionMethod: 'password',
    network: Network.PREPROD,
    revealConfidentialAmounts: vi.fn().mockResolvedValue(AMOUNTS),
    ...over,
  };
}

function deps(w: RevealWallet | null, over: Partial<Parameters<typeof runRevealRequest>[1]> = {}) {
  return {
    currentWallet: () => w,
    isLocked: () => false,
    programmableSupported: () => true,
    ...over,
  };
}

describe('runRevealRequest', () => {
  it('replies with aggregates only, stamped with the wallet captured at entry', async () => {
    const reply = await runRevealRequest({ password: 'pw' }, deps(wallet()));
    expect(reply).toEqual({ kind: 'ok', walletId: 7, amounts: AMOUNTS });
    expect(Object.keys(reply).sort()).toEqual(['amounts', 'kind', 'walletId']);
    if (reply.kind !== 'ok') throw new Error('unreachable');
    expect(Object.keys(reply.amounts['unit1']).sort()).toEqual(['opened', 'refsDigest', 'total', 'unreadable']);
  });

  it('copies only the aggregate fields, whatever the wallet returns', async () => {
    const leaky = wallet({ revealConfidentialAmounts: vi.fn().mockResolvedValue({ u: { total: '1', opened: 1, unreadable: 0, refsDigest: 'x', r: '42', sk: 'secret' } }) });
    const reply = await runRevealRequest({ password: 'pw' }, deps(leaky));
    if (reply.kind !== 'ok') throw new Error('expected ok');
    expect(reply.amounts['u']).toEqual({ total: '1', opened: 1, unreadable: 0, refsDigest: 'x' });
  });

  it('refuses wallets that cannot derive the viewing key, before any decrypt', async () => {
    for (const over of [{ type: 'Watch' }, { type: 'Ledger' }, { encryptionMethod: 'mpc' }, { encryptionMethod: 'prf' }, { chain: 'Bitcoin' }]) {
      const w = wallet(over);
      expect(await runRevealRequest({ password: 'pw' }, deps(w))).toEqual({ kind: 'refused', reason: 'wallet-type' });
      expect(w.revealConfidentialAmounts).not.toHaveBeenCalled();
    }
  });

  it('refuses with no wallet, without crashing', async () => {
    expect(await runRevealRequest({ password: 'pw' }, deps(null))).toEqual({ kind: 'refused', reason: 'wallet-type' });
  });

  it('refuses an unsupported network and mainnet before any decrypt', async () => {
    const w = wallet();
    expect(await runRevealRequest({ password: 'pw' }, deps(w, { programmableSupported: () => false })))
      .toEqual({ kind: 'refused', reason: 'unsupported-network' });
    const main = wallet({ network: Network.MAINNET });
    expect(await runRevealRequest({ password: 'pw' }, deps(main))).toEqual({ kind: 'refused', reason: 'unsupported-network' });
    expect(w.revealConfidentialAmounts).not.toHaveBeenCalled();
    expect(main.revealConfidentialAmounts).not.toHaveBeenCalled();
  });

  it('refuses while locked, before any decrypt', async () => {
    const w = wallet();
    expect(await runRevealRequest({ password: 'pw' }, deps(w, { isLocked: () => true }))).toEqual({ kind: 'refused', reason: 'locked' });
    expect(w.revealConfidentialAmounts).not.toHaveBeenCalled();
  });

  it('refuses a missing or empty password', async () => {
    expect(await runRevealRequest({}, deps(wallet()))).toEqual({ kind: 'wrong-password' });
    expect(await runRevealRequest({ password: '' }, deps(wallet()))).toEqual({ kind: 'wrong-password' });
  });

  it('maps only the wrong-password error to wrong-password; any other throw is internal', async () => {
    const wrong = wallet({ revealConfidentialAmounts: vi.fn().mockRejectedValue(ERROR.wrongPassword) });
    expect(await runRevealRequest({ password: 'pw' }, deps(wrong))).toEqual({ kind: 'wrong-password' });
    const bug = wallet({ revealConfidentialAmounts: vi.fn().mockRejectedValue(new Error('tally broke')) });
    expect(await runRevealRequest({ password: 'pw' }, deps(bug))).toEqual({ kind: 'refused', reason: 'internal' });
  });

  it('never carries A\'s amounts when the wallet switched during the decrypt', async () => {
    const a = wallet({ id: 1 });
    const b = wallet({ id: 2 });
    let current: RevealWallet = a;
    a.revealConfidentialAmounts = vi.fn().mockImplementation(async () => {
      current = b;
      return AMOUNTS;
    });
    const reply = await runRevealRequest({ password: 'pw' }, { ...deps(a), currentWallet: () => current });
    expect(reply).toEqual({ kind: 'refused', reason: 'wallet-changed' });
  });

  it('refuses when the wallet locked during the decrypt', async () => {
    let locked = false;
    const w = wallet({ revealConfidentialAmounts: vi.fn().mockImplementation(async () => { locked = true; return AMOUNTS; }) });
    expect(await runRevealRequest({ password: 'pw' }, deps(w, { isLocked: () => locked }))).toEqual({ kind: 'refused', reason: 'locked' });
  });

  it('normalizes a string wallet id to a number', async () => {
    const reply = await runRevealRequest({ password: 'pw' }, deps(wallet({ id: '12' })));
    expect(reply).toMatchObject({ kind: 'ok', walletId: 12 });
  });
});

describe('CIP113_REVEAL_AMOUNTS sender trust', () => {
  it('is reachable from the wallet\'s own pages only', () => {
    expect(MessageTypes.CIP113_REVEAL_AMOUNTS).toBe('CIP113_REVEAL_AMOUNTS');
    expect(EXTENSION_PAGE_ONLY_METHODS.has(MessageTypes.CIP113_REVEAL_AMOUNTS)).toBe(true);
    expect(CONTENT_SCRIPT_OPTIONS_METHODS.has(MessageTypes.CIP113_REVEAL_AMOUNTS)).toBe(false);
  });

  it('is not a dApp-facing method', () => {
    expect(Object.values(METHOD as Record<string, string>)).not.toContain('CIP113_REVEAL_AMOUNTS');
    expect(Object.keys(METHOD as Record<string, string>).map((k) => k.toLowerCase())).not.toContain('revealamounts');
  });
});

describe('CIP113_REVEAL_AMOUNTS wiring in background.ts', () => {
  // background.ts cannot be imported in a unit test (it registers chrome listeners at load): pin its text, as
  // cip113RelaxedSignTripwire.spec.ts does for CIP113_SIGN_HOLD.
  const source = readFileSync(join(__dirname, 'background.ts'), 'utf8');

  it('is registered on the options channel only, never on the dApp channel', () => {
    expect(source).toContain('app.addToOptions(MessageTypes.CIP113_REVEAL_AMOUNTS,');
    expect(source).not.toMatch(/app\.add\(\s*MessageTypes\.CIP113_REVEAL_AMOUNTS/);
    expect(source.match(/CIP113_REVEAL_AMOUNTS/g)).toHaveLength(1);
  });

  it('accepts the side panel and refuses a content script', () => {
    const own = 'abcdefghijklmnopabcdefghijklmnop';
    const ext: OwnExtension = { id: own, root: `chrome-extension://${own}/` };
    const contentScript = { id: own, url: 'https://evil.example/', tab: { id: 3 } } as unknown as chrome.runtime.MessageSender;
    const panel = { id: own, url: `chrome-extension://${own}/sidepanel/index.html` } as unknown as chrome.runtime.MessageSender;
    expect(isOptionsSenderAllowed('CIP113_REVEAL_AMOUNTS', contentScript, ext)).toBe(false);
    expect(isOptionsSenderAllowed('CIP113_REVEAL_AMOUNTS', panel, ext)).toBe(true);
  });

  it('answers every path, a throw included (the handler catches)', () => {
    const i = source.indexOf('app.addToOptions(MessageTypes.CIP113_REVEAL_AMOUNTS,');
    const handler = source.slice(i, source.indexOf('\n});', i));
    expect(handler).toMatch(/try\s*\{/);
    expect(handler).toMatch(/catch\s*\{[\s\S]*reason: 'internal'/);
  });
});
