// src/shared/composables/useConfidentialReveal.spec.ts
//
// The page's revealed confidential amounts: a figure is shown only for the wallet it came from and only while the
// unit's notes are the ones it was revealed from; lock, wallet switch and page unload clear it, and a reply that lands
// after a clear is dropped.
import { describe, it, expect, beforeEach } from 'vitest';
import { nextTick } from 'vue';
import { walletStore } from '@/stores/walletStore';
import { applyReveal, beginReveal, clearReveal, revealedFor } from './useConfidentialReveal';

const UNIT = 'aa'.repeat(28) + '6e6f7465';
const OTHER = 'bb'.repeat(28) + '6e6f7465';

const ok = (walletId: number | string, digest = 'd1', total = '350') => ({
  kind: 'ok' as const,
  walletId: walletId as number,
  amounts: { [UNIT]: { total, opened: 2, unreadable: 1, refsDigest: digest } },
});

function storeWith(digest: string, notes = 3) {
  walletStore.programmableTokens = { [UNIT]: { unit: UNIT, quantity: String(notes), isProgrammable: true, confidentialNotes: notes, confidentialRefsDigest: digest } };
}

beforeEach(() => {
  walletStore.isLocked = false;
  walletStore.loggedWallet = { id: 7, chain: 'Cardano', network: 'Preprod', type: 'Normal' };
  storeWith('d1');
  clearReveal();
});

describe('useConfidentialReveal', () => {
  it('shows a revealed figure while the out-ref digest matches', () => {
    expect(applyReveal(ok(7), beginReveal())).toBe(true);
    expect(revealedFor(UNIT)).toEqual({ total: '350', opened: 2, unreadable: 1, refsDigest: 'd1' });
    expect(revealedFor(OTHER)).toBeNull();
  });

  it('goes stale on a same-count change of notes', () => {
    applyReveal(ok(7), beginReveal());
    storeWith('d2', 3);
    expect(revealedFor(UNIT)).toBeNull();
  });

  it('drops a reply for another wallet, and accepts a string id of the same wallet', () => {
    expect(applyReveal(ok(8), beginReveal())).toBe(false);
    expect(revealedFor(UNIT)).toBeNull();
    expect(applyReveal(ok('7'), beginReveal())).toBe(true);
    expect(revealedFor(UNIT)).not.toBeNull();
  });

  it('drops anything but an ok reply', () => {
    expect(applyReveal({ kind: 'wrong-password' }, beginReveal())).toBe(false);
    expect(applyReveal({ kind: 'refused', reason: 'locked' }, beginReveal())).toBe(false);
  });

  it('clears on lock, and drops a reply that lands after the lock; nothing shows after unlock', async () => {
    applyReveal(ok(7), beginReveal());
    const epoch = beginReveal();
    walletStore.isLocked = true;
    await nextTick();
    expect(revealedFor(UNIT)).toBeNull();
    expect(applyReveal(ok(7), epoch)).toBe(false);
    walletStore.isLocked = false;
    await nextTick();
    expect(revealedFor(UNIT)).toBeNull();
  });

  it('drops a reply while locked even with a current epoch', () => {
    walletStore.isLocked = true;
    expect(applyReveal(ok(7), beginReveal())).toBe(false);
  });

  it('clears on a wallet switch and drops the reply that was in flight', async () => {
    applyReveal(ok(7), beginReveal());
    const epoch = beginReveal();
    walletStore.loggedWallet = { id: 8, chain: 'Cardano', network: 'Preprod', type: 'Normal' };
    await nextTick();
    expect(revealedFor(UNIT)).toBeNull();
    walletStore.loggedWallet = { id: 7, chain: 'Cardano', network: 'Preprod', type: 'Normal' };
    await nextTick();
    expect(applyReveal(ok(7), epoch)).toBe(false);
  });

  it('clears on pagehide', () => {
    applyReveal(ok(7), beginReveal());
    window.dispatchEvent(new Event('pagehide'));
    expect(revealedFor(UNIT)).toBeNull();
  });
});
