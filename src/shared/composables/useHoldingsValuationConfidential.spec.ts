// src/shared/composables/useHoldingsValuationConfidential.spec.ts
//
// The portfolio's confidential note rows: hidden until this page reveals the total, then the exact figure (beyond
// 2^53) with its unreadable count; a stale reveal hides again; wallets that cannot derive the viewing key keep the
// plain row. Mocks as in useHoldingsValuation.spec.ts.
import { describe, it, expect, vi, beforeEach } from 'vitest';

vi.mock('@/chrome/serialization', () => ({
  getBalance: () => ({ coin: () => '0' }),
}));
vi.mock('@/modules/market/composables/useMarketData', () => ({
  useMarketData: () => ({ allTokens: { value: [] } }),
}));
vi.mock('@/shared/composables/useCurrencyConverter', () => ({
  useCurrencyConverter: () => ({ usdToEurRate: { value: 1 } }),
}));
vi.mock('@/modules/market/composables/useNativeCurrency', () => ({
  useNativeCurrency: () => ({
    currencyName: { value: 'Cardano' },
    currencyTicker: { value: 'ADA' },
  }),
}));
vi.mock('@/stores/priceStore', () => ({ priceStore: { adaUsd: { lastPrice: 0.4 } } }));
vi.mock('@/stores/networkStore', () => ({ networkStore: { price: { lastPrice: 0.4 } } }));
vi.mock('@/stores/coinGeckoStore', () => ({ coinGeckoStore: { cache: {} } }));
vi.mock('@/stores/tokenMetadataStore', () => ({ tokenMetadataStore: { tokens: {} } }));

import { walletStore } from '@/stores/walletStore';
import { useHoldingsValuation } from './useHoldingsValuation';
import { applyReveal, beginReveal, clearReveal } from '@/modules/cip9002/composables/useConfidentialReveal';

const UNIT = 'aa'.repeat(28) + '6e6f7465';
const BIG = '18446744073709551615';

function setStore(type = 'Normal', digest = 'd1') {
  walletStore.isLocked = false;
  walletStore.loggedWallet = { id: 7, chain: 'Cardano', network: 'Preprod', type };
  walletStore.utxos = [];
  walletStore.collateral = null;
  walletStore.tokens = {};
  walletStore.programmableLockedLovelace = '0';
  walletStore.programmableTokens = {
    [UNIT]: { unit: UNIT, quantity: '3', name: 'note', policy_id: 'aa'.repeat(28), metadata: { decimals: 2 }, isProgrammable: true, confidentialNotes: 3, confidentialRefsDigest: digest },
  };
}

const row = () => useHoldingsValuation().holdings.value.find((r) => r.unit === UNIT)!;

beforeEach(() => {
  setStore();
  clearReveal();
});

describe('useHoldingsValuation — confidential notes', () => {
  it('hides the note count until a reveal', () => {
    expect(row()).toMatchObject({ confidentialHidden: true, confidentialNotes: 3, balance: 0 });
    expect(row().revealedDisplay).toBeUndefined();
  });

  it('shows the exact revealed total with its unreadable count', () => {
    applyReveal({ kind: 'ok', walletId: 7, amounts: { [UNIT]: { total: BIG, opened: 2, unreadable: 1, refsDigest: 'd1' } } }, beginReveal());
    expect(row()).toMatchObject({ confidentialHidden: false, revealedDisplay: '184,467,440,737,095,516.15', confidentialUnreadable: 1 });
  });

  it('hides again when the notes change', () => {
    applyReveal({ kind: 'ok', walletId: 7, amounts: { [UNIT]: { total: '100', opened: 3, unreadable: 0, refsDigest: 'd1' } } }, beginReveal());
    setStore('Normal', 'd2');
    expect(row().confidentialHidden).toBe(true);
  });

  it('keeps the plain row for a wallet that cannot derive the viewing key', () => {
    setStore('Watch');
    const r = row();
    expect(r.confidentialHidden).toBeUndefined();
    expect(r.balance).toBe(0.03);
  });
});
