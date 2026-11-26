// src/sidepanel/components/TokenListConfidential.spec.ts
//
// The side panel's token list with CIP-113 confidential notes: a note row reads "N notes · amount hidden" with a Reveal
// action and sends nothing on load; Reveal opens the dialog; a revealed row shows the exact total (above 2^53) with its
// unreadable count; a stale reveal hides again; a watch wallet keeps today's plain row. Vuetify tags are stubbed and the
// market/price/Midnight sources are mocked: only the confidential wiring is under test.
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mount, type VueWrapper } from '@vue/test-utils';
import * as Vue from 'vue';
import { mockGlobalProperties } from '@test/helpers/globalProperties';

vi.mock('@/chrome/messaging', () => ({ Messaging: { sendToBackgroundFromOptions: vi.fn() } }));
vi.mock('@/modules/market/composables/useMarketData', async () => {
  const { ref } = await import('vue');
  return { useMarketData: () => ({ allTokens: ref([]), adaData: ref(null) }), getTokenByUnit: () => null };
});
vi.mock('@/stores/priceStore', () => ({ priceStore: { adaUsd: { lastPrice: 0 } } }));
vi.mock('../composables/useAdaLovelace', async () => {
  const { computed } = await import('vue');
  return { useAdaLovelace: () => ({ adaLovelace: computed(() => 5_000_000) }) };
});
vi.mock('@/stores/midnightStore', () => ({ midnightStore: {} }));
vi.mock('@/chains/midnight/midnightTokenBalances', () => ({ midnightTokenBalances: () => [] }));
vi.mock('@/chains/midnight/midnightTokenRegistry', () => ({ midnightTokenMeta: () => null }));
vi.mock('@/assets/svg/midnight.svg', () => ({ default: '' }));
vi.mock('@/modules/cip9002/components/ConfidentialRevealDialog.vue', async () => {
  const { h } = await import('vue');
  return { default: { name: 'ConfidentialRevealDialog', props: ['modelValue'], render() { return h('div', { class: (this as { modelValue?: boolean }).modelValue ? 'reveal-dialog open' : 'reveal-dialog' }); } } };
});

// @ts-ignore — tsconfig has no `*.vue` module shim (see SupportAuthPrompt.spec.ts).
import TokenList from './TokenList.vue';
import { Messaging } from '@/chrome/messaging';
import { walletStore } from '@/stores/walletStore';
import { applyReveal, beginReveal, clearReveal } from '@/modules/cip9002/composables/useConfidentialReveal';
import us from '@/plugins/i18n/us';

const UNIT = 'aa'.repeat(28) + '6e6f7465';
const dict = us as Record<string, string>;
const interpolate = (text: string, params?: Record<string, unknown>) =>
  text.replace(/\{(\w+)\}/g, (_, name: string) => String(params?.[name] ?? `{${name}}`));
const send = vi.mocked(Messaging.sendToBackgroundFromOptions);

function setStore(type = 'Normal', digest = 'd1') {
  walletStore.isLocked = false;
  walletStore.loggedWallet = { id: 7, chain: 'Cardano', network: 'Preview', type };
  walletStore.tokens = {};
  walletStore.config = { hideBalances: false };
  walletStore.programmableTokens = {
    // cip113Registered: upstream lists an unverified programmable token only when the CIP-113 registry knows it.
    [UNIT]: { unit: UNIT, name: 'note', quantity: '3', metadata: { decimals: 2 }, isProgrammable: true, cip113Registered: true, confidentialNotes: 3, confidentialRefsDigest: digest },
  };
}

let wrapper: VueWrapper | null = null;
function mountList() {
  wrapper = mount(TokenList, {
    global: {
      config: { globalProperties: mockGlobalProperties({ $t: (key: string, params?: Record<string, unknown>) => interpolate(dict[key] ?? key, params) }) },
      stubs: { 'v-avatar': true, 'v-icon': true, 'v-tooltip': true },
    },
  });
  return wrapper;
}
const amountText = (w: VueWrapper) => w.findAll('.token-amount').map((x) => x.text()).join(' | ');

beforeEach(() => {
  send.mockReset();
  setStore();
  clearReveal();
});
afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
});

describe('TokenList — confidential notes', () => {
  it('shows "N notes · amount hidden" with Reveal, and sends nothing on load', async () => {
    const w = mountList();
    await Vue.nextTick();
    expect(amountText(w)).toContain(interpolate(dict['confidentialReveal.hidden'], { count: 3 }));
    expect(w.find('a.reveal-link').exists()).toBe(true);
    expect(send).not.toHaveBeenCalled();
  });

  it('opens the dialog from Reveal', async () => {
    const w = mountList();
    expect(w.find('.reveal-dialog.open').exists()).toBe(false);
    await w.find('a.reveal-link').trigger('click');
    expect(w.find('.reveal-dialog.open').exists()).toBe(true);
  });

  it('shows the exact revealed total above 2^53, with its unreadable count', async () => {
    applyReveal({ kind: 'ok', walletId: 7, amounts: { [UNIT]: { total: '18446744073709551615', opened: 2, unreadable: 1, refsDigest: 'd1' } } }, beginReveal());
    const w = mountList();
    await Vue.nextTick();
    expect(amountText(w)).toContain(`184,467,440,737,095,516.15 · ${interpolate(dict['confidentialReveal.unreadable'], { count: 1 })}`);
    expect(w.find('a.reveal-link').exists()).toBe(false);
  });

  it('hides again when the notes change', async () => {
    applyReveal({ kind: 'ok', walletId: 7, amounts: { [UNIT]: { total: '100', opened: 3, unreadable: 0, refsDigest: 'd1' } } }, beginReveal());
    setStore('Normal', 'd2');
    const w = mountList();
    await Vue.nextTick();
    expect(amountText(w)).toContain(interpolate(dict['confidentialReveal.hidden'], { count: 3 }));
  });

  it('keeps the plain row, with no Reveal, for a watch wallet', async () => {
    setStore('Watch');
    const w = mountList();
    await Vue.nextTick();
    expect(w.find('a.reveal-link').exists()).toBe(false);
    expect(w.find('.reveal-dialog').exists()).toBe(false);
    expect(amountText(w)).toContain('0.03');
    expect(amountText(w)).not.toContain(interpolate(dict['confidentialReveal.hidden'], { count: 3 }));
  });
});
