// src/modules/cip9002/components/Cip113SignSummaryPool.spec.ts
//
// WP-89 in the panel, after re-review: there is no "shielded pool" wording at all. A script owner (a pool's vault
// included) is shown in today's neutral wording, and nothing on the summary, not even a stray `pool` field, makes the
// panel name a pool (cip113PoolLabels.spec.ts pins the gate side). Vuetify is replaced by plain elements; translations
// come from the real English locale.
import { describe, it, expect, vi, afterEach } from 'vitest';
import { mount, type Wrapper } from '@vue/test-utils';
import Vue from 'vue';
import us from '@/plugins/i18n/us';

vi.mock('@/chrome/messaging', () => ({ Messaging: { sendToBackgroundFromOptions: vi.fn() } }));

// eslint-disable-next-line @typescript-eslint/no-explicit-any -- minimal stand-in for the chrome namespace
(globalThis as any).chrome = {
  runtime: { id: 'x', getURL: (p: string) => `chrome-extension://x/${p}`, onMessage: { addListener: () => undefined, removeListener: () => undefined } },
};

// @ts-ignore — tsconfig has no `*.vue` module shim (see SupportAuthPrompt.spec.ts).
import Cip113SignSummary from '@/modules/cip9002/components/Cip113SignSummary.vue';
import type { Cip113SignSummary as Summary } from '@/services/cip9002/cip113SignGate';

const dict = us as Record<string, string>;
const interpolate = (text: string, params?: Record<string, unknown>) =>
  text.replace(/\{(\w+)\}/g, (_, name: string) => String(params?.[name] ?? `{${name}}`));
const stubs = {
  'v-text-field': { template: '<input />' },
  'v-btn': { template: '<button><slot /></button>' },
  'v-icon': true,
};

const PLB = 'be59f7750a5d947bb649e70d574d066791ec34a1dfee2a087c8511e3';
const CORE = 'c0'.repeat(28);
const base = (over: Partial<Summary> = {}): Summary => ({
  txId: 'ee'.repeat(32), feeLovelace: '200000', wallet: { lovelace: '-200000', assets: [] },
  programmableInputs: [], programmableOutputs: [], outgoing: [], mint: [], amountsConfidential: true, ...over,
});
const scriptGroup = { plbHash: PLB, owner: { type: 'script' as const, hash: CORE }, ownerIsOwn: false, outputCount: 1, lovelace: '1500000', assets: [] };
const scriptInput = { ref: `${'11'.repeat(32)}#1`, plbHash: PLB, owner: { type: 'script' as const, hash: CORE }, ownerIsOwn: false, lovelace: '1500000', assets: [] };

let wrapper: Wrapper<Vue> | null = null;
const mountWith = (summary: Summary) => {
  wrapper = mount(Cip113SignSummary, {
    propsData: { summary, approvalId: 'a', pendingId: 'p' },
    mocks: { $t: (key: string, params?: Record<string, unknown>) => interpolate(dict[key] ?? key, params) },
    stubs,
  });
  return wrapper;
};
afterEach(() => {
  wrapper?.destroy();
  wrapper = null;
});

const neutralScript = interpolate(dict['cip113Sign.ownerScript'], { hash: '' }).trim();

describe('Cip113SignSummary: no shielded pool wording', () => {
  it('shows a script-owned output group in the neutral wording, never a pool', () => {
    for (const group of [scriptGroup, { ...scriptGroup, pool: 'into' }]) {
      const text = mountWith(base({ programmableOutputs: [group as Summary['programmableOutputs'][number]] })).text();
      expect(text).toContain(neutralScript);
      expect(text).not.toMatch(/shielded pool/i);
      wrapper!.destroy();
      wrapper = null;
    }
  });

  it('shows a script-owned input in the neutral wording, never a pool', () => {
    for (const input of [scriptInput, { ...scriptInput, pool: 'out-of' }]) {
      const text = mountWith(base({ programmableInputs: [input as Summary['programmableInputs'][number]] })).text();
      expect(text).toContain(neutralScript);
      expect(text).not.toMatch(/shielded pool/i);
      wrapper!.destroy();
      wrapper = null;
    }
  });

  it('has no wording keys for a pool direction in the locale', () => {
    // Production path WP-119 (approved test-change category G3, logged in docs/work/wp-119-gero.md): the one allowed
    // key is the verified pool-of-token label, shown only after verification (Cip113SignSummaryPoolLabel.spec.ts).
    expect(Object.keys(dict).filter((k) => /^cip113Sign\.pool/.test(k))).toEqual(['cip113Sign.poolOfToken']);
  });
});
