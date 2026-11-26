// src/modules/cip9002/components/Cip113SignSummaryPoolLabel.spec.ts
//
// In the panel: the verified summary may carry a pool label (poolLabel.ts ties the Enter's core to the token's
// own pool). The panel shows it, with the full policy id, only after verification and only for a well-formed label;
// anything else (no label, a malformed one, a summary-level `pool` field, a locale without the wording) leaves the
// neutral wording. The wording key is `cip113Sign.poolOfToken`; this spec supplies it in a test dictionary, so the
// behaviour does not depend on whether the shipped locale has it yet. Vuetify is replaced by plain elements.
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mount, type VueWrapper } from '@vue/test-utils';
import * as Vue from 'vue';
import { mockGlobalProperties } from '@test/helpers/globalProperties';
import us from '@/plugins/i18n/us';

vi.mock('@/chrome/messaging', () => ({ Messaging: { sendToBackgroundFromOptions: vi.fn() } }));

// eslint-disable-next-line @typescript-eslint/no-explicit-any -- minimal stand-in for the chrome namespace
(globalThis as any).chrome = {
  runtime: { id: 'x', getURL: (p: string) => `chrome-extension://x/${p}`, onMessage: { addListener: () => undefined, removeListener: () => undefined } },
};

// @ts-ignore — tsconfig has no `*.vue` module shim (see SupportAuthPrompt.spec.ts).
import Cip113SignSummary from '@/modules/cip9002/components/Cip113SignSummary.vue';
import { Messaging } from '@/chrome/messaging';
import type { Cip113SignSummary as Summary } from '@/services/cip9002/cip113SignGate';

const KEY = 'cip113Sign.poolOfToken';
const WORDING = 'Your note goes into the shielded pool of token {policy} (pool {core})';
const withWording: Record<string, string> = { ...(us as Record<string, string>), [KEY]: WORDING };
const withoutWording: Record<string, string> = Object.fromEntries(Object.entries(us as Record<string, string>).filter(([k]) => k !== KEY));
const interpolate = (text: string, params?: Record<string, unknown>) =>
  text.replace(/\{(\w+)\}/g, (_, name: string) => String(params?.[name] ?? `{${name}}`));

const P = 'e0'.repeat(28);
const CORE = 'c0'.repeat(28);
const PLB = 'be59f7750a5d947bb649e70d574d066791ec34a1dfee2a087c8511e3';
const HOLD = 'ab'.repeat(16);
const LINES = [{ policyId: P, plbHash: PLB, delta: '-60' }];
const SUMMARY: Summary = {
  txId: 'ee'.repeat(32), feeLovelace: '200000', wallet: { lovelace: '-200000', assets: [] },
  programmableInputs: [], programmableOutputs: [], outgoing: [], mint: [], amountsConfidential: true,
};
const stubs = {
  'v-text-field': {
    props: ['modelValue', 'label', 'errorMessages', 'disabled'],
    template: '<label><input class="pw" :value="modelValue" :disabled="disabled" @input="$emit(\'update:modelValue\', $event.target.value)" /></label>',
  },
  'v-btn': { props: ['disabled', 'loading'], emits: ['click'], template: '<button :disabled="disabled" @click="$emit(\'click\')"><slot /></button>' },
  'v-icon': true,
};

let wrapper: VueWrapper | null = null;
function mountWith(dict: Record<string, string>, summary: Summary = SUMMARY) {
  wrapper = mount(Cip113SignSummary, {
    props: { summary, approvalId: 'a', pendingId: 'p' },
    global: {
      config: { globalProperties: mockGlobalProperties({
        $t: (key: string, params?: Record<string, unknown>) => interpolate(dict[key] ?? key, params),
        $te: (key: string) => Object.prototype.hasOwnProperty.call(dict, key),
      }) },
      stubs,
    },
  });
  return wrapper;
}
const send = vi.mocked(Messaging.sendToBackgroundFromOptions);
async function verifyWith(w: VueWrapper, reply: unknown) {
  send.mockResolvedValueOnce({ data: reply } as never);
  await w.find('input.pw').setValue('pw');
  await w.find('button.cip113-verify').trigger('click');
  await Vue.nextTick();
  await Vue.nextTick();
}

beforeEach(() => send.mockReset());
afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
});

describe('Cip113SignSummary: the verified pool label', () => {
  it('shows the label with the full policy id once verification returns one', async () => {
    const w = mountWith(withWording);
    expect(w.find('.cip113-pool-label').exists()).toBe(false);
    await verifyWith(w, { holdId: HOLD, verifiedSummary: { lines: LINES, pool: { policyId: P, core: CORE } } });
    const label = w.find('.cip113-pool-label');
    expect(label.exists()).toBe(true);
    expect(label.text()).toContain(P);
    expect(label.text()).toMatch(/^Your note goes into the shielded pool of token /);
  });

  it('shows no label without one, with a malformed one, or from the structural summary', async () => {
    for (const verifiedSummary of [{ lines: LINES }, { lines: LINES, pool: { policyId: P } }, { lines: LINES, pool: { policyId: P, core: 'zz' } }]) {
      const w = mountWith(withWording, { ...SUMMARY, pool: { policyId: P, core: CORE } } as unknown as Summary);
      await verifyWith(w, { holdId: HOLD, verifiedSummary });
      expect(w.find('.cip113-pool-label').exists()).toBe(false);
      expect(w.text()).not.toMatch(/shielded pool/i);
      w.unmount();
      wrapper = null;
    }
  });

  it('shows no label (never the raw key) when the locale lacks the wording', async () => {
    const w = mountWith(withoutWording);
    await verifyWith(w, { holdId: HOLD, verifiedSummary: { lines: LINES, pool: { policyId: P, core: CORE } } });
    expect(w.find('.cip113-pool-label').exists()).toBe(false);
    expect(w.text()).not.toContain(KEY);
  });
});
