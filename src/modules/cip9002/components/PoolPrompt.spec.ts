// src/modules/cip9002/components/PoolPrompt.spec.ts
//
// The shielded pool's side-panel prompts: the proving-key consent names the effect and asks for the password;
// the spend's confirmation shows the amounts and recipients Gero verified (never page text), and Sign answers only
// {confirmed: true}; the password is checked before it is handed back. Vuetify is replaced by plain elements;
// translations come from the real locale files.
import { describe, it, expect, vi, afterEach } from 'vitest';
import { mount, type VueWrapper } from '@vue/test-utils';
import * as Vue from 'vue';
import { mockGlobalProperties } from '@test/helpers/globalProperties';
import us from '@/plugins/i18n/us';

const interpolate = (text: string, params?: Record<string, unknown>) =>
  text.replace(/\{(\w+)\}/g, (_, name: string) => String(params?.[name] ?? `{${name}}`));

vi.mock('@/chrome/messaging', () => ({ Messaging: { sendToBackgroundFromOptions: vi.fn() } }));
vi.mock('@/shared/composables/useTranslation', async () => {
  const dict = (await import('@/plugins/i18n/us')).default as Record<string, string>;
  const fill = (text: string, params?: Record<string, unknown>) =>
    text.replace(/\{(\w+)\}/g, (_, name: string) => String(params?.[name] ?? `{${name}}`));
  return { useTranslation: () => ({ t: (key: string, params?: Record<string, unknown>) => fill(dict[key] ?? key, params) }) };
});
vi.mock('@/sidepanel/composables/useChainContext', () => ({ useChainContext: () => ({ themeColors: { value: { primary: '#fff' } } }) }));

// @ts-ignore — tsconfig has no `*.vue` module shim (see SupportAuthPrompt.spec.ts).
import PoolPrompt from '@/modules/cip9002/components/PoolPrompt.vue';
import { Messaging } from '@/chrome/messaging';
import type { PoolPromptPayload } from '@/services/cip9002/poolRequest';

const dict = us as Record<string, string>;
const stubs = {
  'v-text-field': {
    props: ['modelValue', 'label', 'errorMessages'],
    template: '<label><input class="pw" :value="modelValue" @input="$emit(\'update:modelValue\', $event.target.value)" /><span class="err">{{ errorMessages }}</span></label>',
  },
  'v-btn': { props: ['disabled', 'loading'], emits: ['click'], template: '<button :disabled="disabled" @click="$emit(\'click\')"><slot /></button>' },
  'v-icon': true,
};

let wrapper: VueWrapper | null = null;
const mountWith = (payload: PoolPromptPayload) => {
  wrapper = mount(PoolPrompt, {
    props: { payload },
    global: { config: { globalProperties: mockGlobalProperties({ $t: (key: string, params?: Record<string, unknown>) => interpolate(dict[key] ?? key, params) }) }, stubs },
  });
  return wrapper;
};
afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  vi.mocked(Messaging.sendToBackgroundFromOptions).mockReset();
});

const POOL = '00112233445566778899aabbccddeeff00112233445566778899aabb';
const BOB = 'stake_test1uzefp8c9h4rxkp4a3xnn2qd2fh5z3jkn6q4a0w5pcxlz8eslg3ma0';
const OWN = 'stake_test1urgxzyl3vkqr5shyk7ytjkd3w3r7a5tvy7d4xslu4yktftg0ypdwl';

describe('PoolPrompt', () => {
  it('shows a pay summary with the verified amounts and the recipient, and Sign answers only {confirmed: true}', async () => {
    const w = mountWith({
      website: 'https://pool.example', op: 'spendConfirm',
      summary: { kind: 'pay', poolId: POOL, validUntil: '1800000000000', lines: [{ to: 'recipient', v: '25', recipient: BOB }, { to: 'change', v: '35' }] },
    });
    const text = w.text();
    expect(text).toContain(interpolate(dict['pool.pay'], { amount: '25', recipient: BOB }));
    expect(text).toContain(interpolate(dict['pool.change'], { amount: '35' }));
    expect(text).toContain(POOL);
    await w.find('button.pool-sign').trigger('click');
    expect(w.emitted('approve')).toEqual([[{ confirmed: true }]]);
    expect(Messaging.sendToBackgroundFromOptions).not.toHaveBeenCalled();
  });

  it('shows a join and an exit as Gero computed them; Decline rejects', async () => {
    const join = mountWith({ website: 'https://pool.example', op: 'spendConfirm', summary: { kind: 'join', poolId: POOL, expiry: '1900000000000', validUntil: '1800000000000' } });
    expect(join.text()).toContain(POOL);
    expect(join.text()).toContain(dict['pool.join'].split(' {pool}')[0]);
    join.unmount();
    const exit = mountWith({ website: 'https://pool.example', op: 'spendConfirm', summary: { kind: 'exit', poolId: POOL, validUntil: '1800000000000', v: '60', own: true, recipient: OWN } });
    expect(exit.text()).toContain(interpolate(dict['pool.exitOwn'], { amount: '60', recipient: OWN }));
    await exit.find('button.pool-decline').trigger('click');
    expect(exit.emitted('reject')).toHaveLength(1);
    expect(exit.emitted('approve')).toBeUndefined();
  });

  it('asks for consent with the password for the proving key, and hands the password back only once it checks', async () => {
    const w = mountWith({ website: 'https://pool.example', op: 'provingKey', generation: 0, consent: true });
    expect(w.text()).toContain(interpolate(dict['pool.consentLead'], { origin: 'pool.example' }));
    const send = vi.mocked(Messaging.sendToBackgroundFromOptions);
    send.mockResolvedValueOnce({ data: { success: false } } as never);
    await w.find('input.pw').setValue('wrong');
    await w.find('button.pool-submit').trigger('click');
    await Vue.nextTick();
    await Vue.nextTick();
    expect(w.emitted('approve')).toBeUndefined();
    expect(w.find('.err').text()).toBe(dict['pool.wrongPassword']);
    send.mockResolvedValueOnce({ data: { success: true } } as never);
    await w.find('input.pw').setValue('right');
    await w.find('button.pool-submit').trigger('click');
    await Vue.nextTick();
    await Vue.nextTick();
    expect(w.emitted('approve')).toEqual([[{ password: 'right' }]]);
  });

  it('names the kind of action on the spend unlock step', () => {
    const w = mountWith({ website: 'https://pool.example', op: 'spendUnlock', kind: 'exit', generation: 0 });
    expect(w.text()).toContain(interpolate(dict['pool.unlockSpend'], { origin: 'pool.example', kind: dict['pool.kind.exit'] }));
  });
});
