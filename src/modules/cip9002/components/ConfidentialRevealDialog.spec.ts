// src/sidepanel/components/ConfidentialRevealDialog.spec.ts
//
// The Reveal dialog: nothing is sent until the user submits a password; it sends CIP113_REVEAL_AMOUNTS with
// { password } and nothing else; a wrong password or a refusal stays in the dialog with its message; an ok reply goes
// into this page's reveal state and closes the dialog. Vuetify tags are stubbed, as in Cip113SignSummary.spec.ts.
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mount, type Wrapper } from '@vue/test-utils';
import Vue from 'vue';

vi.mock('@/chrome/messaging', () => ({ Messaging: { sendToBackgroundFromOptions: vi.fn() } }));

// @ts-ignore — tsconfig has no `*.vue` module shim (see SupportAuthPrompt.spec.ts).
import ConfidentialRevealDialog from './ConfidentialRevealDialog.vue';
import { Messaging } from '@/chrome/messaging';
import { MessageTypes } from '@/models/MessageTypes';
import { walletStore } from '@/stores/walletStore';
import { clearReveal, revealedFor } from '@/modules/cip9002/composables/useConfidentialReveal';
import us from '@/plugins/i18n/us';

const UNIT = 'aa'.repeat(28) + '6e6f7465';
const dict = us as Record<string, string>;
const interpolate = (text: string, params?: Record<string, unknown>) =>
  text.replace(/\{(\w+)\}/g, (_, name: string) => String(params?.[name] ?? `{${name}}`));

const stubs = {
  'v-dialog': { props: ['value'], template: '<div v-if="value" class="dialog"><slot /></div>' },
  'v-text-field': {
    props: ['value', 'errorMessages'],
    template: '<label><input class="pw" :value="value" @input="$emit(\'input\', $event.target.value)" /><span class="err">{{ errorMessages }}</span></label>',
  },
  'v-btn': { props: ['disabled', 'loading'], template: '<button :disabled="disabled" @click="$emit(\'click\')"><slot /></button>' },
  'v-icon': true,
};

const send = vi.mocked(Messaging.sendToBackgroundFromOptions);
let wrapper: Wrapper<Vue> | null = null;

function mountOpen() {
  wrapper = mount(ConfidentialRevealDialog, {
    propsData: { value: true },
    mocks: { $t: (key: string, params?: Record<string, unknown>) => interpolate(dict[key] ?? key, params) },
    stubs,
  });
  return wrapper;
}

async function submitWith(w: Wrapper<Vue>, reply: unknown, password = 'pw') {
  send.mockResolvedValueOnce({ data: reply } as never);
  await w.find('input.pw').setValue(password);
  await w.findAll('button').at(1).trigger('click');
  await Vue.nextTick();
  await Vue.nextTick();
}

beforeEach(() => {
  send.mockReset();
  walletStore.isLocked = false;
  walletStore.loggedWallet = { id: 7, chain: 'Cardano', network: 'Preprod', type: 'Normal' };
  walletStore.programmableTokens = { [UNIT]: { unit: UNIT, quantity: '2', isProgrammable: true, confidentialNotes: 2, confidentialRefsDigest: 'd1' } };
  clearReveal();
});
afterEach(() => {
  wrapper?.destroy();
  wrapper = null;
});

describe('ConfidentialRevealDialog', () => {
  it('sends nothing until submitted', async () => {
    mountOpen();
    await Vue.nextTick();
    expect(send).not.toHaveBeenCalled();
  });

  it('sends CIP113_REVEAL_AMOUNTS with the password only, installs the totals and closes', async () => {
    const w = mountOpen();
    await submitWith(w, { kind: 'ok', walletId: 7, amounts: { [UNIT]: { total: '350', opened: 2, unreadable: 0, refsDigest: 'd1' } } });
    expect(send).toHaveBeenCalledTimes(1);
    expect(send.mock.calls[0][0]).toEqual({ method: MessageTypes.CIP113_REVEAL_AMOUNTS, data: { password: 'pw' } });
    expect(revealedFor(UNIT)?.total).toBe('350');
    expect((w.emitted('input') ?? []).at(-1)?.[0]).toBe(false);
  });

  it('keeps the dialog open with the wrong-password message', async () => {
    const w = mountOpen();
    await submitWith(w, { kind: 'wrong-password' });
    expect(w.find('.err').text()).toBe(dict['confidentialViewing.wrongPassword']);
    expect(w.emitted('input')).toBeUndefined();
    expect(revealedFor(UNIT)).toBeNull();
  });

  it('shows the refusal reason', async () => {
    const w = mountOpen();
    await submitWith(w, { kind: 'refused', reason: 'wallet-type' });
    expect(w.find('.err').text()).toBe(dict['confidentialReveal.refused.wallet-type']);
  });

  it('does not install a reply for another wallet', async () => {
    const w = mountOpen();
    await submitWith(w, { kind: 'ok', walletId: 8, amounts: { [UNIT]: { total: '1', opened: 1, unreadable: 0, refsDigest: 'd1' } } });
    expect(revealedFor(UNIT)).toBeNull();
    expect(w.emitted('input')).toBeUndefined();
  });

  it('says the wallet locked when a lock dropped the reply', async () => {
    const w = mountOpen();
    send.mockImplementationOnce(async () => {
      walletStore.isLocked = true;
      return { data: { kind: 'ok', walletId: 7, amounts: { [UNIT]: { total: '1', opened: 1, unreadable: 0, refsDigest: 'd1' } } } } as never;
    });
    await w.find('input.pw').setValue('pw');
    await w.findAll('button').at(1).trigger('click');
    await Vue.nextTick();
    await Vue.nextTick();
    expect(w.find('.err').text()).toBe(dict['confidentialReveal.refused.locked']);
    expect(revealedFor(UNIT)).toBeNull();
  });
});
