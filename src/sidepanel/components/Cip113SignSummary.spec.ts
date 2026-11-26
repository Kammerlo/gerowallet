// src/sidepanel/components/Cip113SignSummary.spec.ts
//
// The CIP-113 part of the side panel's signTx approval (the notes CIP §7.2 rules 5 to 9): the password "unlocks verification"; the panel sends CIP113_SIGN_HOLD with
// {password, approvalId, pendingId} and nothing else; it shows the verified per-policy
// figures for the user's own notes, a block with its fixed reason and a Dismiss, or an
// ended request; it never holds witnesses and never persists the summary.
//
// Vuetify is not installed on this test's Vue instance: the few Vuetify tags the component
// uses are replaced by plain elements. Translations come from the real locale files.
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mount, type VueWrapper } from '@vue/test-utils';
import * as Vue from 'vue';
import { mockGlobalProperties } from '@test/helpers/globalProperties';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

vi.mock('@/chrome/messaging', () => ({ Messaging: { sendToBackgroundFromOptions: vi.fn() } }));
// Upstream's useTranslation reads the global vue-i18n instance (locale us). Route it to the mounted component's
// $t/$tc, as the component's own translation did before, so the de and es doubles below reach every rendered line.
vi.mock('@/shared/composables/useTranslation', async (importOriginal) => {
  const { getCurrentInstance } = await import('vue');
  const original = await importOriginal<typeof import('@/shared/composables/useTranslation')>();
  type Translate = { $t: (key: string, params?: Record<string, unknown>) => string; $tc: (key: string, choice?: number, params?: Record<string, unknown>) => string };
  return {
    useTranslation: () => {
      const proxy = getCurrentInstance()?.proxy as unknown as Translate | undefined;
      // Outside a component's setup there is no instance: keep upstream's global translation there.
      if (!proxy) return original.useTranslation();
      return {
        t: (key: string, params?: Record<string, unknown>) => proxy.$t(key, params),
        tc: (key: string, choice?: number, params?: Record<string, unknown>) => proxy.$tc(key, choice, params),
      };
    },
  };
});
// DAppOverlay leans on auto-imported Vue globals (unplugin-auto-import) the test runner does not
// set up; its fiat converter is the one module that needs them at load.
vi.mock('@/shared/composables/useCurrencyConverter', async () => {
  const { ref, computed } = await import('vue');
  return {
    useCurrencyConverter: () => ({
      convertFiat: () => null, usdToEurRate: ref(1), loading: ref(false), error: ref(null), loadExchangeRate: async () => undefined,
      currentCurrency: computed(() => 'USD'), shouldConvert: computed(() => false), getCurrencySymbol: () => '$',
      resetRateLoaded: () => undefined, forceReloadRate: async () => undefined,
    }),
  };
});
// BottomSheet is imported by DAppOverlay's <script setup>, which name stubs cannot reach.
// (A render function: module mocks get the runtime-only Vue build, without the template compiler.)
vi.mock('./BottomSheet.vue', async () => {
  const { h } = await import('vue');
  return { default: {
    name: 'BottomSheet',
    render(this: { $slots: Vue.Slots }) {
      return h('div', [...(this.$slots['default']?.() ?? []), ...(this.$slots['footer']?.({}) ?? [])]);
    },
  } };
});
// DAppOverlay's request source (the panel-lifetime hub) for the behavioural Sign-button test.
vi.mock('../composables/useDAppOverlay', async () => {
  const { ref } = await import('vue');
  const request = ref<unknown>(null);
  const approve = vi.fn();
  const reject = vi.fn();
  return {
    __test: { request, approve, reject },
    useDAppOverlay: () => ({
      isVisible: ref(true), currentRequest: request, requestQueue: ref([]), connectionLost: ref(false),
      approve, reject, rejectQueued: vi.fn(), rejectAll: vi.fn(), setOverlayReady: vi.fn(),
    }),
  };
});

// @ts-ignore — tsconfig has no `*.vue` module shim (see SupportAuthPrompt.spec.ts).
import Cip113SignSummary from '@/modules/cip9002/components/Cip113SignSummary.vue';
import { Messaging } from '@/chrome/messaging';
import { MessageTypes } from '@/models/MessageTypes';
import { CIP113_SIGN_REFUSAL_MESSAGE } from '@/chrome/config';
import us from '@/plugins/i18n/us';
import de from '@/plugins/i18n/de';
import es from '@/plugins/i18n/es';

const OWN = 'abcdefghijklmnopabcdefghijklmnop';
const P = 'c0'.repeat(28);
const J = 'c1'.repeat(28);
const PLB = '35622813d81ba2d6e068c7d52f6fdad5aa2a5d84b212ec3e28716c16';
const HOLD = 'ab'.repeat(16);
const PW = 'correct horse battery staple';
const DICTS: Record<string, Record<string, string>> = { us, de, es };

const listeners = new Set<(message: unknown, sender: chrome.runtime.MessageSender) => void>();
const storageSet = vi.fn();
// eslint-disable-next-line @typescript-eslint/no-explicit-any -- minimal stand-in for the chrome namespace
(globalThis as any).chrome = {
  runtime: {
    id: OWN,
    getURL: (path: string) => `chrome-extension://${OWN}/${path}`,
    onMessage: {
      addListener: (fn: (message: unknown, sender: chrome.runtime.MessageSender) => void) => listeners.add(fn),
      removeListener: (fn: (message: unknown, sender: chrome.runtime.MessageSender) => void) => listeners.delete(fn),
    },
  },
  storage: { local: { set: storageSet, get: async () => ({}) }, session: { set: storageSet, get: async () => ({}) } },
};

const background = { id: OWN, url: `chrome-extension://${OWN}/background.js` } as chrome.runtime.MessageSender;
const contentScript = { id: OWN, url: 'https://evil.example/', tab: { id: 3 } } as unknown as chrome.runtime.MessageSender;
const broadcast = (message: unknown, sender = background) => { for (const fn of [...listeners]) fn(message, sender); };

const STRUCTURAL = {
  txId: 'ee'.repeat(32),
  feeLovelace: '500000',
  wallet: { lovelace: '-2500000', assets: [] },
  programmableInputs: [],
  programmableOutputs: [],
  outgoing: [],
  mint: [],
  amountsConfidential: true as const,
};

const interpolate = (text: string, params?: Record<string, unknown>) =>
  text.replace(/\{(\w+)\}/g, (_, name: string) => String(params?.[name] ?? `{${name}}`));

const stubs = {
  'v-text-field': {
    props: ['modelValue', 'label', 'errorMessages', 'disabled'],
    template: '<label><span class="label">{{ label }}</span><input class="pw" :value="modelValue" :disabled="disabled" @input="$emit(\'update:modelValue\', $event.target.value)" /><span class="err">{{ errorMessages }}</span></label>',
  },
  'v-btn': { props: ['disabled', 'loading'], emits: ['click'], template: '<button :disabled="disabled" @click="$emit(\'click\')"><slot /></button>' },
  'v-icon': true,
};

let wrapper: VueWrapper | null = null;
function mountWith(locale = 'us', approvalId = 'approval-1', pendingId = 'pending-1') {
  const dict = DICTS[locale];
  wrapper = mount(Cip113SignSummary, {
    props: { summary: STRUCTURAL, approvalId, pendingId },
    global: { config: { globalProperties: mockGlobalProperties({ $t: (key: string, params?: Record<string, unknown>) => interpolate(dict[key] ?? key, params) }) }, stubs },
  });
  return wrapper;
}

const send = vi.mocked(Messaging.sendToBackgroundFromOptions);
async function verifyWith(w: VueWrapper, reply: unknown, password = PW) {
  send.mockResolvedValueOnce({ data: reply } as never);
  await w.find('input.pw').setValue(password);
  await w.find('button.cip113-verify').trigger('click');
  await Vue.nextTick();
  await Vue.nextTick();
}
const lastEmitted = (w: VueWrapper, event: string) => (w.emitted(event) ?? []).at(-1)?.[0];

beforeEach(() => {
  send.mockReset();
  storageSet.mockReset();
});
afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
});

describe('Cip113SignSummary: verification', () => {
  it('the password field says it unlocks verification', () => {
    const w = mountWith();
    expect(w.find('.label').text()).toBe(us['cip113Sign.passwordUnlocksVerification']);
    expect(us['cip113Sign.passwordUnlocksVerification']).toMatch(/unlocks verification/);
    expect(lastEmitted(w, 'phase')).toBe('locked');
  });

  it('sends CIP113_SIGN_HOLD with exactly {password, approvalId, pendingId}, then shows the verified figures', async () => {
    const w = mountWith();
    await verifyWith(w, { holdId: HOLD, verifiedSummary: { lines: [{ policyId: P, plbHash: PLB, delta: '-60' }, { policyId: J, plbHash: PLB, delta: '15' }] } });
    expect(send).toHaveBeenCalledTimes(1);
    expect(send.mock.calls[0][0]).toEqual({ method: MessageTypes.CIP113_SIGN_HOLD, data: { password: PW, approvalId: 'approval-1', pendingId: 'pending-1' } });
    expect(lastEmitted(w, 'held')).toBe(HOLD);
    expect(lastEmitted(w, 'phase')).toBe('verified');
    // The password does not linger in the component.
    expect((w.find('input.pw').exists() ? (w.find('input.pw').element as HTMLInputElement).value : '')).toBe('');
    const text = w.text();
    // The full policy id, never a truncated one a lookalike policy could match (S1).
    expect(text).toContain(interpolate(us['cip113Sign.verifiedDrop'], { policy: P, amount: '60' }));
    expect(text).toContain(interpolate(us['cip113Sign.verifiedRise'], { policy: J, amount: '15' }));
    expect(text).not.toContain(us['cip113Sign.newToYou']);
    // Never a total across policies.
    expect(text).not.toMatch(/\b75\b|\b45\b/);
  });

  it('S1: a rise in a policy the user spent no note of is marked "new to you", in every locale', async () => {
    for (const locale of ['us', 'de', 'es']) {
      const w = mountWith(locale);
      await verifyWith(w, { holdId: HOLD, verifiedSummary: { lines: [
        { policyId: P, plbHash: PLB, delta: '-60' },
        { policyId: J, plbHash: PLB, delta: '60', newToYou: true },
      ] } });
      const lines = w.findAll('.cip113-verified-line');
      expect(lines).toHaveLength(2);
      expect(lines.at(0).text()).not.toContain(DICTS[locale]['cip113Sign.newToYou']);
      expect(lines.at(1).text()).toContain(DICTS[locale]['cip113Sign.newToYou']);
      // Full ids side by side: a lookalike cannot pass for the spent policy.
      expect(lines.at(0).text()).toContain(P);
      expect(lines.at(1).text()).toContain(J);
      w.unmount();
      wrapper = null;
    }
  });

  it('a block shows its fixed reason and a Dismiss; it never yields a hold id', async () => {
    const w = mountWith();
    await verifyWith(w, { blocked: 'change-unreadable' });
    expect(lastEmitted(w, 'phase')).toBe('blocked');
    expect(w.emitted('held')).toBeUndefined();
    expect(w.text()).toContain(us['cip113Sign.blockedTitle']);
    expect(w.text()).toContain(us['cip113Sign.blocked.changeUnreadable']);
    await w.find('button.cip113-dismiss').trigger('click');
    expect(w.emitted('dismiss')).toHaveLength(1);
    // No way to verify again from a block.
    expect(w.find('button.cip113-verify').exists()).toBe(false);
  });

  it('an unknown block reason is shown generically, never verbatim', async () => {
    const w = mountWith();
    await verifyWith(w, { blocked: 'v=100 r=33' });
    expect(w.text()).toContain(us['cip113Sign.blocked.generic']);
    expect(w.text()).not.toContain('v=100');
  });

  it('a wrong password returns to the password field with an error, and nothing is held', async () => {
    const w = mountWith();
    await verifyWith(w, { error: 'Wrong password' }, 'nope');
    expect(lastEmitted(w, 'phase')).toBe('locked');
    expect(w.emitted('held')).toBeUndefined();
    expect(w.find('.err').text()).toBe(us['cip113Sign.wrongPassword']);
  });

  it('a refused hold shows the request as ended, with a Dismiss', async () => {
    const w = mountWith();
    await verifyWith(w, { error: CIP113_SIGN_REFUSAL_MESSAGE });
    expect(lastEmitted(w, 'phase')).toBe('ended');
    expect(w.text()).toContain(us['cip113Sign.endedTitle']);
    await w.find('button.cip113-dismiss').trigger('click');
    expect(w.emitted('dismiss')).toHaveLength(1);
  });

  it('a wiped request is shown as ended as soon as the background says so, from the background only', async () => {
    const w = mountWith();
    await verifyWith(w, { holdId: HOLD, verifiedSummary: { lines: [{ policyId: P, plbHash: PLB, delta: '-60' }] } });
    // Another request, or a content script pretending to be the background: ignored.
    broadcast({ type: 'cip113-request-ended', requestId: 'pending-2' });
    broadcast({ type: 'cip113-request-ended', requestId: 'pending-1' }, contentScript);
    await Vue.nextTick();
    expect(lastEmitted(w, 'phase')).toBe('verified');
    broadcast({ type: 'cip113-request-ended', requestId: 'pending-1' });
    await Vue.nextTick();
    expect(lastEmitted(w, 'phase')).toBe('ended');
    expect(lastEmitted(w, 'held')).toBeNull();
    expect(w.text()).toContain(us['cip113Sign.endedTitle']);
    expect(w.text()).not.toContain(interpolate(us['cip113Sign.verifiedDrop'], { policy: P, amount: '60' }));
  });

  it('never persists the summary, and drops its listener when closed', async () => {
    const w = mountWith();
    expect(listeners.size).toBe(1);
    await verifyWith(w, { holdId: HOLD, verifiedSummary: { lines: [{ policyId: P, plbHash: PLB, delta: '-60' }] } });
    expect(storageSet).not.toHaveBeenCalled();
    w.unmount();
    wrapper = null;
    expect(listeners.size).toBe(0);
  });
});

describe('wording', () => {
  const NEW_KEYS = [
    'cip113Sign.passwordUnlocksVerification', 'cip113Sign.verify', 'cip113Sign.verifying', 'cip113Sign.verifiedTitle',
    'cip113Sign.verifiedDrop', 'cip113Sign.verifiedRise', 'cip113Sign.verifiedUnchanged', 'cip113Sign.verifiedUnknown',
    'cip113Sign.verifiedPlb', 'cip113Sign.wrongPassword', 'cip113Sign.blockedTitle', 'cip113Sign.blocked.changeUnreadable',
    'cip113Sign.blocked.ownInputUnreadable', 'cip113Sign.blocked.inputUnverifiable', 'cip113Sign.blocked.requestUnreadable',
    'cip113Sign.blocked.contextUnavailable', 'cip113Sign.blocked.noViewingKey', 'cip113Sign.blocked.generic',
    'cip113Sign.dismiss', 'cip113Sign.endedTitle', 'cip113Sign.endedBody', 'cip113Sign.confidential',
    'cip113Sign.newToYou', 'cip113Sign.outgoingBody',
  ];
  // No recipient amount, no validity, balance or spendability claim, no total.
  const FORBIDDEN: Record<string, RegExp> = {
    us: /receiv|recipient|balance|total|valid|spendable|sum\b/i,
    de: /erhält|empfäng|saldo|kontostand|gesamt|summe|gültig|ausgeb/i,
    es: /recib|destinatari|saldo|total|válid|valid|gastar|suma/i,
  };
  const VERIFIED: Record<string, RegExp> = { us: /verif/i, de: /verifiz|geprüft/i, es: /verific/i };

  it('wordingRules: every new string exists in us, de and es, with its placeholders', () => {
    for (const [locale, dict] of Object.entries(DICTS)) {
      for (const key of NEW_KEYS) {
        expect(dict[key], `${locale}:${key}`).toBeTruthy();
        expect((dict[key].match(/\{\w+\}/g) ?? []).sort(), `${locale}:${key}`).toEqual((us[key].match(/\{\w+\}/g) ?? []).sort());
      }
      expect(dict['cip113Sign.verifiedDrop']).toMatch(/\{policy\}/);
      expect(dict['cip113Sign.verifiedDrop']).toMatch(/\{amount\}/);
    }
  });

  it('wordingRules: no recipient, validity, balance, spendability or total claims, in any locale', () => {
    for (const [locale, dict] of Object.entries(DICTS)) {
      for (const key of NEW_KEYS) expect(dict[key], `${locale}:${key}`).not.toMatch(FORBIDDEN[locale]);
    }
  });

  it('wordingRules: "verified" is claimed only for the user\'s own notes', () => {
    const OWN_NOTE_KEYS = ['cip113Sign.verifiedDrop', 'cip113Sign.verifiedRise', 'cip113Sign.verifiedUnchanged',
      'cip113Sign.passwordUnlocksVerification', 'cip113Sign.verify', 'cip113Sign.verifying', 'cip113Sign.verifiedUnknown',
      'cip113Sign.blocked.generic', 'cip113Sign.confidential', 'cip113Sign.blocked.inputUnverifiable',
      // Points to the verification of the user's own holdings.
      'cip113Sign.outgoingBody'];
    for (const [locale, dict] of Object.entries(DICTS)) {
      for (const key of NEW_KEYS.filter((k) => !OWN_NOTE_KEYS.includes(k))) {
        expect(dict[key], `${locale}:${key}`).not.toMatch(VERIFIED[locale]);
      }
      // The figure lines say whose notes the verification covers.
      for (const key of ['cip113Sign.verifiedDrop', 'cip113Sign.verifiedRise', 'cip113Sign.verifiedUnchanged']) {
        expect(dict[key], `${locale}:${key}`).toMatch(VERIFIED[locale]);
      }
    }
    expect(us['cip113Sign.verifiedDrop']).toBe('Your holdings of {policy} drop by {amount} (verified from your own notes)');
    expect(us['cip113Sign.verifiedRise']).toBe('Your holdings of {policy} rise by {amount} (verified from your own notes)');
  });

  it('O1: the heading is neutral, and the outgoing banner no longer says Gero cannot see the amounts', () => {
    // The heading also heads "could not verify" lines, so it claims nothing.
    for (const [locale, dict] of Object.entries(DICTS)) expect(dict['cip113Sign.verifiedTitle'], locale).not.toMatch(VERIFIED[locale]);
    expect(us['cip113Sign.outgoingBody']).not.toMatch(/cannot see the amounts/i);
    expect(de['cip113Sign.outgoingBody']).not.toMatch(/nicht sehen/i);
    expect(es['cip113Sign.outgoingBody']).not.toMatch(/no puede ver/i);
  });

  it('wordingRules: the rendered lines in de and es carry the translated sentence', async () => {
    for (const locale of ['de', 'es']) {
      const w = mountWith(locale);
      await verifyWith(w, { holdId: HOLD, verifiedSummary: { lines: [{ policyId: P, plbHash: PLB, delta: '-60' }] } });
      expect(w.text()).toContain(interpolate(DICTS[locale]['cip113Sign.verifiedDrop'], { policy: P, amount: '60' }));
      w.unmount();
      wrapper = null;
    }
  });
});

describe('S3: DAppOverlay Sign button (behavioural)', () => {
  it('Sign stays disabled while locked, verifying, blocked or ended; only verified and acknowledged answers {holdId}', async () => {
    const overlayModule = await import('../composables/useDAppOverlay') as unknown as {
      __test: { request: { value: unknown }; approve: ReturnType<typeof vi.fn>; reject: ReturnType<typeof vi.fn> };
    };
    const { request, approve, reject } = overlayModule.__test;
    const WalletStore = (await import('@/stores/walletStore')).default;
    const { Cardano, Serialization } = await import('@cardano-sdk/core');
    const { Hash28ByteBase16 } = await import('@cardano-sdk/crypto');
    // @ts-ignore — no *.vue shim for tsc
    const DAppOverlay = (await import('./DAppOverlay.vue')).default;

    const address = Cardano.EnterpriseAddress.fromCredentials(Cardano.NetworkId.Testnet, {
      type: Cardano.CredentialType.KeyHash, hash: Hash28ByteBase16('aa'.repeat(28)),
    }).toAddress().toBech32();
    const tx = Serialization.Transaction.fromCore({
      id: Cardano.TransactionId('00'.repeat(32)),
      body: { inputs: [{ txId: Cardano.TransactionId('11'.repeat(32)), index: 0 }], outputs: [{ address, value: { coins: 2_000_000n } }], fee: 170_000n },
      witness: { signatures: new Map() },
    } as never).toCbor();
    (WalletStore.state as unknown as Record<string, unknown>)['loggedWallet'] = { id: 7, type: 'Normal', chain: 'Cardano', network: 'Preview', encryptionMethod: 'password', baseAddress: address };

    const overlay = mount(DAppOverlay, {
      global: {
        config: { globalProperties: mockGlobalProperties({ $t: (key: string) => key, $tc: (key: string) => key }) },
        stubs: {
          ...stubs,
          'v-checkbox': { props: ['modelValue', 'label'], emits: ['update:modelValue'], template: '<input type="checkbox" class="ack" :checked="modelValue" @change="$emit(\'update:modelValue\', $event.target.checked)" />' },
        },
      },
    });
    const signButton = () => overlay.findAll('button').filter((b) => b.text() === 'miniGero.sign').at(0);
    const isDisabled = () => signButton().attributes('disabled') !== undefined;
    let seqId = 0;
    const setRequest = async (outgoing: unknown[] = []) => {
      seqId += 1;
      request.value = {
        type: 'dapp-request', method: 'signTx', requestId: `req-${seqId}`,
        payload: { tx, website: 'https://cnote.example', cip113: { ...STRUCTURAL, outgoing }, cip113ApprovalId: 'approval-1' },
      };
      await Vue.nextTick();
      await Vue.nextTick();
    };
    const settle = async () => { for (let i = 0; i < 4; i++) await Vue.nextTick(); };
    const verifyNow = async (reply: unknown) => {
      send.mockResolvedValueOnce({ data: reply } as never);
      await overlay.find('input.pw').setValue(PW);
      await overlay.find('button.cip113-verify').trigger('click');
      await settle();
    };
    const tryToSign = async () => { await signButton().trigger('click'); await settle(); };
    const held = { holdId: HOLD, verifiedSummary: { lines: [{ policyId: P, plbHash: PLB, delta: '-60' }] } };

    try {
      // Locked: the only password field is the one that unlocks verification.
      await setRequest();
      expect(overlay.findAll("input.pw")).toHaveLength(1);
      expect(overlay.find('.label').text()).toBe('cip113Sign.passwordUnlocksVerification');
      expect(isDisabled()).toBe(true);
      await tryToSign();
      expect(approve).not.toHaveBeenCalled();

      // Verifying.
      let resolveHold: (v: unknown) => void = () => undefined;
      send.mockReturnValueOnce(new Promise((r) => { resolveHold = r; }) as never);
      await overlay.find('input.pw').setValue(PW);
      await overlay.find('button.cip113-verify').trigger('click');
      await settle();
      expect(send).toHaveBeenLastCalledWith({ method: MessageTypes.CIP113_SIGN_HOLD, data: { password: PW, approvalId: 'approval-1', pendingId: 'req-1' } });
      expect(isDisabled()).toBe(true);

      // Blocked: still disabled, Sign does nothing, Dismiss is the decline.
      resolveHold({ data: { blocked: 'change-unreadable' } });
      await settle();
      expect(overlay.text()).toContain('cip113Sign.blockedTitle');
      expect(isDisabled()).toBe(true);
      await tryToSign();
      expect(approve).not.toHaveBeenCalled();
      await overlay.find('button.cip113-dismiss').trigger('click');
      expect(reject).toHaveBeenCalledWith('user_rejected');

      // Ended (refused hold).
      await setRequest();
      await verifyNow({ error: CIP113_SIGN_REFUSAL_MESSAGE });
      expect(overlay.text()).toContain('cip113Sign.endedTitle');
      expect(isDisabled()).toBe(true);
      await tryToSign();
      expect(approve).not.toHaveBeenCalled();

      // Verified: Sign unlocks and answers {holdId} only.
      await setRequest();
      await verifyNow(held);
      expect(isDisabled()).toBe(false);
      await tryToSign();
      expect(approve).toHaveBeenCalledTimes(1);
      expect(approve).toHaveBeenCalledWith({ holdId: HOLD });

      // Value leaving to another owner: verified is not enough without the acknowledgement.
      approve.mockClear();
      await setRequest([{ unit: `${P}01`, quantity: '1', destination: 'foreign-owner', address: 'addr_test1x' }]);
      await verifyNow(held);
      expect(isDisabled()).toBe(true);
      await overlay.find('input.ack').setValue(true);
      await settle();
      expect(isDisabled()).toBe(false);
      // A wipe announced by the background locks it again.
      broadcast({ type: 'cip113-request-ended', requestId: `req-${seqId}` });
      await settle();
      expect(isDisabled()).toBe(true);
      await tryToSign();
      expect(approve).not.toHaveBeenCalled();
    } finally {
      overlay.unmount();
      request.value = null;
      (WalletStore.state as unknown as Record<string, unknown>)['loggedWallet'] = null;
    }
  });
});

describe('DAppOverlay and background wiring (source tripwires)', () => {
  const overlay = readFileSync(join(__dirname, 'DAppOverlay.vue'), 'utf8');
  const background = readFileSync(join(__dirname, '../../chrome/background.ts'), 'utf8');

  it('the CIP-113 section gets the request id and approval id, and Dismiss is the decline path', () => {
    expect(overlay).toMatch(/<Cip113SignSummary[\s\S]*?:pending-id="currentRequest\.requestId"[\s\S]*?:approval-id="cip113ApprovalId"[\s\S]*?@held="cip113HoldId = \$event"[\s\S]*?@phase="cip113Phase = \$event"[\s\S]*?@dismiss="rejectSign"/);
    expect(overlay).toMatch(/function rejectSign\(\) \{[\s\S]*?reject\('user_rejected'\);/);
  });

  it('Sign answers a relaxed request only with {holdId}, never through SIGN_TX, and only once verified', () => {
    expect(overlay).toMatch(/async function signNormal\(\) \{\s*if \(cip113Summary\.value\) return signCip113Held\(\);/);
    const held = overlay.slice(overlay.indexOf('function signCip113Held()'), overlay.indexOf('async function signNormal()'));
    expect(held).toContain('cip113SignResponse({');
    expect(held).toMatch(/if \(!response\) return;/);
    expect(held).toContain('approve(response);');
    expect(held).not.toContain('SIGN_TX');
    // Every Sign button is gated by signTxBlocked, which waits for verification.
    expect(overlay).toMatch(/const signTxBlocked = computed\(\(\) =>[\s\S]*?\|\| cip113AwaitingVerification\.value/);
    expect(overlay).toMatch(/const cip113AwaitingVerification = computed\(\(\) => !!cip113Summary\.value && cip113SignResponse\(/);
    // The generic password field is not used for a relaxed request.
    expect(overlay).toContain('<template v-if="(walletType === WalletType.Normal || walletType === WalletType.Google) && !cip113Summary">');
    expect(overlay).toMatch(/:disabled="\(\(!spendingPassword && !isMpcWallet && !cip113Summary\) \|\| signTxBlocked\)" @click="signNormal"/);
  });

  it('background injects the real verifier and tells the panel when a request ended', () => {
    expect(background).toMatch(/const cip113Verifier: Verifier = createCip113Verifier\(\(\) => walletManager\.getWallet\(\)\?\.cip113SignContext\?\.\(\) \?\? null\);/);
    expect(background).not.toContain("blocked: 'verifier-unavailable'");
    const deps = background.slice(background.indexOf('const cip113RelaxedSign = new Cip113RelaxedSign({'));
    expect(deps).toMatch(/entry\.resolve\(payload\);\s*notifyCip113RequestEnded\(pendingId\);/);
    expect(background).toMatch(/chrome\.runtime\.sendMessage\(\{ type: 'cip113-request-ended', requestId \}/);
  });
});
