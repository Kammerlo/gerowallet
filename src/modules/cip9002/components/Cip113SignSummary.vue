<template>
  <div class="mb-3">
    <h4 class="white--text text-subtitle-2 font-weight-bold mb-1">{{ $t('cip113Sign.title') }}</h4>
    <p class="grey--text text-caption mb-2">{{ $t('cip113Sign.confidential') }}</p>

    <div class="d-flex justify-space-between text-body-2 mb-1">
      <span class="grey--text">{{ $t('cip113Sign.walletChange') }}</span>
      <span class="white--text">{{ $t('cip113Sign.ada', { ada: ada(summary.wallet.lovelace) }) }}</span>
    </div>
    <div v-for="asset in summary.wallet.assets" :key="'w' + asset.unit" class="d-flex justify-space-between text-caption">
      <span class="grey--text">{{ unitLabel(asset.unit) }}</span>
      <span class="white--text">{{ asset.quantity }}</span>
    </div>
    <div class="d-flex justify-space-between text-body-2 mb-2">
      <span class="grey--text">{{ $t('cip113Sign.fee') }}</span>
      <span class="white--text">{{ $t('cip113Sign.ada', { ada: ada(summary.feeLovelace) }) }}</span>
    </div>

    <h5 class="white--text text-body-2 font-weight-bold mb-1">{{ $t('cip113Sign.inputsTitle') }}</h5>
    <div v-for="input in summary.programmableInputs" :key="input.ref" class="mb-1">
      <div class="d-flex justify-space-between text-caption">
        <span class="white--text">{{ ownerLabel(input.owner, input.ownerIsOwn) }}</span>
        <span class="grey--text">{{ $t('cip113Sign.ada', { ada: ada(input.lovelace) }) }}</span>
      </div>
      <div v-for="asset in input.assets" :key="input.ref + asset.unit" class="grey--text text-caption">
        {{ unitLabel(asset.unit) }} × {{ asset.quantity }}
      </div>
    </div>

    <h5 class="white--text text-body-2 font-weight-bold mt-2 mb-1">{{ $t('cip113Sign.outputsTitle') }}</h5>
    <div
      v-for="group in summary.programmableOutputs"
      :key="group.plbHash + (group.owner ? group.owner.hash : '')"
      class="mb-1"
    >
      <div class="d-flex justify-space-between text-caption">
        <span class="white--text">{{ ownerLabel(group.owner, group.ownerIsOwn) }}</span>
        <span class="grey--text">
          {{ $t('cip113Sign.outputCount', { count: group.outputCount }) }} ·
          {{ $t('cip113Sign.ada', { ada: ada(group.lovelace) }) }}
        </span>
      </div>
      <div v-for="asset in group.assets" :key="group.plbHash + asset.unit" class="grey--text text-caption">
        {{ unitLabel(asset.unit) }} × {{ asset.quantity }}
      </div>
    </div>

    <template v-if="summary.mint.length">
      <h5 class="white--text text-body-2 font-weight-bold mt-2 mb-1">{{ $t('cip113Sign.mintTitle') }}</h5>
      <div v-for="entry in summary.mint" :key="'m' + entry.unit" class="d-flex justify-space-between text-caption">
        <span class="grey--text">{{ unitLabel(entry.unit) }}</span>
        <span class="white--text">
          {{ isBurn(entry.quantity) ? $t('cip113Sign.burned') : $t('cip113Sign.minted') }} {{ magnitude(entry.quantity) }}
        </span>
      </div>
    </template>

    <!-- Verification: the password unlocks verification of the user's own notes. The
         background verifies, signs and holds the witness set; this panel only ever gets a
         hold id and the verified figures, or a block, and never stores either. -->
    <div class="cip113-verification mt-3">
      <template v-if="phase === 'locked' || phase === 'verifying'">
        <v-text-field
          v-model="password"
          type="password"
          :label="$t('cip113Sign.passwordUnlocksVerification')"
          :error-messages="passwordError"
          :disabled="phase === 'verifying'"
          variant="outlined" density="compact" theme="dark"
          class="password-input"
          @keyup.enter="verify"
        />
        <v-btn
          class="geroButton cip113-verify" rounded variant="flat" block
          :loading="phase === 'verifying'"
          :disabled="!password || phase === 'verifying'"
          @click="verify"
        >{{ phase === 'verifying' ? $t('cip113Sign.verifying') : $t('cip113Sign.verify') }}</v-btn>
      </template>

      <template v-else-if="phase === 'verified' && verified">
        <h5 class="white--text text-body-2 font-weight-bold mb-1">{{ $t('cip113Sign.verifiedTitle') }}</h5>
        <!-- The pool label: only when the background tied the core to the token's own pool (poolLabel.ts),
             with the full policy id, never a truncated one. Absent means today's neutral wording. -->
        <div v-if="poolText" class="white--text text-body-2 cip113-policy-text cip113-pool-label mb-1">{{ poolText }}</div>
        <div v-for="line in verified.lines" :key="'v' + line.policyId + line.plbHash" class="cip113-verified-line mb-1">
          <!-- The full policy id (wrapped), never a truncated one a lookalike could match. -->
          <div class="white--text text-body-2 cip113-policy-text">{{ lineText(line) }}</div>
          <div v-if="line.newToYou && line.delta !== null && !line.delta.startsWith('-')" class="warning--text text-caption cip113-new-to-you">
            {{ $t('cip113Sign.newToYou') }}
          </div>
          <div class="grey--text text-caption">{{ $t('cip113Sign.verifiedPlb', { plb: short(line.plbHash) }) }}</div>
        </div>
      </template>

      <div v-else-if="phase === 'blocked'" class="tx-decode-failed-banner mb-3">
        <v-icon color="error" size="20" class="mr-2">mdi-alert-octagon-outline</v-icon>
        <div class="tx-expired-text">
          <div class="tx-expired-title">{{ $t('cip113Sign.blockedTitle') }}</div>
          <div class="tx-expired-body">{{ $t(blockedKey) }}</div>
          <v-btn variant="outlined" rounded theme="dark" size="small" class="mt-2 cip113-dismiss" @click="dismiss">{{ $t('cip113Sign.dismiss') }}</v-btn>
        </div>
      </div>

      <div v-else-if="phase === 'ended'" class="tx-expired-banner mb-3">
        <v-icon color="error" size="20" class="mr-2">mdi-clock-alert-outline</v-icon>
        <div class="tx-expired-text">
          <div class="tx-expired-title">{{ $t('cip113Sign.endedTitle') }}</div>
          <div class="tx-expired-body">{{ $t('cip113Sign.endedBody') }}</div>
          <v-btn variant="outlined" rounded theme="dark" size="small" class="mt-2 cip113-dismiss" @click="dismiss">{{ $t('cip113Sign.dismiss') }}</v-btn>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
/**
 * The CIP-113 part of a dApp cip9002.signTx approval (src/services/cip9002/cip113SignGate.ts). The structural
 * summary is computed by the background from the decoded transaction and its chain-resolved
 * inputs; this component renders it. Outgoing-token warnings and their acknowledgement live
 * in DAppOverlay next to the other blocking banners.
 *
 * Verification (the notes CIP §7.2 rules 5 to 9): the spending password "unlocks
 * verification". It is sent with the request's approval id and pending id in
 * CIP113_SIGN_HOLD and nothing else; the background verifies the user's own notes, signs
 * and holds the witness set (cip113RelaxedSign.ts). This component emits `phase`, the hold
 * id (`held`, never witnesses) and `dismiss`. It shows the verified figures, a block with
 * its fixed reason, or an ended request; the parent enables Sign only once `verified`.
 * Nothing here is persisted, and all of it is dropped when the component goes away.
 */
import { computed, getCurrentInstance, onBeforeUnmount, onMounted, ref } from 'vue';
import type { Cip113Owner, Cip113SignSummary } from '@/services/cip9002/cip113SignGate';
import {
  cip113BlockedMessageKey,
  cip113VerifiedLineMessage,
  parseCip113HoldReply,
  type Cip113PanelPhase,
  type Cip113VerifiedLine,
  type Cip113VerifiedSummary,
} from '@/services/cip9002/cip113VerifiedSummary';
import { Messaging } from '@/chrome/messaging';
import { MessageTypes } from '@/models/MessageTypes';
import { isOwnExtensionPageSender, ownExtension } from '@/chrome/senderTrust';
import { formatLovelace } from '@/shared/utils/txApprovalSummary';
import filters from '@/shared/utils/filters';
import { useTranslation } from '@/shared/composables/useTranslation';

const props = defineProps<{ summary: Cip113SignSummary; approvalId?: string; pendingId?: string }>();
const emit = defineEmits<{
  (e: 'phase', phase: Cip113PanelPhase): void;
  (e: 'held', holdId: string | null): void;
  (e: 'dismiss'): void;
}>();

const { t } = useTranslation();
const instance = getCurrentInstance();

const phase = ref<Cip113PanelPhase>('locked');
const password = ref('');
const passwordError = ref('');
const verified = ref<Cip113VerifiedSummary | null>(null);
const blockedKey = ref('cip113Sign.blocked.generic');

function setPhase(next: Cip113PanelPhase) {
  phase.value = next;
  emit('phase', next);
}

/** Every exit from "verified" drops the hold id and the figures. */
function end() {
  verified.value = null;
  emit('held', null);
  setPhase('ended');
}

async function verify() {
  if (phase.value !== 'locked' || !password.value) return;
  const secret = password.value;
  password.value = '';
  passwordError.value = '';
  if (typeof props.approvalId !== 'string' || typeof props.pendingId !== 'string') {
    end();
    return;
  }
  setPhase('verifying');
  let reply: unknown;
  try {
    const response = await Messaging.sendToBackgroundFromOptions({
      method: MessageTypes.CIP113_SIGN_HOLD,
      data: { password: secret, approvalId: props.approvalId, pendingId: props.pendingId },
    }) as { data?: unknown } | undefined;
    reply = response?.data;
  } catch {
    reply = undefined;
  }
  if ((phase.value as Cip113PanelPhase) !== 'verifying') return; // ended while waiting
  const view = parseCip113HoldReply(reply);
  if (view.kind === 'held') {
    verified.value = view.summary;
    emit('held', view.holdId);
    setPhase('verified');
  } else if (view.kind === 'blocked') {
    blockedKey.value = cip113BlockedMessageKey(view.reason);
    setPhase('blocked');
  } else if (view.kind === 'wrong-password') {
    passwordError.value = t('cip113Sign.wrongPassword');
    setPhase('locked');
  } else {
    end();
  }
}

function dismiss() {
  emit('dismiss');
}

/** The background announces a request it ended (hold wiped: TTL, lock, switch, disconnect). */
function onRuntimeMessage(message: unknown, sender: chrome.runtime.MessageSender) {
  const m = message as { type?: unknown; requestId?: unknown } | null;
  if (m?.type !== 'cip113-request-ended' || m.requestId !== props.pendingId) return;
  if (!isOwnExtensionPageSender(sender, ownExtension()) || sender.tab) return;
  if (phase.value !== 'ended') end();
}

onMounted(() => {
  emit('phase', phase.value);
  try { chrome.runtime.onMessage.addListener(onRuntimeMessage); } catch { /* no runtime (tests) */ }
});
onBeforeUnmount(() => {
  try { chrome.runtime.onMessage.removeListener(onRuntimeMessage); } catch { /* no runtime */ }
  password.value = '';
  verified.value = null;
});

/** The verified pool label's i18n key (the notes CIP §9). */
const POOL_LABEL_KEY = 'cip113Sign.poolOfToken';

/**
 * The pool label's sentence, or null. Null unless verification succeeded with a pool label, and unless the locale has
 * the wording (a missing key must never be shown as the raw key: no label then, the neutral wording stays).
 */
const poolText = computed<string | null>(() => {
  const pool = phase.value === 'verified' ? verified.value?.pool : undefined;
  if (!pool) return null;
  const proxy = instance?.proxy as unknown as { $te?: (key: string) => boolean } | undefined;
  let known = false;
  try {
    known = typeof proxy?.$te === 'function' && proxy.$te(POOL_LABEL_KEY) === true;
  } catch {
    known = false;
  }
  return known ? t(POOL_LABEL_KEY, { policy: pool.policyId, core: short(pool.core) }) : null;
});

function lineText(line: Cip113VerifiedLine): string {
  const { key, amount } = cip113VerifiedLineMessage(line);
  return t(key, { policy: line.policyId, amount: amount ?? '' });
}

function short(hex: string): string {
  return filters.truncate(hex);
}

function ada(lovelace: string): string {
  try {
    return formatLovelace(BigInt(lovelace));
  } catch {
    return lovelace;
  }
}

function unitLabel(unit: string): string {
  return filters.truncate(unit);
}

function isBurn(quantity: string): boolean {
  return quantity.startsWith('-');
}

function magnitude(quantity: string): string {
  return isBurn(quantity) ? quantity.slice(1) : quantity;
}

function ownerLabel(owner: Cip113Owner | null, isOwn: boolean): string {
  if (isOwn) return t('cip113Sign.ownerYou');
  if (!owner) return t('cip113Sign.ownerNone');
  const hash = filters.truncate(owner.hash);
  return owner.type === 'script' ? t('cip113Sign.ownerScript', { hash }) : t('cip113Sign.ownerOther', { hash });
}
</script>

<style scoped>
.cip113-policy-text {
  word-break: break-all;
}
</style>
