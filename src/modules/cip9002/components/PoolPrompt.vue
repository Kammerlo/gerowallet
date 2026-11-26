<template>
  <div class="dapp-sign-data">
    <div class="d-flex align-center mb-4">
      <v-icon size="32" :color="primaryColor" class="mr-3">mdi-shield-lock-outline</v-icon>
      <div>
        <h3 class="white--text text-subtitle-1 font-weight-bold mb-0">{{ title }}</h3>
        <span class="grey--text text-caption">{{ domain }}</span>
      </div>
    </div>

    <!-- The verified summary (signPoolSpend, second step): computed by the background, never page data. -->
    <template v-if="payload.op === 'spendConfirm'">
      <p class="grey--text text-caption mb-2">{{ $t('pool.confirmLead') }}</p>
      <div class="pool-summary mb-3">
        <template v-if="payload.summary.kind === 'join'">
          <div class="white--text text-body-2 pool-line">{{ $t('pool.join', { pool: payload.summary.poolId, expiry: time(payload.summary.expiry) }) }}</div>
        </template>
        <template v-else-if="payload.summary.kind === 'pay'">
          <div v-for="(line, i) in payload.summary.lines" :key="'l' + i" class="white--text text-body-2 pool-line mb-1">
            {{ line.to === 'recipient' ? $t('pool.pay', { amount: line.v, recipient: line.recipient }) : $t('pool.change', { amount: line.v }) }}
          </div>
          <div class="grey--text text-caption pool-line">{{ $t('pool.poolId', { pool: payload.summary.poolId }) }}</div>
        </template>
        <template v-else>
          <div class="white--text text-body-2 pool-line">
            {{ payload.summary.own
              ? $t('pool.exitOwn', { amount: payload.summary.v, recipient: payload.summary.recipient })
              : $t('pool.exitOther', { amount: payload.summary.v, recipient: payload.summary.recipient }) }}
          </div>
          <div class="grey--text text-caption pool-line">{{ $t('pool.poolId', { pool: payload.summary.poolId }) }}</div>
        </template>
        <div class="grey--text text-caption">{{ $t('pool.validUntil', { time: time(payload.summary.validUntil) }) }}</div>
      </div>
      <div class="d-flex justify-space-between">
        <v-btn variant="outlined" rounded theme="dark" class="pool-decline" @click="decline">{{ $t('pool.decline') }}</v-btn>
        <v-btn class="geroButton pool-sign" rounded variant="flat" @click="emit('approve', { confirmed: true })">{{ $t('pool.sign') }}</v-btn>
      </div>
    </template>

    <template v-else>
      <template v-if="payload.op === 'provingKey'">
        <p v-if="payload.consent" class="white--text text-body-2 mb-2">{{ $t('pool.consentLead', { origin: domain }) }}</p>
        <p v-else class="white--text text-body-2 mb-2">{{ $t('pool.unlockKey', { origin: domain }) }}</p>
        <p class="grey--text text-caption mb-3">{{ $t('pool.scope', { generation: payload.generation }) }}</p>
      </template>
      <p v-else class="white--text text-body-2 mb-3">
        {{ $t('pool.unlockSpend', { origin: domain, kind: $t('pool.kind.' + payload.kind) }) }}
      </p>

      <p class="grey--text text-caption mb-2">{{ $t('pool.passwordHint') }}</p>
      <v-text-field
        v-model="password"
        :type="showPassword ? 'text' : 'password'"
        :label="$t('miniGero.spendingPassword')"
        :append-inner-icon="showPassword ? 'mdi-eye' : 'mdi-eye-off'"
        :error-messages="error"
        variant="outlined" density="compact" theme="dark"
        @click:append-inner="showPassword = !showPassword"
        @keyup.enter="submit"
      />
      <div class="d-flex justify-space-between">
        <v-btn variant="outlined" rounded theme="dark" class="pool-decline" @click="decline">{{ $t('pool.decline') }}</v-btn>
        <v-btn class="geroButton pool-submit" rounded variant="flat" :loading="busy" :disabled="!password" @click="submit">
          {{ payload.op === 'provingKey' && payload.consent ? $t('pool.allow') : $t('pool.unlock') }}
        </v-btn>
      </div>
    </template>
  </div>
</template>

<script setup lang="ts">
/**
 * Side-panel prompts of the shielded pool (experimental; services/cip9002/poolRequest.ts):
 *  - `provingKey`: `cip9002.getPoolProvingKey`'s consent (no grant yet) or password prompt;
 *  - `spendUnlock`: `cip9002.signPoolSpend`'s first step, the password that lets the background check the statement
 *    against the wallet's own keys;
 *  - `spendConfirm`: the verified summary the background computed; Sign releases the signature, Decline drops it.
 * The password is checked here first so a typo can be corrected in place; this component never sees a key, a statement
 * or a signature.
 */
import { computed, ref, watch } from 'vue';
import { Messaging } from '@/chrome/messaging';
import { MessageTypes } from '@/models/MessageTypes';
import { useTranslation } from '@/shared/composables/useTranslation';
import { useChainContext } from '@/sidepanel/composables/useChainContext';
import type { PoolPromptPayload } from '@/services/cip9002/poolRequest';
import { consentOriginLabel } from '@/shared/utils/consentOrigin';

const props = defineProps<{ payload: PoolPromptPayload }>();
const emit = defineEmits<{
  (e: 'approve', data: { password: string } | { confirmed: true }): void;
  (e: 'reject'): void;
}>();

const { t } = useTranslation();
const { themeColors } = useChainContext();
const primaryColor = computed(() => themeColors.value.primary);

const password = ref('');
const showPassword = ref(false);
const busy = ref(false);
const error = ref('');

const domain = computed(() => consentOriginLabel(props.payload.website));
const title = computed(() => {
  if (props.payload.op === 'spendConfirm') return t('pool.confirmTitle');
  if (props.payload.op === 'provingKey' && props.payload.consent) return t('pool.consentTitle');
  return t('pool.title');
});

watch(() => props.payload, () => {
  password.value = '';
  error.value = '';
  showPassword.value = false;
});

/** POSIX milliseconds as a local date and time; the raw value if it is not one. */
function time(ms: string): string {
  const n = Number(ms);
  return Number.isSafeInteger(n) ? new Date(n).toLocaleString() : ms;
}

function decline() {
  password.value = '';
  emit('reject');
}

async function submit() {
  if (!password.value || busy.value) return;
  busy.value = true;
  error.value = '';
  try {
    const res = await Messaging.sendToBackgroundFromOptions({
      method: MessageTypes.VERIFY_SPENDING_PASSWORD,
      data: { password: password.value },
    }) as { data?: { success?: boolean } } | undefined;
    if (!res?.data?.success) {
      error.value = t('pool.wrongPassword');
      return;
    }
    const approved = password.value;
    password.value = '';
    emit('approve', { password: approved });
  } finally {
    busy.value = false;
  }
}
</script>

<style scoped>
.pool-line {
  word-break: break-all;
}
</style>
