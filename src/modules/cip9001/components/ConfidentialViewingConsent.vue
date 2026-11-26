<template>
  <div class="dapp-sign-data">
    <div class="d-flex align-center mb-4">
      <v-icon size="32" :color="primaryColor" class="mr-3">mdi-eye-lock-outline</v-icon>
      <div>
        <h3 class="white--text text-subtitle-1 font-weight-bold mb-0">
          {{ payload.consent ? $t('confidentialViewing.consentTitle') : $t('confidentialViewing.unlockTitle') }}
        </h3>
        <span class="grey--text text-caption">{{ domain }}</span>
      </div>
    </div>

    <!-- Consent: labelled by effect, not a signature prompt (the Encryption Keys CIP's Permission). -->
    <template v-if="payload.consent">
      <p class="white--text text-body-2 mb-2">{{ $t('confidentialViewing.consentLead', { origin: domain, label: labelText }) }}</p>
      <p class="grey--text text-caption mb-2">{{ $t('confidentialViewing.consentWhy') }}</p>
    </template>
    <p v-else-if="payload.op === 'getPublicKey'" class="white--text text-body-2 mb-2">
      {{ $t('confidentialViewing.unlockKey', { origin: domain, label: labelText }) }}
    </p>
    <p v-else class="white--text text-body-2 mb-2">
      {{ $t('confidentialViewing.unlockAmounts', { origin: domain, count: payload.count, label: labelText }) }}
    </p>
    <p class="grey--text text-caption mb-3">
      {{ $t('confidentialViewing.scope', { purpose: payload.purpose, algorithm: payload.algorithm, generation: payload.generation }) }}
    </p>

    <p class="grey--text text-caption mb-2">{{ $t('confidentialViewing.passwordHint') }}</p>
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
      <v-btn variant="outlined" rounded theme="dark" @click="decline">{{ $t('confidentialViewing.decline') }}</v-btn>
      <v-btn class="geroButton" rounded variant="flat" :loading="busy" :disabled="!password" @click="submit">
        {{ payload.consent ? $t('confidentialViewing.allow') : $t('confidentialViewing.unlock') }}
      </v-btn>
    </div>
  </div>
</template>

<script setup lang="ts">
/**
 * Side-panel prompt for `api.cip9001` (src/chrome/confidentialViewing.ts).
 *
 * Two modes, chosen by the background: the consent screen when no usable grant exists for
 * this wallet, origin, purpose, account and generation, and a password prompt otherwise. The
 * password is checked here first so a typo can be corrected in place, then handed back
 * on the request's own port; the background derives the viewing key, computes, and wipes.
 * This component never sees a key or a shared secret.
 */
import { computed, ref, watch } from 'vue';
import { Messaging } from '@/chrome/messaging';
import { MessageTypes } from '@/models/MessageTypes';
import { useTranslation } from '@/shared/composables/useTranslation';
import { useChainContext } from '@/sidepanel/composables/useChainContext';
import type { ConfidentialViewingPromptPayload } from '@/services/cip9001/encryptionKeysRequest';
import { consentOriginLabel } from '@/shared/utils/consentOrigin';

const props = defineProps<{ payload: ConfidentialViewingPromptPayload }>();
const emit = defineEmits<{
  (e: 'approve', data: { password: string }): void;
  (e: 'reject'): void;
}>();

const { t } = useTranslation();
const { themeColors } = useChainContext();
const primaryColor = computed(() => themeColors.value.primary);

const password = ref('');
const showPassword = ref(false);
const busy = ref(false);
const error = ref('');

// The host for https, the full origin with its scheme for anything else (consentOrigin.ts).
const domain = computed(() => consentOriginLabel(props.payload.website));
// The purpose's consent wording (only known purposes reach the prompt).
const labelText = computed(() => props.payload.purposeName);

watch(() => props.payload, () => {
  password.value = '';
  error.value = '';
  showPassword.value = false;
});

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
      error.value = t('confidentialViewing.wrongPassword');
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
