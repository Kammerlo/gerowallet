<template>
  <v-dialog :model-value="modelValue" max-width="420" theme="dark" @update:model-value="(open) => { if (!open) close(); }">
    <div class="dapp-sign-data pa-4">
      <div class="d-flex align-center mb-4">
        <v-icon size="32" color="primary" class="mr-3">mdi-eye-lock-outline</v-icon>
        <h3 class="white--text text-subtitle-1 font-weight-bold mb-0">{{ $t('confidentialReveal.title') }}</h3>
      </div>
      <p class="grey--text text-caption mb-3">{{ $t('confidentialReveal.lead') }}</p>
      <v-text-field
        v-model="password"
        :type="showPassword ? 'text' : 'password'"
        :label="$t('miniGero.spendingPassword')"
        :append-inner-icon="showPassword ? 'mdi-eye' : 'mdi-eye-off'"
        :error-messages="error"
        variant="outlined" density="compact" theme="dark" autofocus
        @click:append-inner="showPassword = !showPassword"
        @keyup.enter="submit"
      />
      <div class="d-flex justify-space-between">
        <v-btn variant="outlined" rounded theme="dark" @click="close">{{ $t('confidentialReveal.cancel') }}</v-btn>
        <v-btn class="geroButton" rounded variant="flat" :loading="busy" :disabled="!password" @click="submit">
          {{ $t('confidentialReveal.submit') }}
        </v-btn>
      </div>
    </div>
  </v-dialog>
</template>

<script setup lang="ts">
/**
 * The dashboard's Reveal: one password prompt, then the background opens this wallet's confidential notes with its
 * viewing key and answers with per-unit totals only (CIP113_REVEAL_AMOUNTS, src/services/cip9002/cip113RevealRequest.ts). The
 * totals go into this page's memory (useConfidentialReveal); this component never sees a key, an r or a note's amount.
 */
import { ref, watch } from 'vue';
import { Messaging } from '@/chrome/messaging';
import { MessageTypes } from '@/models/MessageTypes';
import { useTranslation } from '@/shared/composables/useTranslation';
import { applyReveal, beginReveal } from '@/modules/cip9002/composables/useConfidentialReveal';
import { walletStore } from '@/stores/walletStore';
import type { RevealReply } from '@/services/cip9002/cip113RevealRequest';

const props = defineProps<{ modelValue: boolean }>();
const emit = defineEmits<{ (e: 'update:modelValue', open: boolean): void }>();

const { t } = useTranslation();

const password = ref('');
const showPassword = ref(false);
const busy = ref(false);
const error = ref('');

watch(() => props.modelValue, (open) => {
  if (!open) return;
  password.value = '';
  error.value = '';
  showPassword.value = false;
});

function close() {
  password.value = '';
  emit('update:modelValue', false);
}

async function submit() {
  if (!password.value || busy.value) return;
  busy.value = true;
  error.value = '';
  const epoch = beginReveal();
  try {
    const res = await Messaging.sendToBackgroundFromOptions({
      method: MessageTypes.CIP113_REVEAL_AMOUNTS,
      data: { password: password.value },
    }) as { data?: RevealReply } | undefined;
    const reply = res?.data;
    if (reply?.kind === 'wrong-password') {
      error.value = t('confidentialViewing.wrongPassword');
      return;
    }
    if (reply?.kind !== 'ok') {
      error.value = t(`confidentialReveal.refused.${reply?.kind === 'refused' ? reply.reason : 'internal'}`);
      return;
    }
    if (!applyReveal(reply, epoch)) {
      error.value = t(walletStore.isLocked ? 'confidentialReveal.refused.locked' : 'confidentialReveal.refused.wallet-changed');
      return;
    }
    close();
  } catch {
    error.value = t('confidentialReveal.refused.internal');
  } finally {
    busy.value = false;
  }
}
</script>
