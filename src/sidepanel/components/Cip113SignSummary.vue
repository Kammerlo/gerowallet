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
  </div>
</template>

<script setup lang="ts">
/**
 * The CIP-113 part of a dApp signTx approval (src/chrome/cip113SignGate.ts). The summary is
 * computed by the background from the decoded transaction and its chain-resolved inputs;
 * this component only renders it. Outgoing-token warnings and their acknowledgement live
 * in DAppOverlay next to the other blocking banners.
 */
import type { Cip113Owner, Cip113SignSummary } from '@/chrome/cip113SignGate';
import { formatLovelace } from '@/shared/utils/txApprovalSummary';
import filters from '@/shared/utils/filters';
import { useTranslation } from '@/shared/composables/useTranslation';

defineProps<{ summary: Cip113SignSummary }>();

const { t } = useTranslation();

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
