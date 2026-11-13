/**
 * This page's revealed confidential note amounts (the dashboard's Reveal, `CIP113_REVEAL_AMOUNTS`). Memory only and one
 * per extension page: nothing here is persisted, broadcast or written to walletStore.
 *
 * A figure is shown only while it is current: for the wallet that revealed it, and while the store's out-ref digest of
 * the unit equals the one it was revealed from (any send or receive, even a same-count one, changes it). A lock, a
 * wallet switch and page unload clear everything, and bump an epoch so a reply still in flight is dropped.
 */
import { reactive, watch } from 'vue';
import { walletStore } from '@/stores/walletStore';
import type { NoteUnitTally } from '@/services/cip9002/cip113RevealAmounts';
import type { RevealReply } from '@/services/cip9002/cip113RevealRequest';

const state = reactive({
  epoch: 0,
  walletId: null as number | null,
  amounts: {} as Record<string, NoteUnitTally>,
});

export function clearReveal(): void {
  state.epoch += 1;
  state.walletId = null;
  state.amounts = {};
}

/** Call before sending the request; pass the result to `applyReveal`. */
export function beginReveal(): number {
  return state.epoch;
}

const currentWalletId = (): number | null => {
  const id = (walletStore.loggedWallet as { id?: unknown } | null)?.id;
  return id === undefined || id === null ? null : Number(id);
};

/** Install a reply; false (and nothing changes) unless it is an ok reply for this wallet, unlocked, from this epoch. */
export function applyReveal(reply: RevealReply, epoch: number): boolean {
  if (reply?.kind !== 'ok') return false;
  if (epoch !== state.epoch || walletStore.isLocked) return false;
  const walletId = Number(reply.walletId);
  if (walletId !== currentWalletId()) return false;
  state.walletId = walletId;
  state.amounts = { ...reply.amounts };
  return true;
}

/** The revealed aggregate of `unit`, or null when there is none or it is no longer current. */
export function revealedFor(unit: string): NoteUnitTally | null {
  const entry = state.amounts[unit];
  if (!entry || state.walletId === null || state.walletId !== currentWalletId()) return null;
  const token = (walletStore.programmableTokens as Record<string, { confidentialRefsDigest?: string }> | null)?.[unit];
  return token?.confidentialRefsDigest === entry.refsDigest ? entry : null;
}

watch(() => walletStore.isLocked, (locked) => { if (locked) clearReveal(); }, { flush: 'sync' });
watch(() => currentWalletId(), () => clearReveal(), { flush: 'sync' });
if (typeof window !== 'undefined') window.addEventListener('pagehide', clearReveal);

export function useConfidentialReveal() {
  return {
    revealedFor,
    beginReveal,
    applyReveal,
    clearReveal,
  };
}
