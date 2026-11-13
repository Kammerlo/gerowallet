// Deleting a wallet also removes its viewing grants (who may read its
// confidential amounts), and nobody else's. Same harness as deleteWalletLeftovers.spec.ts:
// real (in-memory) IndexedDB and a chrome.storage.local stand-in.
import 'fake-indexeddb/auto';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Blockchain, Network, Theme } from '@/models/types';
import { createNewWallet, deleteWallet } from '@/db/gero-db';
import { CONFIDENTIAL_VIEWING_GRANTS_KEY, listGrants } from '@/services/cip9001/encryptionKeyGrants';

// Fixed test vector, never used to hold funds.
const MNEMONIC = 'test walk nut penalty hip pave soap entry language right filter choice';
const PASSWORD = 'Test-Password-1!';

let local: Record<string, unknown>;

beforeEach(() => {
  local = {};
  vi.stubGlobal('chrome', {
    runtime: { id: 'test-ext' },
    storage: {
      local: {
        get: async (key: string) => ({ [key]: local[key] }),
        set: async (items: Record<string, unknown>) => { Object.assign(local, items); },
        remove: async (key: string | string[]) => { for (const k of [key].flat()) delete local[k]; },
      },
    },
  });
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('deleteWallet and viewing grants', () => {
  it("removes the deleted wallet's grants and keeps every other wallet's", async () => {
    const id = await createNewWallet('Doomed', 'icon', Theme.GERO, MNEMONIC, PASSWORD, Blockchain.CARDANO, Network.PREVIEW);
    const other = String(id + 1000);
    const grant = (walletId: string, origin: string) => ({ walletId, origin, purpose: 'viewing', accountIndex: 0, generation: 0, grantedAt: 1, outputs: 0 });
    local[CONFIDENTIAL_VIEWING_GRANTS_KEY] = [
      grant(String(id), 'https://cnote.example'),
      grant(String(id), 'https://other.example'),
      grant(other, 'https://cnote.example'),
    ];

    await deleteWallet(id);

    expect((await listGrants()).map((g) => `${g.walletId}|${g.origin}`)).toEqual([`${other}|https://cnote.example`]);
  });
});
