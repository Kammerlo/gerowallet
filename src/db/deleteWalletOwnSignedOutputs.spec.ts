// Deleting a wallet also drops the bodies of transactions it signed recently
// (ownSignedOutputs.ts, chrome.storage.session), and only that wallet's.
import 'fake-indexeddb/auto';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Blockchain, Network, Theme } from '@/models/types';
import { createNewWallet, deleteWallet } from '@/db/gero-db';

// Fixed test vector, never used to hold funds.
const MNEMONIC = 'test walk nut penalty hip pave soap entry language right filter choice';
const PASSWORD = 'Test-Password-1!';

let local: Record<string, unknown>;
let session: Record<string, unknown>;

const area = (backing: () => Record<string, unknown>) => ({
  get: async (key: string | string[] | null) => {
    const data = backing();
    if (key === null) return { ...data };
    return Object.fromEntries([key].flat().filter((k) => k in data).map((k) => [k, data[k]]));
  },
  set: async (items: Record<string, unknown>) => { Object.assign(backing(), items); },
  remove: async (key: string | string[]) => { for (const k of [key].flat()) delete backing()[k]; },
});

beforeEach(() => {
  local = {};
  session = {};
  vi.stubGlobal('chrome', { runtime: { id: 'test-ext' }, storage: { local: area(() => local), session: area(() => session) } });
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('deleteWallet and own signed outputs', () => {
  it("removes the wallet's cached signed transactions, and nobody else's", async () => {
    const id = await createNewWallet('Doomed', 'icon', Theme.GERO, MNEMONIC, PASSWORD, Blockchain.CARDANO, Network.PREVIEW);
    const other = id * 10;
    session[`ownSignedTx:${id}:${Network.PREVIEW}:${'aa'.repeat(32)}`] = { bodyCbor: 'a0' };
    session[`ownSignedTx:${other}:${Network.PREVIEW}:${'bb'.repeat(32)}`] = { bodyCbor: 'a0' };
    session[`mpcLoginShare:${other}`] = 'keep';

    await deleteWallet(id);

    expect(Object.keys(session).sort()).toEqual([`mpcLoginShare:${other}`, `ownSignedTx:${other}:${Network.PREVIEW}:${'bb'.repeat(32)}`].sort());
  });
});
