// src/chrome/cip113RevealApply.spec.ts
//
// The sync path with confidential notes: a real WalletBg (fake-indexeddb, the real Preview deployment constants) puts a
// note count and an out-ref digest on each note unit's store entry, and a programmable UTxO with an unreadable datum
// cannot stop applyUtxos from installing the store. Stubs as in cip113CacheRestore.spec.ts.
import 'fake-indexeddb/auto';
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { Cardano } from '@cardano-sdk/core';
import { Hash28ByteBase16 } from '@cardano-sdk/crypto';

vi.mock('@/chrome/storeMessagingBg', () => ({ default: { broadcastUpdate: vi.fn() } }));
vi.mock('@/services/storeMessaging.service', () => ({ default: { subscribe: vi.fn() } }));
vi.mock('@/stores/priceStore', () => ({ default: { initialize: vi.fn(), disconnect: vi.fn() } }));

import { WalletBg } from '@/chrome/walletBg';
import WalletStore, { walletStore } from '@/stores/walletStore';
import { getStakeKey } from '@/chrome/serialization';
import { CIP113_BASE_PREVIEW } from '@/utils/cip113Deployments';
import { Blockchain } from '@/models/types';
import { ephemeralForTest, hexOf, publicKeyYOf, sealV3ForTest, viewingKeyForTest } from './testing/cip113NoteFixtures';
import { refsDigest } from './cip113RevealAmounts';

// eslint-disable-next-line @typescript-eslint/no-explicit-any -- minimal stand-in for the chrome namespace
(globalThis as any).chrome = {
  alarms: {
    getAll: (cb: (alarms: unknown[]) => void) => cb([]),
    clear: vi.fn(),
    create: vi.fn(),
    onAlarm: { addListener: vi.fn(), removeListener: vi.fn(), hasListener: () => false },
  },
  storage: { local: { set: vi.fn(), get: vi.fn() } },
  runtime: {},
};

const XPUB = 'acct_xvk14hczmhwlqeadp0f3m7vzgda9suxdpl73hvwzk9jhmfm3kzv05hwhyxdd40a0hac6u39ws58ek3y0kkcvwx08ds6s80qhasqqgmtgyzcreur64';
const NOTE = `${'b'.repeat(56)}${Buffer.from('note').toString('hex')}`;
const PLAIN = `${'c'.repeat(56)}${Buffer.from('plain').toString('hex')}`;

let walletSeq = 0;
function bootWallet(): WalletBg {
  walletSeq += 1;
  const wallet = { id: 910_000 + walletSeq, name: `reveal-${walletSeq}`, chain: Blockchain.CARDANO, network: 'Preview', publicKey: XPUB };
  // eslint-disable-next-line @typescript-eslint/no-explicit-any -- test fixture stands in for the persisted Wallet record
  const bg = new WalletBg(wallet as any);
  bg.syncService.syncAssets = vi.fn().mockResolvedValue(undefined);
  return bg;
}

const programmableAddress = Cardano.BaseAddress.fromCredentials(
  Cardano.NetworkId.Testnet,
  { hash: Hash28ByteBase16(CIP113_BASE_PREVIEW[0]), type: Cardano.CredentialType.ScriptHash },
  { hash: Hash28ByteBase16(getStakeKey(XPUB, 0).hash().hex()), type: Cardano.CredentialType.KeyHash },
).toAddress().toBech32();

function utxo(n: number, assets: [string, bigint][], datum?: unknown): Cardano.Utxo {
  return [
    { txId: Cardano.TransactionId(n.toString(16).padStart(64, '0')), index: 0, address: programmableAddress as Cardano.PaymentAddress },
    {
      address: programmableAddress as Cardano.PaymentAddress,
      value: { coins: 2_000_000n, assets: new Map(assets.map(([u, q]) => [Cardano.AssetId(u), q])) },
      datum,
    },
  ] as unknown as Cardano.Utxo;
}

const note = (v: bigint, seed: number) =>
  ({ cbor: hexOf(sealV3ForTest(v, publicKeyYOf(viewingKeyForTest(1)), ephemeralForTest(seed), null).datum) });

describe('CIP-113 confidential notes in the sync path', () => {
  beforeEach(() => {
    WalletStore.clearForWalletSwitch();
  });

  it('puts a note count and an out-ref digest on each note unit, and nothing on a plain unit', async () => {
    const bg = bootWallet();
    await bg.applyUtxos([utxo(1, [[NOTE, 1n]], note(10n, 1)), utxo(2, [[NOTE, 1n]], note(20n, 2)), utxo(3, [[PLAIN, 5n]])], true);
    const tokens = walletStore.programmableTokens as Record<string, Record<string, unknown>>;
    expect(tokens[NOTE]).toMatchObject({ quantity: '2', confidentialNotes: 2 });
    expect(tokens[NOTE]['confidentialRefsDigest']).toBe(refsDigest([`${'0'.repeat(63)}1#0`, `${'0'.repeat(63)}2#0`]));
    expect(tokens[PLAIN]['confidentialNotes']).toBeUndefined();
  });

  it('still installs the store when a programmable UTxO carries an unreadable datum', async () => {
    const bg = bootWallet();
    await bg.applyUtxos([utxo(1, [[NOTE, 1n]], note(10n, 1)), utxo(2, [[NOTE, 1n]], 'not hex at all'), utxo(3, [[PLAIN, 5n]], { foo: 1 })], true);
    const tokens = walletStore.programmableTokens as Record<string, Record<string, unknown>>;
    expect(tokens[NOTE]).toMatchObject({ quantity: '2', confidentialNotes: 2 });
    expect(tokens[PLAIN]).toMatchObject({ quantity: '5' });
  });
});
