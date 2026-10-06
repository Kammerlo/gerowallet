// src/chrome/cip113V001Recognition.spec.ts
//
// Two things the confidential-note dApp on Preview depends on:
//
//  1. Recognition: a UTxO at the CIP-113 v0.0.1 Preview `programmable_logic_base`
//     (35622813…, the reference platform's protocol-bootstraps-preview.json) owned by this
//     wallet's stake key is partitioned as programmable and flagged by
//     findProgrammableInputs(). The hash is pinned literally here, so a change to
//     cip113Deployments.ts that drops it fails this test instead of silently unbadging
//     every v0.0.1 holding.
//  2. The build-time dev override (VITE_CIP113_DEV_OVERRIDE) turns CIP-113 on for Preview
//     wallets only, cannot be reset by the remote flag mirror, and never enables mainnet or
//     preprod.
//
// Same harness as cip113CacheRestore.spec.ts: a real WalletBg over fake-indexeddb, with
// only asset metadata fetch and the cross-context bus stubbed.
import 'fake-indexeddb/auto';
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { Cardano } from '@cardano-sdk/core';
import { Hash28ByteBase16 } from '@cardano-sdk/crypto';

vi.mock('@/chrome/storeMessagingBg', () => ({ default: { broadcastUpdate: vi.fn() } }));
vi.mock('@/services/storeMessaging.service', () => ({ default: { subscribe: vi.fn() } }));
vi.mock('@/stores/priceStore', () => ({ default: { initialize: vi.fn(), disconnect: vi.fn() } }));

const listeners: Array<(changes: Record<string, { newValue?: unknown }>, area: string) => void> = [];
let mirror: Record<string, unknown> = {};
// eslint-disable-next-line @typescript-eslint/no-explicit-any -- minimal stand-in for the chrome namespace
(globalThis as any).chrome = {
  alarms: {
    getAll: (cb: (alarms: unknown[]) => void) => cb([]),
    clear: vi.fn(),
    create: vi.fn(),
    onAlarm: { addListener: vi.fn(), removeListener: vi.fn(), hasListener: () => false },
  },
  storage: {
    local: { set: vi.fn(), get: async () => mirror },
    onChanged: { addListener: (fn: (typeof listeners)[number]) => listeners.push(fn) },
  },
  runtime: { id: 'test-extension' },
};

import { WalletBg } from './walletBg';
import WalletStore from '@/stores/walletStore';
import { getStakeKey } from './serialization';
import { CIP113_BASE_MAINNET, CIP113_BASE_PREPROD, CIP113_BASE_PREVIEW } from '@/utils/cip113Deployments';
import {
  cip113DevOverrideFromEnv,
  isCip113Enabled,
  refreshCip113Flag,
  setCip113DevOverrideForTest,
  setCip113EnabledForTest,
} from './cip113Flag';
import { Blockchain, Network } from '@/models/types';

/** CIP-113 v0.0.1 Preview programmable_logic_base, from the reference platform's bootstrap. */
const V001_PREVIEW_PLB = '35622813d81ba2d6e068c7d52f6fdad5aa2a5d84b212ec3e28716c16';

const XPUB = 'acct_xvk14hczmhwlqeadp0f3m7vzgda9suxdpl73hvwzk9jhmfm3kzv05hwhyxdd40a0hac6u39ws58ek3y0kkcvwx08ds6s80qhasqqgmtgyzcreur64';
const PROGRAMMABLE_TX = '3'.repeat(64);
const TOKEN = `${'b'.repeat(56)}${Buffer.from('CNOTE').toString('hex')}`;

let walletSeq = 0;
function bootWallet(network: string): WalletBg {
  walletSeq += 1;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any -- test fixture stands in for the persisted Wallet record
  const bg = new WalletBg({ id: 950_000 + walletSeq, name: `v001-${walletSeq}`, chain: Blockchain.CARDANO, network, publicKey: XPUB } as any);
  bg.syncService.syncAssets = vi.fn().mockResolvedValue(undefined);
  return bg;
}

function programmableUtxo(plb: string, networkId: Cardano.NetworkId): Cardano.Utxo {
  const address = Cardano.BaseAddress.fromCredentials(
    networkId,
    { hash: Hash28ByteBase16(plb), type: Cardano.CredentialType.ScriptHash },
    { hash: Hash28ByteBase16(getStakeKey(XPUB, 0).hash().hex()), type: Cardano.CredentialType.KeyHash },
  ).toAddress().toBech32() as Cardano.PaymentAddress;
  return [
    { txId: Cardano.TransactionId(PROGRAMMABLE_TX), index: 0, address },
    { address, value: { coins: 2_000_000n, assets: new Map([[Cardano.AssetId(TOKEN), 1n]]) } },
  ] as Cardano.Utxo;
}

const txSpending = { body: { inputs: [{ txId: Cardano.TransactionId(PROGRAMMABLE_TX), index: 0 }] } } as Cardano.Tx;

beforeEach(() => {
  WalletStore.clearForWalletSwitch();
  mirror = {};
  setCip113EnabledForTest(false);
  setCip113DevOverrideForTest(false);
});

describe('CIP-113 v0.0.1 recognition on Preview', () => {
  it('the Preview deployment list carries the v0.0.1 programmable_logic_base', () => {
    expect(CIP113_BASE_PREVIEW).toContain(V001_PREVIEW_PLB);
  });

  it('flags a v0.0.1 PLB input owned by this wallet (remote flag on)', async () => {
    setCip113EnabledForTest(true);
    const bg = bootWallet(Network.PREVIEW);
    await bg.applyUtxos([programmableUtxo(V001_PREVIEW_PLB, Cardano.NetworkId.Testnet)], true);
    expect(bg.findProgrammableInputs(txSpending)).toEqual([`${PROGRAMMABLE_TX}#0`]);
  });

  it('flags it with only the Preview dev override on', async () => {
    setCip113DevOverrideForTest(true);
    const bg = bootWallet(Network.PREVIEW);
    await bg.applyUtxos([programmableUtxo(V001_PREVIEW_PLB, Cardano.NetworkId.Testnet)], true);
    expect(bg.findProgrammableInputs(txSpending)).toEqual([`${PROGRAMMABLE_TX}#0`]);
  });

  it('does not flag it with the feature off (ships dark)', async () => {
    const bg = bootWallet(Network.PREVIEW);
    await bg.applyUtxos([programmableUtxo(V001_PREVIEW_PLB, Cardano.NetworkId.Testnet)], true);
    expect(bg.findProgrammableInputs(txSpending)).toEqual([]);
  });
});

describe('VITE_CIP113_DEV_OVERRIDE', () => {
  it('is read from the env as the literal string "true" only, default off', () => {
    expect(cip113DevOverrideFromEnv(undefined)).toBe(false);
    expect(cip113DevOverrideFromEnv({})).toBe(false);
    for (const value of ['1', 'TRUE', 'yes', '', true]) {
      expect(cip113DevOverrideFromEnv({ VITE_CIP113_DEV_OVERRIDE: value }), String(value)).toBe(false);
    }
    expect(cip113DevOverrideFromEnv({ VITE_CIP113_DEV_OVERRIDE: 'true' })).toBe(true);
  });

  it('is off in this (test) build', () => {
    expect(isCip113Enabled(Network.PREVIEW)).toBe(false);
  });

  it('enables Preview only', () => {
    setCip113DevOverrideForTest(true);
    expect(isCip113Enabled(Network.PREVIEW)).toBe(true);
    expect(isCip113Enabled(Network.MAINNET)).toBe(false);
    expect(isCip113Enabled(Network.PREPROD)).toBe(false);
    expect(isCip113Enabled(undefined)).toBe(false);
    expect(isCip113Enabled()).toBe(false);
  });

  it('is not reset by the remote flag mirror (refresh or live change)', async () => {
    setCip113DevOverrideForTest(true);
    mirror = { featureFlags: { isCip113Enabled: false } };
    expect(await refreshCip113Flag()).toBe(false);
    expect(isCip113Enabled(Network.PREVIEW)).toBe(true);
    for (const fn of listeners) fn({ featureFlags: { newValue: { isCip113Enabled: false } } }, 'local');
    expect(isCip113Enabled(Network.PREVIEW)).toBe(true);
  });

  it('leaves CIP-113 disabled for mainnet and preprod wallets', async () => {
    setCip113DevOverrideForTest(true);
    for (const [network, plb, id] of [
      [Network.MAINNET, CIP113_BASE_MAINNET[0], Cardano.NetworkId.Mainnet],
      [Network.PREPROD, CIP113_BASE_PREPROD[0], Cardano.NetworkId.Testnet],
    ] as const) {
      const bg = bootWallet(network);
      await bg.applyUtxos([programmableUtxo(plb, id)], true);
      expect(bg.findProgrammableInputs(txSpending), network).toEqual([]);
      expect(bg.hasProgrammableInputs(), network).toBe(false);
      // The server-side credential allowlist stays in place too.
      expect(bg.subscriptionCredentials().length, network).toBeGreaterThan(0);
    }
  });
});
