// src/chrome/cip113RevealWallet.spec.ts
//
// WalletBg.revealConfidentialAmounts end to end on a real password wallet (fake-indexeddb, the real Preview deployment
// constants): the notes it opens are the ones the last sync installed, with the account-0 / index-0 viewing key (the
// conformance vectors' key material, mapped for the wallet's own network, Preview); a note sealed to account 1's key is unreadable; a wrong password throws the wrong-password
// error. Stubs as in cip113SignRelaxation.spec.ts.
import 'fake-indexeddb/auto';
import { describe, it, expect, beforeAll, vi } from 'vitest';
import { Cardano } from '@cardano-sdk/core';
import { ready, Hash28ByteBase16 } from '@cardano-sdk/crypto';
import { bech32 } from 'bech32';

vi.mock('@/chrome/storeMessagingBg', () => ({ default: { broadcastUpdate: vi.fn() } }));
vi.mock('@/services/storeMessaging.service', () => ({ default: { subscribe: vi.fn() } }));
vi.mock('@/stores/priceStore', () => ({ default: { initialize: vi.fn(), disconnect: vi.fn() } }));

import { WalletBg } from './walletBg';
import { getStakeKey } from './serialization';
import { resolvePrivateKey } from '@/shared/utils/resolver';
import { encryptWithPassword } from '@/shared/utils/crypto';
import { CIP113_BASE_PREVIEW } from '@/utils/cip113Deployments';
import { Blockchain, ERROR, Network } from '@/models/types';
import { beToBigint, publicKeyY } from '../services/cip9002/confidentialNoteCipher';
import { encryptionNetworkIdFor, viewingScalarFromKeyMaterial } from '../services/cip9001/encryptionKeys';
import networks from '@/utils/networks';
import { ephemeralForTest, hexOf, sealV3ForTest } from '../services/cip9002/testing/cip113NoteFixtures';
import vectorsFile from '../services/cip9001/confidentialViewing.vectors.json';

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

type Vector = { mnemonic: string; account: number; generation: number; keyMaterialHex: string; viewingSkHex: string };
const vectors = (vectorsFile as { vectors: Vector[] }).vectors;
const ACCOUNT0 = vectors.find((v) => v.account === 0 && v.generation === 0)!;
const ACCOUNT1 = vectors.find((v) => v.mnemonic === ACCOUNT0.mnemonic && v.account === 1)!;
// The wallet derives for its own network (Preview, networkId 0): map the pinned key material for it.
const WALLET_NETWORK_ID = encryptionNetworkIdFor(networks.resolveNetworkMagic(Blockchain.CARDANO, Network.PREVIEW));
const pkYOf = (v: Vector) => publicKeyY(beToBigint(viewingScalarFromKeyMaterial(Buffer.from(v.keyMaterialHex, 'hex'), WALLET_NETWORK_ID)));

const PW = 'correct horse battery staple';
const H = 0x80000000;
const NOTE = `${'d'.repeat(56)}${Buffer.from('note').toString('hex')}`;

let bg: WalletBg;
let programmableAddress: string;

function utxo(n: number, datum: unknown): Cardano.Utxo {
  return [
    { txId: Cardano.TransactionId(n.toString(16).padStart(64, '0')), index: 0, address: programmableAddress as Cardano.PaymentAddress },
    { address: programmableAddress as Cardano.PaymentAddress, value: { coins: 2_000_000n, assets: new Map([[Cardano.AssetId(NOTE), 1n]]) }, datum },
  ] as unknown as Cardano.Utxo;
}
const sealedTo = (v: bigint, pkY: bigint, seed: number) => ({ cbor: hexOf(sealV3ForTest(v, pkY, ephemeralForTest(seed), null).datum) });

beforeAll(async () => {
  await ready();
  const root = resolvePrivateKey(ACCOUNT0.mnemonic);
  const accountPub = root.derive([H + 1852, H + 1815, H + 0]).toPublic();
  const xpub = bech32.encode('acct_xvk', bech32.toWords(Buffer.from(accountPub.bytes())), 1023);
  programmableAddress = Cardano.BaseAddress.fromCredentials(
    Cardano.NetworkId.Testnet,
    { hash: Hash28ByteBase16(CIP113_BASE_PREVIEW[0]), type: Cardano.CredentialType.ScriptHash },
    { hash: Hash28ByteBase16(getStakeKey(xpub, 0).hash().hex()), type: Cardano.CredentialType.KeyHash },
  ).toAddress().toBech32();
  bg = new WalletBg({
    id: 992_001,
    name: 'reveal-wallet',
    chain: Blockchain.CARDANO,
    network: Network.PREVIEW,
    type: 'Normal',
    publicKey: xpub,
    encryptionMethod: 'password',
    encryptedPrivateKey: encryptWithPassword(PW, root.hex()),
    // eslint-disable-next-line @typescript-eslint/no-explicit-any -- test fixture stands in for the persisted Wallet record
  } as any);
  bg.syncService.syncAssets = vi.fn().mockResolvedValue(undefined);
});

describe('WalletBg.revealConfidentialAmounts', () => {
  it('opens the synced notes with the account-0 / index-0 viewing key', async () => {
    await bg.applyUtxos([utxo(1, sealedTo(100n, pkYOf(ACCOUNT0), 1)), utxo(2, sealedTo(250n, pkYOf(ACCOUNT0), 2))], false);
    const amounts = await bg.revealConfidentialAmounts(PW);
    expect(amounts[NOTE]).toMatchObject({ total: '350', opened: 2, unreadable: 0 });
  });

  it('counts a note sealed to another account\'s key as unreadable', async () => {
    await bg.applyUtxos([utxo(1, sealedTo(100n, pkYOf(ACCOUNT0), 1)), utxo(3, sealedTo(999n, pkYOf(ACCOUNT1), 3))], false);
    expect((await bg.revealConfidentialAmounts(PW))[NOTE]).toMatchObject({ total: '100', opened: 1, unreadable: 1 });
  });

  it('reads the current sync, not an earlier one', async () => {
    await bg.applyUtxos([utxo(1, sealedTo(100n, pkYOf(ACCOUNT0), 1))], false);
    await bg.applyUtxos([utxo(4, sealedTo(7n, pkYOf(ACCOUNT0), 4))], false);
    expect((await bg.revealConfidentialAmounts(PW))[NOTE]).toMatchObject({ total: '7', opened: 1 });
  });

  it('throws the wrong-password error for a wrong password', async () => {
    await expect(bg.revealConfidentialAmounts('nope')).rejects.toBe(ERROR.wrongPassword);
  });

  it('refuses on mainnet before anything is decrypted: no key is derived for mainnet', async () => {
    const mainnet = new WalletBg({
      id: 992_002,
      name: 'reveal-wallet-mainnet',
      chain: Blockchain.CARDANO,
      network: Network.MAINNET,
      type: 'Normal',
      publicKey: (bg as unknown as { publicKey: string }).publicKey,
      encryptionMethod: 'password',
      encryptedPrivateKey: encryptWithPassword(PW, resolvePrivateKey(ACCOUNT0.mnemonic).hex()),
      // eslint-disable-next-line @typescript-eslint/no-explicit-any -- test fixture stands in for the persisted Wallet record
    } as any);
    const decrypt = vi.spyOn(mainnet, 'withConfidentialViewingRoot');
    await expect(mainnet.revealConfidentialAmounts(PW)).rejects.toThrow(/not available on this network/);
    expect(decrypt).not.toHaveBeenCalled();
  });
});
