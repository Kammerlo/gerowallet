// src/services/cip9001/confidentialAccountZero.spec.ts
//
// Confidential notes run on account 0 only. Upstream lets a Cardano software wallet hold several accounts (one wallet
// record per account, all sharing the root key), while the viewing key, the pool keys and Reveal derive from account 0.
// So on any other account every confidential path refuses before a prompt and before a key is derived:
//  - the encryption-keys and pool requests, through canDeriveConfidentialViewingKey (which both call);
//  - CIP-113 signing, because the wallet gives no CIP-113 sign context (a missing context refuses programmable inputs);
//  - Reveal.
// Ordinary signing on other accounts is untouched.
import 'fake-indexeddb/auto';
import { describe, it, expect, beforeAll, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ready } from '@cardano-sdk/crypto';
import { bech32 } from 'bech32';
import { canDeriveConfidentialViewingKey, runConfidentialViewingRequest } from './encryptionKeysRequest';
import { runPoolProvingKeyRequest } from '@/services/cip9002/poolRequest';
import { runRevealRequest } from '@/services/cip9002/cip113RevealRequest';
import { APIError } from '@/chrome/config';
import { WalletBg } from '@/chrome/walletBg';
import { resolvePrivateKey } from '@/shared/utils/resolver';
import { encryptWithPassword } from '@/shared/utils/crypto';
import { Blockchain, Network } from '@/models/types';
import vectorsFile from './confidentialViewing.vectors.json';

const MNEMONIC = vectorsFile.vectors[0].mnemonic;
const PW = 'correct horse battery staple';
const H = 0x80000000;

const software = { id: '1', chain: 'Cardano', type: 'Normal', encryptionMethod: 'password' };

describe('canDeriveConfidentialViewingKey and the account', () => {
  it('allows account 0, and a record without an account (0)', () => {
    expect(canDeriveConfidentialViewingKey({ ...software, accountIndex: 0 })).toBe(true);
    expect(canDeriveConfidentialViewingKey({ ...software })).toBe(true);
  });

  it('refuses any other account', () => {
    expect(canDeriveConfidentialViewingKey({ ...software, accountIndex: 1 })).toBe(false);
    expect(canDeriveConfidentialViewingKey({ ...software, accountIndex: 7 })).toBe(false);
  });
});

describe('the wallet on account 1', () => {
  let seq = 0;
  async function bootWallet(accountIndex: number): Promise<WalletBg> {
    seq += 1;
    const root = resolvePrivateKey(MNEMONIC);
    const accountPub = root.derive([H + 1852, H + 1815, H + accountIndex]).toPublic();
    const xpub = bech32.encode('acct_xvk', bech32.toWords(Buffer.from(accountPub.bytes())), 1023);
    const bg = new WalletBg({
      id: 993_000 + seq,
      name: `account-${accountIndex}-${seq}`,
      chain: Blockchain.CARDANO,
      network: Network.PREVIEW,
      type: 'Normal',
      publicKey: xpub,
      accountIndex,
      encryptionMethod: 'password',
      encryptedPrivateKey: encryptWithPassword(PW, root.hex()),
      // eslint-disable-next-line @typescript-eslint/no-explicit-any -- test fixture stands in for the persisted Wallet record
    } as any);
    bg.syncService.syncAssets = vi.fn().mockResolvedValue(undefined);
    return bg;
  }

  beforeAll(async () => {
    await ready();
  });

  it('gives a CIP-113 sign context on account 0 and none on account 1', async () => {
    expect((await bootWallet(0)).cip113SignContext()).not.toBeNull();
    expect((await bootWallet(1)).cip113SignContext()).toBeNull();
  });

  it('refuses Reveal on account 1 before the password is used', async () => {
    const bg = await bootWallet(1);
    await expect(bg.revealConfidentialAmounts('not the password')).rejects.toThrow(/account 0/);
  });
});

describe('the requests on account 1 refuse before any prompt or key', () => {
  const ORIGIN = 'https://cnote.example';
  const accountOne = { ...software, network: Network.PREPROD, accountIndex: 1 };
  const requestDeps = () => {
    const prompt = vi.fn();
    const withRootKey = vi.fn();
    const deps = {
      isWhitelisted: () => true,
      isLocked: () => false,
      activeWallet: () => accountOne,
      network: () => Network.PREPROD,
      networkMagic: () => 1,
      getGrant: vi.fn(),
      addGrant: vi.fn(),
      recordOutputs: vi.fn(),
      cachedKey: vi.fn(),
      cacheKey: vi.fn(),
      prompt,
      withRootKey,
      purpose: vi.fn(),
      ownStakeKeyHash: () => null,
      fetchTransactionsCbor: vi.fn(),
    };
    return { deps, prompt, withRootKey };
  };

  it('getPublicKey', async () => {
    const { deps, prompt, withRootKey } = requestDeps();
    // eslint-disable-next-line @typescript-eslint/no-explicit-any -- only the fields the refusal path reads
    const reply = await runConfidentialViewingRequest('getPublicKey', ORIGIN, { purpose: 'viewing', algorithm: 'jubjub' }, undefined, deps as any);
    expect(reply).toEqual({ error: APIError.Refused });
    expect(prompt).not.toHaveBeenCalled();
    expect(withRootKey).not.toHaveBeenCalled();
  });

  it("the pool's proving key", async () => {
    const { deps, prompt, withRootKey } = requestDeps();
    // eslint-disable-next-line @typescript-eslint/no-explicit-any -- only the fields the refusal path reads
    const reply = await runPoolProvingKeyRequest(ORIGIN, {}, undefined, deps as any);
    expect(reply).toEqual({ error: APIError.Refused });
    expect(prompt).not.toHaveBeenCalled();
    expect(withRootKey).not.toHaveBeenCalled();
  });

  it('Reveal answers wallet-type without touching the wallet', async () => {
    const reveal = vi.fn();
    const reply = await runRevealRequest({ password: 'pw' }, {
      currentWallet: () => ({ id: 1, chain: 'Cardano', type: 'Normal', encryptionMethod: 'password', network: Network.PREPROD, accountIndex: 1, revealConfidentialAmounts: reveal }),
      isLocked: () => false,
      programmableSupported: () => true,
    });
    expect(reply).toEqual({ kind: 'refused', reason: 'wallet-type' });
    expect(reveal).not.toHaveBeenCalled();
  });
});

describe('background.ts hands the account to the confidential requests', () => {
  it("the activeWallet dependency carries the record's accountIndex", () => {
    const source = readFileSync(join(__dirname, '../../chrome/background.ts'), 'utf8');
    const start = source.indexOf('activeWallet: () => {');
    expect(start).toBeGreaterThan(-1);
    const dep = source.slice(start, source.indexOf('\n    },', start));
    expect(dep).toMatch(/accountIndex: wallet\.accountIndex/);
  });
});
