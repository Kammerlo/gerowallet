// src/chrome/walletBg.holdPath.spec.ts
//
// WalletBg's half of the relaxed CIP-113 hold path (WP-3, plan R3): the panel sends only
// {password, approvalId, pendingId}, so everything that decides which keys witness comes
// from background-held state. The tx is the approved request's own CBOR; the UTxOs are the
// wallet's synced set (applyUtxos) plus its own just-signed outputs (withOwnSignedOutputs,
// exactly as the generic SIGN_TX does); the key set is derived by the wallet itself;
// account 0. The generic signer refuses a transaction that is held or hold-approved.
//
// Real password-encrypted root key, real refusal index, real approval store; modelled on
// cip113SignRelaxation.spec.ts › signsWithAuthorization.
import 'fake-indexeddb/auto';
import { describe, it, expect, beforeAll, beforeEach, afterEach, vi } from 'vitest';
import { Cardano, Serialization } from '@cardano-sdk/core';
import { ready, Hash28ByteBase16, type Ed25519KeyHashHex } from '@cardano-sdk/crypto';
import { bech32 } from 'bech32';
import * as ed25519 from '@noble/ed25519';

vi.mock('@/chrome/storeMessagingBg', () => ({ default: { broadcastUpdate: vi.fn() } }));
vi.mock('@/services/storeMessaging.service', () => ({ default: { subscribe: vi.fn() } }));
vi.mock('@/stores/priceStore', () => ({ default: { initialize: vi.fn(), disconnect: vi.fn() } }));
vi.mock('@/utils/debug', () => ({ debugLog: vi.fn(), debugWarn: vi.fn(), isDebugEnabled: () => false }));

const sessionData = new Map<string, unknown>();
const sessionStore = {
  get: vi.fn(async (keys: string | string[] | null) => (keys === null
    ? Object.fromEntries(sessionData)
    : Object.fromEntries([keys].flat().filter((k) => sessionData.has(k)).map((k) => [k, sessionData.get(k)])))),
  set: vi.fn(async (items: Record<string, unknown>) => { for (const [k, v] of Object.entries(items)) sessionData.set(k, v); }),
  remove: vi.fn(async (keys: string | string[]) => { for (const k of [keys].flat()) sessionData.delete(k); }),
};

// eslint-disable-next-line @typescript-eslint/no-explicit-any -- minimal stand-in for the chrome namespace
(globalThis as any).chrome = {
  alarms: {
    getAll: (cb: (alarms: unknown[]) => void) => cb([]),
    clear: vi.fn(),
    create: vi.fn(),
    onAlarm: { addListener: vi.fn(), removeListener: vi.fn(), hasListener: () => false },
  },
  storage: {
    local: { set: vi.fn(), get: async () => ({}) },
    session: sessionStore,
    onChanged: { addListener: vi.fn() },
  },
  runtime: { id: 'test-extension' },
};

import { debugLog } from '@/utils/debug';
import { WalletBg } from './walletBg';
import WalletStore from '@/stores/walletStore';
import { getAddress, getPaymentKeyExternal, getPaymentKeyInternal, getStakeKey } from './serialization';
import { resolvePrivateKey } from '@/shared/utils/resolver';
import { encryptWithPassword } from '@/shared/utils/crypto';
import { CIP113_SIGN_REFUSAL_MESSAGE } from './config';
import { Cip113SignAuthorizations, setCip113HeldTxGuard, type Cip113SignEvidence } from '../services/cip9002/cip113SignGate';
import { ownSignedOutputsScope, recordOwnSignedTx } from '../services/cip9002/ownSignedOutputs';
import { encryptionKeyInfo, encryptionNetworkIdFor, VIEWING_PURPOSE, viewingScalarFromKeyMaterial } from '../services/cip9001/encryptionKeys';
import networks from '@/utils/networks';
import { beToBigint, bigintToBe32, publicKeyY } from '../services/cip9002/confidentialNoteCipher';
import {
  Cip113HoldNotSigned,
  Cip113RelaxedSign,
  type HoldPathKeys,
  type RelaxedSignDeps,
} from '../services/cip9002/cip113RelaxedSign';
import { CIP113_BASE_MAINNET } from '@/utils/cip113Deployments';
import { Blockchain, Network, type Keys } from '@/models/types';
import vectorsFile from '../services/cip9001/confidentialViewing.vectors.json';

const MNEMONIC = vectorsFile.vectors[0].mnemonic;
// The hold path derives for the wallet's own network (bootWallet defaults to Preview), never the vectors' network 1.
const WALLET_NETWORK_ID = encryptionNetworkIdFor(networks.resolveNetworkMagic(Blockchain.CARDANO, Network.PREVIEW));
const PW = 'correct horse battery staple';
const H = 0x80000000;
const PLB = '35622813d81ba2d6e068c7d52f6fdad5aa2a5d84b212ec3e28716c16';
const PLG = '3b212b37' + '00'.repeat(24);
const FOREIGN_STAKE = 'ab'.repeat(28);
const NOTE_POLICY = 'c0'.repeat(28);
const OLD_NOTE = `${NOTE_POLICY}${'01'.repeat(32)}`;
const NEW_NOTE_RECIPIENT = `${NOTE_POLICY}${'02'.repeat(32)}`;
const NEW_NOTE_CHANGE = `${NOTE_POLICY}${'03'.repeat(32)}`;
const ORIGIN = 'https://cnote.example';

let xpub: string;
let stakeCred: string;
let stakePubHex: string;
let paymentPubHex: string;
let internalPubHex: string;
let external1PubHex: string;
let ownAddress: string;
let changeAddress: string;
let external1Address: string;

function plbAddress(stakeHash: string, plb = PLB, networkId = Cardano.NetworkId.Testnet): string {
  return Cardano.BaseAddress.fromCredentials(
    networkId,
    { hash: Hash28ByteBase16(plb), type: Cardano.CredentialType.ScriptHash },
    { hash: Hash28ByteBase16(stakeHash), type: Cardano.CredentialType.KeyHash },
  ).toAddress().toBech32();
}

function baseAddress(paymentHash: string, stakeHash: string): string {
  return Cardano.BaseAddress.fromCredentials(
    Cardano.NetworkId.Testnet,
    { hash: Hash28ByteBase16(paymentHash), type: Cardano.CredentialType.KeyHash },
    { hash: Hash28ByteBase16(stakeHash), type: Cardano.CredentialType.KeyHash },
  ).toAddress().toBech32();
}

const rewardAccount = (hash: string): Cardano.RewardAccount =>
  Cardano.RewardAddress.fromCredentials(Cardano.NetworkId.Testnet, { hash: Hash28ByteBase16(hash), type: Cardano.CredentialType.ScriptHash })
    .toAddress().toBech32() as Cardano.RewardAccount;

const out = (address: string, coins: bigint, assets?: Array<[string, bigint]>): Cardano.TxOut => ({
  address: address as Cardano.PaymentAddress,
  value: { coins, ...(assets ? { assets: new Map(assets.map(([u, q]) => [Cardano.AssetId(u), q])) } : {}) },
});

function finalize(body: Partial<Cardano.TxBody>): Cardano.Tx {
  const core = {
    id: Cardano.TransactionId('00'.repeat(32)),
    body: { inputs: [], outputs: [], fee: 170_000n, ...body },
    witness: { signatures: new Map() },
  } as unknown as Cardano.Tx;
  return Serialization.Transaction.fromCore(core).toCore();
}
const cborOf = (tx: Cardano.Tx) => Serialization.Transaction.fromCore(tx).toCbor();

let producingNote: Cardano.Tx;
let producingWallet: Cardano.Tx;
/** The dApp's predecessor transaction, signed by this wallet and not on chain yet. */
let tx1: Cardano.Tx;
let noteIn: Cardano.TxIn;
let walletIn: Cardano.TxIn;
let chainedIn: Cardano.TxIn;

/** Spends an own note (PLB), the fee input (synced, external/0) and tx1's change (internal/0). */
function transfer(overrides: Partial<Cardano.TxBody> = {}): Cardano.Tx {
  return finalize({
    inputs: [noteIn, walletIn, chainedIn],
    outputs: [
      out(plbAddress(FOREIGN_STAKE), 1_500_000n, [[NEW_NOTE_RECIPIENT, 1n]]),
      out(plbAddress(stakeCred), 1_500_000n, [[NEW_NOTE_CHANGE, 1n]]),
      out(ownAddress, 9_500_000n),
    ],
    fee: 500_000n,
    mint: new Map([[Cardano.AssetId(OLD_NOTE), -1n], [Cardano.AssetId(NEW_NOTE_RECIPIENT), 1n], [Cardano.AssetId(NEW_NOTE_CHANGE), 1n]]),
    withdrawals: [{ stakeAddress: rewardAccount(PLG), quantity: 0n }],
    requiredExtraSignatures: [stakeCred as Ed25519KeyHashHex],
    ...overrides,
  });
}

beforeAll(async () => {
  await ready();
  const root = resolvePrivateKey(MNEMONIC);
  const accountPub = root.derive([H + 1852, H + 1815, H + 0]).toPublic();
  xpub = bech32.encode('acct_xvk', bech32.toWords(Buffer.from(accountPub.bytes())), 1023);
  const stakeKey = getStakeKey(xpub, 0);
  stakeCred = stakeKey.hash().hex();
  stakePubHex = stakeKey.hex();
  paymentPubHex = getPaymentKeyExternal(xpub, 0).hex();
  internalPubHex = getPaymentKeyInternal(xpub, 0).hex();
  external1PubHex = getPaymentKeyExternal(xpub, 1).hex();
  ownAddress = getAddress(xpub, Blockchain.CARDANO, Network.PREVIEW, 0).toBech32();
  changeAddress = baseAddress(getPaymentKeyInternal(xpub, 0).hash().hex(), stakeCred);
  external1Address = getAddress(xpub, Blockchain.CARDANO, Network.PREVIEW, 1).toBech32();

  producingNote = finalize({
    inputs: [{ txId: Cardano.TransactionId('11'.repeat(32)), index: 0 }],
    outputs: [out(plbAddress(stakeCred), 1_500_000n, [[OLD_NOTE, 1n]])],
  });
  producingWallet = finalize({
    inputs: [{ txId: Cardano.TransactionId('22'.repeat(32)), index: 0 }],
    outputs: [out(ownAddress, 9_000_000n)],
  });
  tx1 = finalize({
    inputs: [{ txId: Cardano.TransactionId('33'.repeat(32)), index: 0 }],
    outputs: [out(changeAddress, 1_000_000n)],
  });
  noteIn = { txId: producingNote.id, index: 0 };
  walletIn = { txId: producingWallet.id, index: 0 };
  chainedIn = { txId: tx1.id, index: 0 };
});

let seq = 0;
async function bootWallet(network = Network.PREVIEW): Promise<WalletBg> {
  seq += 1;
  const root = resolvePrivateKey(MNEMONIC);
  const bg = new WalletBg({
    id: 992_000 + seq,
    name: `hold-${seq}`,
    chain: Blockchain.CARDANO,
    network,
    type: 'Normal',
    publicKey: xpub,
    encryptionMethod: 'password',
    encryptedPrivateKey: encryptWithPassword(PW, root.hex()),
    // eslint-disable-next-line @typescript-eslint/no-explicit-any -- test fixture stands in for the persisted Wallet record
  } as any);
  bg.syncService.syncAssets = vi.fn().mockResolvedValue(undefined);
  return bg;
}

/** What the wallet's live sync delivers: the fee input (spendable) and the note (programmable). */
async function sync(bg: WalletBg, plb = PLB, networkId = Cardano.NetworkId.Testnet) {
  const noteAddress = plbAddress(stakeCred, plb, networkId);
  await bg.applyUtxos([
    [{ ...walletIn, address: ownAddress as Cardano.PaymentAddress }, out(ownAddress, 9_000_000n)],
    [{ ...noteIn, address: noteAddress as Cardano.PaymentAddress }, out(noteAddress, 1_500_000n, [[OLD_NOTE, 1n]])],
  ] as Cardano.Utxo[], false);
}

/** SIGN_TX recorded tx1 when the wallet signed it (ownSignedOutputs.ts). */
async function recordTx1(bg: WalletBg) {
  const scope = ownSignedOutputsScope(bg.cip113SignContext())!;
  expect(await recordOwnSignedTx(scope, cborOf(tx1), String(tx1.id))).toBe(true);
}

function signaturesOf(witnesses: string): Map<string, string> {
  const core = Serialization.TransactionWitnessSet.fromCbor(witnesses as never).toCore();
  return new Map([...(core.signatures ?? new Map())].map(([k, v]) => [String(k), String(v)]));
}

async function expectValid(sigs: Map<string, string>, tx: Cardano.Tx) {
  for (const [pub, sig] of sigs) {
    expect(await ed25519.verifyAsync(Buffer.from(sig, 'hex'), Buffer.from(String(tx.id), 'hex'), Buffer.from(pub, 'hex'))).toBe(true);
  }
}

/** The controller over a real WalletBg, as background.ts wires it. */
function controllerFor(bg: WalletBg, tx: Cardano.Tx) {
  const auth = new Cip113SignAuthorizations();
  const evidence: Cip113SignEvidence = { requestTxCbor: cborOf(tx), producing: new Map() };
  const pendings = new Map<string, { method: string; tabId: number; walletId?: string; payload: unknown }>();
  const deps: RelaxedSignDeps = {
    pending: (id) => pendings.get(id),
    authorizations: auth,
    activeWalletId: () => bg.id,
    signHoldPath: async (walletId, password, t, authorize) => {
      if (walletId !== bg.id) throw new Error(CIP113_SIGN_REFUSAL_MESSAGE);
      return bg.signHoldPath(password, t, authorize);
    },
    grantedGenerations: async () => [1],
    verifier: () => ({ ok: true, summary: { stub: true } }),
    reply: (id) => { pendings.delete(id); },
    sideEffects: {
      nexusMerge: async (_c, _t, w) => w,
      recordOwnSignedTx: async () => undefined,
    },
    now: () => Date.now(),
    randomId: () => 'ab'.repeat(16),
    setTimer: () => () => undefined,
  };
  const approvalId = auth.grant(String(tx.id), bg.id, ORIGIN, evidence);
  const pendingId = 'pending-1';
  pendings.set(pendingId, { method: 'signTx', tabId: 5, walletId: String(bg.id), payload: { website: ORIGIN, cip113ApprovalId: approvalId, cip113: { txId: String(tx.id) } } });
  return {
    controller: new Cip113RelaxedSign(deps),
    auth,
    approvalId,
    pendingId,
    binding: { txId: String(tx.id), walletId: bg.id, origin: ORIGIN, approvalId, pendingId },
  };
}

beforeEach(() => {
  WalletStore.clearForWalletSwitch();
  sessionData.clear();
});

afterEach(() => {
  setCip113HeldTxGuard(null);
  vi.restoreAllMocks();
});

describe('WalletBg.signHoldPath', () => {
  it('holdPathSignsExactWitnessSet: fee input payment key, chained own-signed input payment key, stake key', async () => {
    const bg = await bootWallet();
    await sync(bg);
    await recordTx1(bg);
    const tx = transfer();
    expect(bg.findProgrammableInputs(tx)).toEqual([`${noteIn.txId}#0`]);

    const { witnesses } = await bg.signHoldPath(PW, tx, async () => true);
    const sigs = signaturesOf(witnesses);
    expect([...sigs.keys()].sort()).toEqual([paymentPubHex, internalPubHex, stakePubHex].sort());
    await expectValid(sigs, tx);

    // The same set end to end: hold through the controller, release in the closure.
    const c = controllerFor(bg, tx);
    const held = await c.controller.holdFor({ password: PW, approvalId: c.approvalId, pendingId: c.pendingId });
    expect(held).toEqual({ holdId: 'ab'.repeat(16), verifiedSummary: { stub: true } });
    const released = await c.controller.release('ab'.repeat(16), c.binding);
    expect(released.ok).toBe(true);
    if (!released.ok) return;
    const viaRelease = signaturesOf(released.witnesses);
    expect([...viaRelease.keys()].sort()).toEqual([paymentPubHex, internalPubHex, stakePubHex].sort());
    await expectValid(viaRelease, tx);
  });

  it('without the own-signed record, the chained input gets no witness (the set really comes from background state)', async () => {
    const bg = await bootWallet();
    await sync(bg);
    const { witnesses } = await bg.signHoldPath(PW, transfer(), async () => true);
    expect([...signaturesOf(witnesses).keys()].sort()).toEqual([paymentPubHex, stakePubHex].sort());
  });

  it('holdIgnoresPanelUtxos: UTxOs, addresses and account index sent by the panel change nothing', async () => {
    const bg = await bootWallet();
    await sync(bg);
    await recordTx1(bg);
    const tx = transfer();
    // The signer takes no UTxO, key set or account index at all.
    expect(bg.signHoldPath.length).toBe(3);
    const c = controllerFor(bg, tx);
    const evilUtxos = [
      [{ ...noteIn, address: external1Address }, out(external1Address, 1_500_000n)],
      [{ ...chainedIn, address: external1Address }, out(external1Address, 1_000_000n)],
    ];
    const evilKeys = { payment: [{ address: external1Address, path: "m/1852'/1815'/0'/0/1" }], change: [], stake: [] };
    const held = await c.controller.holdFor({
      password: PW, approvalId: c.approvalId, pendingId: c.pendingId,
      utxos: evilUtxos, addresses: evilKeys, accountIndex: 3, txCbor: cborOf(transfer({ fee: 600_000n })),
    });
    expect(held).toHaveProperty('holdId');
    const released = await c.controller.release('ab'.repeat(16), c.binding);
    expect(released.ok).toBe(true);
    if (!released.ok) return;
    const sigs = signaturesOf(released.witnesses);
    expect([...sigs.keys()].sort()).toEqual([paymentPubHex, internalPubHex, stakePubHex].sort());
    expect(sigs.has(external1PubHex)).toBe(false);
    await expectValid(sigs, tx);
  });

  it('re-checks the rule before decrypting: a certificate, a missing signer or mainnet refuse, and authorize never runs', async () => {
    const bg = await bootWallet();
    await sync(bg);
    // eslint-disable-next-line @typescript-eslint/no-explicit-any -- spying on a private method
    const decrypt = vi.spyOn(bg as any, 'decryptRootPrivateKey');
    const authorize = vi.fn(async () => true);
    const withCert = transfer();
    withCert.body.certificates = [{
      __typename: Cardano.CertificateType.StakeRegistration,
      stakeCredential: { type: Cardano.CredentialType.KeyHash, hash: Hash28ByteBase16(stakeCred) },
    } as Cardano.Certificate];
    await expect(bg.signHoldPath(PW, withCert, authorize)).rejects.toThrow(CIP113_SIGN_REFUSAL_MESSAGE);
    await expect(bg.signHoldPath(PW, transfer({ requiredExtraSignatures: [] }), authorize)).rejects.toThrow(CIP113_SIGN_REFUSAL_MESSAGE);

    const mainnet = await bootWallet(Network.MAINNET);
    await sync(mainnet, CIP113_BASE_MAINNET[0], Cardano.NetworkId.Mainnet);
    // eslint-disable-next-line @typescript-eslint/no-explicit-any -- spying on a private method
    const decryptMainnet = vi.spyOn(mainnet as any, 'decryptRootPrivateKey');
    await expect(mainnet.signHoldPath(PW, transfer(), authorize)).rejects.toThrow(CIP113_SIGN_REFUSAL_MESSAGE);

    expect(decrypt).not.toHaveBeenCalled();
    expect(decryptMainnet).not.toHaveBeenCalled();
    expect(authorize).not.toHaveBeenCalled();
  });

  it('a wrong password throws before authorize, so nothing is consumed', async () => {
    const bg = await bootWallet();
    await sync(bg);
    const authorize = vi.fn(async () => true);
    await expect(bg.signHoldPath('wrong', transfer(), authorize)).rejects.toBe('Wrong password');
    expect(authorize).not.toHaveBeenCalled();
  });

  it('hands authorize the role-6 viewing scalars of this account, closed once it returns; false signs nothing', async () => {
    const bg = await bootWallet();
    await sync(bg);
    const root = resolvePrivateKey(MNEMONIC);
    let keys: HoldPathKeys | undefined;
    const publics: string[] = [];
    await expect(bg.signHoldPath(PW, transfer(), async (k) => {
      keys = k;
      for (const generation of [0, 1, 3]) {
        const scalar = k.viewingKey(generation);
        publics.push(Buffer.from(bigintToBe32(publicKeyY(beToBigint(scalar)))).toString('hex'));
        scalar.fill(0);
      }
      return false;
    })).rejects.toBeInstanceOf(Cip113HoldNotSigned);
    expect(publics).toEqual([0, 1, 3].map((g) => encryptionKeyInfo(root, 0, { purpose: VIEWING_PURPOSE, algorithm: 'jubjub', generation: g, networkId: WALLET_NETWORK_ID }).publicKeyHex));
    expect(() => keys!.viewingKey(0)).toThrow();
    // Generations are non-negative integers only.
    await bg.signHoldPath(PW, transfer(), async (k) => {
      for (const bad of [-1, 1.5, Number.NaN, 2 ** 31]) expect(() => k.viewingKey(bad)).toThrow();
      return true;
    });
  });

  it('genericSignTxRefusesHeldTx: a live hold-path approval refuses the generic signer before decryption', async () => {
    const bg = await bootWallet();
    await sync(bg);
    const tx = transfer();
    const auth = new Cip113SignAuthorizations();
    setCip113HeldTxGuard((txId) => auth.hasLiveEvidenceApproval(txId));
    const approvalId = auth.grant(String(tx.id), bg.id, ORIGIN, { requestTxCbor: cborOf(tx), producing: new Map() });
    // eslint-disable-next-line @typescript-eslint/no-explicit-any -- spying on a private method
    const decrypt = vi.spyOn(bg as any, 'decryptRootPrivateKey');
    const keys = bg.resolvePathsForMissingAddresses([ownAddress]) as Keys;
    const utxos = [[{ ...walletIn, address: ownAddress }, out(ownAddress, 9_000_000n)]] as Cardano.Utxo[];
    await expect(bg.signTx(tx, PW, 0, utxos, keys)).rejects.toThrow(CIP113_SIGN_REFUSAL_MESSAGE);
    await expect(bg.signTx(tx, PW, 0, utxos, keys, undefined, undefined, { consumeCip113Approval: () => true })).rejects.toThrow(CIP113_SIGN_REFUSAL_MESSAGE);
    await expect(bg.signTx(cborOf(tx), PW, 0, utxos, keys)).rejects.toThrow(CIP113_SIGN_REFUSAL_MESSAGE);
    expect(decrypt).not.toHaveBeenCalled();

    // The hold path itself is unaffected.
    await expect(bg.signHoldPath(PW, tx, async () => true)).resolves.toHaveProperty('witnesses');
    // An unrelated transaction signs as before.
    const plain = finalize({ inputs: [walletIn], outputs: [out(ownAddress, 8_800_000n)] });
    await expect(bg.signTx(plain, PW, 0, utxos, keys)).resolves.toHaveProperty('witnesses');
    // Once the approval is spent and no hold is live, the guard has nothing to say.
    expect(auth.consumeForHold(String(tx.id), bg.id, ORIGIN, approvalId)).not.toBeNull();
    expect(auth.hasLiveEvidenceApproval(String(tx.id))).toBe(false);
  });

  it('the guard defaults to "no approval" until background wires it (hence the tripwire)', async () => {
    const bg = await bootWallet();
    const plain = finalize({ inputs: [walletIn], outputs: [out(ownAddress, 8_800_000n)] });
    const keys = bg.resolvePathsForMissingAddresses([ownAddress]) as Keys;
    const utxos = [[{ ...walletIn, address: ownAddress }, out(ownAddress, 9_000_000n)]] as Cardano.Utxo[];
    await expect(bg.signTx(plain, PW, 0, utxos, keys)).resolves.toHaveProperty('witnesses');
  });

  it('noSecretsAnywhere (real WalletBg): password, root key and viewing scalars reach no log, Sentry or storage', async () => {
    const sinks: unknown[][] = [];
    for (const method of ['log', 'info', 'warn', 'error', 'debug', 'trace'] as const) {
      vi.spyOn(console, method).mockImplementation((...args: unknown[]) => { sinks.push(args); });
    }
    vi.mocked(debugLog).mockImplementation((...args: unknown[]) => { sinks.push(args); });
    // eslint-disable-next-line @typescript-eslint/no-explicit-any -- stand-ins for globals the code must not feed
    const g = globalThis as any;
    const savedSentry = g.Sentry;
    g.Sentry = { captureException: vi.fn((...a: unknown[]) => { sinks.push(a); }), captureMessage: vi.fn((...a: unknown[]) => { sinks.push(a); }) };
    const localSet = vi.spyOn(g.chrome.storage.local, 'set').mockImplementation((...a: unknown[]) => { sinks.push(a); });
    try {
      const bg = await bootWallet();
      await sync(bg);
      await recordTx1(bg);
      const tx = transfer();
      const sessionWritesBefore = sessionStore.set.mock.calls.length;
      const c = controllerFor(bg, tx);
      const replies: unknown[] = [];
      replies.push(await c.controller.holdFor({ password: 'wrong', approvalId: c.approvalId, pendingId: c.pendingId }));
      replies.push(await c.controller.holdFor({ password: PW, approvalId: c.approvalId, pendingId: c.pendingId }));
      replies.push(await c.controller.release('ab'.repeat(16), c.binding));
      for (const call of sessionStore.set.mock.calls.slice(sessionWritesBefore)) sinks.push(call);

      const root = resolvePrivateKey(MNEMONIC);
      const account = root.derive([H + 1852, H + 1815, H + 0]);
      const secrets = [PW, root.hex(), account.hex(), MNEMONIC];
      for (const generation of [0, 1]) {
        const material = new Uint8Array(account.derive([6, H + generation]).toRawKey().bytes());
        secrets.push(Buffer.from(viewingScalarFromKeyMaterial(material, WALLET_NETWORK_ID)).toString('hex'));
      }
      const seen = JSON.stringify([sinks, replies], (_k, v) => (typeof v === 'bigint' ? v.toString() : v));
      for (const secret of secrets) expect(seen).not.toContain(secret);
      expect(g.Sentry.captureException).not.toHaveBeenCalled();
      expect(localSet).not.toHaveBeenCalled();
    } finally {
      g.Sentry = savedSentry;
    }
  });
});
