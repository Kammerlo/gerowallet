// src/chrome/cip113SignRelaxation.spec.ts
//
// The one exception to "Gero never signs a transaction spending CIP-113 programmable
// tokens" (cip113SignGate.ts): a CIP-30 dApp transaction from a password software wallet
// on a test network, whose only use of this account's stake key is the `required_signers`
// entry the programmable_logic_base validator checks, approved by the user on a summary
// Gero computed itself and bound to that exact transaction, wallet and origin.
//
// Four groups:
//  - the rule itself, over hand-built transaction bodies;
//  - the CIP-30 entry decision over real CBOR, with every input resolved from producing
//    transactions whose hashes are checked (the "server" here is a stub returning CBOR);
//  - WalletBg.signTx with a real password-encrypted root key and a real refusal index;
//  - the resolver's existing stake-witness behaviour the dApp's issue/register txs rely on,
//    and source tripwires for the refusal paths that must not change.
import 'fake-indexeddb/auto';
import { describe, it, expect, beforeAll, beforeEach, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { Cardano, Serialization } from '@cardano-sdk/core';
import { ready, Hash28ByteBase16, type Ed25519KeyHashHex } from '@cardano-sdk/crypto';
import { bech32 } from 'bech32';
import * as ed25519 from '@noble/ed25519';

vi.mock('@/chrome/storeMessagingBg', () => ({ default: { broadcastUpdate: vi.fn() } }));
vi.mock('@/services/storeMessaging.service', () => ({ default: { subscribe: vi.fn() } }));
vi.mock('@/stores/priceStore', () => ({ default: { initialize: vi.fn(), disconnect: vi.fn() } }));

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
    onChanged: { addListener: vi.fn() },
  },
  runtime: { id: 'test-extension' },
};

import { WalletBg } from './walletBg';
import WalletStore from '@/stores/walletStore';
import { getAddress, getPaymentKeyExternal, getPaymentKeyInternal, getStakeKey } from './serialization';
import { analyzeTransactionForSignatures, resolvePrivateKey } from '@/shared/utils/resolver';
import { encryptWithPassword } from '@/shared/utils/crypto';
import { CIP113_SIGN_REFUSAL_MESSAGE } from './config';
import {
  Cip113SignAuthorizations,
  cip113ApprovalConsumer,
  cip113NeedsAcknowledgement,
  cip113EntryOutcome,
  cip113RelaxationRefusal,
  decideCip113SignEntry,
  type Cip113SignContext,
} from '../services/cip9002/cip113SignGate';
import { lookupOwnSignedOutputs, ownSignedOutputsScope, recordOwnSignedTx } from '../services/cip9002/ownSignedOutputs';
import { CIP113_ALLOWED_NETWORKS, CIP113_BASE_MAINNET, CIP113_BASE_PREPROD } from '@/utils/cip113Deployments';
import { Blockchain, ChainDerivations, Network, type Keys } from '@/models/types';
import vectorsFile from '../services/cip9001/confidentialViewing.vectors.json';

const MNEMONIC = vectorsFile.vectors[0].mnemonic;
const PW = 'correct horse battery staple';
const H = 0x80000000;
/** CIP-113 v0.0.1 Preview programmable_logic_base. */
const PLB = '35622813d81ba2d6e068c7d52f6fdad5aa2a5d84b212ec3e28716c16';
/** programmable_logic_global, run as a zero withdrawal. */
const PLG = '3b212b37' + '00'.repeat(24);
const FOREIGN_STAKE = 'ab'.repeat(28);
const NOTE_POLICY = 'c0'.repeat(28);
const OLD_NOTE = `${NOTE_POLICY}${'01'.repeat(32)}`;
const NEW_NOTE_RECIPIENT = `${NOTE_POLICY}${'02'.repeat(32)}`;
const NEW_NOTE_CHANGE = `${NOTE_POLICY}${'03'.repeat(32)}`;

let xpub: string;
let stakeCred: string;
let stakePubHex: string;
let paymentPubHex: string;
let ownAddress: string;
let keys: Keys;

function plbAddress(stakeHash: string, plb = PLB, networkId = Cardano.NetworkId.Testnet): string {
  return Cardano.BaseAddress.fromCredentials(
    networkId,
    { hash: Hash28ByteBase16(plb), type: Cardano.CredentialType.ScriptHash },
    { hash: Hash28ByteBase16(stakeHash), type: Cardano.CredentialType.KeyHash },
  ).toAddress().toBech32();
}

function rewardAccount(hash: string, type: Cardano.CredentialType, networkId = Cardano.NetworkId.Testnet): Cardano.RewardAccount {
  return Cardano.RewardAddress.fromCredentials(networkId, { hash: Hash28ByteBase16(hash), type })
    .toAddress().toBech32() as Cardano.RewardAccount;
}

const out = (address: string, coins: bigint, assets?: Array<[string, bigint]>): Cardano.TxOut => ({
  address: address as Cardano.PaymentAddress,
  value: { coins, ...(assets ? { assets: new Map(assets.map(([u, q]) => [Cardano.AssetId(u), q])) } : {}) },
});

/** A complete core transaction, re-read from its own CBOR so `id` is the real body hash. */
function finalize(body: Partial<Cardano.TxBody>): Cardano.Tx {
  const core = {
    id: Cardano.TransactionId('00'.repeat(32)),
    body: { inputs: [], outputs: [], fee: 170_000n, ...body },
    witness: { signatures: new Map() },
  } as unknown as Cardano.Tx;
  return Serialization.Transaction.fromCore(core).toCore();
}
const cborOf = (tx: Cardano.Tx) => Serialization.Transaction.fromCore(tx).toCbor();

// Producing transactions (what the chain holds), built once keys exist.
let producingNote: Cardano.Tx;
let producingWallet: Cardano.Tx;
let noteIn: Cardano.TxIn;
let walletIn: Cardano.TxIn;

/** The dApp's burn-and-remint transfer of one owned note, as in v001-tx-shapes.md (c). */
function transferBody(overrides: Partial<Cardano.TxBody> = {}): Partial<Cardano.TxBody> {
  return {
    inputs: [noteIn, walletIn],
    outputs: [
      out(plbAddress(FOREIGN_STAKE), 1_500_000n, [[NEW_NOTE_RECIPIENT, 1n]]),
      out(plbAddress(stakeCred), 1_500_000n, [[NEW_NOTE_CHANGE, 1n]]),
      out(ownAddress, 6_500_000n),
    ],
    fee: 500_000n,
    mint: new Map([[Cardano.AssetId(OLD_NOTE), -1n], [Cardano.AssetId(NEW_NOTE_RECIPIENT), 1n], [Cardano.AssetId(NEW_NOTE_CHANGE), 1n]]),
    withdrawals: [{ stakeAddress: rewardAccount(PLG, Cardano.CredentialType.ScriptHash), quantity: 0n }],
    requiredExtraSignatures: [stakeCred as Ed25519KeyHashHex],
    ...overrides,
  };
}

function chain(...txs: Cardano.Tx[]) {
  const byId = new Map(txs.map((t) => [String(t.id), cborOf(t)]));
  return vi.fn(async (hashes: string[]) => hashes.filter((h) => byId.has(h)).map((h) => ({ tx_hash: h, cbor: byId.get(h) })));
}

function ctx(overrides: Partial<Cip113SignContext> = {}): Cip113SignContext {
  return {
    walletId: 7,
    network: Network.PREVIEW,
    walletType: 'Normal',
    encryptionMethod: 'password',
    plbHashes: new Set([PLB]),
    ownStakeKeyHash: stakeCred,
    ownPaymentKeyHashes: new Set([getPaymentKeyExternal(xpub, 0).hash().hex()]),
    ...overrides,
  };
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
  ownAddress = getAddress(xpub, Blockchain.CARDANO, Network.PREVIEW, 0).toBech32();

  producingNote = finalize({
    inputs: [{ txId: Cardano.TransactionId('11'.repeat(32)), index: 0 }],
    outputs: [out(plbAddress(stakeCred), 1_500_000n, [[OLD_NOTE, 1n]])],
  });
  producingWallet = finalize({
    inputs: [{ txId: Cardano.TransactionId('22'.repeat(32)), index: 0 }],
    outputs: [out(ownAddress, 9_000_000n)],
  });
  noteIn = { txId: producingNote.id, index: 0 };
  walletIn = { txId: producingWallet.id, index: 0 };
});

// ── The rule ──────────────────────────────────────────────────────────────

describe('cip113RelaxationRefusal (the rule)', () => {
  const rule = (body: Partial<Cardano.TxBody>, c: Partial<Cip113SignContext> = {}) =>
    cip113RelaxationRefusal(finalize(transferBody(body)), ctx(c));

  it('holds for the dApp transfer: own stake key in required_signers, script zero-withdrawals only', () => {
    expect(rule({})).toBeNull();
  });

  it('refusesWithoutOwnStakeInRequiredSigners', () => {
    expect(rule({ requiredExtraSignatures: [] })).toBe('required-signer');
    expect(rule({ requiredExtraSignatures: [FOREIGN_STAKE as Ed25519KeyHashHex] })).toBe('required-signer');
    expect(rule({}, { ownStakeKeyHash: null })).toBe('required-signer');
  });

  it('refusesOwnStakeCert: any certificate, own credential or not', () => {
    const own = { type: Cardano.CredentialType.KeyHash, hash: Hash28ByteBase16(stakeCred) };
    const script = { type: Cardano.CredentialType.ScriptHash, hash: Hash28ByteBase16(PLG) };
    const certs = [
      { __typename: Cardano.CertificateType.StakeRegistration, stakeCredential: own },
      { __typename: Cardano.CertificateType.StakeDeregistration, stakeCredential: own },
      { __typename: Cardano.CertificateType.StakeDelegation, stakeCredential: own, poolId: 'pool1x' },
      { __typename: Cardano.CertificateType.VoteDelegation, stakeCredential: own, dRep: { __typename: 'AlwaysAbstain' } },
      { __typename: Cardano.CertificateType.RegisterDelegateRepresentative, dRepCredential: own, deposit: 1n },
      { __typename: Cardano.CertificateType.PoolRegistration, poolParameters: { owners: [rewardAccount(stakeCred, Cardano.CredentialType.KeyHash)] } },
      { __typename: Cardano.CertificateType.StakeRegistration, stakeCredential: script },
    ];
    for (const cert of certs) {
      const tx = finalize(transferBody());
      tx.body.certificates = [cert as unknown as Cardano.Certificate];
      expect(cip113RelaxationRefusal(tx, ctx()), cert.__typename).toBe('certificate');
    }
  });

  it('refusesOwnStakeWithdrawal, whatever network the reward address is tagged with', () => {
    for (const networkId of [Cardano.NetworkId.Testnet, Cardano.NetworkId.Mainnet]) {
      expect(rule({
        withdrawals: [
          { stakeAddress: rewardAccount(PLG, Cardano.CredentialType.ScriptHash), quantity: 0n },
          { stakeAddress: rewardAccount(stakeCred, Cardano.CredentialType.KeyHash, networkId), quantity: 5_000_000n },
        ],
      })).toBe('withdrawal');
    }
    expect(rule({ withdrawals: [{ stakeAddress: rewardAccount(FOREIGN_STAKE, Cardano.CredentialType.KeyHash), quantity: 0n }] }))
      .toBe('withdrawal');
  });

  it('allowsScriptZeroWithdrawals (global, transfer and issuance logic)', () => {
    expect(rule({
      withdrawals: [PLG, '5fe7'.padEnd(56, '1'), '6211'.padEnd(56, '2')]
        .map((h) => ({ stakeAddress: rewardAccount(h, Cardano.CredentialType.ScriptHash), quantity: 0n })),
    })).toBeNull();
  });

  it('refusesVotesProposalsDonation', () => {
    const base = finalize(transferBody());
    const withVote = { ...base, body: { ...base.body, votingProcedures: [{ voter: {}, votes: [] }] } } as unknown as Cardano.Tx;
    const withProposal = { ...base, body: { ...base.body, proposalProcedures: [{ deposit: 1n }] } } as unknown as Cardano.Tx;
    expect(cip113RelaxationRefusal(withVote, ctx())).toBe('vote');
    expect(cip113RelaxationRefusal(withProposal, ctx())).toBe('proposal');
    expect(rule({ donation: 1n })).toBe('donation');
    expect(rule({ donation: 0n })).toBeNull();
  });

  it('refusesPrfAndMpc, and every wallet type but Normal (Ledger, Trezor, Keystone, Google, Watch)', () => {
    for (const encryptionMethod of ['prf', 'mpc']) expect(rule({}, { encryptionMethod })).toBe('wallet-type');
    for (const walletType of ['Ledger', 'Trezor', 'Keystone', 'Google', 'Watch', undefined]) {
      expect(rule({}, { walletType }), String(walletType)).toBe('wallet-type');
    }
    expect(rule({}, { encryptionMethod: undefined })).toBeNull();
  });

  it('relaxationOffWhenNotAllowlistedOrMainnet: mainnet is refused even though it is allowlisted and carries a deployment', () => {
    expect(rule({}, { network: Network.MAINNET, plbHashes: new Set(CIP113_BASE_MAINNET) })).toBe('network');
    expect(rule({}, { network: Network.TESTNET })).toBe('network');
    expect(cip113RelaxationRefusal(finalize(transferBody()), null)).toBe('network');
  });

  it('refusesMainnetHardCoded: with no runtime flag, the hard-coded not-mainnet checks are the only barrier', () => {
    // Precondition that makes this guard load-bearing: build-time gating turns mainnet on.
    expect(CIP113_ALLOWED_NETWORKS).toContain(Network.MAINNET);
    expect(CIP113_BASE_MAINNET.length).toBeGreaterThan(0);
    const mainnet = ctx({ network: Network.MAINNET, plbHashes: new Set(CIP113_BASE_MAINNET) });
    // Everything else about the request holds, and it is still refused.
    expect(cip113RelaxationRefusal(finalize(transferBody()), mainnet)).toBe('network');
    // The own-signed-outputs cache is off on mainnet too (the notes CIP §7.2 rule 1: the wallet's own signed bodies are kept on test networks only).
    expect(ownSignedOutputsScope(mainnet)).toBeNull();
    expect(ownSignedOutputsScope(ctx())).not.toBeNull();
  });
});

// ── The CIP-30 entry decision ─────────────────────────────────────────────

describe('decideCip113SignEntry (CIP-30 signTx entry)', () => {
  const noIndex = { indexedHits: () => [] as string[] };

  it('relaxes the dApp transfer and computes the summary from chain-resolved inputs', async () => {
    const tx = finalize(transferBody());
    const decision = await decideCip113SignEntry(cborOf(tx), ctx(), { ...noIndex, fetchTransactionsCbor: chain(producingNote, producingWallet) });
    expect(decision.kind).toBe('relaxed');
    if (decision.kind !== 'relaxed') return;
    expect(decision.txId).toBe(String(tx.id));
    const s = decision.summary;
    expect(s.amountsConfidential).toBe(true);
    expect(s.feeLovelace).toBe('500000');
    // Everything the wallet owns: 9 ADA + the 1.5 ADA note in; 6.5 ADA + the 1.5 ADA change
    // note back. The old note is burned and the change note is the wallet's.
    expect(s.wallet).toEqual({ lovelace: '-2500000', assets: [{ unit: OLD_NOTE, quantity: '-1' }, { unit: NEW_NOTE_CHANGE, quantity: '1' }] });
    expect(s.programmableInputs).toEqual([{
      ref: `${noteIn.txId}#0`, plbHash: PLB, owner: { type: 'key', hash: stakeCred }, ownerIsOwn: true,
      lovelace: '1500000', assets: [{ unit: OLD_NOTE, quantity: '1' }],
    }]);
    expect(s.programmableOutputs).toEqual([
      { plbHash: PLB, owner: { type: 'key', hash: FOREIGN_STAKE }, ownerIsOwn: false, outputCount: 1, lovelace: '1500000', assets: [{ unit: NEW_NOTE_RECIPIENT, quantity: '1' }] },
      { plbHash: PLB, owner: { type: 'key', hash: stakeCred }, ownerIsOwn: true, outputCount: 1, lovelace: '1500000', assets: [{ unit: NEW_NOTE_CHANGE, quantity: '1' }] },
    ]);
    // Burn-and-remint to a foreign owner IS this wallet's value leaving (the notes CIP §7.2 rule 9):
    // the recipient's note is flagged and must be acknowledged; the change note is not.
    expect(s.outgoing).toEqual([{ unit: NEW_NOTE_RECIPIENT, quantity: '1', destination: 'foreign-owner', address: plbAddress(FOREIGN_STAKE) }]);
    expect(cip113NeedsAcknowledgement(s)).toBe(true);
    expect(s.mint).toEqual([
      { unit: OLD_NOTE, quantity: '-1' },
      { unit: NEW_NOTE_RECIPIENT, quantity: '1' },
      { unit: NEW_NOTE_CHANGE, quantity: '1' },
    ]);
  });

  it('summaryFlagsNotesToForeignStakeCred: an own note moved without burning is outgoing', async () => {
    const steal = transferBody({
      outputs: [out(plbAddress(FOREIGN_STAKE), 1_500_000n, [[OLD_NOTE, 1n]]), out(ownAddress, 6_500_000n)],
      mint: undefined,
    });
    const decision = await decideCip113SignEntry(cborOf(finalize(steal)), ctx(), { ...noIndex, fetchTransactionsCbor: chain(producingNote, producingWallet) });
    expect(decision.kind).toBe('relaxed');
    if (decision.kind !== 'relaxed') return;
    expect(decision.summary.outgoing).toEqual([{ unit: OLD_NOTE, quantity: '1', destination: 'foreign-owner', address: plbAddress(FOREIGN_STAKE) }]);

    for (const [address, destination] of [
      [ownAddress, 'non-plb'],
      [plbAddress(stakeCred, 'dd'.repeat(28)), 'non-plb'],
    ] as const) {
      const moved = transferBody({ outputs: [out(address, 8_500_000n, [[OLD_NOTE, 1n]])], mint: undefined });
      const d = await decideCip113SignEntry(cborOf(finalize(moved)), ctx(), { ...noIndex, fetchTransactionsCbor: chain(producingNote, producingWallet) });
      expect(d.kind === 'relaxed' && d.summary.outgoing.map((o) => o.destination)).toEqual([destination]);
    }

    const otherPlb = 'ee'.repeat(28);
    const toOtherPlb = transferBody({ outputs: [out(plbAddress(stakeCred, otherPlb), 8_500_000n, [[OLD_NOTE, 1n]])], mint: undefined });
    const d = await decideCip113SignEntry(cborOf(finalize(toOtherPlb)), ctx({ plbHashes: new Set([PLB, otherPlb]) }), { ...noIndex, fetchTransactionsCbor: chain(producingNote, producingWallet) });
    expect(d.kind === 'relaxed' && d.summary.outgoing.map((o) => o.destination)).toEqual(['other-plb']);
  });

  it('a self-transfer (both re-minted notes stay with this wallet) needs no acknowledgement', async () => {
    const self = transferBody({
      outputs: [
        out(plbAddress(stakeCred), 1_500_000n, [[NEW_NOTE_RECIPIENT, 1n]]),
        out(plbAddress(stakeCred), 1_500_000n, [[NEW_NOTE_CHANGE, 1n]]),
        out(ownAddress, 6_500_000n),
      ],
    });
    const d = await decideCip113SignEntry(cborOf(finalize(self)), ctx(), { ...noIndex, fetchTransactionsCbor: chain(producingNote, producingWallet) });
    expect(d.kind).toBe('relaxed');
    expect(d.kind === 'relaxed' && d.summary.outgoing).toEqual([]);
    expect(d.kind === 'relaxed' && cip113NeedsAcknowledgement(d.summary)).toBe(false);
  });

  it('counts the ADA at own programmable inputs in the wallet net change', async () => {
    // The 1.5 ADA note goes to a foreign owner with nothing coming back: 10.5 in, 6.5 out.
    const steal = transferBody({
      outputs: [out(plbAddress(FOREIGN_STAKE), 1_500_000n, [[OLD_NOTE, 1n]]), out(ownAddress, 6_500_000n)],
      mint: undefined,
    });
    const d = await decideCip113SignEntry(cborOf(finalize(steal)), ctx(), { ...noIndex, fetchTransactionsCbor: chain(producingNote, producingWallet) });
    expect(d.kind === 'relaxed' && d.summary.wallet).toEqual({ lovelace: '-4000000', assets: [{ unit: OLD_NOTE, quantity: '-1' }] });
  });

  it('refuses a note owned by one of this wallet\'s PAYMENT keys (payment-key-owner): only the stake key makes a note own', async () => {
    const paymentHash = getPaymentKeyExternal(xpub, 0).hash().hex();
    const producingPaymentOwned = finalize({
      inputs: [{ txId: Cardano.TransactionId('33'.repeat(32)), index: 0 }],
      outputs: [out(plbAddress(paymentHash), 1_500_000n, [[OLD_NOTE, 1n]])],
    });
    const moved = transferBody({
      inputs: [{ txId: producingPaymentOwned.id, index: 0 }, walletIn],
      outputs: [out(plbAddress(FOREIGN_STAKE), 1_500_000n, [[OLD_NOTE, 1n]]), out(ownAddress, 6_500_000n)],
      mint: undefined,
    });
    const d = await decideCip113SignEntry(cborOf(finalize(moved)), ctx(), { ...noIndex, fetchTransactionsCbor: chain(producingPaymentOwned, producingWallet) });
    expect(d).toEqual({ kind: 'refuse', reason: 'payment-key-owner' });
  });

  /**
   * The CIP-30 entry's outcome for a transfer that spends a note held at `plb` under this wallet's external payment key
   * 0: `allowRelaxed` false is the base `api.signTx`, true is `api.cip9002.signTx` (background.ts cip113EntryOutcome).
   */
  async function paymentKeyOwnedOutcome(network: string, plb: string, allowRelaxed: boolean) {
    const paymentHash = getPaymentKeyExternal(xpub, 0).hash().hex();
    const producingPaymentOwned = finalize({
      inputs: [{ txId: Cardano.TransactionId('34'.repeat(32)), index: 0 }],
      outputs: [out(plbAddress(paymentHash, plb), 1_500_000n, [[OLD_NOTE, 1n]])],
    });
    const moved = transferBody({
      inputs: [{ txId: producingPaymentOwned.id, index: 0 }, walletIn],
      outputs: [out(plbAddress(FOREIGN_STAKE, plb), 1_500_000n, [[OLD_NOTE, 1n]]), out(ownAddress, 6_500_000n)],
      mint: undefined,
    });
    const decision = await decideCip113SignEntry(cborOf(finalize(moved)), ctx({ network, plbHashes: new Set([plb]) }), {
      ...noIndex,
      fetchTransactionsCbor: chain(producingPaymentOwned, producingWallet),
    });
    return cip113EntryOutcome(decision, allowRelaxed);
  }

  it('base signTx refuses a PLB input under one of this wallet\'s payment keys on Preview (payment-key-owner)', async () => {
    expect(await paymentKeyOwnedOutcome(Network.PREVIEW, PLB, false)).toEqual({ kind: 'refuse', reason: 'payment-key-owner' });
  });

  it('base signTx refuses a PLB input under one of this wallet\'s payment keys on Preprod (payment-key-owner)', async () => {
    expect(await paymentKeyOwnedOutcome(Network.PREPROD, CIP113_BASE_PREPROD[0], false)).toEqual({ kind: 'refuse', reason: 'payment-key-owner' });
  });

  it('cip9002.signTx refuses a PLB input under one of this wallet\'s payment keys on Preprod (payment-key-owner)', async () => {
    expect(await paymentKeyOwnedOutcome(Network.PREPROD, CIP113_BASE_PREPROD[0], true)).toEqual({ kind: 'refuse', reason: 'payment-key-owner' });
  });

  it('refuses a mixed transfer: one note under the stake key and one under a payment key (payment-key-owner)', async () => {
    const paymentHash = getPaymentKeyExternal(xpub, 0).hash().hex();
    const producingPaymentOwned = finalize({
      inputs: [{ txId: Cardano.TransactionId('35'.repeat(32)), index: 0 }],
      outputs: [out(plbAddress(paymentHash), 1_500_000n, [[NEW_NOTE_CHANGE, 1n]])],
    });
    const mixed = transferBody({
      inputs: [noteIn, { txId: producingPaymentOwned.id, index: 0 }, walletIn],
      outputs: [
        out(plbAddress(FOREIGN_STAKE), 1_500_000n, [[OLD_NOTE, 1n]]),
        out(plbAddress(FOREIGN_STAKE), 1_500_000n, [[NEW_NOTE_CHANGE, 1n]]),
        out(ownAddress, 6_500_000n),
      ],
      mint: undefined,
    });
    const decision = await decideCip113SignEntry(cborOf(finalize(mixed)), ctx(), {
      ...noIndex,
      fetchTransactionsCbor: chain(producingNote, producingPaymentOwned, producingWallet),
    });
    expect(cip113EntryOutcome(decision, true)).toEqual({ kind: 'refuse', reason: 'payment-key-owner' });
  });

  it('routes an UNINDEXED programmable input to the CIP-113 path (refused when the rule fails)', async () => {
    const tx = finalize(transferBody({ requiredExtraSignatures: [] }));
    const decision = await decideCip113SignEntry(cborOf(tx), ctx(), { ...noIndex, fetchTransactionsCbor: chain(producingNote, producingWallet) });
    expect(decision).toEqual({ kind: 'refuse', reason: 'required-signer' });
  });

  it('entryRefusesHardwareWallet before any approval UI', async () => {
    for (const walletType of ['Ledger', 'Trezor', 'Keystone']) {
      const decision = await decideCip113SignEntry(cborOf(finalize(transferBody())), ctx({ walletType }), { ...noIndex, fetchTransactionsCbor: chain(producingNote, producingWallet) });
      expect(decision, walletType).toEqual({ kind: 'refuse', reason: 'wallet-type' });
    }
  });

  it('unresolvableInputRefuses: missing, wrong or tampered producing transactions', async () => {
    const cbor = cborOf(finalize(transferBody()));
    // The chain does not know the note's producing tx.
    expect(await decideCip113SignEntry(cbor, ctx(), { ...noIndex, fetchTransactionsCbor: chain(producingWallet) }))
      .toEqual({ kind: 'refuse', reason: 'unresolved-input' });
    // The server answers with a different transaction under the requested hash.
    const liar = vi.fn(async (hashes: string[]) => hashes.map((h) => ({ tx_hash: h, cbor: cborOf(producingWallet) })));
    expect(await decideCip113SignEntry(cbor, ctx(), { ...noIndex, fetchTransactionsCbor: liar }))
      .toEqual({ kind: 'refuse', reason: 'unresolved-input' });
    // The server is down.
    const down = vi.fn(async () => { throw new Error('502'); });
    expect(await decideCip113SignEntry(cbor, ctx(), { ...noIndex, fetchTransactionsCbor: down }))
      .toEqual({ kind: 'refuse', reason: 'unresolved-input' });
    // An index past the producing tx's outputs.
    const past = finalize(transferBody({ inputs: [{ txId: producingWallet.id, index: 3 }] }));
    expect(await decideCip113SignEntry(cborOf(past), ctx(), { ...noIndex, fetchTransactionsCbor: chain(producingWallet) }))
      .toEqual({ kind: 'refuse', reason: 'unresolved-input' });
  });

  it('mainnetUnresolvedFallsBackToIndex: on mainnet an unverifiable input takes the snapshot-index preflight instead of a refusal', async () => {
    const mainnet = ctx({ network: Network.MAINNET, plbHashes: new Set(CIP113_BASE_MAINNET) });
    const cbor = cborOf(finalize(transferBody()));
    const down = vi.fn(async () => { throw new Error('502'); });
    // Nothing indexed: the ordinary approval flow, as upstream (availability is not traded away).
    expect(await decideCip113SignEntry(cbor, mainnet, { ...noIndex, fetchTransactionsCbor: down })).toEqual({ kind: 'generic' });
    expect(await decideCip113SignEntry(cbor, mainnet, { ...noIndex, fetchTransactionsCbor: chain(producingWallet) })).toEqual({ kind: 'generic' });
    // An indexed programmable input is still refused, exactly as the index-only preflight does.
    expect(await decideCip113SignEntry(cbor, mainnet, { indexedHits: () => ['x#0'], fetchTransactionsCbor: down }))
      .toEqual({ kind: 'refuse', reason: 'programmable-input' });
    // Test networks keep refusing an unverifiable input.
    expect(await decideCip113SignEntry(cbor, ctx(), { ...noIndex, fetchTransactionsCbor: down }))
      .toEqual({ kind: 'refuse', reason: 'unresolved-input' });
  });

  it('mainnetResolvedPlbSpendRefused: when the lookup works, a mainnet spend of a programmable input is refused even if unindexed', async () => {
    const mainnet = ctx({ network: Network.MAINNET, plbHashes: new Set([PLB]) });
    expect(await decideCip113SignEntry(cborOf(finalize(transferBody())), mainnet, { ...noIndex, fetchTransactionsCbor: chain(producingNote, producingWallet) }))
      .toEqual({ kind: 'refuse', reason: 'network' });
  });

  it('leaves an ordinary transaction (no programmable input) to the generic flow', async () => {
    const plain = finalize({ inputs: [walletIn], outputs: [out(ownAddress, 8_800_000n)], requiredExtraSignatures: [stakeCred as Ed25519KeyHashHex] });
    expect(await decideCip113SignEntry(cborOf(plain), ctx(), { ...noIndex, fetchTransactionsCbor: chain(producingWallet) }))
      .toEqual({ kind: 'generic' });
    // ...unless the snapshot index names one of its inputs.
    expect(await decideCip113SignEntry(cborOf(plain), ctx({ walletType: 'Ledger' }), { indexedHits: () => ['x#0'], fetchTransactionsCbor: chain(producingWallet) }))
      .toEqual({ kind: 'refuse', reason: 'wallet-type' });
    // An unparseable request goes the generic way, as before (the signer fails on it).
    expect(await decideCip113SignEntry('zz', ctx(), { ...noIndex, fetchTransactionsCbor: chain() })).toEqual({ kind: 'generic' });
  });
});

// ── Approval binding ──────────────────────────────────────────────────────

describe('Cip113SignAuthorizations', () => {
  const TX = 'ab'.repeat(32);
  const ORIGIN = 'https://cnote.example';

  it('authorizationIsSingleUse', () => {
    const a = new Cip113SignAuthorizations();
    const id = a.grant(TX, 7, ORIGIN);
    expect(a.has(TX, 7, ORIGIN, id)).toBe(true);
    expect(a.consume(TX, 7, ORIGIN, id)).toBe(true);
    expect(a.consume(TX, 7, ORIGIN, id)).toBe(false);
    expect(a.has(TX, 7, ORIGIN, id)).toBe(false);
  });

  it('refusesAuthorizationForOtherTxId, another wallet, another origin or another approval id', () => {
    const a = new Cip113SignAuthorizations();
    const id = a.grant(TX, 7, ORIGIN);
    expect(a.consume('cd'.repeat(32), 7, ORIGIN, id)).toBe(false);
    expect(a.consume(TX, 8, ORIGIN, id)).toBe(false);
    expect(a.consume(TX, 7, 'https://evil.example', id)).toBe(false);
    expect(a.consume(TX, 7, 'http://cnote.example', id)).toBe(false);
    expect(a.consume(TX, 7, ORIGIN, 'guessed')).toBe(false);
    expect(a.consume(TX, 7, ORIGIN, id)).toBe(true);
  });

  it('expires, and can be revoked', () => {
    let now = 1_000;
    const a = new Cip113SignAuthorizations(60_000, () => now);
    const first = a.grant(TX, 7, ORIGIN);
    now += 60_001;
    expect(a.has(TX, 7, ORIGIN, first)).toBe(false);
    expect(a.consume(TX, 7, ORIGIN, first)).toBe(false);
    const second = a.grant(TX, 7, ORIGIN);
    a.revoke(TX, 7, ORIGIN, second);
    expect(a.consume(TX, 7, ORIGIN, second)).toBe(false);
  });

  it('two identical requests get separate approvals: revoking the first leaves the second', () => {
    const a = new Cip113SignAuthorizations();
    const first = a.grant(TX, 7, ORIGIN);
    const second = a.grant(TX, 7, ORIGIN);
    expect(first).not.toBe(second);
    a.revoke(TX, 7, ORIGIN, first);
    expect(a.consume(TX, 7, ORIGIN, second)).toBe(true);
  });

  it('SIGN_TX offers an approval only for CBOR, never for CIP-45, and only with the matching origin and id', () => {
    const a = new Cip113SignAuthorizations();
    const id = a.grant(TX, 7, ORIGIN);
    const data = { txCbor: '84a0', requestOrigin: ORIGIN, cip113ApprovalId: id };
    expect(cip113ApprovalConsumer(a, { ...data, cip45Authorization: { token: 'x' } }, TX, 7)).toBeUndefined();
    expect(cip113ApprovalConsumer(a, { ...data, txCbor: undefined }, TX, 7)).toBeUndefined();
    expect(cip113ApprovalConsumer(a, { ...data, requestOrigin: 'https://evil.example' }, TX, 7)).toBeUndefined();
    expect(cip113ApprovalConsumer(a, { ...data, cip113ApprovalId: undefined }, TX, 7)).toBeUndefined();
    expect(cip113ApprovalConsumer(a, data, 'cd'.repeat(32), 7)).toBeUndefined();
    expect(cip113ApprovalConsumer(a, data, TX, 8)).toBeUndefined();
    // Offering does not spend it; calling the callback does, once.
    const consume = cip113ApprovalConsumer(a, data, TX, 7)!;
    expect(a.has(TX, 7, ORIGIN, id)).toBe(true);
    expect(consume()).toBe(true);
    expect(consume()).toBe(false);
  });
});

// ── WalletBg.signTx ───────────────────────────────────────────────────────

describe('WalletBg.signTx with an indexed programmable input', () => {
  let seq = 0;
  async function bootWallet(network = Network.PREVIEW, encryptionMethod: string = 'password'): Promise<WalletBg> {
    seq += 1;
    const root = resolvePrivateKey(MNEMONIC);
    const bg = new WalletBg({
      id: 991_000 + seq,
      name: `relax-${seq}`,
      chain: Blockchain.CARDANO,
      network,
      type: 'Normal',
      publicKey: xpub,
      encryptionMethod,
      encryptedPrivateKey: encryptWithPassword(PW, root.hex()),
      // eslint-disable-next-line @typescript-eslint/no-explicit-any -- test fixture stands in for the persisted Wallet record
    } as any);
    bg.syncService.syncAssets = vi.fn().mockResolvedValue(undefined);
    keys = {
      payment: [{ address: ownAddress, cred: getPaymentKeyExternal(xpub, 0).hash().hex(), path: "m/1852'/1815'/0'/0/0" }],
      change: [],
      stake: [{ address: bg.stakeAddress, cred: stakeCred, path: "m/1852'/1815'/0'/2/0" }],
      drep105: [], drep129: [], ccCold: [], ccHot: [], script: [],
    } as unknown as Keys;
    return bg;
  }

  async function indexNote(bg: WalletBg, plb = PLB, networkId = Cardano.NetworkId.Testnet) {
    const address = plbAddress(stakeCred, plb, networkId);
    await bg.applyUtxos([[{ ...noteIn, address: address as Cardano.PaymentAddress }, out(address, 1_500_000n, [[OLD_NOTE, 1n]])]] as Cardano.Utxo[], false);
  }

  /** What SIGN_TX hands over when an approval exists: spending it succeeds once. */
  const approved = () => {
    let spent = false;
    return { consumeCip113Approval: () => (spent ? false : (spent = true)) };
  };

  const walletUtxos = () => [[{ ...walletIn, address: ownAddress as Cardano.PaymentAddress }, out(ownAddress, 9_000_000n)]] as Cardano.Utxo[];

  async function signatures(bg: WalletBg, tx: Cardano.Tx, options?: { consumeCip113Approval?: () => boolean }, privateKeyBytes?: Uint8Array) {
    const { witnesses } = await bg.signTx(tx, PW, walletUtxos(), keys, privateKeyBytes, undefined, options);
    const core = Serialization.TransactionWitnessSet.fromCbor(witnesses as never).toCore();
    return new Map([...(core.signatures ?? new Map())].map(([k, v]) => [String(k), String(v)]));
  }

  beforeEach(() => {
    WalletStore.clearForWalletSwitch();
  });

  it('refusesIndexedInputWithoutAuthorization, before the root key is decrypted', async () => {
    const bg = await bootWallet();
    await indexNote(bg);
    const tx = finalize(transferBody());
    expect(bg.findProgrammableInputs(tx)).toEqual([`${noteIn.txId}#0`]);
    // eslint-disable-next-line @typescript-eslint/no-explicit-any -- spying on a private method
    const decrypt = vi.spyOn(bg as any, 'decryptRootPrivateKey');
    await expect(bg.signTx(tx, PW, walletUtxos(), keys)).rejects.toThrow(CIP113_SIGN_REFUSAL_MESSAGE);
    await expect(bg.signTx(tx, PW, walletUtxos(), keys, undefined, undefined, {})).rejects.toThrow(CIP113_SIGN_REFUSAL_MESSAGE);
    expect(decrypt).not.toHaveBeenCalled();
  });

  it('signsWithAuthorization: exactly the payment key of the wallet input and the stake key', async () => {
    const bg = await bootWallet();
    await indexNote(bg);
    const tx = finalize(transferBody());
    const sigs = await signatures(bg, tx, approved());
    expect([...sigs.keys()].sort()).toEqual([paymentPubHex, stakePubHex].sort());
    for (const [pub, sig] of sigs) {
      expect(await ed25519.verifyAsync(Buffer.from(sig, 'hex'), Buffer.from(String(tx.id), 'hex'), Buffer.from(pub, 'hex'))).toBe(true);
    }
  });

  it('re-checks the rule itself: an authorized flag does not cover a certificate or a missing signer', async () => {
    const bg = await bootWallet();
    await indexNote(bg);
    const withCert = finalize(transferBody());
    withCert.body.certificates = [{
      __typename: Cardano.CertificateType.StakeDelegation,
      stakeCredential: { type: Cardano.CredentialType.KeyHash, hash: Hash28ByteBase16(stakeCred) },
      poolId: 'pool1pu5jlj4q9w9jlxeu370a3c9myx47md5j5m2str0naunn2q3lkdy' as Cardano.PoolId,
    } as Cardano.Certificate];
    await expect(signatures(bg, withCert, approved())).rejects.toThrow(CIP113_SIGN_REFUSAL_MESSAGE);
    await expect(signatures(bg, finalize(transferBody({ requiredExtraSignatures: [] })), approved()))
      .rejects.toThrow(CIP113_SIGN_REFUSAL_MESSAGE);
  });

  it('refuses key bytes on the relaxed path, and PRF wallets', async () => {
    const bg = await bootWallet();
    await indexNote(bg);
    const bytes = new Uint8Array(resolvePrivateKey(MNEMONIC).bytes());
    await expect(signatures(bg, finalize(transferBody()), approved(), bytes)).rejects.toThrow(CIP113_SIGN_REFUSAL_MESSAGE);

    const prf = await bootWallet(Network.PREVIEW, 'prf');
    await indexNote(prf);
    await expect(signatures(prf, finalize(transferBody()), approved(), bytes)).rejects.toThrow(CIP113_SIGN_REFUSAL_MESSAGE);
  });

  it('relaxationOffWhenNotAllowlistedOrMainnet', async () => {
    // Mainnet carries a deployment and is allowlisted, so it is indexed, and the hard-coded
    // not-mainnet check refuses it.
    const mainnet = await bootWallet(Network.MAINNET);
    await indexNote(mainnet, CIP113_BASE_MAINNET[0], Cardano.NetworkId.Mainnet);
    const tx = finalize(transferBody());
    expect(mainnet.findProgrammableInputs(tx)).toHaveLength(1);
    await expect(signatures(mainnet, tx, approved())).rejects.toThrow(CIP113_SIGN_REFUSAL_MESSAGE);

    // A network outside CIP113_ALLOWED_NETWORKS: no context at all (build-time gating).
    const off = await bootWallet(Network.TESTNET);
    expect(off.cip113SignContext()).toBeNull();
  });

  it('walletBgRefusesMainnetAtSign: an approval on offer does not get a mainnet spend signed, and the key is never decrypted', async () => {
    const mainnet = await bootWallet(Network.MAINNET);
    await indexNote(mainnet, CIP113_BASE_MAINNET[0], Cardano.NetworkId.Mainnet);
    // eslint-disable-next-line @typescript-eslint/no-explicit-any -- spying on a private method
    const decrypt = vi.spyOn(mainnet as any, 'decryptRootPrivateKey');
    await expect(signatures(mainnet, finalize(transferBody()), approved())).rejects.toThrow(CIP113_SIGN_REFUSAL_MESSAGE);
    expect(decrypt).not.toHaveBeenCalled();
  });

  it('a mistyped password keeps the approval: wrong then right signs once, a third attempt is refused', async () => {
    const bg = await bootWallet();
    await indexNote(bg);
    const tx = finalize(transferBody());
    const authorizations = new Cip113SignAuthorizations();
    const origin = 'https://cnote.example';
    const approvalId = authorizations.grant(String(tx.id), bg.id, origin);
    // Each attempt is a fresh SIGN_TX, which offers the approval only while it is live.
    const attempt = (password: string) => bg.signTx(tx, password, walletUtxos(), keys, undefined, undefined, {
      consumeCip113Approval: cip113ApprovalConsumer(authorizations, { txCbor: cborOf(tx), requestOrigin: origin, cip113ApprovalId: approvalId }, String(tx.id), bg.id),
    });

    await expect(attempt('wrong password')).rejects.toThrow();
    expect(authorizations.has(String(tx.id), bg.id, origin, approvalId)).toBe(true);
    await expect(attempt(PW)).resolves.toHaveProperty('witnesses');
    expect(authorizations.has(String(tx.id), bg.id, origin, approvalId)).toBe(false);
    await expect(attempt(PW)).rejects.toThrow(CIP113_SIGN_REFUSAL_MESSAGE);
  });

  it('re-checks the rule whenever an approval is offered, even with no indexed input', async () => {
    const bg = await bootWallet();
    const withCert = finalize(transferBody());
    withCert.body.certificates = [{
      __typename: Cardano.CertificateType.StakeRegistration,
      stakeCredential: { type: Cardano.CredentialType.KeyHash, hash: Hash28ByteBase16(stakeCred) },
    } as Cardano.Certificate];
    expect(bg.findProgrammableInputs(withCert)).toEqual([]);
    // eslint-disable-next-line @typescript-eslint/no-explicit-any -- spying on a private method
    const decrypt = vi.spyOn(bg as any, 'decryptRootPrivateKey');
    await expect(signatures(bg, withCert, approved())).rejects.toThrow(CIP113_SIGN_REFUSAL_MESSAGE);
    const ledger = await bootWallet();
    ledger.type = 'Ledger';
    await expect(signatures(ledger, finalize(transferBody()), approved())).rejects.toThrow(CIP113_SIGN_REFUSAL_MESSAGE);
    expect(decrypt).not.toHaveBeenCalled();
    // Without an approval on offer, the same un-indexed tx is the generic path's business.
    await expect(signatures(bg, finalize(transferBody()))).resolves.toBeInstanceOf(Map);
  });

  it('a spent or expired approval refuses after decryption, before any signature', async () => {
    const bg = await bootWallet();
    await indexNote(bg);
    await expect(signatures(bg, finalize(transferBody()), { consumeCip113Approval: () => false })).rejects.toThrow(CIP113_SIGN_REFUSAL_MESSAGE);
  });

  it('builds its context from its own keys', async () => {
    const bg = await bootWallet();
    const c = bg.cip113SignContext()!;
    expect(c.ownStakeKeyHash).toBe(stakeCred);
    expect(c.plbHashes.has(PLB)).toBe(true);
    expect(c.ownPaymentKeyHashes.has(getPaymentKeyExternal(xpub, 0).hash().hex())).toBe(true);
    expect(c.walletType).toBe('Normal');
  });

  it('cip113SignContext covers every payment key the hold-path signer derives: indices 0..credentialRange+19 on both chains', async () => {
    const bg = await bootWallet();
    const own = bg.cip113SignContext()!.ownPaymentKeyHashes;
    const range = 20; // WalletBg's default credentialRange
    for (const i of [20, range + 19]) {
      expect(own.has(getPaymentKeyExternal(xpub, i).hash().hex()), `external #${i}`).toBe(true);
      expect(own.has(getPaymentKeyInternal(xpub, i).hash().hex()), `internal #${i}`).toBe(true);
    }
    expect(own.has(getPaymentKeyExternal(xpub, range + 20).hash().hex())).toBe(false);
    expect(own.has(getPaymentKeyInternal(xpub, range + 20).hash().hex())).toBe(false);
    // The signer's own key set, scanning past the last address the synced range can hold (index credentialRange-1).
    const last = getAddress(xpub, Blockchain.CARDANO, Network.PREVIEW, range - 1).toBech32();
    const signerKeys = bg.holdPathKeys([last]);
    const derived = [...signerKeys.payment, ...signerKeys.change].map((k) => String(k.cred));
    expect(derived.length).toBe(2 * (range + 20));
    expect(derived.filter((cred) => !own.has(cred))).toEqual([]);
  });

  it('cip9002.signTx refuses a PLB input under external payment key #20 named in required_signers (payment-key-owner)', async () => {
    const bg = await bootWallet();
    const key20 = getPaymentKeyExternal(xpub, 20).hash().hex();
    const producing20 = finalize({
      inputs: [{ txId: Cardano.TransactionId('36'.repeat(32)), index: 0 }],
      outputs: [out(plbAddress(key20), 1_500_000n, [[OLD_NOTE, 1n]])],
    });
    const moved = transferBody({
      inputs: [{ txId: producing20.id, index: 0 }, walletIn],
      outputs: [out(plbAddress(FOREIGN_STAKE), 1_500_000n, [[OLD_NOTE, 1n]]), out(ownAddress, 6_500_000n)],
      mint: undefined,
      requiredExtraSignatures: [stakeCred as Ed25519KeyHashHex, key20 as Ed25519KeyHashHex],
    });
    const decision = await decideCip113SignEntry(cborOf(finalize(moved)), bg.cip113SignContext()!, {
      indexedHits: () => [],
      fetchTransactionsCbor: chain(producing20, producingWallet),
    });
    expect(cip113EntryOutcome(decision, true)).toEqual({ kind: 'refuse', reason: 'payment-key-owner' });
  });
});

// ── Resolver behaviour the issue/register/deploy txs depend on ────────────

describe('analyzeTransactionForSignatures (unchanged)', () => {
  const STAKE_PATH = [ChainDerivations.CHIMERIC_ACCOUNT, 0].join(',');
  const stakeKeys = () => ({
    payment: [], change: [],
    stake: [{ address: 'stake_test1x', cred: stakeCred, path: "m/1852'/1815'/0'/2/0" }],
  }) as unknown as Keys;
  const paths = (tx: Cardano.Tx) =>
    analyzeTransactionForSignatures(tx, [], stakeKeys()).map((s) => s.derivationPath.join(','));

  it('scriptCredStakeRegistrationAddsNoStakeWitness (deploy step b)', () => {
    const tx = finalize({ inputs: [walletIn], outputs: [out(ownAddress, 1_000_000n)] });
    tx.body.certificates = [{
      __typename: Cardano.CertificateType.StakeRegistration,
      stakeCredential: { type: Cardano.CredentialType.ScriptHash, hash: Hash28ByteBase16(PLG) },
    } as Cardano.Certificate];
    expect(paths(tx)).not.toContain(STAKE_PATH);
  });

  it('ownStakeInRequiredSignersAddsStakeWitness (issue/register), no relaxation involved', () => {
    const tx = finalize({ inputs: [walletIn], outputs: [out(ownAddress, 1_000_000n)], requiredExtraSignatures: [stakeCred as Ed25519KeyHashHex] });
    expect(paths(tx)).toContain(STAKE_PATH);
  });
});

// ── Refusal paths that must not change (source tripwires, like dappHandlerWhitelist) ──

describe('background.ts CIP-113 refusal paths', () => {
  const source = readFileSync(join(__dirname, 'background.ts'), 'utf8');
  const between = (start: string, end: string) => {
    const i = source.indexOf(start);
    expect(i, start).toBeGreaterThan(-1);
    const j = source.indexOf(end, i + start.length);
    return source.slice(i, j < 0 ? undefined : j);
  };

  it('crossDeviceAndTrezorStillRefuse (and the WebUSB preflight)', () => {
    expect(between('MessageTypes.CIP113_SIGN_PREFLIGHT', '});')).toContain('hardwareSignRefusal(request.data?.txCbor)');
    expect(between('MessageTypes.REQUEST_CROSS_DEVICE_SIGNATURE', 'const to =')).toContain('dappSignRefusal(unsignedCbor)');
    expect(between("request.data.method === 'signTx'", 'deserializeCardanoJsSdkTx(txCbor)'))
      .toMatch(/hardwareSignRefusal\(txCbor\)[\s\S]*throw new Error\(trezorRefusal\.message\)/);
    // Both helpers end in the CIP-113 refusal for a programmable input (upstream's names for the old inline checks).
    expect(between('function dappSignRefusal(', '\n}')).toMatch(/refusalForProgrammableInputs\(txCbor\)[\s\S]*CIP113_SIGN_REFUSAL_MESSAGE/);
    expect(between('function hardwareSignRefusal(', '\n}')).toMatch(/refusalForProgrammableInputs\(txCbor\)[\s\S]*message: CIP113_SIGN_REFUSAL_MESSAGE/);
  });

  it('cip45AndWalletConnectStillRefuse: WalletConnect at entry, CIP-45 never consumes an approval', () => {
    expect(between("case 'cardano_signTx':", 'routeWcSigningRequest(')).toMatch(/dappSignRefusal\(wcTx\)[\s\S]*respondError\(topic, id, 4100, wcSignRefusal\)/);
    const signTxHandler = between('app.addToOptions(MessageTypes.SIGN_TX,', 'app.addToOptions(');
    // The CIP-45 / CBOR / origin / id conditions live in cip113ApprovalConsumer (tested above).
    expect(signTxHandler).toContain('cip113ApprovalConsumer(cip113SignAuthorizations, request.data, String(transaction.id), walletBg.id)');
    expect(signTxHandler).toMatch(/\{ consumeCip113Approval \},/);
    expect(signTxHandler).not.toContain('cip113SignAuthorizations.consume(');
  });

  it('popupFallbackRefuses a relaxed request; the disabled path is the old preflight verbatim', () => {
    const entry = between('async function handleCip30SignTx(', '\napp.add(');
    expect(between('const openPopupForSignTx = async () => {', 'const requestCopy'))
      .toMatch(/if \(cip113Relaxed\)[\s\S]*CIP113_SIGN_REFUSAL_MESSAGE/);
    expect(entry).toMatch(/if \(!cip113Context \|\| !cip113Wallet\) \{\s*const programmableRefusal = refusalForProgrammableInputs\(request\.data\?\.tx\);/);
    // The side panel is opened while the user gesture is live, before the network await.
    expect(entry).toMatch(/earlyPanelOpen = openSidebar\(gestureTabId, 'sidepanel\/index\.html'\);\s*\}\s*const decision = await decideCip113SignEntry/);
    expect(entry).toContain("await (earlyPanelOpen ?? openSidebar(tabId, 'sidepanel/index.html'))");
    // The pool cold-key signer never passes a CIP-113 approval.
    expect(source).toMatch(/walletWitnesses = await walletBg\.signTx\(transaction, password, utxos, addresses, prfSecret\);/);
  });
});

// ── Chained transactions: inputs from transactions this wallet signed itself ──
//
// ownSignedOutputs.ts holds the bodies of transactions Gero witnessed. The entry decision
// resolves each input from that cache first, then from chain. Routing is unchanged: a
// cached output at a PLB address is a programmable input like any other.

describe('decideCip113SignEntry with own signed outputs (chained transactions)', () => {
  const noIndex = { indexedHits: () => [] as string[] };
  /** tx1: the dApp's predecessor, signed but not on chain. Its #1 is the change, #2 a note. */
  let tx1: Cardano.Tx;
  const cache = (...txs: Cardano.Tx[]) => vi.fn(async (inputs: readonly Cardano.TxIn[]) => {
    const hits = new Map<string, Cardano.TxOut>();
    for (const input of inputs) {
      const output = txs.find((t) => t.id === input.txId)?.body.outputs[input.index];
      if (output) hits.set(`${input.txId}#${input.index}`, output);
    }
    return hits;
  });

  beforeAll(() => {
    tx1 = finalize({
      inputs: [walletIn],
      outputs: [out(plbAddress(FOREIGN_STAKE), 1_000_000n), out(ownAddress, 7_000_000n), out(plbAddress(stakeCred), 1_500_000n, [[OLD_NOTE, 1n]])],
      collateralReturn: out(ownAddress, 4_000_000n),
    });
  });

  it('resolves per input, cache first, then chain for the rest only', async () => {
    const tx2 = finalize({ inputs: [{ txId: tx1.id, index: 1 }, walletIn], outputs: [out(ownAddress, 15_000_000n)] });
    const fetch = chain(producingWallet);
    const decision = await decideCip113SignEntry(cborOf(tx2), ctx(), { ...noIndex, fetchTransactionsCbor: fetch, ownSignedOutputs: cache(tx1) });
    expect(decision).toEqual({ kind: 'generic' });
    expect(fetch.mock.calls.flat(2)).toEqual([String(producingWallet.id)]);
  });

  it('a failing chain fetch does not block cache hits; an input left unresolved still refuses', async () => {
    const down = vi.fn(async () => { throw new Error('502'); });
    const allCached = finalize({ inputs: [{ txId: tx1.id, index: 1 }], outputs: [out(ownAddress, 6_800_000n)] });
    expect(await decideCip113SignEntry(cborOf(allCached), ctx(), { ...noIndex, fetchTransactionsCbor: down, ownSignedOutputs: cache(tx1) }))
      .toEqual({ kind: 'generic' });

    const mixed = finalize({ inputs: [{ txId: tx1.id, index: 1 }, walletIn], outputs: [out(ownAddress, 15_000_000n)] });
    expect(await decideCip113SignEntry(cborOf(mixed), ctx(), { ...noIndex, fetchTransactionsCbor: down, ownSignedOutputs: cache(tx1) }))
      .toEqual({ kind: 'refuse', reason: 'unresolved-input' });
    // A cache that fails falls back to chain alone.
    const brokenCache = vi.fn(async () => { throw new Error('storage'); });
    expect(await decideCip113SignEntry(cborOf(mixed), ctx(), { ...noIndex, fetchTransactionsCbor: chain(producingWallet), ownSignedOutputs: brokenCache }))
      .toEqual({ kind: 'refuse', reason: 'unresolved-input' });
  });

  it('through the real cache: tx2 resolves from the recorded tx1, its collateral return never does', async () => {
    const data = new Map<string, unknown>();
    const store = {
      get: async (keys: string | string[] | null) => (keys === null
        ? Object.fromEntries(data)
        : Object.fromEntries([keys].flat().filter((k) => data.has(k)).map((k) => [k, data.get(k)]))),
      set: async (items: Record<string, unknown>) => { for (const [k, v] of Object.entries(items)) data.set(k, v); },
      remove: async (keys: string | string[]) => { for (const k of [keys].flat()) data.delete(k); },
    };
    const scope = ownSignedOutputsScope(ctx())!;
    expect(await recordOwnSignedTx(scope, cborOf(tx1), String(tx1.id), { store })).toBe(true);
    const real = { ...noIndex, fetchTransactionsCbor: chain(), ownSignedOutputs: (inputs: readonly Cardano.TxIn[]) => lookupOwnSignedOutputs(scope, inputs, { store }) };

    const tx2 = finalize({ inputs: [{ txId: tx1.id, index: 1 }], outputs: [out(ownAddress, 6_800_000n)] });
    expect(await decideCip113SignEntry(cborOf(tx2), ctx(), real)).toEqual({ kind: 'generic' });

    const spendsCollateralReturn = finalize({ inputs: [{ txId: tx1.id, index: tx1.body.outputs.length }], outputs: [out(ownAddress, 3_800_000n)] });
    expect(await decideCip113SignEntry(cborOf(spendsCollateralReturn), ctx(), real)).toEqual({ kind: 'refuse', reason: 'unresolved-input' });
    // Another wallet of the same keys sees nothing of it.
    const otherScope = ownSignedOutputsScope(ctx({ walletId: 8 }))!;
    expect(await decideCip113SignEntry(cborOf(tx2), ctx({ walletId: 8 }), {
      ...real, ownSignedOutputs: (inputs: readonly Cardano.TxIn[]) => lookupOwnSignedOutputs(otherScope, inputs, { store }),
    })).toEqual({ kind: 'refuse', reason: 'unresolved-input' });
  });

  it('a cached output at a PLB address still goes through the CIP-113 path', async () => {
    const note = { txId: tx1.id, index: 2 };
    const spend = transferBody({ inputs: [note, walletIn] });
    const relaxed = await decideCip113SignEntry(cborOf(finalize(spend)), ctx(), { ...noIndex, fetchTransactionsCbor: chain(producingWallet), ownSignedOutputs: cache(tx1) });
    expect(relaxed.kind).toBe('relaxed');
    expect(relaxed.kind === 'relaxed' && relaxed.summary.programmableInputs.map((i) => [i.ref, i.ownerIsOwn])).toEqual([[`${tx1.id}#2`, true]]);

    const ruleFails = finalize(transferBody({ inputs: [note, walletIn], requiredExtraSignatures: [] }));
    expect(await decideCip113SignEntry(cborOf(ruleFails), ctx(), { ...noIndex, fetchTransactionsCbor: chain(producingWallet), ownSignedOutputs: cache(tx1) }))
      .toEqual({ kind: 'refuse', reason: 'required-signer' });
    expect(await decideCip113SignEntry(cborOf(finalize(spend)), ctx({ walletType: 'Ledger' }), { ...noIndex, fetchTransactionsCbor: chain(producingWallet), ownSignedOutputs: cache(tx1) }))
      .toEqual({ kind: 'refuse', reason: 'wallet-type' });
  });
});

describe('background.ts own signed outputs wiring', () => {
  const source = readFileSync(join(__dirname, 'background.ts'), 'utf8');
  const between = (start: string, end: string) => {
    const i = source.indexOf(start);
    expect(i, start).toBeGreaterThan(-1);
    const j = source.indexOf(end, i + start.length);
    return source.slice(i, j < 0 ? undefined : j);
  };

  it('the CIP-30 entry resolves from this wallet\'s cache, scoped by its own CIP-113 context', () => {
    const entry = between('async function handleCip30SignTx(', '\napp.add(');
    expect(entry).toMatch(/const decision = await decideCip113SignEntry\(request\.data\?\.tx, cip113Context, \{[\s\S]*ownSignedOutputs: \(inputs\) => \{\s*const scope = ownSignedOutputsScope\(cip113Context\);/);
  });

  it('SIGN_TX merges and records only on the txCbor path, recording after the witness set is complete', () => {
    const signTxHandler = between('app.addToOptions(MessageTypes.SIGN_TX,', 'app.addToOptions(');
    expect(signTxHandler).toMatch(/const ownSignedScope = request\.data\.txCbor\s*\? ownSignedOutputsScope\(walletBg\.cip113SignContext\?\.\(\) \?\? null\)\s*: null;/);
    expect(signTxHandler).toMatch(/withOwnSignedOutputs\(request\.data\.utxos, transaction, await lookupOwnSignedOutputs\(ownSignedScope, transaction\.body\.inputs\), ownSignedScope\.ownPaymentKeyHashes, request\.data\.addresses\)/);
    const signCall = signTxHandler.indexOf('await walletBg.signTx(');
    const cosign = signTxHandler.indexOf('nexusCollateralApi.cosign(');
    const record = signTxHandler.indexOf('await recordOwnSignedTx(ownSignedScope, request.data.txCbor, String(transaction.id))');
    const reply = signTxHandler.indexOf('data: witnessResult,');
    expect(signCall).toBeGreaterThan(-1);
    expect(record).toBeGreaterThan(cosign);
    expect(record).toBeLessThan(reply);
    expect(signTxHandler.slice(signCall, cosign)).toContain('signingUtxos,');
  });
});
