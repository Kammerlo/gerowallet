// src/services/cip9002/cip113PoolLabels.spec.ts
//
// The sign gate and the shielded pool (WP-89, dApp plan docs/plans/2026-11-13-shielded-pool-experimental.md, "Gero"):
//  - there is NO "into / out of the shielded pool" wording (re-review: nothing ties a withdrawing script to the token's
//    real pool, so any always-succeeds script could earn it): a pool Enter or Exit is summarised exactly as today, the
//    script owner in the neutral wording, on every network; the Enter check (poolEnter.spec.ts) is a refusal rule only;
//  - a pool Join or Pay (no PLB input) takes the generic path, unchanged;
//  - an Enter or Exit still needs this wallet's stake key as a required signer (the existing rule).
import { describe, it, expect, beforeAll } from 'vitest';
import { Cardano, Serialization } from '@cardano-sdk/core';
import { ready, Hash28ByteBase16, type Ed25519KeyHashHex } from '@cardano-sdk/crypto';
import { Network } from '@/models/types';
import { CIP113_BASE_PREPROD } from '@/utils/cip113Deployments';
import { buildCip113SignSummary, decideCip113SignEntry, inputRef, type Cip113SignContext } from '@/services/cip9002/cip113SignGate';

beforeAll(async () => {
  await ready();
});

const PLB = CIP113_BASE_PREPROD[0];
const OWN_STAKE = 'a1'.repeat(28);
const OWN_PAY = 'a2'.repeat(28);
const POOL_CORE = 'c0'.repeat(28);
const OTHER_SCRIPT = 'd5'.repeat(28);
const TRANSFER_LOGIC = '3b'.repeat(28);
const NOTE = `${'e0'.repeat(28)}${'01'.repeat(4)}`;

const ctx = (over: Partial<Cip113SignContext> = {}): Cip113SignContext => ({
  walletId: 1,
  network: Network.PREPROD,
  walletType: 'Normal',
  encryptionMethod: 'password',
  plbHashes: new Set([PLB]),
  ownStakeKeyHash: OWN_STAKE,
  ownPaymentKeyHashes: new Set([OWN_PAY]),
  ...over,
});

const cred = (hash: string, type: Cardano.CredentialType) => ({ hash: Hash28ByteBase16(hash), type });
const plbAddress = (stake: string, type = Cardano.CredentialType.KeyHash) =>
  Cardano.BaseAddress.fromCredentials(Cardano.NetworkId.Testnet, cred(PLB, Cardano.CredentialType.ScriptHash), cred(stake, type)).toAddress().toBech32();
const ownAddress = Cardano.EnterpriseAddress.fromCredentials(Cardano.NetworkId.Testnet, cred(OWN_PAY, Cardano.CredentialType.KeyHash)).toAddress().toBech32();
const reward = (hash: string) =>
  Cardano.RewardAddress.fromCredentials(Cardano.NetworkId.Testnet, cred(hash, Cardano.CredentialType.ScriptHash)).toAddress().toBech32() as Cardano.RewardAccount;
const out = (address: string, coins: bigint, note = false): Cardano.TxOut => ({
  address: address as Cardano.PaymentAddress,
  value: { coins, ...(note ? { assets: new Map([[Cardano.AssetId(NOTE), 1n]]) } : {}) },
});

function finalize(body: Partial<Cardano.TxBody>): Cardano.Tx {
  const core = {
    id: Cardano.TransactionId('00'.repeat(32)),
    body: { inputs: [], outputs: [], fee: 200_000n, ...body },
    witness: { signatures: new Map() },
  } as unknown as Cardano.Tx;
  return Serialization.Transaction.fromCore(core).toCore();
}
const cborOf = (tx: Cardano.Tx) => Serialization.Transaction.fromCore(tx).toCbor();

// What the inputs spend: the holder's note, the pool's vault (a PLB note owned by the pool's script), and plain ADA.
const producing = finalize({
  inputs: [{ txId: Cardano.TransactionId('11'.repeat(32)), index: 0 }],
  outputs: [out(plbAddress(OWN_STAKE), 1_500_000n, true), out(plbAddress(POOL_CORE, Cardano.CredentialType.ScriptHash), 1_500_000n, true), out(ownAddress, 9_000_000n)],
});
const noteIn = { txId: producing.id, index: 0 };
const vaultIn = { txId: producing.id, index: 1 };
const adaIn = { txId: producing.id, index: 2 };
const resolved = new Map(producing.body.outputs.map((o, index) => [inputRef({ txId: producing.id, index }), o]));
const chain = async (hashes: string[]) => hashes.filter((h) => h === String(producing.id)).map((h) => ({ tx_hash: h, cbor: cborOf(producing) }));
const deps = { indexedHits: () => [], fetchTransactionsCbor: chain };

const signers = [OWN_STAKE as Ed25519KeyHashHex];
/** Enter: the holder's note merges into the vault (spent and re-created at PLB ‖ Script(core)), the core withdraws. */
const enter = (withdrawFrom: string[] = [TRANSFER_LOGIC, POOL_CORE], over: Partial<Cardano.TxBody> = {}) => finalize({
  inputs: [noteIn, vaultIn, adaIn],
  outputs: [out(plbAddress(POOL_CORE, Cardano.CredentialType.ScriptHash), 1_500_000n, true), out(ownAddress, 8_800_000n)],
  withdrawals: withdrawFrom.map((h) => ({ stakeAddress: reward(h), quantity: 0n })),
  requiredExtraSignatures: signers,
  ...over,
});
/** Exit: the vault is spent, an exit note goes to the holder, the vault is re-created. */
const exit = (withdrawFrom: string[] = [TRANSFER_LOGIC, POOL_CORE], over: Partial<Cardano.TxBody> = {}) => finalize({
  inputs: [vaultIn, adaIn],
  outputs: [out(plbAddress(OWN_STAKE), 1_500_000n, true), out(plbAddress(POOL_CORE, Cardano.CredentialType.ScriptHash), 1_500_000n, true), out(ownAddress, 8_800_000n)],
  withdrawals: withdrawFrom.map((h) => ({ stakeAddress: reward(h), quantity: 0n })),
  requiredExtraSignatures: signers,
  ...over,
});

const scriptGroup = (s: ReturnType<typeof buildCip113SignSummary>) => s.programmableOutputs.find((g) => g.owner?.type === 'script');
const scriptInput = (s: ReturnType<typeof buildCip113SignSummary>) => s.programmableInputs.find((i) => i.owner?.type === 'script');

type Summary = ReturnType<typeof buildCip113SignSummary>;
/** The neutral summary: no pool field anywhere, nothing that names a pool. */
const expectNeutral = (s: Summary) => {
  for (const x of [...s.programmableInputs, ...s.programmableOutputs]) expect(x).not.toHaveProperty('pool');
  expect(JSON.stringify(s)).not.toMatch(/pool|shielded/i);
};

describe('no "shielded pool" wording (WP-89, after re-review)', () => {
  it('summarises an Enter on Preprod neutrally: the withdrawing script is a script owner, nothing more', () => {
    const s = buildCip113SignSummary(enter(), resolved, ctx());
    expectNeutral(s);
    expect(scriptGroup(s)).toEqual({
      plbHash: PLB, owner: { type: 'script', hash: POOL_CORE }, ownerIsOwn: false, outputCount: 1, lovelace: '1500000',
      assets: [{ unit: NOTE, quantity: '1' }],
    });
  });

  it('summarises an Exit on Preprod neutrally: the vault input is a script owner\'s input', () => {
    const s = buildCip113SignSummary(exit(), resolved, ctx());
    expectNeutral(s);
    expect(scriptInput(s)).toEqual({
      ref: inputRef(vaultIn), plbHash: PLB, owner: { type: 'script', hash: POOL_CORE }, ownerIsOwn: false, lovelace: '1500000',
      assets: [{ unit: NOTE, quantity: '1' }],
    });
  });

  it('is neutral on every network, with or without the script\'s withdrawal, and through the entry decision', async () => {
    for (const network of [Network.PREPROD, Network.PREVIEW, Network.MAINNET]) {
      for (const withdrawals of [[TRANSFER_LOGIC, POOL_CORE], [TRANSFER_LOGIC], [TRANSFER_LOGIC, OTHER_SCRIPT], []]) {
        expectNeutral(buildCip113SignSummary(enter(withdrawals), resolved, ctx({ network })));
        expectNeutral(buildCip113SignSummary(exit(withdrawals), resolved, ctx({ network })));
      }
    }
    const d = await decideCip113SignEntry(cborOf(enter()), ctx(), deps);
    expect(d.kind).toBe('relaxed');
    if (d.kind === 'relaxed') expectNeutral(d.summary);
  });
});

describe('pool transactions and the sign gate (WP-89)', () => {
  it('a Join or Pay (no PLB input, only the pool state and ADA) takes the generic path', async () => {
    const statePay = finalize({
      inputs: [adaIn],
      outputs: [out(ownAddress, 8_700_000n)],
      withdrawals: [{ stakeAddress: reward(POOL_CORE), quantity: 0n }, { stakeAddress: reward(OTHER_SCRIPT), quantity: 0n }],
      requiredExtraSignatures: signers,
    });
    expect(await decideCip113SignEntry(cborOf(statePay), ctx(), deps)).toEqual({ kind: 'generic' });
  });

  it('an Enter or Exit without this wallet\'s stake key as required signer is refused (the existing rule)', async () => {
    for (const tx of [enter(undefined, { requiredExtraSignatures: [] }), exit(undefined, { requiredExtraSignatures: [] }),
      enter(undefined, { requiredExtraSignatures: ['b2'.repeat(28) as Ed25519KeyHashHex] })]) {
      expect(await decideCip113SignEntry(cborOf(tx), ctx(), deps)).toEqual({ kind: 'refuse', reason: 'required-signer' });
    }
  });

  it('an Enter or Exit with the stake key as required signer takes the relaxed path', async () => {
    expect((await decideCip113SignEntry(cborOf(enter()), ctx(), deps)).kind).toBe('relaxed');
    expect((await decideCip113SignEntry(cborOf(exit()), ctx(), deps)).kind).toBe('relaxed');
  });
});
