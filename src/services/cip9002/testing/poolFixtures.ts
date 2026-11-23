// src/services/cip9002/testing/poolFixtures.ts
//
// Test support only (never imported by production code): shielded-pool Join transactions as the chain carries them
// (dApp contracts/aiken/lib/pool/types.ak: JoinRedeemer = Constr 0 [core, gs_index, proof, stake_key, owner, pk_enc_y,
// expiry, valid_until, member_root_new, kyc, denylist_index, roots_insert]; the state output at the core's script address
// holding the NFT core.pool_id with PoolDatum, field 0 = pool_id), and exit notes in their packed public-input form.
import { Cardano, Serialization } from '@cardano-sdk/core';
import { Hash28ByteBase16, type Ed25519KeyHashHex } from '@cardano-sdk/crypto';
import { bytesToHex } from '@noble/hashes/utils.js';
import type { TransactionsCborFetcher } from '@/services/cip9002/cip113SignGate';
import { jubjub } from '@noble/curves/misc';
import { sealV3ForTest } from '@/services/cip9002/testing/cip113NoteFixtures';
import { FIELD_P, poseidonPermute } from '@/services/cip9002/confidentialNoteCipher';
import { POOL_DS } from '@/services/cip9002/poolKeys';
import type { ExitNote } from '@/services/cip9002/poolStatement';

export const CORE = 'c0'.repeat(28);
export const JOIN_MODE = 'd1'.repeat(28);
export const ENTER_MODE = 'd2'.repeat(28);

export const constr = (index: bigint, items: Cardano.PlutusData[]): Cardano.PlutusData =>
  ({ constructor: index, fields: { items } }) as Cardano.PlutusData;
export const bytes = (hex: string): Uint8Array => Uint8Array.from(Buffer.from(hex, 'hex'));
export const hex28 = (x: bigint): string => x.toString(16).padStart(56, '0');

export const rewardAccount = (scriptHash: string): Cardano.RewardAccount =>
  Cardano.RewardAddress.fromCredentials(Cardano.NetworkId.Testnet, { type: Cardano.CredentialType.ScriptHash, hash: Hash28ByteBase16(scriptHash) })
    .toAddress().toBech32() as Cardano.RewardAccount;

/** One script withdrawal and (optionally) its redeemer. */
export interface ScriptWithdrawal { script: string; data?: Cardano.PlutusData; purpose?: Cardano.RedeemerPurpose }

/**
 * Script withdrawals in the given (insertion) order, with each redeemer's index set the way the LEDGER binds it: the
 * position of its credential among the withdrawals sorted by hash (all are script credentials here). The body keeps the
 * insertion order, so a reader that used the SDK's iteration order would bind the wrong redeemer.
 */
export function withdrawalsWithRedeemers(entries: readonly ScriptWithdrawal[]) {
  const sorted = [...new Set(entries.map((e) => e.script))].sort();
  return {
    withdrawals: entries.map((e) => ({ stakeAddress: rewardAccount(e.script), quantity: 0n })),
    redeemers: entries.filter((e) => e.data !== undefined).map((e) => ({
      index: sorted.indexOf(e.script),
      purpose: e.purpose ?? Cardano.RedeemerPurpose.withdrawal,
      data: e.data!,
      executionUnits: { memory: 1, steps: 1 },
    })),
  };
}

/** JoinRedeemer = Constr 0 [core, gs_index, proof, stake_key, owner, pk_enc_y, expiry, valid_until, member_root_new,
 * kyc, denylist_index, roots_insert]. */
export function joinRedeemer(core: string, stakeKeyHash: string, owner: bigint, pkEncY: bigint): Cardano.PlutusData {
  return constr(0n, [
    bytes(core), 0n, constr(0n, [bytes('aa'.repeat(48)), bytes('bb'.repeat(96)), bytes('cc'.repeat(48))]), bytes(stakeKeyHash),
    owner, pkEncY, 1_900_000_000_000n, 1_800_000_000_000n, 42n, constr(1n, []), 0n, constr(0n, []),
  ]);
}

export interface JoinTxOptions {
  poolId: bigint;
  owner: bigint;
  pkEncY: bigint;
  stakeKeyHash: string;
  isValid?: boolean;
  /** The state datum's field 0 (default: poolId). */
  datumPoolId?: bigint;
  /** The NFT's name (default: poolId). */
  nftPoolId?: bigint;
  /** The mode redeemer's purpose (default: withdrawal). */
  purpose?: Cardano.RedeemerPurpose;
  /** Leave the core's own withdrawal (and its redeemer) out. */
  noCoreWithdrawal?: boolean;
  /** The state output's address payment script (default: the core). */
  stateScript?: string;
  /** The core the redeemer names, the NFT's policy and the core withdrawal (default: CORE). */
  core?: string;
  /** The Join mode script's hash (default: JOIN_MODE, which sorts after CORE). */
  modeHash?: string;
  /** The core's own redeemer (default: Join = Constr 1 []). */
  coreRedeemer?: Cardano.PlutusData;
  /** The mode redeemer (default: joinRedeemer(core, stakeKeyHash, owner, pkEncY)). */
  modeData?: Cardano.PlutusData;
  /** More script withdrawals, after the core's and the mode's (decoys). */
  extra?: ScriptWithdrawal[];
  /** The body's required signers (default: [stakeKeyHash]). */
  requiredSigners?: string[];
}

/** A Join transaction's CBOR and its id (the hash of its body, as `toCore` computes it). */
export function joinTx(o: JoinTxOptions): { cbor: string; id: string } {
  const core = o.core ?? CORE;
  const stateAddress = Cardano.EnterpriseAddress.fromCredentials(
    Cardano.NetworkId.Testnet,
    { type: Cardano.CredentialType.ScriptHash, hash: Hash28ByteBase16(o.stateScript ?? core) },
  ).toAddress().toBech32() as Cardano.PaymentAddress;
  const datum = constr(0n, [bytes(hex28(o.datumPoolId ?? o.poolId)), bytes('ee'.repeat(28)), 0n, 0n, 0n, 1n, bytes(''), bytes(''), 0n, constr(1n, []), constr(1n, [])]);
  const state: Cardano.TxOut = {
    address: stateAddress,
    value: { coins: 2_000_000n, assets: new Map([[Cardano.AssetId(core + hex28(o.nftPoolId ?? o.poolId)), 1n]]) },
    datum,
  } as Cardano.TxOut;
  const entries: ScriptWithdrawal[] = [];
  if (!o.noCoreWithdrawal) entries.push({ script: core, data: o.coreRedeemer ?? constr(1n, []) });
  entries.push({ script: o.modeHash ?? JOIN_MODE, data: o.modeData ?? joinRedeemer(core, o.stakeKeyHash, o.owner, o.pkEncY), purpose: o.purpose });
  entries.push(...(o.extra ?? []));
  const { withdrawals, redeemers } = withdrawalsWithRedeemers(entries);
  const coreTx = {
    id: Cardano.TransactionId('00'.repeat(32)),
    body: {
      inputs: [{ txId: Cardano.TransactionId('01'.repeat(32)), index: 0 }],
      outputs: [state],
      fee: 300_000n,
      withdrawals,
      requiredExtraSignatures: (o.requiredSigners ?? [o.stakeKeyHash]).map((h) => h as unknown as Ed25519KeyHashHex),
    },
    witness: { signatures: new Map(), redeemers },
    isValid: o.isValid ?? true,
  } as unknown as Cardano.Tx;
  const cbor = Serialization.Transaction.fromCore(coreTx).toCbor();
  const id = String(Serialization.Transaction.fromCbor(cbor).toCore().id);
  return { cbor, id };
}

/** EnterRedeemer = Constr 0 [core, gs_index, shield, append, leaf, epk_y, ct0, ct1, box, member, valid_until,
 * ledger_root_new, roots_insert]. */
export function enterRedeemer(core: string, c: { leaf: bigint; epkY: bigint; ct0: bigint; ct1: bigint }): Cardano.PlutusData {
  const proof = constr(0n, [bytes('aa'.repeat(48)), bytes('bb'.repeat(96)), bytes('cc'.repeat(48))]);
  return constr(0n, [
    bytes(core), 0n, proof, proof, c.leaf, c.epkY, c.ct0, c.ct1, 0n, constr(0n, [7n, constr(1n, [])]), 1_800_000_000_000n, 9n,
    constr(0n, []),
  ]);
}

/** pool.mjs leafCipher (no issuer box): the pool note (v, rho) sealed to pkEnc under ephemeral e. */
export function sealLeaf(v: bigint, rho: bigint, e: bigint, pkEnc: { x: bigint; y: bigint }): { epkY: bigint; ct0: bigint; ct1: bigint } {
  const Point = jubjub.Point;
  const epk = Point.BASE.multiply(e).toAffine();
  const S = Point.fromAffine(pkEnc).multiply(e).toAffine();
  const [, k0, k1] = poseidonPermute([POOL_DS.ct, S.y, epk.y]);
  const m64 = (1n << 64n) - 1n;
  return { epkY: epk.y, ct0: (v + (k0 & m64)) & m64, ct1: (((rho + k1) % FIELD_P) + FIELD_P) % FIELD_P };
}

export interface InitTxOptions {
  poolId: bigint;
  /** The policy that mints `policy ‖ poolId` (default: CORE). */
  core?: string;
  seedTxHash: string;
  seedIndex: number;
  /** Spend the seed (default true). */
  spendSeed?: boolean;
  isValid?: boolean;
  /** The minted quantity (default 1). */
  quantity?: bigint;
}

/** A pool's init transaction: spends the seed, mints the state NFT `core ‖ poolId`, creates the state output. */
export function initTx(o: InitTxOptions): { cbor: string; id: string } {
  const core = o.core ?? CORE;
  const unit = Cardano.AssetId(core + hex28(o.poolId));
  const stateAddress = Cardano.EnterpriseAddress.fromCredentials(
    Cardano.NetworkId.Testnet,
    { type: Cardano.CredentialType.ScriptHash, hash: Hash28ByteBase16(core) },
  ).toAddress().toBech32() as Cardano.PaymentAddress;
  const inputs = [{ txId: Cardano.TransactionId('02'.repeat(32)), index: 0 }];
  if (o.spendSeed !== false) inputs.push({ txId: Cardano.TransactionId(o.seedTxHash), index: o.seedIndex });
  const coreTx = {
    id: Cardano.TransactionId('00'.repeat(32)),
    body: {
      inputs,
      outputs: [{ address: stateAddress, value: { coins: 2_000_000n, assets: new Map([[unit, 1n]]) } }],
      fee: 300_000n,
      mint: new Map([[unit, o.quantity ?? 1n]]),
    },
    witness: { signatures: new Map() },
    isValid: o.isValid ?? true,
  } as unknown as Cardano.Tx;
  const cbor = Serialization.Transaction.fromCore(coreTx).toCbor();
  const id = String(Serialization.Transaction.fromCbor(cbor).toCore().id);
  return { cbor, id };
}

/** Gero's provider, answering exactly the given transactions (by the id the caller asks for). */
export function chainOf(txs: Array<{ cbor: string; id: string }>, calls: string[][] = []): TransactionsCborFetcher {
  return async (hashes) => {
    calls.push(hashes);
    return txs.filter((t) => hashes.includes(t.id)).map((t) => ({ tx_hash: t.id, cbor: t.cbor }));
  };
}

/** A balancing-form v3 note of value v to the viewing key pkY, in the exit statement's packed form. */
export function exitNoteForTest(v: bigint, pkY: bigint, e = 0x3333n, rFree = 0x5555n): ExitNote {
  const sealed = sealV3ForTest(v, pkY, e, rFree);
  const be = (b: Uint8Array) => BigInt('0x' + (bytesToHex(b) || '0'));
  const x = be(sealed.commitment.subarray(0, 32));
  return {
    coutY: be(sealed.commitment.subarray(32)),
    word: be(sealed.ciphertext.subarray(0, 8)) + ((x & 1n) << 64n),
    epkY: be(sealed.epkY),
    ct1: be(sealed.ciphertext.subarray(8)),
    pkY,
  };
}

export const stmtNote = (n: ExitNote) =>
  ({ coutY: n.coutY.toString(), word: n.word.toString(), epkY: n.epkY.toString(), ct1: n.ct1.toString(), pkY: n.pkY.toString() });
