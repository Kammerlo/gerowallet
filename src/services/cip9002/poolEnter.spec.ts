// src/services/cip9002/poolEnter.spec.ts
//
// Review finding 2: pool_shield has no owner signature, so before Gero signs a transaction that would read "into the
// shielded pool" it checks, through the hold path's verifier (verifyCip113Transfer), that the pool note the Enter creates
// is this wallet's own and holds exactly the entry note's value: the core's own redeemer is Enter (ledger index rule),
// exactly one well-formed Enter redeemer names the core, the leaf opens with the wallet's ivk to its own owner, and the one
// non-vault PLB input is the wallet's note. An Exit (core redeemer Exit, no note of the user going in) keeps signing.
import { describe, it, expect, beforeAll } from 'vitest';
import { Cardano, Serialization } from '@cardano-sdk/core';
import { HexBlob } from '@cardano-sdk/util';
import { ready, Hash28ByteBase16, type Ed25519KeyHashHex } from '@cardano-sdk/crypto';
import { bytesToHex } from '@noble/hashes/utils.js';
import { Network } from '@/models/types';
import { CIP113_BASE_PREPROD } from '@/utils/cip113Deployments';
import type { Cip113SignContext, ProducingTxBytes } from '@/services/cip9002/cip113SignGate';
import type { SkView } from '@/services/cip9002/cip113RelaxedSign';
import { isCanonicalTxFrame, verifyCip113Transfer } from '@/services/cip9002/cip113VerifiedSummary';
import { leafOf, poolKeysFromSecrets } from '@/services/cip9002/poolKeys';
import { openPoolLeaf } from '@/services/cip9002/poolEnter';
import { ephemeralForTest, publicKeyYOf, sealV3ForTest, viewingKeyForTest } from '@/services/cip9002/testing/cip113NoteFixtures';
import { constr, CORE, ENTER_MODE, enterRedeemer, sealLeaf, withdrawalsWithRedeemers, type ScriptWithdrawal } from '@/services/cip9002/testing/poolFixtures';
import vectors from '@/services/cip9002/pool_vectors.json';

beforeAll(async () => {
  await ready();
});

const PLB = CIP113_BASE_PREPROD[0];
const OWN_STAKE = 'a1'.repeat(28);
const OWN_PAY = 'a2'.repeat(28);
const TRANSFER = '3b'.repeat(28);
const DECOY = 'e9'.repeat(28);
const P = 'e0'.repeat(28);
const SK0 = viewingKeyForTest(1);
const STRANGER = viewingKeyForTest(3);
const me = poolKeysFromSecrets(0x1234n, 0x5678n);
const other = poolKeysFromSecrets(0x999n, 0xaaan);

const ctx = (over: Partial<Cip113SignContext> = {}): Cip113SignContext => ({
  walletId: 1, network: Network.PREPROD, walletType: 'Normal', encryptionMethod: 'password',
  plbHashes: new Set([PLB]), ownStakeKeyHash: OWN_STAKE, ownPaymentKeyHashes: new Set([OWN_PAY]), ...over,
});
const views = (pool: boolean = true): SkView[] =>
  [{ generation: 0, key: new Uint8Array(SK0), ...(pool ? { pool: { owner: me.owner, ivk: me.ivk } } : {}) }];

const cred = (hash: string, type: Cardano.CredentialType) => ({ hash: Hash28ByteBase16(hash), type });
const plb = (stake: string, type = Cardano.CredentialType.KeyHash) =>
  Cardano.BaseAddress.fromCredentials(Cardano.NetworkId.Testnet, cred(PLB, Cardano.CredentialType.ScriptHash), cred(stake, type)).toAddress().toBech32();
const wallet = Cardano.EnterpriseAddress.fromCredentials(Cardano.NetworkId.Testnet, cred(OWN_PAY, Cardano.CredentialType.KeyHash)).toAddress().toBech32();
const note = (v: bigint, sk: Uint8Array, seed: number) =>
  Serialization.PlutusData.fromCbor(HexBlob(bytesToHex(sealV3ForTest(v, publicKeyYOf(sk), ephemeralForTest(seed), 33n).datum))).toCore();
const out = (address: string, unit?: string, datum?: Cardano.PlutusData): Cardano.TxOut => ({
  address: address as Cardano.PaymentAddress,
  value: { coins: 1_500_000n, ...(unit ? { assets: new Map([[Cardano.AssetId(unit), 1n]]) } : {}) },
  ...(datum ? { datum } : {}),
} as Cardano.TxOut);
const unit = (n: number) => `${P}${n.toString(16).padStart(8, '0')}`;

let seq = 0;
function finalize(body: Partial<Cardano.TxBody>, redeemers: unknown[] = []): Cardano.Tx {
  seq += 1;
  const core = {
    id: Cardano.TransactionId('00'.repeat(32)),
    body: { inputs: [{ txId: Cardano.TransactionId(seq.toString(16).padStart(64, '0')), index: 0 }], outputs: [], fee: 200_000n, ...body },
    witness: { signatures: new Map(), redeemers },
  } as unknown as Cardano.Tx;
  return Serialization.Transaction.fromCore(core).toCore();
}
const cborOf = (tx: Cardano.Tx) => Serialization.Transaction.fromCore(tx).toCbor();

interface EnterOptions {
  /** The pool note: value, owner, the key it is sealed to (default: 60, mine, mine). */
  leafV?: bigint;
  leafOwner?: bigint;
  sealTo?: { x: bigint; y: bigint };
  coreRedeemer?: Cardano.PlutusData | null;
  extra?: ScriptWithdrawal[];
  modeHash?: string;
  extraOwnNote?: boolean;
  noEntry?: boolean;
}

/** An Enter of my 60-unit note into the vault, with the pool note described by `o`. */
function enter(o: EnterOptions = {}) {
  const producing = new Map<string, ProducingTxBytes>();
  const source = finalize({
    outputs: [
      out(plb(OWN_STAKE), unit(1), note(60n, SK0, 11)),
      out(plb(CORE, Cardano.CredentialType.ScriptHash), unit(2), note(100n, STRANGER, 12)),
      out(wallet),
      out(plb(OWN_STAKE), unit(3), note(5n, SK0, 13)),
    ],
  });
  producing.set(String(source.id), { kind: 'tx', hex: cborOf(source) });
  const at = (index: number) => ({ txId: source.id, index });
  const rho = 0x4242n;
  const sealed = sealLeaf(o.leafV ?? 60n, rho, 0x3131n, o.sealTo ?? { x: me.pkEncX, y: me.pkEncY });
  const leaf = leafOf(o.leafV ?? 60n, o.leafOwner ?? me.owner, rho);
  const entries: ScriptWithdrawal[] = [
    ...(o.coreRedeemer === null ? [{ script: CORE }] : [{ script: CORE, data: o.coreRedeemer ?? constr(2n, []) }]),
    { script: o.modeHash ?? ENTER_MODE, data: enterRedeemer(CORE, { leaf, ...sealed }) },
    { script: TRANSFER, data: constr(0n, []) },
    ...(o.extra ?? []),
  ];
  const { withdrawals, redeemers } = withdrawalsWithRedeemers(entries);
  const inputs = [...(o.noEntry ? [] : [at(0)]), at(1), at(2), ...(o.extraOwnNote ? [at(3)] : [])];
  const tx = finalize({
    inputs,
    outputs: [out(plb(CORE, Cardano.CredentialType.ScriptHash), unit(2), note(160n, STRANGER, 14)), out(wallet)],
    withdrawals,
    requiredExtraSignatures: [OWN_STAKE as unknown as Ed25519KeyHashHex],
  }, redeemers);
  return { requestTxCbor: cborOf(tx), producing, sealed, leaf, rho };
}

const verify = (o: EnterOptions = {}, keys = views(), c = ctx()) => verifyCip113Transfer(enter(o), keys, c);
const BLOCKED = { ok: false, blocked: 'pool-entry-unverified' };

describe('the shielded pool\'s Enter is checked before signing (review finding 2)', () => {
  it('opens a pool note the way pool.mjs openLeaf does (the vectors\' leaf cipher)', () => {
    const k = poolKeysFromSecrets(BigInt(vectors.keys.ask), BigInt(vectors.keys.nk));
    const c = vectors.cipher;
    expect(openPoolLeaf(k.ivk, BigInt(c.epkY), BigInt(c.ct0), BigInt(c.ct1))).toEqual({ v: BigInt(c.v), rho: BigInt(c.rho) });
  });

  it('signs an honest Enter: my note, my pool note, the same value', () => {
    const r = verify();
    expect(r.ok).toBe(true);
    const e = enter();
    expect(openPoolLeaf(me.ivk, e.sealed.epkY, e.sealed.ct0, e.sealed.ct1)).toEqual({ v: 60n, rho: e.rho });
    // The redeemer's 64-bit ct0 is past 2^53 here: the request frame check must skip such a uint, not refuse it.
    expect(e.sealed.ct0 >= 1n << 53n).toBe(true);
    expect(isCanonicalTxFrame(e.requestTxCbor)).toBe(true);
  });

  it('refuses an Enter whose leaf names another owner, or whose note is sealed to another key', () => {
    expect(verify({ leafOwner: other.owner })).toEqual(BLOCKED);
    expect(verify({ leafOwner: other.owner, sealTo: { x: other.pkEncX, y: other.pkEncY } })).toEqual(BLOCKED);
  });

  it('refuses a v mismatch between the pool note and the entry note', () => {
    expect(verify({ leafV: 59n })).toEqual(BLOCKED);
    expect(verify({ leafV: 61n })).toEqual(BLOCKED);
  });

  it('refuses a decoy 13-field redeemer beside the real one, and a malformed one naming the core', () => {
    const decoyLeaf = leafOf(60n, other.owner, 1n);
    const decoy = enterRedeemer(CORE, { leaf: decoyLeaf, ...sealLeaf(60n, 1n, 0x77n, { x: other.pkEncX, y: other.pkEncY }) });
    expect(verify({ extra: [{ script: DECOY, data: decoy }] })).toEqual(BLOCKED);
    expect(verify({ extra: [{ script: DECOY, data: constr(0n, [Uint8Array.from(Buffer.from(CORE, 'hex'))]) }] })).toEqual(BLOCKED);
  });

  it('refuses when the core\'s own redeemer is not Enter, or missing', () => {
    for (const coreRedeemer of [constr(3n, []), constr(1n, []), constr(2n, [0n]), 2n as unknown as Cardano.PlutusData]) {
      expect(verify({ coreRedeemer })).toEqual(BLOCKED);
    }
    expect(verify({ coreRedeemer: null })).toEqual(BLOCKED);
  });

  it('refuses a second non-vault note of mine going in, and refuses without the pool keys', () => {
    expect(verify({ extraOwnNote: true })).toEqual(BLOCKED);
    expect(verify({}, views(false))).toEqual(BLOCKED);
  });

  it('binds by the ledger\'s order when the Enter mode script sorts before the core', () => {
    expect(verify({ modeHash: '0b'.repeat(28) }).ok).toBe(true);
  });

  it('lets an Exit through (core redeemer Exit, only the vault spent) but not one that spends my note too', () => {
    expect(verify({ coreRedeemer: constr(4n, []), noEntry: true }).ok).toBe(true);
    expect(verify({ coreRedeemer: constr(4n, []) })).toEqual(BLOCKED);
  });

  it('applies on Preprod only, like every pool check; elsewhere the neutral path is unchanged', () => {
    expect(verify({ leafOwner: other.owner }, views(), ctx({ network: Network.PREVIEW })).ok).toBe(true);
  });
});
