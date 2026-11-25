// src/services/cip9002/poolLabel.spec.ts
//
// WP-119 (dApp plan cip-113-private-rwa-tokens docs/plans/2026-11-23-production-path.md): Gero says an Enter goes into
// "the pool of token X" only when the chain itself ties the core to X, read from the transaction's own hash-checked
// inputs and reference inputs:
//  a. a reference input carries this network's registry-node NFT named X (the entry note's policy), at the registry
//     script, whose datum is X's node and names the GlobalState currency symbol G (field 6);
//  b. an input or reference input carries G's "GlobalState" NFT, whose datum's field 17 (`pool_core_hash`) is the core;
//  c. the vault sits at PLB ‖ Script(core) and poolEnter.ts accepts the Enter.
// Each check failing on its own keeps the neutral wording (no `pool` on the verified summary, the Enter still signs).
// Mainnet stays refused.
import { describe, it, expect, beforeAll } from 'vitest';
import { Cardano, Serialization } from '@cardano-sdk/core';
import { HexBlob } from '@cardano-sdk/util';
import { ready, Hash28ByteBase16, type Ed25519KeyHashHex } from '@cardano-sdk/crypto';
import { bytesToHex } from '@noble/hashes/utils.js';
import { Network } from '@/models/types';
import { CIP113_BASE_PREPROD, CIP113_REGISTRY_NODE_POLICY } from '@/utils/cip113Deployments';
import { decideCip113SignEntry, type Cip113SignContext, type Cip113SignEvidence, type ProducingTxBytes } from '@/services/cip9002/cip113SignGate';
import type { SkView } from '@/services/cip9002/cip113RelaxedSign';
import { parseCip113HoldReply, verifyCip113Transfer } from '@/services/cip9002/cip113VerifiedSummary';
import { leafOf, poolKeysFromSecrets } from '@/services/cip9002/poolKeys';
import { GLOBAL_STATE_ASSET_NAME_HEX, poolEnterLabel } from '@/services/cip9002/poolLabel';
import type { ResolvedHolding } from '@/services/cip9002/poolEnter';
import { extractInlineDatum } from '@/services/cip9002/cip113NoteOpening';
import { ephemeralForTest, publicKeyYOf, sealV3ForTest, viewingKeyForTest } from '@/services/cip9002/testing/cip113NoteFixtures';
import { bytes, chainOf, constr, CORE, ENTER_MODE, enterRedeemer, sealLeaf, withdrawalsWithRedeemers, type ScriptWithdrawal } from '@/services/cip9002/testing/poolFixtures';

beforeAll(async () => {
  await ready();
});

const PLB = CIP113_BASE_PREPROD[0];
const REGISTRY = CIP113_REGISTRY_NODE_POLICY[Network.PREPROD];
const OWN_STAKE = 'a1'.repeat(28);
const OWN_PAY = 'a2'.repeat(28);
const TRANSFER = '3b'.repeat(28);
const P = 'e0'.repeat(28); // the token (the entry note's policy)
const Q = 'e7'.repeat(28); // another registered token
const G = '6a'.repeat(28); // P's GlobalState currency symbol
const G2 = '6b'.repeat(28); // another token's GlobalState
const GS_SCRIPT = '9a'.repeat(28);
const FAKE_REGISTRY = 'f1'.repeat(28);
const CORE2 = 'c7'.repeat(28);
const OTHER_PLB = '5c'.repeat(28);
const SK0 = viewingKeyForTest(1);
const STRANGER = viewingKeyForTest(3);
const me = poolKeysFromSecrets(0x1234n, 0x5678n);

const ctx = (over: Partial<Cip113SignContext> = {}): Cip113SignContext => ({
  walletId: 1, network: Network.PREPROD, walletType: 'Normal', encryptionMethod: 'password',
  plbHashes: new Set([PLB]), ownStakeKeyHash: OWN_STAKE, ownPaymentKeyHashes: new Set([OWN_PAY]), ...over,
});
const views = (): SkView[] => [{ generation: 0, key: new Uint8Array(SK0), pool: { owner: me.owner, ivk: me.ivk } }];

const cred = (hash: string, type: Cardano.CredentialType) => ({ hash: Hash28ByteBase16(hash), type });
const base = (payment: string, stake: string, stakeType = Cardano.CredentialType.KeyHash) =>
  Cardano.BaseAddress.fromCredentials(Cardano.NetworkId.Testnet, cred(payment, Cardano.CredentialType.ScriptHash), cred(stake, stakeType)).toAddress().toBech32();
const plb = (stake: string, type = Cardano.CredentialType.KeyHash) => base(PLB, stake, type);
const scriptAddr = (hash: string) =>
  Cardano.EnterpriseAddress.fromCredentials(Cardano.NetworkId.Testnet, cred(hash, Cardano.CredentialType.ScriptHash)).toAddress().toBech32();
const wallet = Cardano.EnterpriseAddress.fromCredentials(Cardano.NetworkId.Testnet, cred(OWN_PAY, Cardano.CredentialType.KeyHash)).toAddress().toBech32();
const note = (v: bigint, sk: Uint8Array, seed: number) =>
  Serialization.PlutusData.fromCbor(HexBlob(bytesToHex(sealV3ForTest(v, publicKeyYOf(sk), ephemeralForTest(seed), 33n).datum))).toCore();
const out = (address: string, assets: Array<[string, bigint]> = [], datum?: Cardano.PlutusData, datumHash?: string): Cardano.TxOut => ({
  address: address as Cardano.PaymentAddress,
  value: { coins: 1_500_000n, ...(assets.length ? { assets: new Map(assets.map(([u, q]) => [Cardano.AssetId(u), q])) } : {}) },
  ...(datum ? { datum } : {}),
  ...(datumHash ? { datumHash: datumHash as Cardano.DatumHash } : {}),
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

const script = (h: string) => constr(1n, [bytes(h)]);
/** Registry node: Constr 0 [key, next, minting, transfer, third_party, unfracking, global_state_cs]. */
const nodeDatum = (key: string, gs: string) =>
  constr(0n, [bytes(key), bytes('ff'.repeat(28)), script('11'.repeat(28)), script('12'.repeat(28)), script('13'.repeat(28)),
    constr(0n, [bytes('')]), bytes(gs)]);
const FALSE = constr(0n, []);
/** GlobalState datum (18 fields), field 17 `pool_core_hash`. */
const gsDatum = (poolCore: string) => constr(0n, [
  bytes('21'.repeat(28)), FALSE, bytes('22'.repeat(28)), bytes('23'.repeat(28)), bytes('24'.repeat(28)), FALSE, 1000n,
  bytes('25'.repeat(28)), constr(0n, []), { data: new Map() } as unknown as Cardano.PlutusData, bytes(''), FALSE, FALSE, 0n, FALSE,
  FALSE, bytes(''), bytes(poolCore),
]);

interface World {
  /** The registry node output (default: the genuine node for P, naming G). */
  node?: Cardano.TxOut;
  /** The GlobalState output (default: G's, naming CORE). */
  gs?: Cardano.TxOut;
  /** Where the GlobalState goes: a reference input (default) or a spent input. */
  gsSpent?: boolean;
  /** Where the node goes: a reference input (default) or a spent input. */
  nodeSpent?: boolean;
  /** An extra reference output. */
  extraRef?: Cardano.TxOut;
  /** The core the Enter's redeemers and vault name (default CORE). */
  core?: string;
  /** The vault output's address (default PLB ‖ Script(core)). */
  vaultOut?: string;
  /** The entry note's extra asset (a second policy). */
  entryExtra?: [string, bigint];
  coreRedeemer?: Cardano.PlutusData;
  noEntry?: boolean;
  /** The pool note's owner (default: mine). */
  leafOwner?: bigint;
  /**
   * Hand in, under the world transaction's id, another transaction's bytes whose outputs are a genuine-looking node and
   * a GlobalState naming CORE (a transaction that is not the one the request references).
   */
  forgeWorldBytes?: boolean;
  /** Leave the reference inputs' evidence out. */
  noReferenceEvidence?: boolean;
}

const genuineNode = () => out(scriptAddr(REGISTRY), [[`${REGISTRY}${P}`, 1n]], nodeDatum(P, G));
const genuineGs = (poolCore: string = CORE, policy: string = G) =>
  out(scriptAddr(GS_SCRIPT), [[`${policy}${GLOBAL_STATE_ASSET_NAME_HEX}`, 1n]], gsDatum(poolCore));

/** An Enter of my 60-unit note of P into the vault, with the registry node and GlobalState described by `w`. */
function enter(w: World = {}) {
  const core = w.core ?? CORE;
  const source = finalize({
    outputs: [
      out(plb(OWN_STAKE), [[unit(1), 1n], ...(w.entryExtra ? [w.entryExtra] : [])], note(60n, SK0, 11)),
      out(plb(core, Cardano.CredentialType.ScriptHash), [[unit(2), 1n]], note(100n, STRANGER, 12)),
      out(wallet),
    ],
  });
  const worldTx = finalize({ outputs: [w.node ?? genuineNode(), w.gs ?? genuineGs(), ...(w.extraRef ? [w.extraRef] : [])] });
  const decoyTx = finalize({ outputs: [genuineNode(), genuineGs()] });
  const producing = new Map<string, ProducingTxBytes>([[String(source.id), { kind: 'tx', hex: cborOf(source) }]]);
  const worldBytes: ProducingTxBytes = { kind: 'tx', hex: cborOf(w.forgeWorldBytes ? decoyTx : worldTx) };
  const at = (index: number) => ({ txId: source.id, index });
  const world = (index: number) => ({ txId: worldTx.id, index });
  const rho = 0x4242n;
  const sealed = sealLeaf(60n, rho, 0x3131n, { x: me.pkEncX, y: me.pkEncY });
  const leaf = leafOf(60n, w.leafOwner ?? me.owner, rho);
  const entries: ScriptWithdrawal[] = [
    { script: core, data: w.coreRedeemer ?? constr(2n, []) },
    { script: ENTER_MODE, data: enterRedeemer(core, { leaf, ...sealed }) },
    { script: TRANSFER, data: constr(0n, []) },
  ];
  const { withdrawals, redeemers } = withdrawalsWithRedeemers(entries);
  const spent = [...(w.nodeSpent ? [world(0)] : []), ...(w.gsSpent ? [world(1)] : [])];
  const refs = [...(w.nodeSpent ? [] : [world(0)]), ...(w.gsSpent ? [] : [world(1)]), ...(w.extraRef ? [world(2)] : [])];
  if (spent.length) producing.set(String(worldTx.id), worldBytes);
  const tx = finalize({
    inputs: [...(w.noEntry ? [] : [at(0)]), at(1), at(2), ...spent],
    referenceInputs: refs,
    outputs: [out(w.vaultOut ?? plb(core, Cardano.CredentialType.ScriptHash), [[unit(2), 1n]], note(160n, STRANGER, 14)), out(wallet)],
    withdrawals,
    requiredExtraSignatures: [OWN_STAKE as unknown as Ed25519KeyHashHex],
  }, redeemers);
  const references = new Map<string, ProducingTxBytes>(w.noReferenceEvidence ? [] : [[String(worldTx.id), worldBytes]]);
  const evidence: Cip113SignEvidence = { requestTxCbor: cborOf(tx), producing, references };
  return { evidence, tx, source, worldTx, decoyTx, spentWorld: spent.length > 0 };
}

/** The request's inputs and reference inputs as the verifier resolves them (from the producing bytes). */
function holdings(e: ReturnType<typeof enter>) {
  const of = (tx: Cardano.Tx, index: number): ResolvedHolding => ({
    output: tx.body.outputs[index], datum: extractInlineDatum({ kind: 'tx', hex: cborOf(tx) }, index),
  });
  const byId = (txId: Cardano.TransactionId) => (String(txId) === String(e.source.id) ? e.source : e.worldTx);
  return {
    inputs: e.tx.body.inputs.map((i) => of(byId(i.txId), i.index)),
    references: (e.tx.body.referenceInputs ?? []).map((i) => of(byId(i.txId), i.index)),
  };
}

const verify = (w: World = {}, c = ctx()) => verifyCip113Transfer(enter(w).evidence, views(), c);
const LABEL = { policyId: P, core: CORE };
/** The Enter signs, in the neutral wording: no pool label. */
const expectNeutral = (r: ReturnType<typeof verify>) => {
  expect(r.ok).toBe(true);
  if (r.ok) expect(r.summary).not.toHaveProperty('pool');
};

describe('the pool label: shown only when the token\'s own registry node and GlobalState name the core (WP-119)', () => {
  it('labels a genuine Enter with the token and its core', () => {
    const r = verify();
    expect(r).toMatchObject({ ok: true, summary: { pool: LABEL } });
    // The GlobalState may be spent rather than referenced, as the chain allows.
    expect(verify({ gsSpent: true })).toMatchObject({ ok: true, summary: { pool: LABEL } });
  });

  it('a registry node under another policy (a forged node NFT) keeps the neutral wording', () => {
    expectNeutral(verify({ node: out(scriptAddr(FAKE_REGISTRY), [[`${FAKE_REGISTRY}${P}`, 1n]], nodeDatum(P, G)) }));
    // The genuine policy's NFT, but held at another script than the registry: not a registry node.
    expectNeutral(verify({ node: out(scriptAddr(FAKE_REGISTRY), [[`${REGISTRY}${P}`, 1n]], nodeDatum(P, G)) }));
  });

  it('a node for another token keeps the neutral wording (by its NFT name or by its datum key)', () => {
    expectNeutral(verify({ node: out(scriptAddr(REGISTRY), [[`${REGISTRY}${Q}`, 1n]], nodeDatum(Q, G)) }));
    expectNeutral(verify({ node: out(scriptAddr(REGISTRY), [[`${REGISTRY}${P}`, 1n]], nodeDatum(Q, G)) }));
    expectNeutral(verify({ node: out(scriptAddr(REGISTRY), [[`${REGISTRY}${Q}`, 1n]], nodeDatum(P, G)) }));
  });

  it('a GlobalState of another currency symbol keeps the neutral wording', () => {
    expectNeutral(verify({ gs: genuineGs(CORE, G2) }));
    // The node names G2, but the GlobalState that names the core is G's.
    expectNeutral(verify({ node: out(scriptAddr(REGISTRY), [[`${REGISTRY}${P}`, 1n]], nodeDatum(P, G2)) }));
    // G's policy, but not the "GlobalState" asset.
    expectNeutral(verify({ gs: out(scriptAddr(GS_SCRIPT), [[`${G}${'47'.repeat(11)}`, 1n]], gsDatum(CORE)) }));
  });

  it('an empty pool_core_hash, or another core, keeps the neutral wording', () => {
    expectNeutral(verify({ gs: genuineGs('') }));
    expectNeutral(verify({ gs: genuineGs(CORE2) }));
    // The Enter is into another (self-consistent) core than the one the GlobalState names.
    expectNeutral(verify({ core: CORE2 }));
  });

  it('a vault elsewhere keeps the neutral wording', () => {
    // At another PLB: the pool rule does not apply and nothing names a pool.
    expectNeutral(verify({ vaultOut: base(OTHER_PLB, CORE, Cardano.CredentialType.ScriptHash) }));
    // At this PLB, but under the core as a KEY credential.
    expectNeutral(verify({ vaultOut: plb(CORE) }));
  });

  it('reference inputs that are not hash-checked, missing, or the node only spent keep the neutral wording', () => {
    // The referenced GlobalState names another core; bytes of another transaction that would name CORE are ignored.
    expectNeutral(verify({ gs: genuineGs(CORE2), forgeWorldBytes: true }));
    expectNeutral(verify({ noReferenceEvidence: true }));
    // Rule a reads the node from a reference input only.
    expectNeutral(verify({ nodeSpent: true }));
  });

  it('two GlobalState NFTs, two nodes, a non-inline node datum, or a malformed GlobalState keep the neutral wording', () => {
    expectNeutral(verify({ extraRef: genuineGs() }));
    expectNeutral(verify({ extraRef: genuineNode() }));
    expectNeutral(verify({ node: out(scriptAddr(REGISTRY), [[`${REGISTRY}${P}`, 1n]], undefined, '77'.repeat(32)) }));
    expectNeutral(verify({ gs: out(scriptAddr(GS_SCRIPT), [[`${G}${GLOBAL_STATE_ASSET_NAME_HEX}`, 1n]], constr(0n, [bytes(CORE)])) }));
    expectNeutral(verify({ node: out(scriptAddr(REGISTRY), [[`${REGISTRY}${P}`, 2n]], nodeDatum(P, G)) }));
  });

  it('a reference input Gero could not resolve, or a GlobalState of quantity 2, keeps the neutral wording (review)', () => {
    const genuine = enter();
    const g = holdings(genuine);
    expect(poolEnterLabel(genuine.tx, g.inputs, g.references, ctx(), views())).toEqual(LABEL);
    // "The only node" and "the only GlobalState" hold only over every reference input: one unseen gives no label.
    expect(poolEnterLabel(genuine.tx, g.inputs, [...g.references, null], ctx(), views())).toBeNull();
    expect(poolEnterLabel(genuine.tx, g.inputs, [null, ...g.references], ctx(), views())).toBeNull();
    expectNeutral(verify({ gs: out(scriptAddr(GS_SCRIPT), [[`${G}${GLOBAL_STATE_ASSET_NAME_HEX}`, 2n]], gsDatum(CORE)) }));
  });

  it('the label itself requires poolEnter.ts to accept the Enter (a pool note that is not mine gets none)', () => {
    const genuine = enter();
    const g = holdings(genuine);
    expect(poolEnterLabel(genuine.tx, g.inputs, g.references, ctx(), views())).toEqual(LABEL);
    const other = poolKeysFromSecrets(0x999n, 0xaaan);
    const foreign = enter({ leafOwner: other.owner });
    const f = holdings(foreign);
    expect(poolEnterLabel(foreign.tx, f.inputs, f.references, ctx(), views())).toBeNull();
    // Without the wallet's pool keys nothing is accepted, so nothing is labelled.
    expect(poolEnterLabel(genuine.tx, g.inputs, g.references, ctx(), [{ key: new Uint8Array(SK0) }])).toBeNull();
    // And through the verifier it is refused outright.
    expect(verify({ leafOwner: other.owner })).toEqual({ ok: false, blocked: 'pool-entry-unverified' });
  });

  it('an entry note of two policies, or an Exit, gets no label', () => {
    expectNeutral(verify({ entryExtra: [`${Q}00`, 1n] }));
    expect(verify({ coreRedeemer: constr(4n, []), noEntry: true })).toEqual({ ok: true, summary: { lines: [] } });
  });

  it('names no pool off the pool networks; mainnet stays refused', async () => {
    // Preview has a registry constant but is not a pool network: even its own registry's node names no pool there.
    const previewRegistry = CIP113_REGISTRY_NODE_POLICY[Network.PREVIEW];
    expect(previewRegistry).toMatch(/^[0-9a-f]{56}$/);
    expectNeutral(verify({ node: out(scriptAddr(previewRegistry), [[`${previewRegistry}${P}`, 1n]], nodeDatum(P, G)) }, ctx({ network: Network.PREVIEW })));
    expectNeutral(verify({}, ctx({ network: Network.PREVIEW })));
    // Mainnet has no registry constant at all (fail closed).
    expect(Object.prototype.hasOwnProperty.call(CIP113_REGISTRY_NODE_POLICY, Network.MAINNET)).toBe(false);
    // Mainnet: never a label from the verifier, and the sign gate refuses the request outright.
    expect(verify({}, ctx({ network: Network.MAINNET }))).not.toMatchObject({ summary: { pool: expect.anything() } });
    const e = enter();
    const chain = chainOf([{ cbor: cborOf(e.source), id: String(e.source.id) }, { cbor: cborOf(e.worldTx), id: String(e.worldTx.id) }]);
    expect(await decideCip113SignEntry(e.evidence.requestTxCbor, ctx({ network: Network.MAINNET }), { indexedHits: () => [], fetchTransactionsCbor: chain }))
      .toEqual({ kind: 'refuse', reason: 'network' });
  });
});

describe('the label from the sign entry to the panel (WP-119)', () => {
  it('the entry resolves the reference inputs from hash-checked rows, and the label follows', async () => {
    const e = enter();
    const calls: string[][] = [];
    const chain = chainOf([{ cbor: cborOf(e.source), id: String(e.source.id) }, { cbor: cborOf(e.worldTx), id: String(e.worldTx.id) }], calls);
    const d = await decideCip113SignEntry(e.evidence.requestTxCbor, ctx(), { indexedHits: () => [], fetchTransactionsCbor: chain });
    expect(d.kind).toBe('relaxed');
    if (d.kind !== 'relaxed') return;
    expect(d.evidence.references?.get(String(e.worldTx.id))).toEqual({ kind: 'tx', hex: cborOf(e.worldTx) });
    // The entry summary keeps its neutral wording; the label comes only after verification.
    expect(JSON.stringify(d.summary)).not.toMatch(/pool/i);
    expect(verifyCip113Transfer(d.evidence, views(), ctx())).toMatchObject({ ok: true, summary: { pool: LABEL } });
  });

  it('a server that answers with another transaction for a reference input gives no label, and no refusal', async () => {
    // The referenced GlobalState names another core; the server's substitute (whose outputs would label) is ignored.
    const e = enter({ gs: genuineGs(CORE2) });
    const forged = (hashes: string[]) => Promise.resolve(hashes.map((h) => ({
      tx_hash: h, cbor: h === String(e.source.id) ? cborOf(e.source) : cborOf(e.decoyTx),
    })));
    const d = await decideCip113SignEntry(e.evidence.requestTxCbor, ctx(), { indexedHits: () => [], fetchTransactionsCbor: forged });
    expect(d.kind).toBe('relaxed');
    if (d.kind !== 'relaxed') return;
    expect(d.evidence.references).toBeUndefined();
    expectNeutral(verifyCip113Transfer(d.evidence, views(), ctx()));
  });

  it('the entry fetches no reference input off the pool networks', async () => {
    const e = enter();
    const calls: string[][] = [];
    const chain = chainOf([{ cbor: cborOf(e.source), id: String(e.source.id) }, { cbor: cborOf(e.worldTx), id: String(e.worldTx.id) }], calls);
    const d = await decideCip113SignEntry(e.evidence.requestTxCbor, ctx({ network: Network.PREVIEW }), { indexedHits: () => [], fetchTransactionsCbor: chain });
    expect(d.kind).toBe('relaxed');
    if (d.kind === 'relaxed') expect(d.evidence.references).toBeUndefined();
    expect(calls.flat()).not.toContain(String(e.worldTx.id));
  });

  it('the panel accepts a verified summary with a well-formed label only', () => {
    const HOLD = 'ab'.repeat(16);
    const lines = [{ policyId: P, plbHash: PLB, delta: '-60' }];
    expect(parseCip113HoldReply({ holdId: HOLD, verifiedSummary: { lines, pool: LABEL } }))
      .toEqual({ kind: 'held', holdId: HOLD, summary: { lines, pool: LABEL } });
    for (const pool of [null, 'x', { policyId: P }, { policyId: 'zz', core: CORE }, { policyId: P, core: CORE.toUpperCase() },
      { policyId: P, core: CORE, extra: 1 }]) {
      expect(parseCip113HoldReply({ holdId: HOLD, verifiedSummary: { lines, pool } }), JSON.stringify(pool)).toEqual({ kind: 'ended' });
    }
    expect(parseCip113HoldReply({ holdId: HOLD, verifiedSummary: { lines, other: LABEL } })).toEqual({ kind: 'ended' });
  });
});
