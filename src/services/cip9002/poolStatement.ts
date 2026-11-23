/**
 * `cip9002.signPoolSpend(statement)`: what Gero checks before it signs a shielded-pool statement with `ask` (experimental;
 * dApp plan cip-113-private-rwa-tokens docs/plans/2026-11-13-shielded-pool-experimental.md, "Gero", WP-88). Gero never
 * signs a message the page hands it: it computes `m` itself from the statement's openings (pool.mjs registerMessage /
 * spendMessage / exitMessage), and it refuses on any mismatch.
 *
 *  - join {kind, poolId, stakeCred, expiry, validUntil}: stakeCred must be this wallet's own stake key hash as an Int
 *    (type bit 0); pkEncY is Gero's own (recomputed, never taken from the page).
 *  - pay {kind, poolId, validUntil, inputs: [{v, rho, pos}] (1 or 2, owned by this wallet's pool owner),
 *    outputs: [{v, rho, owner, pkEncY, joinTxHash?} × 2]}: input leaves and nullifiers are recomputed (nf2 = 0 for one
 *    input), output leaves too; Σin = Σout and every value < 2^64. An output to another owner needs that owner's Join
 *    transaction, fetched through Gero's own chain provider and kept only under the id its body hashes to: valid
 *    (isValid true), a withdrawal redeemer whose fields 4 and 5 are (owner, pkEncY), and the pool's state output (the
 *    redeemer's core: its address, its NFT named poolId, its datum's field 0 = poolId). That core must have minted the
 *    state NFT in the pool's init transaction (`pool: {initTxHash, seed}`, fetched the same way: valid, spending the seed,
 *    blake2b_224(cbor(seed)) = poolId), so a fake core minting the same name elsewhere is refused. The summary names that Join's
 *    stake key (field 3) as the recipient. Own outputs are change, with Gero's own pkEncY.
 *  - exit {kind, poolId, validUntil, input: {v, rho, pos}, note: {coutY, word, epkY, ct1, pkY}, recipientCred}: the
 *    input is recomputed as for pay; an exit to this wallet's own stake key must open with one of its viewing keys
 *    (pkY its own) to exactly v; any other recipient is shown as is.
 *
 * Positions are not checked (plan: a wrong one only makes the proof fail). Phase A (`prepareStatement`) needs no key and
 * may await the chain; phase B (`verifyAndSignStatement`) is synchronous and runs inside the root-key closure, so `ask`
 * never outlives it.
 *
 * Pure apart from the injected fetcher: no chrome APIs.
 */
import { Cardano, Serialization } from '@cardano-sdk/core';
import { Hash28ByteBase16 } from '@cardano-sdk/crypto';
import { blake2b } from 'blakejs';
import { addressCredentials, type TransactionsCborFetcher } from '@/services/cip9002/cip113SignGate';
import {
  CRED_TYPE_BIT,
  exitMessage,
  joinMessage,
  leafOf,
  nullifierOf,
  payMessage,
  POOL_V_LIMIT,
  signPoolMessage,
  type PoolKeys,
} from '@/services/cip9002/poolKeys';
import { classifyNote } from '@/services/cip9002/cip113NoteOpening';
import {
  constrOf,
  isJoinShape,
  isUnitConstr,
  ledgerWithdrawals,
  modeRedeemersOf,
  ownWithdrawalRedeemer,
  withdrawalRedeemers,
} from '@/services/cip9002/poolTx';
import { FIELD_P, pointFromY } from '@/services/cip9002/confidentialNoteCipher';

/** Why Gero refuses a statement. Fixed vocabulary: it crosses to the page as the error's `info`. */
export type PoolRefusal =
  | 'malformed'
  | 'not-own-stake-key'
  | 'not-own-input'
  | 'unbalanced'
  | 'duplicate-input'
  | 'own-output-key'
  | 'recipient-unverified'
  | 'join-unconfirmed'
  | 'join-failed'
  | 'join-other-pool'
  | 'join-mismatch'
  | 'join-not-join'
  | 'join-decoy'
  | 'join-unsigned'
  | 'pool-unbound'
  | 'pool-seed-mismatch'
  | 'pool-init-unconfirmed'
  | 'pool-init-failed'
  | 'pool-seed-unspent'
  | 'exit-note-unopenable'
  | 'exit-value-mismatch';

export class PoolStatementError extends Error {
  constructor(readonly reason: PoolRefusal) {
    super(reason);
    this.name = 'PoolStatementError';
  }
}

const refuse = (reason: PoolRefusal): never => {
  throw new PoolStatementError(reason);
};

/** An input's opening. `owner`, when the page names one, must be this wallet's pool owner (Gero computes the leaf with
 * its own owner either way). */
export interface PoolNoteOpening { v: bigint; rho: bigint; pos: bigint; owner?: bigint }
export interface PoolOutput { v: bigint; rho: bigint; owner: bigint; pkEncY: bigint; joinTxHash?: string }
export interface ExitNote { coutY: bigint; word: bigint; epkY: bigint; ct1: bigint; pkY: bigint }

/**
 * Where the pool was created (the app takes it from the backend's pool `init`): the transaction that minted the state
 * NFT and the seed it spent, `pool_id = blake2b_224(cbor(seed))`. It ties a recipient's Join to the one real pool
 * (`verifyPoolInit`).
 */
export interface PoolInit { initTxHash: string; seedTxHash: string; seedIndex: number }

interface Common { poolId: bigint; validUntil: bigint; generation: number; pool?: PoolInit }
export type PoolStatement =
  | (Common & { kind: 'join'; stakeCred: bigint; expiry: bigint })
  | (Common & { kind: 'pay'; inputs: PoolNoteOpening[]; outputs: [PoolOutput, PoolOutput] })
  | (Common & { kind: 'exit'; input: PoolNoteOpening; note: ExitNote; recipientCred: bigint });

// ── Parsing ────────────────────────────────────────────────────────────────

const DECIMAL = /^(0|[1-9][0-9]{0,79})$/;
const TX_HASH = /^[0-9a-f]{64}$/;
const HARDENED = 0x80000000;

function decimal(value: unknown, below: bigint): bigint {
  if (typeof value !== 'string' || !DECIMAL.test(value)) return refuse('malformed');
  const x = BigInt(value);
  return x < below ? x : refuse('malformed');
}

function position(value: unknown): bigint {
  if (typeof value === 'number' && Number.isInteger(value) && value >= 0 && value < 2 ** 32) return BigInt(value);
  return decimal(value, 1n << 32n);
}

function record(value: unknown, keys: readonly string[], optional: readonly string[] = []): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return refuse('malformed');
  const r = value as Record<string, unknown>;
  for (const k of Object.keys(r)) if (!keys.includes(k) && !optional.includes(k)) refuse('malformed');
  for (const k of keys) if (!(k in r)) refuse('malformed');
  return r;
}

function opening(value: unknown): PoolNoteOpening {
  const r = record(value, ['v', 'rho', 'pos'], ['owner']);
  const o: PoolNoteOpening = { v: decimal(r['v'], POOL_V_LIMIT), rho: decimal(r['rho'], FIELD_P), pos: position(r['pos']) };
  if (r['owner'] !== undefined) o.owner = decimal(r['owner'], FIELD_P);
  return o;
}

function output(value: unknown): PoolOutput {
  const r = record(value, ['v', 'rho', 'owner', 'pkEncY'], ['joinTxHash']);
  const out: PoolOutput = {
    v: decimal(r['v'], POOL_V_LIMIT),
    rho: decimal(r['rho'], FIELD_P),
    owner: decimal(r['owner'], FIELD_P),
    pkEncY: decimal(r['pkEncY'], FIELD_P),
  };
  if (r['joinTxHash'] !== undefined) {
    const h = r['joinTxHash'];
    if (typeof h !== 'string' || !TX_HASH.test(h)) refuse('malformed');
    out.joinTxHash = h as string;
  }
  return out;
}

const COMMON = ['kind', 'poolId', 'validUntil'];
const OPTIONAL = ['generation', 'accountIndex', 'pool'];
const SEED = /^([0-9a-f]{64})#(0|[1-9][0-9]{0,9})$/;

function poolInit(value: unknown): PoolInit {
  const r = record(value, ['initTxHash', 'seed']);
  const initTxHash = r['initTxHash'];
  if (typeof initTxHash !== 'string' || !TX_HASH.test(initTxHash)) return refuse('malformed');
  const seed = typeof r['seed'] === 'string' ? SEED.exec(r['seed']) : null;
  if (!seed || Number(seed[2]) >= 2 ** 32) return refuse('malformed');
  return { initTxHash, seedTxHash: seed[1], seedIndex: Number(seed[2]) };
}

/** The statement, every field checked for type and range; anything else is `malformed`. */
export function parsePoolStatement(value: unknown): PoolStatement {
  const kind = (typeof value === 'object' && value !== null ? (value as Record<string, unknown>)['kind'] : undefined);
  const keys = kind === 'join' ? [...COMMON, 'stakeCred', 'expiry']
    : kind === 'pay' ? [...COMMON, 'inputs', 'outputs']
      : kind === 'exit' ? [...COMMON, 'input', 'note', 'recipientCred']
        : refuse('malformed');
  const r = record(value, keys, OPTIONAL);
  const generation = r['generation'] === undefined ? 0 : r['generation'];
  if (typeof generation !== 'number' || !Number.isInteger(generation) || generation < 0 || generation >= HARDENED) refuse('malformed');
  if (r['accountIndex'] !== undefined && r['accountIndex'] !== 0) refuse('malformed');
  const common: Common = {
    poolId: decimal(r['poolId'], 1n << 224n),
    validUntil: decimal(r['validUntil'], POOL_V_LIMIT),
    generation: generation as number,
  };
  if (r['pool'] !== undefined) common.pool = poolInit(r['pool']);
  if (kind === 'join') {
    return { ...common, kind, stakeCred: decimal(r['stakeCred'], FIELD_P), expiry: decimal(r['expiry'], POOL_V_LIMIT) };
  }
  if (kind === 'pay') {
    const inputs = r['inputs'];
    const outputs = r['outputs'];
    if (!Array.isArray(inputs) || inputs.length < 1 || inputs.length > 2) refuse('malformed');
    if (!Array.isArray(outputs) || outputs.length !== 2) refuse('malformed');
    return {
      ...common, kind,
      inputs: (inputs as unknown[]).map(opening),
      outputs: [output((outputs as unknown[])[0]), output((outputs as unknown[])[1])],
    };
  }
  const note = record(r['note'], ['coutY', 'word', 'epkY', 'ct1', 'pkY']);
  return {
    ...common, kind: 'exit',
    input: opening(r['input']),
    note: {
      coutY: decimal(note['coutY'], FIELD_P),
      // The packed word: ct0 (64 bits) + sign·2^64.
      word: decimal(note['word'], 1n << 65n),
      epkY: decimal(note['epkY'], FIELD_P),
      ct1: decimal(note['ct1'], FIELD_P),
      pkY: decimal(note['pkY'], FIELD_P),
    },
    // type·2^224 + hash, type 0 (key) or 1 (script).
    recipientCred: decimal(r['recipientCred'], CRED_TYPE_BIT * 2n),
  };
}

// ── Phase A: the recipients' Join transactions ─────────────────────────────

/** A recipient's Join, as Gero read it from chain: the stake key (field 3) its redeemer links (owner, pkEncY) to. */
export interface VerifiedJoin { owner: bigint; pkEncY: bigint; stakeKeyHash: string }

/** The statement, plus every foreign-looking output's verified Join (by output index). */
export interface PreparedStatement { statement: PoolStatement; joins: Map<number, VerifiedJoin> }

const hex = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const hex28 = (x: bigint): string => x.toString(16).padStart(56, '0');

/** Fetch one transaction through Gero's provider, kept only under the id its own body hashes to. */
async function fetchTx(txHash: string, fetch: TransactionsCborFetcher): Promise<Cardano.Tx | null> {
  let rows: unknown;
  try {
    rows = await fetch([txHash]);
  } catch {
    return null;
  }
  if (!Array.isArray(rows)) return null;
  for (const row of rows) {
    const cbor = (row as { cbor?: unknown } | null)?.cbor;
    if (typeof cbor !== 'string' || cbor === '') continue;
    try {
      const tx = Serialization.Transaction.fromCbor(Serialization.TxCBOR(cbor)).toCore();
      if (String(tx.id).toLowerCase() === txHash) return tx;
    } catch {
      // An undecodable row proves nothing.
    }
  }
  return null;
}

/** The output holding the pool's state for `core` and `poolId`: at the core's script address, with the NFT, datum[0] = poolId. */
function hasPoolState(tx: Cardano.Tx, core: string, poolIdHex: string): boolean {
  return tx.body.outputs.some((out) => {
    const creds = addressCredentials(String(out.address));
    if (creds?.payment?.type !== Cardano.CredentialType.ScriptHash || creds.payment.hash !== core || creds.stake) return false;
    if ((out.value?.assets?.get(Cardano.AssetId(core + poolIdHex)) ?? 0n) !== 1n) return false;
    const datum = constrOf(out.datum as Cardano.PlutusData | undefined);
    const id = datum?.fields.items[0];
    return datum?.constructor === 0n && id instanceof Uint8Array && hex(id) === poolIdHex;
  });
}

/**
 * The Join that linked (owner, pkEncY) to a stake key in the pool `poolId`, from the transaction `txHash`: confirmed (on
 * chain) and valid; exactly one of `cores` (the policies that minted the state NFT in the pool's init transaction,
 * `verifyPoolInit`) withdraws in it, and that core's OWN withdrawal redeemer is `Join` (Constr 1 []), found by the
 * ledger's index rule (poolTx.ts); the core holds the pool's state with datum[0] = poolId; EXACTLY ONE withdrawal
 * redeemer names the core in its first field, and it has the JoinRedeemer shape (Constr 0, 12 fields: core, gs_index,
 * proof, stake_key, owner, pk_enc_y, …) — a second one, or a malformed one naming the core, is a decoy (any script can
 * add a withdrawal whose redeemer names someone else's stake key); its stake_key is a required signer; and it names
 * (owner, pkEncY).
 */
export async function verifyJoin(
  txHash: string,
  poolId: bigint,
  owner: bigint,
  pkEncY: bigint,
  fetch: TransactionsCborFetcher,
  cores: ReadonlySet<string>,
): Promise<VerifiedJoin> {
  const tx = await fetchTx(txHash, fetch);
  if (!tx) return refuse('join-unconfirmed');
  if (tx.isValid !== true) return refuse('join-failed');
  const poolIdHex = hex28(poolId);
  const withdrawn = ledgerWithdrawals(tx);
  const rs = withdrawalRedeemers(tx);
  if (!withdrawn || !rs) return refuse('join-other-pool');
  const present = [...cores].filter((c) => withdrawn.some((w) => w.type === 'script' && w.hash === c));
  if (present.length !== 1) return refuse('join-other-pool');
  const core = present[0];
  if (!isUnitConstr(ownWithdrawalRedeemer(rs, core) ?? undefined, 1n)) return refuse('join-not-join');
  if (!hasPoolState(tx, core, poolIdHex)) return refuse('join-other-pool');
  const { shaped, malformed } = modeRedeemersOf(rs, core, isJoinShape);
  if (malformed > 0 || shaped.length > 1) return refuse('join-decoy');
  if (shaped.length === 0) return refuse('join-other-pool');
  const [, , , stakeKey, rOwner, rPkEncY] = shaped[0].fields.items as [unknown, unknown, unknown, Uint8Array, bigint, bigint];
  const stakeKeyHash = hex(stakeKey);
  const signers = (tx.body.requiredExtraSignatures ?? []).map((h) => String(h).toLowerCase());
  if (!signers.includes(stakeKeyHash)) return refuse('join-unsigned');
  if (rOwner !== owner || rPkEncY !== pkEncY) return refuse('join-mismatch');
  return { owner, pkEncY, stakeKeyHash };
}

/**
 * An OutputReference as Aiken's `cbor.serialise` writes it: Constr 0 (tag 121) with an INDEFINITE-length list
 * `d8799f 5820<txid> <uint index> ff` (lib/pool/core.ak mint_ok hashes exactly these bytes).
 */
export function seedCbor(seedTxHash: string, seedIndex: number): Uint8Array {
  if (!TX_HASH.test(seedTxHash) || !Number.isInteger(seedIndex) || seedIndex < 0 || seedIndex >= 2 ** 32) {
    throw new Error('bad seed');
  }
  const i = seedIndex;
  const uint = i < 24 ? [i] : i < 0x100 ? [0x18, i] : i < 0x10000 ? [0x19, i >> 8, i & 0xff]
    : [0x1a, (i >>> 24) & 0xff, (i >>> 16) & 0xff, (i >>> 8) & 0xff, i & 0xff];
  return Uint8Array.from([0xd8, 0x79, 0x9f, 0x58, 0x20, ...Buffer.from(seedTxHash, 'hex'), ...uint, 0xff]);
}

/** pool_id = blake2b_224(cbor(seed)), as hex. */
export function poolIdOfSeed(seedTxHash: string, seedIndex: number): string {
  return hex(blake2b(seedCbor(seedTxHash, seedIndex), undefined, 28));
}

/**
 * The pool's creation, read through Gero's own provider: `seed` hashes to poolId, the init transaction is on chain
 * (hash-checked), valid, and spends `seed`. Returns the policies that mint exactly +1 of `policy ‖ poolId` in it: the
 * real core is among them, and a fake core that mints the same name elsewhere is not (the seed can be spent once).
 */
export async function verifyPoolInit(pool: PoolInit, poolId: bigint, fetch: TransactionsCborFetcher): Promise<Set<string>> {
  const poolIdHex = hex28(poolId);
  if (poolIdOfSeed(pool.seedTxHash, pool.seedIndex) !== poolIdHex) return refuse('pool-seed-mismatch');
  const tx = await fetchTx(pool.initTxHash, fetch);
  if (!tx) return refuse('pool-init-unconfirmed');
  if (tx.isValid !== true) return refuse('pool-init-failed');
  const spendsSeed = tx.body.inputs.some((i) => String(i.txId).toLowerCase() === pool.seedTxHash && i.index === pool.seedIndex);
  if (!spendsSeed) return refuse('pool-seed-unspent');
  const cores = new Set<string>();
  for (const [unit, quantity] of tx.body.mint ?? []) {
    const id = String(unit).toLowerCase();
    if (id.length === 112 && id.slice(56) === poolIdHex && quantity === 1n) cores.add(id.slice(0, 56));
  }
  return cores;
}

/** Phase A: parse, and verify the Join of every pay output that names one. No key is needed. */
export async function prepareStatement(value: unknown, fetch: TransactionsCborFetcher): Promise<PreparedStatement> {
  return prepareParsedStatement(parsePoolStatement(value), fetch);
}

/** Phase A for an already parsed statement (the request flow checks the grant in between, so an unconsented site
 * makes Gero fetch nothing). */
export async function prepareParsedStatement(statement: PoolStatement, fetch: TransactionsCborFetcher): Promise<PreparedStatement> {
  const joins = new Map<number, VerifiedJoin>();
  if (statement.kind === 'pay' && statement.outputs.some((out) => out.joinTxHash)) {
    // A Join is only as good as its pool: no init, no recipient.
    if (!statement.pool) return refuse('pool-unbound');
    const cores = await verifyPoolInit(statement.pool, statement.poolId, fetch);
    for (const [i, out] of statement.outputs.entries()) {
      if (out.joinTxHash) joins.set(i, await verifyJoin(out.joinTxHash, statement.poolId, out.owner, out.pkEncY, fetch, cores));
    }
  }
  return { statement, joins };
}

// ── Phase B: verify against the wallet's keys, compute m, sign ─────────────

/** What the confirmation panel shows: computed by Gero, strings only. */
export type PoolSpendSummary =
  | { kind: 'join'; poolId: string; expiry: string; validUntil: string }
  | { kind: 'pay'; poolId: string; validUntil: string; lines: PoolPayLine[] }
  | { kind: 'exit'; poolId: string; validUntil: string; v: string; own: boolean; recipient: string };

export type PoolPayLine = { to: 'recipient'; v: string; recipient: string } | { to: 'change'; v: string };

export interface PoolSignContext {
  /** blake2b-224 of this account's stake key, lowercase hex. */
  ownStakeKeyHash: string | null;
  /** The wallet's own networkId (stake addresses are shown for it). */
  networkId: Cardano.NetworkId;
  /**
   * The exit note's value under this wallet's viewing key whose public key's y is `pkY`, or null when no viewing key of
   * the wallet has that y or the note does not open (commitment, range or key). Synchronous.
   */
  openOwnExitNote(note: ExitNote): bigint | null;
}

export interface PoolSignResult {
  summary: PoolSpendSummary;
  m: bigint;
  signature: { rX: string; rY: string; s: string };
}

function stakeAddress(type: 'key' | 'script', hashHex: string, networkId: Cardano.NetworkId): string {
  return Cardano.RewardAddress.fromCredentials(networkId, {
    type: type === 'key' ? Cardano.CredentialType.KeyHash : Cardano.CredentialType.ScriptHash,
    hash: Hash28ByteBase16(hashHex),
  }).toAddress().toBech32();
}

const ownStakeInt = (ctx: PoolSignContext): bigint | null =>
  typeof ctx.ownStakeKeyHash === 'string' && /^[0-9a-f]{56}$/.test(ctx.ownStakeKeyHash) ? BigInt('0x' + ctx.ownStakeKeyHash) : null;

/** An input the wallet's own pool owner holds: its leaf and nullifier. */
function ownInput(o: PoolNoteOpening, keys: PoolKeys): { leaf: bigint; nf: bigint } {
  if (o.owner !== undefined && o.owner !== keys.owner) refuse('not-own-input');
  const leaf = leafOf(o.v, keys.owner, o.rho);
  return { leaf, nf: nullifierOf(keys.nk, leaf, o.pos) };
}

/**
 * Phase B: every check that needs the wallet's keys, then `m` and the signature. Synchronous; throws
 * PoolStatementError on a refusal.
 */
export function verifyAndSignStatement(prepared: PreparedStatement, keys: PoolKeys, ctx: PoolSignContext): PoolSignResult {
  const { summary, m } = verifyStatement(prepared, keys, ctx);
  const sig = signPoolMessage(keys, m);
  return { summary, m, signature: { rX: sig.rX.toString(), rY: sig.rY.toString(), s: sig.s.toString() } };
}

/** The checks and `m` without signing (the specs drive this directly). */
export function verifyStatement(prepared: PreparedStatement, keys: PoolKeys, ctx: PoolSignContext): { summary: PoolSpendSummary; m: bigint } {
  const s = prepared.statement;
  const poolId = hex28(s.poolId);
  const validUntil = s.validUntil.toString();

  if (s.kind === 'join') {
    const own = ownStakeInt(ctx);
    if (own === null || s.stakeCred !== own) refuse('not-own-stake-key');
    const m = joinMessage({ poolId: s.poolId, stakeCred: s.stakeCred, pkEncY: keys.pkEncY, expiry: s.expiry, validUntil: s.validUntil });
    return { m, summary: { kind: 'join', poolId, expiry: s.expiry.toString(), validUntil } };
  }

  if (s.kind === 'pay') {
    // Input 2 is active exactly when its value is non-zero (the circuit's rule), so a second input of 0 is refused.
    if (s.inputs.length === 2 && s.inputs[1].v === 0n) refuse('malformed');
    const ins = s.inputs.map((o) => ownInput(o, keys));
    if (ins.length === 2 && ins[0].nf === ins[1].nf) refuse('duplicate-input');
    const totalIn = s.inputs.reduce((a, o) => a + o.v, 0n);
    const totalOut = s.outputs.reduce((a, o) => a + o.v, 0n);
    if (totalIn !== totalOut) refuse('unbalanced');
    const lines: PoolPayLine[] = s.outputs.map((o, i) => {
      if (o.owner === keys.owner) {
        if (o.pkEncY !== keys.pkEncY) refuse('own-output-key');
        return { to: 'change', v: o.v.toString() };
      }
      const join = prepared.joins.get(i);
      if (!join || join.owner !== o.owner || join.pkEncY !== o.pkEncY) return refuse('recipient-unverified');
      return { to: 'recipient', v: o.v.toString(), recipient: stakeAddress('key', join.stakeKeyHash, ctx.networkId) };
    });
    const m = payMessage({
      poolId: s.poolId,
      nf1: ins[0].nf,
      nf2: ins.length === 2 ? ins[1].nf : 0n,
      leaf1: leafOf(s.outputs[0].v, s.outputs[0].owner, s.outputs[0].rho),
      leaf2: leafOf(s.outputs[1].v, s.outputs[1].owner, s.outputs[1].rho),
      validUntil: s.validUntil,
    });
    return { m, summary: { kind: 'pay', poolId, validUntil, lines } };
  }

  const { nf } = ownInput(s.input, keys);
  const isScript = s.recipientCred >= CRED_TYPE_BIT;
  const hash = hex28(isScript ? s.recipientCred - CRED_TYPE_BIT : s.recipientCred);
  const own = !isScript && ownStakeInt(ctx) !== null && s.recipientCred === ownStakeInt(ctx);
  if (own) {
    const opened = ctx.openOwnExitNote(s.note);
    if (opened === null) refuse('exit-note-unopenable');
    if (opened !== s.input.v) refuse('exit-value-mismatch');
  }
  const m = exitMessage({ poolId: s.poolId, nf, ...s.note, recipientCred: s.recipientCred, validUntil: s.validUntil });
  return {
    m,
    summary: {
      kind: 'exit', poolId, validUntil, v: s.input.v.toString(), own,
      recipient: stakeAddress(isScript ? 'script' : 'key', hash, ctx.networkId),
    },
  };
}

// ── Opening an exit note ───────────────────────────────────────────────────

const toBE = (x: bigint, n: number): Uint8Array => {
  const out = new Uint8Array(n);
  for (let i = n - 1; i >= 0; i--) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
};

/**
 * The exit note as the v3 balancing-form datum the chain gets (Constr 0 [C, Epk.y, Ct0 ‖ Ct1]): C.x is recovered from
 * C.y and the sign bit the word carries, so the existing opening (cip113NoteOpening.ts#classifyNote/openNote) checks it
 * byte for byte. Null when C.y is not a usable point or the word's sign is not 0 or 1.
 */
export function exitNoteDatum(note: ExitNote): Uint8Array | null {
  const sign = note.word >> 64n;
  if (sign > 1n) return null;
  const C = pointFromY(note.coutY);
  if (!C) return null;
  let x = C.toAffine().x;
  if ((x & 1n) !== sign) x = (FIELD_P - x) % FIELD_P;
  const commitment = new Uint8Array(64);
  commitment.set(toBE(x, 32), 0);
  commitment.set(toBE(note.coutY, 32), 32);
  const ciphertext = new Uint8Array(40);
  ciphertext.set(toBE(note.word & ((1n << 64n) - 1n), 8), 0);
  ciphertext.set(toBE(note.ct1, 32), 8);
  // CBOR: tag 121 (Constr 0), array of 3 byte strings.
  const bytes = (b: Uint8Array) => [0x58, b.length, ...b];
  return Uint8Array.from([0xd8, 0x79, 0x83, ...bytes(commitment), ...bytes(toBE(note.epkY, 32)), ...bytes(ciphertext)]);
}

/** The classified exit note, or null (then it cannot be opened). */
export function classifyExitNote(note: ExitNote) {
  const datum = exitNoteDatum(note);
  if (!datum) return null;
  const c = classifyNote(datum);
  return c && c.format === 'v3' && c.ciphertext.length === 40 ? c : null;
}
