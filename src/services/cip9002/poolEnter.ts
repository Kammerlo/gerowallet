/**
 * The shielded pool's Enter, checked before Gero signs it (experimental; dApp plan
 * docs/plans/2026-11-13-shielded-pool-experimental.md; review finding 2). pool_shield carries no owner signature, so
 * a site could make the user's entry note someone else's pool note. A refusal rule only: by itself it names no pool
 * (any always-succeeds script could pass it, so the summary keeps its neutral wording for a script owner). The pool
 * label ("the pool of token X") is poolLabel.ts's, which requires this rule AND the token's own registry node and
 * GlobalState naming the core (production path, WP-119). Whenever a transaction has a PLB output
 * owned by a script that withdraws in the same transaction, on a pool network, Gero signs only when:
 *  (i)   exactly one such script (the core) withdraws, and its OWN withdrawal redeemer, bound by the ledger's index rule
 *        (poolTx.ts), is `Enter` (Constr 2 []);
 *  (ii)  EXACTLY ONE withdrawal redeemer names the core in its first field, with the EnterRedeemer shape (Constr 0,
 *        13 fields), and no malformed one names it;
 *  (iii) that redeemer's pool note opens with one of the wallet's pool keys exactly as pool.mjs `openLeaf`
 *        (S = ivk·Epk; (_, k0, k1) = Poseidon(DS.ct, S.y, Epk.y); v = (ct0 − (k0 mod 2^64)) mod 2^64; ρ = ct1 − k1 mod p),
 *        its leaf is H3(leaf; v, the wallet's own owner, ρ), and v is the entry note's own opened value;
 *  (iv)  exactly one PLB input is not the vault (a PLB input owned by the core), and it is this wallet's note.
 * An Exit re-creates the vault the same way, so the rule applies to it too: a core redeemer `Exit` (Constr 4 []) is
 * accepted only when the transaction spends no PLB input but the vault (no note of the user goes in). Anything else is
 * refused.
 *
 * Pure: no chrome APIs. The pool keys come from the hold path's root-key closure (cip113RelaxedSign.ts `SkView.pool`).
 */
import { Cardano } from '@cardano-sdk/core';
import { addressCredentials, type Cip113SignContext } from '@/services/cip9002/cip113SignGate';
import { classifyNote, openNote } from '@/services/cip9002/cip113NoteOpening';
import { FIELD_P, pointFromY, poseidonPermute } from '@/services/cip9002/confidentialNoteCipher';
import { isPoolNetwork, leafOf, POOL_DS } from '@/services/cip9002/poolKeys';
import { isEnterShape, isUnitConstr, ledgerWithdrawals, modeRedeemersOf, ownWithdrawalRedeemer, withdrawalRedeemers } from '@/services/cip9002/poolTx';

/** The pool keys of one generation that opening an Enter needs (never `ask`). */
export interface PoolViewKeys { owner: bigint; ivk: bigint }

/** A spent input as the verifier resolved it from hash-checked bytes. */
export interface ResolvedHolding { output: Cardano.TxOut; datum: Uint8Array | null }

export interface PoolEntryKey { key: Uint8Array; pool?: PoolViewKeys }

const M64 = (1n << 64n) - 1n;
const mod = (x: bigint) => ((x % FIELD_P) + FIELD_P) % FIELD_P;

/** pool.mjs openLeaf: the pool note (v, ρ) under `ivk`, or null when Epk is not a usable key. */
export function openPoolLeaf(ivk: bigint, epkY: bigint, ct0: bigint, ct1: bigint): { v: bigint; rho: bigint } | null {
  const epk = pointFromY(epkY);
  if (!epk) return null;
  const S = epk.multiply(ivk).toAffine();
  const [, k0, k1] = poseidonPermute([POOL_DS.ct, S.y, epkY]);
  return { v: (ct0 - (k0 & M64)) & M64, rho: mod(ct1 - k1) };
}

interface PlbHolding { holding: ResolvedHolding; stake: { type: 'script' | 'key'; hash: string } | null }

function plbOf(address: string, ctx: Cip113SignContext): { stake: { type: 'script' | 'key'; hash: string } | null } | null {
  const creds = addressCredentials(address);
  const payment = creds?.payment;
  if (payment?.type !== Cardano.CredentialType.ScriptHash || !ctx.plbHashes.has(payment.hash)) return null;
  const stake = creds?.stake;
  return { stake: stake ? { type: stake.type === Cardano.CredentialType.ScriptHash ? 'script' : 'key', hash: String(stake.hash) } : null };
}

/** The scripts the rule applies to: PLB output owners that withdraw in the same transaction. */
function poolCores(request: Cardano.Tx, ctx: Cip113SignContext, withdrawnScripts: ReadonlySet<string>): Set<string> {
  const cores = new Set<string>();
  for (const out of request.body.outputs) {
    const plb = plbOf(String(out.address), ctx);
    if (plb?.stake?.type === 'script' && withdrawnScripts.has(plb.stake.hash)) cores.add(plb.stake.hash);
  }
  return cores;
}

/**
 * The parts of an Enter the pool label (poolLabel.ts) names: the core (the one withdrawing script that owns a PLB output,
 * whose own redeemer is `Enter`) and the one PLB input that is not the vault (the entry note). Null for anything else.
 * Shape only: whether the Enter is acceptable is `poolEntryRefusal`'s answer, which the label requires as well.
 */
export function poolEnterParts(
  request: Cardano.Tx,
  inputs: readonly ResolvedHolding[],
  ctx: Cip113SignContext,
): { core: string; entry: ResolvedHolding } | null {
  const withdrawn = ledgerWithdrawals(request);
  if (!withdrawn) return null;
  const cores = poolCores(request, ctx, new Set(withdrawn.filter((w) => w.type === 'script').map((w) => w.hash)));
  if (cores.size !== 1) return null;
  const [core] = [...cores];
  const rs = withdrawalRedeemers(request);
  if (!rs || !isUnitConstr(ownWithdrawalRedeemer(rs, core) ?? undefined, 2n)) return null;
  const entries = inputs.filter((holding) => {
    const plb = plbOf(String(holding.output.address), ctx);
    return plb !== null && !(plb.stake?.type === 'script' && plb.stake.hash === core);
  });
  return entries.length === 1 ? { core, entry: entries[0] } : null;
}

export type PoolEntryRefusal = 'pool-entry-unverified';

/**
 * Null when the transaction has no PLB output owned by a withdrawing script (the rule does not apply), or when it is one the rules above
 * accept; 'pool-entry-unverified' otherwise. `inputs` are the request's inputs in body order, resolved from evidence.
 */
export function poolEntryRefusal(
  request: Cardano.Tx,
  inputs: readonly ResolvedHolding[],
  ctx: Cip113SignContext,
  keys: readonly PoolEntryKey[],
): PoolEntryRefusal | null {
  if (!isPoolNetwork(ctx.network)) return null;
  const withdrawn = ledgerWithdrawals(request);
  // An unreadable withdrawal list binds nothing; the gate refuses non-script withdrawals before this anyway.
  const scripts = new Set((withdrawn ?? []).filter((w) => w.type === 'script').map((w) => w.hash));
  if (!withdrawn) {
    const anyScriptOwned = request.body.outputs.some((o) => plbOf(String(o.address), ctx)?.stake?.type === 'script');
    return anyScriptOwned ? 'pool-entry-unverified' : null;
  }
  const cores = poolCores(request, ctx, scripts);
  if (cores.size === 0) return null;
  const refused: PoolEntryRefusal = 'pool-entry-unverified';
  if (cores.size !== 1) return refused;
  const [core] = [...cores];
  const rs = withdrawalRedeemers(request);
  if (!rs) return refused;
  const own = ownWithdrawalRedeemer(rs, core) ?? undefined;

  const plbInputs: PlbHolding[] = [];
  for (const holding of inputs) {
    const plb = plbOf(String(holding.output.address), ctx);
    if (plb) plbInputs.push({ holding, stake: plb.stake });
  }
  const isVault = (h: PlbHolding) => h.stake?.type === 'script' && h.stake.hash === core;
  const entries = plbInputs.filter((h) => !isVault(h));

  // An Exit: the vault goes out; nothing of the user's goes in.
  if (isUnitConstr(own, 4n)) return entries.length === 0 ? null : refused;

  // (i) the core runs as Enter.
  if (!isUnitConstr(own, 2n)) return refused;
  // (ii) exactly one Enter redeemer for the core, and nothing malformed naming it.
  const { shaped, malformed } = modeRedeemersOf(rs, core, isEnterShape);
  if (malformed > 0 || shaped.length !== 1) return refused;
  const f = shaped[0].fields.items as bigint[];
  const [leaf, epkY, ct0, ct1] = [f[4], f[5], f[6], f[7]];

  // (iv) exactly one entry note, and it is this wallet's.
  if (entries.length !== 1) return refused;
  const entry = entries[0];
  const ownStake = entry.stake?.type === 'key'
    && ((!!ctx.ownStakeKeyHash && entry.stake.hash === ctx.ownStakeKeyHash) || ctx.ownPaymentKeyHashes.has(entry.stake.hash));
  if (!ownStake || !entry.holding.datum) return refused;
  const note = classifyNote(entry.holding.datum);
  if (!note) return refused;
  let entryValue: bigint | null = null;
  for (const k of keys) {
    const opened = openNote(note, k.key);
    if (opened.kind === 'opened') {
      entryValue = opened.v;
      break;
    }
  }
  if (entryValue === null) return refused;

  // (iii) the pool note is the wallet's own, of exactly the entry note's value.
  for (const k of keys) {
    if (!k.pool) continue;
    const opened = openPoolLeaf(k.pool.ivk, epkY, ct0, ct1);
    if (opened && opened.v === entryValue && leafOf(opened.v, k.pool.owner, opened.rho) === leaf) return null;
  }
  return refused;
}
