/**
 * Reading a shielded-pool transaction's withdrawal redeemers the way the ledger binds them (experimental; dApp plan
 * docs/plans/2026-11-13-shielded-pool-experimental.md). A `Reward` redeemer's index points into the body's withdrawals
 * in the LEDGER's canonical order: the map keyed by reward account, every script credential before every key credential
 * (cardano-ledger's derived `Ord` on `Credential`), then by hash bytes; the dApp's backend RedeemerIndexer
 * (`CREDENTIAL_ORDER`) builds exactly this layout. The SDK's iteration order is never used: a body need not be
 * serialised canonically.
 *
 * Pure: no chrome APIs.
 */
import { Cardano } from '@cardano-sdk/core';

export type Constr = { constructor: bigint; fields: { items: Cardano.PlutusData[] } };

/** A Plutus constructor, or null for any other datum. */
export function constrOf(d: Cardano.PlutusData | undefined): Constr | null {
  if (typeof d !== 'object' || d === null || d instanceof Uint8Array) return null;
  const c = d as Partial<Constr>;
  return typeof c.constructor === 'bigint' && Array.isArray(c.fields?.items) ? (c as Constr) : null;
}

/** `Constr index []`: a field-less constructor (the core's own mode redeemers: Join 1, Enter 2, Pay 3, Exit 4). */
export function isUnitConstr(d: Cardano.PlutusData | undefined, index: bigint): boolean {
  const c = constrOf(d);
  return !!c && c.constructor === index && c.fields.items.length === 0;
}

export const bytesHex = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

export interface RewardCred { type: 'script' | 'key'; hash: string }

/** A reward account's credential, or null when it does not parse. */
export function rewardCredential(account: string): RewardCred | null {
  try {
    const cred = Cardano.Address.fromBech32(account).asReward()?.getPaymentCredential();
    if (!cred) return null;
    return { type: cred.type === Cardano.CredentialType.ScriptHash ? 'script' : 'key', hash: String(cred.hash).toLowerCase() };
  } catch {
    return null;
  }
}

/** The ledger's order of reward credentials: scripts first, then keys; by hash bytes within each. */
export function compareRewardCreds(a: RewardCred, b: RewardCred): number {
  if (a.type !== b.type) return a.type === 'script' ? -1 : 1;
  return a.hash < b.hash ? -1 : a.hash > b.hash ? 1 : 0;
}

/** The body's withdrawals in the ledger's order, or null when one does not parse (then nothing is bound: fail closed). */
export function ledgerWithdrawals(tx: Cardano.Tx): RewardCred[] | null {
  const creds: RewardCred[] = [];
  for (const w of tx.body.withdrawals ?? []) {
    const c = rewardCredential(String(w.stakeAddress));
    if (!c) return null;
    if (!creds.some((x) => x.type === c.type && x.hash === c.hash)) creds.push(c);
  }
  return creds.sort(compareRewardCreds);
}

export interface WithdrawalRedeemer { credential: RewardCred; data: Cardano.PlutusData }

/**
 * Every `Reward` redeemer with the withdrawal it belongs to, by the ledger's index rule. Null when a withdrawal does not
 * parse or a redeemer's index is outside the withdrawals (such a transaction cannot be valid; nothing is read from it).
 */
export function withdrawalRedeemers(tx: Cardano.Tx): WithdrawalRedeemer[] | null {
  const creds = ledgerWithdrawals(tx);
  if (!creds) return null;
  const out: WithdrawalRedeemer[] = [];
  for (const r of tx.witness?.redeemers ?? []) {
    if (r.purpose !== Cardano.RedeemerPurpose.withdrawal) continue;
    const credential = creds[r.index];
    if (!credential) return null;
    out.push({ credential, data: r.data });
  }
  return out;
}

/** The redeemer of script `hash`'s own withdrawal, or null when it has none or (impossibly) more than one. */
export function ownWithdrawalRedeemer(rs: readonly WithdrawalRedeemer[], hash: string): Cardano.PlutusData | null {
  const mine = rs.filter((r) => r.credential.type === 'script' && r.credential.hash === hash);
  return mine.length === 1 ? mine[0].data : null;
}

/**
 * The withdrawal redeemers that name `core` in their first field: the mode scripts acting for it. `shaped` are those of
 * the expected mode's shape (Constr 0 and `shape`), `malformed` counts every other one naming the core.
 */
export function modeRedeemersOf(
  rs: readonly WithdrawalRedeemer[],
  core: string,
  shape: (c: Constr) => boolean,
): { shaped: Constr[]; malformed: number } {
  const shaped: Constr[] = [];
  let malformed = 0;
  for (const r of rs) {
    const c = constrOf(r.data);
    const f0 = c?.fields.items[0];
    if (!(f0 instanceof Uint8Array) || bytesHex(f0) !== core) continue;
    if (c!.constructor === 0n && shape(c!)) shaped.push(c!);
    else malformed += 1;
  }
  return { shaped, malformed };
}

const isInt = (x: unknown): x is bigint => typeof x === 'bigint';
const isBytes28 = (x: unknown): x is Uint8Array => x instanceof Uint8Array && x.length === 28;
const isConstr = (x: Cardano.PlutusData | undefined): boolean => constrOf(x) !== null;

/** JoinRedeemer (types.ak): core, gs_index, proof, stake_key, owner, pk_enc_y, expiry, valid_until, member_root_new,
 * kyc, denylist_index, roots_insert. */
export function isJoinShape(c: Constr): boolean {
  const f = c.fields.items;
  return f.length === 12 && isBytes28(f[0]) && isInt(f[1]) && isConstr(f[2]) && isBytes28(f[3])
    && isInt(f[4]) && isInt(f[5]) && isInt(f[6]) && isInt(f[7]) && isInt(f[8]) && isConstr(f[9]) && isInt(f[10]);
}

/** EnterRedeemer (types.ak): core, gs_index, shield, append, leaf, epk_y, ct0, ct1, box, member, valid_until,
 * ledger_root_new, roots_insert. */
export function isEnterShape(c: Constr): boolean {
  const f = c.fields.items;
  return f.length === 13 && isBytes28(f[0]) && isInt(f[1]) && isConstr(f[2]) && isConstr(f[3])
    && isInt(f[4]) && isInt(f[5]) && isInt(f[6]) && isInt(f[7]) && isInt(f[8]) && isConstr(f[9]) && isInt(f[10]) && isInt(f[11]);
}
