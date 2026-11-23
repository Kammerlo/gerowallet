/**
 * The relaxed CIP-113 signTx flow, from the password to the dApp's answer (plan
 * 2026-10-16, invariants 1-5, 18, 19): verify → hold → release → wipe.
 *
 *  1. The side panel sends `CIP113_SIGN_HOLD {password, approvalId, pendingId}` and
 *     nothing else that matters: the tx is the approved request's own CBOR (the
 *     approval's evidence), the UTxOs and key set are the background wallet's.
 *  2. `holdFor` checks that `pendingId` is the live pending signTx carrying `approvalId`,
 *     has WalletBg re-check the rule and decrypt, then (only with the right password)
 *     spends the approval, derives the viewing keys of generation 0 plus every generation
 *     granted to this origin (at most 4), runs the verifier, wipes the keys, and on
 *     success signs and HOLDS the witness set. The panel gets `{holdId, verifiedSummary}`
 *     or `{blocked}`, never witnesses.
 *  3. When the user presses Sign, the panel answers the dApp's own signTx closure with
 *     `{holdId}`; the closure calls `release`, which takes the hold (deleting it first),
 *     checks the binding and expiry, runs the side effects (Nexus co-sign merge,
 *     `recordOwnSignedTx`) and only then returns the witnesses.
 *  4. Every other exit wipes the hold and answers the dApp exactly as a decline does.
 *
 * Chrome-free, like services/cip9001/encryptionKeysRequest.ts: everything is injected, so the rules
 * are unit tested (cip113RelaxedSign.spec.ts). Holds live in this object only: a worker
 * restart has none, and no witness can be released after it.
 *
 * No secret is logged, stored or returned (inv. 19): the password goes to WalletBg only,
 * the viewing keys are zeroed in `finally`, and panel errors are a fixed vocabulary.
 */
import { VIEWING_PURPOSE } from '@/services/cip9001/encryptionKeys';
import { Cardano, Serialization } from '@cardano-sdk/core';
import { APIError, CIP113_SIGN_REFUSAL_MESSAGE } from '@/chrome/config';
import type { Cip113SignAuthorizations, Cip113SignEvidence } from '@/services/cip9002/cip113SignGate';

/** A hold outlives neither its approval nor three minutes. */
export const CIP113_HOLD_TTL_MS = 3 * 60 * 1000;

/** Generation 0 plus at most three granted generations (inv. 10). */
export const CIP113_MAX_VIEWING_GENERATIONS = 4;

/** What the dApp gets when a hold is wiped: the same error a user decline produces. */
export const CIP113_DECLINE_ERROR = 'user_rejected';

/** Panel error vocabulary for CIP113_SIGN_HOLD. Never a raw error message. */
export const CIP113_HOLD_WRONG_PASSWORD = 'Wrong password';
export const CIP113_HOLD_REFUSED = CIP113_SIGN_REFUSAL_MESSAGE;

const WRONG_PASSWORD = 'Wrong password';

export interface SkView {
  generation: number;
  /** Jubjub viewing scalar (32 bytes, big-endian). Zeroed by the controller once the verifier returns. */
  key: Uint8Array;
  /** The shielded pool's keys of this generation (owner, ivk; never ask), when the key provider has them (poolEnter.ts). */
  pool?: { owner: bigint; ivk: bigint };
}

export type VerifierResult<S = unknown> = { ok: true; summary: S } | { ok: false; blocked: string };

/** WP-4 supplies the real one (cip113VerifiedSummary.ts). Must be synchronous and pure. */
export type Verifier<S = unknown> = (evidence: Cip113SignEvidence, skViews: readonly SkView[]) => VerifierResult<S>;

/** What WalletBg hands the controller once the password has decrypted the root key. */
export interface HoldPathKeys {
  /** A fresh copy of the role-6 viewing scalar for `generation` (account 0). The caller wipes it. */
  viewingKey(generation: number): Uint8Array;
  /** The shielded pool's (owner, ivk) for `generation` (account 0), from the same role-6 material; never ask. */
  poolKeys?(generation: number): { owner: bigint; ivk: bigint };
}

/** Runs after decryption; true means "sign now", false means "sign nothing". */
export type HoldPathAuthorize = (keys: HoldPathKeys) => Promise<boolean>;

/** WalletBg throws this when `authorize` answered false: nothing was signed. */
export class Cip113HoldNotSigned extends Error {
  constructor() {
    super('CIP-113: hold path declined to sign');
    this.name = 'Cip113HoldNotSigned';
  }
}

/** The fields of a `pendingDAppRequests` entry the controller reads (background.ts). */
export interface PendingSignTxEntry {
  method: string;
  payload: unknown;
  tabId: number;
  walletId?: string;
}

export interface RelaxedSignDeps {
  /** Lookup in `pendingDAppRequests`. */
  pending(pendingId: string): PendingSignTxEntry | undefined;
  authorizations: Pick<Cip113SignAuthorizations, 'evidenceFor' | 'consumeForHold'>;
  /** Id of the wallet that would sign (`walletManager.getWallet().id`), or null. */
  activeWalletId(): number | null;
  /**
   * `WalletBg.signHoldPath` of wallet `walletId`: re-checks the rule and decrypts (a wrong
   * password throws before `authorize`), calls `authorize`, then signs with the
   * background-held UTxOs and key set, or throws `Cip113HoldNotSigned`.
   */
  signHoldPath(walletId: number, password: string, tx: Cardano.Tx, authorize: HoldPathAuthorize): Promise<{ witnesses: string }>;
  /** Viewing-key generations granted to this origin (confidentialViewingGrants.ts). */
  grantedGenerations(walletId: number, origin: string): Promise<readonly number[]>;
  verifier: Verifier;
  /** Settle the pending entry (resolve and delete). A no-op when it is gone. */
  reply(pendingId: string, payload: { error: string }): void;
  sideEffects: {
    /** Nexus collateral co-sign merge; throws when a lent ref cannot be co-signed. */
    nexusMerge(txCbor: string, tx: Cardano.Tx, witnesses: string): Promise<string>;
    /** ownSignedOutputs.ts, for the wallet that signed. Must not throw. */
    recordOwnSignedTx(walletId: number, txCbor: string, txId: string): Promise<void>;
  };
  now(): number;
  /** 128 random bits, hex. */
  randomId?(): string;
  /** Defaults to setTimeout. Returns a cancel function. */
  setTimer?(fn: () => void, ms: number): () => void;
}

export type HoldReply =
  | { holdId: string; verifiedSummary: unknown }
  | { blocked: string }
  | { error: string };

/** What the dApp's signTx closure knows about its own request. */
export interface ReleaseBinding {
  txId: string;
  walletId: number;
  origin: string;
  approvalId: string;
  pendingId: string;
}

/**
 * `declined`: the hold expired before Sign reached it, which the dApp hears exactly as a
 * decline. Any other failure (unknown hold, wrong binding, co-sign failure) is Refused.
 */
export type Cip113ReleaseResult = { ok: true; witnesses: string } | { ok: false; declined?: true };

/**
 * What the dApp's signTx closure answers for a release result. A decline in the panel
 * reaches the dApp as `{ error: 'user_rejected' }` (sendToMiniGero rejects with that
 * message and both reply sites pass it on), so an expired hold answers the same.
 */
export function cip113ReleaseAnswer(released: Cip113ReleaseResult):
  | { data: string }
  | { error: string }
  | { error: { code: number; info: string } } {
  if (released.ok === true) return { data: released.witnesses };
  if ('declined' in released && released.declined === true) return { error: CIP113_DECLINE_ERROR };
  return { error: { code: APIError.Refused.code, info: CIP113_SIGN_REFUSAL_MESSAGE } };
}

/** A hold or a block, as the wipe predicates see it (never the witnesses). */
export interface HoldRecordView {
  kind: 'hold' | 'blocked' | 'in-flight';
  pendingId: string;
  txId: string;
  walletId: number;
  origin: string;
  approvalId: string;
  tabId: number;
  expiresAt: number;
}

interface HoldRecord extends HoldRecordView {
  holdId?: string;
  witnesses?: string;
  txCbor?: string;
  tx?: Cardano.Tx;
  cancelTimer?: () => void;
  /** In-flight only: set by a wipe, so the hold is never created. */
  cancelled?: boolean;
}

const isIndex = (g: unknown): g is number =>
  typeof g === 'number' && Number.isInteger(g) && g >= 0 && g < 0x80000000;

/** {0} ∪ granted, ascending, at most CIP113_MAX_VIEWING_GENERATIONS. */
function viewingGenerations(granted: readonly unknown[]): number[] {
  const set = new Set<number>([0]);
  for (const g of granted) if (isIndex(g)) set.add(g);
  return [...set].sort((a, b) => a - b).slice(0, CIP113_MAX_VIEWING_GENERATIONS);
}

/**
 * Generations of the viewing grants for this wallet and exact origin, on
 * account 0 (the only account a Gero wallet has). Unsorted duplicates are fine.
 */
export function generationsFromGrants(grants: readonly unknown[], walletId: number, origin: string): number[] {
  const out = new Set<number>();
  for (const g of grants) {
    // Only the CIP-113 notes' key (viewing, account 0) counts; a grant for any other purpose or account
    // opens no note.
    const grant = g as { walletId?: unknown; origin?: unknown; purpose?: unknown; accountIndex?: unknown; generation?: unknown } | null;
    if (!grant || grant.walletId !== String(walletId) || grant.origin !== origin) continue;
    if (grant.purpose !== VIEWING_PURPOSE || grant.accountIndex !== 0) continue;
    if (isIndex(grant.generation)) out.add(grant.generation);
  }
  return [...out].sort((a, b) => a - b);
}

function defaultRandomId(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function defaultTimer(fn: () => void, ms: number): () => void {
  const handle = setTimeout(fn, Math.max(0, ms));
  return () => clearTimeout(handle);
}

const isWrongPassword = (e: unknown): boolean =>
  e === WRONG_PASSWORD || (e instanceof Error && e.message === WRONG_PASSWORD);

const refused = (): HoldReply => ({ error: CIP113_HOLD_REFUSED });

export class Cip113RelaxedSign {
  /** pendingId -> hold, block, or an in-flight holdFor. Memory only. */
  private readonly records = new Map<string, HoldRecord>();
  private readonly randomId: () => string;
  private readonly setTimer: (fn: () => void, ms: number) => () => void;

  constructor(private readonly deps: RelaxedSignDeps) {
    this.randomId = deps.randomId ?? defaultRandomId;
    this.setTimer = deps.setTimer ?? defaultTimer;
  }

  /** CIP113_SIGN_HOLD. Never returns witnesses. Never throws. */
  async holdFor(request: unknown): Promise<HoldReply> {
    const req = (typeof request === 'object' && request !== null ? request : {}) as Record<string, unknown>;
    const { password, approvalId, pendingId } = req;
    if (typeof password !== 'string' || password === '' || typeof approvalId !== 'string' || typeof pendingId !== 'string') {
      return refused();
    }

    // 1. pendingId names a live pending signTx whose payload carries this approval id.
    const entry = this.deps.pending(pendingId);
    if (!entry || entry.method !== 'signTx') return refused();
    const payload = (typeof entry.payload === 'object' && entry.payload !== null ? entry.payload : {}) as {
      cip113ApprovalId?: unknown; website?: unknown; cip113?: { txId?: unknown } | null;
    };
    if (payload.cip113ApprovalId !== approvalId) return refused();
    const txId = payload.cip113?.txId;
    const origin = payload.website;
    if (typeof txId !== 'string' || typeof origin !== 'string') return refused();
    if (this.records.has(pendingId)) return refused();

    const walletId = this.deps.activeWalletId();
    if (walletId === null) return refused();
    // The request was issued against the wallet that would sign it.
    // (`loggedWallet.id` is typed string but may be numeric at runtime: compare as strings.)
    if (entry.walletId !== undefined && entry.walletId !== null && String(entry.walletId) !== String(walletId)) return refused();

    // The tx comes from the approval's evidence, never from the panel.
    const evidence = this.deps.authorizations.evidenceFor(txId, walletId, origin, approvalId);
    if (!evidence) return refused();
    let tx: Cardano.Tx;
    try {
      tx = Serialization.Transaction.fromCbor(Serialization.TxCBOR(evidence.requestTxCbor)).toCore();
    } catch {
      return refused();
    }
    if (String(tx.id).toLowerCase() !== txId.toLowerCase()) return refused();

    // Registered before the first await, so a wipe from here on (lock, switch, disconnect,
    // decline) cancels this attempt and no hold is created after it.
    const record: HoldRecord = {
      kind: 'in-flight', pendingId, txId: txId.toLowerCase(), walletId, origin, approvalId, tabId: entry.tabId, expiresAt: Infinity,
    };
    this.records.set(pendingId, record);

    let granted: readonly unknown[] = [];
    try {
      granted = await this.deps.grantedGenerations(walletId, origin);
    } catch {
      // An unreadable grant store means generation 0 only: fewer keys can only block.
    }
    const generations = viewingGenerations(Array.isArray(granted) ? granted : []);
    if (record.cancelled) return refused();

    let consumed: { expiresAt: number; evidence: Cip113SignEvidence } | null = null;
    let decision: VerifierResult | null = null;
    let witnesses: string;
    // Set once the password has proved right and the approval is being spent. From then
    // on the request cannot be held again, so any failure must answer it (as a decline)
    // rather than leave an unsignable prompt parked: unless a wipe already answered it or
    // the request has settled.
    let spending = false;
    const abandon = (): HoldReply => {
      if (spending && !record.cancelled && this.deps.pending(pendingId)) {
        this.deps.reply(pendingId, { error: CIP113_DECLINE_ERROR });
      }
      return refused();
    };
    try {
      // 2-3. WalletBg re-checks the rule and decrypts; a wrong password throws here,
      //      before `authorize`, so the approval stays intact.
      ({ witnesses } = await this.deps.signHoldPath(walletId, password, tx, async (keys) => {
        if (record.cancelled) return false;
        // 4. Spend the approval, only now that the password proved right.
        spending = true;
        consumed = this.deps.authorizations.consumeForHold(txId, walletId, origin, approvalId);
        if (!consumed || consumed.evidence.requestTxCbor !== evidence.requestTxCbor) return false;
        // 5-7. Viewing keys for every generation, verified, then wiped whatever happens.
        const skViews: SkView[] = [];
        try {
          for (const generation of generations) {
            // In the wipe list first, so a throw from poolKeys() cannot leave this scalar unwiped.
            const view: SkView = { generation, key: keys.viewingKey(generation) };
            skViews.push(view);
            if (keys.poolKeys) view.pool = keys.poolKeys(generation);
          }
          decision = this.deps.verifier(consumed.evidence, skViews);
        } finally {
          for (const view of skViews) view.key.fill(0);
        }
        return decision?.ok === true && !record.cancelled;
      }));
    } catch (e) {
      if (this.records.get(pendingId) === record) this.records.delete(pendingId);
      const verdict = decision as VerifierResult | null;
      if (verdict && verdict.ok === false && consumed && !record.cancelled && this.deps.pending(pendingId)) {
        const expiresAt = Math.min((consumed as { expiresAt: number }).expiresAt, this.deps.now() + CIP113_HOLD_TTL_MS);
        this.insert({ ...record, kind: 'blocked', expiresAt });
        return { blocked: String(verdict.blocked) };
      }
      if (!spending && !record.cancelled && isWrongPassword(e)) return { error: CIP113_HOLD_WRONG_PASSWORD };
      return abandon();
    }
    if (this.records.get(pendingId) === record) this.records.delete(pendingId);

    // 8. Hold, unless something ended the request while the key was in use.
    const verdict = decision as VerifierResult | null;
    if (!verdict || verdict.ok !== true || !consumed || record.cancelled || !this.deps.pending(pendingId)) return abandon();
    if (this.deps.activeWalletId() !== walletId) return abandon();
    const now = this.deps.now();
    const expiresAt = Math.min((consumed as { expiresAt: number }).expiresAt, now + CIP113_HOLD_TTL_MS);
    if (expiresAt <= now) return abandon();
    const holdId = this.randomId();
    this.insert({
      ...record, kind: 'hold', expiresAt, holdId, witnesses, txCbor: evidence.requestTxCbor, tx,
    });
    return { holdId, verifiedSummary: verdict.summary };
  }

  /**
   * Called only by the dApp's own signTx closure, after the panel answered `{holdId}`.
   * The hold is taken (deleted) before anything else, so it is single use even when the
   * binding is wrong or a side effect fails. Never throws.
   */
  async release(holdId: unknown, binding: ReleaseBinding): Promise<Cip113ReleaseResult> {
    if (typeof holdId !== 'string' || holdId === '') return { ok: false };
    let record: HoldRecord | undefined;
    for (const r of this.records.values()) {
      if (r.kind === 'hold' && r.holdId === holdId) { record = r; break; }
    }
    if (!record) return { ok: false };
    this.records.delete(record.pendingId);
    record.cancelTimer?.();

    const bound = binding
      && String(binding.txId).toLowerCase() === record.txId
      && binding.walletId === record.walletId
      && binding.origin === record.origin
      && binding.approvalId === record.approvalId
      && binding.pendingId === record.pendingId;
    if (!bound) {
      // The hold is burned (single use), so its own request can never be signed now:
      // answer it as a decline. The caller, presenting someone else's hold, is refused.
      this.deps.reply(record.pendingId, { error: CIP113_DECLINE_ERROR });
      return { ok: false };
    }
    if (this.deps.now() > record.expiresAt) {
      // Sign arrived after expiry but before the timer: the same answer the timer gives.
      this.deps.reply(record.pendingId, { error: CIP113_DECLINE_ERROR });
      return { ok: false, declined: true };
    }
    if (!record.witnesses || !record.txCbor || !record.tx) return { ok: false };

    let witnesses = record.witnesses;
    try {
      witnesses = await this.deps.sideEffects.nexusMerge(record.txCbor, record.tx, witnesses);
    } catch {
      // A lent collateral that cannot be co-signed: no witness, the dApp is refused.
      return { ok: false };
    }
    try {
      await this.deps.sideEffects.recordOwnSignedTx(record.walletId, record.txCbor, record.txId);
    } catch {
      // Recording only helps the dApp's next chained transaction; it never fails the signature.
    }
    return { ok: true, witnesses };
  }

  /**
   * Delete every hold, block or in-flight hold the predicate matches, and (by default)
   * answer its pending entry exactly as a decline. Returns how many were wiped.
   */
  wipe(predicate: (record: HoldRecordView) => boolean, options: { reply?: boolean } = {}): number {
    const matched: HoldRecord[] = [];
    for (const record of this.records.values()) {
      if (predicate(this.view(record))) matched.push(record);
    }
    for (const record of matched) {
      this.records.delete(record.pendingId);
      record.cancelTimer?.();
      record.cancelled = true;
      record.witnesses = undefined;
      if (options.reply !== false) this.deps.reply(record.pendingId, { error: CIP113_DECLINE_ERROR });
    }
    return matched.length;
  }

  /** The panel declined (or the closure settled without a release). */
  wipeOnDecline(pendingId: string | null | undefined): number {
    if (typeof pendingId !== 'string') return 0;
    return this.wipe((r) => r.pendingId === pendingId);
  }

  /**
   * A panel port for `tabId` disconnected: an engaged request of that tab (hold, block or
   * in flight) is answered; anything else parks as before. Tabless requests (NaN) are
   * never matched, since no single panel owns them.
   */
  wipeOnPortDisconnect(tabId: number): number {
    if (Number.isNaN(tabId)) return 0;
    return this.wipe((r) => !Number.isNaN(r.tabId) && r.tabId === tabId);
  }

  /** The tab is gone: its entries were deleted by the caller, so there is no one to answer. */
  wipeOnTabClosed(tabId: number): number {
    if (Number.isNaN(tabId)) return 0;
    return this.wipe((r) => !Number.isNaN(r.tabId) && r.tabId === tabId, { reply: false });
  }

  wipeOnLock(): number {
    return this.wipe(() => true);
  }

  wipeOnWalletSwitch(activeWalletId: number | null | undefined): number {
    return this.wipe((r) => activeWalletId === null || activeWalletId === undefined || r.walletId !== activeWalletId);
  }

  wipeOnOriginDisconnect(isWhitelisted: (origin: string) => boolean): number {
    return this.wipe((r) => {
      try {
        return !isWhitelisted(r.origin);
      } catch {
        return true;
      }
    });
  }

  /** Whether a hold, a block or an in-flight hold exists for this pending request. */
  engaged(pendingId: string): boolean {
    return this.records.has(pendingId);
  }

  /** Whether this transaction is held, blocked or being held (the generic SIGN_TX guard). */
  holdsTx(txId: string): boolean {
    const id = String(txId).toLowerCase();
    for (const r of this.records.values()) if (r.txId === id) return true;
    return false;
  }

  private insert(record: HoldRecord): void {
    const pendingId = record.pendingId;
    record.cancelTimer = this.setTimer(() => {
      if (this.records.get(pendingId) === record) this.wipe((r) => r.pendingId === pendingId);
    }, record.expiresAt - this.deps.now());
    this.records.set(pendingId, record);
  }

  private view(r: HoldRecord): HoldRecordView {
    return {
      kind: r.kind, pendingId: r.pendingId, txId: r.txId, walletId: r.walletId, origin: r.origin,
      approvalId: r.approvalId, tabId: r.tabId, expiresAt: r.expiresAt,
    };
  }
}
