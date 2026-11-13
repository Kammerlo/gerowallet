// src/chrome/cip113RelaxedSign.spec.ts
//
// The relaxed CIP-113 signTx flow after WP-3 (plan 2026-10-16, invariants 1-5, 18, 19):
// the panel sends {password, approvalId, pendingId}; the background decrypts, spends the
// evidence-carrying approval, derives the viewing keys, verifies, signs and HOLDS the
// witness set. The panel gets {holdId, verifiedSummary} or {blocked}, never witnesses.
// Only `release()`, called from the dApp's own signTx closure after Sign, yields them.
// Every other exit wipes the hold and answers the dApp exactly as a decline does.
//
// Chrome-free: the controller's deps are stubs here, the approval store is the real one.
// WalletBg's half (exact witness set, background-held UTxOs) is walletBg.holdPath.spec.ts.
import { describe, it, expect, beforeAll, vi, afterEach } from 'vitest';
import { Cardano, Serialization } from '@cardano-sdk/core';
import { Hash28ByteBase16 } from '@cardano-sdk/crypto';

vi.mock('@/utils/debug', () => ({ debugLog: vi.fn(), debugWarn: vi.fn(), isDebugEnabled: () => false }));

import { debugLog } from '@/utils/debug';
import { APIError, CIP113_SIGN_REFUSAL_MESSAGE } from '@/chrome/config';
import {
  Cip113SignAuthorizations,
  cip113ApprovalConsumer,
  type Cip113SignEvidence,
} from './cip113SignGate';
import {
  CIP113_DECLINE_ERROR,
  CIP113_HOLD_REFUSED,
  CIP113_HOLD_TTL_MS,
  CIP113_HOLD_WRONG_PASSWORD,
  Cip113HoldNotSigned,
  Cip113RelaxedSign,
  cip113ReleaseAnswer,
  generationsFromGrants,
  type HoldPathAuthorize,
  type PendingSignTxEntry,
  type RelaxedSignDeps,
  type ReleaseBinding,
  type SkView,
  type Verifier,
} from './cip113RelaxedSign';
import { viewingKeyForTest } from './testing/cip113NoteFixtures';

const PW = 'correct horse battery staple';
const WALLET = 7;
const ORIGIN = 'https://cnote.example';
const WITNESSES = 'a10081825820' + 'ee'.repeat(32) + '5840' + 'ff'.repeat(64);
const SUMMARY = { kind: 'verified-stub', outflow: [{ policy: 'c0'.repeat(28), quantity: '5' }] };

let tx: Cardano.Tx;
let txCbor: string;
let TXID: string;
let evidence: Cip113SignEvidence;

beforeAll(() => {
  const address = Cardano.EnterpriseAddress.fromCredentials(Cardano.NetworkId.Testnet, {
    type: Cardano.CredentialType.KeyHash,
    hash: Hash28ByteBase16('aa'.repeat(28)),
  }).toAddress().toBech32() as Cardano.PaymentAddress;
  const core = {
    id: Cardano.TransactionId('00'.repeat(32)),
    body: {
      inputs: [{ txId: Cardano.TransactionId('11'.repeat(32)), index: 0 }],
      outputs: [{ address, value: { coins: 2_000_000n } }],
      fee: 170_000n,
    },
    witness: { signatures: new Map() },
  } as unknown as Cardano.Tx;
  txCbor = Serialization.Transaction.fromCore(core).toCbor();
  tx = Serialization.Transaction.fromCbor(Serialization.TxCBOR(txCbor)).toCore();
  TXID = String(tx.id);
  evidence = { requestTxCbor: txCbor, producing: new Map([['11'.repeat(32), { kind: 'tx' as const, hex: '84a0' }]]) };
});

afterEach(() => {
  vi.restoreAllMocks();
});

/** A WalletBg stand-in: checks the password, then lets the controller authorize with fake (but v2-shaped: Jubjub scalar, 32 bytes big-endian) keys. */
function fakeSigner() {
  const issued: Uint8Array[] = [];
  const signHoldPath = vi.fn(async (_walletId: number, password: string, _tx: Cardano.Tx, authorize: HoldPathAuthorize) => {
    if (password !== PW) throw 'Wrong password';
    const sign = await authorize({
      viewingKey: (generation: number) => {
        const key = viewingKeyForTest(0x40 + generation);
        issued.push(key);
        return key;
      },
    });
    if (!sign) throw new Cip113HoldNotSigned();
    return { witnesses: WITNESSES };
  });
  return { issued, signHoldPath };
}

interface HarnessOptions {
  verifier?: Verifier;
  granted?: () => Promise<readonly number[]>;
  signHoldPath?: RelaxedSignDeps['signHoldPath'];
  approvalTtlMs?: number;
  timers?: boolean;
  randomId?: () => string;
  nexusMerge?: RelaxedSignDeps['sideEffects']['nexusMerge'];
}

function harness(options: HarnessOptions = {}) {
  const clock = { now: 1_000_000 };
  const auth = new Cip113SignAuthorizations(options.approvalTtlMs ?? 10 * 60 * 1000, () => clock.now);
  const pendings = new Map<string, PendingSignTxEntry>();
  const replies: Array<[string, unknown]> = [];
  const signer = fakeSigner();
  const timers: Array<{ at: number; fn: () => void; live: boolean }> = [];
  let walletId: number | null = WALLET;
  let seq = 0;
  const verifier = vi.fn(options.verifier ?? ((() => ({ ok: true, summary: SUMMARY })) as Verifier));
  const sideEffects = {
    nexusMerge: vi.fn(options.nexusMerge ?? (async (_cbor: string, _tx: Cardano.Tx, witnesses: string) => witnesses)),
    recordOwnSignedTx: vi.fn(async () => undefined),
  };
  let idSeq = 0;
  const deps: RelaxedSignDeps = {
    pending: (id) => pendings.get(id),
    authorizations: auth,
    activeWalletId: () => walletId,
    signHoldPath: options.signHoldPath ?? signer.signHoldPath,
    grantedGenerations: options.granted ?? (async () => []),
    verifier,
    reply: (id, payload) => {
      replies.push([id, payload]);
      pendings.delete(id);
    },
    sideEffects,
    now: () => clock.now,
    randomId: options.randomId ?? (() => `${'0'.repeat(30)}${(++idSeq).toString(16).padStart(2, '0')}`),
    setTimer: (fn, ms) => {
      if (options.timers === false) return () => undefined;
      const t = { at: clock.now + ms, fn, live: true };
      timers.push(t);
      return () => { t.live = false; };
    },
  };
  const controller = new Cip113RelaxedSign(deps);

  /** What the CIP-30 entry does for one relaxed signTx: grant with evidence, then sendToMiniGero. */
  function request(origin = ORIGIN, tabId = 5) {
    const approvalId = auth.grant(TXID, WALLET, origin, evidence);
    const pendingId = `pending-${++seq}`;
    pendings.set(pendingId, {
      method: 'signTx',
      tabId,
      walletId: String(WALLET),
      payload: { tx: txCbor, website: origin, cip113ApprovalId: approvalId, cip113: { txId: TXID } },
    });
    const binding: ReleaseBinding = { txId: TXID, walletId: WALLET, origin, approvalId, pendingId };
    return { approvalId, pendingId, binding, origin };
  }

  function advance(ms: number) {
    clock.now += ms;
    for (const t of timers) {
      if (t.live && t.at <= clock.now) {
        t.live = false;
        t.fn();
      }
    }
  }

  return {
    controller, deps, auth, pendings, replies, signer, verifier, sideEffects, clock, request, advance,
    setWallet: (id: number | null) => { walletId = id; },
  };
}

const holdOf = (r: unknown): string => {
  expect(r).toHaveProperty('holdId');
  return (r as { holdId: string }).holdId;
};

// ── Inv. 1 ─────────────────────────────────────────────────────────────────

describe('Cip113RelaxedSign.holdFor', () => {
  it('holdNeverReturnsWitness: the hold answers {holdId, verifiedSummary} or {blocked}; only release yields witnesses', async () => {
    const h = harness();
    const r1 = h.request();
    const held = await h.controller.holdFor({ password: PW, approvalId: r1.approvalId, pendingId: r1.pendingId });
    expect(Object.keys(held as object).sort()).toEqual(['holdId', 'verifiedSummary']);
    expect((held as { verifiedSummary: unknown }).verifiedSummary).toEqual(SUMMARY);
    expect(JSON.stringify(held)).not.toContain(WITNESSES);
    expect(JSON.stringify(held)).not.toContain('ff'.repeat(64));

    const blockedHarness = harness({ verifier: () => ({ ok: false, blocked: 'change-unreadable' }) });
    const r2 = blockedHarness.request();
    const blocked = await blockedHarness.controller.holdFor({ password: PW, approvalId: r2.approvalId, pendingId: r2.pendingId });
    expect(blocked).toEqual({ blocked: 'change-unreadable' });

    // Only release() hands the witness set out, to the closure that knows the binding.
    expect(await h.controller.release(holdOf(held), r1.binding)).toEqual({ ok: true, witnesses: WITNESSES });

    // A 128-bit id by default.
    const d = harness({ randomId: undefined });
    const dc = new Cip113RelaxedSign({ ...d.deps, randomId: undefined });
    const r3 = d.request();
    expect(holdOf(await dc.holdFor({ password: PW, approvalId: r3.approvalId, pendingId: r3.pendingId }))).toMatch(/^[0-9a-f]{32}$/);
  });

  it('signTxCannotConsumeHoldApproval: the generic SIGN_TX is never offered an approval that carries evidence', () => {
    const auth = new Cip113SignAuthorizations();
    const id = auth.grant(TXID, WALLET, ORIGIN, evidence);
    const data = { txCbor: '84a0', requestOrigin: ORIGIN, cip113ApprovalId: id };
    expect(cip113ApprovalConsumer(auth, data, TXID, WALLET)).toBeUndefined();
    expect(auth.has(TXID, WALLET, ORIGIN, id)).toBe(true);
    expect(auth.hasLiveEvidenceApproval(TXID)).toBe(true);
    expect(auth.hasLiveEvidenceApproval(TXID.toUpperCase())).toBe(true);
    expect(auth.hasLiveEvidenceApproval('cd'.repeat(32))).toBe(false);

    // An approval without evidence is the old flow: offered to SIGN_TX, never to the hold.
    const plain = auth.grant(TXID, WALLET, ORIGIN);
    expect(auth.consumeForHold(TXID, WALLET, ORIGIN, plain)).toBeNull();
    const consume = cip113ApprovalConsumer(auth, { ...data, cip113ApprovalId: plain }, TXID, WALLET)!;
    expect(consume).toBeTypeOf('function');
    expect(consume()).toBe(true);

    // consumeForHold spends the evidence approval once, and returns what it carried.
    const spent = auth.consumeForHold(TXID, WALLET, ORIGIN, id);
    expect(spent?.evidence).toBe(evidence);
    expect(typeof spent?.expiresAt).toBe('number');
    expect(auth.consumeForHold(TXID, WALLET, ORIGIN, id)).toBeNull();
    expect(auth.hasLiveEvidenceApproval(TXID)).toBe(false);
  });

  it('rejectsForeignPendingId: no hold unless pendingId names a live pending signTx carrying this approvalId', async () => {
    const h = harness();
    const a = h.request();
    const b = h.request();
    const refused = { error: CIP113_HOLD_REFUSED };
    // Another request's pending entry.
    expect(await h.controller.holdFor({ password: PW, approvalId: a.approvalId, pendingId: b.pendingId })).toEqual(refused);
    // Unknown, or not a signTx.
    expect(await h.controller.holdFor({ password: PW, approvalId: a.approvalId, pendingId: 'nope' })).toEqual(refused);
    h.pendings.set('sd', { method: 'signData', tabId: 5, payload: { cip113ApprovalId: a.approvalId, website: ORIGIN, cip113: { txId: TXID } } });
    expect(await h.controller.holdFor({ password: PW, approvalId: a.approvalId, pendingId: 'sd' })).toEqual(refused);
    // Malformed requests.
    for (const bad of [null, 'x', {}, { password: PW, approvalId: a.approvalId }, { password: 1, approvalId: a.approvalId, pendingId: a.pendingId }]) {
      expect(await h.controller.holdFor(bad)).toEqual(refused);
    }
    // A pending entry issued against another wallet.
    h.setWallet(8);
    expect(await h.controller.holdFor({ password: PW, approvalId: a.approvalId, pendingId: a.pendingId })).toEqual(refused);
    h.setWallet(WALLET);
    expect(h.signer.signHoldPath).not.toHaveBeenCalled();
    expect(h.auth.has(TXID, WALLET, ORIGIN, a.approvalId)).toBe(true);
    // The right pairing still works.
    holdOf(await h.controller.holdFor({ password: PW, approvalId: a.approvalId, pendingId: a.pendingId }));
  });

  it('accepts the pending entry\'s wallet id whether the store gave a string or a number', async () => {
    const h = harness();
    const r = h.request();
    // background.ts snapshots `loggedWallet.id`, typed string but numeric in the record.
    (h.pendings.get(r.pendingId) as { walletId?: unknown }).walletId = WALLET;
    holdOf(await h.controller.holdFor({ password: PW, approvalId: r.approvalId, pendingId: r.pendingId }));
    const other = h.request();
    (h.pendings.get(other.pendingId) as { walletId?: unknown }).walletId = 8;
    expect(await h.controller.holdFor({ password: PW, approvalId: other.approvalId, pendingId: other.pendingId })).toEqual({ error: CIP113_HOLD_REFUSED });
  });

  it('refuses evidence whose request bytes do not hash to the approved txId', async () => {
    const h = harness();
    const approvalId = h.auth.grant(TXID, WALLET, ORIGIN, { requestTxCbor: '84a400818258200000', producing: new Map() });
    h.pendings.set('p', { method: 'signTx', tabId: 5, walletId: String(WALLET), payload: { website: ORIGIN, cip113ApprovalId: approvalId, cip113: { txId: TXID } } });
    expect(await h.controller.holdFor({ password: PW, approvalId, pendingId: 'p' })).toEqual({ error: CIP113_HOLD_REFUSED });
    expect(h.signer.signHoldPath).not.toHaveBeenCalled();
  });

  it('wrongPasswordKeepsApproval: a mistyped password creates no hold and spends nothing', async () => {
    const h = harness();
    const r = h.request();
    expect(await h.controller.holdFor({ password: 'wrong', approvalId: r.approvalId, pendingId: r.pendingId }))
      .toEqual({ error: CIP113_HOLD_WRONG_PASSWORD });
    expect(h.auth.has(TXID, WALLET, ORIGIN, r.approvalId)).toBe(true);
    expect(h.verifier).not.toHaveBeenCalled();
    expect(h.controller.engaged(r.pendingId)).toBe(false);
    // Nothing was spent, so the request stays open for the right password.
    expect(h.replies).toEqual([]);
    holdOf(await h.controller.holdFor({ password: PW, approvalId: r.approvalId, pendingId: r.pendingId }));
    expect(h.auth.has(TXID, WALLET, ORIGIN, r.approvalId)).toBe(false);
  });

  // Gero keeps its generation plumbing (grants per generation): migrated, not retired.
  it('generationSetFromGrants: generation 0 plus every granted generation, capped at 4', async () => {
    const seen: number[][] = [];
    const verifier: Verifier = (_e, skViews) => {
      seen.push(skViews.map((v) => v.generation));
      return { ok: true, summary: SUMMARY };
    };
    for (const [granted, expected] of [
      [[], [0]],
      [[0], [0]],
      [[2], [0, 2]],
      [[3, 1, 1, 7, 2], [0, 1, 2, 3]],
      [[-1, 1.5, Number.NaN, 4], [0, 4]],
    ] as Array<[number[], number[]]>) {
      const h = harness({ verifier, granted: async () => granted });
      const r = h.request();
      holdOf(await h.controller.holdFor({ password: PW, approvalId: r.approvalId, pendingId: r.pendingId }));
      expect(seen.at(-1), JSON.stringify(granted)).toEqual(expected);
    }
    // An unreadable grant store means generation 0 only.
    const broken = harness({ verifier, granted: async () => { throw new Error('storage'); } });
    const r = broken.request();
    holdOf(await broken.controller.holdFor({ password: PW, approvalId: r.approvalId, pendingId: r.pendingId }));
    expect(seen.at(-1)).toEqual([0]);

    // The grant filter: this wallet, this exact origin, the viewing key on account 0.
    // Only the CIP-113 notes' key counts: a grant for another purpose or account opens no note.
    const grant = (g: Record<string, unknown>) => ({ purpose: 'viewing', accountIndex: 0, grantedAt: 1, outputs: 0, ...g });
    const grants = [
      grant({ walletId: '7', origin: ORIGIN, generation: 2 }),
      grant({ walletId: '7', origin: ORIGIN, generation: 2, grantedAt: 2 }),
      grant({ walletId: '7', origin: ORIGIN, generation: 3, purpose: 'msg-example' }), // another purpose
      grant({ walletId: '7', origin: ORIGIN, generation: 7, accountIndex: 1 }), // another account
      grant({ walletId: '8', origin: ORIGIN, generation: 4 }),
      grant({ walletId: '7', origin: 'https://evil.example', generation: 5 }),
      grant({ walletId: '7', origin: `${ORIGIN}:443`, generation: 6 }),
      grant({ walletId: '7', origin: ORIGIN, generation: 1 }),
      // the earlier prototype's shape opens no note either
      { walletId: '7', origin: ORIGIN, suite: 'jubjub', label: 'cip113-cnote', index: 8, grantedAt: 1, outputs: 0 },
    ];
    expect(generationsFromGrants(grants, 7, ORIGIN)).toEqual([1, 2]);
  });

  it('skViewsWiped: every viewing key is zeroed once the hold decision is made, whatever it was', async () => {
    const captured: string[] = [];
    const record = (skViews: readonly SkView[]) => {
      for (const v of skViews) captured.push(Buffer.from(v.key).toString('hex'));
    };
    const cases: Verifier[] = [
      (_e, s) => { record(s); return { ok: true, summary: SUMMARY }; },
      (_e, s) => { record(s); return { ok: false, blocked: 'change-unreadable' }; },
      (_e, s) => { record(s); throw new Error('verifier bug'); },
    ];
    for (const verifier of cases) {
      const h = harness({ verifier, granted: async () => [1, 2] });
      const r = h.request();
      await h.controller.holdFor({ password: PW, approvalId: r.approvalId, pendingId: r.pendingId });
      expect(h.signer.issued).toHaveLength(3);
      for (const key of h.signer.issued) expect(key.every((b) => b === 0)).toBe(true);
    }
    // The verifier did see real (non-zero) keys while it ran.
    expect(captured.length).toBe(9);
    for (const hex of captured) expect(/^0+$/.test(hex)).toBe(false);
  });

  it('a verifier failure is a refusal, never a hold, and the dApp is answered as a decline', async () => {
    const h = harness({ verifier: () => { throw new Error('verifier bug'); } });
    const r = h.request();
    expect(await h.controller.holdFor({ password: PW, approvalId: r.approvalId, pendingId: r.pendingId })).toEqual({ error: CIP113_HOLD_REFUSED });
    expect(h.controller.engaged(r.pendingId)).toBe(false);
    expect(h.replies).toEqual([[r.pendingId, { error: CIP113_DECLINE_ERROR }]]);
  });

  describe('a failure after the password proved right ends the request as a decline (inv. 3/18)', () => {
    const declined = (pendingId: string) => [[pendingId, { error: CIP113_DECLINE_ERROR }]];

    it('a viewing-key derivation that throws', async () => {
      const h = harness({
        signHoldPath: async (_w, _p, _t, authorize) => {
          await authorize({ viewingKey: () => { throw new Error('derive failed'); } });
          throw new Cip113HoldNotSigned();
        },
      });
      const r = h.request();
      expect(await h.controller.holdFor({ password: PW, approvalId: r.approvalId, pendingId: r.pendingId })).toEqual({ error: CIP113_HOLD_REFUSED });
      expect(h.replies).toEqual(declined(r.pendingId));
    });

    it('signing that throws after authorize', async () => {
      const h = harness({
        signHoldPath: async (_w, _p, _t, authorize) => {
          expect(await authorize({ viewingKey: () => viewingKeyForTest(7) })).toBe(true);
          throw new Error('signer failed after authorize');
        },
      });
      const r = h.request();
      expect(await h.controller.holdFor({ password: PW, approvalId: r.approvalId, pendingId: r.pendingId })).toEqual({ error: CIP113_HOLD_REFUSED });
      expect(h.auth.has(TXID, WALLET, ORIGIN, r.approvalId)).toBe(false);
      expect(h.replies).toEqual(declined(r.pendingId));
      expect(h.controller.engaged(r.pendingId)).toBe(false);
    });

    it('the approval expiring while the key decrypts', async () => {
      const ref: { h?: ReturnType<typeof harness> } = {};
      ref.h = harness({
        approvalTtlMs: 60_000,
        timers: false,
        signHoldPath: async (w, p, t, authorize) => {
          ref.h!.clock.now += 60_001;
          return fakeSigner().signHoldPath(w, p, t, authorize);
        },
      });
      const h = ref.h;
      const r = h.request();
      expect(await h.controller.holdFor({ password: PW, approvalId: r.approvalId, pendingId: r.pendingId })).toEqual({ error: CIP113_HOLD_REFUSED });
      expect(h.verifier).not.toHaveBeenCalled();
      expect(h.replies).toEqual(declined(r.pendingId));
    });

    it('evidence that changed between the peek and the spend', async () => {
      const h = harness();
      const r = h.request();
      const realConsume = h.auth.consumeForHold.bind(h.auth);
      vi.spyOn(h.auth, 'consumeForHold').mockImplementation((...args) => {
        const spent = realConsume(...args);
        return spent && { ...spent, evidence: { ...spent.evidence, requestTxCbor: `${spent.evidence.requestTxCbor}00` } };
      });
      expect(await h.controller.holdFor({ password: PW, approvalId: r.approvalId, pendingId: r.pendingId })).toEqual({ error: CIP113_HOLD_REFUSED });
      expect(h.replies).toEqual(declined(r.pendingId));
    });

    it('the active wallet changing while signing', async () => {
      const ref: { h?: ReturnType<typeof harness> } = {};
      ref.h = harness({
        signHoldPath: async (w, p, t, authorize) => {
          const signed = await fakeSigner().signHoldPath(w, p, t, authorize);
          ref.h!.setWallet(8);
          return signed;
        },
      });
      const h = ref.h;
      const r = h.request();
      expect(await h.controller.holdFor({ password: PW, approvalId: r.approvalId, pendingId: r.pendingId })).toEqual({ error: CIP113_HOLD_REFUSED });
      expect(h.replies).toEqual(declined(r.pendingId));
      expect(h.controller.holdsTx(TXID)).toBe(false);
    });

    it('but a request already wiped or settled is not answered twice', async () => {
      const ref: { h?: ReturnType<typeof harness> } = {};
      ref.h = harness({
        signHoldPath: async (_w, _p, _t, authorize) => {
          await authorize({ viewingKey: () => viewingKeyForTest(7) });
          ref.h!.controller.wipeOnLock();
          throw new Error('after wipe');
        },
      });
      const h = ref.h;
      const r = h.request();
      await h.controller.holdFor({ password: PW, approvalId: r.approvalId, pendingId: r.pendingId });
      expect(h.replies).toEqual(declined(r.pendingId));
    });
  });

  it('a second hold for the same pending request is refused (the approval is spent)', async () => {
    const h = harness();
    const r = h.request();
    holdOf(await h.controller.holdFor({ password: PW, approvalId: r.approvalId, pendingId: r.pendingId }));
    expect(await h.controller.holdFor({ password: PW, approvalId: r.approvalId, pendingId: r.pendingId })).toEqual({ error: CIP113_HOLD_REFUSED });
  });

  it('a wipe or a settled request while signing creates no hold', async () => {
    let unblock: () => void = () => undefined;
    const gate = new Promise<void>((resolve) => { unblock = resolve; });
    const slow: RelaxedSignDeps['signHoldPath'] = async (walletId, password, t, authorize) => {
      await gate;
      return fakeSigner().signHoldPath(walletId, password, t, authorize);
    };
    const h = harness({ signHoldPath: slow });
    const r = h.request();
    const pending = h.controller.holdFor({ password: PW, approvalId: r.approvalId, pendingId: r.pendingId });
    expect(h.controller.wipeOnLock()).toBe(1);
    expect(h.replies).toEqual([[r.pendingId, { error: CIP113_DECLINE_ERROR }]]);
    unblock();
    expect(await pending).toEqual({ error: CIP113_HOLD_REFUSED });
    expect(h.controller.engaged(r.pendingId)).toBe(false);
    expect(h.replies).toHaveLength(1);

    // The request settled (declined in the panel) while the key was decrypting.
    let unblock2: () => void = () => undefined;
    const gate2 = new Promise<void>((resolve) => { unblock2 = resolve; });
    const h2 = harness({ signHoldPath: async (w, p, t, a) => { await gate2; return fakeSigner().signHoldPath(w, p, t, a); } });
    const r2 = h2.request();
    const pending2 = h2.controller.holdFor({ password: PW, approvalId: r2.approvalId, pendingId: r2.pendingId });
    h2.pendings.delete(r2.pendingId);
    unblock2();
    expect(await pending2).toEqual({ error: CIP113_HOLD_REFUSED });
    expect(h2.controller.engaged(r2.pendingId)).toBe(false);
  });
});

// ── Inv. 2: release ────────────────────────────────────────────────────────

describe('Cip113RelaxedSign.release', () => {
  it('releaseSingleUse: the witness set comes out once', async () => {
    const h = harness();
    const r = h.request();
    const holdId = holdOf(await h.controller.holdFor({ password: PW, approvalId: r.approvalId, pendingId: r.pendingId }));
    expect(await h.controller.release(holdId, r.binding)).toEqual({ ok: true, witnesses: WITNESSES });
    expect(await h.controller.release(holdId, r.binding)).toEqual({ ok: false });
    expect(h.sideEffects.nexusMerge).toHaveBeenCalledTimes(1);
    expect(h.controller.engaged(r.pendingId)).toBe(false);
  });

  it('releaseRejectsOtherBinding: txId, wallet, origin, approval and pending id must all match; a wrong try burns the hold', async () => {
    const mutations: Array<(b: ReleaseBinding) => ReleaseBinding> = [
      (b) => ({ ...b, txId: 'cd'.repeat(32) }),
      (b) => ({ ...b, walletId: 8 }),
      (b) => ({ ...b, origin: 'https://evil.example' }),
      (b) => ({ ...b, approvalId: 'guessed' }),
      (b) => ({ ...b, pendingId: 'pending-99' }),
    ];
    for (const mutate of mutations) {
      const h = harness();
      const r = h.request();
      const holdId = holdOf(await h.controller.holdFor({ password: PW, approvalId: r.approvalId, pendingId: r.pendingId }));
      expect(await h.controller.release(holdId, mutate(r.binding))).toEqual({ ok: false });
      expect(await h.controller.release(holdId, r.binding)).toEqual({ ok: false });
      expect(h.sideEffects.nexusMerge).not.toHaveBeenCalled();
    }
    // Unknown or malformed hold ids.
    const h = harness();
    const r = h.request();
    for (const bad of [undefined, null, 42, '', 'f'.repeat(32)]) expect(await h.controller.release(bad, r.binding)).toEqual({ ok: false });
  });

  it('a hold lives min(approval expiry, now + 3 min), checked at release as well as by the timer', async () => {
    // Approval with 10 minutes left: the hold's 3 minutes win.
    const h = harness({ timers: false });
    const r = h.request();
    const holdId = holdOf(await h.controller.holdFor({ password: PW, approvalId: r.approvalId, pendingId: r.pendingId }));
    h.advance(CIP113_HOLD_TTL_MS + 1);
    // Sign after expiry but before the timer: answered exactly as a decline (O1).
    expect(await h.controller.release(holdId, r.binding)).toEqual({ ok: false, declined: true });
    expect(h.replies).toEqual([[r.pendingId, { error: CIP113_DECLINE_ERROR }]]);

    const fresh = harness({ timers: false });
    const rf = fresh.request();
    const freshId = holdOf(await fresh.controller.holdFor({ password: PW, approvalId: rf.approvalId, pendingId: rf.pendingId }));
    fresh.advance(CIP113_HOLD_TTL_MS - 1);
    expect(await fresh.controller.release(freshId, rf.binding)).toEqual({ ok: true, witnesses: WITNESSES });

    // Approval with one minute left: the approval's expiry wins.
    const short = harness({ timers: false, approvalTtlMs: 60_000 });
    const rs = short.request();
    const shortId = holdOf(await short.controller.holdFor({ password: PW, approvalId: rs.approvalId, pendingId: rs.pendingId }));
    short.advance(60_001);
    expect(await short.controller.release(shortId, rs.binding)).toEqual({ ok: false, declined: true });
  });

  it('an expired release reaches the dApp exactly as a decline; other failures as Refused', () => {
    // A panel decline rejects sendToMiniGero with Error('user_rejected'), and both reply
    // sites answer signTxReply({ error: errorMessage(err) }): { error: 'user_rejected' }.
    const panelDecline = { error: new Error('user_rejected').message };
    expect(cip113ReleaseAnswer({ ok: false, declined: true })).toEqual(panelDecline);
    expect(cip113ReleaseAnswer({ ok: false })).toEqual({ error: { code: APIError.Refused.code, info: CIP113_SIGN_REFUSAL_MESSAGE } });
    expect(cip113ReleaseAnswer({ ok: true, witnesses: WITNESSES })).toEqual({ data: WITNESSES });
  });

  it('a release under another request\'s binding burns that hold AND answers its request as a decline (S2)', async () => {
    const h = harness();
    const a = h.request();
    const b = h.request();
    const holdA = holdOf(await h.controller.holdFor({ password: PW, approvalId: a.approvalId, pendingId: a.pendingId }));
    const holdB = holdOf(await h.controller.holdFor({ password: PW, approvalId: b.approvalId, pendingId: b.pendingId }));
    // A's closure presents B's hold id: A gets no witness (Refused), B is answered user_rejected.
    expect(await h.controller.release(holdB, a.binding)).toEqual({ ok: false });
    expect(h.replies).toEqual([[b.pendingId, { error: CIP113_DECLINE_ERROR }]]);
    expect(h.controller.engaged(b.pendingId)).toBe(false);
    expect(await h.controller.release(holdB, b.binding)).toEqual({ ok: false });
    // A's own hold is untouched.
    expect(await h.controller.release(holdA, a.binding)).toEqual({ ok: true, witnesses: WITNESSES });
  });

  it('noWitnessReuseAcrossRequests: a second signTx of the same tx gets its own approval and its own hold', async () => {
    const h = harness();
    const first = h.request();
    const second = h.request();
    expect(first.approvalId).not.toBe(second.approvalId);
    // The first approval cannot be held under the second request.
    expect(await h.controller.holdFor({ password: PW, approvalId: first.approvalId, pendingId: second.pendingId })).toEqual({ error: CIP113_HOLD_REFUSED });
    const hold1 = holdOf(await h.controller.holdFor({ password: PW, approvalId: first.approvalId, pendingId: first.pendingId }));
    const hold2 = holdOf(await h.controller.holdFor({ password: PW, approvalId: second.approvalId, pendingId: second.pendingId }));
    expect(hold1).not.toBe(hold2);
    // The second request's closure cannot release the first request's hold.
    expect(await h.controller.release(hold1, second.binding)).toEqual({ ok: false });
    expect(await h.controller.release(hold2, second.binding)).toEqual({ ok: true, witnesses: WITNESSES });
    expect(await h.controller.release(hold1, first.binding)).toEqual({ ok: false });
  });

  it('noWitnessAfterRestart: holds live in memory only; a new worker has none', async () => {
    const h = harness();
    const r = h.request();
    const holdId = holdOf(await h.controller.holdFor({ password: PW, approvalId: r.approvalId, pendingId: r.pendingId }));
    const restarted = new Cip113RelaxedSign(h.deps);
    expect(await restarted.release(holdId, r.binding)).toEqual({ ok: false });
    expect(restarted.engaged(r.pendingId)).toBe(false);
  });

  it('sideEffectsOnlyAtRelease: the Nexus merge and recordOwnSignedTx run at release, never at hold, block or wipe', async () => {
    const h = harness({ nexusMerge: async (_c, _t, w) => `${w}+nexus` });
    const r = h.request();
    const holdId = holdOf(await h.controller.holdFor({ password: PW, approvalId: r.approvalId, pendingId: r.pendingId }));
    expect(h.sideEffects.nexusMerge).not.toHaveBeenCalled();
    expect(h.sideEffects.recordOwnSignedTx).not.toHaveBeenCalled();
    expect(await h.controller.release(holdId, r.binding)).toEqual({ ok: true, witnesses: `${WITNESSES}+nexus` });
    expect(h.sideEffects.nexusMerge).toHaveBeenCalledWith(txCbor, expect.objectContaining({ id: tx.id }), WITNESSES);
    expect(h.sideEffects.recordOwnSignedTx).toHaveBeenCalledWith(WALLET, txCbor, TXID);
    expect(h.sideEffects.nexusMerge.mock.invocationCallOrder[0]).toBeLessThan(h.sideEffects.recordOwnSignedTx.mock.invocationCallOrder[0]);

    const blocked = harness({ verifier: () => ({ ok: false, blocked: 'x' }) });
    const rb = blocked.request();
    await blocked.controller.holdFor({ password: PW, approvalId: rb.approvalId, pendingId: rb.pendingId });
    blocked.controller.wipeOnDecline(rb.pendingId);
    const wiped = harness();
    const rw = wiped.request();
    holdOf(await wiped.controller.holdFor({ password: PW, approvalId: rw.approvalId, pendingId: rw.pendingId }));
    wiped.controller.wipeOnLock();
    for (const x of [blocked, wiped]) {
      expect(x.sideEffects.nexusMerge).not.toHaveBeenCalled();
      expect(x.sideEffects.recordOwnSignedTx).not.toHaveBeenCalled();
    }
  });

  it('cosignFailureAtRelease: a failed Nexus co-sign releases no witness and records nothing', async () => {
    const h = harness({ nexusMerge: async () => { throw new Error('Collateral co-signing failed'); } });
    const r = h.request();
    const holdId = holdOf(await h.controller.holdFor({ password: PW, approvalId: r.approvalId, pendingId: r.pendingId }));
    expect(await h.controller.release(holdId, r.binding)).toEqual({ ok: false });
    expect(h.sideEffects.recordOwnSignedTx).not.toHaveBeenCalled();
    expect(await h.controller.release(holdId, r.binding)).toEqual({ ok: false });
  });
});

// ── Inv. 3 and 18: wipes ───────────────────────────────────────────────────

describe('Cip113RelaxedSign wipes', () => {
  const declined = (pendingId: string) => [pendingId, { error: CIP113_DECLINE_ERROR }];

  async function held(options: HarnessOptions = {}, origin = ORIGIN, tabId = 5) {
    const h = harness(options);
    const r = h.request(origin, tabId);
    const holdId = holdOf(await h.controller.holdFor({ password: PW, approvalId: r.approvalId, pendingId: r.pendingId }));
    return { h, r, holdId };
  }

  it('wipeResolvesPending: decline', async () => {
    const { h, r, holdId } = await held();
    expect(h.controller.wipeOnDecline(r.pendingId)).toBe(1);
    expect(h.replies).toEqual([declined(r.pendingId)]);
    expect(await h.controller.release(holdId, r.binding)).toEqual({ ok: false });
  });

  it('wipeResolvesPending: port disconnect after a hold (before any hold, the request parks)', async () => {
    const { h, r, holdId } = await held();
    const parked = h.request();
    expect(h.controller.wipeOnPortDisconnect(5)).toBe(1);
    expect(h.replies).toEqual([declined(r.pendingId)]);
    expect(h.pendings.has(parked.pendingId)).toBe(true);
    expect(await h.controller.release(holdId, r.binding)).toEqual({ ok: false });
    // Another tab's panel closing touches nothing.
    const other = await held();
    expect(other.h.controller.wipeOnPortDisconnect(6)).toBe(0);
    expect(other.h.replies).toEqual([]);
  });

  it('wipeResolvesPending: TTL', async () => {
    const { h, r, holdId } = await held();
    h.advance(CIP113_HOLD_TTL_MS - 1);
    expect(h.replies).toEqual([]);
    h.advance(1);
    expect(h.replies).toEqual([declined(r.pendingId)]);
    expect(await h.controller.release(holdId, r.binding)).toEqual({ ok: false });
  });

  it('wipeResolvesPending: lock', async () => {
    const { h, r, holdId } = await held();
    expect(h.controller.wipeOnLock()).toBe(1);
    expect(h.replies).toEqual([declined(r.pendingId)]);
    expect(await h.controller.release(holdId, r.binding)).toEqual({ ok: false });
  });

  it('wipeResolvesPending: wallet switch', async () => {
    const { h, r, holdId } = await held();
    expect(h.controller.wipeOnWalletSwitch(WALLET)).toBe(0);
    expect(h.controller.wipeOnWalletSwitch(8)).toBe(1);
    expect(h.replies).toEqual([declined(r.pendingId)]);
    expect(await h.controller.release(holdId, r.binding)).toEqual({ ok: false });
    // Logged out: no active wallet.
    const out = await held();
    expect(out.h.controller.wipeOnWalletSwitch(null)).toBe(1);
  });

  it('wipeResolvesPending: origin disconnect', async () => {
    const { h, r, holdId } = await held();
    expect(h.controller.wipeOnOriginDisconnect((o) => o === ORIGIN)).toBe(0);
    expect(h.controller.wipeOnOriginDisconnect(() => false)).toBe(1);
    expect(h.replies).toEqual([declined(r.pendingId)]);
    expect(await h.controller.release(holdId, r.binding)).toEqual({ ok: false });
  });

  it('tab close wipes the hold and answers no one (the entry is deleted by the caller)', async () => {
    const { h, r, holdId } = await held();
    expect(h.controller.wipeOnTabClosed(5)).toBe(1);
    expect(h.replies).toEqual([]);
    expect(await h.controller.release(holdId, r.binding)).toEqual({ ok: false });
  });

  it('a tabless request is never wiped by a port disconnect; TTL, lock, switch and origin disconnect still end it', async () => {
    const { h, r } = await held({}, ORIGIN, Number.NaN);
    expect(h.controller.wipeOnPortDisconnect(5)).toBe(0);
    expect(h.controller.wipeOnPortDisconnect(Number.NaN)).toBe(0);
    expect(h.controller.wipeOnTabClosed(Number.NaN)).toBe(0);
    expect(h.controller.engaged(r.pendingId)).toBe(true);
    h.advance(CIP113_HOLD_TTL_MS);
    expect(h.replies).toEqual([declined(r.pendingId)]);
  });

  it('blockReplyEqualsDecline: a blocked request ends exactly as a user decline does', async () => {
    const h = harness({ verifier: () => ({ ok: false, blocked: 'change-sealed-to-stranger' }) });
    const r = h.request();
    expect(await h.controller.holdFor({ password: PW, approvalId: r.approvalId, pendingId: r.pendingId })).toEqual({ blocked: 'change-sealed-to-stranger' });
    // The block engages the request: closing the panel now answers rather than parks.
    expect(h.controller.engaged(r.pendingId)).toBe(true);
    expect(h.controller.wipeOnPortDisconnect(5)).toBe(1);
    // A panel decline is the port message {type:'dapp-response', error:'user_rejected'}, which
    // background resolves as is; the wipe answers with the same error.
    const panelDecline = { type: 'dapp-response', requestId: r.pendingId, data: null, error: 'user_rejected' };
    expect(h.replies).toEqual([[r.pendingId, { error: panelDecline.error }]]);
    expect(h.sideEffects.nexusMerge).not.toHaveBeenCalled();
    // Nothing to release, ever.
    expect(h.controller.holdsTx(TXID)).toBe(false);
  });

  it('holdsTx reports a live hold for the generic SIGN_TX guard', async () => {
    const { h, r, holdId } = await held();
    expect(h.controller.holdsTx(TXID)).toBe(true);
    expect(h.controller.holdsTx(TXID.toUpperCase())).toBe(true);
    await h.controller.release(holdId, r.binding);
    expect(h.controller.holdsTx(TXID)).toBe(false);
  });
});

// ── Inv. 19 ────────────────────────────────────────────────────────────────

describe('Cip113RelaxedSign secrets', () => {
  it('noSecretsAnywhere: no password or viewing key reaches a log, Sentry, chrome.storage or a panel reply', async () => {
    const sinks: unknown[][] = [];
    for (const method of ['log', 'info', 'warn', 'error', 'debug', 'trace'] as const) {
      vi.spyOn(console, method).mockImplementation((...args: unknown[]) => { sinks.push(args); });
    }
    vi.mocked(debugLog).mockImplementation((...args: unknown[]) => { sinks.push(args); });
    const sentry = { captureException: vi.fn((...a: unknown[]) => { sinks.push(a); }), captureMessage: vi.fn((...a: unknown[]) => { sinks.push(a); }) };
    const storage = { set: vi.fn((...a: unknown[]) => { sinks.push(a); }) };
    // eslint-disable-next-line @typescript-eslint/no-explicit-any -- stand-ins for globals the code must not touch
    const g = globalThis as any;
    const saved = { Sentry: g.Sentry, chrome: g.chrome };
    g.Sentry = sentry;
    g.chrome = { storage: { local: storage, session: storage } };
    const keyHexes = new Set<string>();
    const leakySigner: RelaxedSignDeps['signHoldPath'] = async (_w, password, _t, authorize) => {
      await authorize({
        viewingKey: (generation) => {
          const key = viewingKeyForTest(0x40 + generation);
          keyHexes.add(Buffer.from(key).toString('hex'));
          return key;
        },
      });
      // A signer error whose message carries the secret must not reach the panel.
      throw new Error(`decrypt failed for ${password}`);
    };
    const replies: unknown[] = [];
    try {
      for (const options of [
        {},
        { verifier: (() => ({ ok: false, blocked: 'x' })) as Verifier },
        { verifier: (() => { throw new Error(`verifier saw ${PW}`); }) as Verifier },
        { signHoldPath: leakySigner },
      ] as HarnessOptions[]) {
        const h = harness({ ...options, granted: async () => [1] });
        const r = h.request();
        replies.push(await h.controller.holdFor({ password: PW, approvalId: r.approvalId, pendingId: r.pendingId }));
        const wrong = h.request();
        replies.push(await h.controller.holdFor({ password: `${PW}!`, approvalId: wrong.approvalId, pendingId: wrong.pendingId }));
        h.controller.wipeOnLock();
        replies.push(...h.replies);
      }
      for (const key of fakeSigner().issued) keyHexes.add(Buffer.from(key).toString('hex'));
      keyHexes.add('40'.repeat(32));
      keyHexes.add('41'.repeat(32));
      const seen = JSON.stringify([sinks, replies]);
      expect(seen).not.toContain(PW);
      for (const hex of keyHexes) expect(seen).not.toContain(hex);
      expect(storage.set).not.toHaveBeenCalled();
      expect(sentry.captureException).not.toHaveBeenCalled();
      // Panel error payloads are a fixed vocabulary.
      for (const reply of replies) {
        const error = (reply as { error?: unknown }).error;
        if (error !== undefined) expect([CIP113_HOLD_REFUSED, CIP113_HOLD_WRONG_PASSWORD, CIP113_DECLINE_ERROR]).toContain(error);
      }
    } finally {
      g.Sentry = saved.Sentry;
      g.chrome = saved.chrome;
    }
  });
});
