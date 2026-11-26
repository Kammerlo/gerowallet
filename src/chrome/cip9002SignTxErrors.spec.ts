// src/chrome/cip9002SignTxErrors.spec.ts
//
// The notes CIP's "Errors of signTx" (§7.5): a refusal before any prompt is APIError -3 (Refused) with the reason as
// info; a decline, an approval that expired and a block after the password reject `api.cip9002.signTx` with CIP-30
// TxSignError code 2 (UserDeclined). The background answers all three as the panel's decline, 'user_rejected'
// (cip113RelaxedSign.ts); the page wrapper (webpage.ts `cip9002SignTx`) turns that into code 2. The base
// `api.signTx` (which CIP-95's signTx is too) keeps 'user_rejected'. Each of the three answers is taken from the
// background's own controller, then crosses the real page messaging (Messaging.sendToContent) as the content script
// would deliver it.
import { describe, it, expect, beforeAll, afterEach, vi } from 'vitest';
import { Cardano, Serialization } from '@cardano-sdk/core';
import { Hash28ByteBase16 } from '@cardano-sdk/crypto';
import { APIError, SENDER, TARGET, TxSignError, CIP113_SIGN_REFUSAL_MESSAGE } from '@/chrome/config';
import { cip9002SignTx, signTx } from '@/chrome/webpage';
import { Cip113SignAuthorizations, type Cip113SignEvidence } from '@/services/cip9002/cip113SignGate';
import {
  CIP113_DECLINE_ERROR,
  CIP113_HOLD_TTL_MS,
  Cip113HoldNotSigned,
  Cip113RelaxedSign,
  cip113ReleaseAnswer,
  type PendingSignTxEntry,
  type RelaxedSignDeps,
  type Verifier,
} from '@/services/cip9002/cip113RelaxedSign';

const PW = 'correct horse battery staple';
const WALLET = 7;
const ORIGIN = 'https://cnote.example';
const WITNESSES = 'a10081825820' + 'ee'.repeat(32) + '5840' + 'ff'.repeat(64);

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
  TXID = String(Serialization.Transaction.fromCbor(Serialization.TxCBOR(txCbor)).toCore().id);
  evidence = { requestTxCbor: txCbor, producing: new Map([['11'.repeat(32), { kind: 'tx' as const, hex: '84a0' }]]) };
});

afterEach(() => vi.restoreAllMocks());

/** The background's relaxed-sign controller with stub deps (as cip113RelaxedSign.spec.ts), one pending signTx. */
function controllerWith(verifier: Verifier) {
  const clock = { now: 1_000_000 };
  const auth = new Cip113SignAuthorizations(10 * 60 * 1000, () => clock.now);
  const pendings = new Map<string, PendingSignTxEntry>();
  const replies: Array<{ error: string }> = [];
  const deps: RelaxedSignDeps = {
    pending: (id) => pendings.get(id),
    authorizations: auth,
    activeWalletId: () => WALLET,
    signHoldPath: async (_walletId, password, _tx, authorize) => {
      if (password !== PW) throw 'Wrong password';
      if (!(await authorize({ viewingKey: () => new Uint8Array(32).fill(7) }))) throw new Cip113HoldNotSigned();
      return { witnesses: WITNESSES };
    },
    grantedGenerations: async () => [],
    verifier,
    reply: (id, payload) => {
      replies.push(payload);
      pendings.delete(id);
    },
    sideEffects: { nexusMerge: async (_cbor, _tx, witnesses) => witnesses, recordOwnSignedTx: async () => undefined },
    now: () => clock.now,
    setTimer: () => () => undefined,
  };
  const controller = new Cip113RelaxedSign(deps);
  const approvalId = auth.grant(TXID, WALLET, ORIGIN, evidence);
  const pendingId = 'pending-1';
  pendings.set(pendingId, {
    method: 'signTx',
    tabId: 5,
    walletId: String(WALLET),
    payload: { tx: txCbor, website: ORIGIN, cip113ApprovalId: approvalId, cip113: { txId: TXID } },
  });
  const binding = { txId: TXID, walletId: WALLET, origin: ORIGIN, approvalId, pendingId };
  return { controller, clock, replies, approvalId, pendingId, binding };
}

/** What the background answers the dApp for each of the three outcomes. */
async function backgroundAnswer(outcome: 'decline' | 'expired' | 'blocked-after-password'): Promise<unknown> {
  if (outcome === 'decline') {
    // The panel's decline is the port message {error: 'user_rejected'}; both signTx reply sites pass it on as is.
    return CIP113_DECLINE_ERROR;
  }
  if (outcome === 'expired') {
    // Verified and held, but Sign reaches the hold after it expired: the dApp's closure answers cip113ReleaseAnswer.
    const c = controllerWith(() => ({ ok: true, summary: {} }));
    const held = await c.controller.holdFor({ password: PW, approvalId: c.approvalId, pendingId: c.pendingId });
    expect(held).toHaveProperty('holdId');
    c.clock.now += CIP113_HOLD_TTL_MS + 1;
    const released = await c.controller.release((held as { holdId: string }).holdId, c.binding);
    expect(released).toEqual({ ok: false, declined: true });
    const answer = cip113ReleaseAnswer(released);
    expect('error' in answer).toBe(true);
    return (answer as { error: unknown }).error;
  }
  const c = controllerWith(() => ({ ok: false, blocked: 'change-sealed-to-stranger' }));
  // The password proved right, the verifier blocked: the panel shows the block, the user dismisses it.
  expect(await c.controller.holdFor({ password: PW, approvalId: c.approvalId, pendingId: c.pendingId }))
    .toEqual({ blocked: 'change-sealed-to-stranger' });
  expect(c.controller.wipeOnDecline(c.pendingId)).toBe(1);
  expect(c.replies).toHaveLength(1);
  return c.replies[0].error;
}

/** Answer every request the page posts with `error`, as the content script would. */
function replyWithError(error: unknown) {
  const posted: Array<{ method: string }> = [];
  vi.spyOn(window, 'postMessage').mockImplementation((message: unknown) => {
    const { id, method } = message as { id: string; method: string };
    posted.push({ method });
    queueMicrotask(() => window.dispatchEvent(new MessageEvent('message', {
      data: { id, error, target: TARGET, sender: SENDER.extension },
    })));
  });
  return posted;
}

const rejectionOf = (p: Promise<unknown>) => p.then(() => 'resolved', (e: unknown) => e);

describe('api.cip9002.signTx errors (notes CIP §7.5)', () => {
  it.each(['decline', 'expired', 'blocked-after-password'] as const)(
    'rejects %s with TxSignError code 2 (UserDeclined)',
    async (outcome) => {
      const answer = await backgroundAnswer(outcome);
      expect(answer).toBe('user_rejected');
      const posted = replyWithError(answer);
      const err = await rejectionOf(cip9002SignTx('84a0', true));
      expect(err).toEqual({ code: 2, info: TxSignError.UserDeclined.info });
      expect(err).toEqual(TxSignError.UserDeclined);
      expect(posted.map((m) => m.method)).toEqual(['cip9002_signTx']);
    },
  );

  it('passes a refusal before any prompt (APIError -3 with the reason as info) through unchanged', async () => {
    const refusal = { code: APIError.Refused.code, info: CIP113_SIGN_REFUSAL_MESSAGE };
    replyWithError(refusal);
    expect(await rejectionOf(cip9002SignTx('84a0'))).toEqual(refusal);
  });

  it('passes any other rejection (a popup TxSignError, an InternalError, another string) through unchanged', async () => {
    for (const other of [TxSignError.ProofGeneration, APIError.InternalError, 'wallet_changed_during_request']) {
      replyWithError(other);
      expect(await rejectionOf(cip9002SignTx('84a0'))).toEqual(other);
      vi.restoreAllMocks();
    }
  });

  it('keeps the base api.signTx (and CIP-95\'s, which is the base one) on \'user_rejected\'', async () => {
    const posted = replyWithError(CIP113_DECLINE_ERROR);
    expect(await rejectionOf(signTx('84a0', true))).toBe('user_rejected');
    expect(posted.map((m) => m.method)).toEqual(['signTx']);
  });

  it('answers each rejection with its own object, so a page that changes one cannot change the next', async () => {
    replyWithError(CIP113_DECLINE_ERROR);
    const first = (await rejectionOf(cip9002SignTx('84a0'))) as { info: string };
    first.info = 'changed';
    const second = await rejectionOf(cip9002SignTx('84a0'));
    expect(second).toEqual({ code: 2, info: 'User declined to sign the transaction.' });
    expect(TxSignError.UserDeclined.info).toBe('User declined to sign the transaction.');
  });
});
