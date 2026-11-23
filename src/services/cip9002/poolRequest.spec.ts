// src/services/cip9002/poolRequest.spec.ts
//
// The pool's page calls end to end (WP-87/88/89), with a real password wallet's root key and in-memory grants:
//  - getPoolProvingKey: per-origin consent with the password (a `pool` grant), then the password every time; returns
//    (ak, nk, ivk, owner, pkEnc) as derived from role 6 and never ask;
//  - signPoolSpend: no grant, no signature; the statement and the recipients' Joins are checked before any prompt; the
//    password unlocks verification and signing; the signature leaves only after the user confirms the verified summary;
//  - both refuse on any network but Preprod, a locked or disconnected wallet, a hardware wallet, another account, a
//    decline, and a wallet switch (AccountChange).
import { describe, it, expect, beforeAll } from 'vitest';
import { ready } from '@cardano-sdk/crypto';
import { resolvePrivateKey } from '@/shared/utils/resolver';
import { APIError } from '@/chrome/config';
import { Network } from '@/models/types';
import { withViewingScalarFor } from '@/services/cip9001/encryptionKeys';
import type { ConfidentialViewingGrant, ConfidentialViewingGrantScope } from '@/services/cip9001/encryptionKeyGrants';
import file from '@/services/cip9001/encryptionKeys.vectors.json';
import { beToBigint, publicKeyY } from '@/services/cip9002/confidentialNoteCipher';
import { publicProvingKey, verifyPoolSignature, withPoolKeys, type PoolKeys } from '@/services/cip9002/poolKeys';
import { POOL_PURPOSE, runPoolProvingKeyRequest, runPoolSpendRequest, type PoolPromptPayload, type PoolRequestDeps } from '@/services/cip9002/poolRequest';
import { chainOf, exitNoteForTest, initTx, joinTx, stmtNote } from '@/services/cip9002/testing/poolFixtures';
import poolVectors from '@/services/cip9002/pool_vectors.json';
import type { TransactionsCborFetcher } from '@/services/cip9002/cip113SignGate';

beforeAll(async () => {
  await ready();
});

const ORIGIN = 'https://pool.example';
const WALLET = { id: '7', chain: 'Cardano', type: 'Normal', encryptionMethod: 'password', network: Network.PREPROD };
const MNEMONIC = file.vectors.find((v) => v.networkId === 0 && v.account === 0 && v.generation === 0 && v.mnemonic.startsWith('abandon'))!.mnemonic;
const OWN_STAKE = 'a1'.repeat(28);
const BOB_STAKE = 'b2'.repeat(28);
// The vector pool id, so its init transaction (spending the vector seed) binds the recipients' Joins.
const POOL_ID = BigInt('0x' + poolVectors.poolId.poolId);
const SEED = `${poolVectors.poolId.seedTxHash}#${poolVectors.poolId.seedIndex}`;
const INIT = initTx({ poolId: POOL_ID, seedTxHash: poolVectors.poolId.seedTxHash, seedIndex: poolVectors.poolId.seedIndex });
const POOL = { initTxHash: INIT.id, seed: SEED };

const keysAt = (generation = 0): PoolKeys => withPoolKeys(resolvePrivateKey(MNEMONIC), 0, generation, 0, (k) => k);
const own = keysAt(0);
const viewY = withViewingScalarFor(resolvePrivateKey(MNEMONIC), 0, 0, 0, (s) => publicKeyY(beToBigint(s)));

interface Opts {
  network?: string | null;
  magic?: number | null;
  grants?: ConfidentialViewingGrant[];
  whitelisted?: boolean;
  locked?: boolean;
  wallet?: Partial<typeof WALLET>;
  answers?: unknown[];
  decline?: number;
  switchWalletAt?: number;
  revokeAt?: number;
  wrongPassword?: boolean;
  chain?: TransactionsCborFetcher;
}

const same = (a: ConfidentialViewingGrantScope, b: ConfidentialViewingGrantScope) =>
  a.walletId === b.walletId && a.origin === b.origin && a.purpose === b.purpose && a.accountIndex === b.accountIndex && a.generation === b.generation;
const poolGrant = (generation = 0): ConfidentialViewingGrant =>
  ({ walletId: WALLET.id, origin: ORIGIN, purpose: POOL_PURPOSE, accountIndex: 0, generation, grantedAt: 1, outputs: 0 });

function harness(o: Opts = {}) {
  const grants = [...(o.grants ?? [])];
  const prompts: PoolPromptPayload[] = [];
  let active: Record<string, unknown> | null = { ...WALLET, ...o.wallet };
  let derived = 0;
  const deps: PoolRequestDeps = {
    isWhitelisted: () => o.whitelisted ?? true,
    isLocked: () => o.locked ?? false,
    activeWallet: () => active as never,
    network: () => (o.network === undefined ? Network.PREPROD : o.network),
    networkMagic: () => (o.magic === undefined ? 1 : o.magic),
    getGrant: async (scope) => grants.find((g) => same(g, scope)) ?? null,
    addGrant: async (scope, outputs) => {
      grants.push({ ...scope, grantedAt: 2, outputs });
    },
    prompt: async (payload) => {
      prompts.push(payload);
      const i = prompts.length - 1;
      if (o.switchWalletAt === i) active = { ...WALLET, id: '8' };
      if (o.revokeAt === i) grants.length = 0;
      if (o.decline === i) throw new Error('user_rejected');
      return o.answers?.[i] ?? (payload.op === 'spendConfirm' ? { confirmed: true } : { password: 'pw' });
    },
    withRootKey: async (_pw, use) => {
      if (o.wrongPassword) throw new Error('Wrong password');
      derived += 1;
      return use(resolvePrivateKey(MNEMONIC));
    },
    ownStakeKeyHash: () => OWN_STAKE,
    fetchTransactionsCbor: o.chain ?? chainOf([]),
  };
  return { deps, grants, prompts, derived: () => derived };
}

// ── getPoolProvingKey ─────────────────────────────────────────────────────

describe('getPoolProvingKey', () => {
  it('asks for consent with the password, returns the derived proving key (never ask) and records a pool grant', async () => {
    const h = harness();
    const reply = await runPoolProvingKeyRequest(ORIGIN, {}, undefined, h.deps);
    expect(reply).toEqual({ data: publicProvingKey(own) });
    const data = (reply as unknown as { data: Record<string, string> }).data;
    expect(Object.keys(data).sort()).toEqual(['akX', 'akY', 'ivk', 'nk', 'owner', 'pkEncX', 'pkEncY']);
    expect(Object.values(data)).not.toContain(own.ask.toString());
    expect(h.prompts).toEqual([{ website: ORIGIN, favIconUrl: undefined, op: 'provingKey', generation: 0, consent: true }]);
    expect(h.grants).toEqual([expect.objectContaining({ walletId: WALLET.id, origin: ORIGIN, purpose: 'pool', accountIndex: 0, generation: 0 })]);
  });

  it('with a grant still asks for the password, without the consent screen', async () => {
    const h = harness({ grants: [poolGrant()] });
    expect(await runPoolProvingKeyRequest(ORIGIN, { generation: 0 }, undefined, h.deps)).toEqual({ data: publicProvingKey(own) });
    expect(h.prompts[0]).toMatchObject({ op: 'provingKey', consent: false });
    expect(h.derived()).toBe(1);
  });

  it('derives per generation; a grant for one generation is not consent for another', async () => {
    const h = harness({ grants: [poolGrant(0)] });
    const reply = await runPoolProvingKeyRequest(ORIGIN, { generation: 1 }, undefined, h.deps);
    expect(reply).toEqual({ data: publicProvingKey(keysAt(1)) });
    expect(keysAt(1).owner).not.toBe(own.owner);
    expect(h.prompts[0]).toMatchObject({ consent: true, generation: 1 });
  });

  it('a viewing grant is not a pool grant', async () => {
    const h = harness({ grants: [{ ...poolGrant(), purpose: 'viewing' }] });
    await runPoolProvingKeyRequest(ORIGIN, {}, undefined, h.deps);
    expect(h.prompts[0]).toMatchObject({ consent: true });
  });

  it('refuses before any prompt: other networks, unknown magic, disconnected, locked, a wallet that cannot derive', async () => {
    const cases: Opts[] = [
      { network: Network.PREVIEW, magic: 2 }, { network: Network.MAINNET, magic: 764824073 }, { network: null }, { network: 'Unknown' },
      { magic: null }, { magic: 764824073 }, { whitelisted: false }, { locked: true },
      { wallet: { type: 'Ledger' } }, { wallet: { encryptionMethod: 'mpc' } }, { wallet: { encryptionMethod: 'prf' } },
    ];
    for (const c of cases) {
      const h = harness(c);
      expect(await runPoolProvingKeyRequest(ORIGIN, {}, undefined, h.deps)).toEqual({ error: APIError.Refused });
      expect(h.prompts).toEqual([]);
    }
    expect(await runPoolProvingKeyRequest(undefined, {}, undefined, harness().deps)).toEqual({ error: APIError.Refused });
  });

  it('refuses another account and rejects a malformed selector, before any prompt', async () => {
    const h = harness();
    expect(await runPoolProvingKeyRequest(ORIGIN, { accountIndex: 1 }, undefined, h.deps)).toEqual({ error: APIError.Refused });
    expect(await runPoolProvingKeyRequest(ORIGIN, { generation: -1 }, undefined, h.deps)).toEqual({ error: APIError.InvalidRequest });
    expect(await runPoolProvingKeyRequest(ORIGIN, { generation: '0' }, undefined, h.deps)).toEqual({ error: APIError.InvalidRequest });
    expect(h.prompts).toEqual([]);
  });

  it('a decline, an empty password or a wrong one releases nothing and records no grant', async () => {
    for (const o of [{ decline: 0 }, { answers: [{ password: '' }] }, { answers: [{}] }, { wrongPassword: true }] as Opts[]) {
      const h = harness(o);
      expect(await runPoolProvingKeyRequest(ORIGIN, {}, undefined, h.deps)).toEqual({ error: APIError.Refused });
      expect(h.grants).toEqual([]);
    }
  });

  it('a wallet switch during the prompt is AccountChange; a grant revoked meanwhile is a refusal', async () => {
    expect(await runPoolProvingKeyRequest(ORIGIN, {}, undefined, harness({ switchWalletAt: 0 }).deps)).toEqual({ error: APIError.AccountChange });
    const h = harness({ grants: [poolGrant()], revokeAt: 0 });
    expect(await runPoolProvingKeyRequest(ORIGIN, {}, undefined, h.deps)).toEqual({ error: APIError.Refused });
    expect(h.derived()).toBe(0);
  });
});

// ── signPoolSpend ─────────────────────────────────────────────────────────

const joinStmt = (over: Record<string, unknown> = {}) =>
  ({ kind: 'join', poolId: POOL_ID.toString(), stakeCred: BigInt('0x' + OWN_STAKE).toString(), expiry: '1900000000000', validUntil: '1800000000000', ...over });
const sig = (r: unknown) => {
  const d = (r as { data: { rX: string; rY: string; s: string } }).data;
  return { rX: BigInt(d.rX), rY: BigInt(d.rY), s: BigInt(d.s) };
};

describe('signPoolSpend', () => {
  it('needs the pool grant: without it nothing is prompted or derived', async () => {
    const h = harness();
    expect(await runPoolSpendRequest(ORIGIN, { statement: joinStmt() }, undefined, h.deps)).toEqual({ error: APIError.Refused });
    expect(h.prompts).toEqual([]);
    expect(h.derived()).toBe(0);
    // Another generation's grant does not count either.
    const g = harness({ grants: [poolGrant(1)] });
    expect(await runPoolSpendRequest(ORIGIN, { statement: joinStmt() }, undefined, g.deps)).toEqual({ error: APIError.Refused });
  });

  it('makes Gero fetch nothing for a site without the pool grant', async () => {
    const calls: string[][] = [];
    const h = harness({ chain: chainOf([], calls) });
    const pay = {
      kind: 'pay', poolId: POOL_ID.toString(), validUntil: '1800000000000', pool: POOL, inputs: [{ v: '10', rho: '1', pos: 0 }],
      outputs: [
        { v: '4', rho: '2', owner: '5', pkEncY: '6', joinTxHash: 'ab'.repeat(32) },
        { v: '6', rho: '3', owner: own.owner.toString(), pkEncY: own.pkEncY.toString() },
      ],
    };
    expect(await runPoolSpendRequest(ORIGIN, { statement: pay }, undefined, h.deps)).toEqual({ error: APIError.Refused });
    expect(calls).toEqual([]);
    // With the grant, the same statement is checked on chain (and refused: that Join does not exist).
    const g = harness({ grants: [poolGrant()], chain: chainOf([], calls) });
    expect(await runPoolSpendRequest(ORIGIN, { statement: pay }, undefined, g.deps)).toEqual({ error: { code: APIError.Refused.code, info: 'pool-init-unconfirmed' } });
    expect(calls).toEqual([[INIT.id]]);
  });

  it('unlocks with the password, shows the verified summary, and releases the signature only on confirmation', async () => {
    const h = harness({ grants: [poolGrant()] });
    const reply = await runPoolSpendRequest(ORIGIN, { statement: joinStmt() }, undefined, h.deps);
    expect(h.prompts.map((p) => p.op)).toEqual(['spendUnlock', 'spendConfirm']);
    expect(h.prompts[0]).toMatchObject({ kind: 'join', generation: 0 });
    expect(h.prompts[1]).toMatchObject({ summary: { kind: 'join', expiry: '1900000000000' } });
    expect(Object.keys((reply as { data: object }).data).sort()).toEqual(['rX', 'rY', 's']);
    const { joinMessage } = await import('@/services/cip9002/poolKeys');
    const m = joinMessage({ poolId: POOL_ID, stakeCred: BigInt('0x' + OWN_STAKE), pkEncY: own.pkEncY, expiry: 1_900_000_000_000n, validUntil: 1_800_000_000_000n });
    expect(verifyPoolSignature(own.akX, own.akY, m, sig(reply))).toBe(true);
  });

  it('releases nothing on a declined summary, an unconfirmed answer, or a switch at either step', async () => {
    for (const o of [{ decline: 1 }, { answers: [{ password: 'pw' }, { confirmed: 'yes' }] }, { decline: 0 }] as Opts[]) {
      expect(await runPoolSpendRequest(ORIGIN, { statement: joinStmt() }, undefined, harness({ grants: [poolGrant()], ...o }).deps))
        .toEqual({ error: APIError.Refused });
    }
    expect(await runPoolSpendRequest(ORIGIN, { statement: joinStmt() }, undefined, harness({ grants: [poolGrant()], switchWalletAt: 1 }).deps))
      .toEqual({ error: APIError.AccountChange });
    expect(await runPoolSpendRequest(ORIGIN, { statement: joinStmt() }, undefined, harness({ grants: [poolGrant()], revokeAt: 1 }).deps))
      .toEqual({ error: APIError.Refused });
  });

  it('refuses a malformed statement (InvalidRequest) and an unverifiable recipient (Refused, with the reason) before any prompt', async () => {
    const h = harness({ grants: [poolGrant()] });
    expect(await runPoolSpendRequest(ORIGIN, { statement: { kind: 'join' } }, undefined, h.deps)).toEqual({ error: APIError.InvalidRequest });
    expect(await runPoolSpendRequest(ORIGIN, {}, undefined, h.deps)).toEqual({ error: APIError.InvalidRequest });
    const bob = keysAt(3);
    const failed = joinTx({ poolId: POOL_ID, owner: bob.owner, pkEncY: bob.pkEncY, stakeKeyHash: BOB_STAKE, isValid: false });
    const pay = {
      kind: 'pay', poolId: POOL_ID.toString(), validUntil: '1800000000000', pool: POOL, inputs: [{ v: '10', rho: '1', pos: 0 }],
      outputs: [
        { v: '4', rho: '2', owner: bob.owner.toString(), pkEncY: bob.pkEncY.toString(), joinTxHash: failed.id },
        { v: '6', rho: '3', owner: own.owner.toString(), pkEncY: own.pkEncY.toString() },
      ],
    };
    const g = harness({ grants: [poolGrant()], chain: chainOf([INIT, failed]) });
    expect(await runPoolSpendRequest(ORIGIN, { statement: pay }, undefined, g.deps)).toEqual({ error: { code: APIError.Refused.code, info: 'join-failed' } });
    expect(h.prompts).toEqual([]);
    expect(g.prompts).toEqual([]);
  });

  it('a pay to a verified member: the summary names the recipient\'s stake address and the change', async () => {
    const bob = keysAt(3);
    const join = joinTx({ poolId: POOL_ID, owner: bob.owner, pkEncY: bob.pkEncY, stakeKeyHash: BOB_STAKE });
    const pay = {
      kind: 'pay', poolId: POOL_ID.toString(), validUntil: '1800000000000', pool: POOL, inputs: [{ v: '10', rho: '1', pos: 0 }],
      outputs: [
        { v: '4', rho: '2', owner: bob.owner.toString(), pkEncY: bob.pkEncY.toString(), joinTxHash: join.id },
        { v: '6', rho: '3', owner: own.owner.toString(), pkEncY: own.pkEncY.toString() },
      ],
    };
    const h = harness({ grants: [poolGrant()], chain: chainOf([INIT, join]) });
    const reply = await runPoolSpendRequest(ORIGIN, { statement: pay }, undefined, h.deps);
    expect('data' in reply).toBe(true);
    const summary = (h.prompts[1] as { summary: { lines: Array<{ to: string; v: string; recipient?: string }> } }).summary;
    expect(summary.lines[0]).toMatchObject({ to: 'recipient', v: '4' });
    expect(summary.lines[0].recipient).toMatch(/^stake_test1/);
    expect(summary.lines[1]).toEqual({ to: 'change', v: '6' });
  });

  it('refuses a statement the keys contradict, after unlocking, with the reason and no confirmation step', async () => {
    const h = harness({ grants: [poolGrant()] });
    const reply = await runPoolSpendRequest(ORIGIN, { statement: joinStmt({ stakeCred: BigInt('0x' + BOB_STAKE).toString() }) }, undefined, h.deps);
    expect(reply).toEqual({ error: { code: APIError.Refused.code, info: 'not-own-stake-key' } });
    expect(h.prompts.map((p) => p.op)).toEqual(['spendUnlock']);
  });

  it('opens an exit to itself with the wallet\'s own viewing key, and refuses one that opens to another value', async () => {
    const exit = (v: bigint) => ({
      kind: 'exit', poolId: POOL_ID.toString(), validUntil: '1800000000000', input: { v: '60', rho: '17', pos: 4 },
      note: stmtNote(exitNoteForTest(v, viewY)), recipientCred: BigInt('0x' + OWN_STAKE).toString(),
    });
    const ok = harness({ grants: [poolGrant()] });
    expect('data' in (await runPoolSpendRequest(ORIGIN, { statement: exit(60n) }, undefined, ok.deps))).toBe(true);
    expect(ok.prompts[1]).toMatchObject({ summary: { kind: 'exit', v: '60', own: true } });
    const bad = harness({ grants: [poolGrant()] });
    expect(await runPoolSpendRequest(ORIGIN, { statement: exit(61n) }, undefined, bad.deps))
      .toEqual({ error: { code: APIError.Refused.code, info: 'exit-value-mismatch' } });
  });

  it('refuses on every network but Preprod, and when locked or disconnected, before any prompt', async () => {
    const cases: Opts[] = [
      { network: Network.PREVIEW, magic: 2 }, { network: Network.MAINNET, magic: 764824073 }, { network: null },
      { whitelisted: false }, { locked: true }, { wallet: { type: 'Trezor' } },
    ];
    for (const c of cases) {
      const h = harness({ grants: [poolGrant()], ...c });
      expect(await runPoolSpendRequest(ORIGIN, { statement: joinStmt() }, undefined, h.deps)).toEqual({ error: APIError.Refused });
      expect(h.prompts).toEqual([]);
    }
  });
});
