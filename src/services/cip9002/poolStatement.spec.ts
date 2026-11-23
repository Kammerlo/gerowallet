// src/services/cip9002/poolStatement.spec.ts
//
// signPoolSpend's checks (WP-88): Gero recomputes leaves, nullifiers and m from the statement's openings; a recipient's
// Join is read from Gero's own provider (hash-checked, valid, the pool's state with datum[0] = poolId, a redeemer naming
// the output's owner and pkEncY); a join is for the wallet's own stake key with its own pkEnc; an exit to itself must
// open with its own viewing key to exactly v. Every mismatch is a refusal, and nothing is signed.
import { describe, it, expect, beforeAll } from 'vitest';
import { Cardano } from '@cardano-sdk/core';
import { ready } from '@cardano-sdk/crypto';
import vectors from '@/services/cip9002/pool_vectors.json';
import {
  exitMessage,
  joinMessage,
  leafOf,
  nullifierOf,
  payMessage,
  poolKeysFromSecrets,
  verifyPoolSignature,
  CRED_TYPE_BIT,
} from '@/services/cip9002/poolKeys';
import {
  classifyExitNote,
  parsePoolStatement,
  poolIdOfSeed,
  seedCbor,
  prepareStatement,
  PoolStatementError,
  verifyAndSignStatement,
  verifyStatement,
  type ExitNote,
  type PoolSignContext,
} from '@/services/cip9002/poolStatement';
import { openNote } from '@/services/cip9002/cip113NoteOpening';
import { publicKeyYOf, viewingKeyForTest } from '@/services/cip9002/testing/cip113NoteFixtures';
import { bytes, chainOf, constr, CORE, exitNoteForTest, hex28, initTx, joinRedeemer, joinTx, stmtNote } from '@/services/cip9002/testing/poolFixtures';
import { withdrawalRedeemers } from '@/services/cip9002/poolTx';

beforeAll(async () => {
  await ready();
});

const B = (s: string | number) => BigInt(s);
const alice = poolKeysFromSecrets(B(vectors.keys.ask), B(vectors.keys.nk));
const bob = poolKeysFromSecrets(0x1234567n, 0x89abcdefn);
// The pool id the seed hashes to (pool_vectors.json `poolId`), so the init transaction can bind it.
const POOL_ID = B('0x' + vectors.poolId.poolId);
const SEED_TX = vectors.poolId.seedTxHash;
const SEED_INDEX = vectors.poolId.seedIndex;
const INIT = initTx({ poolId: POOL_ID, seedTxHash: SEED_TX, seedIndex: SEED_INDEX });
const POOL = { initTxHash: INIT.id, seed: `${SEED_TX}#${SEED_INDEX}` };
const VALID_UNTIL = '1800000000000';
const OWN_STAKE = 'a1'.repeat(28);
const BOB_STAKE = 'b2'.repeat(28);
const SK_VIEW = viewingKeyForTest(3);
const PK_VIEW_Y = publicKeyYOf(SK_VIEW);

const ctx = (over: Partial<PoolSignContext> = {}): PoolSignContext => ({
  ownStakeKeyHash: OWN_STAKE,
  networkId: Cardano.NetworkId.Testnet,
  openOwnExitNote: (note: ExitNote) => {
    if (note.pkY !== PK_VIEW_Y) return null;
    const c = classifyExitNote(note);
    if (!c) return null;
    const o = openNote(c, SK_VIEW);
    return o.kind === 'opened' ? o.v : null;
  },
  ...over,
});

const stakeAddr = (hash: string, type = Cardano.CredentialType.KeyHash) =>
  Cardano.RewardAddress.fromCredentials(Cardano.NetworkId.Testnet, { type, hash: hash as never }).toAddress().toBech32();

/** Expect a refusal with `reason` from phase A or B. */
async function refusal(statement: unknown, fetch = chainOf([]), c = ctx()): Promise<string> {
  try {
    const prepared = await prepareStatement(statement, fetch);
    verifyAndSignStatement(prepared, alice, c);
  } catch (e) {
    if (e instanceof PoolStatementError) return e.reason;
    throw e;
  }
  return 'signed';
}

// ── join ────────────────────────────────────────────────────────────────────

const joinStmt = (over: Record<string, unknown> = {}) =>
  ({ kind: 'join', poolId: POOL_ID.toString(), stakeCred: B('0x' + OWN_STAKE).toString(), expiry: '1900000000000', validUntil: VALID_UNTIL, ...over });

describe('signPoolSpend: join', () => {
  it('signs the vector join message for the wallet\'s own stake key and its own pkEnc', async () => {
    const v = vectors.messages.join;
    const own = hex28(B(v.stakeCred));
    const prepared = await prepareStatement({ kind: 'join', poolId: v.poolId, stakeCred: v.stakeCred, expiry: v.expiry, validUntil: v.validUntil }, chainOf([]));
    const r = verifyAndSignStatement(prepared, alice, ctx({ ownStakeKeyHash: own }));
    expect(r.m).toBe(B(v.m));
    expect(r.summary).toEqual({ kind: 'join', poolId: hex28(B(v.poolId)), expiry: v.expiry, validUntil: v.validUntil });
    expect(verifyPoolSignature(alice.akX, alice.akY, r.m, { rX: B(r.signature.rX), rY: B(r.signature.rY), s: B(r.signature.s) })).toBe(true);
  });

  it('uses Gero\'s own pkEnc: m changes with the keys, and the page cannot supply one', async () => {
    const prepared = await prepareStatement(joinStmt(), chainOf([]));
    const { m } = verifyStatement(prepared, alice, ctx());
    expect(m).toBe(joinMessage({ poolId: POOL_ID, stakeCred: B('0x' + OWN_STAKE), pkEncY: alice.pkEncY, expiry: 1_900_000_000_000n, validUntil: B(VALID_UNTIL) }));
    expect(await refusal(joinStmt({ pkEncY: bob.pkEncY.toString() }))).toBe('malformed');
  });

  it('refuses another stake key, a script credential with the same hash, and an unknown own key', async () => {
    expect(await refusal(joinStmt({ stakeCred: B('0x' + BOB_STAKE).toString() }))).toBe('not-own-stake-key');
    expect(await refusal(joinStmt({ stakeCred: (CRED_TYPE_BIT + B('0x' + OWN_STAKE)).toString() }))).toBe('not-own-stake-key');
    expect(await refusal(joinStmt(), chainOf([]), ctx({ ownStakeKeyHash: null }))).toBe('not-own-stake-key');
  });
});

// ── pay ─────────────────────────────────────────────────────────────────────

const BOB_JOIN = joinTx({ poolId: POOL_ID, owner: bob.owner, pkEncY: bob.pkEncY, stakeKeyHash: BOB_STAKE });
const IN = { v: '60', rho: vectors.leaf.rho, pos: vectors.leaf.pos };
const toBob = (over: Record<string, unknown> = {}) =>
  ({ v: '25', rho: '77', owner: bob.owner.toString(), pkEncY: bob.pkEncY.toString(), joinTxHash: BOB_JOIN.id, ...over });
const change = (over: Record<string, unknown> = {}) =>
  ({ v: '35', rho: '88', owner: alice.owner.toString(), pkEncY: alice.pkEncY.toString(), ...over });
const payStmt = (over: Record<string, unknown> = {}) =>
  ({ kind: 'pay', poolId: POOL_ID.toString(), validUntil: VALID_UNTIL, pool: POOL, inputs: [IN], outputs: [toBob(), change()], ...over });

describe('signPoolSpend: pay', () => {
  it('recomputes the input\'s nullifier (the vector\'s), both output leaves and m; shows the recipient and the change', async () => {
    const prepared = await prepareStatement(payStmt(), chainOf([INIT, BOB_JOIN]));
    const r = verifyAndSignStatement(prepared, alice, ctx());
    expect(leafOf(60n, alice.owner, B(IN.rho))).toBe(B(vectors.leaf.leaf));
    expect(r.m).toBe(payMessage({
      poolId: POOL_ID, nf1: B(vectors.leaf.nullifier), nf2: 0n,
      leaf1: leafOf(25n, bob.owner, 77n), leaf2: leafOf(35n, alice.owner, 88n), validUntil: B(VALID_UNTIL),
    }));
    expect(r.summary).toEqual({
      kind: 'pay', poolId: hex28(POOL_ID), validUntil: VALID_UNTIL,
      lines: [{ to: 'recipient', v: '25', recipient: stakeAddr(BOB_STAKE) }, { to: 'change', v: '35' }],
    });
    expect(verifyPoolSignature(alice.akX, alice.akY, r.m, { rX: B(r.signature.rX), rY: B(r.signature.rY), s: B(r.signature.s) })).toBe(true);
  });

  it('computes nf2 for a second input', async () => {
    const second = { v: '5', rho: '99', pos: 6 };
    const prepared = await prepareStatement(payStmt({ inputs: [IN, second], outputs: [toBob({ v: '30' }), change()] }), chainOf([INIT, BOB_JOIN]));
    const { m } = verifyStatement(prepared, alice, ctx());
    expect(m).toBe(payMessage({
      poolId: POOL_ID, nf1: B(vectors.leaf.nullifier), nf2: nullifierOf(alice.nk, leafOf(5n, alice.owner, 99n), 6n),
      leaf1: leafOf(30n, bob.owner, 77n), leaf2: leafOf(35n, alice.owner, 88n), validUntil: B(VALID_UNTIL),
    }));
  });

  it('refuses unbalanced values and values of 2^64 or more', async () => {
    expect(await refusal(payStmt({ outputs: [toBob({ v: '26' }), change()] }), chainOf([INIT, BOB_JOIN]))).toBe('unbalanced');
    const big = (1n << 64n).toString();
    expect(await refusal(payStmt({ inputs: [{ ...IN, v: big }] }), chainOf([INIT, BOB_JOIN]))).toBe('malformed');
    expect(await refusal(payStmt({ outputs: [toBob({ v: big }), change()] }), chainOf([INIT, BOB_JOIN]))).toBe('malformed');
  });

  it('refuses an input whose named owner is not this wallet\'s pool owner', async () => {
    expect(await refusal(payStmt({ inputs: [{ ...IN, owner: bob.owner.toString() }] }), chainOf([INIT, BOB_JOIN]))).toBe('not-own-input');
    // The same input named with the wallet's own owner is fine.
    expect(await refusal(payStmt({ inputs: [{ ...IN, owner: alice.owner.toString() }] }), chainOf([INIT, BOB_JOIN]))).toBe('signed');
  });

  it('refuses a mismatched leaf: the same opening twice (equal nullifiers) and an inactive second input', async () => {
    expect(await refusal(payStmt({ inputs: [IN, IN], outputs: [toBob({ v: '85' }), change()] }), chainOf([INIT, BOB_JOIN]))).toBe('duplicate-input');
    expect(await refusal(payStmt({ inputs: [IN, { v: '0', rho: '1', pos: 2 }] }), chainOf([INIT, BOB_JOIN]))).toBe('malformed');
  });

  it('refuses an output to another owner without a verified Join', async () => {
    const { joinTxHash: _, ...noJoin } = toBob();
    expect(await refusal(payStmt({ outputs: [noJoin, change()] }))).toBe('recipient-unverified');
  });

  it('refuses a Join that is not on chain, or that the provider returns under another id', async () => {
    expect(await refusal(payStmt(), chainOf([INIT]))).toBe('join-unconfirmed');
    const other = joinTx({ poolId: POOL_ID, owner: bob.owner, pkEncY: bob.pkEncY, stakeKeyHash: 'c3'.repeat(28) });
    const lying = async (hashes: string[]) =>
      (hashes.includes(INIT.id) ? [{ tx_hash: INIT.id, cbor: INIT.cbor }] : [{ tx_hash: BOB_JOIN.id, cbor: other.cbor }]);
    expect(await refusal(payStmt(), lying)).toBe('join-unconfirmed');
  });

  it('refuses a failed Join (isValid = false)', async () => {
    const failed = joinTx({ poolId: POOL_ID, owner: bob.owner, pkEncY: bob.pkEncY, stakeKeyHash: BOB_STAKE, isValid: false });
    expect(await refusal(payStmt({ outputs: [toBob({ joinTxHash: failed.id }), change()] }), chainOf([INIT, failed]))).toBe('join-failed');
  });

  it('refuses a Join of another pool: datum, NFT, state address, redeemer purpose or the core\'s withdrawal', async () => {
    const cases = [
      joinTx({ poolId: POOL_ID, owner: bob.owner, pkEncY: bob.pkEncY, stakeKeyHash: BOB_STAKE, datumPoolId: POOL_ID + 1n }),
      joinTx({ poolId: POOL_ID, owner: bob.owner, pkEncY: bob.pkEncY, stakeKeyHash: BOB_STAKE, nftPoolId: POOL_ID + 1n }),
      joinTx({ poolId: POOL_ID, owner: bob.owner, pkEncY: bob.pkEncY, stakeKeyHash: BOB_STAKE, stateScript: 'e4'.repeat(28) }),
      joinTx({ poolId: POOL_ID, owner: bob.owner, pkEncY: bob.pkEncY, stakeKeyHash: BOB_STAKE, purpose: Cardano.RedeemerPurpose.spend }),
      joinTx({ poolId: POOL_ID, owner: bob.owner, pkEncY: bob.pkEncY, stakeKeyHash: BOB_STAKE, noCoreWithdrawal: true }),
      joinTx({ poolId: POOL_ID + 1n, owner: bob.owner, pkEncY: bob.pkEncY, stakeKeyHash: BOB_STAKE }),
    ];
    for (const tx of cases) {
      expect(await refusal(payStmt({ outputs: [toBob({ joinTxHash: tx.id }), change()] }), chainOf([INIT, tx]))).toBe('join-other-pool');
    }
  });

  it('refuses a Join of this pool that names another owner or another pkEnc', async () => {
    const wrongOwner = joinTx({ poolId: POOL_ID, owner: bob.owner + 1n, pkEncY: bob.pkEncY, stakeKeyHash: BOB_STAKE });
    const wrongKey = joinTx({ poolId: POOL_ID, owner: bob.owner, pkEncY: alice.pkEncY, stakeKeyHash: BOB_STAKE });
    for (const tx of [wrongOwner, wrongKey]) {
      expect(await refusal(payStmt({ outputs: [toBob({ joinTxHash: tx.id }), change()] }), chainOf([INIT, tx]))).toBe('join-mismatch');
    }
  });

  it('refuses change sealed to another key', async () => {
    expect(await refusal(payStmt({ outputs: [toBob(), change({ pkEncY: bob.pkEncY.toString() })] }), chainOf([INIT, BOB_JOIN]))).toBe('own-output-key');
  });

  it('refuses malformed statements: shape, counts, ranges, encodings, extra fields', async () => {
    const bad: unknown[] = [
      null, 'pay', { kind: 'spend' },
      payStmt({ inputs: [] }), payStmt({ inputs: [IN, IN, IN] }), payStmt({ outputs: [toBob()] }),
      payStmt({ outputs: [toBob(), change(), change()] }), payStmt({ poolId: (1n << 224n).toString() }),
      payStmt({ validUntil: '01' }), payStmt({ validUntil: 1800000000000 }), payStmt({ extra: 1 }),
      payStmt({ inputs: [{ ...IN, pos: -1 }] }), payStmt({ inputs: [{ ...IN, rho: '-1' }] }),
      payStmt({ outputs: [toBob({ joinTxHash: 'AB'.repeat(32) }), change()] }), payStmt({ generation: -1 }), payStmt({ accountIndex: 1 }),
    ];
    for (const s of bad) expect(await refusal(s, chainOf([INIT, BOB_JOIN]))).toBe('malformed');
  });
});

// ── the pool's init transaction (the Join binding) ─────────────────────────

const FAKE_CORE = 'f4'.repeat(28);

describe('signPoolSpend: a Join is bound to the pool\'s init transaction', () => {
  it('encodes the seed as Aiken does and hashes it to the vector pool id', () => {
    expect(Buffer.from(seedCbor(SEED_TX, SEED_INDEX)).toString('hex')).toBe(vectors.poolId.cbor);
    expect(poolIdOfSeed(SEED_TX, SEED_INDEX)).toBe(vectors.poolId.poolId);
    const tail = (i: number) => Buffer.from(seedCbor(SEED_TX, i)).toString('hex').slice(10 + 64);
    expect([0, 23, 24, 255, 256, 65535, 65536].map(tail)).toEqual(['00ff', '17ff', '1818ff', '18ffff', '190100ff', '19ffffff', '1a00010000ff']);
  });

  it('refuses a fake core that mints the same pool id elsewhere: its Join names a core the init did not mint under', async () => {
    const fakeJoin = joinTx({ poolId: POOL_ID, owner: bob.owner, pkEncY: bob.pkEncY, stakeKeyHash: BOB_STAKE, core: FAKE_CORE });
    const fakeMint = initTx({ poolId: POOL_ID, core: FAKE_CORE, seedTxHash: 'cd'.repeat(32), seedIndex: 0 });
    const out = [toBob({ joinTxHash: fakeJoin.id }), change()];
    expect(await refusal(payStmt({ outputs: out }), chainOf([INIT, fakeMint, fakeJoin]))).toBe('join-other-pool');
    // Naming the fake core's mint as the init: it does not spend the seed.
    expect(await refusal(payStmt({ outputs: out, pool: { ...POOL, initTxHash: fakeMint.id } }), chainOf([fakeMint, fakeJoin])))
      .toBe('pool-seed-unspent');
    // The real core's Join still passes with the same init.
    expect(await refusal(payStmt(), chainOf([INIT, fakeMint, BOB_JOIN]))).toBe('signed');
  });

  it('refuses when the init transaction does not mint exactly +1 of the Join\'s core under the pool id', async () => {
    for (const init of [
      initTx({ poolId: POOL_ID, seedTxHash: SEED_TX, seedIndex: SEED_INDEX, quantity: 2n }),
      initTx({ poolId: POOL_ID + 1n, seedTxHash: SEED_TX, seedIndex: SEED_INDEX }),
      initTx({ poolId: POOL_ID, core: FAKE_CORE, seedTxHash: SEED_TX, seedIndex: SEED_INDEX }),
    ]) {
      expect(await refusal(payStmt({ pool: { ...POOL, initTxHash: init.id } }), chainOf([init, BOB_JOIN]))).toBe('join-other-pool');
    }
    expect(CORE).not.toBe(FAKE_CORE);
  });

  it('refuses an init transaction that does not spend the seed', async () => {
    const init = initTx({ poolId: POOL_ID, seedTxHash: SEED_TX, seedIndex: SEED_INDEX, spendSeed: false });
    expect(await refusal(payStmt({ pool: { ...POOL, initTxHash: init.id } }), chainOf([init, BOB_JOIN]))).toBe('pool-seed-unspent');
  });

  it('refuses an init transaction that is invalid or not found (or comes back under another id)', async () => {
    const invalid = initTx({ poolId: POOL_ID, seedTxHash: SEED_TX, seedIndex: SEED_INDEX, isValid: false });
    expect(await refusal(payStmt({ pool: { ...POOL, initTxHash: invalid.id } }), chainOf([invalid, BOB_JOIN]))).toBe('pool-init-failed');
    expect(await refusal(payStmt(), chainOf([BOB_JOIN]))).toBe('pool-init-unconfirmed');
    // isValid is outside the body hash, so a provider can flip it on the real body: that reads as failed (above). Another
    // body under the init's id is not the init.
    const otherBody = initTx({ poolId: POOL_ID, seedTxHash: SEED_TX, seedIndex: SEED_INDEX, spendSeed: false });
    expect(otherBody.id).not.toBe(INIT.id);
    const lying = async () => [{ tx_hash: INIT.id, cbor: otherBody.cbor }];
    expect(await refusal(payStmt(), lying)).toBe('pool-init-unconfirmed');
  });

  it('refuses a seed whose hash is not the pool id, before fetching anything', async () => {
    const calls: string[][] = [];
    expect(await refusal(payStmt({ pool: { ...POOL, seed: `${SEED_TX}#${SEED_INDEX + 1}` } }), chainOf([INIT, BOB_JOIN], calls)))
      .toBe('pool-seed-mismatch');
    expect(calls).toEqual([]);
  });

  it('refuses a Join without the pool\'s init, and a malformed pool field', async () => {
    const { pool: _, ...unbound } = payStmt();
    expect(await refusal(unbound, chainOf([INIT, BOB_JOIN]))).toBe('pool-unbound');
    for (const pool of [{ initTxHash: INIT.id }, { ...POOL, seed: SEED_TX }, { ...POOL, seed: `${SEED_TX}#01` },
      { ...POOL, initTxHash: 'AB'.repeat(32) }, { ...POOL, extra: 1 }, 'x']) {
      expect(await refusal(payStmt({ pool }), chainOf([INIT, BOB_JOIN]))).toBe('malformed');
    }
  });

  it('needs no init when no output names a Join (change to itself, a join or an exit)', async () => {
    const { pool: _, ...unbound } = payStmt({ outputs: [change({ v: '25', rho: '1' }), change()] });
    expect(await refusal(unbound, chainOf([]))).toBe('signed');
  });
});

// ── decoy redeemers in a Join (review finding 1) ────────────────────────────

const mallory = poolKeysFromSecrets(0x7777n, 0x8888n);
const MALLORY_STAKE = 'e5'.repeat(28);
const DECOY = 'e9'.repeat(28);
const toMallory = (joinTxHash: string) =>
  ({ v: '25', rho: '77', owner: mallory.owner.toString(), pkEncY: mallory.pkEncY.toString(), joinTxHash });
const malloryJoin = (over: Record<string, unknown> = {}) =>
  joinTx({ poolId: POOL_ID, owner: mallory.owner, pkEncY: mallory.pkEncY, stakeKeyHash: MALLORY_STAKE, ...over });
const payTo = (tx: { cbor: string; id: string }) => refusal(payStmt({ outputs: [toMallory(tx.id), change()] }), chainOf([INIT, tx]));

describe('signPoolSpend: a Join\'s redeemers are bound the ledger\'s way', () => {
  it('accepts Mallory\'s honest Join and names her own stake key', async () => {
    const prepared = await prepareStatement(payStmt({ outputs: [toMallory(malloryJoin().id), change()] }), chainOf([INIT, malloryJoin()]));
    const { summary } = verifyStatement(prepared, alice, ctx());
    expect(summary).toMatchObject({ lines: [{ to: 'recipient', recipient: stakeAddr(MALLORY_STAKE) }, { to: 'change' }] });
  });

  it('refuses a decoy beside the real Join: a second shaped redeemer naming Bob\'s stake key with Mallory\'s keys', async () => {
    const decoy = { script: DECOY, data: joinRedeemer(CORE, BOB_STAKE, mallory.owner, mallory.pkEncY) };
    expect(await payTo(malloryJoin({ extra: [decoy], requiredSigners: [MALLORY_STAKE, BOB_STAKE] }))).toBe('join-decoy');
  });

  it('refuses a decoy that is the only shaped redeemer when the core\'s own redeemer is not Join', async () => {
    for (const coreRedeemer of [constr(3n, []), constr(0n, []), constr(1n, [0n]), 1n]) {
      const tx = joinTx({
        poolId: POOL_ID, owner: mallory.owner, pkEncY: mallory.pkEncY, stakeKeyHash: BOB_STAKE, coreRedeemer: coreRedeemer as never,
      });
      expect(await payTo(tx)).toBe('join-not-join');
    }
  });

  it('refuses a malformed redeemer naming the core, beside the real Join', async () => {
    const shortOne = { script: DECOY, data: constr(0n, [bytes(CORE), 1n]) };
    const wrongTypes = joinRedeemer(CORE, BOB_STAKE, mallory.owner, mallory.pkEncY) as { fields: { items: unknown[] } };
    const badTypes = constr(0n, wrongTypes.fields.items.map((x, i) => (i === 4 ? bytes('01') : x)) as never);
    const otherConstr = constr(1n, [bytes(CORE)]);
    for (const data of [shortOne.data, badTypes, otherConstr]) {
      expect(await payTo(malloryJoin({ extra: [{ script: DECOY, data }] }))).toBe('join-decoy');
    }
  });

  it('binds by the ledger\'s order when the core does not sort first among the withdrawals', async () => {
    const tx = malloryJoin({ modeHash: '0a'.repeat(28), extra: [{ script: '05'.repeat(28), data: constr(0n, []) }] });
    expect(await payTo(tx)).toBe('signed');
  });

  it('refuses a Join whose stake key is not a required signer, or whose core runs without its own redeemer', async () => {
    expect(await payTo(malloryJoin({ requiredSigners: [BOB_STAKE] }))).toBe('join-unsigned');
    const noCoreRedeemer = joinTx({
      poolId: POOL_ID, owner: mallory.owner, pkEncY: mallory.pkEncY, stakeKeyHash: MALLORY_STAKE, noCoreWithdrawal: true,
      extra: [{ script: CORE }],
    });
    expect(await payTo(noCoreRedeemer)).toBe('join-not-join');
  });

  it('maps reward redeemer indices in the ledger\'s order, never the body\'s (scripts before keys, then by hash)', () => {
    const reward = (hash: string, type: Cardano.CredentialType) =>
      Cardano.RewardAddress.fromCredentials(Cardano.NetworkId.Testnet, { type, hash: hash as never }).toAddress().toBech32() as Cardano.RewardAccount;
    const tx = {
      body: {
        withdrawals: [
          { stakeAddress: reward('01'.repeat(28), Cardano.CredentialType.KeyHash), quantity: 0n },
          { stakeAddress: reward('ff'.repeat(28), Cardano.CredentialType.ScriptHash), quantity: 0n },
          { stakeAddress: reward('10'.repeat(28), Cardano.CredentialType.ScriptHash), quantity: 0n },
        ],
      },
      witness: {
        redeemers: [0, 1, 2].map((index) => ({ index, purpose: Cardano.RedeemerPurpose.withdrawal, data: BigInt(index), executionUnits: { memory: 1, steps: 1 } })),
      },
    } as unknown as Cardano.Tx;
    expect(withdrawalRedeemers(tx)!.map((r) => [r.credential.type, r.credential.hash.slice(0, 2), r.data])).toEqual([
      ['script', '10', 0n], ['script', 'ff', 1n], ['key', '01', 2n],
    ]);
    const outOfRange = { ...tx, witness: { redeemers: [{ index: 3, purpose: Cardano.RedeemerPurpose.withdrawal, data: 0n }] } } as unknown as Cardano.Tx;
    expect(withdrawalRedeemers(outOfRange)).toBeNull();
  });
});

// ── exit ────────────────────────────────────────────────────────────────────

const OWN_CRED = B('0x' + OWN_STAKE);
const exitStmt = (note: ExitNote, over: Record<string, unknown> = {}) =>
  ({ kind: 'exit', poolId: POOL_ID.toString(), validUntil: VALID_UNTIL, input: IN, note: stmtNote(note), recipientCred: OWN_CRED.toString(), ...over });

describe('signPoolSpend: exit', () => {
  it('opens an exit to the wallet itself with its viewing key and signs exitMessage', async () => {
    const note = exitNoteForTest(60n, PK_VIEW_Y);
    expect(classifyExitNote(note)).not.toBeNull();
    const prepared = await prepareStatement(exitStmt(note), chainOf([]));
    const r = verifyAndSignStatement(prepared, alice, ctx());
    expect(r.m).toBe(exitMessage({ poolId: POOL_ID, nf: B(vectors.leaf.nullifier), ...note, recipientCred: OWN_CRED, validUntil: B(VALID_UNTIL) }));
    expect(r.summary).toEqual({ kind: 'exit', poolId: hex28(POOL_ID), validUntil: VALID_UNTIL, v: '60', own: true, recipient: stakeAddr(OWN_STAKE) });
  });

  it('refuses an exit to itself whose note opens to another value', async () => {
    expect(await refusal(exitStmt(exitNoteForTest(59n, PK_VIEW_Y)))).toBe('exit-value-mismatch');
  });

  it('refuses an exit to itself sealed to a key that is not its own, or tampered', async () => {
    const otherKey = publicKeyYOf(viewingKeyForTest(4));
    expect(await refusal(exitStmt(exitNoteForTest(60n, otherKey)))).toBe('exit-note-unopenable');
    const note = exitNoteForTest(60n, PK_VIEW_Y);
    expect(await refusal(exitStmt({ ...note, ct1: note.ct1 + 1n }))).toBe('exit-note-unopenable');
    expect(await refusal(exitStmt({ ...note, word: note.word ^ (1n << 64n) }))).toBe('exit-note-unopenable');
    expect(await refusal(exitStmt({ ...note, coutY: note.coutY + 1n }))).toBe('exit-note-unopenable');
  });

  it('shows an exit to someone else as is, by its stake address (key or script)', async () => {
    const note = exitNoteForTest(60n, publicKeyYOf(viewingKeyForTest(5)));
    const toBobKey = verifyStatement(await prepareStatement(exitStmt(note, { recipientCred: B('0x' + BOB_STAKE).toString() }), chainOf([])), alice, ctx());
    expect(toBobKey.summary).toMatchObject({ own: false, v: '60', recipient: stakeAddr(BOB_STAKE) });
    const script = CRED_TYPE_BIT + B('0x' + BOB_STAKE);
    const toScript = verifyStatement(await prepareStatement(exitStmt(note, { recipientCred: script.toString() }), chainOf([])), alice, ctx());
    expect(toScript.summary).toMatchObject({ own: false, recipient: stakeAddr(BOB_STAKE, Cardano.CredentialType.ScriptHash) });
    // A script credential with the wallet's own hash is not the wallet.
    const ownHashScript = verifyStatement(await prepareStatement(exitStmt(note, { recipientCred: (CRED_TYPE_BIT + OWN_CRED).toString() }), chainOf([])), alice, ctx());
    expect(ownHashScript.summary).toMatchObject({ own: false });
  });

  it('refuses an input whose named owner is not this wallet\'s, and malformed notes', async () => {
    const note = exitNoteForTest(60n, PK_VIEW_Y);
    expect(await refusal(exitStmt(note, { input: { ...IN, owner: bob.owner.toString() } }))).toBe('not-own-input');
    expect(await refusal(exitStmt(note, { recipientCred: (CRED_TYPE_BIT * 2n).toString() }))).toBe('malformed');
    expect(await refusal({ ...exitStmt(note), note: { ...stmtNote(note), word: (1n << 65n).toString() } })).toBe('malformed');
  });
});

describe('parsePoolStatement', () => {
  it('defaults the generation to 0 and keeps a given one', () => {
    expect(parsePoolStatement(joinStmt()).generation).toBe(0);
    expect(parsePoolStatement(joinStmt({ generation: 2 })).generation).toBe(2);
  });
});
