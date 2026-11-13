// src/services/cip9002/confidentialViewingIssuerConfirm.spec.ts
//
// The `viewing` purpose's `confirm` (dApp plan cip-113-private-rwa-tokens docs/plans/2026-11-12-gero-issuer-scope.md
// §3, D1; acceptance 1, 2, 3 and 7): the wallet releases y(sk·Epk) for a ref only when the note there opens under that
// very answer.
//  - Its own note opens by the holder rule (the keystream gives a (v, r) that recommits to C); the box is ignored.
//  - Another holder's format-1 note at a programmable-logic base address (any stake credential) is a candidate: it
//    opens through its issuer box sealed to this wallet's viewing key.
//  - Any index that does not open refuses the whole batch with `not-own-ref:[failing indices]` after the password, and
//    nothing is stored, counted or released. Without the scope's state, `confirm` refuses every index.
//  - Format 0, non-notes and other addresses are still refused in `scope`, before any prompt.
// The harness is a copy of the one of confidentialViewingIssuerScope.spec.ts, with spies on `addGrant` and
// `recordOutputs` and a grant that may be absent.
import { describe, it, expect, beforeAll, vi } from 'vitest';
import { Cardano, Serialization } from '@cardano-sdk/core';
import { HexBlob } from '@cardano-sdk/util';
import { ready, Hash28ByteBase16 } from '@cardano-sdk/crypto';
import { bytesToHex } from '@noble/hashes/utils.js';
import { resolvePrivateKey } from '@/shared/utils/resolver';
import { APIError } from '@/chrome/config';
import { Network } from '@/models/types';
import { beToBigint, bigintToBe32, FIELD_P, publicKeyY } from './confidentialNoteCipher';
import { ephemeralForTest, noteDatumV4Bytes, sealV2ForTest, sealV3ForTest, sealV4ForTest, viewingKeyForTest, publicKeyYOf } from './testing/cip113NoteFixtures';
import { encryptionKeyEcdh, encryptionKeyInfo, parseEphemeralPublicKey, VIEWING_PURPOSE, type PurposeRequest } from '../cip9001/encryptionKeys';
import { runConfidentialViewingRequest, type ConfidentialViewingDeps } from '../cip9001/encryptionKeysRequest';
import type { ConfidentialViewingGrant, ConfidentialViewingGrantScope } from '../cip9001/encryptionKeyGrants';
import { viewingPurpose, type NoteOwnership, type ViewingScopeDeps } from './viewingPurpose';

// A note whose opening throws (acceptance: a per-index exception counts as "does not open", never InternalError).
const stub = vi.hoisted(() => ({ throwForEpkHex: null as string | null }));
vi.mock('./cip113NoteOpening', async (importOriginal) => {
  const real = await importOriginal<typeof import('./cip113NoteOpening')>();
  return {
    ...real,
    opensUnderAnswer: (...args: Parameters<typeof real.opensUnderAnswer>) => {
      if (stub.throwForEpkHex !== null && Buffer.from(args[0].ephemeralPublicKey).toString('hex') === stub.throwForEpkHex) {
        throw new Error('stubbed opening throws');
      }
      return real.opensUnderAnswer(...args);
    },
  };
});

const MNEMONIC = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const ORIGIN = 'https://cnote.example';
const PLB = '35622813d81ba2d6e068c7d52f6fdad5aa2a5d84b212ec3e28716c16';
const OTHER_SCRIPT = '77'.repeat(28);
const OWN_STAKE = 'a1'.repeat(28);
const OWN_PAYMENT = 'a2'.repeat(28);
const FOREIGN_STAKE = 'ab'.repeat(28);
const MAGIC = 2;
const NETWORK_ID = 0;
const KEY_SCOPE = { purpose: VIEWING_PURPOSE, algorithm: 'jubjub' as const, generation: 0, networkId: NETWORK_ID };
const NOTE_UNIT = `${'c0'.repeat(28)}${'01'.repeat(32)}`;
const OWNERSHIP: NoteOwnership = { plbHashes: new Set([PLB]), ownStakeKeyHash: OWN_STAKE, ownPaymentKeyHashes: new Set([OWN_PAYMENT]) };
const GRANT_SCOPE: ConfidentialViewingGrantScope = { walletId: '7', origin: ORIGIN, purpose: VIEWING_PURPOSE, accountIndex: 0, generation: 0 };

const hex = (b: Uint8Array) => bytesToHex(b);

function address(payment: { hash: string; script: boolean }, stake?: { hash: string; script?: boolean }): string {
  const pay = { hash: Hash28ByteBase16(payment.hash), type: payment.script ? Cardano.CredentialType.ScriptHash : Cardano.CredentialType.KeyHash };
  if (!stake) return Cardano.EnterpriseAddress.fromCredentials(Cardano.NetworkId.Testnet, pay).toAddress().toBech32();
  const st = { hash: Hash28ByteBase16(stake.hash), type: stake.script ? Cardano.CredentialType.ScriptHash : Cardano.CredentialType.KeyHash };
  return Cardano.BaseAddress.fromCredentials(Cardano.NetworkId.Testnet, pay, st).toAddress().toBech32();
}
const plb = (stake: string, script = PLB) => address({ hash: script, script: true }, { hash: stake });

function out(addr: string, datum?: Uint8Array): Cardano.TxOut {
  return {
    address: addr as Cardano.PaymentAddress,
    value: { coins: 1_500_000n, assets: new Map([[Cardano.AssetId(NOTE_UNIT), 1n]]) },
    ...(datum ? { datum: Serialization.PlutusData.fromCbor(HexBlob(hex(datum))).toCore() } : {}),
  } as Cardano.TxOut;
}

let seq = 0;
function producing(outputs: Cardano.TxOut[]): Cardano.Tx {
  seq += 1;
  return Serialization.Transaction.fromCore({
    id: Cardano.TransactionId('00'.repeat(32)),
    body: { inputs: [{ txId: Cardano.TransactionId((0x4900 + seq).toString(16).padStart(64, '0')), index: 0 }], outputs, fee: 170_000n },
    witness: { signatures: new Map() },
  } as unknown as Cardano.Tx).toCore();
}
const cborOf = (tx: Cardano.Tx) => Serialization.Transaction.fromCore(tx).toCbor();
const ref = (tx: Cardano.Tx, index = 0) => `${tx.id}#${index}`;
function chain(...txs: Cardano.Tx[]) {
  const byId = new Map(txs.map((t) => [String(t.id), cborOf(t)]));
  return vi.fn(async (hashes: string[]) => hashes.filter((h) => byId.has(h)).map((h) => ({ tx_hash: h, cbor: byId.get(h) })));
}

/** A grant given after this change (revision 2), or none. */
function harness(fetchTransactionsCbor: ReturnType<typeof chain>, o: { grant?: boolean } = {}) {
  const withGrant = o.grant ?? true;
  const grant: ConfidentialViewingGrant = { ...GRANT_SCOPE, grantedAt: 1, outputs: 0, consentRevision: 2 };
  const prompt = vi.fn(async () => ({ password: 'pw' }));
  const getGrant = vi.fn(async () => (withGrant ? { ...grant } : null));
  const addGrant = vi.fn(async () => undefined);
  const recordOutputs = vi.fn(async () => undefined);
  const withRootKey = vi.fn(async (password: string, use: (root: ReturnType<typeof resolvePrivateKey>) => unknown) => {
    if (password !== 'pw') throw new Error('wrong password');
    return use(resolvePrivateKey(MNEMONIC));
  });
  const deps: ConfidentialViewingDeps = {
    isWhitelisted: (origin) => origin === ORIGIN,
    isLocked: () => false,
    activeWallet: () => ({ id: '7', chain: 'Cardano', type: 'Normal', encryptionMethod: 'password', network: Network.PREVIEW }),
    networkMagic: () => MAGIC,
    getGrant,
    addGrant,
    recordOutputs,
    cachedKey: async () => null,
    cacheKey: async () => undefined,
    prompt,
    withRootKey: withRootKey as ConfidentialViewingDeps['withRootKey'],
    purpose: (name) => (name === VIEWING_PURPOSE ? viewingPurpose({
      fetchTransactionsCbor,
      ownSignedOutputs: async () => ({ outputs: new Map(), bodies: new Map() }),
      noteOwnership: () => OWNERSHIP,
    }) : null),
  };
  const ecdh = (requests: unknown) =>
    runConfidentialViewingRequest('ecdhBatch', ORIGIN, { requests, key: { purpose: VIEWING_PURPOSE, algorithm: 'jubjub' } }, undefined, deps);
  return { prompt, getGrant, addGrant, recordOutputs, withRootKey, fetchTransactionsCbor, ecdh };
}

const info = (s: string) => ({ error: { code: APIError.InvalidRequest.code, info: s } });
const request = (epk: Uint8Array, outRef: string) => ({ ephemeralPublicKeyHex: hex(epk), ref: outRef });
const expectNoPrompt = (h: ReturnType<typeof harness>) => {
  expect(h.getGrant).not.toHaveBeenCalled();
  expect(h.prompt).not.toHaveBeenCalled();
  expect(h.withRootKey).not.toHaveBeenCalled();
};
/** Refused after the password: the prompt and the derivation ran, nothing was stored or counted. */
const expectRefusedAfterPassword = (h: ReturnType<typeof harness>) => {
  expect(h.prompt).toHaveBeenCalledTimes(1);
  expect(h.withRootKey).toHaveBeenCalledTimes(1);
  expect(h.addGrant).not.toHaveBeenCalled();
  expect(h.recordOutputs).not.toHaveBeenCalled();
};
const secretsFor = (...epks: Uint8Array[]) =>
  encryptionKeyEcdh(resolvePrivateKey(MNEMONIC), 0, KEY_SCOPE, epks.map((e) => parseEphemeralPublicKey(hex(e))));
const scopeDeps = (fetchTransactionsCbor: ViewingScopeDeps['fetchTransactionsCbor']): ViewingScopeDeps => ({
  fetchTransactionsCbor,
  ownSignedOutputs: async () => ({ outputs: new Map(), bodies: new Map() }),
  noteOwnership: () => OWNERSHIP,
});
const purposeRequests = (pairs: [Uint8Array, string][]): PurposeRequest[] =>
  pairs.map(([epk, r]) => ({ point: parseEphemeralPublicKey(hex(epk)), ref: r }));

/** This wallet's viewing key, published: the key an issuer box of a token it administers is sealed to. */
let WALLET_PK_Y: bigint;
const HOLDER_PK_Y = publicKeyYOf(viewingKeyForTest(31));
const OTHER_ISSUER_PK_Y = publicKeyYOf(viewingKeyForTest(32));

beforeAll(async () => {
  await ready();
  WALLET_PK_Y = beToBigint(Buffer.from(encryptionKeyInfo(resolvePrivateKey(MNEMONIC), 0, KEY_SCOPE).publicKeyHex, 'hex'));
});

/** A format-1 note held by `holderPkY`, its box sealed to `issuerPkY`. */
const v4Note = (seed: number, holderPkY: bigint, issuerPkY: bigint, opts: { boxSY?: bigint } = {}) =>
  sealV4ForTest(BigInt(100 + seed), holderPkY, ephemeralForTest(seed), seed % 2 === 0 ? 33n : null, issuerPkY, opts);
/** Another holder's note whose box is sealed to this wallet: a candidate that opens. */
const candidate = (seed: number) => v4Note(seed, HOLDER_PK_Y, WALLET_PK_Y);
/** Another holder's note whose box is sealed to another key: a candidate that does not open. */
const foreignBox = (seed: number) => v4Note(seed, HOLDER_PK_Y, OTHER_ISSUER_PK_Y);
/** An own note sealed to this wallet. */
const ownNote = (seed: number) => sealV3ForTest(BigInt(seed), WALLET_PK_Y, ephemeralForTest(seed), null);
/** A note planted at this wallet's address: note-shaped, it classifies, but it is sealed to someone else. */
const plantedOwn = (seed: number) => sealV3ForTest(BigInt(seed), HOLDER_PK_Y, ephemeralForTest(seed), null);

describe('candidate: another holder’s format-1 note whose box is sealed to this wallet', () => {
  it('candidate that opens is answered and counted', async () => {
    const c = candidate(301);
    const tx = producing([out(plb(FOREIGN_STAKE), c.datum)]);
    const h = harness(chain(tx));
    expect(await h.ecdh([request(c.epkY, ref(tx, 0))])).toEqual({ data: secretsFor(c.epkY) });
    expect(h.recordOutputs).toHaveBeenCalledTimes(1);
    expect(h.recordOutputs).toHaveBeenCalledWith(GRANT_SCOPE, 1);
    expect(h.addGrant).not.toHaveBeenCalled();

    const fresh = harness(chain(tx), { grant: false });
    expect(await fresh.ecdh([request(c.epkY, ref(tx, 0))])).toEqual({ data: secretsFor(c.epkY) });
    expect(fresh.addGrant).toHaveBeenCalledTimes(1);
    expect(fresh.addGrant).toHaveBeenCalledWith(GRANT_SCOPE, 1);
    expect(fresh.recordOutputs).not.toHaveBeenCalled();
  });

  it('a candidate at a programmable-logic base address with a script stake credential is answered too', async () => {
    const c = candidate(302);
    const tx = producing([out(address({ hash: PLB, script: true }, { hash: OTHER_SCRIPT, script: true }), c.datum)]);
    const h = harness(chain(tx));
    expect(await h.ecdh([request(c.epkY, ref(tx, 0))])).toEqual({ data: secretsFor(c.epkY) });
    expect(h.recordOutputs).toHaveBeenCalledWith(GRANT_SCOPE, 1);
  });
});

describe('partial failure', () => {
  it('[opens, fails] refuses index 1, and nothing is released or counted', async () => {
    const good = candidate(311);
    const bad = foreignBox(312);
    const tx = producing([out(plb(FOREIGN_STAKE), good.datum), out(plb(FOREIGN_STAKE), bad.datum)]);
    const h = harness(chain(tx));
    expect(await h.ecdh([request(good.epkY, ref(tx, 0)), request(bad.epkY, ref(tx, 1))])).toEqual(info('not-own-ref:[1]'));
    expectRefusedAfterPassword(h);
  });

  it('[fails, opens] refuses index 0', async () => {
    const good = candidate(313);
    const bad = foreignBox(314);
    const tx = producing([out(plb(FOREIGN_STAKE), bad.datum), out(plb(FOREIGN_STAKE), good.datum)]);
    const h = harness(chain(tx));
    expect(await h.ecdh([request(bad.epkY, ref(tx, 0)), request(good.epkY, ref(tx, 1))])).toEqual(info('not-own-ref:[0]'));
    expectRefusedAfterPassword(h);
  });

  it('[own note, candidate that opens] answers both, counted as 2', async () => {
    const own = ownNote(315);
    const c = candidate(316);
    const tx = producing([out(plb(OWN_STAKE), own.datum), out(plb(FOREIGN_STAKE), c.datum)]);
    const h = harness(chain(tx));
    expect(await h.ecdh([request(own.epkY, ref(tx, 0)), request(c.epkY, ref(tx, 1))])).toEqual({ data: secretsFor(own.epkY, c.epkY) });
    expect(h.recordOutputs).toHaveBeenCalledTimes(1);
    expect(h.recordOutputs).toHaveBeenCalledWith(GRANT_SCOPE, 2);
  });

  it('[own note that opens, planted own note that does not] refuses the planted index', async () => {
    const own = ownNote(317);
    const planted = plantedOwn(318);
    const tx = producing([out(plb(OWN_STAKE), own.datum), out(plb(OWN_PAYMENT), planted.datum)]);
    const h = harness(chain(tx));
    expect(await h.ecdh([request(own.epkY, ref(tx, 0)), request(planted.epkY, ref(tx, 1))])).toEqual(info('not-own-ref:[1]'));
    expectRefusedAfterPassword(h);
  });

  it('a planted own note alone is refused, with nothing counted', async () => {
    const planted = plantedOwn(319);
    const tx = producing([out(plb(OWN_STAKE), planted.datum)]);
    for (const grant of [true, false]) {
      const h = harness(chain(tx), { grant });
      expect(await h.ecdh([request(planted.epkY, ref(tx, 0))])).toEqual(info('not-own-ref:[0]'));
      expectRefusedAfterPassword(h);
    }
  });
});

describe('box does not open', () => {
  it('a box sealed to another key, a tampered box and a lying box are refused after the password, with and without a grant', async () => {
    const otherIssuer = foreignBox(321);
    const real = candidate(322);
    const tampered = noteDatumV4Bytes(real.commitment, real.epkY, real.ciphertext, bigintToBe32((beToBigint(real.box) + 1n) % FIELD_P));
    const lying = v4Note(323, HOLDER_PK_Y, WALLET_PK_Y, { boxSY: 12345n }); // seals another S.y to this wallet
    const tx = producing([out(plb(FOREIGN_STAKE), otherIssuer.datum), out(plb(FOREIGN_STAKE), tampered), out(plb(FOREIGN_STAKE), lying.datum)]);
    for (const grant of [true, false]) {
      const h = harness(chain(tx), { grant });
      const reply = await h.ecdh([request(otherIssuer.epkY, ref(tx, 0)), request(real.epkY, ref(tx, 1)), request(lying.epkY, ref(tx, 2))]);
      expect(reply).toEqual(info('not-own-ref:[0,1,2]'));
      expectRefusedAfterPassword(h);
    }
  });
});

describe('own notes: the holder rule', () => {
  it('answers own notes that open as their holder: v2, v3 8 and 40 bytes, v4', async () => {
    const v2 = sealV2ForTest(41n, 9n, WALLET_PK_Y, ephemeralForTest(331));
    const v3a = sealV3ForTest(42n, WALLET_PK_Y, ephemeralForTest(332), null);
    const v3b = sealV3ForTest(43n, WALLET_PK_Y, ephemeralForTest(333), 77n);
    const v4 = v4Note(334, WALLET_PK_Y, OTHER_ISSUER_PK_Y);
    const tx = producing([out(plb(OWN_STAKE), v2.datum), out(plb(OWN_STAKE), v3a.datum), out(plb(OWN_PAYMENT), v3b.datum), out(plb(OWN_STAKE), v4.datum)]);
    const h = harness(chain(tx));
    const epks = [v2.epkY, v3a.epkY, v3b.epkY, v4.epkY];
    expect(await h.ecdh(epks.map((e, i) => request(e, ref(tx, i))))).toEqual({ data: secretsFor(...epks) });
    expect(h.recordOutputs).toHaveBeenCalledWith(GRANT_SCOPE, 4);
  });

  it('refuses an own format-1 note whose box opens under this wallet but whose holder ciphertext does not (the holder rule only)', async () => {
    const boxedToMe = v4Note(335, HOLDER_PK_Y, WALLET_PK_Y);
    const tx = producing([out(plb(OWN_STAKE), boxedToMe.datum)]);
    const h = harness(chain(tx));
    expect(await h.ecdh([request(boxedToMe.epkY, ref(tx, 0))])).toEqual(info('not-own-ref:[0]'));
    expectRefusedAfterPassword(h);
  });

  it('a per-index exception counts as a failing index, never as InternalError', async () => {
    const own = ownNote(336);
    const throws = ownNote(337);
    const tx = producing([out(plb(OWN_STAKE), own.datum), out(plb(OWN_STAKE), throws.datum)]);
    const h = harness(chain(tx));
    stub.throwForEpkHex = hex(throws.epkY);
    try {
      expect(await h.ecdh([request(own.epkY, ref(tx, 0)), request(throws.epkY, ref(tx, 1))])).toEqual(info('not-own-ref:[1]'));
    } finally {
      stub.throwForEpkHex = null;
    }
    expectRefusedAfterPassword(h);
  });
});

describe('still refused in scope, before any prompt', () => {
  it('format 0, non-note and wrong address still refused before the prompt', async () => {
    const v3 = sealV3ForTest(9n, HOLDER_PK_Y, ephemeralForTest(341), null);
    const boxed = candidate(342);
    const tx = producing([
      out(plb(FOREIGN_STAKE), v3.datum), // another holder's format 0: no box
      out(plb(FOREIGN_STAKE), Uint8Array.of(0xd8, 0x79, 0x80)), // not a note
      out(plb(FOREIGN_STAKE)), // no datum
      out(plb(FOREIGN_STAKE, OTHER_SCRIPT), boxed.datum), // not a recognised programmable-logic base
      out(address({ hash: OWN_PAYMENT, script: false }, { hash: FOREIGN_STAKE }), boxed.datum), // a key address
      out(address({ hash: PLB, script: true }), boxed.datum), // an enterprise programmable-logic address
      out(plb(FOREIGN_STAKE), boxed.datum), // a candidate, but asked with another Epk
    ]);
    const h = harness(chain(tx));
    const otherEpk = bigintToBe32(publicKeyY(ephemeralForTest(343)));
    const epks = [v3.epkY, v3.epkY, v3.epkY, boxed.epkY, boxed.epkY, boxed.epkY, otherEpk];
    expect(await h.ecdh(epks.map((e, i) => request(e, ref(tx, i))))).toEqual(info('not-own-ref:[0,1,2,3,4,5,6]'));
    expectNoPrompt(h);
  });
});

describe('fails closed', () => {
  it('without the scope’s state, confirm refuses every index', async () => {
    const own = ownNote(351);
    const c = candidate(352);
    const tx = producing([out(plb(OWN_STAKE), own.datum), out(plb(FOREIGN_STAKE), c.datum)]);
    const purpose = viewingPurpose(scopeDeps(chain(tx)));
    const fresh = purposeRequests([[own.epkY, ref(tx, 0)], [c.epkY, ref(tx, 1)]]);
    const answers = secretsFor(own.epkY, c.epkY);
    expect(purpose.confirm!(fresh, answers)).toBe('not-own-ref:[0,1]');
    // after scope, but with a copy of the array, or answers of another length
    const scoped = purposeRequests([[own.epkY, ref(tx, 0)], [c.epkY, ref(tx, 1)]]);
    expect(await purpose.scope!(scoped)).toBeNull();
    expect(purpose.confirm!([...scoped], answers)).toBe('not-own-ref:[0,1]');
    expect(purpose.confirm!(scoped, answers.slice(0, 1))).toBe('not-own-ref:[0,1]');
    expect(purpose.confirm!(scoped, answers)).toBeNull();
  });

  it('a missing state gives consentRevision 2; after scope it is 2 with a candidate and 1 without', async () => {
    const own = ownNote(353);
    const c = candidate(354);
    const tx = producing([out(plb(OWN_STAKE), own.datum), out(plb(FOREIGN_STAKE), c.datum)]);
    const purpose = viewingPurpose(scopeDeps(chain(tx)));
    expect(purpose.consentRevision!(purposeRequests([[own.epkY, ref(tx, 0)]]))).toBe(2);
    const ownOnly = purposeRequests([[own.epkY, ref(tx, 0)]]);
    expect(await purpose.scope!(ownOnly)).toBeNull();
    expect(purpose.consentRevision!(ownOnly)).toBe(1);
    const mixed = purposeRequests([[own.epkY, ref(tx, 0)], [c.epkY, ref(tx, 1)]]);
    expect(await purpose.scope!(mixed)).toBeNull();
    expect(purpose.consentRevision!(mixed)).toBe(2);
  });
});

describe('timing', () => {
  it('one 512-ref batch (own and candidate refs mixed) through confirm', async () => {
    const owns = Array.from({ length: 16 }, (_, i) => ownNote(400 + i));
    const cands = Array.from({ length: 16 }, (_, i) => candidate(500 + i));
    const tx = producing([...owns.map((n) => out(plb(OWN_STAKE), n.datum)), ...cands.map((n) => out(plb(FOREIGN_STAKE), n.datum))]);
    const notes = [...owns, ...cands];
    const pairs: [Uint8Array, string][] = Array.from({ length: 512 }, (_, i) => {
      const at = i % 32;
      return [notes[at].epkY, ref(tx, at)];
    });
    const purpose = viewingPurpose(scopeDeps(chain(tx)));
    const requests = purposeRequests(pairs);
    expect(await purpose.scope!(requests)).toBeNull();
    const answers = secretsFor(...pairs.map(([e]) => e));
    const t0 = performance.now();
    const verdict = purpose.confirm!(requests, answers);
    const ms = performance.now() - t0;
    expect(verdict).toBeNull();
    // eslint-disable-next-line no-console
    console.info(`[timing] confirm, 512 refs (256 own, 256 candidates): ${ms.toFixed(0)} ms`);
  }, 120_000);
});
