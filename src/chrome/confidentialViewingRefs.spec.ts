// src/chrome/confidentialViewingRefs.spec.ts
//
// Ref-scoped ECDH (WP-5a, user decision D4, plan invariants 20-22 and 24):
// `experimental.encryptionKeys.ecdhBatch([{ ephemeralPublicKeyHex, ref: "txId#ix" }], { purpose: 'viewing', algorithm: 'jubjub' })`
// answers only for this wallet's own notes. Before any grant lookup, prompt or password,
// every ref is resolved (own-signed cache by ref first, then hash-checked chain CBOR), and
// the output must sit at a recognised PLB, be owned by this wallet (the sign gate's
// ownerIsOwn rule), carry an inline datum that classifies as a note on the ORIGINAL bytes,
// and that note's E must equal the requested E. Spent notes are fine. The whole batch fails
// otherwise, with `info` naming the indices of THIS call's array.
import { describe, it, expect, beforeAll, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { Cardano, Serialization } from '@cardano-sdk/core';
import { HexBlob } from '@cardano-sdk/util';
import { ready, Hash28ByteBase16 } from '@cardano-sdk/crypto';
import { bytesToHex } from '@noble/hashes/utils.js';
import { resolvePrivateKey } from '@/shared/utils/resolver';
import { APIError } from '@/chrome/config';
import { Network } from '@/models/types';
import networks from '@/utils/networks';
import { bigintToBe32, publicKeyY } from '../services/cip9002/confidentialNoteCipher';
import { ephemeralForTest, sealV3WithSecretForTest } from '../services/cip9002/testing/cip113NoteFixtures';
import { encryptionKeyEcdh, parseEphemeralPublicKey, VIEWING_PURPOSE } from '../services/cip9001/encryptionKeys';
import {
  runConfidentialViewingRequest,
  type ActiveWallet,
  type ConfidentialViewingDeps,
} from '../services/cip9001/encryptionKeysRequest';
import { viewingPurpose, type NoteOwnership, type ViewingScopeDeps } from '../services/cip9002/viewingPurpose';

const MNEMONIC = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const ORIGIN = 'https://cnote.example';
const PLB = '35622813d81ba2d6e068c7d52f6fdad5aa2a5d84b212ec3e28716c16';
const OTHER_SCRIPT = '66'.repeat(28);
const OWN_STAKE = 'a1'.repeat(28);
const OWN_PAYMENT = 'a2'.repeat(28);
const FOREIGN_STAKE = 'ab'.repeat(28);
const KEY_REQUEST = { purpose: VIEWING_PURPOSE, algorithm: 'jubjub' };
// The harness wallet is on Preview, a test network, so its keys are derived for networkId 0.
const TEST_NETWORK_ID = 0;
const NOTE_UNIT = `${'c0'.repeat(28)}${'01'.repeat(32)}`;

const hex = (b: Uint8Array) => bytesToHex(b);
/** A real Epk.y: the y (32 bytes big-endian) of the ephemeral key e·G. */
const E = (seed: number) => hex(bigintToBe32(publicKeyY(ephemeralForTest(seed))));
const E1 = E(3);
const E2 = E(4);
const E3 = E(5);

/** A note datum with ephemeral key `eHex`, sealed to the answer this wallet gives for it (memoized by Epk). */
const answers = new Map<string, bigint>();
const noteDatum = (eHex: string) => {
  if (!answers.has(eHex)) answers.set(eHex, BigInt('0x' + secretsFor(eHex)[0]));
  return hex(sealV3WithSecretForTest(5n, answers.get(eHex)!, Buffer.from(eHex, 'hex'), null).datum);
};

function address(payment: { hash: string; script: boolean }, stake?: string): string {
  const pay = { hash: Hash28ByteBase16(payment.hash), type: payment.script ? Cardano.CredentialType.ScriptHash : Cardano.CredentialType.KeyHash };
  if (!stake) return Cardano.EnterpriseAddress.fromCredentials(Cardano.NetworkId.Testnet, pay).toAddress().toBech32();
  return Cardano.BaseAddress.fromCredentials(Cardano.NetworkId.Testnet, pay, { hash: Hash28ByteBase16(stake), type: Cardano.CredentialType.KeyHash })
    .toAddress().toBech32();
}
const plb = (stake: string, script = PLB) => address({ hash: script, script: true }, stake);

function out(addr: string, datum?: string): Cardano.TxOut {
  return {
    address: addr as Cardano.PaymentAddress,
    value: { coins: 1_500_000n, assets: new Map([[Cardano.AssetId(NOTE_UNIT), 1n]]) },
    ...(datum ? { datum: Serialization.PlutusData.fromCbor(HexBlob(datum)).toCore() } : {}),
  } as Cardano.TxOut;
}

let seq = 0;
function producing(outputs: Cardano.TxOut[]): Cardano.Tx {
  seq += 1;
  return Serialization.Transaction.fromCore({
    id: Cardano.TransactionId('00'.repeat(32)),
    body: { inputs: [{ txId: Cardano.TransactionId(seq.toString(16).padStart(64, '0')), index: 0 }], outputs, fee: 170_000n },
    witness: { signatures: new Map() },
  } as unknown as Cardano.Tx).toCore();
}
const cborOf = (tx: Cardano.Tx) => Serialization.Transaction.fromCore(tx).toCbor();
const ref = (tx: Cardano.Tx, index = 0) => `${tx.id}#${index}`;

/** A server answering `POST /transactions/cbor` from the given transactions. */
function chain(...txs: Cardano.Tx[]) {
  const byId = new Map(txs.map((t) => [String(t.id), cborOf(t)]));
  return vi.fn(async (hashes: string[]) => hashes.filter((h) => byId.has(h)).map((h) => ({ tx_hash: h, cbor: byId.get(h) })));
}

const OWNERSHIP: NoteOwnership = { plbHashes: new Set([PLB]), ownStakeKeyHash: OWN_STAKE, ownPaymentKeyHashes: new Set([OWN_PAYMENT]) };

interface HarnessOptions {
  fetch?: ViewingScopeDeps['fetchTransactionsCbor'];
  ownSigned?: ViewingScopeDeps['ownSignedOutputs'];
  ownership?: NoteOwnership | null;
  wallet?: ActiveWallet | null;
}

function harness(o: HarnessOptions = {}) {
  const prompt = vi.fn(async () => ({ password: 'pw' }));
  const getGrant = vi.fn(async () => ({ walletId: '7', origin: ORIGIN, purpose: VIEWING_PURPOSE, accountIndex: 0, generation: 0, grantedAt: 1, outputs: 0 }));
  const withRootKey = vi.fn(async (password: string, use: (root: ReturnType<typeof resolvePrivateKey>) => unknown) => {
    if (password !== 'pw') throw new Error('wrong password');
    return use(resolvePrivateKey(MNEMONIC));
  });
  const fetchTransactionsCbor = o.fetch ?? chain();
  const deps: ConfidentialViewingDeps = {
    isWhitelisted: (origin) => origin === ORIGIN,
    isLocked: () => false,
    activeWallet: () => (o.wallet === undefined
      ? { id: '7', chain: 'Cardano', type: 'Normal', encryptionMethod: 'password', network: Network.PREVIEW }
      : o.wallet),
    // The wallet's own network magic, as background.ts resolves it; null where the network is unknown.
    networkMagic: () => {
      const w = deps.activeWallet();
      if (!w?.chain || !w.network) return null;
      return networks.resolveNetworkMagic(w.chain, w.network);
    },
    getGrant,
    addGrant: async () => undefined,
    recordOutputs: async () => undefined,
    cachedKey: async () => null,
    cacheKey: async () => undefined,
    prompt,
    withRootKey: withRootKey as ConfidentialViewingDeps['withRootKey'],
    purpose: (name) => (name === VIEWING_PURPOSE ? viewingPurpose({
      fetchTransactionsCbor,
      ownSignedOutputs: o.ownSigned ?? (async () => ({ outputs: new Map(), bodies: new Map() })),
      noteOwnership: () => (o.ownership === undefined ? OWNERSHIP : o.ownership),
    }) : null),
  };
  const ecdh = (requests: unknown, extra: Record<string, unknown> = {}) =>
    runConfidentialViewingRequest('ecdhBatch', ORIGIN, { requests, key: { ...KEY_REQUEST, ...extra } }, undefined, deps);
  return { deps, prompt, getGrant, withRootKey, fetchTransactionsCbor, ecdh };
}

const info = (s: string) => ({ error: { code: APIError.InvalidRequest.code, info: s } });
const note = (eHex: string, outRef: string) => ({ ephemeralPublicKeyHex: eHex, ref: outRef });
const expectNoPrompt = (h: ReturnType<typeof harness>) => {
  expect(h.getGrant).not.toHaveBeenCalled();
  expect(h.prompt).not.toHaveBeenCalled();
  expect(h.withRootKey).not.toHaveBeenCalled();
};
const secretsFor = (...es: string[]) =>
  encryptionKeyEcdh(resolvePrivateKey(MNEMONIC), 0, { purpose: VIEWING_PURPOSE, algorithm: 'jubjub', generation: 0, networkId: TEST_NETWORK_ID }, es.map((e) => parseEphemeralPublicKey(e)));

let own1: Cardano.Tx; // #0 own note E1 (stake key), #1 own note E2 (payment key in stake slot)
let foreign: Cardano.Tx; // #0 foreign owner, #1 own owner at another script, #2 own PLB but no datum, #3 own PLB non-note datum
beforeAll(async () => {
  await ready();
  own1 = producing([out(plb(OWN_STAKE), noteDatum(E1)), out(plb(OWN_PAYMENT), noteDatum(E2))]);
  foreign = producing([
    out(plb(FOREIGN_STAKE), noteDatum(E3)),
    out(plb(OWN_STAKE, OTHER_SCRIPT), noteDatum(E3)),
    out(plb(OWN_STAKE)),
    out(plb(OWN_STAKE), 'd87980'),
  ]);
});

describe('ref-scoped ecdh (viewing)', () => {
  it('refusesPlainStrings: a request without a ref (bare key strings, or no ref) is a plain InvalidRequest, before anything else', async () => {
    const h = harness({ fetch: chain(own1) });
    expect(await h.ecdh([E1])).toEqual({ error: APIError.InvalidRequest });
    expect(await h.ecdh([note(E1, ref(own1)), E2])).toEqual({ error: APIError.InvalidRequest });
    expect(await h.ecdh([{ ephemeralPublicKeyHex: E1 }])).toEqual({ error: APIError.InvalidRequest });
    expect(h.fetchTransactionsCbor).not.toHaveBeenCalled();
    expectNoPrompt(h);
  });

  it('rejectsForeignRefBeforePrompt: any ref that is not an own note fails the whole batch, naming call-relative indices', async () => {
    const h = harness({ fetch: chain(own1, foreign) });
    const reply = await h.ecdh([
      note(E1, ref(own1, 0)),
      note(E3, ref(foreign, 0)), // foreign owner
      note(E2, ref(own1, 1)),
      note(E3, ref(foreign, 1)), // own owner, unrecognised script
      note(E3, ref(foreign, 2)), // own PLB, no datum
      note(E3, ref(foreign, 3)), // own PLB, datum is not a note
    ]);
    expect(reply).toEqual(info('not-own-ref:[1,3,4,5]'));
    expectNoPrompt(h);
  });

  it('not-own-ref wins over unresolved-ref when both apply', async () => {
    const missing = `${'ef'.repeat(32)}#0`;
    const h = harness({ fetch: chain(own1, foreign) });
    expect(await h.ecdh([note(E1, missing), note(E3, ref(foreign, 0))])).toEqual(info('not-own-ref:[1]'));
    expectNoPrompt(h);
  });

  it('unresolvedRefInfo: refs whose producing transaction is not found (yet) are named, and nothing is prompted', async () => {
    const missing = `${'ef'.repeat(32)}#0`;
    const h = harness({ fetch: chain(own1) });
    expect(await h.ecdh([note(E1, ref(own1, 0)), note(E1, missing), note(E2, ref(own1, 1))])).toEqual(info('unresolved-ref:[1]'));
    expectNoPrompt(h);
    // A server that is down resolves nothing.
    const down = harness({ fetch: vi.fn(async () => { throw new Error('502'); }) });
    expect(await down.ecdh([note(E1, ref(own1, 0)), note(E2, ref(own1, 1))])).toEqual(info('unresolved-ref:[0,1]'));
    // A server that answers with another transaction under the requested hash resolves nothing either.
    const liar = harness({ fetch: vi.fn(async (hashes: string[]) => hashes.map((h2) => ({ tx_hash: h2, cbor: cborOf(foreign) }))) });
    expect(await liar.ecdh([note(E1, ref(own1, 0))])).toEqual(info('unresolved-ref:[0]'));
    expectNoPrompt(liar);
  });

  it('rejectsEMismatch: the note at the ref must carry exactly the requested E', async () => {
    const h = harness({ fetch: chain(own1) });
    expect(await h.ecdh([note(E1, ref(own1, 0)), note(E3, ref(own1, 1))])).toEqual(info('not-own-ref:[1]'));
    expectNoPrompt(h);
  });

  it('acceptsSpentOwnNote: a note resolved from its producing transaction is answered, spent or not', async () => {
    const h = harness({ fetch: chain(own1) });
    const reply = await h.ecdh([note(E1, ref(own1, 0)), note(E2, ref(own1, 1))]);
    expect(reply).toEqual({ data: secretsFor(E1, E2) });
    expect(h.prompt).toHaveBeenCalledWith(expect.objectContaining({ op: 'ecdh', count: 2 }));
  });

  it('acceptsUnconfirmedOwnSigned: a note in a transaction this wallet signed, not on chain yet, resolves from the cache by ref', async () => {
    const pending = producing([out(plb(OWN_STAKE), noteDatum(E1))]);
    const body = Serialization.Transaction.fromCore(pending).body().toCbor();
    const ownSigned = vi.fn(async (inputs: readonly Cardano.TxIn[]) => {
      const outputs = new Map<string, Cardano.TxOut>();
      const bodies = new Map<string, string>();
      for (const i of inputs) {
        if (i.txId === pending.id && i.index < pending.body.outputs.length) {
          outputs.set(`${i.txId}#${i.index}`, pending.body.outputs[i.index]);
          bodies.set(String(i.txId).toLowerCase(), body);
        }
      }
      return { outputs, bodies };
    });
    const h = harness({ fetch: chain(), ownSigned });
    expect(await h.ecdh([note(E1, ref(pending))])).toEqual({ data: secretsFor(E1) });
    expect(h.fetchTransactionsCbor).not.toHaveBeenCalled();
    // A cache hit without its body bytes is not evidence: it goes to chain, where it is unknown.
    const noBody = harness({ fetch: chain(), ownSigned: async (inputs) => ({ outputs: (await ownSigned(inputs)).outputs, bodies: new Map() }) });
    expect(await noBody.ecdh([note(E1, ref(pending))])).toEqual(info('unresolved-ref:[0]'));
  });

  it('a wallet without CIP-113 recognition owns no notes', async () => {
    const h = harness({ fetch: chain(own1), ownership: null });
    expect(await h.ecdh([note(E1, ref(own1, 0))])).toEqual(info('not-own-ref:[0]'));
    expectNoPrompt(h);
  });

  it('O3: a SCRIPT stake credential equal to the wallet\'s key hash, or an enterprise PLB address, is not an own note', async () => {
    const scriptStake = Cardano.BaseAddress.fromCredentials(
      Cardano.NetworkId.Testnet,
      { hash: Hash28ByteBase16(PLB), type: Cardano.CredentialType.ScriptHash },
      { hash: Hash28ByteBase16(OWN_STAKE), type: Cardano.CredentialType.ScriptHash },
    ).toAddress().toBech32();
    const enterprise = address({ hash: PLB, script: true });
    const tx = producing([out(scriptStake, noteDatum(E1)), out(enterprise, noteDatum(E1))]);
    const h = harness({ fetch: chain(tx) });
    expect(await h.ecdh([note(E1, ref(tx, 0)), note(E1, ref(tx, 1))])).toEqual(info('not-own-ref:[0,1]'));
    expectNoPrompt(h);
  });

  it('O3: duplicate refs with different E values: only the matching one passes', async () => {
    const h = harness({ fetch: chain(own1) });
    expect(await h.ecdh([note(E1, ref(own1, 0)), note(E3, ref(own1, 0)), note(E1, ref(own1, 0))])).toEqual(info('not-own-ref:[1]'));
    expectNoPrompt(h);
    // The same ref with the same E twice is fine (one secret per entry).
    const ok = harness({ fetch: chain(own1) });
    expect(await ok.ecdh([note(E1, ref(own1, 0)), note(E1, ref(own1, 0))])).toEqual({ data: secretsFor(E1, E1) });
  });

  it('O3: an isValid=false transaction created only its collateral return: that ref is an own note, outputs[i] are not', async () => {
    seq += 1;
    const invalid = Serialization.Transaction.fromCore({
      id: Cardano.TransactionId('00'.repeat(32)),
      body: {
        inputs: [{ txId: Cardano.TransactionId(seq.toString(16).padStart(64, '0')), index: 0 }],
        collaterals: [{ txId: Cardano.TransactionId(seq.toString(16).padStart(64, '0')), index: 1 }],
        outputs: [out(plb(OWN_STAKE), noteDatum(E1))],
        collateralReturn: out(plb(OWN_STAKE), noteDatum(E2)),
        fee: 170_000n,
      },
      witness: { signatures: new Map() },
      isValid: false,
    } as unknown as Cardano.Tx).toCore();
    expect(invalid.isValid).toBe(false);
    const h = harness({ fetch: chain(invalid) });
    expect(await h.ecdh([note(E2, ref(invalid, 1))])).toEqual({ data: secretsFor(E2) });
    const outputs = harness({ fetch: chain(invalid) });
    expect(await outputs.ecdh([note(E1, ref(invalid, 0))])).toEqual(info('unresolved-ref:[0]'));
    expectNoPrompt(outputs);
  });

  it('malformed refs keep the plain InvalidRequest, with no info prefix', async () => {
    const h = harness({ fetch: chain(own1) });
    const good = ref(own1, 0);
    for (const notes of [
      [],
      Array(513).fill(note(E1, good)),
      [note(E1, 'zz#0')],
      [note(E1, `${'ab'.repeat(32)}#-1`)],
      [note(E1, `${'ab'.repeat(32)}#01`)],
      [note(E1, `${'ab'.repeat(31)}#0`)],
      [note(E1, good.toUpperCase())], // the CIP's ref is lowercase
      [note(E1.toUpperCase(), good)], // so is its HexString
      [{ ref: good }], // no key
      [note('xyz', good)],
      [note('00'.repeat(32), good)], // small-order
      'not-an-array',
    ]) {
      expect(await h.ecdh(notes), JSON.stringify(notes).slice(0, 60)).toEqual({ error: APIError.InvalidRequest });
    }
    expect(await h.ecdh([note(E1, good)], { generation: -1 })).toEqual({ error: APIError.InvalidRequest });
    // A request without a ref is malformed: the CIP requires a ref with every Epk.
    expect(await h.ecdh([{ ephemeralPublicKeyHex: E1 }])).toEqual({ error: APIError.InvalidRequest });
    expect(await h.ecdh([null])).toEqual({ error: APIError.InvalidRequest });
    // The CIP's ref grammar sets no bound on the index: one no output can have resolves to nothing.
    expect(await h.ecdh([note(E1, `${'ab'.repeat(32)}#2147483648`)])).toEqual(info('unresolved-ref:[0]'));
    expect(h.fetchTransactionsCbor).not.toHaveBeenCalled();
    expectNoPrompt(h);
  });

  it('refusesMainnet: a hard-coded not-mainnet gate refuses both calls before anything else', async () => {
    for (const wallet of [
      { id: '7', chain: 'Cardano', type: 'Normal', encryptionMethod: 'password', network: Network.MAINNET },
      { id: '7', chain: 'Cardano', type: 'Normal', encryptionMethod: 'password' }, // network unknown: fail closed
    ]) {
      const h = harness({ fetch: chain(own1), wallet });
      expect(await h.ecdh([note(E1, ref(own1, 0))])).toEqual({ error: APIError.Refused });
      expect(await runConfidentialViewingRequest('getPublicKey', ORIGIN, { key: KEY_REQUEST }, undefined, h.deps)).toEqual({ error: APIError.Refused });
      expect(h.fetchTransactionsCbor).not.toHaveBeenCalled();
      expectNoPrompt(h);
    }
  });

  it('getViewingKeyUnscoped: getPublicKey needs no refs and resolves nothing (inv. 21)', async () => {
    const h = harness({ fetch: chain() });
    const reply = await runConfidentialViewingRequest('getPublicKey', ORIGIN, { key: KEY_REQUEST }, undefined, h.deps);
    expect(reply).toEqual({ data: expect.objectContaining({ path: "m/1852'/1815'/0'/6/0'" }) });
    expect(h.fetchTransactionsCbor).not.toHaveBeenCalled();
  });

  it('resolution batches chain lookups (at most 50 transactions per fetch) and asks once per transaction', async () => {
    const txs = Array.from({ length: 60 }, () => producing([out(plb(OWN_STAKE), noteDatum(E1))]));
    const fetch = chain(...txs);
    const h = harness({ fetch });
    const reply = await h.ecdh(txs.map((t) => note(E1, ref(t))));
    expect('data' in reply && (reply.data as string[]).length).toBe(60);
    expect(fetch).toHaveBeenCalledTimes(2);
    expect(fetch.mock.calls.flatMap(([hashes]) => hashes as string[]).sort()).toEqual(txs.map((t) => String(t.id)).sort());
  });
});

describe('page and background wiring (source tripwires)', () => {
  const read = (f: string) => readFileSync(join(__dirname, f), 'utf8');

  it('pageSendsRefs: the page API passes {ephemeralPublicKeyHex, ref} requests and the selector through as given', () => {
    const webpage = read('webpage.ts');
    expect(webpage).toMatch(/export const encryptionKeysEcdhBatch = async \(requests: EcdhRequest\[\], key: KeySelector\)/);
    expect(webpage).toContain('data: { requests, key },');
    expect(webpage).toMatch(/export interface EcdhRequest \{\s*ephemeralPublicKeyHex: string;[\s\S]*?ref: string;\s*\}/);
    const inject = read('inject.ts');
    expect(inject).toContain('ecdhBatch: (requests: EcdhRequest[], key: KeySelector) => encryptionKeysEcdhBatch(requests, key),');
  });

  it('background injects the chain resolver, the own-signed cache by ref, the ownership context and the network', () => {
    const background = read('background.ts');
    const deps = background.slice(background.indexOf('function confidentialViewingDeps('), background.indexOf('function openPanelWhileGestureLive('));
    expect(deps).toMatch(/network: wallet\.network/);
    expect(deps).toMatch(/fetchTransactionsCbor: async \(hashes\) => \{[\s\S]*?wallet\.api\.getTransactionsCbor\(hashes\)/);
    expect(deps).toMatch(/ownSignedOutputs: async \(inputs\) => \{[\s\S]*?ownSignedOutputsScope\([\s\S]*?lookupOwnSignedEvidence\(scope, inputs\)/);
    expect(deps).toMatch(/noteOwnership: \(\) => \{[\s\S]*?cip113SignContext/);
  });

  it('O1: noteOwnership is null on mainnet, independently of the loggedWallet network gate', () => {
    const background = read('background.ts');
    const deps = background.slice(background.indexOf('function confidentialViewingDeps('), background.indexOf('function openPanelWhileGestureLive('));
    const ownership = deps.slice(deps.indexOf('noteOwnership: () => {'), deps.indexOf('networkMagic:'));
    expect(ownership).toMatch(/if \(!context \|\| context\.network === Network\.MAINNET\) return null;/);
  });
});
