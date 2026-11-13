// src/chrome/confidentialViewingV3.spec.ts
//
// Width-agnostic scoping (dApp plan cip-113-private-rwa-tokens docs/plans/2026-10-26-gero-v3-notes.md): ecdhBatch
// answers an own note only when the ciphertext opens under the answer (D1); a datum that does not classify is refused
// before any prompt. So a v3 note (8 or 40 bytes) sealed to the wallet is answered; a datum that is not note-shaped is
// still refused before any prompt. The harness is the one of confidentialViewingRefs.spec.ts.
import { describe, it, expect, beforeAll, vi } from 'vitest';
import { Cardano, Serialization } from '@cardano-sdk/core';
import { HexBlob } from '@cardano-sdk/util';
import { ready, Hash28ByteBase16 } from '@cardano-sdk/crypto';
import { bytesToHex } from '@noble/hashes/utils.js';
import { resolvePrivateKey } from '@/shared/utils/resolver';
import { APIError } from '@/chrome/config';
import { Network } from '@/models/types';
import { commitmentBytes } from './cip113NoteOpening';
import { bigintToBe32, FIELD_P, publicKeyY } from './confidentialNoteCipher';
import { ephemeralForTest, noteDatumBytes, sealV3WithSecretForTest } from './testing/cip113NoteFixtures';
import { encryptionKeyEcdh, parseEphemeralPublicKey, VIEWING_PURPOSE } from '../cip9001/encryptionKeys';
import {
  runConfidentialViewingRequest,
  type ActiveWallet,
  type ConfidentialViewingDeps,
} from '../cip9001/encryptionKeysRequest';
import { viewingPurpose, type NoteOwnership, type ViewingScopeDeps } from './viewingPurpose';

const MNEMONIC = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const ORIGIN = 'https://cnote.example';
const PLB = '35622813d81ba2d6e068c7d52f6fdad5aa2a5d84b212ec3e28716c16';
const OWN_STAKE = 'a1'.repeat(28);
const OWN_PAYMENT = 'a2'.repeat(28);
// The harness wallet is on Preview (magic 2), a test network, so its keys are derived for networkId 0.
const MAGIC = 2;
const NETWORK_ID = 0;
const KEY_REQUEST = { purpose: VIEWING_PURPOSE, algorithm: 'jubjub' };
const NOTE_UNIT = `${'c0'.repeat(28)}${'01'.repeat(32)}`;

const hex = (b: Uint8Array) => bytesToHex(b);
/** A real Epk.y: the y (32 bytes big-endian) of the ephemeral key e·G. */
const E = (seed: number) => hex(bigintToBe32(publicKeyY(ephemeralForTest(seed))));
const E1 = E(3);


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
    networkMagic: () => MAGIC,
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
  encryptionKeyEcdh(resolvePrivateKey(MNEMONIC), 0, { purpose: VIEWING_PURPOSE, algorithm: 'jubjub', generation: 0, networkId: NETWORK_ID }, es.map((e) => parseEphemeralPublicKey(e)));


/** A note-shaped datum with ephemeral key `eHex`, a valid commitment and a ciphertext of `ct`. */
const datumWith = (eHex: string, ct: Uint8Array, c: Uint8Array = commitmentBytes(5n, 7n)) =>
  hex(noteDatumBytes(c, Buffer.from(eHex, 'hex'), ct));

beforeAll(async () => {
  await ready();
});

describe('ecdh scoping ignores the ciphertext (v3 and later formats)', () => {
  it('answers own notes only when they open: sealed 8- and 40-byte notes are answered; other widths are refused before the prompt, junk 8- and 40-byte ciphertexts after it', async () => {
    const sY = BigInt('0x' + (await secretsFor(E1))[0]);
    // (i) an 8-byte and a 40-byte note sealed to the wallet
    const sealed = [sealV3WithSecretForTest(5n, sY, Buffer.from(E1, 'hex'), null), sealV3WithSecretForTest(5n, sY, Buffer.from(E1, 'hex'), 7n)];
    const sealedTx = producing(sealed.map((s) => out(plb(OWN_STAKE), hex(s.datum))));
    const opens = harness({ fetch: chain(sealedTx) });
    expect(await opens.ecdh(sealed.map((_, i) => note(E1, ref(sealedTx, i))))).toEqual({ data: await secretsFor(E1, E1) });
    // (ii) 39 bytes, Ct1 >= p, empty: they do not classify
    const widths = [
      new Uint8Array(39).fill(3),
      Uint8Array.from([...new Uint8Array(8), ...bigintToBe32(FIELD_P)]),
      new Uint8Array(0),
    ];
    const widthsTx = producing(widths.map((ct) => out(plb(OWN_STAKE), datumWith(E1, ct))));
    const unclassified = harness({ fetch: chain(widthsTx) });
    expect(await unclassified.ecdh(widths.map((_, i) => note(E1, ref(widthsTx, i))))).toEqual(info('not-own-ref:[0,1,2]'));
    expectNoPrompt(unclassified);
    // (iii) junk 8- and 40-byte ciphertexts: they classify, and do not open under the answer
    const junk = [new Uint8Array(8).fill(1), new Uint8Array(40).fill(2)];
    const junkTx = producing(junk.map((ct) => out(plb(OWN_STAKE), datumWith(E1, ct))));
    const refused = harness({ fetch: chain(junkTx) });
    expect(await refused.ecdh(junk.map((_, i) => note(E1, ref(junkTx, i))))).toEqual(info('not-own-ref:[0,1]'));
    expect(refused.prompt).toHaveBeenCalledTimes(1);
  });

  it('still refuses what is not note-shaped, before any prompt', async () => {
    const offCurve = commitmentBytes(5n, 7n).slice();
    offCurve[63] ^= 1;
    const tx = producing([
      out(plb(OWN_STAKE), 'd87980'), // Constr 0 with no fields
      out(plb(OWN_STAKE), datumWith(E1, new Uint8Array(8), commitmentBytes(5n, 7n).subarray(1))), // 63-byte commitment
      out(plb(OWN_STAKE), datumWith(E1, new Uint8Array(8), offCurve)), // off-curve commitment
      out(plb(OWN_STAKE), hex(noteDatumBytes(commitmentBytes(5n, 7n), Buffer.from(E1, 'hex').subarray(1), new Uint8Array(8)))), // 31-byte key field
      out(plb(OWN_STAKE), datumWith(E1, new Uint8Array(8))), // a real one, for contrast
    ]);
    const h = harness({ fetch: chain(tx) });
    expect(await h.ecdh([0, 1, 2, 3, 4].map((i) => note(E1, ref(tx, i))))).toEqual(info('not-own-ref:[0,1,2,3]'));
    expectNoPrompt(h);
  });

  it('a key of y = 1 (the issue marker) is refused as malformed before scoping', async () => {
    const one = hex(bigintToBe32(1n));
    const tx = producing([out(plb(OWN_STAKE), datumWith(one, new Uint8Array(64)))]);
    const h = harness({ fetch: chain(tx) });
    const reply = (await h.ecdh([note(one, ref(tx, 0))])) as { error?: { code: number } };
    expect(reply.error?.code).toBe(APIError.InvalidRequest.code);
    expect(h.fetchTransactionsCbor).not.toHaveBeenCalled();
    expectNoPrompt(h);
  });
});

describe('ecdh scoping answers for every format (notes CIP §7.3: any k)', () => {
  it('answers format 0 sealed to the wallet; a three-field format 1 and format 7 do not classify and are refused before any prompt', async () => {
    const zero = hex(sealV3WithSecretForTest(5n, BigInt('0x' + (await secretsFor(E1))[0]), Buffer.from(E1, 'hex'), null).datum);
    expect(zero.startsWith('d879')).toBe(true);
    const zeroTx = producing([out(plb(OWN_STAKE), zero)]);
    const answered = harness({ fetch: chain(zeroTx) });
    expect(await answered.ecdh([note(E1, ref(zeroTx, 0))])).toEqual({ data: await secretsFor(E1) });
    const formats = [`d87a${zero.slice(4)}`, `d90500${zero.slice(4)}`]; // Constr 1, Constr 7
    const tx = producing(formats.map((d) => out(plb(OWN_STAKE), d)));
    const h = harness({ fetch: chain(tx) });
    expect(await h.ecdh(formats.map((_, i) => note(E1, ref(tx, i))))).toEqual(info('not-own-ref:[0,1]'));
    expectNoPrompt(h);
  });
});
