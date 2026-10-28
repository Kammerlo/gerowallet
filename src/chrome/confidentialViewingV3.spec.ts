// src/chrome/confidentialViewingV3.spec.ts
//
// Width-agnostic scoping (dApp plan cip-113-private-rwa-tokens docs/plans/2026-10-26-gero-v3-notes.md): ecdhBatch
// decides "own note" from the address and the datum's SHAPE only (noteShape) -- never from the ciphertext, whose
// interpretation is the dApp's (the API's contract ends at S.y). So a v3 note (8 or 40 bytes) is answered, and so is
// any later format; a datum that is not note-shaped is still refused before any prompt. The harness is the one of
// confidentialViewingRefs.spec.ts.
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
import { ephemeralForTest, noteDatumBytes } from './testing/cip113NoteFixtures';
import { viewingKeyEcdhBatch, parseEphemeralPublicKey } from './confidentialViewing';
import {
  runConfidentialViewingRequest,
  type ActiveWallet,
  type ConfidentialViewingDeps,
  type NoteOwnership,
} from './confidentialViewingRequest';

const MNEMONIC = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const ORIGIN = 'https://cnote.example';
const PLB = '35622813d81ba2d6e068c7d52f6fdad5aa2a5d84b212ec3e28716c16';
const OWN_STAKE = 'a1'.repeat(28);
const OWN_PAYMENT = 'a2'.repeat(28);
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
  fetch?: ConfidentialViewingDeps['fetchTransactionsCbor'];
  ownSigned?: ConfidentialViewingDeps['ownSignedOutputs'];
  ownership?: NoteOwnership | null;
  wallet?: ActiveWallet | null;
}

function harness(o: HarnessOptions = {}) {
  const prompt = vi.fn(async () => ({ password: 'pw' }));
  const hasGrant = vi.fn(async () => true);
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
    hasGrant,
    addGrant: async () => undefined,
    prompt,
    withRootKey: withRootKey as ConfidentialViewingDeps['withRootKey'],
    fetchTransactionsCbor,
    ownSignedOutputs: o.ownSigned ?? (async () => ({ outputs: new Map(), bodies: new Map() })),
    noteOwnership: () => (o.ownership === undefined ? OWNERSHIP : o.ownership),
  };
  const ecdh = (notes: unknown, extra: Record<string, unknown> = {}) =>
    runConfidentialViewingRequest('ecdhBatch', ORIGIN, { notes, ...extra }, undefined, deps);
  return { deps, prompt, hasGrant, withRootKey, fetchTransactionsCbor, ecdh };
}

const info = (s: string) => ({ error: { code: APIError.InvalidRequest.code, info: s } });
const note = (eHex: string, outRef: string) => ({ ephemeralPublicKeyHex: eHex, outRef });
const expectNoPrompt = (h: ReturnType<typeof harness>) => {
  expect(h.hasGrant).not.toHaveBeenCalled();
  expect(h.prompt).not.toHaveBeenCalled();
  expect(h.withRootKey).not.toHaveBeenCalled();
};
const secretsFor = (...es: string[]) =>
  viewingKeyEcdhBatch(resolvePrivateKey(MNEMONIC), 0, 0, es.map((e) => parseEphemeralPublicKey(e)));


/** A note-shaped datum with ephemeral key `eHex`, a valid commitment and a ciphertext of `ct`. */
const datumWith = (eHex: string, ct: Uint8Array, c: Uint8Array = commitmentBytes(5n, 7n)) =>
  hex(noteDatumBytes(c, Buffer.from(eHex, 'hex'), ct));

beforeAll(async () => {
  await ready();
});

describe('ecdhBatch scoping ignores the ciphertext (v3 and later formats)', () => {
  it('answers for own notes whatever the ciphertext: 8 bytes, 40 bytes, 39 bytes, Ct1 >= p, empty', async () => {
    const widths = [
      new Uint8Array(8).fill(1),
      new Uint8Array(40).fill(2),
      new Uint8Array(39).fill(3),
      Uint8Array.from([...new Uint8Array(8), ...bigintToBe32(FIELD_P)]),
      new Uint8Array(0),
    ];
    const tx = producing(widths.map((ct) => out(plb(OWN_STAKE), datumWith(E1, ct))));
    const h = harness({ fetch: chain(tx) });
    const reply = await h.ecdh(widths.map((_, i) => note(E1, ref(tx, i))));
    expect(reply).toEqual({ data: await secretsFor(E1, E1, E1, E1, E1) });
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
    expect(await h.ecdh([0, 1, 2, 3, 4].map((i) => note(E1, ref(tx, i))))).toEqual(info('not-own-note:[0,1,2,3]'));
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
