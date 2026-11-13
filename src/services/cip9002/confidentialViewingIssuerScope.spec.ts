// src/services/cip9002/confidentialViewingIssuerScope.spec.ts
//
// The `viewing` purpose's scope and format-1 notes (the dApp's v4, with an issuer box; plan cip-113-private-rwa-tokens
// docs/plans/2026-11-11-issuer-field.md, WP-48, risk 9: Gero must not become a key oracle).
//  - The wallet's own format-1 note is answered, as a format-0 one.
//  - Another holder's note is refused with today's `not-own-ref` whenever its issuer box does not open: in `scope`
//    before any prompt when it is no candidate, in `confirm` after the password when it is one: a box sealed to
//    another key, a tampered box, a box that seals another S.y, a format-0 note (no box), an output that is not a
//    note, a note outside a recognised programmable-logic address.
//  - An ephemeral key outside the prime-order subgroup is InvalidRequest before scoping, as today.
// The harness is the one of confidentialViewingV3.spec.ts.
import { describe, it, expect, beforeAll, vi } from 'vitest';
import { Cardano, Serialization } from '@cardano-sdk/core';
import { HexBlob } from '@cardano-sdk/util';
import { ready, Hash28ByteBase16 } from '@cardano-sdk/crypto';
import { bytesToHex } from '@noble/hashes/utils.js';
import { resolvePrivateKey } from '@/shared/utils/resolver';
import { APIError } from '@/chrome/config';
import { Network } from '@/models/types';
import { beToBigint, bigintToBe32, FIELD_P, publicKeyY } from './confidentialNoteCipher';
import { curvePointFromY, ephemeralForTest, noteDatumV4Bytes, sealV3ForTest, sealV4ForTest, viewingKeyForTest, publicKeyYOf } from './testing/cip113NoteFixtures';
import { encryptionKeyEcdh, encryptionKeyInfo, parseEphemeralPublicKey, VIEWING_PURPOSE } from '../cip9001/encryptionKeys';
import { runConfidentialViewingRequest, type ConfidentialViewingDeps } from '../cip9001/encryptionKeysRequest';
import { viewingPurpose, type NoteOwnership } from './viewingPurpose';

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

const hex = (b: Uint8Array) => bytesToHex(b);

function address(payment: { hash: string; script: boolean }, stake: string): string {
  const pay = { hash: Hash28ByteBase16(payment.hash), type: payment.script ? Cardano.CredentialType.ScriptHash : Cardano.CredentialType.KeyHash };
  return Cardano.BaseAddress.fromCredentials(Cardano.NetworkId.Testnet, pay, { hash: Hash28ByteBase16(stake), type: Cardano.CredentialType.KeyHash })
    .toAddress().toBech32();
}
const plb = (stake: string, script = PLB) => address({ hash: script, script: true }, stake);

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
    body: { inputs: [{ txId: Cardano.TransactionId((0x4800 + seq).toString(16).padStart(64, '0')), index: 0 }], outputs, fee: 170_000n },
    witness: { signatures: new Map() },
  } as unknown as Cardano.Tx).toCore();
}
const cborOf = (tx: Cardano.Tx) => Serialization.Transaction.fromCore(tx).toCbor();
const ref = (tx: Cardano.Tx, index = 0) => `${tx.id}#${index}`;
function chain(...txs: Cardano.Tx[]) {
  const byId = new Map(txs.map((t) => [String(t.id), cborOf(t)]));
  return vi.fn(async (hashes: string[]) => hashes.filter((h) => byId.has(h)).map((h) => ({ tx_hash: h, cbor: byId.get(h) })));
}

function harness(fetchTransactionsCbor: ReturnType<typeof chain>) {
  const prompt = vi.fn(async () => ({ password: 'pw' }));
  const getGrant = vi.fn(async () => ({ walletId: '7', origin: ORIGIN, purpose: VIEWING_PURPOSE, accountIndex: 0, generation: 0, grantedAt: 1, outputs: 0 }));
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
    addGrant: async () => undefined,
    recordOutputs: async () => undefined,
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
  return { prompt, getGrant, withRootKey, fetchTransactionsCbor, ecdh };
}

const info = (s: string) => ({ error: { code: APIError.InvalidRequest.code, info: s } });
const request = (epk: Uint8Array, outRef: string) => ({ ephemeralPublicKeyHex: hex(epk), ref: outRef });
const expectNoPrompt = (h: ReturnType<typeof harness>) => {
  expect(h.getGrant).not.toHaveBeenCalled();
  expect(h.prompt).not.toHaveBeenCalled();
  expect(h.withRootKey).not.toHaveBeenCalled();
};
const secretsFor = (...epks: Uint8Array[]) =>
  encryptionKeyEcdh(resolvePrivateKey(MNEMONIC), 0, KEY_SCOPE, epks.map((e) => parseEphemeralPublicKey(hex(e))));

/** This wallet's viewing key, published: the key an issuer box of a token it administers is sealed to. */
let WALLET_PK_Y: bigint;
const HOLDER_PK_Y = publicKeyYOf(viewingKeyForTest(11));
const OTHER_ISSUER_PK_Y = publicKeyYOf(viewingKeyForTest(12));

beforeAll(async () => {
  await ready();
  WALLET_PK_Y = beToBigint(Buffer.from(encryptionKeyInfo(resolvePrivateKey(MNEMONIC), 0, KEY_SCOPE).publicKeyHex, 'hex'));
});

/** A format-1 note held by `holderPkY`, its box sealed to `issuerPkY`. */
const v4Note = (seed: number, holderPkY: bigint, issuerPkY: bigint, opts: { boxSY?: bigint } = {}) =>
  sealV4ForTest(BigInt(100 + seed), holderPkY, ephemeralForTest(seed), seed % 2 === 0 ? 33n : null, issuerPkY, opts);

describe('the viewing scope on format-1 notes', () => {
  it('answers for the wallet’s own format-1 notes (8 and 40 bytes), as for format 0', async () => {
    const own8 = v4Note(41, WALLET_PK_Y, OTHER_ISSUER_PK_Y);
    const own40 = v4Note(42, WALLET_PK_Y, OTHER_ISSUER_PK_Y);
    const ownV3 = sealV3ForTest(5n, WALLET_PK_Y, ephemeralForTest(43), null);
    const tx = producing([out(plb(OWN_STAKE), own8.datum), out(plb(OWN_STAKE), own40.datum), out(plb(OWN_PAYMENT), ownV3.datum)]);
    const h = harness(chain(tx));
    const reply = await h.ecdh([request(own8.epkY, ref(tx, 0)), request(own40.epkY, ref(tx, 1)), request(ownV3.epkY, ref(tx, 2))]);
    expect(reply).toEqual({ data: await secretsFor(own8.epkY, own40.epkY, ownV3.epkY) });
  });

  it('refuses another holder’s format-1 note whose box does not open under this wallet’s key, after the password', async () => {
    const otherIssuer = v4Note(51, HOLDER_PK_Y, OTHER_ISSUER_PK_Y); // sealed to another issuer key
    const real = v4Note(52, HOLDER_PK_Y, WALLET_PK_Y);
    const box = beToBigint(real.box);
    const tampered = noteDatumV4Bytes(real.commitment, real.epkY, real.ciphertext, bigintToBe32((box + 1n) % FIELD_P));
    const lying = v4Note(53, HOLDER_PK_Y, WALLET_PK_Y, { boxSY: 12345n }); // seals another S.y to this wallet
    const tx = producing([out(plb(FOREIGN_STAKE), otherIssuer.datum), out(plb(FOREIGN_STAKE), tampered), out(plb(FOREIGN_STAKE), lying.datum)]);
    const h = harness(chain(tx));
    const reply = await h.ecdh([request(otherIssuer.epkY, ref(tx, 0)), request(real.epkY, ref(tx, 1)), request(lying.epkY, ref(tx, 2))]);
    expect(reply).toEqual(info('not-own-ref:[0,1,2]'));
    expect(h.prompt).toHaveBeenCalledTimes(1);
    expect(h.withRootKey).toHaveBeenCalledTimes(1);
  });

  it('refuses another holder’s format-0 note, a non-note output and a note outside a recognised programmable-logic address', async () => {
    const v3 = sealV3ForTest(9n, HOLDER_PK_Y, ephemeralForTest(61), null);
    const boxed = v4Note(62, HOLDER_PK_Y, WALLET_PK_Y);
    const tx = producing([
      out(plb(FOREIGN_STAKE), v3.datum), // format 0: no box
      out(plb(FOREIGN_STAKE), Uint8Array.of(0xd8, 0x79, 0x80)), // not a note
      out(plb(FOREIGN_STAKE)), // no datum
      out(plb(FOREIGN_STAKE, OTHER_SCRIPT), boxed.datum), // not a recognised programmable-logic base
      out(address({ hash: OWN_PAYMENT, script: false }, FOREIGN_STAKE), boxed.datum), // a key address
    ]);
    const h = harness(chain(tx));
    const epks = [v3.epkY, v3.epkY, v3.epkY, boxed.epkY, boxed.epkY];
    expect(await h.ecdh(epks.map((e, i) => request(e, ref(tx, i))))).toEqual(info('not-own-ref:[0,1,2,3,4]'));
    expectNoPrompt(h);
  });

  it('refuses a format-1 note whose Epk is not the one requested', async () => {
    const boxed = v4Note(71, HOLDER_PK_Y, WALLET_PK_Y);
    const tx = producing([out(plb(FOREIGN_STAKE), boxed.datum)]);
    const h = harness(chain(tx));
    expect(await h.ecdh([request(bigintToBe32(publicKeyY(ephemeralForTest(72))), ref(tx, 0))])).toEqual(info('not-own-ref:[0]'));
    expectNoPrompt(h);
  });

  it('one refused issuer request fails the whole batch, the own notes in it included', async () => {
    const own = v4Note(81, WALLET_PK_Y, WALLET_PK_Y);
    const foreign = v4Note(82, HOLDER_PK_Y, OTHER_ISSUER_PK_Y);
    const tx = producing([out(plb(OWN_STAKE), own.datum), out(plb(FOREIGN_STAKE), foreign.datum)]);
    const h = harness(chain(tx));
    expect(await h.ecdh([request(own.epkY, ref(tx, 0)), request(foreign.epkY, ref(tx, 1))])).toEqual(info('not-own-ref:[1]'));
    expect(h.prompt).toHaveBeenCalledTimes(1);
    expect(h.withRootKey).toHaveBeenCalledTimes(1);
  });

  it('an ephemeral key outside the prime-order subgroup is InvalidRequest before scoping, even on a format-1 note', async () => {
    const order2 = curvePointFromY(FIELD_P - 1n)!; // (0, −1)
    const mixedY = curvePointFromY(publicKeyY(ephemeralForTest(91)))!.add(order2).toAffine().y;
    const mixed = bigintToBe32(mixedY);
    const real = v4Note(92, HOLDER_PK_Y, WALLET_PK_Y);
    const tx = producing([out(plb(OWN_STAKE), noteDatumV4Bytes(real.commitment, mixed, real.ciphertext, real.box))]);
    const h = harness(chain(tx));
    // the parse refusal, not a scope refusal (that would carry `not-own-ref:` as its info)
    expect(await h.ecdh([request(mixed, ref(tx, 0))])).toEqual({ error: APIError.InvalidRequest });
    expect(h.fetchTransactionsCbor).not.toHaveBeenCalled();
    expectNoPrompt(h);
  });
});
