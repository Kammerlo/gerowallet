// src/services/cip9001/encryptionKeyGrantsRevision.spec.ts
//
// The consent revision on grants (the Encryption Keys CIP, Permission: each grant records which wording it showed; the CIP-113
// confidential notes CIP §7.3 "Consequences"). A grant records the revision of the consent wording the user saw; absent means 1, a grant given
// before the issuer sentence existed. Every consent from now on shows that sentence, so `addGrant` writes 2.
//  - The store: `addGrant` writes `consentRevision: 2`; `isGrant` takes the field absent or an integer >= 1 and nothing
//    else; `recordOutputs` keeps it; revoking removes the record and its revision with it.
//  - The flow, with the real store and the real `viewing` purpose: an old grant still answers own notes without the
//    consent screen; the first request with another holder's note shows it and, once answered, replaces the grant with
//    revision 2 and the count reset to n; a refused request writes nothing; a record replaced during the prompt or the
//    derivation by one with a lower revision is refused at the re-check; a throw from `consentRevision` is
//    InternalError before the grant lookup.
import { describe, it, expect, beforeAll, vi } from 'vitest';
import { Cardano, Serialization } from '@cardano-sdk/core';
import { HexBlob } from '@cardano-sdk/util';
import { ready, Hash28ByteBase16 } from '@cardano-sdk/crypto';
import { bytesToHex } from '@noble/hashes/utils.js';
import { resolvePrivateKey } from '@/shared/utils/resolver';
import { APIError } from '@/chrome/config';
import { beToBigint } from '@/services/cip9002/confidentialNoteCipher';
import { ephemeralForTest, publicKeyYOf, sealV3ForTest, sealV4ForTest, viewingKeyForTest } from '@/services/cip9002/testing/cip113NoteFixtures';
import { viewingPurpose, type NoteOwnership } from '@/services/cip9002/viewingPurpose';
import { encryptionKeyEcdh, encryptionKeyInfo, parseEphemeralPublicKey, VIEWING_PURPOSE } from './encryptionKeys';
import { runConfidentialViewingRequest, type ConfidentialViewingDeps } from './encryptionKeysRequest';
import {
  addGrant,
  CONSENT_REVISION,
  getGrant,
  isGrant,
  listGrants,
  recordOutputs,
  revokeGrant,
  type ConfidentialViewingGrant,
  type GrantStorage,
} from './encryptionKeyGrants';

function memoryStorage(initial: unknown = undefined): GrantStorage & { value: unknown } {
  const s = {
    value: initial,
    async read() { return s.value; },
    async write(grants: ConfidentialViewingGrant[]) { s.value = JSON.parse(JSON.stringify(grants)); },
  };
  return s;
}

const MNEMONIC = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const ORIGIN = 'https://cnote.example';
const PLB = '35622813d81ba2d6e068c7d52f6fdad5aa2a5d84b212ec3e28716c16';
const OWN_STAKE = 'a1'.repeat(28);
const FOREIGN_STAKE = 'ab'.repeat(28);
const KEY_SCOPE = { purpose: VIEWING_PURPOSE, algorithm: 'jubjub' as const, generation: 0, networkId: 0 };
const NOTE_UNIT = `${'c0'.repeat(28)}${'01'.repeat(32)}`;
const OWNERSHIP: NoteOwnership = { plbHashes: new Set([PLB]), ownStakeKeyHash: OWN_STAKE, ownPaymentKeyHashes: new Set() };
const scope = { walletId: '7', origin: ORIGIN, purpose: VIEWING_PURPOSE, accountIndex: 0, generation: 0 };
const oldGrant = (outputs = 5): ConfidentialViewingGrant => ({ ...scope, grantedAt: 1, outputs });

const hex = (b: Uint8Array) => bytesToHex(b);
const plb = (stake: string) => Cardano.BaseAddress.fromCredentials(
  Cardano.NetworkId.Testnet,
  { hash: Hash28ByteBase16(PLB), type: Cardano.CredentialType.ScriptHash },
  { hash: Hash28ByteBase16(stake), type: Cardano.CredentialType.KeyHash },
).toAddress().toBech32();
const out = (addr: string, datum: Uint8Array): Cardano.TxOut => ({
  address: addr as Cardano.PaymentAddress,
  value: { coins: 1_500_000n, assets: new Map([[Cardano.AssetId(NOTE_UNIT), 1n]]) },
  datum: Serialization.PlutusData.fromCbor(HexBlob(hex(datum))).toCore(),
} as Cardano.TxOut);

let TX: Cardano.Tx; // #0 own note, #1 another holder's note boxed to this wallet, #2 another holder's note boxed to another key
let OWN: { epkY: Uint8Array };
let CANDIDATE: { epkY: Uint8Array };
let FOREIGN_BOX: { epkY: Uint8Array };
const ref = (i: number) => `${TX.id}#${i}`;
const req = (n: { epkY: Uint8Array }, i: number) => ({ ephemeralPublicKeyHex: hex(n.epkY), ref: ref(i) });
const secretsFor = (...ns: { epkY: Uint8Array }[]) =>
  encryptionKeyEcdh(resolvePrivateKey(MNEMONIC), 0, KEY_SCOPE, ns.map((n) => parseEphemeralPublicKey(hex(n.epkY))));

beforeAll(async () => {
  await ready();
  const walletPkY = beToBigint(Buffer.from(encryptionKeyInfo(resolvePrivateKey(MNEMONIC), 0, KEY_SCOPE).publicKeyHex, 'hex'));
  const holderPkY = publicKeyYOf(viewingKeyForTest(21));
  const otherIssuerPkY = publicKeyYOf(viewingKeyForTest(22));
  const own = sealV3ForTest(7n, walletPkY, ephemeralForTest(201), null);
  const candidate = sealV4ForTest(8n, holderPkY, ephemeralForTest(202), null, walletPkY);
  const foreignBox = sealV4ForTest(9n, holderPkY, ephemeralForTest(203), 33n, otherIssuerPkY);
  OWN = own;
  CANDIDATE = candidate;
  FOREIGN_BOX = foreignBox;
  TX = Serialization.Transaction.fromCore({
    id: Cardano.TransactionId('00'.repeat(32)),
    body: {
      inputs: [{ txId: Cardano.TransactionId('5a'.repeat(32)), index: 0 }],
      outputs: [out(plb(OWN_STAKE), own.datum), out(plb(FOREIGN_STAKE), candidate.datum), out(plb(FOREIGN_STAKE), foreignBox.datum)],
      fee: 170_000n,
    },
    witness: { signatures: new Map() },
  } as unknown as Cardano.Tx).toCore();
});

function harness(o: { initial?: ConfidentialViewingGrant[]; duringPrompt?: () => void; duringDerive?: () => void } = {}) {
  const storage = memoryStorage(o.initial ? JSON.parse(JSON.stringify(o.initial)) : undefined);
  const cbor = () => Serialization.Transaction.fromCore(TX).toCbor();
  const prompt = vi.fn(async () => {
    o.duringPrompt?.call(null);
    return { password: 'pw' };
  });
  const withRootKey = vi.fn(async (_pw: string, use: (root: ReturnType<typeof resolvePrivateKey>) => unknown) => {
    const result = use(resolvePrivateKey(MNEMONIC));
    o.duringDerive?.call(null);
    return result;
  });
  const addGrantSpy = vi.fn((s: typeof scope, outputs: number) => addGrant(s, storage, () => 99, outputs));
  const recordOutputsSpy = vi.fn((s: typeof scope, count: number) => recordOutputs(s, count, storage));
  const getGrantSpy = vi.fn((s: typeof scope) => getGrant(s, storage));
  const deps: ConfidentialViewingDeps = {
    isWhitelisted: (origin) => origin === ORIGIN,
    isLocked: () => false,
    activeWallet: () => ({ id: '7', chain: 'Cardano', type: 'Normal', encryptionMethod: 'password', network: 'Preview' }),
    networkMagic: () => 2,
    getGrant: getGrantSpy,
    addGrant: addGrantSpy,
    recordOutputs: recordOutputsSpy,
    cachedKey: async () => null,
    cacheKey: async () => undefined,
    prompt,
    withRootKey: withRootKey as ConfidentialViewingDeps['withRootKey'],
    purpose: (name) => (name === VIEWING_PURPOSE ? viewingPurpose({
      fetchTransactionsCbor: async (hashes) => hashes.filter((h) => h === String(TX.id)).map((h) => ({ tx_hash: h, cbor: cbor() })),
      ownSignedOutputs: async () => ({ outputs: new Map(), bodies: new Map() }),
      noteOwnership: () => OWNERSHIP,
    }) : null),
  };
  const ecdh = (requests: unknown[]) =>
    runConfidentialViewingRequest('ecdhBatch', ORIGIN, { requests, key: { purpose: VIEWING_PURPOSE, algorithm: 'jubjub' } }, undefined, deps);
  return { deps, storage, prompt, withRootKey, addGrant: addGrantSpy, recordOutputs: recordOutputsSpy, getGrant: getGrantSpy, ecdh };
}

describe('the grant store records the consent revision', () => {
  it('addGrant writes consentRevision 2', async () => {
    expect(CONSENT_REVISION).toBe(2);
    const storage = memoryStorage();
    await addGrant(scope, storage, () => 42, 3);
    expect(storage.value).toEqual([{ ...scope, grantedAt: 42, outputs: 3, consentRevision: 2 }]);
  });

  it('isGrant takes the revision absent or an integer >= 1, and refuses 0, "2" and 1.5', () => {
    expect(isGrant(oldGrant())).toBe(true);
    expect(isGrant({ ...oldGrant(), consentRevision: 1 })).toBe(true);
    expect(isGrant({ ...oldGrant(), consentRevision: 2 })).toBe(true);
    for (const bad of [0, '2', 1.5, -1, null, Number.NaN]) {
      expect(isGrant({ ...oldGrant(), consentRevision: bad }), String(bad)).toBe(false);
    }
  });

  it('recordOutputs keeps the revision', async () => {
    const storage = memoryStorage();
    await addGrant(scope, storage, () => 42, 1);
    await recordOutputs(scope, 4, storage);
    expect(await listGrants(storage)).toEqual([{ ...scope, grantedAt: 42, outputs: 5, consentRevision: 2 }]);
  });

  it('revoking removes the revision', async () => {
    const storage = memoryStorage([{ ...oldGrant(), consentRevision: 2 }]);
    await revokeGrant(scope, storage);
    expect(storage.value).toEqual([]);
    expect(await getGrant(scope, storage)).toBeNull();
  });
});

describe('an existing grant asks again once, for the first request with another holder’s note', () => {
  it('an old grant answers an own-note request with no consent', async () => {
    const h = harness({ initial: [oldGrant()] });
    expect(await h.ecdh([req(OWN, 0)])).toEqual({ data: secretsFor(OWN) });
    expect(h.prompt).toHaveBeenCalledWith(expect.objectContaining({ consent: false, count: 1 }));
    expect(h.storage.value).toEqual([oldGrant(6)]);
  });

  it('a candidate request under an old grant shows the consent and, once answered, upgrades the grant with the count reset to n', async () => {
    const h = harness({ initial: [oldGrant(5)] });
    expect(await h.ecdh([req(OWN, 0), req(CANDIDATE, 1)])).toEqual({ data: secretsFor(OWN, CANDIDATE) });
    expect(h.prompt).toHaveBeenCalledWith(expect.objectContaining({ consent: true, count: 2 }));
    expect(h.recordOutputs).not.toHaveBeenCalled();
    expect(h.storage.value).toEqual([{ ...scope, grantedAt: 99, outputs: 2, consentRevision: 2 }]);
    // Once upgraded, a candidate is answered without the consent screen.
    expect(await h.ecdh([req(CANDIDATE, 1)])).toEqual({ data: secretsFor(CANDIDATE) });
    expect(h.prompt).toHaveBeenLastCalledWith(expect.objectContaining({ consent: false, count: 1 }));
    expect(h.storage.value).toEqual([{ ...scope, grantedAt: 99, outputs: 3, consentRevision: 2 }]);
  });

  it('a refused candidate request leaves the old grant as it was', async () => {
    const h = harness({ initial: [oldGrant(5)] });
    expect(await h.ecdh([req(CANDIDATE, 1), req(FOREIGN_BOX, 2)])).toEqual({ error: { code: APIError.InvalidRequest.code, info: 'not-own-ref:[1]' } });
    // it reached the password: the consent screen was shown, then the box did not open
    expect(h.prompt).toHaveBeenCalledTimes(1);
    expect(h.prompt).toHaveBeenCalledWith(expect.objectContaining({ consent: true }));
    expect(h.withRootKey).toHaveBeenCalledTimes(1);
    expect(h.addGrant).not.toHaveBeenCalled();
    expect(h.recordOutputs).not.toHaveBeenCalled();
    expect(h.storage.value).toEqual([oldGrant(5)]);
  });

  it('a revision-2 grant replaced by a revision-1 record during the prompt, or during the derivation, is refused at the re-check', async () => {
    for (const when of ['duringPrompt', 'duringDerive'] as const) {
      const current = { ...oldGrant(7), consentRevision: 2 };
      let storage: ReturnType<typeof memoryStorage> | null = null;
      const h = harness({ initial: [current], [when]: () => { storage!.value = [oldGrant(7)]; } });
      storage = h.storage;
      expect(await h.ecdh([req(CANDIDATE, 1)]), when).toEqual({ error: APIError.Refused });
      expect(h.prompt, when).toHaveBeenCalledWith(expect.objectContaining({ consent: false }));
      expect(h.withRootKey, when).toHaveBeenCalledTimes(when === 'duringPrompt' ? 0 : 1);
      expect(h.recordOutputs, when).not.toHaveBeenCalled();
      expect(h.addGrant, when).not.toHaveBeenCalled();
      expect(h.storage.value, when).toEqual([oldGrant(7)]);
    }
  });

  it('a throw from consentRevision is InternalError before the grant lookup, with nothing stored', async () => {
    const h = harness({ initial: [oldGrant(5)] });
    const real = h.deps.purpose;
    h.deps.purpose = (name) => {
      const p = real(name);
      return p ? { ...p, consentRevision: () => { throw new Error('bug'); } } : null;
    };
    expect(await h.ecdh([req(OWN, 0)])).toEqual({ error: APIError.InternalError });
    expect(h.getGrant).not.toHaveBeenCalled();
    expect(h.prompt).not.toHaveBeenCalled();
    expect(h.storage.value).toEqual([oldGrant(5)]);
  });
});
