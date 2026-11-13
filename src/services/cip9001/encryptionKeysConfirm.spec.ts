// src/services/cip9001/encryptionKeysConfirm.spec.ts
//
// The purpose hooks `confirm` and `consentRevision` in the request flow (dApp plan cip-113-private-rwa-tokens
// docs/plans/2026-11-12-gero-issuer-scope.md §2, acceptance 8), driven with a stub purpose and a real root key:
//  - `confirm` runs once, after the key agreement and the second consent re-check, with the very `requests` object
//    `scope` received and the answers in request order, and before anything is counted or released;
//  - any `info !== null` (the empty string included) refuses with InvalidRequest and that info; a throw is
//    InternalError; neither stores, counts or releases anything;
//  - a throw from `consentRevision` is InternalError before the grant lookup;
//  - a wallet switch or a revoked grant during the derivation still wins, without calling `confirm`;
//  - `getPublicKey` never calls `confirm`; a purpose without hooks runs as before.
import { describe, it, expect, beforeAll, vi } from 'vitest';
import { ready } from '@cardano-sdk/crypto';
import { bytesToHex } from '@noble/hashes/utils.js';
import { resolvePrivateKey } from '@/shared/utils/resolver';
import { APIError } from '@/chrome/config';
import { bigintToBe32, publicKeyY } from '@/services/cip9002/confidentialNoteCipher';
import { ephemeralForTest } from '@/services/cip9002/testing/cip113NoteFixtures';
import { encryptionKeyEcdh, parseEphemeralPublicKey, VIEWING_PURPOSE, type PurposeDefinition, type PurposeRequest } from './encryptionKeys';
import { runConfidentialViewingRequest, type ConfidentialViewingDeps, type ConfidentialViewingOp } from './encryptionKeysRequest';
import type { ConfidentialViewingGrant, ConfidentialViewingGrantScope } from './encryptionKeyGrants';
import file from './encryptionKeys.vectors.json';

const ORIGIN = 'https://app.example';
const WALLET = { id: '7', chain: 'Cardano', type: 'Normal', encryptionMethod: 'password', network: 'Preprod' };
const VECTOR = file.vectors.find((v) => v.networkId === 0 && v.account === 0 && v.generation === 0 && v.mnemonic.startsWith('abandon'))!;
const MNEMONIC = VECTOR.mnemonic;
const KEY = { purpose: VIEWING_PURPOSE, algorithm: 'jubjub' };
const KEY_SCOPE = { purpose: VIEWING_PURPOSE, algorithm: 'jubjub' as const, generation: 0, networkId: 0 };
const E2 = bytesToHex(bigintToBe32(publicKeyY(ephemeralForTest(7))));
const REQUESTS = [{ ephemeralPublicKeyHex: VECTOR.peerPublicKeyHex, ref: 'r0' }, { ephemeralPublicKeyHex: E2, ref: 'r1' }];
let ANSWERS: string[];

beforeAll(async () => {
  await ready();
  ANSWERS = encryptionKeyEcdh(resolvePrivateKey(MNEMONIC), 0, KEY_SCOPE, [VECTOR.peerPublicKeyHex, E2].map((e) => parseEphemeralPublicKey(e)));
});

const same = (a: ConfidentialViewingGrantScope, b: ConfidentialViewingGrantScope) =>
  a.walletId === b.walletId && a.origin === b.origin && a.purpose === b.purpose && a.accountIndex === b.accountIndex && a.generation === b.generation;
const grantFor = (extra: Partial<ConfidentialViewingGrant> = {}): ConfidentialViewingGrant =>
  ({ walletId: WALLET.id, origin: ORIGIN, purpose: VIEWING_PURPOSE, accountIndex: 0, generation: 0, grantedAt: 1, outputs: 0, ...extra });

interface Hooks {
  confirm?: PurposeDefinition['confirm'];
  consentRevision?: PurposeDefinition['consentRevision'];
}

function harness(o: { grant?: boolean; hooks?: Hooks; switchDuringDerive?: boolean; revokeDuringDerive?: boolean } = {}) {
  const events: string[] = [];
  const grants: ConfidentialViewingGrant[] = o.grant ? [grantFor()] : [];
  let active: typeof WALLET = WALLET;
  let scoped: readonly PurposeRequest[] | null = null;
  const confirm = o.hooks?.confirm ? vi.fn((requests: readonly PurposeRequest[], answers: readonly string[]) => {
    events.push('confirm');
    return o.hooks!.confirm!(requests, answers);
  }) : undefined;
  const consentRevision = o.hooks?.consentRevision ? vi.fn((requests: readonly PurposeRequest[]) => {
    events.push('consentRevision');
    return o.hooks!.consentRevision!(requests);
  }) : undefined;
  const purpose: PurposeDefinition = {
    algorithms: ['jubjub'],
    consentName: 'stub purpose',
    validRef: (ref) => /^r[0-9]+$/.test(ref),
    scope: async (requests) => {
      events.push('scope');
      scoped = requests;
      return null;
    },
    ...(confirm ? { confirm } : {}),
    ...(consentRevision ? { consentRevision } : {}),
  };
  const getGrant = vi.fn(async (scope: ConfidentialViewingGrantScope) => {
    events.push('getGrant');
    return grants.find((g) => same(g, scope)) ?? null;
  });
  const addGrant = vi.fn(async (scope: ConfidentialViewingGrantScope, outputs: number) => {
    events.push('addGrant');
    const at = grants.findIndex((g) => same(g, scope));
    const g = { ...scope, grantedAt: 1, outputs };
    if (at >= 0) grants[at] = g;
    else grants.push(g);
  });
  const recordOutputs = vi.fn(async (scope: ConfidentialViewingGrantScope, count: number) => {
    events.push('recordOutputs');
    const g = grants.find((x) => same(x, scope));
    if (!g) throw new Error('no grant');
    g.outputs += count;
  });
  const prompt = vi.fn(async () => {
    events.push('prompt');
    return { password: 'pw' };
  });
  const deps: ConfidentialViewingDeps = {
    isWhitelisted: () => true,
    isLocked: () => false,
    activeWallet: () => active,
    networkMagic: () => 1,
    getGrant,
    addGrant,
    recordOutputs,
    cachedKey: async () => null,
    cacheKey: async () => undefined,
    prompt,
    withRootKey: async (_pw, use) => {
      const out = use(resolvePrivateKey(MNEMONIC));
      events.push('derive');
      if (o.switchDuringDerive) active = { ...WALLET, id: '8' };
      if (o.revokeDuringDerive) grants.length = 0;
      return out;
    },
    purpose: (name) => (name === VIEWING_PURPOSE ? purpose : null),
  };
  const call = (op: ConfidentialViewingOp, data: unknown) => runConfidentialViewingRequest(op, ORIGIN, data, undefined, deps);
  const batch = () => call('ecdhBatch', { requests: REQUESTS, key: KEY });
  return { events, grants, getGrant, addGrant, recordOutputs, prompt, confirm, consentRevision, call, batch, scoped: () => scoped };
}

const info = (s: string) => ({ error: { code: APIError.InvalidRequest.code, info: s } });

describe('confirm in the request flow', () => {
  it('is called once, after the derivation and the second re-check, with the same requests object and the answers in order', async () => {
    const h = harness({ grant: true, hooks: { confirm: () => null } });
    expect(await h.batch()).toEqual({ data: ANSWERS });
    expect(h.confirm).toHaveBeenCalledTimes(1);
    const [requests, answers] = h.confirm!.mock.calls[0];
    expect(requests).toBe(h.scoped());
    expect(answers).toEqual(ANSWERS);
    // scope, grant lookup, prompt, first re-check, derive, second re-check, confirm, then counting
    expect(h.events).toEqual(['scope', 'getGrant', 'prompt', 'getGrant', 'derive', 'getGrant', 'confirm', 'recordOutputs']);
  });

  it('a refusal is InvalidRequest with its info, and nothing is stored, counted or released', async () => {
    const withGrant = harness({ grant: true, hooks: { confirm: () => 'not-own-ref:[1]' } });
    expect(await withGrant.batch()).toEqual(info('not-own-ref:[1]'));
    expect(withGrant.recordOutputs).not.toHaveBeenCalled();
    expect(withGrant.addGrant).not.toHaveBeenCalled();
    expect(withGrant.grants).toEqual([grantFor()]);
    const noGrant = harness({ hooks: { confirm: () => 'not-own-ref:[0,1]' } });
    expect(await noGrant.batch()).toEqual(info('not-own-ref:[0,1]'));
    expect(noGrant.addGrant).not.toHaveBeenCalled();
    expect(noGrant.recordOutputs).not.toHaveBeenCalled();
    expect(noGrant.grants).toEqual([]);
  });

  it('the empty string refuses too', async () => {
    const h = harness({ grant: true, hooks: { confirm: () => '' } });
    expect(await h.batch()).toEqual(info(''));
    expect(h.recordOutputs).not.toHaveBeenCalled();
    expect(h.addGrant).not.toHaveBeenCalled();
  });

  it('a throw from confirm is InternalError, with nothing counted', async () => {
    const h = harness({ grant: true, hooks: { confirm: () => { throw new Error('bug'); } } });
    expect(await h.batch()).toEqual({ error: APIError.InternalError });
    expect(h.confirm).toHaveBeenCalledTimes(1);
    expect(h.recordOutputs).not.toHaveBeenCalled();
    expect(h.addGrant).not.toHaveBeenCalled();
    const fresh = harness({ hooks: { confirm: () => { throw new Error('bug'); } } });
    expect(await fresh.batch()).toEqual({ error: APIError.InternalError });
    expect(fresh.addGrant).not.toHaveBeenCalled();
  });

  it('a throw from consentRevision is InternalError before the grant lookup, with nothing stored', async () => {
    const h = harness({ hooks: { consentRevision: () => { throw new Error('bug'); }, confirm: () => null } });
    expect(await h.batch()).toEqual({ error: APIError.InternalError });
    expect(h.consentRevision).toHaveBeenCalledTimes(1);
    expect(h.getGrant).not.toHaveBeenCalled();
    expect(h.prompt).not.toHaveBeenCalled();
    expect(h.addGrant).not.toHaveBeenCalled();
    expect(h.recordOutputs).not.toHaveBeenCalled();
    expect(h.confirm).not.toHaveBeenCalled();
  });

  it('a wallet switched or a grant revoked during the derivation wins, and confirm is not called', async () => {
    const switched = harness({ grant: true, switchDuringDerive: true, hooks: { confirm: () => null } });
    expect(await switched.batch()).toEqual({ error: APIError.AccountChange });
    expect(switched.confirm).not.toHaveBeenCalled();
    expect(switched.recordOutputs).not.toHaveBeenCalled();
    const revoked = harness({ grant: true, revokeDuringDerive: true, hooks: { confirm: () => null } });
    expect(await revoked.batch()).toEqual({ error: APIError.Refused });
    expect(revoked.confirm).not.toHaveBeenCalled();
    expect(revoked.recordOutputs).not.toHaveBeenCalled();
    expect(revoked.addGrant).not.toHaveBeenCalled();
  });

  it('getPublicKey never calls confirm', async () => {
    const h = harness({ hooks: { confirm: () => 'refused', consentRevision: () => 2 } });
    expect(await h.call('getPublicKey', { key: KEY })).toEqual({ data: expect.objectContaining({ publicKeyHex: VECTOR.publicKeyHex }) });
    expect(h.confirm).not.toHaveBeenCalled();
    expect(h.consentRevision).not.toHaveBeenCalled();
  });

  it('a consentRevision of NaN, 0 or 1.5 is InternalError before the grant lookup, with nothing stored', async () => {
    for (const bad of [Number.NaN, 0, 1.5]) {
      const h = harness({ hooks: { consentRevision: () => bad, confirm: () => null } });
      expect(await h.batch(), String(bad)).toEqual({ error: APIError.InternalError });
      expect(h.getGrant, String(bad)).not.toHaveBeenCalled();
      expect(h.prompt, String(bad)).not.toHaveBeenCalled();
      expect(h.addGrant, String(bad)).not.toHaveBeenCalled();
      expect(h.recordOutputs, String(bad)).not.toHaveBeenCalled();
      expect(h.grants, String(bad)).toEqual([]);
    }
  });

  it('a confirm that returns undefined or a promise is InternalError, with nothing stored, counted or released', async () => {
    const results: [string, unknown][] = [['undefined', undefined], ['Promise.resolve(null)', Promise.resolve(null)]];
    for (const [name, result] of results) {
      for (const grant of [true, false]) {
        const h = harness({ grant, hooks: { confirm: (() => result) as unknown as PurposeDefinition['confirm'] } });
        const label = `${name}, grant ${grant}`;
        expect(await h.batch(), label).toEqual({ error: APIError.InternalError });
        expect(h.confirm, label).toHaveBeenCalledTimes(1);
        expect(h.addGrant, label).not.toHaveBeenCalled();
        expect(h.recordOutputs, label).not.toHaveBeenCalled();
      }
    }
  });

  it('the single ecdh op is confirmed too: a refusal is InvalidRequest with its info, nothing stored or counted', async () => {
    for (const grant of [true, false]) {
      const h = harness({ grant, hooks: { confirm: () => 'not-own-ref:[0]' } });
      expect(await h.call('ecdh', { request: REQUESTS[0], key: KEY }), `grant ${grant}`).toEqual(info('not-own-ref:[0]'));
      expect(h.confirm).toHaveBeenCalledTimes(1);
      expect(h.confirm!.mock.calls[0][0]).toBe(h.scoped());
      expect(h.confirm!.mock.calls[0][1]).toEqual([ANSWERS[0]]);
      expect(h.addGrant).not.toHaveBeenCalled();
      expect(h.recordOutputs).not.toHaveBeenCalled();
      expect(h.grants).toEqual(grant ? [grantFor()] : []);
    }
  });

  it('a purpose without hooks gives the same reply and grant calls as before', async () => {
    const h = harness();
    expect(await h.batch()).toEqual({ data: ANSWERS });
    expect(h.addGrant).toHaveBeenCalledTimes(1);
    expect(h.addGrant.mock.calls[0][1]).toBe(2);
    expect(h.recordOutputs).not.toHaveBeenCalled();
    expect(await h.call('ecdh', { request: REQUESTS[0], key: KEY })).toEqual({ data: ANSWERS[0] });
    expect(h.addGrant).toHaveBeenCalledTimes(1);
    expect(h.recordOutputs).toHaveBeenCalledTimes(1);
    expect(h.recordOutputs.mock.calls[0][1]).toBe(1);
    expect(h.grants).toEqual([expect.objectContaining({ outputs: 3 })]);
  });
});
