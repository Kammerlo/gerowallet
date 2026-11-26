// src/services/cip9001/encryptionKeysScopeBudget.spec.ts
//
// A per-origin budget for scoped key agreement (scopeBudget.ts): 1,024 refs per fixed 60 s window, a batch of n costs
// n, origins count separately. The request flow (encryptionKeysRequest.ts) takes the budget before the scope resolves
// any ref from the chain, before the grant lookup, the prompt or the password; over budget it answers Refused (-3)
// with a fixed info, a budget that throws refuses as well, and with no budget in the deps nothing is limited. The
// background wires the worker's one budget into `confidentialViewingDeps` (read from its source).
import { describe, it, expect, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { bytesToHex } from '@noble/hashes/utils.js';
import { APIError } from '@/chrome/config';
import { bigintToBe32, publicKeyY } from '@/services/cip9002/confidentialNoteCipher';
import { ephemeralForTest } from '@/services/cip9002/testing/cip113NoteFixtures';
import { MAX_ECDH_BATCH, VIEWING_PURPOSE, type PurposeDefinition } from './encryptionKeys';
import { runConfidentialViewingRequest, type ConfidentialViewingDeps, type ConfidentialViewingOp } from './encryptionKeysRequest';
import {
  SCOPE_BUDGET_EXCEEDED,
  SCOPE_BUDGET_REFS,
  SCOPE_BUDGET_WINDOW_MS,
  createScopeBudget,
  workerScopeBudget,
  type ScopeBudget,
} from './scopeBudget';

const ORIGIN = 'https://app.example';
const OTHER_ORIGIN = 'https://other.example';
const WALLET = { id: '7', chain: 'Cardano', type: 'Normal', encryptionMethod: 'password', network: 'Preprod' };
const KEY = { purpose: VIEWING_PURPOSE, algorithm: 'jubjub' };
const EPK = bytesToHex(bigintToBe32(publicKeyY(ephemeralForTest(7))));
const requestsOf = (n: number) => Array.from({ length: n }, (_, i) => ({ ephemeralPublicKeyHex: EPK, ref: `r${i}` }));

const overBudget = { error: { code: APIError.Refused.code, info: SCOPE_BUDGET_EXCEEDED } };

function clockAt(t: number) {
  const clock = { t };
  return { clock, now: () => clock.t };
}

describe('scopeBudget at the real numbers', () => {
  it('is 1,024 refs per fixed 60 s window', () => {
    expect(SCOPE_BUDGET_REFS).toBe(1024);
    expect(SCOPE_BUDGET_WINDOW_MS).toBe(60_000);
  });

  it('lets 1,024 refs pass and refuses the 1,025th', () => {
    const { now } = clockAt(0);
    const budget = createScopeBudget({ now });
    for (let i = 0; i < 1024; i++) expect(budget.take(ORIGIN, 1)).toBe(true);
    expect(budget.take(ORIGIN, 1)).toBe(false);
  });

  it('costs a batch of n refs n, and a refused batch spends nothing', () => {
    const { now } = clockAt(0);
    const budget = createScopeBudget({ now });
    expect(budget.take(ORIGIN, 1000)).toBe(true);
    expect(budget.take(ORIGIN, 25)).toBe(false);
    expect(budget.take(ORIGIN, 24)).toBe(true);
    expect(budget.take(ORIGIN, 1)).toBe(false);
  });

  it('resets in a new window, and the window is fixed, not sliding', () => {
    const { clock, now } = clockAt(0);
    const budget = createScopeBudget({ now });
    expect(budget.take(ORIGIN, 1024)).toBe(true);
    clock.t = 59_999;
    expect(budget.take(ORIGIN, 1)).toBe(false);
    clock.t = 60_000;
    expect(budget.take(ORIGIN, 1024)).toBe(true);
    expect(budget.take(ORIGIN, 1)).toBe(false);
    clock.t = 120_000 + 30_000;
    expect(budget.take(ORIGIN, 1024)).toBe(true);
  });

  it('counts origins separately', () => {
    const { now } = clockAt(0);
    const budget = createScopeBudget({ now });
    expect(budget.take(ORIGIN, 1024)).toBe(true);
    expect(budget.take(ORIGIN, 1)).toBe(false);
    expect(budget.take(OTHER_ORIGIN, 1024)).toBe(true);
    expect(budget.take(OTHER_ORIGIN, 1)).toBe(false);
  });

  it('refuses a count that is not a non-negative integer', () => {
    const { now } = clockAt(0);
    const budget = createScopeBudget({ now });
    for (const n of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) expect(budget.take(ORIGIN, n)).toBe(false);
    expect(budget.take(ORIGIN, 1024)).toBe(true);
  });

  it('the worker\'s budget is one at the real numbers', () => {
    const origin = 'https://worker-budget.example';
    expect(workerScopeBudget.take(origin, 1024)).toBe(true);
    expect(workerScopeBudget.take(origin, 1)).toBe(false);
  });
});

/** Request-flow deps with a stub scoped purpose; the prompt declines, so nothing is ever derived. */
function harness(scopeBudget?: ScopeBudget) {
  const events: string[] = [];
  const purpose: PurposeDefinition = {
    algorithms: ['jubjub'],
    consentName: 'stub purpose',
    validRef: (ref) => /^r[0-9]+$/.test(ref),
    scope: async () => {
      events.push('scope');
      return null;
    },
  };
  const deps: ConfidentialViewingDeps = {
    isWhitelisted: () => true,
    isLocked: () => false,
    activeWallet: () => WALLET,
    networkMagic: () => 1,
    getGrant: vi.fn(async () => {
      events.push('getGrant');
      return null;
    }),
    addGrant: vi.fn(async () => undefined),
    recordOutputs: vi.fn(async () => undefined),
    cachedKey: async () => null,
    cacheKey: async () => undefined,
    prompt: vi.fn(async () => {
      events.push('prompt');
      throw new Error('user_rejected');
    }),
    withRootKey: vi.fn(async () => {
      events.push('withRootKey');
      throw new Error('never reached');
    }),
    purpose: (name) => (name === VIEWING_PURPOSE ? purpose : null),
    ...(scopeBudget ? { scopeBudget } : {}),
  };
  const call = (op: ConfidentialViewingOp, data: unknown, origin = ORIGIN) =>
    runConfidentialViewingRequest(op, origin, data, undefined, deps);
  const batch = (n: number, origin = ORIGIN) => call('ecdhBatch', { requests: requestsOf(n), key: KEY }, origin);
  return { events, deps, call, batch };
}

const declined = { error: APIError.Refused };
const passedTheBudget = ['scope', 'getGrant', 'prompt'];

describe('the request flow takes the budget before the scope', () => {
  it('within budget runs as before; over budget is Refused with the fixed info before any chain call, grant lookup or prompt', async () => {
    const { now } = clockAt(0);
    const take = vi.fn(createScopeBudget({ now }).take);
    const h = harness({ take });
    expect(await h.batch(MAX_ECDH_BATCH)).toEqual(declined);
    expect(await h.batch(MAX_ECDH_BATCH)).toEqual(declined);
    expect(h.events).toEqual([...passedTheBudget, ...passedTheBudget]);
    expect(take.mock.calls).toEqual([[ORIGIN, 512], [ORIGIN, 512]]);

    h.events.length = 0;
    expect(await h.call('ecdh', { request: requestsOf(1)[0], key: KEY })).toEqual(overBudget);
    expect(await h.batch(3)).toEqual(overBudget);
    expect(h.events).toEqual([]);
    expect(take.mock.calls.slice(2)).toEqual([[ORIGIN, 1], [ORIGIN, 3]]);
    expect(h.deps.withRootKey).not.toHaveBeenCalled();

    // Another origin has its own budget.
    expect(await h.batch(1, OTHER_ORIGIN)).toEqual(declined);
    expect(h.events).toEqual(passedTheBudget);
  });

  it('a budget that throws refuses, before any chain call or prompt', async () => {
    const h = harness({ take: () => { throw new Error('budget broke'); } });
    expect(await h.batch(2)).toEqual({ error: APIError.Refused });
    expect(h.events).toEqual([]);
  });

  it('a budget answering anything but true refuses', async () => {
    const h = harness({ take: (() => 'yes') as unknown as ScopeBudget['take'] });
    expect(await h.batch(1)).toEqual(overBudget);
    expect(h.events).toEqual([]);
  });

  it('with no budget in the deps nothing is limited', async () => {
    const h = harness();
    for (let i = 0; i < 3; i++) expect(await h.batch(MAX_ECDH_BATCH)).toEqual(declined);
    expect(h.events).toEqual([...passedTheBudget, ...passedTheBudget, ...passedTheBudget]);
  });

  it('a malformed request and getPublicKey take nothing from the budget', async () => {
    const take = vi.fn(() => true);
    const h = harness({ take });
    expect(await h.call('ecdhBatch', { requests: [{ ephemeralPublicKeyHex: EPK, ref: 'bad ref' }], key: KEY }))
      .toEqual({ error: APIError.InvalidRequest });
    expect(await h.call('getPublicKey', { key: KEY })).toEqual(declined);
    expect(take).not.toHaveBeenCalled();
  });
});

describe('background.ts wiring', () => {
  it('confidentialViewingDeps passes the worker\'s scopeBudget', () => {
    const source = readFileSync(join(__dirname, '../../chrome/background.ts'), 'utf8');
    expect(source).toContain("import { workerScopeBudget } from '@/services/cip9001/scopeBudget';");
    const start = source.indexOf('function confidentialViewingDeps(');
    expect(start).toBeGreaterThan(-1);
    const body = source.slice(start, source.indexOf('\n}\n', start));
    expect(body).toContain('scopeBudget: workerScopeBudget,');
  });
});
