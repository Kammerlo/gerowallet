// src/services/cip9002/cip113EntryOutcome.spec.ts
//
// What a CIP-30 sign entry does with the CIP-113 entry decision (dApp plan cip-113-private-rwa-tokens
// docs/plans/2026-11-04-gero-numbered-extensions.md, test A): `api.cip9002.signTx` (example CIP number 9002) may take
// the relaxed path; the base `api.signTx` never does, and refuses what that path would have allowed, as a CIP-113
// spend. Refusals keep their reason, so an unverifiable input still answers with the "could not verify" message.
import { describe, it, expect } from 'vitest';
import { cip113EntryOutcome, type Cip113EntryDecision } from './cip113SignGate';

const relaxed = { kind: 'relaxed', txId: 'ab'.repeat(32), summary: {}, evidence: {} } as unknown as Cip113EntryDecision;
const generic: Cip113EntryDecision = { kind: 'generic' };
const unresolved: Cip113EntryDecision = { kind: 'refuse', reason: 'unresolved-input' };
const programmable: Cip113EntryDecision = { kind: 'refuse', reason: 'programmable-input' };

describe('cip113EntryOutcome', () => {
  it('base signTx: a relaxed decision is refused as a CIP-113 spend', () => {
    expect(cip113EntryOutcome(relaxed, false)).toEqual({ kind: 'refuse', reason: 'programmable-input' });
  });

  it('base signTx: generic stays generic, and a refusal keeps its reason', () => {
    expect(cip113EntryOutcome(generic, false)).toEqual({ kind: 'generic' });
    expect(cip113EntryOutcome(unresolved, false)).toEqual({ kind: 'refuse', reason: 'unresolved-input' });
    expect(cip113EntryOutcome(programmable, false)).toEqual({ kind: 'refuse', reason: 'programmable-input' });
  });

  it('cip9002.signTx: relaxed stays relaxed, generic stays generic', () => {
    expect(cip113EntryOutcome(relaxed, true)).toEqual({ kind: 'relaxed' });
    expect(cip113EntryOutcome(generic, true)).toEqual({ kind: 'generic' });
  });

  it('cip9002.signTx: a refusal is still a refusal, with its reason', () => {
    expect(cip113EntryOutcome(unresolved, true)).toEqual({ kind: 'refuse', reason: 'unresolved-input' });
    expect(cip113EntryOutcome(programmable, true)).toEqual({ kind: 'refuse', reason: 'programmable-input' });
  });
});
