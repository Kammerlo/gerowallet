// src/chrome/cip113RevealAmounts.spec.ts
//
// The dashboard's Reveal: which programmable holdings are notes, and their sum under the wallet's own viewing key.
// The invariant under test: nothing unproven is ever added to a total, every holding of a note unit is either opened
// or counted unreadable, and no datum can make the sync path throw.
import { describe, it, expect } from 'vitest';
import { Cardano, Serialization } from '@cardano-sdk/core';
import {
  confidentialSummary,
  noteHoldings,
  refsDigest,
  tallyNotes,
} from './cip113RevealAmounts';
import {
  ephemeralForTest,
  hexOf,
  issuedNoteForTest,
  noteDatumBytes,
  publicKeyYOf,
  sealV3ForTest,
  viewingKeyForTest,
} from './testing/cip113NoteFixtures';

const SK = viewingKeyForTest(1);
const OTHER_SK = viewingKeyForTest(2);
const PK_Y = publicKeyYOf(SK);

const NOTE = '11'.repeat(28) + '6e6f7465'; // policy ‖ "note"
const OTHER_NOTE = '22'.repeat(28) + '6e6f7465';
const PLAIN = '33'.repeat(28) + '706c61696e'; // a plain (non-confidential) CIP-113 token

const txId = (n: number) => n.toString(16).padStart(64, '0');

function utxo(n: number, assets: [string, bigint][], datum?: unknown): Cardano.Utxo {
  const address = 'addr_test1qqq' as unknown as Cardano.PaymentAddress;
  return [
    { txId: txId(n) as Cardano.TransactionId, index: 0, address },
    { address, value: { coins: 2_000_000n, assets: new Map(assets as [Cardano.AssetId, bigint][]) }, datum },
  ] as unknown as Cardano.Utxo;
}

/** A v3 note of amount v sealed to `pkY`, as the wallet stores an inline datum: `{ cbor }`. */
const note = (v: bigint, seed: number, pkY = PK_Y) => ({ cbor: hexOf(sealV3ForTest(v, pkY, ephemeralForTest(seed), null).datum) });

describe('noteHoldings / tallyNotes', () => {
  it('sums two readable notes of one unit', () => {
    const t = tallyNotes(noteHoldings([utxo(1, [[NOTE, 1n]], note(100n, 1)), utxo(2, [[NOTE, 1n]], note(250n, 2))]), SK);
    expect(t[NOTE]).toMatchObject({ total: '350', opened: 2, unreadable: 0 });
  });

  it('counts a note sealed to another key as unreadable and adds nothing', () => {
    const t = tallyNotes(noteHoldings([utxo(1, [[NOTE, 1n]], note(100n, 1)), utxo(2, [[NOTE, 1n]], note(999n, 2))]), OTHER_SK);
    expect(t[NOTE]).toMatchObject({ total: '0', opened: 0, unreadable: 2 });
    const mixed = tallyNotes(noteHoldings([
      utxo(1, [[NOTE, 1n]], note(100n, 1)),
      utxo(2, [[NOTE, 1n]], note(999n, 2, publicKeyYOf(OTHER_SK))),
    ]), SK);
    expect(mixed[NOTE]).toMatchObject({ total: '100', opened: 1, unreadable: 1 });
  });

  it('opens an issued note (Epk.y = 1) without the key', () => {
    const t = tallyNotes(noteHoldings([utxo(1, [[NOTE, 1n]], { cbor: hexOf(issuedNoteForTest(42n).datum) })]), OTHER_SK);
    expect(t[NOTE]).toMatchObject({ total: '42', opened: 1, unreadable: 0 });
  });

  it('leaves a non-note programmable unit out of the map', () => {
    const t = tallyNotes(noteHoldings([utxo(1, [[PLAIN, 500n]]), utxo(2, [[NOTE, 1n]], note(7n, 1))]), SK);
    expect(t[PLAIN]).toBeUndefined();
    expect(t[NOTE].total).toBe('7');
  });

  it('counts a unit whose only datum is note-shaped but unclassifiable (wrong ciphertext width) as unreadable, never as not a note', () => {
    const sealed = sealV3ForTest(5n, PK_Y, ephemeralForTest(1), null);
    const badWidth = noteDatumBytes(sealed.commitment, sealed.epkY, new Uint8Array(12));
    const holdings = noteHoldings([utxo(1, [[NOTE, 1n]], { cbor: hexOf(badWidth) })]);
    expect(holdings.size).toBe(1);
    expect(tallyNotes(holdings, SK)[NOTE]).toMatchObject({ total: '0', opened: 0, unreadable: 1 });
  });

  it('never attributes a note on a multi-asset or quantity-2 UTxO, and it does not turn a plain unit into a note unit', () => {
    const t = tallyNotes(noteHoldings([
      utxo(1, [[NOTE, 1n]], note(10n, 1)),
      utxo(2, [[NOTE, 1n], [PLAIN, 1n]], note(1_000_000n, 2)),
      utxo(3, [[NOTE, 2n]], note(1_000_000n, 3)),
      utxo(4, [[PLAIN, 1n]]),
    ]), SK);
    expect(t[NOTE]).toMatchObject({ total: '10', opened: 1, unreadable: 2 });
    expect(t[PLAIN]).toBeUndefined();
  });

  it('counts a datum-less UTxO of a note unit as unreadable', () => {
    const t = tallyNotes(noteHoldings([utxo(1, [[NOTE, 1n]], note(10n, 1)), utxo(2, [[NOTE, 1n]])]), SK);
    expect(t[NOTE]).toMatchObject({ total: '10', opened: 1, unreadable: 1 });
  });

  it('keeps two note units apart', () => {
    const t = tallyNotes(noteHoldings([utxo(1, [[NOTE, 1n]], note(10n, 1)), utxo(2, [[OTHER_NOTE, 1n]], note(20n, 2))]), SK);
    expect(t[NOTE].total).toBe('10');
    expect(t[OTHER_NOTE].total).toBe('20');
  });

  it('reads every stored datum shape the same: { cbor }, bare hex, { bytes, value } and Core PlutusData', () => {
    const hex = hexOf(sealV3ForTest(77n, PK_Y, ephemeralForTest(9), null).datum);
    const core = stripCbor(Serialization.PlutusData.fromCbor(hex as never).toCore());
    for (const datum of [{ cbor: hex }, hex, { bytes: hex, value: {} }, core]) {
      expect(tallyNotes(noteHoldings([utxo(1, [[NOTE, 1n]], datum)]), SK)[NOTE]).toMatchObject({ total: '77', opened: 1 });
    }
  });

  it('never throws on a malformed datum, and other units are unaffected', () => {
    for (const bad of ['not hex at all', { cbor: 'zz' }, { foo: 1 }, 42, { cbor: 'd87980' }]) {
      const utxos = [utxo(1, [[NOTE, 1n]], note(10n, 1)), utxo(2, [[NOTE, 1n]], bad), utxo(3, [[PLAIN, 3n]], bad)];
      expect(() => noteHoldings(utxos)).not.toThrow();
      expect(tallyNotes(noteHoldings(utxos), SK)[NOTE]).toMatchObject({ total: '10', opened: 1, unreadable: 1 });
    }
  });

  it('holds opened + unreadable === confidentialNotes for every unit', () => {
    const utxos = [
      utxo(1, [[NOTE, 1n]], note(10n, 1)),
      utxo(2, [[NOTE, 1n], [OTHER_NOTE, 1n]], note(5n, 2)),
      utxo(3, [[OTHER_NOTE, 1n]], note(6n, 3, publicKeyYOf(OTHER_SK))),
      utxo(4, [[NOTE, 1n]]),
    ];
    const holdings = noteHoldings(utxos);
    const summary = confidentialSummary(holdings);
    const tally = tallyNotes(holdings, SK);
    for (const unit of [NOTE, OTHER_NOTE]) {
      expect(tally[unit].opened + tally[unit].unreadable).toBe(summary[unit].confidentialNotes);
      expect(tally[unit].refsDigest).toBe(summary[unit].confidentialRefsDigest);
    }
  });
});

describe('refsDigest', () => {
  it('is independent of order and changes when one out-ref changes', () => {
    expect(refsDigest(['a#0', 'b#1'])).toBe(refsDigest(['b#1', 'a#0']));
    expect(refsDigest(['a#0', 'b#1'])).not.toBe(refsDigest(['a#0', 'b#2']));
  });

  it('changes on a same-count swap of notes', () => {
    const before = confidentialSummary(noteHoldings([utxo(1, [[NOTE, 1n]], note(10n, 1))]));
    const after = confidentialSummary(noteHoldings([utxo(2, [[NOTE, 1n]], note(10n, 1))]));
    expect(before[NOTE].confidentialNotes).toBe(after[NOTE].confidentialNotes);
    expect(before[NOTE].confidentialRefsDigest).not.toBe(after[NOTE].confidentialRefsDigest);
  });
});

/** A Core PlutusData without its retained `cbor`, so only `fromCore` can serialize it. */
function stripCbor(d: unknown): unknown {
  if (Array.isArray(d)) return d.map(stripCbor);
  if (d && typeof d === 'object' && !(d instanceof Uint8Array)) {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(d)) if (k !== 'cbor') out[k] = stripCbor(v);
    return out;
  }
  return d;
}
