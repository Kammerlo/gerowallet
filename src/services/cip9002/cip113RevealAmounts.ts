/**
 * The dashboard's Reveal (the dashboard reveals the wallet's own notes): which of the wallet's
 * programmable holdings are confidential notes, and what they add up to under its own viewing key.
 *
 * A unit is a NOTE UNIT through a UTxO that holds exactly one unit of exactly one asset and whose datum is a note
 * (`classifyNote`) or has a note's shape in a format Gero cannot read (`noteShape`; notes CIP §2: an unknown format is
 * unreadable, never "not a note"). Only a classified note on such a UTxO is countable — the rule the signing summary
 * counts by (`cip113VerifiedSummary.ts`). Every other UTxO carrying a note unit (two assets, a quantity of 2, no datum,
 * a datum that is not a note, a note of an unknown format) is counted unreadable and adds nothing, so a third party
 * cannot plant an amount.
 * A format-1 note (with an issuer box, `classifyNote`'s v4) counts like a format-0 one: it opens with the wallet's own
 * key, and the box plays no part in the sum.
 *
 * `noteHoldings` runs in the sync path (`WalletBg.setProgrammableAssets`) and never throws: a datum that cannot be read
 * is no datum. Only `tallyNotes` needs the key, and it returns aggregates per unit, never r or a per-note amount.
 */
import { Cardano, Serialization } from '@cardano-sdk/core';
import { blake2b } from '@noble/hashes/blake2.js';
import { bytesToHex, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { classifyNote, noteShape, openNote, type ClassifiedNote } from '@/services/cip9002/cip113NoteOpening';
import { inlineDatumCbor } from '@/shared/utils/utxoCbor';

interface Holding {
  ref: string;
  /** Set only when the holding is a countable note (see the module comment). */
  note: ClassifiedNote | null;
}

/** Per note unit, every programmable UTxO that carries it. */
export type NoteHoldings = Map<string, Holding[]>;

export interface NoteUnitTally {
  /** Σ v of the opened notes, a decimal string (it can exceed 2^53). */
  total: string;
  opened: number;
  unreadable: number;
  refsDigest: string;
}

export interface ConfidentialUnitSummary {
  /** Every UTxO carrying the unit: opened + unreadable after a reveal. */
  confidentialNotes: number;
  /** `refsDigest` of those UTxOs' out-refs; a reveal is current only while it is unchanged. */
  confidentialRefsDigest: string;
}

/** The inline datum's original bytes, or null when there is none or it cannot be read. Never throws. */
function datumBytes(datum: unknown): Uint8Array | null {
  if (datum === undefined || datum === null) return null;
  try {
    const hex = inlineDatumCbor(datum) ?? Serialization.PlutusData.fromCore(datum as Cardano.PlutusData).toCbor();
    return hexToBytes(hex);
  } catch {
    return null;
  }
}

/** Non-zero assets of a value, whether `assets` is the SDK's Map or a plain object that went through JSON. */
function assetsOf(value: Cardano.Value | undefined): [string, bigint][] {
  const assets = value?.assets as unknown;
  if (!assets) return [];
  const entries = assets instanceof Map
    ? [...(assets as Map<string, bigint>)]
    : Object.entries(assets as Record<string, string | number | bigint>);
  return entries
    .map(([unit, q]) => [String(unit), BigInt(q)] as [string, bigint])
    .filter(([, q]) => q !== 0n);
}

/** Short, order-independent digest of a set of `txId#index` out-refs. Public data. */
export function refsDigest(refs: readonly string[]): string {
  return bytesToHex(blake2b(utf8ToBytes([...refs].sort().join('\n')), { dkLen: 16 }));
}

/** Group the wallet's programmable UTxOs into note units. No key; never throws. */
export function noteHoldings(utxos: readonly Cardano.Utxo[]): NoteHoldings {
  const read = (utxos ?? []).map(([txIn, txOut]) => {
    const assets = assetsOf(txOut?.value);
    const bytes = datumBytes(txOut?.datum);
    let note: ClassifiedNote | null = null;
    try {
      note = bytes ? classifyNote(bytes) : null;
    } catch {
      note = null;
    }
    const single = assets.length === 1 && assets[0][1] === 1n;
    const countable = note !== null && single;
    // A note of a format Gero cannot read still makes its unit a note unit (counted unreadable, never a plain token).
    let unknownFormat = false;
    if (note === null && single && bytes) {
      try {
        unknownFormat = noteShape(bytes) !== null;
      } catch {
        unknownFormat = false;
      }
    }
    return {
      ref: `${txIn.txId}#${txIn.index}`,
      units: assets.map(([unit]) => unit),
      note: countable ? note : null,
      marksNoteUnit: countable || unknownFormat,
    };
  });

  const noteUnits = new Set(read.filter((h) => h.marksNoteUnit).map((h) => h.units[0]));
  const holdings: NoteHoldings = new Map();
  for (const h of read) {
    for (const unit of h.units) {
      if (!noteUnits.has(unit)) continue;
      const list = holdings.get(unit) ?? [];
      list.push({ ref: h.ref, note: h.note });
      holdings.set(unit, list);
    }
  }
  return holdings;
}

/** What the store may carry per note unit: counts and out-ref digests, no amounts. */
export function confidentialSummary(holdings: NoteHoldings): Record<string, ConfidentialUnitSummary> {
  return Object.fromEntries([...holdings].map(([unit, list]) => [unit, {
    confidentialNotes: list.length,
    confidentialRefsDigest: refsDigest(list.map((h) => h.ref)),
  }]));
}

/** Open every countable note with `skView` (32 big-endian bytes, owned by the caller) and sum per unit. */
export function tallyNotes(holdings: NoteHoldings, skView: Uint8Array): Record<string, NoteUnitTally> {
  const out: Record<string, NoteUnitTally> = {};
  for (const [unit, list] of holdings) {
    let total = 0n;
    let opened = 0;
    let unreadable = 0;
    for (const h of list) {
      const opening = h.note ? openNote(h.note, skView) : null;
      if (opening?.kind === 'opened') {
        total += opening.v;
        opened += 1;
      } else {
        unreadable += 1;
      }
    }
    out[unit] = { total: total.toString(), opened, unreadable, refsDigest: refsDigest(list.map((h) => h.ref)) };
  }
  return out;
}
