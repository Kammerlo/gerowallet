/**
 * Opens a confidential note (the Confidential Note Token's CIP-113 substandard) the way the
 * dApp seals it (v2, its plan `docs/plans/2026-10-19-verifiable-note-encryption.md`; v3,
 * `docs/plans/2026-10-24-multi-input-multi-output-send.md`), and verifies the opening against the note's commitment.
 *
 * A note's inline datum is `Constr 0 [C, Epk.y, ciphertext]`, C 64 and Epk.y 32 bytes:
 *  - C: the Pedersen commitment `v·G + r·H` on Jubjub, affine `u ‖ v` big-endian;
 *  - Epk.y: the y of the sender's one-time key `e·G`; or 1, the issue marker, on an issued note;
 *  - v2 (64 bytes): Ct0 = v + k0, Ct1 = r + k1 (mod p) with (k0, k1) = Poseidon(DS, S.y, Epk.y) and
 *    S.y = y(sk_view · Epk) (`confidentialNoteCipher.ts`); on an issued note, v ‖ 0 in the clear (always 64 bytes);
 *  - v3 (8 or 40 bytes, tag "cnote-note-ct-v3"): Ct0 = v + (k0 mod 2^64) mod 2^64, the blinding derived as
 *    r = k1 mod n, or carried as Ct1 = r + k1 (mod p) on a transfer's balancing note (Ct0 ‖ Ct1, 40 bytes).
 * The width says which (`classifyNote`); `noteShape` checks the datum without its ciphertext. Viewing-key scoping
 * needs a note that classifies, and `opensUnderAnswer` checks that it opens under the answer about to be released.
 *
 * Format 1 (the dApp's v4, `docs/plans/2026-11-11-issuer-field.md`) is `Constr 1 [C, Epk.y, ciphertext, issuer box]`:
 * the v3 ciphertext (8 or 40 bytes) and its holder's opening unchanged, plus the box (exactly 32 bytes, below p), which
 * seals the holder's S.y to the token's issuer key. `openNoteAsIssuer` opens a format-1 note from its box with the
 * issuer's key agreement y(sk_I·Epk); the opening is checked against C exactly as the holder's.
 *
 * Every datum is read from the ORIGINAL transaction bytes (`extractInlineDatum`), never
 * from a decoded and re-encoded copy, so what is verified is what the chain holds. Parsing
 * is strict on purpose: a lenient parser is how a wrong number gets shown as verified.
 *
 * Pure: no chrome APIs, no logging. The v/r BigInts cannot be wiped in JavaScript. The caller owns
 * `skView` (32 big-endian bytes).
 */
import { jubjub } from '@noble/curves/misc';
import {
  beToBigint,
  FIELD_P,
  ISSUE_MARKER_Y,
  keystream,
  keystreamV3,
  openIssuerBox,
  pointFromY,
  sharedSecretY,
} from '@/services/cip9002/confidentialNoteCipher';

// ── Original-CBOR reading ──────────────────────────────────────────────────

/** Bytes a transaction or a bare transaction body was hashed from. */
export interface NoteEvidence {
  kind: 'tx' | 'body';
  hex: string;
}

class CborReader {
  pos = 0;
  constructor(readonly bytes: Uint8Array) {}

  private byte(): number {
    if (this.pos >= this.bytes.length) throw new Error('cbor: truncated');
    return this.bytes[this.pos++];
  }

  /** Major type and argument; `arg` is null for an indefinite length. */
  head(): { major: number; arg: number | null; info: number } {
    const first = this.byte();
    const major = first >> 5;
    const info = first & 0x1f;
    if (info < 24) return { major, arg: info, info };
    if (info === 31) {
      if (major === 0 || major === 1 || major === 6) throw new Error('cbor: bad indefinite');
      return { major, arg: null, info };
    }
    if (info > 27) throw new Error('cbor: reserved info');
    const size = 1 << (info - 24);
    let value = 0n;
    for (let i = 0; i < size; i++) value = (value << 8n) | BigInt(this.byte());
    // Lengths beyond the buffer are malformed anyway; keep large uints as an unsafe marker.
    return { major, arg: value <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(value) : Number.MAX_SAFE_INTEGER, info };
  }

  peekBreak(): boolean {
    return this.bytes[this.pos] === 0xff;
  }

  takeBreak(): void {
    if (this.byte() !== 0xff) throw new Error('cbor: expected break');
  }

  private take(n: number): Uint8Array {
    if (n < 0 || this.pos + n > this.bytes.length) throw new Error('cbor: truncated');
    const out = this.bytes.subarray(this.pos, this.pos + n);
    this.pos += n;
    return out;
  }

  /** A byte string, definite or indefinite (chunked); chunks concatenated. */
  byteString(): Uint8Array {
    const { major, arg } = this.head();
    if (major !== 2) throw new Error('cbor: expected bytes');
    if (arg !== null) return this.take(arg).slice();
    const chunks: Uint8Array[] = [];
    while (!this.peekBreak()) {
      const chunk = this.head();
      if (chunk.major !== 2 || chunk.arg === null) throw new Error('cbor: bad chunk');
      chunks.push(this.take(chunk.arg));
    }
    this.takeBreak();
    const out = new Uint8Array(chunks.reduce((n, c) => n + c.length, 0));
    let at = 0;
    for (const c of chunks) { out.set(c, at); at += c.length; }
    return out;
  }

  uint(): number {
    const { major, arg } = this.head();
    if (major !== 0 || arg === null) throw new Error('cbor: expected uint');
    return arg;
  }

  skip(): void {
    const { major, arg, info } = this.head();
    switch (major) {
      case 0: case 1: return;
      case 2: case 3:
        if (arg !== null) { this.take(arg); return; }
        while (!this.peekBreak()) {
          const chunk = this.head();
          if (chunk.major !== major || chunk.arg === null) throw new Error('cbor: bad chunk');
          this.take(chunk.arg);
        }
        this.takeBreak();
        return;
      case 4:
        if (arg !== null) { for (let i = 0; i < arg; i++) this.skip(); return; }
        while (!this.peekBreak()) this.skip();
        this.takeBreak();
        return;
      case 5:
        if (arg !== null) { for (let i = 0; i < arg; i++) { this.skip(); this.skip(); } return; }
        while (!this.peekBreak()) { this.skip(); this.skip(); }
        this.takeBreak();
        return;
      case 6: this.skip(); return;
      case 7:
        if (info === 31) throw new Error('cbor: unexpected break');
        return; // the head already consumed any 1/2/4/8 argument bytes
      default: throw new Error('cbor: bad major');
    }
  }

  /** Iterate a definite or indefinite container of `n` items (pairs for maps). */
  container(major: 4 | 5): { next(): boolean } {
    const h = this.head();
    if (h.major !== major) throw new Error('cbor: unexpected container');
    let left = h.arg;
    return {
      next: () => {
        if (left === null) {
          if (this.peekBreak()) { this.takeBreak(); return false; }
          return true;
        }
        if (left === 0) return false;
        left -= 1;
        return true;
      },
    };
  }

  done(): boolean {
    return this.pos === this.bytes.length;
  }
}

function hexToBytesStrict(hex: string): Uint8Array {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) throw new Error('bad hex');
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/** Inline datum bytes of one output, or null (legacy array output, datum hash, no datum). */
function readOutputInlineDatum(r: CborReader): Uint8Array | null {
  const first = r.bytes[r.pos];
  if (first >> 5 === 4) { r.skip(); return null; } // pre-Babbage array output: no inline datum
  const fields = r.container(5);
  const seen = new Set<number>();
  let datum: Uint8Array | null = null;
  while (fields.next()) {
    const key = r.uint();
    if (seen.has(key)) throw new Error('cbor: duplicate output key');
    seen.add(key);
    if (key !== 2) { r.skip(); continue; }
    const option = r.container(4);
    if (!option.next()) throw new Error('cbor: empty datum option');
    const tag = r.uint();
    if (!option.next()) throw new Error('cbor: short datum option');
    if (tag === 1) {
      const t = r.head();
      if (t.major !== 6 || t.arg !== 24) throw new Error('cbor: expected tag 24');
      datum = r.byteString();
    } else {
      r.skip();
    }
    if (option.next()) throw new Error('cbor: long datum option');
  }
  return datum;
}

/**
 * Walk a transaction body map and return the inline datum of output `index`, or of the
 * collateral return when `collateralOnly` (a phase-2-invalid transaction creates only that,
 * at index = number of outputs).
 */
function datumFromBody(r: CborReader, index: number, collateralOnly: boolean): Uint8Array | null {
  const body = r.container(5);
  const seen = new Set<number>();
  let outputCount: number | null = null;
  let picked: Uint8Array | null | undefined;
  let collateral: Uint8Array | null | undefined;
  while (body.next()) {
    const key = r.uint();
    if (seen.has(key)) throw new Error('cbor: duplicate body key');
    seen.add(key);
    if (key === 1) {
      const outputs = r.container(4);
      let i = 0;
      while (outputs.next()) {
        if (!collateralOnly && i === index) picked = readOutputInlineDatum(r);
        else r.skip();
        i += 1;
      }
      outputCount = i;
    } else if (key === 16) {
      collateral = readOutputInlineDatum(r);
    } else {
      r.skip();
    }
  }
  if (outputCount === null) return null;
  if (!collateralOnly) return index < outputCount ? picked ?? null : null;
  return index === outputCount ? collateral ?? null : null;
}

/**
 * The inline datum of output `outputIndex`, read from the original bytes. `kind: 'tx'` is a
 * full transaction `[body, witnesses, isValid, aux]`; `kind: 'body'` is a bare body map as
 * `ownSignedOutputs` stores it. Returns null for anything malformed or absent.
 */
export function extractInlineDatum(evidence: NoteEvidence, outputIndex: number): Uint8Array | null {
  if (!Number.isInteger(outputIndex) || outputIndex < 0) return null;
  try {
    const r = new CborReader(hexToBytesStrict(evidence?.hex));
    if (evidence.kind === 'body') {
      const datum = datumFromBody(r, outputIndex, false);
      return r.done() ? datum : null;
    }
    if (evidence.kind !== 'tx') return null;
    const tx = r.head();
    if (tx.major !== 4 || tx.arg !== 4) return null;
    const bodyStart = r.pos;
    r.skip(); // body
    r.skip(); // witnesses
    const flag = r.bytes[r.pos];
    if (flag !== 0xf4 && flag !== 0xf5) return null;
    r.pos += 1;
    r.skip(); // auxiliary data
    if (!r.done()) return null;
    const isValid = flag === 0xf5;
    const br = new CborReader(r.bytes);
    br.pos = bodyStart;
    return datumFromBody(br, outputIndex, !isValid);
  } catch {
    return null;
  }
}

// ── Note classification ────────────────────────────────────────────────────

const JUBJUB = jubjub.Point;
const JUBJUB_P: bigint = JUBJUB.Fp.ORDER;
/** Prime order of the subgroup G and H generate. */
export const NOTE_GROUP_ORDER: bigint = JUBJUB.Fn.ORDER;
const H = JUBJUB.fromAffine({
  x: 18576456922481323093743714216448049318746947735258722563961640904379357594308n,
  y: 46316350370883698738185499434144665352590418866507752573948839707668221455800n,
});
const V_LIMIT = 1n << 64n;

/** A note-shaped datum, ciphertext not looked at (what scoping needs; see noteShape). */
export interface NoteShape {
  /** The datum's constructor index: the note's format (notes CIP §2). Gero opens 0 and 1. */
  constructorIndex: number;
  commitment: Uint8Array;
  /** Epk.y (32 bytes); 1 on an issued note. */
  ephemeralPublicKey: Uint8Array;
  /** Any length: noteShape does not interpret it. */
  ciphertext: Uint8Array;
  /** Format 1 only (`Constr 1` with four fields): the issuer box, exactly 32 bytes. Absent on a three-field note. */
  issuerBox?: Uint8Array;
}

export interface ClassifiedNote extends NoteShape {
  /**
   * v2: Ct0 ‖ Ct1, 64 bytes (also every issued note's v ‖ 0 marker). v3: Ct0, 8 bytes, or Ct0 ‖ Ct1, 40 bytes.
   * v4: format 1, the v3 ciphertext plus the issuer box (below p); the holder opens it exactly as v3.
   */
  format: 'v2' | 'v3' | 'v4';
}

const be = beToBigint;

function validJubjubPoint(c: Uint8Array): boolean {
  const x = be(c.subarray(0, 32));
  const y = be(c.subarray(32, 64));
  if (x >= JUBJUB_P || y >= JUBJUB_P) return false;
  try {
    JUBJUB.fromAffine({ x, y }).assertValidity();
    return true;
  } catch {
    return false;
  }
}

/**
 * Whether a datum has the shape of a confidential note, whatever its format and ciphertext: `Constr k` of exactly
 * three byte strings (definite or chunked), or `Constr 1` of exactly four, the fourth (the issuer box) 32 bytes; C a
 * 64-byte valid Jubjub point, Epk.y 32 bytes below p. Four fields under any other constructor are not a note. Nothing may
 * follow. Null otherwise. `k` is read from any of Plutus's encodings of a constructor: tags 121–127 (0–6), 1280–1400
 * (7–127) and the general tag 102 `[k, fields]`. The signing checks use it to tell a note they cannot read from a datum
 * that is not a note (notes CIP §2: an unknown format is unreadable, never "not a note"). Viewing-key scoping no longer
 * rests on the shape alone: it answers only a note that classifies and opens (`opensUnderAnswer`), so a new note format
 * needs a change there.
 */
export function noteShape(datum: Uint8Array): NoteShape | null {
  try {
    const r = new CborReader(datum);
    const tag = r.head();
    if (tag.major !== 6 || tag.arg === null) return null;
    let constructorIndex: number;
    let general: { next(): boolean } | null = null;
    if (tag.arg >= 121 && tag.arg <= 127) constructorIndex = tag.arg - 121;
    else if (tag.arg >= 1280 && tag.arg <= 1400) constructorIndex = tag.arg - 1280 + 7;
    else if (tag.arg === 102) {
      general = r.container(4);
      if (!general.next()) return null;
      constructorIndex = r.uint();
      if (!general.next()) return null;
    } else return null;
    const fields = r.container(4);
    const parts: Uint8Array[] = [];
    while (fields.next()) {
      if (parts.length === 4) return null;
      parts.push(r.byteString());
    }
    if (general && general.next()) return null;
    if (!r.done()) return null;
    if (parts.length === 4) {
      if (constructorIndex !== 1 || parts[3].length !== 32) return null;
    } else if (parts.length !== 3) return null;
    const [commitment, ephemeralPublicKey, ciphertext, issuerBox] = parts;
    if (commitment.length !== 64 || ephemeralPublicKey.length !== 32) return null;
    if (!validJubjubPoint(commitment)) return null;
    if (be(ephemeralPublicKey) >= FIELD_P) return null;
    return { constructorIndex, commitment, ephemeralPublicKey, ciphertext, ...(issuerBox ? { issuerBox } : {}) };
  } catch {
    return null;
  }
}

/**
 * Whether a datum is a confidential note Gero can open: a {@link noteShape} of format 0 whose ciphertext has a width
 * the validator enforces — 64 bytes (v2, both halves below p; every issued note's marker), or, for a transfer note, 8 bytes (v3) or
 * 40 bytes with Ct1 below p (v3, a transfer's balancing note). An issue marker (Epk.y = 1) is a note only at 64 bytes.
 * Or a format-1 note (v4): four fields, a v3 ciphertext (8 bytes, or 40 with Ct1 below p) and an issuer box below p, never
 * an issue marker (the chain refuses a `Constr 1` issue and any box at p or above). A three-field `Constr 1` is not one.
 * Null otherwise.
 */
export function classifyNote(datum: Uint8Array): ClassifiedNote | null {
  const shape = noteShape(datum);
  if (!shape) return null;
  const ct = shape.ciphertext;
  const issued = be(shape.ephemeralPublicKey) === ISSUE_MARKER_Y;
  if (shape.constructorIndex === 1 && shape.issuerBox) {
    if (issued || be(shape.issuerBox) >= FIELD_P) return null;
    if (ct.length === 8 || (ct.length === 40 && be(ct.subarray(8)) < FIELD_P)) return { ...shape, format: 'v4' };
    return null;
  }
  if (shape.constructorIndex !== 0) return null;
  if (ct.length === 64) {
    if (be(ct.subarray(0, 32)) >= FIELD_P || be(ct.subarray(32)) >= FIELD_P) return null;
    return { ...shape, format: 'v2' };
  }
  if (issued) return null;
  if (ct.length === 8) return { ...shape, format: 'v3' };
  if (ct.length === 40 && be(ct.subarray(8)) < FIELD_P) return { ...shape, format: 'v3' };
  return null;
}

/** Whether a classified note is an issued note (plaintext marker, Epk.y = 1). */
export function isIssuedNote(note: ClassifiedNote): boolean {
  return be(note.ephemeralPublicKey) === ISSUE_MARKER_Y;
}

// ── Opening ────────────────────────────────────────────────────────────────

export type NoteUnreadableReason =
  | 'bad-ephemeral-key'
  | 'out-of-range'
  | 'commitment-mismatch'
  /** Opening as the issuer: the note has no issuer box (it is not format 1). */
  | 'no-issuer-box';

export type NoteOpening =
  | { kind: 'not-note' }
  | { kind: 'unreadable'; reason: NoteUnreadableReason }
  | { kind: 'opened'; v: bigint; r: bigint };

function scalarMul(point: typeof H, k: bigint): typeof H {
  return k === 0n ? JUBJUB.ZERO : point.multiply(k);
}

const toBE32 = (x: bigint): Uint8Array => {
  const out = new Uint8Array(32);
  for (let i = 31; i >= 0; i--) { out[i] = Number(x & 0xffn); x >>= 8n; }
  return out;
};

/** `v·G + r·H` as the 64-byte `u ‖ v` the note datum stores. Requires v < 2^64, r < n. */
export function commitmentBytes(v: bigint, r: bigint): Uint8Array {
  const { x, y } = scalarMul(JUBJUB.BASE, v).add(scalarMul(H, r)).toAffine();
  const out = new Uint8Array(64);
  out.set(toBE32(x), 0);
  out.set(toBE32(y), 32);
  return out;
}

function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/** The opening must be in range and commit to exactly C. */
function checked(note: ClassifiedNote, v: bigint, r: bigint): Exclude<NoteOpening, { kind: 'not-note' }> {
  if (v >= V_LIMIT || r >= NOTE_GROUP_ORDER) return { kind: 'unreadable', reason: 'out-of-range' };
  if (!equalBytes(commitmentBytes(v, r), note.commitment)) return { kind: 'unreadable', reason: 'commitment-mismatch' };
  return { kind: 'opened', v, r };
}

/**
 * Open a classified note and check it against its commitment: an issued note from its plaintext
 * marker (v ‖ 0, any key), a transfer note with the viewing scalar `skView` (32 big-endian bytes).
 * A wrong key gives garbage that fails the commitment check (`commitment-mismatch`).
 */
export function openNote(note: ClassifiedNote, skView: Uint8Array): Exclude<NoteOpening, { kind: 'not-note' }> {
  try {
    if (note.format === 'v3' || note.format === 'v4') return openV3(note, skView);
    const ct0 = be(note.ciphertext.subarray(0, 32));
    const ct1 = be(note.ciphertext.subarray(32, 64));
    if (isIssuedNote(note)) {
      if (ct1 !== 0n) return { kind: 'unreadable', reason: 'commitment-mismatch' };
      return checked(note, ct0, 0n);
    }
    const epkY = be(note.ephemeralPublicKey);
    const sY = sharedSecretY(be(skView), epkY);
    if (sY === null) return { kind: 'unreadable', reason: 'bad-ephemeral-key' };
    const [k0, k1] = keystream(sY, epkY);
    const mod = (x: bigint) => ((x % FIELD_P) + FIELD_P) % FIELD_P;
    return checked(note, mod(ct0 - k0), mod(ct1 - k1));
  } catch {
    // Keep the three-way contract: nothing here may escape as an exception.
    return { kind: 'unreadable', reason: 'bad-ephemeral-key' };
  }
}

const M64 = (1n << 64n) - 1n;

/**
 * v3: v = (Ct0 − (k0 mod 2^64)) mod 2^64; r = k1 mod n on an 8-byte note, r = Ct1 − k1 mod p on a 40-byte one (never
 * reduced mod n: a wrong key gives r ≥ n most of the time, which `checked` refuses). The same rule as the dApp's
 * `noteCipher.ts#openV3` and the circuit's reference `zk/scripts/transfer_v3_input.mjs#openV3`.
 */
function openV3(note: ClassifiedNote, skView: Uint8Array): Exclude<NoteOpening, { kind: 'not-note' }> {
  const epkY = be(note.ephemeralPublicKey);
  const sY = sharedSecretY(be(skView), epkY);
  if (sY === null) return { kind: 'unreadable', reason: 'bad-ephemeral-key' };
  return openV3WithSecret(note, sY);
}

/** The v3 opening from the holder's S.y, however it was obtained (the holder's key, or an issuer box). */
function openV3WithSecret(note: ClassifiedNote, sY: bigint): Exclude<NoteOpening, { kind: 'not-note' }> {
  const epkY = be(note.ephemeralPublicKey);
  const [k0, k1] = keystreamV3(sY, epkY);
  const v = (be(note.ciphertext.subarray(0, 8)) - (k0 & M64)) & M64;
  const r = note.ciphertext.length === 40 ? (((be(note.ciphertext.subarray(8)) - k1) % FIELD_P) + FIELD_P) % FIELD_P : k1 % NOTE_GROUP_ORDER;
  return checked(note, v, r);
}

/**
 * Open a format-1 note as its token's issuer: `issuerSecretY` is the issuer's key agreement y(sk_I·Epk) on the note's
 * Epk (what the wallet answers for that Epk). The box minus the pad gives the holder's S.y, and the note then opens and is
 * checked against its commitment exactly as the holder's opening (v < 2^64, r < n, re-commits to C byte for byte). A note
 * without a box (format 0) is `no-issuer-box`; an Epk outside the prime-order subgroup is `bad-ephemeral-key`; a wrong
 * key or a tampered box fails the commitment check. Never throws.
 */
export function openNoteAsIssuer(note: ClassifiedNote, issuerSecretY: bigint): Exclude<NoteOpening, { kind: 'not-note' }> {
  try {
    if (note.format !== 'v4' || !note.issuerBox || note.issuerBox.length !== 32) return { kind: 'unreadable', reason: 'no-issuer-box' };
    const epkY = be(note.ephemeralPublicKey);
    if (pointFromY(epkY) === null) return { kind: 'unreadable', reason: 'bad-ephemeral-key' };
    const box = be(note.issuerBox);
    if (box >= FIELD_P) return { kind: 'unreadable', reason: 'no-issuer-box' };
    return openV3WithSecret(note, openIssuerBox(box, issuerSecretY, epkY));
  } catch {
    return { kind: 'unreadable', reason: 'bad-ephemeral-key' };
  }
}

/** The v3 (and v4 holder) opening's (v, r) from a holder's S.y, unchecked: the same rule as `openV3WithSecret`. */
function v3OpeningParts(note: ClassifiedNote, sY: bigint): [bigint, bigint] {
  const epkY = be(note.ephemeralPublicKey);
  const [k0, k1] = keystreamV3(sY, epkY);
  const v = (be(note.ciphertext.subarray(0, 8)) - (k0 & M64)) & M64;
  const r = note.ciphertext.length === 40 ? (((be(note.ciphertext.subarray(8)) - k1) % FIELD_P) + FIELD_P) % FIELD_P : k1 % NOTE_GROUP_ORDER;
  return [v, r];
}

/**
 * Whether a classified note opens under `answerY` = y(sk·Epk), the answer the wallet is about to release for its Epk
 * (the `viewing` purpose's `confirm`; dApp plan cip-113-private-rwa-tokens docs/plans/2026-11-12-gero-issuer-scope.md
 * §3, D1). Both rules end in the holder's check: a (v, r) with v < 2^64, r < n and commit(v, r) = C byte for byte.
 *  - `'holder'`: S.y = the answer; v2 opens with the "cnote-note-ct-v1" keystream, v3 and v4 with "cnote-note-ct-v3";
 *    the issuer box is ignored. An issued note (Epk.y = 1, never a requested key) is false.
 *  - `'issuer'`: format 1 (v4) only; S.y = box − Poseidon("cnote-issuer-box", answer, Epk.y)[1], then the v3 opening.
 * The same work on every path (invariant review, finding 3): the commitment of (v mod 2^64, r mod n) is always computed
 * and compared, whatever the range check says, and only then are the two results combined; the scalar multiplications
 * are the curve's `multiply` (through `commitmentBytes`), never `multiplyUnsafe`. So the reason a note does not open
 * (range or commitment) does not show in the timing. Never throws: any exception is false, because a throw would be told
 * apart from a refusal.
 */
export function opensUnderAnswer(note: ClassifiedNote, answerY: bigint, as: 'holder' | 'issuer'): boolean {
  try {
    const epkY = be(note.ephemeralPublicKey);
    let v: bigint;
    let r: bigint;
    if (as === 'issuer') {
      if (note.format !== 'v4' || !note.issuerBox || note.issuerBox.length !== 32) return false;
      [v, r] = v3OpeningParts(note, openIssuerBox(be(note.issuerBox), answerY, epkY));
    } else if (as === 'holder') {
      if (isIssuedNote(note)) return false;
      if (note.format === 'v2') {
        const [k0, k1] = keystream(answerY, epkY);
        const mod = (x: bigint) => ((x % FIELD_P) + FIELD_P) % FIELD_P;
        v = mod(be(note.ciphertext.subarray(0, 32)) - k0);
        r = mod(be(note.ciphertext.subarray(32, 64)) - k1);
      } else {
        [v, r] = v3OpeningParts(note, answerY);
      }
    } else {
      return false;
    }
    const vInRange = v < V_LIMIT;
    const rInRange = r < NOTE_GROUP_ORDER;
    const recommits = equalBytes(commitmentBytes(v & M64, r % NOTE_GROUP_ORDER), note.commitment);
    return vInRange && rInRange && recommits;
  } catch {
    return false;
  }
}

/** Classify a datum, then open it: `not-note` when it is not a confidential note at all. */
export function openNoteDatum(datum: Uint8Array | null, skView: Uint8Array): NoteOpening {
  const note = datum ? classifyNote(datum) : null;
  if (!note) return { kind: 'not-note' };
  return openNote(note, skView);
}
