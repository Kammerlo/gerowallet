// src/services/cip9002/cip113RevealAmountsV4.spec.ts
//
// The dashboard's Reveal on format-1 notes (the reference implementation's v4, with an issuer box; notes CIP §2): a format-1 note is a note unit and opens with the wallet's own key,
// exactly like a format-0 note beside it. The box plays no part in the holder's sum. What is note-shaped but not a
// format-1 note Gero opens is never added to a total; it counts as unreadable. The builders are the ones of
// cip113RevealAmounts.spec.ts.
import { describe, it, expect } from 'vitest';
import { Cardano, Serialization } from '@cardano-sdk/core';
import { confidentialSummary, noteHoldings, tallyNotes } from './cip113RevealAmounts';
import { bigintToBe32, FIELD_P } from './confidentialNoteCipher';
import {
  ephemeralForTest,
  hexOf,
  noteDatumV4Bytes,
  publicKeyYOf,
  sealV3ForTest,
  sealV4ForTest,
  viewingKeyForTest,
} from './testing/cip113NoteFixtures';

const SK = viewingKeyForTest(1);
const OTHER_SK = viewingKeyForTest(2);
const ISSUER_SK = viewingKeyForTest(4);
const PK_Y = publicKeyYOf(SK);
const ISSUER_PK_Y = publicKeyYOf(ISSUER_SK);

const NOTE = '11'.repeat(28) + '6e6f7465';
const PLAIN = '33'.repeat(28) + '706c61696e';
const txId = (n: number) => n.toString(16).padStart(64, '0');

function utxo(n: number, assets: [string, bigint][], datum?: unknown): Cardano.Utxo {
  const address = 'addr_test1qqq' as unknown as Cardano.PaymentAddress;
  return [
    { txId: txId(n) as Cardano.TransactionId, index: 0, address },
    { address, value: { coins: 2_000_000n, assets: new Map(assets as [Cardano.AssetId, bigint][]) }, datum },
  ] as unknown as Cardano.Utxo;
}

/** A format-1 note of amount v sealed to `pkY` with a box for the issuer; `balancingR` makes it 40 bytes. */
const noteV4 = (v: bigint, seed: number, pkY = PK_Y, balancingR: bigint | null = null) =>
  ({ cbor: hexOf(sealV4ForTest(v, pkY, ephemeralForTest(seed), balancingR, ISSUER_PK_Y).datum) });
const noteV3 = (v: bigint, seed: number) => ({ cbor: hexOf(sealV3ForTest(v, PK_Y, ephemeralForTest(seed), null).datum) });

describe('Reveal counts format-1 notes', () => {
  it('sums 8- and 40-byte format-1 notes with a format-0 note of the same unit', () => {
    const holdings = noteHoldings([
      utxo(1, [[NOTE, 1n]], noteV4(100n, 1)),
      utxo(2, [[NOTE, 1n]], noteV4(250n, 2, PK_Y, 77n)),
      utxo(3, [[NOTE, 1n]], noteV3(5n, 3)),
    ]);
    expect(confidentialSummary(holdings)[NOTE].confidentialNotes).toBe(3);
    expect(tallyNotes(holdings, SK)[NOTE]).toMatchObject({ total: '355', opened: 3, unreadable: 0 });
  });

  it('a format-1 note sealed to another holder is unreadable and adds nothing, even for the issuer’s own key', () => {
    const holdings = noteHoldings([utxo(1, [[NOTE, 1n]], noteV4(100n, 1)), utxo(2, [[NOTE, 1n]], noteV4(999n, 2, publicKeyYOf(OTHER_SK)))]);
    expect(tallyNotes(holdings, SK)[NOTE]).toMatchObject({ total: '100', opened: 1, unreadable: 1 });
    // The Reveal is the wallet's own holdings under its own key: it never opens through the box.
    expect(tallyNotes(holdings, ISSUER_SK)[NOTE]).toMatchObject({ total: '0', opened: 0, unreadable: 2 });
  });

  it('a format-1 note alone makes a note unit', () => {
    const holdings = noteHoldings([utxo(1, [[NOTE, 1n]], noteV4(7n, 1)), utxo(2, [[PLAIN, 500n]])]);
    expect([...holdings.keys()]).toEqual([NOTE]);
    expect(tallyNotes(holdings, SK)[NOTE]).toMatchObject({ total: '7', opened: 1, unreadable: 0 });
  });

  it('reads a format-1 note from Core PlutusData as from its CBOR', () => {
    const hex = noteV4(42n, 5).cbor;
    const core = Serialization.PlutusData.fromCbor(hex as never).toCore();
    expect(tallyNotes(noteHoldings([utxo(1, [[NOTE, 1n]], core)]), SK)[NOTE]).toMatchObject({ total: '42', opened: 1 });
  });

  it('counts a format-1 datum it cannot open (64-byte ciphertext, box at p) as an unreadable note, never as not a note', () => {
    const sealed = sealV4ForTest(5n, PK_Y, ephemeralForTest(1), null, ISSUER_PK_Y);
    for (const datum of [
      noteDatumV4Bytes(sealed.commitment, sealed.epkY, new Uint8Array(64), sealed.box),
      noteDatumV4Bytes(sealed.commitment, sealed.epkY, sealed.ciphertext, bigintToBe32(FIELD_P)),
    ]) {
      const holdings = noteHoldings([utxo(1, [[NOTE, 1n]], { cbor: hexOf(datum) })]);
      expect(holdings.size).toBe(1);
      expect(tallyNotes(holdings, SK)[NOTE]).toMatchObject({ total: '0', opened: 0, unreadable: 1 });
    }
  });
});
