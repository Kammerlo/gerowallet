/**
 * Outputs of transactions this wallet signed itself, for a dApp's chained transactions:
 * tx2 spends tx1's change, tx3 spends tx2's, before any of them is on chain. Without this
 * the CIP-113 sign gate cannot resolve tx2's input (`unresolved-input`) and the signer
 * finds no UTxO to witness for it.
 *
 * What an entry can say. An entry is the body CBOR of a transaction Gero witnessed, under
 * the blake2b-256 of those bytes, i.e. its transaction id. Its one claim is "if txId#i
 * exists, it is outputs[i] of this body", which holds whatever the dApp or the server
 * says, because the id binds the body. The hash is recomputed on every read and outputs
 * are derived from the body there, so the cache only ever answers what that body creates,
 * even if something else could write to the storage. It is never asked for the collateral
 * return (index = #outputs, created only when the transaction lands phase-2-invalid);
 * such an input falls through to the chain, which knows `isValid`. An entry for a
 * transaction that never lands describes nothing that exists, and spending it fails.
 *
 * Lifetime. Written only by SIGN_TX on the `txCbor` path once the witness set is
 * complete; scoped by wallet id and network; ten minutes; `chrome.storage.session` (in
 * memory, survives a worker restart, not readable from content scripts); removed with
 * the wallet (`deleteWalletLeftovers`). Used only where the CIP-113 gate is on, and
 * never on mainnet (task-3 gate T2).
 *
 * Signer analysis. `analyzeTransactionForSignatures` witnesses every input it finds in
 * the UTxO list with the path of its exact address in the key set's payment/change lists,
 * falling back to external/0 for an address it cannot place. So an output is only added
 * to that list when it pays one of this wallet's own payment keys AND its exact address
 * is in those lists: never a foreign or PLB output, and never an own key at an address
 * (enterprise, another stake part, an index outside the lists) that would get external/0.
 */
import { Cardano, Serialization } from '@cardano-sdk/core';
import { HexBlob } from '@cardano-sdk/util';
import { blake2bHex } from 'blakejs';
import { Network } from '@/models/types';
import { addressCredentials, inputRef, type Cip113SignContext } from '@/services/cip9002/cip113SignGate';

/** Long enough for a chain of approvals to land; short enough to be useless later. */
export const OWN_SIGNED_OUTPUTS_TTL_MS = 10 * 60 * 1000;

const KEY_PREFIX = 'ownSignedTx:';
const keyFor = (walletId: number, network: string, txId: string): string => `${KEY_PREFIX}${walletId}:${network}:${txId}`;

/** Whose transactions an entry belongs to, and which payment keys may be witnessed. */
export interface OwnSignedOutputsScope {
  walletId: number;
  network: string;
  /** Derived by the wallet from its own public key (`WalletBg.cip113SignContext`). */
  ownPaymentKeyHashes: ReadonlySet<string>;
}

/** The slice of `chrome.storage.session` this module uses. Injected in tests. */
export interface SessionStore {
  get(keys: string | string[] | null): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
  remove(keys: string | string[]): Promise<void>;
}

interface StoredEntry {
  walletId: number;
  network: string;
  txId: string;
  bodyCbor: string;
  recordedAt: number;
}

interface Options {
  store?: SessionStore;
  now?: number;
}

const sessionStore = (): SessionStore => chrome.storage.session as unknown as SessionStore;

const hashBody = (bodyCbor: string): string => blake2bHex(Buffer.from(bodyCbor, 'hex'), undefined, 32);

/**
 * The scope for a signing wallet, or null where the cache is off: no CIP-113 context
 * (feature off, no deployment on this network) or mainnet.
 */
export function ownSignedOutputsScope(ctx: Cip113SignContext | null): OwnSignedOutputsScope | null {
  if (!ctx || ctx.network === Network.MAINNET) return null;
  return { walletId: ctx.walletId, network: ctx.network, ownPaymentKeyHashes: ctx.ownPaymentKeyHashes };
}

/**
 * Remember a transaction this wallet just signed. `signedTxId` is the id the witnesses
 * were made over; the entry is written only when the body bytes hash to it. Prunes
 * expired entries. Never throws: a failure here must not fail the signature.
 */
export async function recordOwnSignedTx(
  scope: OwnSignedOutputsScope,
  txCbor: unknown,
  signedTxId: string,
  { store = sessionStore(), now = Date.now() }: Options = {},
): Promise<boolean> {
  if (typeof txCbor !== 'string' || !txCbor) return false;
  try {
    const bodyCbor = Serialization.Transaction.fromCbor(Serialization.TxCBOR(txCbor)).body().toCbor();
    const txId = hashBody(bodyCbor);
    if (txId !== String(signedTxId).toLowerCase()) return false;

    const all = await store.get(null);
    const expired = Object.entries(all)
      .filter(([key, value]) => key.startsWith(KEY_PREFIX) && !isLive(value as StoredEntry, now))
      .map(([key]) => key);
    if (expired.length > 0) await store.remove(expired);

    const entry: StoredEntry = { walletId: scope.walletId, network: scope.network, txId, bodyCbor, recordedAt: now };
    await store.set({ [keyFor(scope.walletId, scope.network, txId)]: entry });
    return true;
  } catch {
    return false;
  }
}

function isLive(entry: StoredEntry | undefined, now: number): boolean {
  const age = now - Number(entry?.recordedAt);
  return age >= 0 && age <= OWN_SIGNED_OUTPUTS_TTL_MS;
}

/**
 * The outputs, from this scope's live entries, of the inputs given. Keyed by `txId#index`.
 * An entry that does not check out (hash, scope, age) answers nothing.
 */
export async function lookupOwnSignedOutputs(
  scope: OwnSignedOutputsScope,
  inputs: readonly Cardano.TxIn[],
  options: Options = {},
): Promise<Map<string, Cardano.TxOut>> {
  return (await lookupOwnSignedEvidence(scope, inputs, options)).outputs;
}

/**
 * `lookupOwnSignedOutputs`, plus the raw body bytes each answering entry was checked
 * against, by (lower-case) transaction id: the hold path's evidence for those inputs
 * (`kind: 'body'`, cip113SignGate.ts). Only bodies that answered at least one input, from
 * the same read, hash-checked like the outputs.
 */
export async function lookupOwnSignedEvidence(
  scope: OwnSignedOutputsScope,
  inputs: readonly Cardano.TxIn[],
  { store = sessionStore(), now = Date.now() }: Options = {},
): Promise<{ outputs: Map<string, Cardano.TxOut>; bodies: Map<string, string> }> {
  const resolved = new Map<string, Cardano.TxOut>();
  const bodies = new Map<string, string>();
  const txIds = [...new Set(inputs.map((i) => String(i.txId).toLowerCase()))];
  if (txIds.length === 0) return { outputs: resolved, bodies };
  let rows: Record<string, unknown>;
  try {
    rows = await store.get(txIds.map((txId) => keyFor(scope.walletId, scope.network, txId)));
  } catch {
    return { outputs: resolved, bodies };
  }

  const outputsByTx = new Map<string, Cardano.TxOut[]>();
  const bodyByTx = new Map<string, string>();
  for (const txId of txIds) {
    const entry = rows[keyFor(scope.walletId, scope.network, txId)] as StoredEntry | undefined;
    if (!entry || typeof entry.bodyCbor !== 'string') continue;
    if (entry.walletId !== scope.walletId || entry.network !== scope.network || entry.txId !== txId) continue;
    if (!isLive(entry, now)) continue;
    try {
      if (hashBody(entry.bodyCbor) !== txId) continue;
      outputsByTx.set(txId, Serialization.TransactionBody.fromCbor(HexBlob(entry.bodyCbor)).toCore().outputs);
      bodyByTx.set(txId, entry.bodyCbor);
    } catch {
      // An undecodable entry answers nothing.
    }
  }

  for (const input of inputs) {
    const txId = String(input.txId).toLowerCase();
    const outputs = outputsByTx.get(txId);
    // outputs[i] only: never the collateral return at index = #outputs.
    if (!outputs || !Number.isInteger(input.index) || input.index < 0 || input.index >= outputs.length) continue;
    resolved.set(inputRef(input), outputs[input.index]);
    bodies.set(txId, bodyByTx.get(txId)!);
  }
  return { outputs: resolved, bodies };
}

/**
 * The UTxO list for the signer: what the caller passed, plus each cached output the tx
 * spends that is not listed yet, pays one of this wallet's own payment keys, and sits at
 * an address the caller's key set lists under `payment` or `change` (so the signer finds
 * its derivation path rather than falling back to external/0). Returns the caller's
 * value itself when there is nothing to add, or when it passed no list at all.
 */
export function withOwnSignedOutputs(
  utxos: unknown,
  tx: Cardano.Tx,
  cached: ReadonlyMap<string, Cardano.TxOut>,
  ownPaymentKeyHashes: ReadonlySet<string>,
  addresses: unknown,
): Cardano.Utxo[] {
  if (!Array.isArray(utxos)) return utxos as Cardano.Utxo[];
  const listed = utxos as Cardano.Utxo[];
  const keySet = (addresses ?? {}) as { payment?: unknown; change?: unknown };
  const listedAddresses = new Set(
    [keySet.payment, keySet.change]
      .flatMap((list) => (Array.isArray(list) ? list : []))
      .map((entry) => (entry as { address?: unknown } | null)?.address)
      .filter((address): address is string => typeof address === 'string'),
  );
  const present = new Set(listed.map((u) => `${u?.[0]?.txId}#${u?.[0]?.index}`));
  const added: Cardano.Utxo[] = [];
  for (const input of tx?.body?.inputs ?? []) {
    const ref = inputRef(input);
    const output = cached.get(ref);
    if (!output || present.has(ref)) continue;
    const address = String(output.address);
    if (!listedAddresses.has(address)) continue;
    const payment = addressCredentials(address)?.payment;
    if (payment?.type !== Cardano.CredentialType.KeyHash || !ownPaymentKeyHashes.has(payment.hash)) continue;
    present.add(ref);
    added.push([{ txId: input.txId, index: input.index, address: output.address }, output]);
  }
  return added.length === 0 ? listed : [...listed, ...added];
}

/** Drop every entry of one wallet (wallet deletion). */
export async function clearOwnSignedOutputs(walletId: number, store: SessionStore = sessionStore()): Promise<void> {
  const prefix = `${KEY_PREFIX}${walletId}:`;
  const keys = Object.keys(await store.get(null)).filter((key) => key.startsWith(prefix));
  if (keys.length > 0) await store.remove(keys);
}
