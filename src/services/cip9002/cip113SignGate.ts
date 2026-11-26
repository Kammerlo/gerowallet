/**
 * CIP-113 sign gate: when Gero may witness a dApp transaction that spends this wallet's
 * own programmable-token UTxOs, and what it shows the user before it does.
 *
 * Background. CIP-113 holdings sit at a shared `programmable_logic_base` (PLB) script
 * address with the owner in the stake slot. The PLB validator accepts a spend when the
 * owner's stake key signs, so the stake-key witness Gero adds for a `required_signers`
 * entry (resolver.ts, on every path) is what authorizes moving those holdings. Gero has
 * always refused to sign such transactions (`CIP113_SIGN_REFUSAL_MESSAGE`). This module is
 * the one narrow exception: a CIP-30 dApp transaction from a software wallet on a test
 * network, approved by the user on a summary Gero computes itself.
 *
 * Detection does not rely on the snapshot index (`WalletBg.programmableInputRefs`) alone:
 * a note received since the last sync is not in it. Every input is resolved at request
 * entry, by fetching the producing transactions and checking their hashes, so the server
 * cannot substitute an output. An input that cannot be resolved is refused. Inputs created
 * by a transaction this wallet signed itself and that is not on chain yet (a dApp's chained
 * transactions) resolve from that signed body first (ownSignedOutputs.ts).
 *
 * The rule (the notes CIP §7.2). All of these must hold:
 *  1. `required_signers` names this account's stake key hash (derived by the wallet).
 *  2. The body does nothing else with a key credential: no certificates, no votes, no
 *     proposals, no treasury donation, and withdrawals only from script credentials (the
 *     CIP-113 global and transfer logic run as zero withdrawals).
 *  3. The wallet is a software wallet with a password-encrypted root key. Hardware wallets
 *     sign outside the background and are never re-checked at signature time.
 *  4. The network allows CIP-113 and is not mainnet. The mainnet check is hard-coded here
 *     on purpose, independent of the deployment lists: build-time gating puts mainnet in
 *     CIP113_ALLOWED_NETWORKS with a deployment, so this check is the barrier there.
 *  5. The user approves the summary, and that approval is bound to this exact transaction
 *     id, wallet and origin, once (`Cip113SignAuthorizations`).
 *
 * Pure apart from the injected fetcher, so the rule is unit tested without a browser.
 */
import { Cardano, Serialization } from '@cardano-sdk/core';
import { Network } from '@/models/types';
import { CIP113_ALLOWED_NETWORKS, CIP113_REGISTRY_NODE_POLICY } from '@/utils/cip113Deployments';
import { isPoolNetwork } from '@/services/cip9002/poolKeys';

/** What the gate needs to know about the signing wallet. Built by `WalletBg.cip113SignContext()`. */
export interface Cip113SignContext {
  walletId: number;
  network: string;
  walletType: string | undefined;
  encryptionMethod: string | undefined;
  /** PLB script hashes recognised on this network. Never empty: no deployment means no context. */
  plbHashes: ReadonlySet<string>;
  /** blake2b-224 of this account's stake key (role 2, index 0), or null if it cannot be derived. */
  ownStakeKeyHash: string | null;
  /** Payment key hashes of this account (external and internal chains). */
  ownPaymentKeyHashes: ReadonlySet<string>;
}

export type Cip113RefusalReason =
  | 'wallet-type'
  | 'network'
  | 'required-signer'
  | 'certificate'
  | 'vote'
  | 'proposal'
  | 'donation'
  | 'withdrawal'
  | 'unresolved-input'
  | 'payment-key-owner';

const WALLET_TYPE_NORMAL = 'Normal';

/**
 * Conditions 1-4 of the rule. Returns why the relaxation does not apply, or null when it
 * does. Called at request entry and again in `WalletBg.signTx` before the root key is
 * decrypted, with the context the signing wallet builds itself.
 */
export function cip113RelaxationRefusal(tx: Cardano.Tx, ctx: Cip113SignContext | null): Cip113RefusalReason | null {
  if (!ctx) return 'network';
  if (ctx.walletType !== WALLET_TYPE_NORMAL) return 'wallet-type';
  if (ctx.encryptionMethod !== undefined && ctx.encryptionMethod !== 'password') return 'wallet-type';
  if (ctx.network === Network.MAINNET || !CIP113_ALLOWED_NETWORKS.includes(ctx.network)) return 'network';

  const body = tx?.body;
  const stakeHash = ctx.ownStakeKeyHash?.toLowerCase();
  const signers = (body?.requiredExtraSignatures ?? []).map((h) => String(h).toLowerCase());
  if (!stakeHash || !signers.includes(stakeHash)) return 'required-signer';

  if ((body.certificates?.length ?? 0) > 0) return 'certificate';
  if ((body.votingProcedures?.length ?? 0) > 0) return 'vote';
  if ((body.proposalProcedures?.length ?? 0) > 0) return 'proposal';
  if (body.donation !== undefined && body.donation !== null && BigInt(body.donation) !== 0n) return 'donation';
  for (const withdrawal of body.withdrawals ?? []) {
    if (rewardAccountCredential(withdrawal.stakeAddress)?.type !== Cardano.CredentialType.ScriptHash) return 'withdrawal';
  }
  return null;
}

function rewardAccountCredential(rewardAccount: string): Cardano.Credential | null {
  try {
    return Cardano.Address.fromBech32(rewardAccount).asReward()?.getPaymentCredential() ?? null;
  } catch {
    return null;
  }
}

interface AddressCredentials {
  payment?: Cardano.Credential;
  stake?: Cardano.Credential;
}

/** Payment and stake credentials of an address; null when it does not parse. */
export function addressCredentials(address: string): AddressCredentials | null {
  try {
    const parsed = Cardano.Address.fromString(address);
    if (!parsed) return null;
    const base = parsed.asBase();
    if (base) return { payment: base.getPaymentCredential(), stake: base.getStakeCredential() };
    const enterprise = parsed.asEnterprise();
    if (enterprise) return { payment: enterprise.getPaymentCredential() };
    const pointer = parsed.asPointer();
    if (pointer) return { payment: pointer.getPaymentCredential() };
    return {};
  } catch {
    return null;
  }
}

/** The PLB hash an address pays to, or null when its payment credential is not a recognised PLB. */
function plbHashOf(credentials: AddressCredentials | null, plbHashes: ReadonlySet<string>): string | null {
  const payment = credentials?.payment;
  if (payment?.type !== Cardano.CredentialType.ScriptHash) return null;
  return plbHashes.has(payment.hash) ? payment.hash : null;
}

export const inputRef = (input: Cardano.TxIn): string => `${input.txId}#${input.index}`;

/** `POST /api/transactions/cbor` (Api.getTransactionsCbor): rows of `{ tx_hash, cbor }`. */
export type TransactionsCborFetcher = (txHashes: string[]) => Promise<unknown>;

const FETCH_CHUNK = 50;

/**
 * The bytes an output's transaction was hashed from, kept as evidence for the hold path
 * (cip113RelaxedSign.ts). `tx`: a full transaction fetched from chain, kept only under the
 * id its own body hashes to. `body`: a bare body this wallet signed itself
 * (ownSignedOutputs.ts), whose hash is its id. Same shape as cip113NoteOpening's
 * `NoteEvidence`, which reads datums from exactly these bytes.
 */
export interface ProducingTxBytes {
  kind: 'tx' | 'body';
  hex: string;
}

/**
 * What a relaxed approval retains: the request's own CBOR and, per producing
 * transaction id, the hash-checked bytes its spent outputs were resolved from. Background
 * memory only, inside `Cip113SignAuthorizations`.
 */
export interface Cip113SignEvidence {
  requestTxCbor: string;
  producing: ReadonlyMap<string, ProducingTxBytes>;
  /**
   * Producing bytes of the request's REFERENCE inputs, by transaction id, resolved the same way (hash-checked). Only
   * for a shielded-pool Enter on a pool network (`wantsReferenceEvidence`), where the pool label reads them
   * (poolLabel.ts); absent otherwise, or when they could not be resolved: the label then never shows.
   */
  references?: ReadonlyMap<string, ProducingTxBytes>;
}

export interface ResolvedInputs {
  outputs: Map<string, Cardano.TxOut>;
  /** Producing transaction id -> the bytes it was resolved from. */
  producing: Map<string, ProducingTxBytes>;
}

/**
 * Resolve every input to the output it spends, from the producing transactions' CBOR.
 * A row is only used under the id its own body hashes to, so a server that returns the
 * wrong transaction (or edits one) cannot change what an input resolves to. Returns null
 * when any input stays unresolved.
 */
export async function resolveInputsFromChain(
  inputs: readonly Cardano.TxIn[],
  fetchTransactionsCbor: TransactionsCborFetcher,
): Promise<Map<string, Cardano.TxOut> | null> {
  return (await resolveInputsFromChainWithBytes(inputs, fetchTransactionsCbor))?.outputs ?? null;
}

/**
 * `resolveInputsFromChain`, also returning each producing transaction's raw hex. A row's
 * bytes are kept only under the id they decode and hash to (`kind: 'tx'`), and only for a
 * transaction an input spends from.
 */
export async function resolveInputsFromChainWithBytes(
  inputs: readonly Cardano.TxIn[],
  fetchTransactionsCbor: TransactionsCborFetcher,
): Promise<ResolvedInputs | null> {
  const wanted = [...new Set(inputs.map((i) => String(i.txId)))];
  const producing = new Map<string, { tx: Cardano.Tx; hex: string }>();
  for (let i = 0; i < wanted.length; i += FETCH_CHUNK) {
    const rows = await fetchTransactionsCbor(wanted.slice(i, i + FETCH_CHUNK));
    if (!Array.isArray(rows)) return null;
    for (const row of rows) {
      const cbor = (row as { cbor?: unknown } | null)?.cbor;
      if (typeof cbor !== 'string' || cbor === '') continue;
      try {
        const tx = Serialization.Transaction.fromCbor(Serialization.TxCBOR(cbor)).toCore();
        producing.set(String(tx.id), { tx, hex: cbor });
      } catch {
        // An undecodable row resolves nothing; the input it was for stays unresolved.
      }
    }
  }

  const resolved = new Map<string, Cardano.TxOut>();
  const bytes = new Map<string, ProducingTxBytes>();
  for (const input of inputs) {
    const hit = producing.get(String(input.txId));
    if (!hit) return null;
    const { tx } = hit;
    // A phase-2-invalid transaction creates only its collateral return, at index = #outputs.
    const output = tx.isValid === false
      ? (input.index === tx.body.outputs.length ? tx.body.collateralReturn : undefined)
      : tx.body.outputs[input.index];
    if (!output) return null;
    resolved.set(inputRef(input), output);
    bytes.set(String(input.txId), { kind: 'tx', hex: hit.hex });
  }
  return { outputs: resolved, producing: bytes };
}

/**
 * Resolve every input, per input: from `cached` (outputs of transactions this wallet
 * signed itself, ownSignedOutputs.ts) first, then from chain for the rest only. A chain
 * fetch that fails leaves the cache hits resolved; returns null when any input stays
 * unresolved.
 */
export async function resolveInputs(
  inputs: readonly Cardano.TxIn[],
  fetchTransactionsCbor: TransactionsCborFetcher,
  cached: ReadonlyMap<string, Cardano.TxOut> = new Map(),
): Promise<Map<string, Cardano.TxOut> | null> {
  return (await resolveInputsWithEvidence(inputs, fetchTransactionsCbor, cached))?.outputs ?? null;
}

/**
 * `resolveInputs`, also returning the producing bytes: the cached body (`kind: 'body'`)
 * for an input resolved from `cachedBodies`, the chain transaction (`kind: 'tx'`) for one
 * resolved from chain. An input resolved from a cache entry without its body gets no
 * bytes, so nothing can later be read from it (fail closed).
 */
export async function resolveInputsWithEvidence(
  inputs: readonly Cardano.TxIn[],
  fetchTransactionsCbor: TransactionsCborFetcher,
  cached: ReadonlyMap<string, Cardano.TxOut> = new Map(),
  cachedBodies: ReadonlyMap<string, string> = new Map(),
): Promise<ResolvedInputs | null> {
  const resolved = new Map<string, Cardano.TxOut>();
  const producing = new Map<string, ProducingTxBytes>();
  const missing: Cardano.TxIn[] = [];
  for (const input of inputs) {
    const hit = cached.get(inputRef(input));
    if (hit) {
      resolved.set(inputRef(input), hit);
      const body = cachedBodies.get(String(input.txId).toLowerCase());
      if (typeof body === 'string' && body !== '') producing.set(String(input.txId), { kind: 'body', hex: body });
    } else {
      missing.push(input);
    }
  }
  if (missing.length === 0) return { outputs: resolved, producing };

  let fromChain: ResolvedInputs | null;
  try {
    fromChain = await resolveInputsFromChainWithBytes(missing, fetchTransactionsCbor);
  } catch {
    fromChain = null;
  }
  if (!fromChain) return null;
  for (const [ref, output] of fromChain.outputs) resolved.set(ref, output);
  for (const [txId, raw] of fromChain.producing) producing.set(txId, raw);
  return { outputs: resolved, producing };
}

// ── Summary ────────────────────────────────────────────────────────────────

export interface Cip113AssetAmount {
  unit: string;
  /** Decimal string; signed where the field is a net change. */
  quantity: string;
}

export interface Cip113Owner {
  type: 'key' | 'script';
  hash: string;
}

export interface Cip113ProgrammableInput {
  ref: string;
  plbHash: string;
  owner: Cip113Owner | null;
  ownerIsOwn: boolean;
  lovelace: string;
  assets: Cip113AssetAmount[];
}

export interface Cip113OwnerGroup {
  plbHash: string;
  owner: Cip113Owner | null;
  ownerIsOwn: boolean;
  outputCount: number;
  lovelace: string;
  assets: Cip113AssetAmount[];
}

export type Cip113OutgoingDestination = 'foreign-owner' | 'other-plb' | 'non-plb';

export interface Cip113OutgoingNote {
  unit: string;
  quantity: string;
  destination: Cip113OutgoingDestination;
  address: string;
}

/**
 * What the approval screen shows for a relaxed CIP-113 transaction. Computed by the
 * background from the decoded body and the chain-resolved inputs, never from anything the
 * dApp supplies. Strings only, so it crosses the side-panel port unchanged.
 */
export interface Cip113SignSummary {
  txId: string;
  feeLovelace: string;
  /**
   * Net change of everything this wallet owns, outputs minus inputs: its payment-key UTxOs
   * and its own programmable holdings (their ADA and tokens). Fee included.
   */
  wallet: { lovelace: string; assets: Cip113AssetAmount[] };
  programmableInputs: Cip113ProgrammableInput[];
  /** Programmable outputs grouped by PLB hash and owner stake credential. */
  programmableOutputs: Cip113OwnerGroup[];
  /**
   * Tokens of a policy this wallet's programmable inputs held that end anywhere but this
   * wallet's own PLB holdings: moved as is, or burned and re-minted to someone else.
   */
  outgoing: Cip113OutgoingNote[];
  /** Signed mint quantities (negative = burned). */
  mint: Cip113AssetAmount[];
  /** Note amounts are hidden on chain: Gero shows tokens and ADA, never the values inside them. */
  amountsConfidential: true;
}

type AssetTally = Map<string, bigint>;

function addValue(tally: AssetTally, value: Cardano.Value | undefined, sign: 1n | -1n): bigint {
  for (const [unit, quantity] of value?.assets ?? []) {
    tally.set(String(unit), (tally.get(String(unit)) ?? 0n) + sign * quantity);
  }
  return sign * (value?.coins ?? 0n);
}

function tallyToList(tally: AssetTally, dropZero: boolean): Cip113AssetAmount[] {
  return [...tally.entries()]
    .filter(([, q]) => !dropZero || q !== 0n)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([unit, q]) => ({ unit, quantity: q.toString() }));
}

function ownerOf(credentials: AddressCredentials | null): Cip113Owner | null {
  const stake = credentials?.stake;
  if (!stake) return null;
  return { type: stake.type === Cardano.CredentialType.ScriptHash ? 'script' : 'key', hash: stake.hash };
}

/**
 * Whether a PLB owner credential is this wallet: this account's stake key, and only that. One of its payment keys in
 * the stake slot does not make a note own (notes CIP §7.3); the entry refuses such an input (`payment-key-owner`). The
 * display partition (`WalletBg.programmableOwnerCredentials`) stays broad: it shows, it never makes anything own.
 */
function ownerIsOwn(owner: Cip113Owner | null, ctx: Pick<Cip113SignContext, 'ownStakeKeyHash'>): boolean {
  if (!owner || owner.type !== 'key') return false;
  return !!ctx.ownStakeKeyHash && owner.hash === ctx.ownStakeKeyHash;
}

/** Whether an address is a recognised PLB whose stake slot holds one of this wallet's payment keys: never own. */
export function paymentKeyOwnedPlb(address: string, ctx: Pick<Cip113SignContext, 'plbHashes' | 'ownPaymentKeyHashes'>): boolean {
  const creds = addressCredentials(address);
  const owner = plbHashOf(creds, ctx.plbHashes) !== null ? ownerOf(creds) : null;
  return owner?.type === 'key' && ctx.ownPaymentKeyHashes.has(owner.hash);
}

/** The UTxOs that hold this wallet's own notes (`ownerIsOwn`), out of the broad display partition: what Reveal reads. */
export function ownNoteUtxos(utxos: readonly Cardano.Utxo[], ctx: Pick<Cip113SignContext, 'plbHashes' | 'ownStakeKeyHash'>): Cardano.Utxo[] {
  return utxos.filter(([, out]) => {
    const creds = addressCredentials(String(out.address));
    return plbHashOf(creds, ctx.plbHashes) !== null && ownerIsOwn(ownerOf(creds), ctx);
  });
}

function isOwnPaymentAddress(credentials: AddressCredentials | null, ctx: Cip113SignContext): boolean {
  const payment = credentials?.payment;
  return payment?.type === Cardano.CredentialType.KeyHash && ctx.ownPaymentKeyHashes.has(payment.hash);
}

const policyOf = (unit: string): string => Cardano.AssetId.getPolicyId(Cardano.AssetId(unit));

export function buildCip113SignSummary(
  tx: Cardano.Tx,
  resolved: ReadonlyMap<string, Cardano.TxOut>,
  ctx: Cip113SignContext,
): Cip113SignSummary {
  // Everything this wallet owns, ordinary UTxOs and its own programmable holdings alike.
  const walletAssets: AssetTally = new Map();
  let walletLovelace = 0n;

  const programmableInputs: Cip113ProgrammableInput[] = [];
  // Policy of every token held by this wallet's own programmable inputs -> the PLB hashes
  // it was held under. A token of such a policy that ends anywhere but this wallet's own
  // holdings under one of those PLBs is this wallet's value leaving, whether it moves as
  // is or is burned and re-minted (a confidential transfer does the latter).
  const ownNotePolicies = new Map<string, Set<string>>();
  for (const input of tx.body.inputs) {
    const out = resolved.get(inputRef(input));
    if (!out) continue;
    const creds = addressCredentials(String(out.address));
    if (isOwnPaymentAddress(creds, ctx)) {
      walletLovelace += addValue(walletAssets, out.value, -1n);
      continue;
    }
    const plbHash = plbHashOf(creds, ctx.plbHashes);
    if (!plbHash) continue;
    const owner = ownerOf(creds);
    const own = ownerIsOwn(owner, ctx);
    const assets: AssetTally = new Map();
    addValue(assets, out.value, 1n);
    if (own) {
      walletLovelace += addValue(walletAssets, out.value, -1n);
      for (const unit of assets.keys()) {
        const policy = policyOf(unit);
        if (!ownNotePolicies.has(policy)) ownNotePolicies.set(policy, new Set());
        ownNotePolicies.get(policy)!.add(plbHash);
      }
    }
    programmableInputs.push({
      ref: inputRef(input),
      plbHash,
      owner,
      ownerIsOwn: own,
      lovelace: (out.value?.coins ?? 0n).toString(),
      assets: tallyToList(assets, true),
    });
  }

  const groups = new Map<string, { group: Cip113OwnerGroup; lovelace: bigint; assets: AssetTally }>();
  const outgoing: Cip113OutgoingNote[] = [];
  for (const out of tx.body.outputs) {
    const address = String(out.address);
    const creds = addressCredentials(address);
    const plbHash = plbHashOf(creds, ctx.plbHashes);
    const owner = plbHash ? ownerOf(creds) : null;
    const own = ownerIsOwn(owner, ctx);

    if (isOwnPaymentAddress(creds, ctx)) {
      walletLovelace += addValue(walletAssets, out.value, 1n);
    } else if (plbHash) {
      if (own) walletLovelace += addValue(walletAssets, out.value, 1n);
      const key = `${plbHash}|${owner?.type ?? 'none'}|${owner?.hash ?? ''}`;
      if (!groups.has(key)) {
        groups.set(key, {
          group: { plbHash, owner, ownerIsOwn: own, outputCount: 0, lovelace: '0', assets: [] },
          lovelace: 0n,
          assets: new Map(),
        });
      }
      const g = groups.get(key)!;
      g.group.outputCount += 1;
      g.lovelace += addValue(g.assets, out.value, 1n);
    }

    for (const [assetId, quantity] of out.value?.assets ?? []) {
      const unit = String(assetId);
      const heldUnder = ownNotePolicies.get(policyOf(unit));
      if (!heldUnder) continue;
      let destination: Cip113OutgoingDestination | null = null;
      if (!plbHash) destination = 'non-plb';
      else if (!heldUnder.has(plbHash)) destination = 'other-plb';
      else if (!own) destination = 'foreign-owner';
      if (destination) outgoing.push({ unit, quantity: quantity.toString(), destination, address });
    }
  }

  const mint: AssetTally = new Map();
  for (const [unit, quantity] of tx.body.mint ?? []) mint.set(String(unit), quantity);

  return {
    txId: String(tx.id),
    feeLovelace: (tx.body.fee ?? 0n).toString(),
    wallet: { lovelace: walletLovelace.toString(), assets: tallyToList(walletAssets, true) },
    programmableInputs,
    programmableOutputs: [...groups.values()].map(({ group, lovelace, assets }) => ({
      ...group,
      lovelace: lovelace.toString(),
      assets: tallyToList(assets, true),
    })),
    outgoing,
    mint: tallyToList(mint, false),
    amountsConfidential: true,
  };
}

/** The approval screen blocks Sign until the user acknowledges any value leaving. */
export function cip113NeedsAcknowledgement(summary: Pick<Cip113SignSummary, 'outgoing'> | null | undefined): boolean {
  return Array.isArray(summary?.outgoing) && summary!.outgoing.length > 0;
}

// ── Entry decision ─────────────────────────────────────────────────────────

export type Cip113EntryDecision =
  | { kind: 'generic' }
  | { kind: 'refuse'; reason: Cip113RefusalReason | 'programmable-input' }
  | { kind: 'relaxed'; txId: string; summary: Cip113SignSummary; evidence: Cip113SignEvidence };

/**
 * What a CIP-30 sign entry does with the decision. `api.cip9002.signTx` (the notes' extension, example CIP number 9002)
 * may take the relaxed path; the base `api.signTx` never does: a decision the relaxed path would have taken is refused
 * there as a CIP-113 spend. A refusal keeps its reason.
 */
export type Cip113EntryOutcome =
  | { kind: 'generic' }
  | { kind: 'refuse'; reason: Cip113RefusalReason | 'programmable-input' }
  | { kind: 'relaxed' };

export function cip113EntryOutcome(decision: Cip113EntryDecision, allowRelaxed: boolean): Cip113EntryOutcome {
  if (decision.kind === 'relaxed') return allowRelaxed ? { kind: 'relaxed' } : { kind: 'refuse', reason: 'programmable-input' };
  if (decision.kind === 'refuse') return { kind: 'refuse', reason: decision.reason };
  return { kind: 'generic' };
}

/** Own-signed outputs by ref, plus (optionally) the hash-checked bodies they come from, by txId. */
export interface OwnSignedResolution {
  outputs: ReadonlyMap<string, Cardano.TxOut>;
  bodies: ReadonlyMap<string, string>;
}

export interface Cip113EntryDeps {
  /** `WalletBg.findProgrammableInputs`: hits in the snapshot index. */
  indexedHits(tx: Cardano.Tx): string[];
  fetchTransactionsCbor: TransactionsCborFetcher;
  /**
   * `lookupOwnSignedOutputs` for this wallet's scope: outputs of txs it signed itself. The
   * `OwnSignedResolution` form (`lookupOwnSignedEvidence`) also carries their bodies, which
   * become the hold path's evidence for those inputs.
   */
  ownSignedOutputs?(inputs: readonly Cardano.TxIn[]): Promise<ReadonlyMap<string, Cardano.TxOut> | OwnSignedResolution>;
}

/**
 * CIP-30 `signTx` entry, when CIP-113 is on for the signing wallet (`ctx` non-null).
 *  - generic:  no input touches a recognised PLB, so the ordinary approval flow runs;
 *  - refuse:   an input could not be resolved, or a PLB input is spent and the rule fails;
 *  - relaxed:  the rule holds, and `summary` is what the user must approve.
 * A transaction that does not parse goes the generic way, as it always has: the signer
 * fails on it anyway, and refusing here would only change the error.
 */
export async function decideCip113SignEntry(
  txCbor: unknown,
  ctx: Cip113SignContext,
  deps: Cip113EntryDeps,
): Promise<Cip113EntryDecision> {
  if (typeof txCbor !== 'string' || !txCbor) return { kind: 'generic' };
  let tx: Cardano.Tx;
  try {
    tx = Serialization.Transaction.fromCbor(Serialization.TxCBOR(txCbor)).toCore();
  } catch {
    return { kind: 'generic' };
  }

  let cached: ReadonlyMap<string, Cardano.TxOut> = new Map();
  let cachedBodies: ReadonlyMap<string, string> = new Map();
  try {
    const own = await deps.ownSignedOutputs?.(tx.body.inputs);
    if (own instanceof Map) {
      cached = own;
    } else if (own) {
      const resolution = own as OwnSignedResolution;
      if (resolution.outputs instanceof Map) cached = resolution.outputs;
      if (resolution.outputs instanceof Map && resolution.bodies instanceof Map) cachedBodies = resolution.bodies;
    }
  } catch {
    // The cache only adds resolutions; without it every input goes to chain.
  }
  let resolution: ResolvedInputs | null;
  try {
    resolution = await resolveInputsWithEvidence(tx.body.inputs, deps.fetchTransactionsCbor, cached, cachedBodies);
  } catch {
    resolution = null;
  }
  const resolved = resolution?.outputs ?? null;
  if (!resolution || !resolved) {
    // Mainnet never takes the relaxed path, so an unverifiable input there costs only
    // availability. Fall back to the snapshot-index preflight (upstream parity): an indexed
    // programmable input is refused, anything else goes the generic way. Test networks,
    // where the relaxation can apply, keep refusing.
    if (ctx.network === Network.MAINNET) {
      return deps.indexedHits(tx).length > 0 ? { kind: 'refuse', reason: 'programmable-input' } : { kind: 'generic' };
    }
    return { kind: 'refuse', reason: 'unresolved-input' };
  }

  // A PLB input under one of this wallet's payment keys is not the user's note, yet Gero would witness that key if
  // required_signers named it, and the PLB accepts any signatory. Refused on every network and on both entries.
  const paymentKeyOwned = tx.body.inputs.some((input) => paymentKeyOwnedPlb(String(resolved.get(inputRef(input))?.address ?? ''), ctx));
  if (paymentKeyOwned) return { kind: 'refuse', reason: 'payment-key-owner' };

  const spendsPlb = tx.body.inputs.some((input) =>
    plbHashOf(addressCredentials(String(resolved.get(inputRef(input))?.address ?? '')), ctx.plbHashes) !== null);
  if (!spendsPlb && deps.indexedHits(tx).length === 0) return { kind: 'generic' };

  const refusal = cip113RelaxationRefusal(tx, ctx);
  if (refusal) return { kind: 'refuse', reason: refusal };
  // The pool label's evidence (poolLabel.ts): the reference inputs, resolved like the inputs. Optional: a reference
  // input that cannot be resolved costs only the label, never the request.
  let references: ReadonlyMap<string, ProducingTxBytes> | undefined;
  if (wantsReferenceEvidence(tx, ctx)) {
    try {
      references = (await resolveInputsWithEvidence(tx.body.referenceInputs ?? [], deps.fetchTransactionsCbor, cached, cachedBodies))?.producing;
    } catch {
      references = undefined;
    }
  }
  return {
    kind: 'relaxed',
    txId: String(tx.id),
    summary: buildCip113SignSummary(tx, resolved, ctx),
    // The request's own bytes, and the producing bytes every input (and, for a pool Enter, every reference input) was
    // resolved from.
    evidence: { requestTxCbor: txCbor, producing: resolution.producing, ...(references ? { references } : {}) },
  };
}

/**
 * Whether the entry resolves the reference inputs for the pool label: a pool network (never mainnet) with a registry
 * constant, a transaction with reference inputs, and a PLB output owned by a script that withdraws in it (the shape of a
 * pool Enter, poolEnter.ts). Keeps every other request's entry exactly as it was (no extra fetch).
 */
function wantsReferenceEvidence(tx: Cardano.Tx, ctx: Cip113SignContext): boolean {
  if (ctx.network === Network.MAINNET || !isPoolNetwork(ctx.network)) return false;
  if (!Object.prototype.hasOwnProperty.call(CIP113_REGISTRY_NODE_POLICY, ctx.network)) return false;
  if ((tx.body.referenceInputs?.length ?? 0) === 0) return false;
  const withdrawing = new Set<string>();
  for (const w of tx.body.withdrawals ?? []) {
    const cred = rewardAccountCredential(w.stakeAddress);
    if (cred?.type === Cardano.CredentialType.ScriptHash) withdrawing.add(String(cred.hash).toLowerCase());
  }
  return tx.body.outputs.some((out) => {
    const creds = addressCredentials(String(out.address));
    return plbHashOf(creds, ctx.plbHashes) !== null && creds?.stake?.type === Cardano.CredentialType.ScriptHash
      && withdrawing.has(String(creds.stake.hash).toLowerCase());
  });
}

// ── Approval binding ───────────────────────────────────────────────────────

/**
 * CIP-113 held-transaction guard, read by `WalletBg.signTx`. background.ts installs
 * it with `setCip113HeldTxGuard`, backed by `Cip113SignAuthorizations.hasLiveEvidenceApproval`
 * and the relaxed-sign controller's live holds (cip113RelaxedSign.ts). On the generic
 * signing path a transaction it names is refused before the root key is decrypted: its
 * witness may only leave through the hold path's release. Until installed it says "no
 * approval", which is why a tripwire (cip113RelaxedSignTripwire.spec.ts) pins the wiring.
 * It lives here rather than in walletBg.ts so background.ts gains no import edge to it.
 */
let heldTxGuard: (txId: string) => boolean = () => false;

export function setCip113HeldTxGuard(guard: ((txId: string) => boolean) | null): void {
  heldTxGuard = guard
    ? (txId) => {
      try {
        return guard(txId) === true;
      } catch {
        // A guard that cannot answer refuses.
        return true;
      }
    }
    : () => false;
}

/** Whether the generic signer must refuse this transaction (it is on the hold path). */
export function cip113HeldTxGuard(txId: string): boolean {
  return heldTxGuard(txId);
}

/** Long enough to read the summary and type a password; short enough to be useless later. */
export const CIP113_AUTHORIZATION_TTL_MS = 10 * 60 * 1000;

/**
 * Single-use approvals, one per CIP-30 request: keyed by (transaction id, wallet id,
 * origin, approval id), where the approval id is fresh per request so two identical
 * requests never share (or revoke) each other's approval. Created at the CIP-30 entry once
 * the rule holds; offered by the SIGN_TX handler to `WalletBg.signTx`, which consumes it
 * once the password has decrypted the root key. Background memory only: a worker restart
 * drops them, and the request then fails closed.
 *
 * An approval granted with evidence (the hold path, cip113RelaxedSign.ts) is spent only by
 * `consumeForHold`. `cip113ApprovalConsumer` never offers it to the generic SIGN_TX, and
 * `hasLiveEvidenceApproval` lets `WalletBg.signTx` refuse that transaction generically.
 */
interface Cip113ApprovalEntry {
  txId: string;
  expiresAt: number;
  evidence?: Cip113SignEvidence;
}

export class Cip113SignAuthorizations {
  private readonly entries = new Map<string, Cip113ApprovalEntry>();

  constructor(
    private readonly ttlMs: number = CIP113_AUTHORIZATION_TTL_MS,
    private readonly now: () => number = Date.now,
    private readonly newId: () => string = () => crypto.randomUUID(),
  ) {}

  private static key(txId: string, walletId: number, origin: string, approvalId: string): string {
    return `${String(txId).toLowerCase()}|${walletId}|${origin}|${approvalId}`;
  }

  private live(txId: string, walletId: number, origin: string, approvalId: string): Cip113ApprovalEntry | undefined {
    const entry = this.entries.get(Cip113SignAuthorizations.key(txId, walletId, origin, approvalId));
    return entry !== undefined && this.now() <= entry.expiresAt ? entry : undefined;
  }

  /**
   * Returns the approval id the request's panel must hand back. With `evidence`, the
   * approval belongs to the hold path and only `consumeForHold` spends it.
   */
  grant(txId: string, walletId: number, origin: string, evidence?: Cip113SignEvidence): string {
    this.prune();
    const approvalId = this.newId();
    this.entries.set(Cip113SignAuthorizations.key(txId, walletId, origin, approvalId), {
      txId: String(txId).toLowerCase(),
      expiresAt: this.now() + this.ttlMs,
      ...(evidence ? { evidence } : {}),
    });
    return approvalId;
  }

  /** Whether a live approval exists, without spending it. */
  has(txId: string, walletId: number, origin: string, approvalId: string): boolean {
    return this.live(txId, walletId, origin, approvalId) !== undefined;
  }

  /** True once per grant, and only before it expires. */
  consume(txId: string, walletId: number, origin: string, approvalId: string): boolean {
    const key = Cip113SignAuthorizations.key(txId, walletId, origin, approvalId);
    const entry = this.entries.get(key);
    this.entries.delete(key);
    return entry !== undefined && this.now() <= entry.expiresAt;
  }

  /** Whether this approval (live or not) was granted with evidence. */
  carriesEvidence(txId: string, walletId: number, origin: string, approvalId: string): boolean {
    return this.entries.get(Cip113SignAuthorizations.key(txId, walletId, origin, approvalId))?.evidence !== undefined;
  }

  /** The evidence of a live hold-path approval, without spending it; null otherwise. */
  evidenceFor(txId: string, walletId: number, origin: string, approvalId: string): Cip113SignEvidence | null {
    return this.live(txId, walletId, origin, approvalId)?.evidence ?? null;
  }

  /**
   * Spends a live hold-path approval once and returns what it carried. An approval
   * without evidence is not touched (it belongs to the generic SIGN_TX).
   */
  consumeForHold(txId: string, walletId: number, origin: string, approvalId: string): { expiresAt: number; evidence: Cip113SignEvidence } | null {
    const key = Cip113SignAuthorizations.key(txId, walletId, origin, approvalId);
    const entry = this.entries.get(key);
    if (!entry?.evidence) return null;
    this.entries.delete(key);
    if (this.now() > entry.expiresAt) return null;
    return { expiresAt: entry.expiresAt, evidence: entry.evidence };
  }

  /** Whether any live hold-path approval names this transaction, for any wallet or origin. */
  hasLiveEvidenceApproval(txId: string): boolean {
    const id = String(txId).toLowerCase();
    const now = this.now();
    for (const entry of this.entries.values()) {
      if (entry.txId === id && entry.evidence !== undefined && now <= entry.expiresAt) return true;
    }
    return false;
  }

  revoke(txId: string, walletId: number, origin: string, approvalId: string): void {
    this.entries.delete(Cip113SignAuthorizations.key(txId, walletId, origin, approvalId));
  }

  private prune(): void {
    const now = this.now();
    for (const [key, entry] of this.entries) if (entry.expiresAt < now) this.entries.delete(key);
  }
}

/** The SIGN_TX fields an approval is matched against. */
export interface Cip113SignTxRequestFields {
  txCbor?: unknown;
  cip45Authorization?: unknown;
  requestOrigin?: unknown;
  cip113ApprovalId?: unknown;
}

/**
 * What SIGN_TX hands to `WalletBg.signTx`: a callback that spends this request's approval,
 * or undefined when there is none to offer. Only a CIP-30 request (never CIP-45) for a
 * transaction decoded from CBOR (so `txId` is the hash of what gets signed), from the
 * origin and with the approval id the approval was granted to. Never for an approval that
 * carries evidence: that one is spent by the hold path only (cip113RelaxedSign.ts).
 */
export function cip113ApprovalConsumer(
  authorizations: Cip113SignAuthorizations,
  data: Cip113SignTxRequestFields | null | undefined,
  txId: string,
  walletId: number,
): (() => boolean) | undefined {
  if (!data || typeof data.txCbor !== 'string' || data.cip45Authorization) return undefined;
  const origin = data.requestOrigin;
  const approvalId = data.cip113ApprovalId;
  if (typeof origin !== 'string' || typeof approvalId !== 'string') return undefined;
  if (!authorizations.has(txId, walletId, origin, approvalId)) return undefined;
  // A hold-path approval is never the generic SIGN_TX's to spend.
  if (authorizations.carriesEvidence(txId, walletId, origin, approvalId)) return undefined;
  return () => authorizations.consume(txId, walletId, origin, approvalId);
}
