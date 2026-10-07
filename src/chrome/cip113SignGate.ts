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
 * The rule (task-6b rulings R2-R4). All of these must hold:
 *  1. `required_signers` names this account's stake key hash (derived by the wallet).
 *  2. The body does nothing else with a key credential: no certificates, no votes, no
 *     proposals, no treasury donation, and withdrawals only from script credentials (the
 *     CIP-113 global and transfer logic run as zero withdrawals).
 *  3. The wallet is a software wallet with a password-encrypted root key. Hardware wallets
 *     sign outside the background and are never re-checked at signature time.
 *  4. The network allows CIP-113 and is not mainnet. The mainnet check is hard-coded here
 *     on purpose, independent of the deployment lists and the remote flag.
 *  5. The user approves the summary, and that approval is bound to this exact transaction
 *     id, wallet and origin, once (`Cip113SignAuthorizations`).
 *
 * Pure apart from the injected fetcher, so the rule is unit tested without a browser.
 */
import { Cardano, Serialization } from '@cardano-sdk/core';
import { Network } from '@/models/types';
import { CIP113_ALLOWED_NETWORKS } from '@/utils/cip113Deployments';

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
  | 'unresolved-input';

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
 * Resolve every input to the output it spends, from the producing transactions' CBOR.
 * A row is only used under the id its own body hashes to, so a server that returns the
 * wrong transaction (or edits one) cannot change what an input resolves to. Returns null
 * when any input stays unresolved.
 */
export async function resolveInputsFromChain(
  inputs: readonly Cardano.TxIn[],
  fetchTransactionsCbor: TransactionsCborFetcher,
): Promise<Map<string, Cardano.TxOut> | null> {
  const wanted = [...new Set(inputs.map((i) => String(i.txId)))];
  const producing = new Map<string, Cardano.Tx>();
  for (let i = 0; i < wanted.length; i += FETCH_CHUNK) {
    const rows = await fetchTransactionsCbor(wanted.slice(i, i + FETCH_CHUNK));
    if (!Array.isArray(rows)) return null;
    for (const row of rows) {
      const cbor = (row as { cbor?: unknown } | null)?.cbor;
      if (typeof cbor !== 'string' || cbor === '') continue;
      try {
        const tx = Serialization.Transaction.fromCbor(Serialization.TxCBOR(cbor)).toCore();
        producing.set(String(tx.id), tx);
      } catch {
        // An undecodable row resolves nothing; the input it was for stays unresolved.
      }
    }
  }

  const resolved = new Map<string, Cardano.TxOut>();
  for (const input of inputs) {
    const tx = producing.get(String(input.txId));
    if (!tx) return null;
    // A phase-2-invalid transaction creates only its collateral return, at index = #outputs.
    const output = tx.isValid === false
      ? (input.index === tx.body.outputs.length ? tx.body.collateralReturn : undefined)
      : tx.body.outputs[input.index];
    if (!output) return null;
    resolved.set(inputRef(input), output);
  }
  return resolved;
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
  const resolved = new Map<string, Cardano.TxOut>();
  const missing: Cardano.TxIn[] = [];
  for (const input of inputs) {
    const hit = cached.get(inputRef(input));
    if (hit) resolved.set(inputRef(input), hit);
    else missing.push(input);
  }
  if (missing.length === 0) return resolved;

  let fromChain: Map<string, Cardano.TxOut> | null;
  try {
    fromChain = await resolveInputsFromChain(missing, fetchTransactionsCbor);
  } catch {
    fromChain = null;
  }
  if (!fromChain) return null;
  for (const [ref, output] of fromChain) resolved.set(ref, output);
  return resolved;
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
 * Whether a PLB owner credential is this wallet. Same rule as the partition
 * (`WalletBg.programmableOwnerCredentials`): the stake key for ordinary wallets, or one of
 * the payment keys for deployments that put the payment key in the stake slot.
 */
function ownerIsOwn(owner: Cip113Owner | null, ctx: Cip113SignContext): boolean {
  if (!owner || owner.type !== 'key') return false;
  return (!!ctx.ownStakeKeyHash && owner.hash === ctx.ownStakeKeyHash) || ctx.ownPaymentKeyHashes.has(owner.hash);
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
  | { kind: 'relaxed'; txId: string; summary: Cip113SignSummary };

export interface Cip113EntryDeps {
  /** `WalletBg.findProgrammableInputs`: hits in the snapshot index. */
  indexedHits(tx: Cardano.Tx): string[];
  fetchTransactionsCbor: TransactionsCborFetcher;
  /** `lookupOwnSignedOutputs` for this wallet's scope: outputs of txs it signed itself. */
  ownSignedOutputs?(inputs: readonly Cardano.TxIn[]): Promise<ReadonlyMap<string, Cardano.TxOut>>;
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
  try {
    cached = (await deps.ownSignedOutputs?.(tx.body.inputs)) ?? cached;
  } catch {
    // The cache only adds resolutions; without it every input goes to chain.
  }
  let resolved: Map<string, Cardano.TxOut> | null;
  try {
    resolved = await resolveInputs(tx.body.inputs, deps.fetchTransactionsCbor, cached);
  } catch {
    resolved = null;
  }
  if (!resolved) return { kind: 'refuse', reason: 'unresolved-input' };

  const spendsPlb = tx.body.inputs.some((input) =>
    plbHashOf(addressCredentials(String(resolved!.get(inputRef(input))?.address ?? '')), ctx.plbHashes) !== null);
  if (!spendsPlb && deps.indexedHits(tx).length === 0) return { kind: 'generic' };

  const refusal = cip113RelaxationRefusal(tx, ctx);
  if (refusal) return { kind: 'refuse', reason: refusal };
  return { kind: 'relaxed', txId: String(tx.id), summary: buildCip113SignSummary(tx, resolved, ctx) };
}

// ── Approval binding ───────────────────────────────────────────────────────

/** Long enough to read the summary and type a password; short enough to be useless later. */
export const CIP113_AUTHORIZATION_TTL_MS = 10 * 60 * 1000;

/**
 * Single-use approvals, one per CIP-30 request: keyed by (transaction id, wallet id,
 * origin, approval id), where the approval id is fresh per request so two identical
 * requests never share (or revoke) each other's approval. Created at the CIP-30 entry once
 * the rule holds; offered by the SIGN_TX handler to `WalletBg.signTx`, which consumes it
 * once the password has decrypted the root key. Background memory only: a worker restart
 * drops them, and the request then fails closed.
 */
export class Cip113SignAuthorizations {
  private readonly entries = new Map<string, number>();

  constructor(
    private readonly ttlMs: number = CIP113_AUTHORIZATION_TTL_MS,
    private readonly now: () => number = Date.now,
    private readonly newId: () => string = () => crypto.randomUUID(),
  ) {}

  private static key(txId: string, walletId: number, origin: string, approvalId: string): string {
    return `${String(txId).toLowerCase()}|${walletId}|${origin}|${approvalId}`;
  }

  /** Returns the approval id the request's panel must hand back to SIGN_TX. */
  grant(txId: string, walletId: number, origin: string): string {
    this.prune();
    const approvalId = this.newId();
    this.entries.set(Cip113SignAuthorizations.key(txId, walletId, origin, approvalId), this.now() + this.ttlMs);
    return approvalId;
  }

  /** Whether a live approval exists, without spending it. */
  has(txId: string, walletId: number, origin: string, approvalId: string): boolean {
    const expiresAt = this.entries.get(Cip113SignAuthorizations.key(txId, walletId, origin, approvalId));
    return expiresAt !== undefined && this.now() <= expiresAt;
  }

  /** True once per grant, and only before it expires. */
  consume(txId: string, walletId: number, origin: string, approvalId: string): boolean {
    const key = Cip113SignAuthorizations.key(txId, walletId, origin, approvalId);
    const expiresAt = this.entries.get(key);
    this.entries.delete(key);
    return expiresAt !== undefined && this.now() <= expiresAt;
  }

  revoke(txId: string, walletId: number, origin: string, approvalId: string): void {
    this.entries.delete(Cip113SignAuthorizations.key(txId, walletId, origin, approvalId));
  }

  private prune(): void {
    const now = this.now();
    for (const [key, expiresAt] of this.entries) if (expiresAt < now) this.entries.delete(key);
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
 * origin and with the approval id the approval was granted to.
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
  return () => authorizations.consume(txId, walletId, origin, approvalId);
}
