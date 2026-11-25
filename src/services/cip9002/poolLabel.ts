/**
 * The pool label (production path, dApp plan cip-113-private-rwa-tokens docs/plans/2026-11-23-production-path.md,
 * WP-119): when Gero may say that an Enter puts the user's note into "the pool of token X". Before this, Gero named no
 * pool at all (poolEnter.ts): a withdrawing script that owns a PLB output could be any always-succeeds script. The chain
 * now names the pool a token trusts: GlobalState field 17, `pool_core_hash`, which the token's transfer logic requires to
 * be empty or its own pool. So the label holds exactly when the chain itself would tie the core to token X:
 *
 *  a. a REFERENCE input carries this network's registry-node NFT (CIP113_REGISTRY_NODE_POLICY) named X, the entry
 *     note's policy, sits at the registry script, and its inline datum is the node for X (field 0 = X); field 6 names the
 *     token's GlobalState currency symbol G (28 bytes);
 *  b. exactly one input or reference input carries G's GlobalState NFT (asset name "GlobalState"), and its inline datum's
 *     field 17 is 28 bytes equal to the core (empty names no pool);
 *  c. the core is the one withdrawing script that owns a PLB output, its own redeemer is Enter, the vault output sits at
 *     this network's PLB ‖ Script(core), and poolEnter.ts's rules accept the Enter with the wallet's keys.
 *
 * Every output read here was resolved from bytes that hash to its transaction id (cip113VerifiedSummary.ts
 * `fromProducing`), and every datum is read from those original bytes. An output from a transaction that never reached
 * the chain cannot fool it into a valid transaction: the Enter would spend or reference an output that does not exist
 * and fail. Anything missing, duplicated, malformed or unexpected gives null: the neutral wording, never a refusal.
 * Mainnet never gets a label (it is refused for signing anyway; it is not a pool network and has no registry constant).
 *
 * Pure: no chrome APIs.
 */
import { Cardano, Serialization } from '@cardano-sdk/core';
import { HexBlob } from '@cardano-sdk/util';
import { Network } from '@/models/types';
import { CIP113_REGISTRY_NODE_POLICY } from '@/utils/cip113Deployments';
import { addressCredentials, type Cip113SignContext } from '@/services/cip9002/cip113SignGate';
import { isPoolNetwork } from '@/services/cip9002/poolKeys';
import { poolEnterParts, poolEntryRefusal, type PoolEntryKey, type ResolvedHolding } from '@/services/cip9002/poolEnter';
import { bytesHex, constrOf } from '@/services/cip9002/poolTx';

/** What the panel may show: the token (its full policy id) and the core its GlobalState names. */
export interface PoolLabel {
  policyId: string;
  core: string;
}

const HEX56 = /^[0-9a-f]{56}$/;
/** "GlobalState" (the dApp's `constants.global_state_asset_name`). */
export const GLOBAL_STATE_ASSET_NAME_HEX = '476c6f62616c5374617465';
/** Registry node: Constr 0 [key, next, minting, transfer, third_party, unfracking, global_state_cs]. */
const NODE_KEY = 0;
const NODE_GLOBAL_STATE_CS = 6;
/** GlobalState datum field 17, `pool_core_hash`; the v1 layout has 18 fields. */
const GS_POOL_CORE_HASH = 17;
const GS_FIELD_COUNT = 18;

/** Quantity of `policy`‖`name` in an output's value. */
function quantityOf(output: Cardano.TxOut, policy: string, nameHex: string): bigint {
  const unit = `${policy}${nameHex}`;
  let q = 0n;
  for (const [assetId, quantity] of output.value?.assets ?? []) if (String(assetId).toLowerCase() === unit) q += quantity;
  return q;
}

/** Policies of an output's tokens with a non-zero quantity. */
function policiesOf(output: Cardano.TxOut): string[] {
  const out = new Set<string>();
  for (const [assetId, quantity] of output.value?.assets ?? []) {
    if (quantity !== 0n) out.add(Cardano.AssetId.getPolicyId(assetId).toLowerCase());
  }
  return [...out];
}

/** The fields of an inline datum read from original bytes, when it is `Constr 0` of at least `min` fields. */
function constr0Fields(datum: Uint8Array | null, min: number): Cardano.PlutusData[] | null {
  if (!(datum instanceof Uint8Array) || datum.length === 0) return null;
  const c = constrOf(Serialization.PlutusData.fromCbor(HexBlob(bytesHex(datum))).toCore());
  if (!c || c.constructor !== 0n || c.fields.items.length < min) return null;
  return c.fields.items;
}

const bytesField = (d: Cardano.PlutusData | undefined): Uint8Array | null => (d instanceof Uint8Array ? d : null);

/** The single holding among `holdings` that carries `policy`‖`name`, with exactly one unit; null when none or several. */
function soleCarrier(holdings: readonly ResolvedHolding[], policy: string, nameHex: string): ResolvedHolding | null {
  const carriers = holdings.filter((h) => quantityOf(h.output, policy, nameHex) !== 0n);
  if (carriers.length !== 1 || quantityOf(carriers[0].output, policy, nameHex) !== 1n) return null;
  return carriers[0];
}

function paymentScript(address: string): string | null {
  const payment = addressCredentials(address)?.payment;
  return payment?.type === Cardano.CredentialType.ScriptHash ? String(payment.hash).toLowerCase() : null;
}

/**
 * The label for an Enter, or null (neutral wording). `inputs` are the request's inputs in body order and `references`
 * its reference inputs, each resolved from hash-checked bytes (null where one could not be resolved).
 */
export function poolEnterLabel(
  request: Cardano.Tx,
  inputs: readonly ResolvedHolding[],
  references: readonly (ResolvedHolding | null)[],
  ctx: Cip113SignContext,
  keys: readonly PoolEntryKey[],
): PoolLabel | null {
  try {
    if (!ctx || ctx.network === Network.MAINNET || !isPoolNetwork(ctx.network)) return null;
    const registry = Object.prototype.hasOwnProperty.call(CIP113_REGISTRY_NODE_POLICY, ctx.network)
      ? CIP113_REGISTRY_NODE_POLICY[ctx.network]
      : undefined;
    if (typeof registry !== 'string' || !HEX56.test(registry)) return null;

    // c. An Enter into the core, accepted by poolEnter.ts with the wallet's keys.
    const parts = poolEnterParts(request, inputs, ctx);
    if (!parts || !HEX56.test(parts.core)) return null;
    if (poolEntryRefusal(request, inputs, ctx, keys) !== null) return null;
    const { core, entry } = parts;
    const vaultOut = request.body.outputs.some((o) => {
      const creds = addressCredentials(String(o.address));
      return creds?.payment?.type === Cardano.CredentialType.ScriptHash && ctx.plbHashes.has(creds.payment.hash)
        && creds.stake?.type === Cardano.CredentialType.ScriptHash && String(creds.stake.hash).toLowerCase() === core;
    });
    if (!vaultOut) return null;

    // The token: the entry note's one policy.
    const policies = policiesOf(entry.output);
    if (policies.length !== 1 || !HEX56.test(policies[0])) return null;
    const token = policies[0];

    // a. The token's own registry node, from a reference input only. Every reference input must have resolved: "the
    // only carrier" holds only over all of them, so one Gero could not see gives no label (review of WP-119).
    if (references.some((r) => !r || !r.output)) return null;
    const refs = references as readonly ResolvedHolding[];
    const node = soleCarrier(refs, registry, token);
    if (!node || paymentScript(String(node.output.address)) !== registry) return null;
    const nodeFields = constr0Fields(node.datum, NODE_GLOBAL_STATE_CS + 1);
    const key = bytesField(nodeFields?.[NODE_KEY]);
    const gsCs = bytesField(nodeFields?.[NODE_GLOBAL_STATE_CS]);
    if (!key || bytesHex(key) !== token || !gsCs || gsCs.length !== 28) return null;
    const g = bytesHex(gsCs);

    // b. G's GlobalState, from an input or a reference input, naming the core.
    const gs = soleCarrier([...inputs, ...refs], g, GLOBAL_STATE_ASSET_NAME_HEX);
    if (!gs) return null;
    const poolCoreHash = bytesField(constr0Fields(gs.datum, GS_FIELD_COUNT)?.[GS_POOL_CORE_HASH]);
    if (!poolCoreHash || poolCoreHash.length !== 28 || bytesHex(poolCoreHash) !== core) return null;

    return { policyId: token, core };
  } catch {
    return null;
  }
}
