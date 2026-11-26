/**
 * CIP113_REVEAL_AMOUNTS — the dashboard's Reveal (cip113RevealAmounts.ts): the spending password in, per-unit note
 * aggregates out. Extension pages only (senderTrust.ts); never a dApp method.
 *
 * The wallet is captured once at entry and everything runs on that instance: a reply never carries one wallet's
 * amounts under another's id, and a wallet switch or a lock during the decrypt refuses instead of answering. Every gate
 * runs before the decrypt. The request carries the password: never log it.
 */
import { canDeriveConfidentialViewingKey } from '@/services/cip9001/encryptionKeysRequest';
import type { NoteUnitTally } from '@/services/cip9002/cip113RevealAmounts';
import { ERROR, Network } from '@/models/types';

export interface RevealWallet {
  id: number | string;
  chain?: string;
  type?: string;
  encryptionMethod?: string;
  network?: string;
  /** The record's CIP-1852 account (absent = 0); Reveal runs on account 0 only. */
  accountIndex?: number;
  revealConfidentialAmounts(password: string): Promise<Record<string, NoteUnitTally>>;
}

export interface RevealDeps {
  /** The active wallet instance (`walletManager.getWallet()`). */
  currentWallet(): RevealWallet | null;
  isLocked(): boolean;
  /** `networks.resolveProgrammableTokenSupport`. */
  programmableSupported(chain: string, network: string): boolean;
}

export type RevealRefusal = 'unsupported-network' | 'wallet-type' | 'locked' | 'wallet-changed' | 'internal';

export type RevealReply =
  | { kind: 'ok'; walletId: number; amounts: Record<string, NoteUnitTally> }
  | { kind: 'wrong-password' }
  | { kind: 'refused'; reason: RevealRefusal };

const refused = (reason: RevealRefusal): RevealReply => ({ kind: 'refused', reason });

/** Only the aggregate fields, whatever the wallet returned. */
function aggregatesOnly(amounts: Record<string, NoteUnitTally>): Record<string, NoteUnitTally> {
  return Object.fromEntries(Object.entries(amounts ?? {}).map(([unit, t]) => [unit, {
    total: String(t.total),
    opened: Number(t.opened),
    unreadable: Number(t.unreadable),
    refsDigest: String(t.refsDigest),
  }]));
}

export async function runRevealRequest(data: unknown, deps: RevealDeps): Promise<RevealReply> {
  const wallet = deps.currentWallet();
  if (!wallet) return refused('wallet-type');
  const walletId = Number(wallet.id);

  const network = wallet.network;
  if (typeof network !== 'string' || network === Network.MAINNET || !deps.programmableSupported(wallet.chain ?? '', network)) {
    return refused('unsupported-network');
  }
  const active = { id: String(wallet.id), chain: wallet.chain, type: wallet.type, encryptionMethod: wallet.encryptionMethod, network, accountIndex: wallet.accountIndex };
  if (!canDeriveConfidentialViewingKey(active)) return refused('wallet-type');
  if (deps.isLocked()) return refused('locked');

  const password = (data as { password?: unknown } | null)?.password;
  if (typeof password !== 'string' || password.length === 0) return { kind: 'wrong-password' };

  let amounts: Record<string, NoteUnitTally>;
  try {
    amounts = await wallet.revealConfidentialAmounts(password);
  } catch (e) {
    return e === ERROR.wrongPassword ? { kind: 'wrong-password' } : refused('internal');
  }

  if (deps.currentWallet() !== wallet) return refused('wallet-changed');
  if (deps.isLocked()) return refused('locked');
  return { kind: 'ok', walletId, amounts: aggregatesOnly(amounts) };
}
