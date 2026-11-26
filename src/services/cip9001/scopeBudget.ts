/**
 * A per-origin budget for scoped key agreement (`api.cip9001.ecdh` / `ecdhBatch` under a purpose with a scope, the
 * notes' `viewing`): each ref costs one, a batch of n costs n, and an origin may spend at most
 * {@link SCOPE_BUDGET_REFS} refs per fixed {@link SCOPE_BUDGET_WINDOW_MS} window. The scope resolves every ref from
 * the chain, so the budget is taken before the scope runs, before any prompt or password
 * (`encryptionKeysRequest.ts`); over budget the request is `Refused` with {@link SCOPE_BUDGET_EXCEEDED}.
 *
 * A pure counter with an injectable clock. The state lives in the worker only and is lost when it restarts (a fresh
 * budget, never a larger one within a window the worker keeps).
 */

export const SCOPE_BUDGET_REFS = 1024;
export const SCOPE_BUDGET_WINDOW_MS = 60_000;
/** The `info` of the refusal over budget. Fixed: it names no count and no origin. */
export const SCOPE_BUDGET_EXCEEDED = 'Too many key agreement requests from this site; try again in a minute.';

export interface ScopeBudget {
  /** Spends `n` refs of `origin`'s budget and returns true, or spends nothing and returns false when over budget. */
  take(origin: string, n: number): boolean;
}

export interface ScopeBudgetOptions {
  limit?: number;
  windowMs?: number;
  now?: () => number;
}

export function createScopeBudget(options: ScopeBudgetOptions = {}): ScopeBudget {
  const limit = options.limit ?? SCOPE_BUDGET_REFS;
  const windowMs = options.windowMs ?? SCOPE_BUDGET_WINDOW_MS;
  const now = options.now ?? Date.now;
  const spent = new Map<string, { window: number; refs: number }>();

  return {
    take(origin: string, n: number): boolean {
      if (typeof origin !== 'string' || !Number.isSafeInteger(n) || n < 0) return false;
      const window = Math.floor(now() / windowMs);
      if (!Number.isFinite(window)) return false;
      // Drop the origins whose window has passed, so the map holds the current window only.
      for (const [key, entry] of spent) {
        if (entry.window !== window) spent.delete(key);
      }
      const used = spent.get(origin)?.refs ?? 0;
      if (used + n > limit) return false;
      spent.set(origin, { window, refs: used + n });
      return true;
    },
  };
}

/** The worker's one budget, shared by every request (background.ts, `confidentialViewingDeps`). */
export const workerScopeBudget: ScopeBudget = createScopeBudget();
