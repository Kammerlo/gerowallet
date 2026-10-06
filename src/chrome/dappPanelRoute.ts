/**
 * Where a dApp prompt goes when it is ready to be shown.
 *
 *  - deliver: a side panel is connected. This tab's panel if it has one, otherwise any
 *    open panel (`tabId` undefined): a panel registers under whatever tab was active when
 *    it connected, so with one panel open, routing to it beats hanging.
 *  - park:    no panel is connected, and the caller may wait for the user. The request is
 *    queued under its tab, the toolbar badge counts it, and it is delivered when the user
 *    opens the panel (background.ts `redeliverParkedRequests`). Used by prompts whose
 *    request arrives without a live user gesture: the confidential-viewing calls, and a
 *    CIP-113 signTx that only the side panel can approve.
 *  - open:    no panel is connected and the caller has its own open-or-popup flow.
 *  - none:    nowhere to show it (no panel and no tab to park under).
 */
export type DappPanelRoute =
  | { kind: 'deliver'; tabId: number | undefined }
  | { kind: 'park'; tabId: number }
  | { kind: 'open' }
  | { kind: 'none' };

export function chooseDappPanelRoute(opts: {
  tabId: number | undefined;
  hasTabPort: boolean;
  anyPort: boolean;
  /** Park instead of the caller's own open-or-popup flow when no panel is connected. */
  parkWhenClosed: boolean;
}): DappPanelRoute {
  const { tabId, hasTabPort, anyPort, parkWhenClosed } = opts;
  if (typeof tabId === 'number' && hasTabPort) return { kind: 'deliver', tabId };
  if (anyPort) return { kind: 'deliver', tabId: undefined };
  if (!parkWhenClosed) return { kind: 'open' };
  return typeof tabId === 'number' ? { kind: 'park', tabId } : { kind: 'none' };
}
