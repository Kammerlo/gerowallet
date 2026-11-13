// src/chrome/dappPanelRoute.spec.ts
//
// Prompts that usually arrive without a live user gesture must still reach the user:
//  - a relaxed CIP-113 signTx (the dApp proves for seconds before calling it) is parked
//    behind the toolbar badge when no panel is open, instead of the popup that refuses it;
//  - a viewing prompt tries to open the panel before its first await, falls
//    back to any open panel, and otherwise parks.
// The routing rule is pure (dappPanelRoute.ts); its wiring in background.ts is pinned by
// source tripwires, the same way dappHandlerWhitelist.spec.ts pins the whitelist gates.
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { chooseDappPanelRoute } from './dappPanelRoute';

describe('chooseDappPanelRoute', () => {
  it("delivers to this tab's panel, else to any open panel", () => {
    expect(chooseDappPanelRoute({ tabId: 4, hasTabPort: true, anyPort: true, parkWhenClosed: false })).toEqual({ kind: 'deliver', tabId: 4 });
    expect(chooseDappPanelRoute({ tabId: 4, hasTabPort: false, anyPort: true, parkWhenClosed: true })).toEqual({ kind: 'deliver', tabId: undefined });
    expect(chooseDappPanelRoute({ tabId: undefined, hasTabPort: false, anyPort: true, parkWhenClosed: true })).toEqual({ kind: 'deliver', tabId: undefined });
  });

  it('parks under the tab when no panel is open and the caller may wait', () => {
    expect(chooseDappPanelRoute({ tabId: 4, hasTabPort: false, anyPort: false, parkWhenClosed: true })).toEqual({ kind: 'park', tabId: 4 });
  });

  it("leaves an ordinary request to the caller's own open-or-popup flow", () => {
    expect(chooseDappPanelRoute({ tabId: 4, hasTabPort: false, anyPort: false, parkWhenClosed: false })).toEqual({ kind: 'open' });
  });

  it('has nowhere to park without a tab', () => {
    expect(chooseDappPanelRoute({ tabId: undefined, hasTabPort: false, anyPort: false, parkWhenClosed: true })).toEqual({ kind: 'none' });
  });
});

describe('background.ts wiring', () => {
  const source = readFileSync(join(__dirname, 'background.ts'), 'utf8');
  const between = (start: string, end: string) => {
    const i = source.indexOf(start);
    expect(i, start).toBeGreaterThan(-1);
    const j = source.indexOf(end, i + start.length);
    return source.slice(i, j < 0 ? undefined : j);
  };

  it('signTx parks a relaxed CIP-113 request when no panel is open, instead of the refusing popup', () => {
    const entry = between('async function handleCip30SignTx(', '\napp.add(');
    expect(entry).toMatch(/parkWhenClosed: cip113Relaxed !== null/);
    expect(entry).toMatch(/route\.kind === 'park'\) \{\s*parkRelaxedSignTx\(route\.tabId\);/);
    const park = between('const parkRelaxedSignTx = (parkTabId: number) => {', '};');
    expect(park).toContain("sendToMiniGero('signTx', signTxPayload, parkTabId)");
    expect(park).not.toContain('openPopupForSignTx');
    expect(entry).toMatch(/\.finally\(revokeCip113Authorization\);\s*\};/);
  });

  it('signTx on a worker still booting waits for the wallet, after the whitelist and with the panel opened first', () => {
    const entry = between('async function handleCip30SignTx(', '\napp.add(');
    const whitelist = entry.indexOf('WalletStore.isWhitelisted(request.origin)');
    const boot = entry.indexOf('if (!workerHasBooted) {');
    const context = entry.indexOf('cip113SignContext');
    expect(whitelist).toBeGreaterThan(-1);
    expect(boot).toBeGreaterThan(whitelist);
    expect(context).toBeGreaterThan(boot);
    expect(between('if (!workerHasBooted) {', 'await booted();')).toContain("earlyPanelOpen = openSidebar(gestureTabId, 'sidepanel/index.html');");
    expect(source).toMatch(/\.finally\(\(\) => \{ workerHasBooted = true; resolveBooted\(\); \}\)/);
  });

  it('viewing handlers open the panel before their first await', () => {
    // One registration function serves every encryption-keys method; all three can prompt and are registered through it.
    for (const method of ['METHOD.encryptionKeysGetPublicKey', 'METHOD.encryptionKeysEcdh', 'METHOD.encryptionKeysEcdhBatch']) {
      expect(source, method).toContain(`addEncryptionKeysMethod(${method},`);
      const handler = between('function addEncryptionKeysMethod(', '\n}');
      const open = handler.indexOf('openPanelWhileGestureLive(request)');
      const firstAwait = handler.indexOf('await ');
      expect(open, method).toBeGreaterThan(-1);
      expect(open, method).toBeLessThan(firstAwait);
    }
    // ...and only for a connected site, synchronously.
    const opener = between('function openPanelWhileGestureLive(', '\n}');
    expect(opener).toContain('WalletStore.isWhitelisted(request.origin)');
    expect(opener).not.toContain('await');
  });

  it('the viewing prompt falls back to any open panel, then parks', () => {
    const prompt = between('    prompt: (payload) => {', '    withRootKey:');
    expect(prompt).toContain('parkWhenClosed: true');
    expect(prompt).toContain("sendToMiniGero('confidentialViewing', payload, route.tabId)");
    expect(prompt).not.toMatch(/if \(typeof tabId !== 'number'\) return Promise\.reject/);
  });
});
