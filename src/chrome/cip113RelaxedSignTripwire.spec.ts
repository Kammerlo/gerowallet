// src/chrome/cip113RelaxedSignTripwire.spec.ts
//
// Source tripwires for the relaxed CIP-113 hold/release wiring in background.ts.
// background.ts cannot be imported in a unit test (it registers chrome listeners at module
// load), so these pin the wiring in its text, like cip113SignRelaxation.spec.ts does:
//  - CIP113_SIGN_HOLD is an extension-page-only options message;
//  - every exit listener (port disconnect, tabs.onRemoved, lock, wallet switch, origin
//    disconnect) wipes through the controller;
//  - both reply sites of the relaxed signTx closure answer only through release();
//  - the generic SIGN_TX handler is byte-identical to base, and WalletBg gets the
//    held-tx guard (otherwise it silently defaults to "no approval").
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { EXTENSION_PAGE_ONLY_METHODS, isOptionsSenderAllowed, type OwnExtension } from './senderTrust';
import { MessageTypes } from '@/models/MessageTypes';

const source = readFileSync(join(__dirname, 'background.ts'), 'utf8');
const between = (start: string, end: string, from = 0) => {
  const i = source.indexOf(start, from);
  expect(i, start).toBeGreaterThan(-1);
  const j = source.indexOf(end, i + start.length);
  return source.slice(i, j < 0 ? undefined : j);
};

describe('CIP113_SIGN_HOLD message', () => {
  it('signHoldExtensionPageOnly: only the wallet\'s own pages may ask for a hold', () => {
    expect(MessageTypes.CIP113_SIGN_HOLD).toBe('CIP113_SIGN_HOLD');
    expect(EXTENSION_PAGE_ONLY_METHODS.has('CIP113_SIGN_HOLD')).toBe(true);
    const own = 'abcdefghijklmnopabcdefghijklmnop';
    const ext: OwnExtension = { id: own, root: `chrome-extension://${own}/` };
    const contentScript = { id: own, url: 'https://evil.example/', tab: { id: 3 } } as unknown as chrome.runtime.MessageSender;
    const panel = { id: own, url: `chrome-extension://${own}/sidepanel/index.html` } as unknown as chrome.runtime.MessageSender;
    expect(isOptionsSenderAllowed('CIP113_SIGN_HOLD', contentScript, ext)).toBe(false);
    expect(isOptionsSenderAllowed('CIP113_SIGN_HOLD', panel, ext)).toBe(true);
    // Registered on the options channel (default-deny), never on the dApp channel.
    expect(source).toContain('app.addToOptions(MessageTypes.CIP113_SIGN_HOLD,');
    expect(source).not.toMatch(/app\.add\(\s*MessageTypes\.CIP113_SIGN_HOLD/);
  });

  it('the handler answers with the controller\'s hold reply only (no witnesses, no request logging)', () => {
    const handler = between('app.addToOptions(MessageTypes.CIP113_SIGN_HOLD,', '\n});');
    expect(handler).toContain('await booted();');
    expect(handler).toContain('await cip113RelaxedSign.holdFor(request.data)');
    expect(handler).toMatch(/data: reply,/);
    expect(handler).not.toMatch(/console\.|debugLog\(/);
    expect(handler).not.toContain('signTx(');
  });
});

describe('the relaxed signTx closure', () => {
  const entry = between('async function handleCip30SignTx(', '\napp.add(');

  it('grants the approval with the evidence the entry decision retained', () => {
    expect(entry).toContain('cip113SignAuthorizations.grant(decision.txId, cip113Context.walletId, request.origin, decision.evidence)');
  });

  it('both reply sites route a relaxed response through release(), and capture the pending id', () => {
    const deliver = between('const handleMiniGeroSignTx = () => {', '\n  };', source.indexOf('async function handleCip30SignTx('));
    const park = between('const parkRelaxedSignTx = (parkTabId: number) => {', '\n  };', source.indexOf('async function handleCip30SignTx('));
    for (const site of [deliver, park]) {
      expect(site).toMatch(/const pending = sendToMiniGero\('signTx', signTxPayload, \w+\);\s*cip113PendingId = miniGeroRequestId\(pending\);/);
      expect(site).toMatch(/cip113Relaxed\s*\?\s*cip113RelaxedSign\.release\(cip113HoldIdOf\(response\), cip113ReleaseBinding\(\)\)/);
      expect(site).toContain('.finally(revokeCip113Authorization)');
    }
    expect(entry).toMatch(/const revokeCip113Authorization = \(\) => \{[\s\S]*?cip113RelaxedSign\.wipeOnDecline\(cip113PendingId\)/);
    // A relaxed request is answered only with what release() decided (witnesses, a
    // decline-equal answer for an expired hold, or Refused), never with panel data.
    expect(entry).toMatch(/const answerCip113Release = \(released: Cip113ReleaseResult\) => signTxReply\(cip113ReleaseAnswer\(released\)\);/);
  });

  it('panel data (response.data) is used only in the non-relaxed arm of each reply site', () => {
    const deliver = between('const handleMiniGeroSignTx = () => {', '\n  };', source.indexOf('async function handleCip30SignTx('));
    const park = between('const parkRelaxedSignTx = (parkTabId: number) => {', '\n  };', source.indexOf('async function handleCip30SignTx('));
    for (const site of [deliver, park]) {
      // Exactly one use, and it sits after the relaxed arm, in the `:` branch.
      expect(site.split('response.data').length - 1).toBe(1);
      expect(site).toMatch(/\.then\(\(response\) => \(cip113Relaxed\s*\?\s*cip113RelaxedSign\.release\(cip113HoldIdOf\(response\), cip113ReleaseBinding\(\)\)\.then\(answerCip113Release\)\s*:\s*signTxReply\(\{ data: response\.data \}\)\)\)/);
      // No other reply with panel-supplied data anywhere at the site.
      expect(site.match(/signTxReply\(\{\s*data:/g)?.length ?? 0).toBe(1);
    }
  });

  it('sendToMiniGero exposes the request id it creates, keyed on the promise it returns', () => {
    const fn = between('function sendToMiniGero(', '\n}\n');
    const created = fn.indexOf('const requestId = crypto.randomUUID();');
    const kept = fn.indexOf('createdRequestId = requestId;');
    const exposed = fn.indexOf('miniGeroRequestIds.set(pending, createdRequestId);');
    expect(created).toBeGreaterThan(-1);
    expect(kept).toBeGreaterThan(created);
    expect(exposed).toBeGreaterThan(kept);
    expect(fn.slice(exposed)).toContain('return pending;');
    expect(source).toMatch(/function miniGeroRequestId\(pending: Promise<BackgroundResponse>\): string \| null \{\s*return miniGeroRequestIds\.get\(pending\) \?\? null;/);
  });
});

describe('every exit wipes through the controller', () => {
  it('port disconnect wipes an engaged request (hold or block) and otherwise parks', () => {
    const onDisconnect = between('port.onDisconnect.addListener(() => {', '\n  });');
    expect(onDisconnect).toContain('cip113RelaxedSign.wipeOnPortDisconnect(tabId)');
  });

  it('tabs.onRemoved deletes the entries and wipes their holds', () => {
    const onRemoved = between('chrome.tabs?.onRemoved?.addListener((tabId) => {', '\n});');
    const deleted = onRemoved.indexOf('pendingDAppRequests.delete(requestId);');
    const wiped = onRemoved.indexOf('cip113RelaxedSign.wipeOnTabClosed(tabId)');
    expect(deleted).toBeGreaterThan(-1);
    expect(wiped).toBeGreaterThan(deleted);
  });

  it('LOCK wipes', () => {
    // Upstream moved locking into lockWallet(); the wipe runs there, before the wallet locks.
    expect(between('async function lockWallet(', '\n}')).toMatch(/cip113RelaxedSign\.wipeOnLock\(\);[\s\S]*?await walletManager\.lock\(\)/);
    expect(between('app.addToOptions(MessageTypes.LOCK,', '\n});')).toContain('await lockWallet()');
  });

  it('a lock from anywhere (auto-lock included), a wallet switch and an origin disconnect wipe', () => {
    const watchers = between('// CIP-113 holds end with the consent behind them.', '\n// End of CIP-113 hold watchers.');
    expect(watchers).toMatch(/watch\(\(\) => walletStore\.isLocked,[\s\S]*?cip113RelaxedSign\.wipeOnLock\(\)[\s\S]*?flush: 'sync'/);
    expect(watchers).toMatch(/watch\(\(\) => walletStore\.loggedWallet\?\.id,[\s\S]*?cip113RelaxedSign\.wipeOnWalletSwitch\([\s\S]*?flush: 'sync'/);
    expect(watchers).toMatch(/watch\(\(\) => walletStore\.connectedDapps,[\s\S]*?cip113RelaxedSign\.wipeOnOriginDisconnect\(\(origin\) => WalletStore\.isWhitelisted\(origin\)\)[\s\S]*?flush: 'sync'/);
  });

  it('the controller answers a wiped request through the pending entry, as a decline', () => {
    const deps = between('const cip113RelaxedSign = new Cip113RelaxedSign({', '\n});');
    expect(deps).toMatch(/reply: \(pendingId, payload\) => \{[\s\S]*?pendingDAppRequests\.delete\(pendingId\);[\s\S]*?entry\.resolve\(payload\);/);
    expect(deps).toMatch(/pending: \(pendingId\) => pendingDAppRequests\.get\(pendingId\)/);
    // The verifier is the real one (cip113VerifiedSummary.ts), so a hold exists only after verification.
    expect(deps).toMatch(/verifier: cip113Verifier/);
  });

  it('the panel decline is the same {error: user_rejected} the wipe answers with', () => {
    const hub = readFileSync(join(__dirname, '../sidepanel/services/dappRequestHub.ts'), 'utf8');
    expect(hub).toContain("function reject(reason = 'user_rejected') {");
  });
});

describe('the generic SIGN_TX path', () => {
  it('genericSignTxHandlerByteIdentical: the SIGN_TX handler text is exactly the reviewed one', () => {
    // Re-pinned after the upstream merge (2026-11-25): upstream's handler plus exactly the approval consumer, the
    // chained own-signed inputs and the recording of the signed body. Any other edit must be reviewed and re-pinned.
    const handler = between('app.addToOptions(MessageTypes.SIGN_TX,', 'app.addToOptions(');
    expect(createHash('sha256').update(handler).digest('hex')).toBe('015f438c09e84c6d6e4d429ae1f5607f5f0a687ecb29fe8249bcee5e2598504f');
  });

  it('backgroundInjectsHeldTxGuard: WalletBg refuses a generic signature of a held or hold-approved tx', () => {
    expect(source).toMatch(/setCip113HeldTxGuard\(\(txId\) => cip113SignAuthorizations\.hasLiveEvidenceApproval\(txId\) \|\| cip113RelaxedSign\.holdsTx\(txId\)\);/);
    const walletBg = readFileSync(join(__dirname, 'walletBg.ts'), 'utf8');
    expect(walletBg).toMatch(/if \(!holdPath && cip113HeldTxGuard\(String\(transaction\.id\)\)\) \{[\s\S]*?throw new Error\(CIP113_SIGN_REFUSAL_MESSAGE\);/);
  });
});
