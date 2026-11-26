// src/chrome/cip9002SignTxWiring.spec.ts
//
// One signTx handler, registered twice (the base `signTx` and `cip9002_signTx`; the CIP-113 confidential notes CIP
// §7.5: a note spend is witnessed only through the numbered extension, never through `api.signTx`). background.ts cannot be imported
// in a unit test (it registers chrome listeners at load), so its text is pinned, as cip113RelaxedSignTripwire.spec.ts
// does:
//  - the base `signTx` and `cip9002_signTx` both run handleCip30SignTx, with a literal flag each;
//  - the flag comes only from the registration, never from the page's request;
//  - the one approval grant sits inside the relaxed outcome, so the base method never creates one;
//  - the whitelist is checked before the first await;
//  - the function sits right after the base signTx registration and right before the cip9002_signTx one, so the source
//    tripwires that slice from one `app.add(` to the next (upstream's marketWiring, signingEntryPreflights,
//    cip113Wiring) read it as the base signTx's body.
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const source = readFileSync(join(__dirname, 'background.ts'), 'utf8');
const start = source.indexOf('async function handleCip30SignTx(');
const fn = source.slice(start, source.indexOf('\napp.add(', start));

describe('handleCip30SignTx', () => {
  it('is registered for the base signTx right before its definition and for cip9002_signTx right after it, with literal flags', () => {
    expect(start).toBeGreaterThan(-1);
    const base = source.indexOf(
      '\napp.add(METHOD.signTx, async (request, sendResponse) => {' +
      '\n  return handleCip30SignTx(request, sendResponse, { allowCip113Relaxed: false });' +
      '\n});\n',
    );
    expect(base).toBeGreaterThan(-1);
    expect(base).toBeLessThan(start);
    // Nothing is registered between the base handler and the function: the slices from one registration to the next
    // read the function as the base signTx's body.
    expect(source.slice(base + 1, start)).not.toMatch(/\napp\.add/);
    const after = source.slice(start + fn.length);
    expect(after.startsWith(
      '\napp.add(METHOD.cip9002SignTx, (request, sendResponse) => handleCip30SignTx(request, sendResponse, { allowCip113Relaxed: true }));',
    )).toBe(true);
    expect(source.match(/handleCip30SignTx\(request, sendResponse/g)).toHaveLength(2);
  });

  it('sits where the old handler was: after the Reveal options handler', () => {
    expect(start).toBeGreaterThan(source.indexOf('app.addToOptions(MessageTypes.CIP113_REVEAL_AMOUNTS,'));
  });

  it('maps the entry decision through cip113EntryOutcome with the registration flag only', () => {
    expect(fn).toContain('const outcome = cip113EntryOutcome(decision, opts.allowCip113Relaxed);');
    // The parameter, the entry refusal (dappSignRefusal whole on the base signTx, only its marked-to-fail half on
    // cip9002_signTx, whose CIP-113 inputs the index must not refuse), and the outcome.
    expect(fn.match(/allowCip113Relaxed/g)).toHaveLength(3);
    expect(fn).toMatch(/const entryRefusal = opts\.allowCip113Relaxed\s*\? \(isMarkedToFailCbor\(request\.data\?\.tx\) \? MARKED_TO_FAIL_SIGN_REFUSAL_MESSAGE : null\)\s*: dappSignRefusal\(request\.data\?\.tx\);/);
    expect(fn.indexOf('const entryRefusal = ')).toBeLessThan(fn.indexOf('await decideCip113SignEntry('));
    expect(fn).not.toContain('request.method');
  });

  it('grants an approval only inside the relaxed outcome, and nowhere else in the file', () => {
    expect(source.match(/cip113SignAuthorizations\.grant\(/g)).toHaveLength(1);
    const block = fn.indexOf("if (outcome.kind === 'relaxed' && decision.kind === 'relaxed') {");
    const grant = fn.indexOf('cip113SignAuthorizations.grant(');
    expect(block).toBeGreaterThan(-1);
    expect(grant).toBeGreaterThan(block);
    expect(fn.slice(block, grant)).not.toContain('\n    }');
  });

  it('checks the whitelist before its first await', () => {
    const whitelist = fn.indexOf('WalletStore.isWhitelisted(request.origin)');
    expect(whitelist).toBeGreaterThan(-1);
    expect(whitelist).toBeLessThan(fn.indexOf('await '));
  });
});
