// src/chrome/cip9002SignTxWiring.spec.ts
//
// One signTx handler, registered twice (dApp plan cip-113-private-rwa-tokens
// docs/plans/2026-11-04-gero-numbered-extensions.md, test B; invariants 2, 4 and 7). background.ts cannot be imported
// in a unit test (it registers chrome listeners at load), so its text is pinned, as cip113RelaxedSignTripwire.spec.ts
// does:
//  - the base `signTx` and `cip9002_signTx` both run handleCip30SignTx, with a literal flag each;
//  - the flag comes only from the registration, never from the page's request;
//  - the one approval grant sits inside the relaxed outcome, so the base method never creates one;
//  - the whitelist is checked before the first await;
//  - the function sits where the old handler was, right before its two registrations, so the source tripwires that
//    slice from one `app.add(` to the next never fold it into another handler.
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const source = readFileSync(join(__dirname, 'background.ts'), 'utf8');
const start = source.indexOf('async function handleCip30SignTx(');
const fn = source.slice(start, source.indexOf('\napp.add(', start));

describe('handleCip30SignTx', () => {
  it('is registered for the base signTx and for cip9002_signTx, with literal flags, right after its definition', () => {
    expect(start).toBeGreaterThan(-1);
    const after = source.slice(start + fn.length);
    expect(after.startsWith(
      '\napp.add(METHOD.signTx, (request, sendResponse) => handleCip30SignTx(request, sendResponse, { allowCip113Relaxed: false }));' +
      '\napp.add(METHOD.cip9002SignTx, (request, sendResponse) => handleCip30SignTx(request, sendResponse, { allowCip113Relaxed: true }));',
    )).toBe(true);
    expect(source.match(/handleCip30SignTx\(request, sendResponse/g)).toHaveLength(2);
  });

  it('sits where the old handler was: after the Reveal options handler', () => {
    expect(start).toBeGreaterThan(source.indexOf('app.addToOptions(MessageTypes.CIP113_REVEAL_AMOUNTS,'));
  });

  it('maps the entry decision through cip113EntryOutcome with the registration flag only', () => {
    expect(fn).toContain('const outcome = cip113EntryOutcome(decision, opts.allowCip113Relaxed);');
    expect(fn.match(/allowCip113Relaxed/g)).toHaveLength(2); // the parameter, and its one use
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
