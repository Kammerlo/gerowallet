import { describe, expect, it } from 'vitest';
import { READY_LANGUAGES } from './i18n.config';
import us from './i18n/us';
import de from './i18n/de';
import es from './i18n/es';

/**
 * The viewing consent's issuer sentence (the CIP-113 confidential notes CIP §7.3 "Consequences"; the Encryption Keys CIP,
 * Purpose `viewing`, consent wording). A grant given from now on records consent revision 2 whatever the locale, so every ready
 * locale's consent must carry the sentence: once, inside `confidentialViewing.consentLead`, as its third sentence,
 * with the placeholders `{label}` and `{origin}` unchanged.
 *
 * Deliberately NOT inside `src/plugins/i18n/`: `loadLanguage()` glob-imports every module there as a candidate locale
 * (see i18n.config.ts and i18n.parity.spec.ts).
 */
const SENTENCES: Record<string, string> = {
  us: 'If this wallet issues a token, or issued one before, the site can also read the amounts other holders received in it.',
  de: 'Wenn diese Wallet einen Token ausgibt oder früher ausgegeben hat, kann die Seite auch die Beträge lesen, die andere Inhaber darin erhalten haben.',
  es: 'Si esta billetera emite un token, o lo emitió antes, el sitio también puede leer los montos que otros titulares recibieron en él.',
};
const LOCALES: Record<string, Record<string, string>> = { us, de, es };
const KEY = 'confidentialViewing.consentLead';

const count = (haystack: string, needle: string) => haystack.split(needle).length - 1;
const sentences = (text: string) => text.split(/(?<=\.)\s+/);

describe('the viewing consent names what an issuer\'s grant reads', () => {
  it('covers every ready locale', () => {
    expect([...READY_LANGUAGES].sort()).toEqual(Object.keys(SENTENCES).sort());
  });

  for (const lang of Object.keys(SENTENCES)) {
    describe(lang, () => {
      const dict = LOCALES[lang];
      const sentence = SENTENCES[lang];

      it('carries the sentence exactly once, inside consentLead, as its third sentence', () => {
        const all = Object.values(dict).join('\n');
        expect(count(all, sentence)).toBe(1);
        expect(count(dict[KEY], sentence)).toBe(1);
        expect(sentences(dict[KEY])[2]).toBe(sentence);
      });

      it('keeps consentLead\'s placeholders exactly {label} and {origin}', () => {
        expect((dict[KEY].match(/\{\w+\}/g) ?? []).sort()).toEqual(['{label}', '{origin}']);
      });
    });
  }
});
