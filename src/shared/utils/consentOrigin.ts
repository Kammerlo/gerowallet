/**
 * How a consent screen names the site asking. For https the host is enough: the scheme
 * is the expected one and the host is what the user recognises. Anything else (plain
 * http, a local dev server) keeps its scheme, so `http://example.com` can never read as
 * the https site of the same name.
 */
export function consentOriginLabel(website: string): string {
  try {
    const url = new URL(website);
    return url.protocol === 'https:' ? url.host : `${url.protocol}//${url.host}`;
  } catch {
    return website;
  }
}
