/**
 * An integer token amount in base units as a decimal string, exactly: `formatUnits(1500000n, 6)` is `'1.5'`. No
 * `Number` on the way, so amounts above 2^53 keep every digit. en-US grouping, trailing fraction zeros trimmed.
 */
export function formatUnits(amount: bigint | string, decimals: number): string {
  let v = BigInt(amount);
  const negative = v < 0n;
  if (negative) v = -v;
  const d = Math.max(0, Math.trunc(decimals || 0));
  const scale = 10n ** BigInt(d);
  const whole = (v / scale).toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  const fraction = d > 0 ? (v % scale).toString().padStart(d, '0').replace(/0+$/, '') : '';
  return `${negative ? '-' : ''}${whole}${fraction ? `.${fraction}` : ''}`;
}
