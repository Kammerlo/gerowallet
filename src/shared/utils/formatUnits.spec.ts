import { describe, it, expect } from 'vitest';
import { formatUnits } from './formatUnits';

describe('formatUnits', () => {
  it('formats exactly, with thousands separators and trimmed fraction', () => {
    expect(formatUnits(0n, 6)).toBe('0');
    expect(formatUnits(1_234_567n, 0)).toBe('1,234,567');
    expect(formatUnits(1_500_000n, 6)).toBe('1.5');
    expect(formatUnits(1_000_000n, 6)).toBe('1');
    expect(formatUnits(1n, 6)).toBe('0.000001');
  });

  it('keeps every digit above 2^53', () => {
    expect(formatUnits(18_446_744_073_709_551_615n, 0)).toBe('18,446,744,073,709,551,615');
    expect(formatUnits(9_007_199_254_740_993n, 2)).toBe('90,071,992,547,409.93');
  });

  it('accepts a decimal string and a negative amount', () => {
    expect(formatUnits('350', 2)).toBe('3.5');
    expect(formatUnits(-1_500n, 3)).toBe('-1.5');
  });

  it('treats missing or non-numeric decimals as 0 instead of throwing', () => {
    expect(formatUnits(1_234n, NaN)).toBe('1,234');
    expect(formatUnits(1_234n, undefined as unknown as number)).toBe('1,234');
    expect(formatUnits(1_234n, '2' as unknown as number)).toBe('12.34');
  });
});
