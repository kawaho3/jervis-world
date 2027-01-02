import { describe, expect, it } from 'vitest';
import { measuredTokens, readSnapshot } from './BudgetReservations';

describe('reservation recovery', () => {
  it('requires an explicit integer within the hold', () => {
    for (const input of ['', ' ', '3.5', '-1', '101', '1e2', '0x10', '000']) {
      expect(measuredTokens(input, 100)).toBeNull();
    }
    expect(measuredTokens('0', 100)).toBe(0);
    expect(measuredTokens('100', 100)).toBe(100);
  });

  it('rejects a different budget, invalid totals and inconsistent pagination', () => {
    const snapshot = {
      budget_id: 'a', consumed_tokens: 20, held_tokens: 50, unreserved_tokens: 30,
      items: [{ request_key: 'r', reserved: 50, created_at: 100 }], next_after: 'r',
    };
    expect(readSnapshot(snapshot, 'a')).toEqual(snapshot);
    expect(() => readSnapshot(snapshot, 'b')).toThrow();
    for (const change of [{ items: [null] }, { held_tokens: -2 }, { next_after: 'stale' }]) {
      expect(() => readSnapshot({ ...snapshot, ...change }, 'a')).toThrow();
    }
  });
});
