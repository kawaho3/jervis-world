import { expect, test } from 'vitest';
import { controlRoutes } from './controlRoutes';

test('all 80 features have one batch and a stable destination', () => {
  expect(new Set(controlRoutes.map(({ path }) => path)).size).toBe(16);
  expect(controlRoutes[0].path).toBe('/production-control');
  expect(controlRoutes[15]?.path).toBe('/batch-16-control');
  const features = controlRoutes.flatMap(({ label }) => {
    const [, start, end] = /F(\d+)–F(\d+)/.exec(label)!;
    expect(Number(end) - Number(start)).toBe(4);
    return Array.from({ length: 5 }, (_, i) => Number(start) + i);
  });
  expect(features).toEqual(Array.from({ length: 80 }, (_, i) => i + 1));
});
