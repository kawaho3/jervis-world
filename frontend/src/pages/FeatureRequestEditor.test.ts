import { describe, expect, it } from 'vitest';
import { contractFor, requestBody } from './FeatureRequestEditor';

describe('native feature requests', () => {
  it('passes through native fields and binds the saved version on update', () => {
    expect(JSON.parse(requestBody('{"query":"term"}'))).toEqual({ query: 'term' });
    expect(JSON.parse(requestBody('{"status":"paused"}', 3))).toEqual({
      status: 'paused', expected_version: 3,
    });
  });
  it('rejects invalid bodies, missing version information and version overrides', () => {
    for (const source of ['null', '[]', '4', '{"expected_version":2}', 'bad']) {
      expect(() => requestBody(source, 1)).toThrow();
    }
    expect(() => requestBody('{}', 0)).toThrow();
    expect(contractFor('R38-F99')).toBeUndefined();
  });
});
