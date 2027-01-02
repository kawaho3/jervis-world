import { describe, expect, it } from 'vitest';
import {
  DEFAULT_ROUTER_DRAFT,
  routeSubmission,
  routeCreatePayload,
  routeDisplayStatus,
  routeIsLocked,
  routeRecordPresentation,
  routeStatus,
  routeUpdatePayload,
} from './model-router-contract';

describe('production model-router contract', () => {
  it('sends a versioned router query instead of a generic feature record', () => {
    const payload = routeCreatePayload({
      ...DEFAULT_ROUTER_DRAFT,
      query: '  Review this outline.  ',
      priority: 'quality',
      maxLatency: '2500',
      allowOfflineFallback: false,
    });
    expect(payload).toEqual({
      query: 'Review this outline.',
      priority: 'quality',
      max_latency_ms: 2500,
      allow_offline_fallback: false,
    });
  });

  it('rejects input outside the API bounds', () => {
    expect(() => routeCreatePayload(DEFAULT_ROUTER_DRAFT)).toThrow(/Enter a query/);
    for (const maxLatency of ['49', '50.5', '120001', '']) {
      expect(() => routeCreatePayload({
        ...DEFAULT_ROUTER_DRAFT, query: 'Review notes', maxLatency,
      })).toThrow(/Maximum latency/);
    }
  });

  it('uses the real optimistic version and uppercase outcome for updates', () => {
    expect(routeUpdatePayload({
      ...DEFAULT_ROUTER_DRAFT, status: routeStatus('COMPLETED'),
    }, 4)).toEqual({ status: 'COMPLETED', expected_version: 4 });
  });

  it('shows the query and actual selected provider/model without exposing internal metadata', () => {
    const view = routeRecordPresentation({
      query: 'Summarize my notes',
      selected_provider: 'local-vllm',
      selected_model: 'test-model',
      complexity_score: 0.5,
      tenant_id: 'tenant-a',
      idempotency_key: 'opaque-key',
    });
    expect(view).toEqual({
      query: 'Summarize my notes',
      description: 'local-vllm / test-model',
      config: {
        selected_provider: 'local-vllm',
        selected_model: 'test-model',
        complexity_score: 0.5,
      },
    });
  });
});

describe('router privacy and provider outcomes', () => {
  it('includes the locality restriction only when selected', () => {
    const draft = { ...DEFAULT_ROUTER_DRAFT, query: 'Private notes' };
    expect(routeCreatePayload(draft)).not.toHaveProperty('local_only');
    expect(routeCreatePayload({ ...draft, localOnly: true })).toHaveProperty('local_only', true);
  });

  it('preserves in-flight and uncertain states without making them editable', () => {
    for (const state of ['DISPATCHING', 'UNCERTAIN']) {
      expect(routeDisplayStatus(state)).toBe(state);
      expect(routeIsLocked(state)).toBe(true);
    }
    expect(routeIsLocked('ROUTED')).toBe(false);
    expect(routeDisplayStatus('COMPLETED')).toBe('COMPLETED');
  });
});

describe('model-router create retry', () => {
  it('keeps the request key on retries and rotates it on changed input or new drafts', () => {
    const payload = routeCreatePayload({ ...DEFAULT_ROUTER_DRAFT, query: 'Review notes' });
    const attempt = routeSubmission(null, payload);
    expect(routeSubmission(attempt, { ...payload }).key).toBe(attempt.key);
    expect(routeSubmission(attempt, { ...payload, local_only: true }).key).not.toBe(attempt.key);
    expect(routeSubmission(null, payload).key).not.toBe(attempt.key);
  });
});
