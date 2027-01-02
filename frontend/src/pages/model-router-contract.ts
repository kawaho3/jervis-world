export const ROUTE_PRIORITIES = ['balanced', 'cost', 'quality'] as const;
export const ROUTE_STATUSES = ['ROUTED', 'COMPLETED', 'DEGRADED', 'ARCHIVED'] as const;

export interface RouterDraft {
  query: string;
  priority: (typeof ROUTE_PRIORITIES)[number];
  maxLatency: string;
  allowOfflineFallback: boolean;
  localOnly: boolean;
  status: (typeof ROUTE_STATUSES)[number];
}

export const DEFAULT_ROUTER_DRAFT: RouterDraft = {
  query: '',
  priority: 'balanced',
  maxLatency: '5000',
  allowOfflineFallback: true,
  localOnly: false,
  status: 'ROUTED',
};

export function routeStatus(raw: unknown): RouterDraft['status'] {
  return ROUTE_STATUSES.find((status) => status === raw) ?? 'ROUTED';
}

export function routeIsLocked(raw: unknown): raw is 'DISPATCHING' | 'UNCERTAIN' {
  return raw === 'DISPATCHING' || raw === 'UNCERTAIN';
}

export function routeDisplayStatus(raw: unknown) {
  return routeIsLocked(raw) ? raw : routeStatus(raw);
}

export function routeCreatePayload(draft: RouterDraft) {
  const query = draft.query.trim();
  if (query.length === 0 || query.length > 16_384) {
    throw new Error('Enter a query between 1 and 16,384 characters.');
  }
  const max_latency_ms = Number(draft.maxLatency);
  if (!Number.isInteger(max_latency_ms) || max_latency_ms < 50 || max_latency_ms > 120_000) {
    throw new Error('Maximum latency must be a whole number from 50 to 120,000 ms.');
  }
  return {
    query,
    priority: draft.priority,
    max_latency_ms,
    allow_offline_fallback: draft.allowOfflineFallback,
    ...(draft.localOnly ? { local_only: true } : {}),
  };
}

export function routeUpdatePayload(draft: RouterDraft, expected_version: number) {
  return { status: draft.status, expected_version };
}

export function routeRecordPresentation(raw: Record<string, unknown>) {
  const provider = typeof raw.selected_provider === 'string' ? raw.selected_provider : '';
  const model = typeof raw.selected_model === 'string' ? raw.selected_model : '';
  return {
    query: typeof raw.query === 'string' ? raw.query : '',
    description: provider && model ? `${provider} / ${model}` : provider || model,
    config: {
      selected_provider: provider,
      selected_model: model,
      ...(typeof raw.complexity_score === 'number'
        ? { complexity_score: raw.complexity_score } : {}),
    },
  };
}

export function routeSubmission(
  previous: { body: string; key: string } | null,
  payload: Record<string, unknown>,
) {
  const body = JSON.stringify(payload);
  return previous?.body === body ? previous : { body, key: crypto.randomUUID() };
}
