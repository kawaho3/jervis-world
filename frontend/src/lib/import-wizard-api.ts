export type ImportFormat = 'json' | 'csv' | 'yaml' | 'markdown';
export type ImportTemplate = 'knowledge-base' | 'starter-agents' | 'workflow-pack' | 'blank';
type ImportStep = 'INIT' | 'VALIDATED' | 'PREVIEWED' | 'IMPORTED' | 'FAILED';

export interface ImportSource {
  template_id: ImportTemplate;
  source_format: ImportFormat;
  source_text: string;
}

export interface ImportSession {
  id: string;
  version: number;
  onboarding_step: ImportStep;
  imported_count: number;
  indexed_knowledge_count?: number;
  validation_errors: string[];
  payload: { records: Record<string, unknown>[] };
}

const ENDPOINT = '/api/v2/jervis_world/onboarding-importer';

class ImportApiError extends Error {
  constructor(readonly status: number, message: string) {
    super(message);
  }
}

function isSession(value: unknown): value is ImportSession {
  if (!value || typeof value !== 'object') return false;
  const item = value as Partial<ImportSession>;
  return typeof item.id === 'string' && item.id.length > 0 &&
    typeof item.version === 'number' && Number.isInteger(item.version) && item.version >= 1 &&
    typeof item.imported_count === 'number' &&
    ['INIT', 'VALIDATED', 'PREVIEWED', 'IMPORTED', 'FAILED'].includes(item.onboarding_step ?? '') &&
    Array.isArray(item.validation_errors) && item.validation_errors.every(v => typeof v === 'string') &&
    Array.isArray(item.payload?.records);
}

function api(token: string, signal: AbortSignal) {
  async function request(path: string, options: RequestInit = {}): Promise<ImportSession> {
    const headers = new Headers(options.headers);
    headers.set('Authorization', `Bearer ${token.trim()}`);
    if (options.body) headers.set('Content-Type', 'application/json');
    const response = await fetch(`${ENDPOINT}${path}`, { ...options, headers, signal, cache: 'no-store' });
    const body = await response.json().catch(() => null);
    if (!response.ok) {
      const detail = body?.detail;
      throw new ImportApiError(
        response.status,
        typeof detail?.message === 'string' ? detail.message :
          typeof detail === 'string' ? detail : `Import request failed (HTTP ${response.status}).`,
      );
    }
    if (!isSession(body?.item)) throw new Error('The server returned an invalid import session.');
    return body.item;
  }

  async function advance(item: ImportSession, step: ImportStep) {
    return request(`/${encodeURIComponent(item.id)}`, {
      method: 'PUT',
      body: JSON.stringify({ expected_version: item.version, onboarding_step: step }),
    });
  }

  return { request, advance };
}

export async function prepareImport(
  token: string, source: ImportSource, key: string, signal: AbortSignal,
): Promise<ImportSession> {
  const client = api(token, signal);
  let item = await client.request('', {
    method: 'POST',
    headers: { 'Idempotency-Key': key },
    body: JSON.stringify(source),
  });
  if (item.validation_errors.length || !item.payload.records.length) {
    throw new Error(item.validation_errors[0] ?? 'The import has no records.');
  }
  if (item.onboarding_step === 'INIT') item = await client.advance(item, 'VALIDATED');
  if (item.onboarding_step === 'VALIDATED') item = await client.advance(item, 'PREVIEWED');
  if (item.onboarding_step !== 'PREVIEWED' && item.onboarding_step !== 'IMPORTED') {
    throw new Error('This session could not be opened for review. Start a new import.');
  }
  return item;
}

export async function saveReviewedImport(
  token: string, item: ImportSession, signal: AbortSignal,
): Promise<ImportSession> {
  if (item.onboarding_step !== 'PREVIEWED') throw new Error('Review the import first.');
  const client = api(token, signal);
  try {
    const saved = await client.advance(item, 'IMPORTED');
    if (saved.onboarding_step !== 'IMPORTED') throw new Error('The import was not saved.');
    return saved;
  } catch (error) {
    if (error instanceof ImportApiError && error.status === 409) {
      const current = await client.request(`/${encodeURIComponent(item.id)}`);
      if (current.onboarding_step === 'IMPORTED') return current;
      throw new Error('This import changed elsewhere. Start a new review before saving.');
    }
    throw error;
  }
}

export interface RecentKnowledgeImport {
  id: string;
  indexed_knowledge_count: number;
  updated_at: number;
}

export async function listRecentKnowledgeImports(
  token: string, signal: AbortSignal,
): Promise<RecentKnowledgeImport[]> {
  const response = await fetch(`${ENDPOINT}/recent-knowledge`, {
    headers: { Authorization: `Bearer ${token.trim()}` }, signal, cache: 'no-store',
  });
  if (!response.ok) throw new Error(`Could not load recent imports (HTTP ${response.status}).`);
  const body = await response.json().catch(() => null);
  if (!Array.isArray(body?.items) || body.items.length > 20 || body.items.some(
    (item: unknown) => {
      if (!item || typeof item !== 'object') return true;
      const entry = item as Partial<RecentKnowledgeImport>;
      return typeof entry.id !== 'string' || !entry.id ||
        typeof entry.indexed_knowledge_count !== 'number' ||
        !Number.isInteger(entry.indexed_knowledge_count) || entry.indexed_knowledge_count < 1 ||
        typeof entry.updated_at !== 'number' || !Number.isFinite(entry.updated_at);
    },
  )) throw new Error('The server returned invalid recent imports.');
  return body.items;
}

export interface ImportedKnowledgeHit {
  title: string;
  excerpt: string;
}

export interface ImportedKnowledgeSearch {
  hits: ImportedKnowledgeHit[];
  mode: 'indexed' | 'reviewed_snapshot';
}

export async function searchImportedKnowledge(
  token: string, item: Pick<ImportSession, 'id' | 'onboarding_step' | 'indexed_knowledge_count'>,
  query: string, signal: AbortSignal,
): Promise<ImportedKnowledgeSearch> {
  if (item.onboarding_step !== 'IMPORTED' || !item.indexed_knowledge_count) {
    throw new Error('Save the reviewed knowledge before searching.');
  }
  const params = new URLSearchParams({ q: query.trim() });
  const response = await fetch(`${ENDPOINT}/${encodeURIComponent(item.id)}/knowledge?${params}`, {
    headers: { Authorization: `Bearer ${token.trim()}` }, signal, cache: 'no-store',
  });
  const body = await response.json().catch(() => null);
  if (!response.ok) {
    throw new Error(typeof body?.detail?.message === 'string'
      ? body.detail.message : `Knowledge search failed (HTTP ${response.status}).`);
  }
  if (!Array.isArray(body?.items) || body.items.some(
    (hit: unknown) => !hit || typeof hit !== 'object' || !('title' in hit) ||
      typeof hit.title !== 'string' || !('excerpt' in hit) || typeof hit.excerpt !== 'string',
  )) throw new Error('The server returned invalid knowledge results.');
  if (!['indexed', 'reviewed_snapshot'].includes(body.search_mode)) {
    throw new Error('The server returned an invalid knowledge search mode.');
  }
  return { hits: body.items, mode: body.search_mode };
}
