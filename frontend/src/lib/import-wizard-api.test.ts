import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  listRecentKnowledgeImports, prepareImport, saveReviewedImport, searchImportedKnowledge, type ImportSession, type ImportSource,
} from './import-wizard-api';

const source: ImportSource = {
  template_id: 'knowledge-base', source_format: 'csv', source_text: 'title,content\nWelcome,Hello',
};
const signal = new AbortController().signal;
const item = (onboarding_step: ImportSession['onboarding_step'], version: number): ImportSession => ({
  id: 'session-1', onboarding_step, version, imported_count: onboarding_step === 'IMPORTED' ? 1 : 0,
  validation_errors: [], payload: { records: [{ title: 'Welcome', content: 'Hello' }] },
});
const ok = (value: ImportSession) => Response.json({ item: value });

afterEach(() => vi.unstubAllGlobals());

describe('onboarding import protocol', () => {
  it('uses real route shapes and waits for explicit confirmation before saving', async () => {
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(ok(item('INIT', 1)))
      .mockResolvedValueOnce(ok(item('VALIDATED', 2)))
      .mockResolvedValueOnce(ok(item('PREVIEWED', 3)))
      .mockResolvedValueOnce(ok(item('IMPORTED', 4)));
    vi.stubGlobal('fetch', fetchMock);
    const preview = await prepareImport('local-test-token', source, 'same-source', signal);
    expect(preview.onboarding_step).toBe('PREVIEWED');
    expect(fetchMock).toHaveBeenCalledTimes(3);
    const calls = fetchMock.mock.calls;
    expect(calls[0][0]).toBe('/api/v2/jervis_world/onboarding-importer');
    expect(calls[0][1].headers.get('Authorization')).toBe('Bearer local-test-token');
    expect(calls[0][1].headers.get('Idempotency-Key')).toBe('same-source');
    expect(JSON.parse(calls[0][1].body)).toEqual(source);
    expect(calls.slice(1, 3).map(call => JSON.parse(call[1].body))).toEqual([
      { expected_version: 1, onboarding_step: 'VALIDATED' },
      { expected_version: 2, onboarding_step: 'PREVIEWED' },
    ]);
    const saved = await saveReviewedImport('local-test-token', preview, signal);
    expect(saved.imported_count).toBe(1);
    expect(JSON.parse(calls[3][1].body)).toEqual({ expected_version: 3, onboarding_step: 'IMPORTED' });
  });

  it('resumes an existing preview without replaying its transitions', async () => {
    const fetchMock = vi.fn().mockResolvedValue(ok(item('PREVIEWED', 3)));
    vi.stubGlobal('fetch', fetchMock);
    expect((await prepareImport('token', source, 'retry', signal)).version).toBe(3);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('does not proceed with records the server rejected', async () => {
    const fetchMock = vi.fn().mockResolvedValue(ok({
      ...item('INIT', 1), validation_errors: ['row 0: missing title'],
    }));
    vi.stubGlobal('fetch', fetchMock);
    await expect(prepareImport('token', source, 'bad-draft', signal)).rejects.toThrow('missing title');
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('reports a real validation error and does not treat a failed write as saved', async () => {
    const fetchMock = vi.fn().mockResolvedValue(Response.json(
      { detail: { message: 'Invalid source.' } }, { status: 400 },
    ));
    vi.stubGlobal('fetch', fetchMock);
    await expect(prepareImport('token', source, 'bad-source', signal)).rejects.toThrow('Invalid source.');
    await expect(saveReviewedImport('token', item('INIT', 1), signal)).rejects.toThrow('Review the import first.');
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('checks a conflict before reporting an already-completed import', async () => {
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(Response.json({ detail: { code: 'VERSION_CONFLICT' } }, { status: 409 }))
      .mockResolvedValueOnce(ok(item('IMPORTED', 4)));
    vi.stubGlobal('fetch', fetchMock);
    const saved = await saveReviewedImport('token', item('PREVIEWED', 3), signal);
    expect(saved.onboarding_step).toBe('IMPORTED');
    expect(fetchMock.mock.calls[1][0]).toBe('/api/v2/jervis_world/onboarding-importer/session-1');
  });
});


it('searches only an approved indexed knowledge session', async () => {
  const hits = [{ title: 'Welcome', excerpt: 'Read this.' }];
  const fetchMock = vi.fn()
    .mockResolvedValueOnce(Response.json({ items: hits, search_mode: 'indexed' }))
    .mockResolvedValueOnce(Response.json({ items: hits, search_mode: 'reviewed_snapshot' }));
  vi.stubGlobal('fetch', fetchMock);
  await expect(searchImportedKnowledge('token', item('PREVIEWED', 3), 'guide', signal))
    .rejects.toThrow('Save the reviewed knowledge');
  const indexed = { ...item('IMPORTED', 4), indexed_knowledge_count: 1 };
  await expect(searchImportedKnowledge('token', indexed, 'orchard & jam', signal))
    .resolves.toEqual({ hits, mode: 'indexed' });
  await expect(searchImportedKnowledge('token', indexed, 'orchard & jam', signal))
    .resolves.toEqual({ hits, mode: 'reviewed_snapshot' });
  expect(fetchMock).toHaveBeenCalledTimes(2);
  expect(fetchMock.mock.calls[0][0]).toContain('/session-1/knowledge?q=orchard+%26+jam');
});

describe('recent knowledge imports', () => {
  it('reads bounded metadata with tenant auth and without caching', async () => {
    const entries = [{ id: 'saved', indexed_knowledge_count: 3, updated_at: 1_720_000_000 }];
    const fetchMock = vi.fn().mockResolvedValue(Response.json({ items: entries }));
    vi.stubGlobal('fetch', fetchMock);
    await expect(listRecentKnowledgeImports(' local-token ', signal)).resolves.toEqual(entries);
    expect(fetchMock).toHaveBeenCalledWith('/api/v2/jervis_world/onboarding-importer/recent-knowledge', {
      headers: { Authorization: 'Bearer local-token' }, signal, cache: 'no-store',
    });
  });

  it('rejects invalid metadata and reports request failure', async () => {
    vi.stubGlobal('fetch', vi.fn()
      .mockResolvedValueOnce(Response.json({ items: [{ id: 'draft', indexed_knowledge_count: 0 }] }))
      .mockResolvedValueOnce(Response.json({}, { status: 403 })));
    await expect(listRecentKnowledgeImports('test', signal)).rejects.toThrow('invalid recent imports');
    await expect(listRecentKnowledgeImports('test', signal)).rejects.toThrow('HTTP 403');
  });
});
