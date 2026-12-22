import { useEffect, useRef, useState } from 'react';
import {
  listRecentKnowledgeImports,
  prepareImport,
  saveReviewedImport,
  searchImportedKnowledge,
  type ImportedKnowledgeSearch,
  type ImportFormat,
  type ImportSession,
  type ImportTemplate,
  type RecentKnowledgeImport,
} from '../lib/import-wizard-api';

const SOURCE_LIMIT = 256_000;
const controls = 'rounded border border-slate-700 bg-slate-950 p-2 text-slate-100';
const button = 'rounded-lg bg-indigo-600 px-4 py-2 text-white disabled:opacity-50';
const templates: Record<ImportTemplate, string> = {
  'knowledge-base': 'Knowledge base (title and content)',
  'starter-agents': 'Starter agents (name, role, model)',
  'workflow-pack': 'Workflow pack (workflow_id and steps)',
  blank: 'Blank (any record)',
};
const formats: readonly ImportFormat[] = ['csv', 'json', 'markdown', 'yaml'];
const example: Record<ImportFormat, string> = {
  csv: 'title,content\nWelcome,Read the team handbook.\n',
  json: '[{"title":"Welcome","content":"Read the team handbook."}]',
  markdown: '# Welcome\n\nRead the team handbook.',
  yaml: '- title: Welcome\n  content: Read the team handbook.',
};

export function ImportWizard({ token }: { token: string }) {
  const [format, setFormat] = useState<ImportFormat>('csv');
  const [template, setTemplate] = useState<ImportTemplate>('knowledge-base');
  const [source, setSource] = useState('');
  const [session, setSession] = useState<ImportSession | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [recent, setRecent] = useState<RecentKnowledgeImport[] | null>(null);
  const [selected, setSelected] = useState<RecentKnowledgeImport | null>(null);
  const [query, setQuery] = useState('');
  const [results, setResults] = useState<ImportedKnowledgeSearch | null>(null);
  const pending = useRef<AbortController | null>(null);
  const key = useRef('');
  useEffect(() => () => pending.current?.abort(), []);

  function resetReview() {
    key.current = '';
    setSession(null);
    setSelected(null);
    setRecent(null);
    setQuery('');
    setResults(null);
    setError('');
  }

  async function readFile(file?: File) {
    if (!file) return;
    resetReview();
    setBusy(true);
    try {
      if (file.size > SOURCE_LIMIT * 4) throw new Error('Choose a smaller text file.');
      const text = await file.text();
      if (text.length > SOURCE_LIMIT) throw new Error('Choose a smaller text file.');
      const extension = file.name.toLowerCase().split('.').pop();
      const known = extension === 'md' ? 'markdown' : extension === 'yml' ? 'yaml' : extension;
      if (formats.includes(known as ImportFormat)) setFormat(known as ImportFormat);
      setSource(text);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Could not read this file.');
    } finally {
      setBusy(false);
    }
  }

  async function run(save: boolean) {
    if (!token.trim() || pending.current || busy) return;
    const controller = new AbortController();
    pending.current = controller;
    setBusy(true);
    setError('');
    try {
      key.current ||= globalThis.crypto?.randomUUID?.() ??
        `f19-${Date.now().toString(36)}-${Math.random().toString(36).slice(2)}`;
      const result = save && session
        ? await saveReviewedImport(token, session, controller.signal)
        : await prepareImport(token, { template_id: template, source_format: format, source_text: source }, key.current, controller.signal);
      if (!controller.signal.aborted) setSession(result);
    } catch (e) {
      if (!controller.signal.aborted) setError(e instanceof Error ? e.message : 'Import failed.');
    } finally {
      pending.current = null;
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  async function loadRecent() {
    if (!token.trim() || pending.current || busy) return;
    const controller = new AbortController();
    pending.current = controller;
    setBusy(true);
    setError('');
    setRecent(null);
    try {
      const rows = await listRecentKnowledgeImports(token, controller.signal);
      if (!controller.signal.aborted) setRecent(rows);
    } catch (e) {
      if (!controller.signal.aborted) setError(e instanceof Error ? e.message : 'Could not load recent imports.');
    } finally {
      pending.current = null;
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  async function searchKnowledge() {
    const target = session ?? (selected && { ...selected, onboarding_step: 'IMPORTED' as const });
    if (!target || !query.trim() || pending.current || busy) return;
    const controller = new AbortController();
    pending.current = controller;
    setBusy(true);
    setError('');
    setResults(null);
    try {
      const result = await searchImportedKnowledge(token, target, query, controller.signal);
      if (!controller.signal.aborted) setResults(result);
    } catch (e) {
      if (!controller.signal.aborted) setError(e instanceof Error ? e.message : 'Search failed.');
    } finally {
      pending.current = null;
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <div className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/70 p-5">
      <h2 className="text-lg font-semibold text-white">Import and review</h2>
      <p className="text-sm text-slate-300">
        Paste text or choose a file, then review the parsed rows before saving the session.
      </p>
      {!token.trim() && <p className="text-sm text-amber-200">Enter a platform API token above.</p>}
      {!session && !selected && token.trim() && (
        <section aria-label="Recent knowledge imports" className="space-y-2">
          <button type="button" className={controls} disabled={busy} onClick={() => void loadRecent()}>
            Load recent knowledge imports
          </button>
          {recent?.length === 0 && <p role="status">No saved knowledge imports yet.</p>}
          {recent && recent.length > 0 && (
            <ul className="space-y-2">
              {recent.map((entry) => (
                <li key={entry.id}>
                  <button type="button" className={controls} disabled={busy}
                    onClick={() => { resetReview(); setSelected(entry); }}>
                    Open import from {new Date(entry.updated_at * 1000).toLocaleString()} ({entry.indexed_knowledge_count} records)
                  </button>
                </li>
              ))}
            </ul>
          )}
        </section>
      )}
      {!session && !selected && (
        <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); void run(false); }}>
          <fieldset disabled={busy} className="space-y-3">
            <label className="flex flex-col gap-1">Template
              <select className={controls} value={template} onChange={(e) => { resetReview(); setTemplate(e.target.value as ImportTemplate); }}>
                {Object.entries(templates).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
              </select>
            </label>
            <label className="flex flex-col gap-1">Source format
              <select className={controls} value={format} onChange={(e) => { resetReview(); setFormat(e.target.value as ImportFormat); }}>
                {formats.map((value) => <option key={value} value={value}>{value.toUpperCase()}</option>)}
              </select>
            </label>
            <label className="flex flex-col gap-1">Choose a file
              <input type="file" accept=".json,.csv,.yaml,.yml,.md,.markdown" onChange={(e) => void readFile(e.target.files?.[0])} />
            </label>
            <label className="flex flex-col gap-1">Source text
              <textarea className={controls} rows={7} value={source} maxLength={SOURCE_LIMIT}
                onChange={(e) => { resetReview(); setSource(e.target.value); }} required />
            </label>
            <div className="flex gap-3">
              <button type="submit" className={button} disabled={!token.trim() || !source.trim()}>Preview import</button>
              <button type="button" className={controls} onClick={() => { resetReview(); setTemplate('knowledge-base'); setSource(example[format]); }}>
                Try an example
              </button>
            </div>
          </fieldset>
        </form>
      )}
      {session?.onboarding_step === 'PREVIEWED' && (
        <div className="space-y-3">
          <h3 className="font-semibold">Review {session.payload.records.length} records</h3>
          <pre aria-label="Parsed records" className="max-h-72 overflow-auto whitespace-pre-wrap rounded bg-slate-950 p-3 text-sm">
            {JSON.stringify(session.payload.records, null, 2)}
          </pre>
          <div className="flex gap-3">
            <button type="button" className={button} disabled={busy} onClick={() => void run(true)}>Save reviewed session</button>
            <button type="button" className={controls} disabled={busy} onClick={resetReview}>Edit source</button>
          </div>
        </div>
      )}
      {(session?.onboarding_step === 'IMPORTED' || selected) && (
        <div className="space-y-3">
          {(session?.indexed_knowledge_count || selected?.indexed_knowledge_count) ? (
            <>
              <p role="status">Saved {session?.indexed_knowledge_count ?? selected?.indexed_knowledge_count} searchable knowledge records.</p>
              <form className="flex flex-wrap gap-2" onSubmit={(e) => { e.preventDefault(); void searchKnowledge(); }}>
                <label className="flex flex-col gap-1">Search imported knowledge
                  <input className={controls} value={query} maxLength={240} required
                    onChange={(e) => { setQuery(e.target.value); setResults(null); }} />
                </label>
                <button className={button} type="submit" disabled={busy || !query.trim()}>Search</button>
              </form>
              {results?.mode === 'reviewed_snapshot' && (
                <p role="status">The search index is unavailable. Showing results from this reviewed import.</p>
              )}
              {results?.hits.length === 0 && <p role="status">No matching records.</p>}
              {results && results.hits.length > 0 && (
                <ul aria-label="Knowledge results" className="space-y-2">
                  {results.hits.map((hit, index) => <li key={index}>
                    <strong>{hit.title}</strong><p className="whitespace-pre-wrap">{hit.excerpt}</p>
                  </li>)}
                </ul>
              )}
            </>
          ) : <p role="status">Saved {session?.imported_count} reviewed records. No workspace assets were installed.</p>}
          <button type="button" className={controls} disabled={busy} onClick={() => { resetReview(); setSource(''); }}>Start another import</button>
        </div>
      )}
      {busy && <p role="status">Working on import…</p>}
      {error && <p role="alert" className="text-sm text-red-300">{error}</p>}
    </div>
  );
}
