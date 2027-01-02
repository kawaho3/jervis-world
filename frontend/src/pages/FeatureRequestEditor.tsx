import { useEffect, useRef, useState } from 'react';
import { platformFetch } from '../lib/api';

type Body = Record<string, unknown>;

interface Contract {
  create: Body;
  update: Body;
  instructions: string;
  method?: 'PATCH' | 'PUT';
}

const contracts = import.meta.glob<Contract>('./contracts/R38-F*.json', {
  eager: true, import: 'default',
});

export function contractFor(code: string): Contract | undefined {
  return contracts[`./contracts/${code}.json`];
}

export function requestBody(source: string, version?: number): string {
  const value: unknown = JSON.parse(source);
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error('Enter a JSON object.');
  }
  if ('expected_version' in value) throw new Error('The server version is added automatically.');
  if (version !== undefined && (!Number.isSafeInteger(version) || version < 1)) {
    throw new Error('Reload this record to obtain its version.');
  }
  return JSON.stringify(version === undefined ? value : { ...value, expected_version: version });
}

interface Props {
  code: string;
  endpoint: string;
  token: string;
  contract: Contract;
  record?: { id: string; version: number };
  cancel?: () => void;
  refresh: () => Promise<void>;
}

export function FeatureRequestEditor({ code, endpoint, token, contract, record, cancel, refresh }: Props) {
  const initial = JSON.stringify(record ? contract.update : contract.create, null, 2);
  const [source, setSource] = useState(initial);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState('');
  const [stale, setStale] = useState(false);
  const retry = useRef<{ body: string; key: string } | null>(null);
  const pending = useRef<AbortController | null>(null);

  useEffect(() => {
    setSource(initial);
    setError('');
    setBusy(false);
    setResult('');
    setStale(false);
    retry.current = null;
    return () => {
      pending.current?.abort();
      pending.current = null;
    };
  }, [token, initial, record?.id, record?.version, code]);

  async function submit() {
    if (pending.current || stale) return;
    setError('');
    setResult('');
    if (!token.trim()) {
      setError('Enter the platform API key before submitting.');
      return;
    }
    const controller = new AbortController();
    pending.current = controller;
    setBusy(true);
    try {
      const body = requestBody(source, record?.version);
      const headers = new Headers({
        Authorization: `Bearer ${token.trim()}`,
        'Content-Type': 'application/json',
      });
      if (!record) {
        if (retry.current?.body !== body) retry.current = { body, key: crypto.randomUUID() };
        headers.set('Idempotency-Key', retry.current.key);
      }
      const response = await platformFetch(
        record ? `${endpoint}/${encodeURIComponent(record.id)}` : endpoint,
        { method: record ? contract.method ?? 'PUT' : 'POST', body, headers, signal: controller.signal },
      );
      if (controller.signal.aborted) return;
      if (record && response.status === 409) {
        setStale(true);
        setError('This update conflicts with the saved record. Refresh and reopen it.');
        return;
      }
      if (!response.ok) {
        const detail = response.status === 422 ? 'Check the request fields and value types.'
          : response.status === 403 ? 'Writer access is required.'
          : response.status === 429 ? 'Quota reached. Check your limits before retrying.'
          : response.status === 401 ? 'Check your credentials.' : 'Request rejected.';
        setError(`HTTP ${response.status} · ${detail}`);
        return;
      }
      const data = await response.json();
      if (controller.signal.aborted) return;
      retry.current = null;
      const item = data.item ?? data.record ?? data;
      setResult(`Saved ${item?.id ?? code} · ${item?.status ?? 'accepted'}`);
      if (!record) setSource(initial);
      await refresh();
      if (!controller.signal.aborted && record) cancel?.();
    } catch (err) {
      if (!controller.signal.aborted) {
        setError(err instanceof SyntaxError ? 'Invalid JSON.' :
          err instanceof TypeError ? 'Connection failed. Retry the unchanged request safely.' :
          err instanceof Error ? err.message : 'Request failed.');
      }
    } finally {
      if (pending.current === controller) {
        setBusy(false);
        pending.current = null;
      }
    }
  }

  return (
    <form className="space-y-3 rounded-xl border border-slate-500/40 p-5"
      onSubmit={(event) => { event.preventDefault(); void submit(); }}>
      <h3 className="font-semibold">{record ? `Edit ${record.id} · v${record.version}` : `Create ${code}`}</h3>
      <p className="text-sm">{contract.instructions}</p>
      <label className="block text-sm">Request JSON
        <textarea rows={12} spellCheck={false} disabled={busy || stale} value={source}
          className="mt-2 block w-full rounded-lg border border-slate-500/50 bg-transparent p-3 font-mono text-xs"
          onChange={(event) => setSource(event.target.value)} />
      </label>
      {error && <p role="alert" className="text-sm text-red-400">{error}</p>}
      {result && <p role="status" className="text-sm">{result}</p>}
      <div className="flex gap-4">
        {stale ? <button type="button" onClick={() => { cancel?.(); void refresh(); }}>Reload latest</button>
          : <button type="submit" disabled={busy} className="rounded-lg bg-indigo-600 px-4 py-2 text-sm text-white">
              {busy ? 'Saving…' : record ? 'Save changes' : 'Create record'}
            </button>}
        {cancel && <button disabled={busy} type="button" onClick={cancel}>Cancel</button>}
      </div>
    </form>
  );
}
