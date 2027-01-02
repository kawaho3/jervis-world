import { useEffect, useRef, useState } from 'react';
import { platformFetch } from '../lib/api';

type Hold = { request_key: string; reserved: number; created_at: number };
type Snapshot = {
  budget_id: string;
  items: Hold[];
  consumed_tokens: number;
  held_tokens: number;
  unreserved_tokens: number;
  next_after: string | null;
};

export function measuredTokens(value: string, reserved: number): number | null {
  if (!/^(0|[1-9][0-9]*)$/.test(value)) return null;
  const count = Number(value);
  return Number.isSafeInteger(count) && count <= reserved ? count : null;
}

export function readSnapshot(data: unknown, budgetId: string): Snapshot {
  const page = data as Snapshot;
  if (!page || page.budget_id !== budgetId || !Array.isArray(page.items)
    || ![page.consumed_tokens, page.held_tokens, page.unreserved_tokens]
      .every(n => Number.isSafeInteger(n) && n >= 0)
    || !page.items.every(item => item && typeof item.request_key === 'string'
      && item.request_key.length > 0 && Number.isSafeInteger(item.reserved)
      && item.reserved > 0 && Number.isFinite(item.created_at))
    || (page.next_after !== null && (!page.next_after
      || page.items[page.items.length - 1]?.request_key !== page.next_after))) {
    throw new Error('The server returned an invalid budget snapshot.');
  }
  return page;
}

type Props = {
  endpoint: string;
  budgetId: string;
  token: string;
  close: () => void;
  refresh: () => Promise<void>;
};

export function BudgetReservations({ endpoint, budgetId, token, close, refresh }: Props) {
  const [page, setPage] = useState<Snapshot | null>(null);
  const [selected, setSelected] = useState<Hold | null>(null);
  const [value, setValue] = useState('');
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [message, setMessage] = useState('');
  const [query, setQuery] = useState<{ after: string | null }>({ after: null });
  const pending = useRef<AbortController | null>(null);
  const base = endpoint + '/' + encodeURIComponent(budgetId) + '/reservations';
  const tokens = selected ? measuredTokens(value, selected.reserved) : null;

  useEffect(() => {
    const controller = new AbortController();
    pending.current = controller;
    setBusy(true);
    setError('');
    setPage(null);
    setSelected(null);
    const headers = new Headers({ Authorization: 'Bearer ' + token.trim() });
    if (query.after) headers.set('X-Reservation-After', query.after);
    void (async () => {
      try {
        const response = await platformFetch(base + '/pending', {
          headers, signal: controller.signal, cache: 'no-store',
        });
        if (!response.ok) throw new Error(response.status === 403
          ? 'Writer access is required to reconcile holds.'
          : 'Could not load holds. HTTP ' + response.status);
        const next = readSnapshot(await response.json(), budgetId);
        if (!controller.signal.aborted) setPage(next);
      } catch (err) {
        if (!controller.signal.aborted) setError(err instanceof Error ? err.message : 'Could not load holds.');
      } finally {
        if (pending.current === controller) {
          pending.current = null;
          setBusy(false);
        }
      }
    })();
    return () => {
      controller.abort();
      pending.current?.abort();
      pending.current = null;
    };
  }, [base, token, budgetId, query]);

  async function settle() {
    if (pending.current || !selected || !confirmed || tokens === null) return;
    const controller = new AbortController();
    pending.current = controller;
    setBusy(true);
    setError('');
    setMessage('');
    try {
      const response = await platformFetch(base + '/settle', {
        method: 'POST', signal: controller.signal,
        headers: {
          Authorization: 'Bearer ' + token.trim(),
          'Content-Type': 'application/json',
          'Idempotency-Key': selected.request_key,
        },
        body: JSON.stringify({ tokens }),
      });
      if (controller.signal.aborted) return;
      if (!response.ok) {
        setError(response.status === 409 ? 'The settlement conflicts with existing usage. Refresh holds.'
          : 'Settlement rejected. HTTP ' + response.status);
        return;
      }
      const receipt = await response.json();
      if (controller.signal.aborted) return;
      if (receipt.budget_id !== budgetId || receipt.request_key !== selected.request_key
        || receipt.measured !== tokens) throw new Error('Invalid receipt');
      setMessage(tokens === 0 ? 'Unused hold released.' : 'Recorded ' + tokens + ' tokens.');
      setSelected(null);
      setQuery({ after: null });
      await refresh();
    } catch {
      if (!controller.signal.aborted) setError('Settlement outcome unknown. Refresh holds and check usage before retrying.');
    } finally {
      if (pending.current === controller) {
        pending.current = null;
        setBusy(false);
        setConfirmed(false);
      }
    }
  }

  return (
    <section aria-label="Budget reservations" className="rounded-xl border border-slate-500/40 p-4 space-y-3 text-sm">
      <div className="flex flex-wrap items-center gap-4">
        <h3 className="font-semibold">Outstanding holds</h3>
        <button type="button" disabled={busy} onClick={() => setQuery({ after: null })}>Refresh holds</button>
        <button type="button" className="ml-auto" onClick={close}>Close holds</button>
      </div>
      <p className="font-mono text-xs break-all">{budgetId}</p>
      {error && <p role="alert" className="text-red-500">{error}</p>}
      {message && <p role="status">{message}</p>}
      {busy && <p role="status">Updating holds…</p>}
      {page && <>
        <p>{page.consumed_tokens} used · {page.held_tokens} held · {page.unreserved_tokens} unreserved</p>
        {page.items.length === 0 && <p>No outstanding holds on this page.</p>}
        {page.items.map(item => (
          <div className="flex flex-wrap items-center gap-3" key={item.request_key}>
            <code className="break-all text-xs">{item.request_key}</code>
            <time>{new Date(item.created_at * 1000).toLocaleString()}</time>
            <span>{item.reserved} tokens</span>
            <button type="button" className="underline" disabled={busy} onClick={() => {
              setSelected(item); setConfirmed(false); setValue(''); setMessage(''); setError('');
            }}>Reconcile</button>
          </div>
        ))}
        {page.next_after && <button type="button" disabled={busy}
          onClick={() => setQuery({ after: page.next_after })}>Next holds</button>}
      </>}
      {selected && <form className="space-y-3" onSubmit={e => { e.preventDefault(); void settle(); }}>
        <p className="break-all">Verify usage for <code>{selected.request_key}</code> before settling. Zero releases the full hold.</p>
        <label className="block">Measured tokens
          <input type="text" inputMode="numeric" className="mx-2 rounded border p-1" value={value}
            disabled={busy} onChange={e => { setValue(e.target.value); setConfirmed(false); }} />
        </label>
        {value && tokens === null && <p role="alert">Enter a whole number from 0 to {selected.reserved}.</p>}
        <label className="block">
          <input type="checkbox" disabled={busy} checked={confirmed} onChange={e => setConfirmed(e.target.checked)} />
          {' '}I verified usage with the provider
        </label>
        <button type="submit" disabled={busy || tokens === null || !confirmed}
          className="rounded bg-indigo-600 px-3 py-2 text-white disabled:opacity-50">
          {tokens === 0 ? 'Release unused hold' : 'Settle usage'}
        </button>
      </form>}
    </section>
  );
}
