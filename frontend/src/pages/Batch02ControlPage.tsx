import { contractFor, FeatureRequestEditor } from './FeatureRequestEditor';
import { platformFetch } from '../lib/api';
import {
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type FormEvent,
  type KeyboardEvent,
} from 'react';
import {
  Activity,
  AlertCircle,
  Box,
  CheckCircle2,
  Eye,
  EyeOff,
  KeyRound,
  Loader2,
  Lock,
  Pencil,
  Plus,
  RefreshCw,
  Route,
  Search,
  Server,
  Trash2,
  X,
} from 'lucide-react';

type Batch02FeatureCode = 'R38-F06' | 'R38-F07' | 'R38-F08' | 'R38-F09' | 'R38-F10';

type RecordStatus = 'active' | 'draft' | 'paused' | 'archived';

interface FeatureDefinition {
  code: Batch02FeatureCode;
  label: string;
  shortTitle: string;
  description: string;
  endpoint: string;
  defaultConfig: Record<string, unknown>;
}

interface ControlRecord {
  id: string;
  name: string;
  status: string;
  description: string;
  version: number;
  config: Record<string, unknown>;
  created_at?: string;
  updated_at?: string;
}

interface HealthState {
  status: 'idle' | 'checking' | 'healthy' | 'degraded' | 'unavailable';
  detail: string;
  checkedAt?: string;
}

interface ApiErrorState {
  status: number | null;
  code?: string;
  detail: string;
  isConflict: boolean;
}

interface FormDraft {
  name: string;
  status: RecordStatus;
  description: string;
  configText: string;
  expectedVersion: number;
}

const SESSION_STORAGE_TOKEN_KEY = 'jervis_world_batch02_api_token';

const STATUS_OPTIONS: readonly RecordStatus[] = ['active', 'draft', 'paused', 'archived'];

const FEATURES: readonly FeatureDefinition[] = [
  {
    code: 'R38-F06',
    label: 'Hybrid Burst',
    shortTitle: 'Local vLLM / Ollama Cloud Hybrid Burst',
    description:
      'Configure local GPU routing thresholds, queue depth triggers, and cloud burst fallback targets.',
    endpoint: '/api/v2/jervis_world/local-vllm-ollama-cloud-hybrid-burst',
    defaultConfig: {
      local_engine: 'vllm',
      fallback_engine: 'ollama_cloud',
      burst_queue_threshold: 16,
      max_latency_ms: 3000,
    },
  },
  {
    code: 'R38-F07',
    label: 'OpenAI Proxy & OTel',
    shortTitle: 'OpenAI-Compatible Proxy & OpenTelemetry Tracing',
    description:
      'Manage OpenAI-compatible proxy routes, span sampling rates, and OTel exporter endpoints.',
    endpoint: '/api/v2/jervis_world/openai-compatible-proxy-otel-tracing',
    defaultConfig: {
      api_compatibility: 'openai_v1',
      otel_sampling_ratio: 0.25,
      export_protocol: 'otlp_http',
    },
  },
  {
    code: 'R38-F08',
    label: 'Sandbox Runner',
    shortTitle: 'Policy-Governed Agent Sandbox Runner',
    description:
      'Define container isolation limits, syscall allowlists, network egress policies, and execution timeouts.',
    endpoint: '/api/v2/jervis_world/policy-governed-agent-sandbox-runner',
    defaultConfig: {
      isolation_profile: 'strict',
      network_egress: 'deny_all',
      timeout_seconds: 60,
      memory_limit_mb: 512,
    },
  },
  {
    code: 'R38-F09',
    label: 'ReBAC & Isolation',
    shortTitle: 'R22 AuthZed ReBAC Tenant Isolation',
    description:
      'Control AuthZed relation check policies, schema consistency tokens, and strict tenant boundary enforcement.',
    endpoint: '/api/v2/jervis_world/r22-authzed-rebac-tenant-isolation',
    defaultConfig: {
      consistency_mode: 'at_least_as_fresh',
      enforce_tenant_boundary: true,
      fail_closed: true,
    },
  },
  {
    code: 'R38-F10',
    label: 'Unified Router & DLP',
    shortTitle: 'R38 Unified AI Router & DLP Guardrails',
    description:
      'Orchestrate unified model routing policies paired with real-time DLP scanning and redaction actions.',
    endpoint: '/api/v2/jervis_world/r38-unified-ai-router-dlp-guardrails',
    defaultConfig: {
      routing_mode: 'unified_cost_latency',
      dlp_action: 'redact_and_audit',
      block_high_severity: true,
    },
  },
] as const;

function renderFeatureIcon(code: Batch02FeatureCode) {
  switch (code) {
    case 'R38-F06':
      return <Server size={15} aria-hidden="true" />;
    case 'R38-F07':
      return <Activity size={15} aria-hidden="true" />;
    case 'R38-F08':
      return <Box size={15} aria-hidden="true" />;
    case 'R38-F09':
      return <Lock size={15} aria-hidden="true" />;
    case 'R38-F10':
      return <Route size={15} aria-hidden="true" />;
  }
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function normalizeStatus(raw: unknown): RecordStatus {
  if (typeof raw === 'string') {
    const lower = raw.toLowerCase();
    if (lower === 'active' || lower === 'draft' || lower === 'paused' || lower === 'archived') {
      return lower;
    }
  }
  return 'active';
}

function parseControlRecord(raw: unknown): ControlRecord | null {
  if (!isPlainObject(raw)) {
    return null;
  }

  const rawId = raw.id;
  const id =
    typeof rawId === 'string' && rawId.trim().length > 0
      ? rawId
      : typeof rawId === 'number'
        ? String(rawId)
        : '';

  if (!id) {
    return null;
  }

  const name =
    typeof raw.name === 'string' && raw.name.trim().length > 0
      ? raw.name
      : typeof raw.title === 'string' && raw.title.trim().length > 0
        ? raw.title
        : id;

  const status = typeof raw.status === 'string' ? raw.status : 'active';
  const description = typeof raw.description === 'string' ? raw.description : '';
  const version =
    typeof raw.version === 'number' && Number.isFinite(raw.version) ? raw.version : 1;

  const config = isPlainObject(raw.config)
    ? raw.config
    : isPlainObject(raw.payload)
      ? raw.payload
      : isPlainObject(raw.metadata)
        ? raw.metadata
        : {};

  const created_at = typeof raw.created_at === 'string' ? raw.created_at : undefined;
  const updated_at = typeof raw.updated_at === 'string' ? raw.updated_at : undefined;

  return {
    id,
    name,
    status,
    description,
    version,
    config,
    created_at,
    updated_at,
  };
}

function extractRecordList(payload: unknown): ControlRecord[] {
  let candidateList: unknown[] = [];
  if (Array.isArray(payload)) {
    candidateList = payload;
  } else if (isPlainObject(payload)) {
    if (Array.isArray(payload.items)) {
      candidateList = payload.items;
    } else if (Array.isArray(payload.data)) {
      candidateList = payload.data;
    } else if (Array.isArray(payload.records)) {
      candidateList = payload.records;
    } else if (Array.isArray(payload.results)) {
      candidateList = payload.results;
    }
  }

  const parsed: ControlRecord[] = [];
  for (const item of candidateList) {
    const record = parseControlRecord(item);
    if (record) {
      parsed.push(record);
    }
  }
  return parsed;
}

async function parseErrorResponse(response: Response): Promise<ApiErrorState> {
  const status = response.status;
  let code: string | undefined;
  let detail = response.statusText || 'Request failed';

  try {
    const contentType = response.headers.get('content-type') ?? '';
    if (contentType.includes('application/json')) {
      const body: unknown = await response.json();
      if (isPlainObject(body)) {
        if (typeof body.code === 'string') {
          code = body.code;
        }
        if (typeof body.detail === 'string') {
          detail = body.detail;
        } else if (typeof body.message === 'string') {
          detail = body.message;
        } else if (typeof body.error === 'string') {
          detail = body.error;
        } else if (isPlainObject(body.error)) {
          if (typeof body.error.code === 'string') {
            code = body.error.code;
          }
          if (typeof body.error.message === 'string') {
            detail = body.error.message;
          }
        }
      }
    } else {
      const text = (await response.text()).trim();
      if (text.length > 0) {
        detail = text.slice(0, 300);
      }
    }
  } catch {
    // Keep HTTP status text when response body cannot be parsed.
  }

  return {
    status,
    code,
    detail,
    isConflict: status === 409,
  };
}

function buildAuthHeaders(token: string, extra?: Record<string, string>): HeadersInit {
  const headers: Record<string, string> = {
    Accept: 'application/json',
    ...extra,
  };

  const trimmed = token.trim();
  if (trimmed.length > 0) {
    headers.Authorization = `Bearer ${trimmed}`;
  }

  return headers;
}

function formatTimestamp(value?: string): string {
  if (!value) return '—';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function readInitialToken(): string {
  if (typeof window === 'undefined') return '';
  try {
    return window.sessionStorage.getItem(SESSION_STORAGE_TOKEN_KEY) ?? '';
  } catch {
    return '';
  }
}

export function Batch02ControlPage() {
  const tokenInputId = useId();
  const persistToggleId = useId();
  const searchInputId = useId();
  const nameInputId = useId();
  const statusInputId = useId();
  const descriptionInputId = useId();
  const configInputId = useId();

  const [activeCode, setActiveCode] = useState<Batch02FeatureCode>('R38-F06');
  const [apiToken, setApiToken] = useState<string>(() => readInitialToken());
  const [showToken, setShowToken] = useState(false);
  const [persistInSession, setPersistInSession] = useState<boolean>(
    () => readInitialToken().length > 0,
  );

  const [records, setRecords] = useState<ControlRecord[]>([]);
  const [loading, setLoading] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);

  const [health, setHealth] = useState<HealthState>({ status: 'idle', detail: 'Not checked yet' });
  const [error, setError] = useState<ApiErrorState | null>(null);
  const [successMessage, setSuccessMessage] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState('');

  const [editorMode, setEditorMode] = useState<'closed' | 'create' | 'edit'>('closed');
  const [editingRecordId, setEditingRecordId] = useState<string | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [formDraft, setFormDraft] = useState<FormDraft>(() => ({
    name: '',
    status: 'active',
    description: '',
    configText: JSON.stringify(FEATURES[0].defaultConfig, null, 2),
    expectedVersion: 1,
  }));

  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const activeRequestRef = useRef(0);

  const activeFeature = useMemo<FeatureDefinition>(() => {
    return FEATURES.find((feature) => feature.code === activeCode) ?? FEATURES[0];
  }, [activeCode]);

  const nativeContract = contractFor(activeFeature.code);

  const filteredRecords = useMemo(() => {
    const query = searchQuery.trim().toLowerCase();
    if (!query) return records;
    return records.filter((record) => {
      return (
        record.name.toLowerCase().includes(query) ||
        record.id.toLowerCase().includes(query) ||
        record.status.toLowerCase().includes(query) ||
        record.description.toLowerCase().includes(query)
      );
    });
  }, [records, searchQuery]);

  useEffect(() => {
    if (typeof window === 'undefined') return;
    try {
      if (persistInSession && apiToken.trim().length > 0) {
        window.sessionStorage.setItem(SESSION_STORAGE_TOKEN_KEY, apiToken.trim());
      } else {
        window.sessionStorage.removeItem(SESSION_STORAGE_TOKEN_KEY);
      }
    } catch {
      // Ignore storage access errors in restricted browser contexts.
    }
  }, [apiToken, persistInSession]);

  const fetchHealth = useCallback(
    async (feature: FeatureDefinition, requestId: number) => {
      setHealth({ status: 'checking', detail: 'Checking endpoint health…' });
      try {
        const response = await platformFetch(`${feature.endpoint}/health`, {
          method: 'GET',
          headers: buildAuthHeaders(apiToken),
        });
        if (requestId !== activeRequestRef.current) return;

        const checkedAt = new Date().toLocaleTimeString(undefined, {
          hour: '2-digit',
          minute: '2-digit',
          second: '2-digit',
        });

        if (!response.ok) {
          setHealth({
            status: 'degraded',
            detail: `HTTP ${response.status} ${response.statusText}`,
            checkedAt,
          });
          return;
        }

        let healthText = 'ok';
        try {
          const body: unknown = await response.json();
          if (isPlainObject(body) && typeof body.status === 'string') {
            healthText = body.status.toLowerCase();
          }
        } catch {
          healthText = 'ok';
        }

        const isHealthy = healthText === 'ok' || healthText === 'healthy' || healthText === 'up';
        setHealth({
          status: isHealthy ? 'healthy' : 'degraded',
          detail: healthText,
          checkedAt,
        });
      } catch (err) {
        if (requestId !== activeRequestRef.current) return;
        setHealth({
          status: 'unavailable',
          detail: err instanceof Error ? err.message : 'Network error',
        });
      }
    },
    [apiToken],
  );

  const loadRecords = useCallback(
    async (feature: FeatureDefinition = activeFeature) => {
      const requestId = activeRequestRef.current + 1;
      activeRequestRef.current = requestId;

      setLoading(true);
      setError(null);
      setConfirmDeleteId(null);

      void fetchHealth(feature, requestId);

      try {
        const response = await platformFetch(feature.endpoint, {
          method: 'GET',
          headers: buildAuthHeaders(apiToken),
        });
        if (requestId !== activeRequestRef.current) return;

        if (!response.ok) {
          const parsedError = await parseErrorResponse(response);
          setError(parsedError);
          setRecords([]);
          return;
        }

        const payload: unknown = await response.json();
        if (requestId !== activeRequestRef.current) return;

        setRecords(extractRecordList(payload));
      } catch (err) {
        if (requestId !== activeRequestRef.current) return;
        setError({
          status: null,
          detail: err instanceof Error ? err.message : 'Failed to fetch records',
          isConflict: false,
        });
        setRecords([]);
      } finally {
        if (requestId === activeRequestRef.current) {
          setLoading(false);
        }
      }
    },
    [activeFeature, apiToken, fetchHealth],
  );

  useEffect(() => {
    void loadRecords(activeFeature);
  }, [activeFeature, loadRecords]);

  const openCreateForm = () => {
    setFormError(null);
    setError(null);
    setSuccessMessage(null);
    setEditingRecordId(null);
    setFormDraft({
      name: '',
      status: 'active',
      description: '',
      configText: JSON.stringify(activeFeature.defaultConfig, null, 2),
      expectedVersion: 1,
    });
    setEditorMode('create');
  };

  const openEditForm = (record: ControlRecord) => {
    setFormError(null);
    setError(null);
    setSuccessMessage(null);
    setConfirmDeleteId(null);
    setEditingRecordId(record.id);
    setFormDraft({
      name: record.name,
      status: normalizeStatus(record.status),
      description: record.description,
      configText: JSON.stringify(record.config, null, 2),
      expectedVersion: record.version,
    });
    setEditorMode('edit');
  };

  const closeEditor = () => {
    setEditorMode('closed');
    setEditingRecordId(null);
    setFormError(null);
  };

  const handleTabSelect = (code: Batch02FeatureCode) => {
    if (code === activeCode) return;
    setActiveCode(code);
    setSearchQuery('');
    setSuccessMessage(null);
    setError(null);
    closeEditor();
  };

  const handleTabKeyDown = (event: KeyboardEvent<HTMLButtonElement>, index: number) => {
    let nextIndex: number | null = null;
    if (event.key === 'ArrowRight') {
      nextIndex = (index + 1) % FEATURES.length;
    } else if (event.key === 'ArrowLeft') {
      nextIndex = (index - 1 + FEATURES.length) % FEATURES.length;
    } else if (event.key === 'Home') {
      nextIndex = 0;
    } else if (event.key === 'End') {
      nextIndex = FEATURES.length - 1;
    }

    if (nextIndex !== null) {
      event.preventDefault();
      const targetFeature = FEATURES[nextIndex];
      handleTabSelect(targetFeature.code);
      tabRefs.current[nextIndex]?.focus();
    }
  };

  const handleSubmitForm = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setFormError(null);
    setError(null);
    setSuccessMessage(null);

    const trimmedName = formDraft.name.trim();
    if (!trimmedName) {
      setFormError('Name is required.');
      return;
    }

    let parsedConfig: Record<string, unknown>;
    try {
      const parsed: unknown = JSON.parse(formDraft.configText.trim() || '{}');
      if (!isPlainObject(parsed)) {
        setFormError('Configuration must be a valid JSON object.');
        return;
      }
      parsedConfig = parsed;
    } catch {
      setFormError('Configuration contains invalid JSON syntax.');
      return;
    }

    setSubmitting(true);

    try {
      if (editorMode === 'create') {
        const idempotencyKey = crypto.randomUUID();
        const response = await platformFetch(activeFeature.endpoint, {
          method: 'POST',
          headers: buildAuthHeaders(apiToken, {
            'Content-Type': 'application/json',
            'Idempotency-Key': idempotencyKey,
          }),
          body: JSON.stringify({
            name: trimmedName,
            status: formDraft.status,
            description: formDraft.description.trim(),
            config: parsedConfig,
          }),
        });

        if (!response.ok) {
          setError(await parseErrorResponse(response));
          return;
        }

        closeEditor();
        setSuccessMessage(
          `Created "${trimmedName}" in ${activeFeature.code} ${activeFeature.label}.`,
        );
        await loadRecords(activeFeature);
      } else if (editorMode === 'edit' && editingRecordId) {
        const response = await platformFetch(
          `${activeFeature.endpoint}/${encodeURIComponent(editingRecordId)}`,
          {
            method: 'PUT',
            headers: buildAuthHeaders(apiToken, {
              'Content-Type': 'application/json',
            }),
            body: JSON.stringify({
              name: trimmedName,
              status: formDraft.status,
              description: formDraft.description.trim(),
              config: parsedConfig,
              expected_version: formDraft.expectedVersion,
            }),
          },
        );

        if (!response.ok) {
          const parsedError = await parseErrorResponse(response);
          setError(parsedError);
          return;
        }

        closeEditor();
        setSuccessMessage(
          `Updated "${trimmedName}" (from v${formDraft.expectedVersion}) in ${activeFeature.code}.`,
        );
        await loadRecords(activeFeature);
      }
    } catch (err) {
      setError({
        status: null,
        detail: err instanceof Error ? err.message : 'Request failed',
        isConflict: false,
      });
    } finally {
      setSubmitting(false);
    }
  };

  const handleConfirmDelete = async (record: ControlRecord) => {
    setDeletingId(record.id);
    setError(null);
    setSuccessMessage(null);

    try {
      const response = await platformFetch(`${activeFeature.endpoint}/${encodeURIComponent(record.id)}`, {
        method: 'DELETE',
        headers: buildAuthHeaders(apiToken),
      });

      if (!response.ok) {
        setError(await parseErrorResponse(response));
        return;
      }

      setConfirmDeleteId(null);
      if (editingRecordId === record.id) {
        closeEditor();
      }
      setSuccessMessage(`Deleted "${record.name}" (${record.id}) from ${activeFeature.code}.`);
      await loadRecords(activeFeature);
    } catch (err) {
      setError({
        status: null,
        detail: err instanceof Error ? err.message : 'Delete request failed',
        isConflict: false,
      });
    } finally {
      setDeletingId(null);
    }
  };

  const handleClearToken = () => {
    setApiToken('');
    setPersistInSession(false);
    try {
      window.sessionStorage.removeItem(SESSION_STORAGE_TOKEN_KEY);
    } catch {
      // Ignore storage access errors.
    }
  };

  const healthBadgeStyle = (() => {
    switch (health.status) {
      case 'healthy':
        return {
          background: 'color-mix(in srgb, var(--color-success) 14%, transparent)',
          color: 'var(--color-success)',
          border: '1px solid color-mix(in srgb, var(--color-success) 35%, transparent)',
        };
      case 'degraded':
      case 'unavailable':
        return {
          background: 'color-mix(in srgb, var(--color-error) 14%, transparent)',
          color: 'var(--color-error)',
          border: '1px solid color-mix(in srgb, var(--color-error) 35%, transparent)',
        };
      default:
        return {
          background: 'var(--color-bg-secondary)',
          color: 'var(--color-text-secondary)',
          border: '1px solid var(--color-border)',
        };
    }
  })();

  const statusBadgeColor = (status: string): string => {
    switch (status.toLowerCase()) {
      case 'active':
        return 'var(--color-success)';
      case 'paused':
        return 'var(--color-warning)';
      case 'archived':
        return 'var(--color-text-tertiary)';
      default:
        return 'var(--color-accent)';
    }
  };

  return (
    <div className="flex-1 flex flex-col overflow-y-auto px-4 sm:px-6 py-8">
      <div className="max-w-6xl mx-auto w-full space-y-6">
        {/* Page Header */}
        <header className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
          <div>
            <h1 className="text-xl font-semibold tracking-tight" style={{ color: 'var(--color-text)' }}>
              Batch 02 Control Plane
            </h1>
            <p className="text-sm mt-1" style={{ color: 'var(--color-text-secondary)' }}>
              Mounted CRUD console for R38-F06 through R38-F10 covering hybrid burst, OTel proxy,
              sandbox runner, ReBAC isolation, and unified router guardrails.
            </p>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <span
              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-medium"
              style={healthBadgeStyle}
              aria-live="polite"
              title={
                health.checkedAt ? `${health.detail} (checked ${health.checkedAt})` : health.detail
              }
            >
              {health.status === 'checking' ? (
                <Loader2 size={12} className="animate-spin" aria-hidden="true" />
              ) : (
                <span
                  className="inline-block w-1.5 h-1.5 rounded-full"
                  style={{ background: 'currentColor' }}
                  aria-hidden="true"
                />
              )}
              {health.status === 'healthy'
                ? 'Healthy'
                : health.status === 'degraded'
                  ? 'Degraded'
                  : health.status === 'unavailable'
                    ? 'Unavailable'
                    : health.status === 'checking'
                      ? 'Checking…'
                      : 'Idle'}
            </span>
            <button
              type="button"
              onClick={() => void loadRecords(activeFeature)}
              disabled={loading}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium transition-colors cursor-pointer disabled:opacity-50"
              style={{
                background: 'var(--color-bg-secondary)',
                color: 'var(--color-text)',
                border: '1px solid var(--color-border)',
              }}
            >
              <RefreshCw size={13} className={loading ? 'animate-spin' : ''} aria-hidden="true" />
              Refresh
            </button>
            <button
              type="button"
              onClick={openCreateForm}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium transition-colors cursor-pointer"
              style={{
                background: 'var(--color-accent)',
                color: '#ffffff',
                border: '1px solid var(--color-accent)',
              }}
            >
              <Plus size={13} aria-hidden="true" />
              New Record
            </button>
          </div>
        </header>

        {/* Credential Bar */}
        <section
          aria-label="API credentials"
          className="rounded-xl p-4 flex flex-col lg:flex-row lg:items-center gap-3"
          style={{
            background: 'var(--color-bg-secondary)',
            border: '1px solid var(--color-border)',
          }}
        >
          <div className="flex items-center gap-2 shrink-0">
            <KeyRound size={15} style={{ color: 'var(--color-text-secondary)' }} aria-hidden="true" />
            <label
              htmlFor={tokenInputId}
              className="text-xs font-medium whitespace-nowrap"
              style={{ color: 'var(--color-text)' }}
            >
              API Bearer Token
            </label>
          </div>
          <div className="flex-1 flex items-center gap-2">
            <div className="relative flex-1">
              <input
                id={tokenInputId}
                type={showToken ? 'text' : 'password'}
                value={apiToken}
                onChange={(event) => setApiToken(event.target.value)}
                placeholder="Paste platform bearer token"
                autoComplete="off"
                spellCheck={false}
                className="w-full rounded-lg px-3 py-1.5 pr-9 text-xs font-mono outline-none"
                style={{
                  background: 'var(--color-bg)',
                  color: 'var(--color-text)',
                  border: '1px solid var(--color-border)',
                }}
              />
              <button
                type="button"
                onClick={() => setShowToken((prev) => !prev)}
                aria-label={showToken ? 'Hide API token' : 'Show API token'}
                className="absolute right-2 top-1/2 -translate-y-1/2 p-0.5 cursor-pointer"
                style={{ color: 'var(--color-text-secondary)' }}
              >
                {showToken ? <EyeOff size={13} aria-hidden="true" /> : <Eye size={13} aria-hidden="true" />}
              </button>
            </div>
            {apiToken.length > 0 && (
              <button
                type="button"
                onClick={handleClearToken}
                className="px-2.5 py-1.5 rounded-lg text-xs cursor-pointer"
                style={{
                  background: 'var(--color-bg)',
                  color: 'var(--color-text-secondary)',
                  border: '1px solid var(--color-border)',
                }}
              >
                Clear
              </button>
            )}
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <input
              id={persistToggleId}
              type="checkbox"
              checked={persistInSession}
              onChange={(event) => setPersistInSession(event.target.checked)}
              className="rounded cursor-pointer"
            />
            <label
              htmlFor={persistToggleId}
              className="text-xs cursor-pointer select-none"
              style={{ color: 'var(--color-text-secondary)' }}
            >
              Keep in sessionStorage
            </label>
          </div>
        </section>

        {/* Feature Tab Switcher */}
        <div
          role="tablist"
          aria-label="Batch 02 control plane features"
          className="flex flex-wrap gap-2 pb-1"
          style={{ borderBottom: '1px solid var(--color-border)' }}
        >
          {FEATURES.map((feature, index) => {
            const isSelected = feature.code === activeCode;
            return (
              <button
                key={feature.code}
                ref={(element) => {
                  tabRefs.current[index] = element;
                }}
                type="button"
                role="tab"
                id={`tab-${feature.code}`}
                aria-selected={isSelected}
                aria-controls={`panel-${feature.code}`}
                tabIndex={isSelected ? 0 : -1}
                onClick={() => handleTabSelect(feature.code)}
                onKeyDown={(event) => handleTabKeyDown(event, index)}
                className="inline-flex items-center gap-2 px-3 py-2 rounded-t-lg text-xs font-medium transition-colors cursor-pointer"
                style={
                  isSelected
                    ? {
                        background: 'var(--color-bg-secondary)',
                        color: 'var(--color-text)',
                        borderTop: '2px solid var(--color-accent)',
                        borderLeft: '1px solid var(--color-border)',
                        borderRight: '1px solid var(--color-border)',
                      }
                    : {
                        background: 'transparent',
                        color: 'var(--color-text-secondary)',
                        borderTop: '2px solid transparent',
                        borderLeft: '1px solid transparent',
                        borderRight: '1px solid transparent',
                      }
                }
              >
                {renderFeatureIcon(feature.code)}
                <span className="font-mono text-[10px] opacity-80">{feature.code}</span>
                <span>{feature.label}</span>
              </button>
            );
          })}
        </div>

        {/* Active Tab Panel */}
        <section
          role="tabpanel"
          id={`panel-${activeFeature.code}`}
          aria-labelledby={`tab-${activeFeature.code}`}
          className="space-y-4"
        >
          {/* Active Feature Metadata & Search */}
          <div className="flex flex-col md:flex-row md:items-end md:justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold" style={{ color: 'var(--color-text)' }}>
                {activeFeature.shortTitle}
              </h2>
              <p className="text-xs mt-1" style={{ color: 'var(--color-text-secondary)' }}>
                {activeFeature.description}
              </p>
              <p className="text-[11px] font-mono mt-1" style={{ color: 'var(--color-text-tertiary)' }}>
                {activeFeature.endpoint}
              </p>
            </div>
            <div className="relative w-full md:w-64">
              <label htmlFor={searchInputId} className="sr-only">
                Filter records
              </label>
              <Search
                size={13}
                aria-hidden="true"
                className="absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
                style={{ color: 'var(--color-text-tertiary)' }}
              />
              <input
                id={searchInputId}
                type="search"
                value={searchQuery}
                onChange={(event) => setSearchQuery(event.target.value)}
                placeholder="Filter by name, ID, or status…"
                className="w-full rounded-lg pl-8 pr-3 py-1.5 text-xs outline-none"
                style={{
                  background: 'var(--color-bg-secondary)',
                  color: 'var(--color-text)',
                  border: '1px solid var(--color-border)',
                }}
              />
            </div>
          </div>

          {/* Success Banner */}
          {successMessage && (
            <div
              role="status"
              aria-live="polite"
              className="rounded-lg px-3.5 py-2.5 flex items-center justify-between gap-3 text-xs"
              style={{
                background: 'color-mix(in srgb, var(--color-success) 12%, transparent)',
                color: 'var(--color-success)',
                border: '1px solid color-mix(in srgb, var(--color-success) 35%, transparent)',
              }}
            >
              <div className="flex items-center gap-2">
                <CheckCircle2 size={14} aria-hidden="true" />
                <span>{successMessage}</span>
              </div>
              <button
                type="button"
                onClick={() => setSuccessMessage(null)}
                aria-label="Dismiss status message"
                className="p-0.5 cursor-pointer"
              >
                <X size={13} aria-hidden="true" />
              </button>
            </div>
          )}

          {/* Error Banner */}
          {error && (
            <div
              role="alert"
              className="rounded-lg px-3.5 py-3 flex items-start justify-between gap-3 text-xs"
              style={{
                background: error.isConflict
                  ? 'color-mix(in srgb, var(--color-warning) 14%, transparent)'
                  : 'color-mix(in srgb, var(--color-error) 12%, transparent)',
                color: error.isConflict ? 'var(--color-warning)' : 'var(--color-error)',
                border: error.isConflict
                  ? '1px solid color-mix(in srgb, var(--color-warning) 40%, transparent)'
                  : '1px solid color-mix(in srgb, var(--color-error) 35%, transparent)',
              }}
            >
              <div className="flex items-start gap-2">
                <AlertCircle size={15} className="shrink-0 mt-0.5" aria-hidden="true" />
                <div className="space-y-1">
                  <div className="font-semibold">
                    {error.isConflict
                      ? 'Version Conflict (HTTP 409) — Record Modified Concurrently'
                      : `Request Failed${error.status ? ` (HTTP ${error.status})` : ''}`}
                    {error.code ? ` · ${error.code}` : ''}
                  </div>
                  <p className="opacity-90">{error.detail}</p>
                  {error.isConflict && (
                    <button
                      type="button"
                      onClick={() => void loadRecords(activeFeature)}
                      className="inline-flex items-center gap-1 underline font-medium cursor-pointer mt-1"
                    >
                      <RefreshCw size={11} aria-hidden="true" />
                      Reload latest records and retry edit
                    </button>
                  )}
                </div>
              </div>
              <button
                type="button"
                onClick={() => setError(null)}
                aria-label="Dismiss error banner"
                className="p-0.5 cursor-pointer shrink-0"
              >
                <X size={13} aria-hidden="true" />
              </button>
            </div>
          )}

          {/* Create / Edit Form */}
          {editorMode !== 'closed' && (
            nativeContract ? (
              <FeatureRequestEditor
                code={activeFeature.code} endpoint={activeFeature.endpoint}
                token={apiToken} contract={nativeContract} cancel={closeEditor}
                record={editingRecordId ? { id: editingRecordId, version: formDraft.expectedVersion } : undefined}
                refresh={() => loadRecords(activeFeature)}
              />
            ) : <form
              onSubmit={(event) => void handleSubmitForm(event)}
              className="rounded-xl p-4 sm:p-5 space-y-4"
              style={{
                background: 'var(--color-bg-secondary)',
                border: '1px solid var(--color-border)',
              }}
              aria-label={editorMode === 'create' ? 'Create record form' : 'Edit record form'}
            >
              <div className="flex items-center justify-between gap-2">
                <div>
                  <h3 className="text-sm font-semibold" style={{ color: 'var(--color-text)' }}>
                    {editorMode === 'create'
                      ? `Create ${activeFeature.code} Record`
                      : `Edit ${editingRecordId ?? ''} (expected_version: ${formDraft.expectedVersion})`}
                  </h3>
                  <p className="text-[11px] mt-0.5" style={{ color: 'var(--color-text-secondary)' }}>
                    {editorMode === 'create'
                      ? 'Sends POST with an auto-generated Idempotency-Key header via crypto.randomUUID().'
                      : 'Sends PUT with expected_version for optimistic locking.'}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={closeEditor}
                  aria-label="Close form"
                  className="p-1 rounded-md cursor-pointer"
                  style={{ color: 'var(--color-text-secondary)' }}
                >
                  <X size={15} aria-hidden="true" />
                </button>
              </div>

              {formError && (
                <div
                  role="alert"
                  className="rounded-lg px-3 py-2 text-xs flex items-center gap-2"
                  style={{
                    background: 'color-mix(in srgb, var(--color-error) 12%, transparent)',
                    color: 'var(--color-error)',
                    border: '1px solid color-mix(in srgb, var(--color-error) 35%, transparent)',
                  }}
                >
                  <AlertCircle size={13} aria-hidden="true" />
                  <span>{formError}</span>
                </div>
              )}

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div className="sm:col-span-2 space-y-1">
                  <label
                    htmlFor={nameInputId}
                    className="block text-xs font-medium"
                    style={{ color: 'var(--color-text)' }}
                  >
                    Name <span aria-hidden="true">*</span>
                  </label>
                  <input
                    id={nameInputId}
                    type="text"
                    required
                    value={formDraft.name}
                    onChange={(event) =>
                      setFormDraft((prev) => ({ ...prev, name: event.target.value }))
                    }
                    placeholder="e.g., prod-hybrid-burst-primary"
                    className="w-full rounded-lg px-3 py-1.5 text-xs outline-none"
                    style={{
                      background: 'var(--color-bg)',
                      color: 'var(--color-text)',
                      border: '1px solid var(--color-border)',
                    }}
                  />
                </div>
                <div className="space-y-1">
                  <label
                    htmlFor={statusInputId}
                    className="block text-xs font-medium"
                    style={{ color: 'var(--color-text)' }}
                  >
                    Status
                  </label>
                  <select
                    id={statusInputId}
                    value={formDraft.status}
                    onChange={(event) =>
                      setFormDraft((prev) => ({
                        ...prev,
                        status: normalizeStatus(event.target.value),
                      }))
                    }
                    className="w-full rounded-lg px-3 py-1.5 text-xs outline-none"
                    style={{
                      background: 'var(--color-bg)',
                      color: 'var(--color-text)',
                      border: '1px solid var(--color-border)',
                    }}
                  >
                    {STATUS_OPTIONS.map((option) => (
                      <option key={option} value={option}>
                        {option}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div className="space-y-1">
                <label
                  htmlFor={descriptionInputId}
                  className="block text-xs font-medium"
                  style={{ color: 'var(--color-text)' }}
                >
                  Description
                </label>
                <input
                  id={descriptionInputId}
                  type="text"
                  value={formDraft.description}
                  onChange={(event) =>
                    setFormDraft((prev) => ({ ...prev, description: event.target.value }))
                  }
                  placeholder="Optional summary of this policy or route configuration"
                  className="w-full rounded-lg px-3 py-1.5 text-xs outline-none"
                  style={{
                    background: 'var(--color-bg)',
                    color: 'var(--color-text)',
                    border: '1px solid var(--color-border)',
                  }}
                />
              </div>

              <div className="space-y-1">
                <label
                  htmlFor={configInputId}
                  className="block text-xs font-medium"
                  style={{ color: 'var(--color-text)' }}
                >
                  Configuration (JSON object)
                </label>
                <textarea
                  id={configInputId}
                  rows={6}
                  value={formDraft.configText}
                  onChange={(event) =>
                    setFormDraft((prev) => ({ ...prev, configText: event.target.value }))
                  }
                  spellCheck={false}
                  className="w-full rounded-lg px-3 py-2 text-xs font-mono outline-none resize-y"
                  style={{
                    background: 'var(--color-bg)',
                    color: 'var(--color-text)',
                    border: '1px solid var(--color-border)',
                  }}
                />
              </div>

              <div className="flex items-center justify-end gap-2">
                <button
                  type="button"
                  onClick={closeEditor}
                  disabled={submitting}
                  className="px-3 py-1.5 rounded-lg text-xs font-medium cursor-pointer disabled:opacity-50"
                  style={{
                    background: 'var(--color-bg)',
                    color: 'var(--color-text-secondary)',
                    border: '1px solid var(--color-border)',
                  }}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={submitting}
                  className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg text-xs font-medium cursor-pointer disabled:opacity-60"
                  style={{
                    background: 'var(--color-accent)',
                    color: '#ffffff',
                    border: '1px solid var(--color-accent)',
                  }}
                >
                  {submitting && <Loader2 size={12} className="animate-spin" aria-hidden="true" />}
                  {editorMode === 'create' ? 'Create Record' : 'Save Changes'}
                </button>
              </div>
            </form>
          )}

          {/* Records Table */}
          <div
            className="rounded-xl overflow-hidden"
            style={{
              background: 'var(--color-bg-secondary)',
              border: '1px solid var(--color-border)',
            }}
          >
            {loading ? (
              <div
                className="py-16 flex flex-col items-center justify-center gap-2 text-xs"
                style={{ color: 'var(--color-text-secondary)' }}
                aria-busy="true"
                aria-live="polite"
              >
                <Loader2 size={20} className="animate-spin" aria-hidden="true" />
                <span>Loading {activeFeature.code} records…</span>
              </div>
            ) : filteredRecords.length === 0 ? (
              <div className="py-14 px-4 text-center space-y-2">
                <p className="text-sm font-medium" style={{ color: 'var(--color-text)' }}>
                  {records.length === 0
                    ? `No ${activeFeature.label} records found`
                    : 'No records match your filter'}
                </p>
                <p className="text-xs" style={{ color: 'var(--color-text-secondary)' }}>
                  {records.length === 0
                    ? 'Enter a valid bearer token if required, refresh, or create the first record.'
                    : 'Try clearing the search query to see all records.'}
                </p>
                {records.length === 0 && (
                  <div className="pt-2">
                    <button
                      type="button"
                      onClick={openCreateForm}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium cursor-pointer"
                      style={{
                        background: 'var(--color-accent)',
                        color: '#ffffff',
                      }}
                    >
                      <Plus size={13} aria-hidden="true" />
                      Create First Record
                    </button>
                  </div>
                )}
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr
                      style={{
                        borderBottom: '1px solid var(--color-border)',
                        color: 'var(--color-text-secondary)',
                      }}
                    >
                      <th scope="col" className="px-4 py-2.5 font-medium">
                        Name / ID
                      </th>
                      <th scope="col" className="px-4 py-2.5 font-medium">
                        Status
                      </th>
                      <th scope="col" className="px-4 py-2.5 font-medium">
                        Version
                      </th>
                      <th scope="col" className="px-4 py-2.5 font-medium">
                        Updated
                      </th>
                      <th scope="col" className="px-4 py-2.5 font-medium text-right">
                        Actions
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredRecords.map((record) => {
                      const isConfirmingDelete = confirmDeleteId === record.id;
                      const isDeleting = deletingId === record.id;
                      const badgeColor = statusBadgeColor(record.status);

                      return (
                        <tr
                          key={record.id}
                          style={{ borderBottom: '1px solid var(--color-border)' }}
                        >
                          <td className="px-4 py-3 align-top">
                            <div className="font-medium" style={{ color: 'var(--color-text)' }}>
                              {record.name}
                            </div>
                            <div
                              className="font-mono text-[11px] mt-0.5"
                              style={{ color: 'var(--color-text-tertiary)' }}
                            >
                              {record.id}
                            </div>
                            {record.description && (
                              <div
                                className="text-[11px] mt-1 line-clamp-2"
                                style={{ color: 'var(--color-text-secondary)' }}
                              >
                                {record.description}
                              </div>
                            )}
                          </td>
                          <td className="px-4 py-3 align-top">
                            <span
                              className="inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-medium capitalize"
                              style={{
                                color: badgeColor,
                                background: `color-mix(in srgb, ${badgeColor} 14%, transparent)`,
                                border: `1px solid color-mix(in srgb, ${badgeColor} 30%, transparent)`,
                              }}
                            >
                              {record.status}
                            </span>
                          </td>
                          <td
                            className="px-4 py-3 align-top font-mono"
                            style={{ color: 'var(--color-text-secondary)' }}
                          >
                            v{record.version}
                          </td>
                          <td
                            className="px-4 py-3 align-top whitespace-nowrap"
                            style={{ color: 'var(--color-text-secondary)' }}
                          >
                            {formatTimestamp(record.updated_at ?? record.created_at)}
                          </td>
                          <td className="px-4 py-3 align-top text-right">
                            <div className="inline-flex items-center justify-end gap-1.5">
                              {isConfirmingDelete ? (
                                <>
                                  <button
                                    type="button"
                                    disabled={isDeleting}
                                    onClick={() => void handleConfirmDelete(record)}
                                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-[11px] font-medium cursor-pointer disabled:opacity-50"
                                    style={{
                                      background: 'var(--color-error)',
                                      color: '#ffffff',
                                    }}
                                  >
                                    {isDeleting && (
                                      <Loader2
                                        size={11}
                                        className="animate-spin"
                                        aria-hidden="true"
                                      />
                                    )}
                                    Confirm Delete
                                  </button>
                                  <button
                                    type="button"
                                    disabled={isDeleting}
                                    onClick={() => setConfirmDeleteId(null)}
                                    className="px-2 py-1 rounded-md text-[11px] font-medium cursor-pointer disabled:opacity-50"
                                    style={{
                                      background: 'var(--color-bg)',
                                      color: 'var(--color-text-secondary)',
                                      border: '1px solid var(--color-border)',
                                    }}
                                  >
                                    Cancel
                                  </button>
                                </>
                              ) : (
                                <>
                                  <button
                                    type="button"
                                    onClick={() => openEditForm(record)}
                                    aria-label={`Edit ${record.name}`}
                                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-[11px] font-medium cursor-pointer"
                                    style={{
                                      background: 'var(--color-bg)',
                                      color: 'var(--color-text)',
                                      border: '1px solid var(--color-border)',
                                    }}
                                  >
                                    <Pencil size={11} aria-hidden="true" />
                                    Edit
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => setConfirmDeleteId(record.id)}
                                    aria-label={`Delete ${record.name}`}
                                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-[11px] font-medium cursor-pointer"
                                    style={{
                                      background:
                                        'color-mix(in srgb, var(--color-error) 10%, transparent)',
                                      color: 'var(--color-error)',
                                      border:
                                        '1px solid color-mix(in srgb, var(--color-error) 25%, transparent)',
                                    }}
                                  >
                                    <Trash2 size={11} aria-hidden="true" />
                                    Delete
                                  </button>
                                </>
                              )}
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </section>
      </div>
    </div>
  );
}

export default Batch02ControlPage;
