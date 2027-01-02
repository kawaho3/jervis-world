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
  AlertCircle,
  CheckCircle2,
  Coins,
  Cpu,
  Eye,
  EyeOff,
  KeyRound,
  Loader2,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
  X,
} from 'lucide-react';
import {
  DEFAULT_ROUTER_DRAFT,
  ROUTE_PRIORITIES,
  ROUTE_STATUSES,
  routeCreatePayload,
  routeDisplayStatus,
  routeSubmission,
  routeIsLocked,
  routeRecordPresentation,
  routeStatus,
  routeUpdatePayload,
  type RouterDraft,
} from './model-router-contract';

type FeatureCode = 'R38-F01' | 'R38-F02' | 'R38-F03' | 'R38-F04' | 'R38-F05';

type RecordStatus = 'active' | 'draft' | 'paused' | 'archived';

interface FeatureDefinition {
  code: FeatureCode;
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

const SESSION_STORAGE_TOKEN_KEY = 'jervis_world_control_api_token';

const STATUS_OPTIONS: readonly RecordStatus[] = ['active', 'draft', 'paused', 'archived'];

const FEATURES: readonly FeatureDefinition[] = [
  {
    code: 'R38-F01',
    label: 'Model Router',
    shortTitle: 'Learned Multi-Provider AI Model Router',
    description: 'Submit a query for a routing decision and record its outcome.',
    endpoint: '/api/v2/jervis_world/learned-multi-provider-ai-model-router',
    defaultConfig: {
      strategy: 'weighted_bandit',
      max_latency_ms: 2500,
      providers: ['anthropic', 'openai', 'google'],
    },
  },
  {
    code: 'R38-F02',
    label: 'MCP Tool Scanner',
    shortTitle: 'Centralized MCP Gateway Tool Scanner',
    description: 'Manage MCP server allowlists, schema inspection rules, and risk-scoring thresholds.',
    endpoint: '/api/v2/jervis_world/centralized-mcp-gateway-tool-scanner',
    defaultConfig: {
      scan_mode: 'strict',
      block_on_severity: 'high',
      allow_unsigned: false,
    },
  },
  {
    code: 'R38-F03',
    label: 'DLP & Injection Guard',
    shortTitle: 'Real-Time Prompt Injection & DLP Guard',
    description: 'Define real-time prompt injection detectors, secret redaction rules, and enforcement actions.',
    endpoint: '/api/v2/jervis_world/real-time-prompt-injection-dlp-guard',
    defaultConfig: {
      action: 'redact_and_alert',
      pii_detection: true,
      injection_threshold: 0.75,
    },
  },
  {
    code: 'R38-F04',
    label: 'Token Budget Engine',
    shortTitle: 'Per-Tenant Token Budget & Fallback Engine',
    description: 'Enforce per-tenant token quotas, burst limits, cost alerts, and graceful downgrade targets.',
    endpoint: '/api/v2/jervis_world/per-tenant-token-budget-fallback-engine',
    defaultConfig: {
      daily_token_limit: 500000,
      soft_limit_ratio: 0.8,
      fallback_tier: 'economy',
    },
  },
  {
    code: 'R38-F05',
    label: 'GRPO Optimization',
    shortTitle: 'GRPO RL Continuous Agent Optimization',
    description: 'Control continuous RL policy rollouts, reward weights, batch sizes, and safety gates.',
    endpoint: '/api/v2/jervis_world/grpo-rl-continuous-agent-optimization',
    defaultConfig: {
      group_size: 8,
      kl_penalty: 0.04,
      eval_gate_min_score: 0.85,
    },
  },
] as const;

function renderFeatureIcon(code: FeatureCode) {
  switch (code) {
    case 'R38-F01':
      return <Cpu size={15} aria-hidden="true" />;
    case 'R38-F02':
      return <ShieldCheck size={15} aria-hidden="true" />;
    case 'R38-F03':
      return <ShieldAlert size={15} aria-hidden="true" />;
    case 'R38-F04':
      return <Coins size={15} aria-hidden="true" />;
    case 'R38-F05':
      return <Sparkles size={15} aria-hidden="true" />;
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

function parseControlRecord(raw: unknown, feature: FeatureCode): ControlRecord | null {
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

  if (feature === 'R38-F01') {
    const route = routeRecordPresentation(raw);
    return {
      id,
      name: route.query || id,
      status: routeDisplayStatus(raw.status),
      description: route.description,
      version,
      config: route.config,
      created_at: routeTimestamp(raw.created_at),
      updated_at: routeTimestamp(raw.updated_at),
    };
  }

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

function routeTimestamp(raw: unknown): string | undefined {
  if (typeof raw !== 'number' || !Number.isFinite(raw)) return undefined;
  const date = new Date(raw * 1000);
  return Number.isFinite(date.getTime()) ? date.toISOString() : undefined;
}

function extractRecordList(payload: unknown, feature: FeatureCode): ControlRecord[] {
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
    const record = parseControlRecord(item, feature);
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

export function ProductionControlPage() {
  const tokenInputId = useId();
  const persistToggleId = useId();
  const searchInputId = useId();
  const nameInputId = useId();
  const statusInputId = useId();
  const descriptionInputId = useId();
  const configInputId = useId();

  const [activeCode, setActiveCode] = useState<FeatureCode>('R38-F01');
  const [apiToken, setApiToken] = useState<string>(() => readInitialToken());
  const [showToken, setShowToken] = useState(false);
  const [persistInSession, setPersistInSession] = useState<boolean>(() => readInitialToken().length > 0);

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
  const [routerDraft, setRouterDraft] = useState<RouterDraft>(DEFAULT_ROUTER_DRAFT);
  const [formDraft, setFormDraft] = useState<FormDraft>(() => ({
    name: '',
    status: 'active',
    description: '',
    configText: JSON.stringify(FEATURES[0].defaultConfig, null, 2),
    expectedVersion: 1,
  }));

  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const activeRequestRef = useRef(0);
  const pendingRoute = useRef<ReturnType<typeof routeSubmission> | null>(null);
  useEffect(() => {
    pendingRoute.current = null;
  }, [apiToken]);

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

        setRecords(extractRecordList(payload, feature.code));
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
    pendingRoute.current = null;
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
    setRouterDraft(DEFAULT_ROUTER_DRAFT);
    setEditorMode('create');
  };

  const openEditForm = (record: ControlRecord) => {
    pendingRoute.current = null;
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
    setRouterDraft({ ...DEFAULT_ROUTER_DRAFT, query: record.name, status: routeStatus(record.status) });
    setEditorMode('edit');
  };

  const closeEditor = () => {
    pendingRoute.current = null;
    setEditorMode('closed');
    setEditingRecordId(null);
    setFormError(null);
  };

  const handleTabSelect = (code: FeatureCode) => {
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

    const isRouter = activeCode === 'R38-F01';
    const trimmedName = isRouter ? routerDraft.query.trim() : formDraft.name.trim();
    let createPayload: Record<string, unknown>;
    let updatePayload: Record<string, unknown>;
    try {
      if (isRouter) {
        createPayload = editorMode === 'create' ? routeCreatePayload(routerDraft) : {};
        updatePayload = routeUpdatePayload(routerDraft, formDraft.expectedVersion);
      } else {
        if (!trimmedName) throw new Error('Name is required.');
        const parsed: unknown = JSON.parse(formDraft.configText.trim() || '{}');
        if (!isPlainObject(parsed)) throw new Error('Configuration must be a valid JSON object.');
        createPayload = {
          name: trimmedName,
          status: formDraft.status,
          description: formDraft.description.trim(),
          config: parsed,
        };
        updatePayload = { ...createPayload, expected_version: formDraft.expectedVersion };
      }
    } catch (err) {
      setFormError(
        err instanceof SyntaxError ? 'Configuration contains invalid JSON syntax.'
          : err instanceof Error ? err.message : 'Invalid form values.',
      );
      return;
    }

    setSubmitting(true);

    try {
      if (editorMode === 'create') {
        if (isRouter) {
          pendingRoute.current = routeSubmission(pendingRoute.current, createPayload);
        }
        const idempotencyKey =
          isRouter && pendingRoute.current ? pendingRoute.current.key : crypto.randomUUID();
        const response = await platformFetch(activeFeature.endpoint, {
          method: 'POST',
          headers: buildAuthHeaders(apiToken, {
            'Content-Type': 'application/json',
            'Idempotency-Key': idempotencyKey,
          }),
          body: JSON.stringify(createPayload),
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
            body: JSON.stringify(updatePayload),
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
      case 'uncertain':
      case 'dispatching':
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
              Production Control Plane
            </h1>
            <p className="text-sm mt-1" style={{ color: 'var(--color-text-secondary)' }}>
              Batch 01 mounted CRUD console for Jervis World governance, routing, and optimization controls.
            </p>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <span
              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-medium"
              style={healthBadgeStyle}
              aria-live="polite"
              title={health.checkedAt ? `${health.detail} (checked ${health.checkedAt})` : health.detail}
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
                color: 'var(--color-on-accent)',
              }}
            >
              <Plus size={13} aria-hidden="true" />
              New Record
            </button>
          </div>
        </header>

        {/* Credential Bar */}
        <section
          aria-label="API authentication credentials"
          className="rounded-xl p-4 flex flex-col md:flex-row md:items-center gap-3"
          style={{
            background: 'var(--color-surface)',
            border: '1px solid var(--color-border)',
          }}
        >
          <div className="flex items-center gap-2 shrink-0">
            <KeyRound size={15} style={{ color: 'var(--color-accent)' }} aria-hidden="true" />
            <label
              htmlFor={tokenInputId}
              className="text-xs font-medium"
              style={{ color: 'var(--color-text)' }}
            >
              Bearer Token
            </label>
          </div>
          <div className="relative flex-1 min-w-0">
            <input
              id={tokenInputId}
              type={showToken ? 'text' : 'password'}
              value={apiToken}
              onChange={(event) => setApiToken(event.target.value)}
              placeholder="Paste API key or Bearer token"
              autoComplete="off"
              spellCheck={false}
              className="w-full rounded-lg px-3 py-1.5 pr-9 text-xs font-mono outline-none focus:ring-2"
              style={{
                background: 'var(--color-input-bg)',
                border: '1px solid var(--color-input-border)',
                color: 'var(--color-text)',
              }}
            />
            <button
              type="button"
              onClick={() => setShowToken((prev) => !prev)}
              aria-label={showToken ? 'Hide bearer token' : 'Show bearer token'}
              className="absolute right-2 top-1/2 -translate-y-1/2 p-1 rounded cursor-pointer"
              style={{ color: 'var(--color-text-secondary)' }}
            >
              {showToken ? <EyeOff size={14} aria-hidden="true" /> : <Eye size={14} aria-hidden="true" />}
            </button>
          </div>
          <div className="flex items-center gap-3 shrink-0">
            <label
              htmlFor={persistToggleId}
              className="inline-flex items-center gap-1.5 text-xs cursor-pointer select-none"
              style={{ color: 'var(--color-text-secondary)' }}
            >
              <input
                id={persistToggleId}
                type="checkbox"
                checked={persistInSession}
                onChange={(event) => setPersistInSession(event.target.checked)}
                className="rounded"
              />
              Save in sessionStorage
            </label>
            <button
              type="button"
              onClick={handleClearToken}
              disabled={!apiToken}
              className="px-2.5 py-1.5 rounded-lg text-xs font-medium cursor-pointer disabled:opacity-40"
              style={{
                background: 'var(--color-bg-secondary)',
                color: 'var(--color-text-secondary)',
                border: '1px solid var(--color-border)',
              }}
            >
              Clear
            </button>
          </div>
        </section>

        {/* Feature Tabs */}
        <div
          role="tablist"
          aria-label="Batch 01 control modules"
          className="flex flex-wrap gap-2 border-b pb-3"
          style={{ borderColor: 'var(--color-border)' }}
        >
          {FEATURES.map((feature, index) => {
            const isSelected = feature.code === activeCode;
            return (
              <button
                key={feature.code}
                ref={(el) => {
                  tabRefs.current[index] = el;
                }}
                id={`tab-${feature.code}`}
                role="tab"
                type="button"
                aria-selected={isSelected}
                aria-controls={`panel-${feature.code}`}
                tabIndex={isSelected ? 0 : -1}
                onClick={() => handleTabSelect(feature.code)}
                onKeyDown={(event) => handleTabKeyDown(event, index)}
                className="inline-flex items-center gap-2 px-3 py-2 rounded-lg text-xs font-medium transition-colors cursor-pointer"
                style={{
                  background: isSelected ? 'var(--color-accent-subtle)' : 'var(--color-bg-secondary)',
                  color: isSelected ? 'var(--color-accent)' : 'var(--color-text-secondary)',
                  border: isSelected
                    ? '1px solid var(--color-accent)'
                    : '1px solid var(--color-border)',
                }}
              >
                {renderFeatureIcon(feature.code)}
                <span className="font-mono text-[11px] opacity-80">{feature.code}</span>
                <span>{feature.label}</span>
              </button>
            );
          })}
        </div>

        {/* Status Banners */}
        {successMessage && (
          <div
            role="status"
            aria-live="polite"
            className="flex items-start justify-between gap-3 rounded-xl px-4 py-3 text-xs"
            style={{
              background: 'color-mix(in srgb, var(--color-success) 10%, transparent)',
              border: '1px solid color-mix(in srgb, var(--color-success) 35%, transparent)',
              color: 'var(--color-success)',
            }}
          >
            <div className="flex items-center gap-2">
              <CheckCircle2 size={15} className="shrink-0" aria-hidden="true" />
              <span>{successMessage}</span>
            </div>
            <button
              type="button"
              onClick={() => setSuccessMessage(null)}
              aria-label="Dismiss success notification"
              className="p-0.5 rounded cursor-pointer"
            >
              <X size={14} aria-hidden="true" />
            </button>
          </div>
        )}

        {error && (
          <div
            role="alert"
            className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-xl px-4 py-3 text-xs"
            style={{
              background: 'color-mix(in srgb, var(--color-error) 10%, transparent)',
              border: '1px solid color-mix(in srgb, var(--color-error) 35%, transparent)',
              color: 'var(--color-error)',
            }}
          >
            <div className="flex items-start gap-2">
              <AlertCircle size={15} className="shrink-0 mt-0.5" aria-hidden="true" />
              <div>
                <div className="font-semibold">
                  {error.status !== null ? `HTTP ${error.status}` : 'Network Error'}
                  {error.code ? ` (${error.code})` : ''}
                  {error.isConflict ? ' — Optimistic Locking Conflict' : ''}
                </div>
                <p className="mt-0.5 opacity-90">
                  {error.isConflict
                    ? `${error.detail} Reload the latest record version before retrying your update.`
                    : error.detail}
                </p>
              </div>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              {error.isConflict && (
                <button
                  type="button"
                  onClick={() => {
                    closeEditor();
                    void loadRecords(activeFeature);
                  }}
                  className="px-2.5 py-1 rounded-md font-medium cursor-pointer"
                  style={{
                    background: 'var(--color-surface)',
                    color: 'var(--color-error)',
                    border: '1px solid color-mix(in srgb, var(--color-error) 40%, transparent)',
                  }}
                >
                  Reload Latest
                </button>
              )}
              <button
                type="button"
                onClick={() => setError(null)}
                aria-label="Dismiss error banner"
                className="p-0.5 rounded cursor-pointer"
              >
                <X size={14} aria-hidden="true" />
              </button>
            </div>
          </div>
        )}

        {/* Active Tab Panel */}
        <section
          id={`panel-${activeFeature.code}`}
          role="tabpanel"
          aria-labelledby={`tab-${activeFeature.code}`}
          className="space-y-4"
        >
          {/* Module Summary + Filter */}
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold" style={{ color: 'var(--color-text)' }}>
                {activeFeature.code}: {activeFeature.shortTitle}
              </h2>
              <p className="text-xs mt-0.5" style={{ color: 'var(--color-text-secondary)' }}>
                {activeFeature.description}
              </p>
              <code
                className="inline-block text-[11px] font-mono mt-1.5 px-2 py-0.5 rounded"
                style={{
                  background: 'var(--color-code-bg)',
                  color: 'var(--color-text-secondary)',
                }}
              >
                {activeFeature.endpoint}
              </code>
            </div>
            <div className="relative w-full md:w-72 shrink-0">
              <label htmlFor={searchInputId} className="sr-only">
                Filter records
              </label>
              <Search
                size={14}
                className="absolute left-3 top-1/2 -translate-y-1/2"
                style={{ color: 'var(--color-text-tertiary)' }}
                aria-hidden="true"
              />
              <input
                id={searchInputId}
                type="search"
                value={searchQuery}
                onChange={(event) => setSearchQuery(event.target.value)}
                placeholder="Filter by name, ID, or status…"
                className="w-full rounded-lg pl-8 pr-3 py-1.5 text-xs outline-none focus:ring-2"
                style={{
                  background: 'var(--color-input-bg)',
                  border: '1px solid var(--color-input-border)',
                  color: 'var(--color-text)',
                }}
              />
            </div>
          </div>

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
              className="rounded-xl p-5 space-y-4"
              style={{
                background: 'var(--color-surface)',
                border: '1px solid var(--color-accent)',
              }}
            >
              <div className="flex items-center justify-between gap-2">
                <div>
                  <h3 className="text-sm font-semibold" style={{ color: 'var(--color-text)' }}>
                    {editorMode === 'create'
                      ? `Create ${activeFeature.label} Record`
                      : `Edit Record (${editingRecordId})`}
                  </h3>
                  <p className="text-[11px] mt-0.5" style={{ color: 'var(--color-text-tertiary)' }}>
                    {editorMode === 'create'
                      ? 'POST request includes a generated Idempotency-Key header.'
                      : `PUT request sends expected_version=${formDraft.expectedVersion} for optimistic locking.`}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={closeEditor}
                  aria-label="Close form"
                  className="p-1 rounded-lg cursor-pointer"
                  style={{ color: 'var(--color-text-secondary)' }}
                >
                  <X size={16} aria-hidden="true" />
                </button>
              </div>

              {formError && (
                <div
                  role="alert"
                  className="text-xs px-3 py-2 rounded-lg"
                  style={{
                    background: 'color-mix(in srgb, var(--color-error) 10%, transparent)',
                    color: 'var(--color-error)',
                    border: '1px solid color-mix(in srgb, var(--color-error) 30%, transparent)',
                  }}
                >
                  {formError}
                </div>
              )}

              {activeCode === 'R38-F01' ? (
                <div className="grid gap-3 text-xs">
                  {editorMode === 'create' ? (
                    <>
                      <label className="grid gap-1">
                        Query
                        <textarea
                          required maxLength={16384} rows={4}
                          className="w-full rounded-lg border p-2"
                          value={routerDraft.query}
                          onChange={(event) => setRouterDraft({ ...routerDraft, query: event.target.value })}
                        />
                      </label>
                      <label className="grid gap-1">
                        Priority
                        <select
                          className="rounded-lg border p-2"
                          value={routerDraft.priority}
                          onChange={(event) => {
                            const priority = ROUTE_PRIORITIES.find((value) => value === event.target.value);
                            if (priority) setRouterDraft({ ...routerDraft, priority });
                          }}
                        >
                          {ROUTE_PRIORITIES.map((priority) => <option key={priority}>{priority}</option>)}
                        </select>
                      </label>
                      <label className="grid gap-1">
                        Maximum latency (ms)
                        <input
                          className="rounded-lg border p-2"
                          type="number" required min={50} max={120000} step={1}
                          value={routerDraft.maxLatency}
                          onChange={(event) => setRouterDraft({ ...routerDraft, maxLatency: event.target.value })}
                        />
                      </label>
                      <label className="flex items-center gap-2">
                        <input
                          type="checkbox" checked={routerDraft.allowOfflineFallback}
                          onChange={(event) => setRouterDraft({ ...routerDraft, allowOfflineFallback: event.target.checked })}
                        />
                        Allow offline fallback
                      </label>
                      <label className="flex items-center gap-2">
                        <input
                          type="checkbox" checked={routerDraft.localOnly}
                          onChange={(event) => setRouterDraft({ ...routerDraft, localOnly: event.target.checked })}
                        />
                        Use only inference engines on this server
                      </label>
                    </>
                  ) : (
                    <label className="grid gap-1">
                      Routing outcome
                      <select
                        className="rounded-lg border p-2"
                        value={routerDraft.status}
                        onChange={(event) => setRouterDraft({ ...routerDraft, status: routeStatus(event.target.value) })}
                      >
                        {ROUTE_STATUSES.map((status) => <option key={status}>{status}</option>)}
                      </select>
                    </label>
                  )}
                </div>
              ) : (
                <>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div className="md:col-span-2 space-y-1">
                  <label
                    htmlFor={nameInputId}
                    className="block text-xs font-medium"
                    style={{ color: 'var(--color-text)' }}
                  >
                    Name
                  </label>
                  <input
                    id={nameInputId}
                    type="text"
                    required
                    value={formDraft.name}
                    onChange={(event) =>
                      setFormDraft((prev) => ({ ...prev, name: event.target.value }))
                    }
                    placeholder={`e.g. primary-${activeFeature.code.toLowerCase()}-policy`}
                    className="w-full rounded-lg px-3 py-1.5 text-xs outline-none focus:ring-2"
                    style={{
                      background: 'var(--color-input-bg)',
                      border: '1px solid var(--color-input-border)',
                      color: 'var(--color-text)',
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
                    className="w-full rounded-lg px-3 py-1.5 text-xs outline-none focus:ring-2"
                    style={{
                      background: 'var(--color-input-bg)',
                      border: '1px solid var(--color-input-border)',
                      color: 'var(--color-text)',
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
                  placeholder="Optional summary of this policy or configuration"
                  className="w-full rounded-lg px-3 py-1.5 text-xs outline-none focus:ring-2"
                  style={{
                    background: 'var(--color-input-bg)',
                    border: '1px solid var(--color-input-border)',
                    color: 'var(--color-text)',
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
                  className="w-full rounded-lg px-3 py-2 text-xs font-mono outline-none focus:ring-2"
                  style={{
                    background: 'var(--color-code-bg)',
                    border: '1px solid var(--color-input-border)',
                    color: 'var(--color-text)',
                  }}
                />
              </div>

                </>
              )}

              <div className="flex items-center justify-end gap-2 pt-1">
                <button
                  type="button"
                  onClick={closeEditor}
                  className="px-3 py-1.5 rounded-lg text-xs font-medium cursor-pointer"
                  style={{
                    background: 'var(--color-bg-secondary)',
                    color: 'var(--color-text-secondary)',
                    border: '1px solid var(--color-border)',
                  }}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={submitting}
                  className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg text-xs font-medium cursor-pointer disabled:opacity-50"
                  style={{
                    background: 'var(--color-accent)',
                    color: 'var(--color-on-accent)',
                  }}
                >
                  {submitting && <Loader2 size={13} className="animate-spin" aria-hidden="true" />}
                  {editorMode === 'create' ? 'Create Record' : 'Save Changes'}
                </button>
              </div>
            </form>
          )}

          {/* Data Table */}
          <div
            className="rounded-xl overflow-hidden"
            style={{
              background: 'var(--color-surface)',
              border: '1px solid var(--color-border)',
            }}
          >
            {loading ? (
              <div
                className="flex flex-col items-center justify-center py-16 gap-3"
                role="status"
                aria-live="polite"
                style={{ color: 'var(--color-text-secondary)' }}
              >
                <Loader2 size={22} className="animate-spin" aria-hidden="true" />
                <span className="text-xs">Loading {activeFeature.label} records…</span>
              </div>
            ) : filteredRecords.length === 0 ? (
              <div className="text-center py-14 px-4 space-y-3">
                <p className="text-sm font-medium" style={{ color: 'var(--color-text)' }}>
                  {records.length === 0
                    ? `No records found for ${activeFeature.code}`
                    : 'No records match your filter'}
                </p>
                <p className="text-xs max-w-md mx-auto" style={{ color: 'var(--color-text-secondary)' }}>
                  {records.length === 0
                    ? 'Create the first record to configure this Batch 01 module, or verify your Bearer token and refresh.'
                    : 'Try clearing the search query to inspect all available records.'}
                </p>
                {records.length === 0 && (
                  <button
                    type="button"
                    onClick={openCreateForm}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium cursor-pointer"
                    style={{
                      background: 'var(--color-accent)',
                      color: 'var(--color-on-accent)',
                    }}
                  >
                    <Plus size={13} aria-hidden="true" />
                    Create First Record
                  </button>
                )}
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr
                      className="text-[11px] uppercase tracking-wide"
                      style={{
                        background: 'var(--color-bg-secondary)',
                        color: 'var(--color-text-secondary)',
                        borderBottom: '1px solid var(--color-border)',
                      }}
                    >
                      <th className="py-2.5 px-4 font-medium">Name / ID</th>
                      <th className="py-2.5 px-4 font-medium">Status</th>
                      <th className="py-2.5 px-4 font-medium">Version</th>
                      <th className="py-2.5 px-4 font-medium">Updated</th>
                      <th className="py-2.5 px-4 font-medium text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredRecords.map((record) => {
                      const isConfirming = confirmDeleteId === record.id;
                      const isDeleting = deletingId === record.id;
                      return (
                        <tr
                          key={record.id}
                          style={{ borderBottom: '1px solid var(--color-border-subtle)' }}
                        >
                          <td className="py-3 px-4 align-top">
                            <div className="text-xs font-medium" style={{ color: 'var(--color-text)' }}>
                              {record.name}
                            </div>
                            <div
                              className="text-[11px] font-mono mt-0.5"
                              style={{ color: 'var(--color-text-tertiary)' }}
                            >
                              {record.id}
                            </div>
                            {record.description && (
                              <p
                                className="text-[11px] mt-1 line-clamp-2 max-w-md"
                                style={{ color: 'var(--color-text-secondary)' }}
                              >
                                {record.description}
                              </p>
                            )}
                          </td>
                          <td className="py-3 px-4 align-top">
                            <span
                              className="inline-flex items-center gap-1.5 text-[11px] font-medium px-2 py-0.5 rounded-full"
                              style={{
                                background: `color-mix(in srgb, ${statusBadgeColor(record.status)} 14%, transparent)`,
                                color: statusBadgeColor(record.status),
                              }}
                            >
                              <span
                                className="w-1.5 h-1.5 rounded-full"
                                style={{ background: 'currentColor' }}
                                aria-hidden="true"
                              />
                              {record.status}
                            </span>
                          </td>
                          <td className="py-3 px-4 align-top">
                            <span
                              className="text-xs font-mono"
                              style={{ color: 'var(--color-text-secondary)' }}
                            >
                              v{record.version}
                            </span>
                          </td>
                          <td className="py-3 px-4 align-top">
                            <span
                              className="text-xs whitespace-nowrap"
                              style={{ color: 'var(--color-text-secondary)' }}
                            >
                              {formatTimestamp(record.updated_at ?? record.created_at)}
                            </span>
                          </td>
                          <td className="py-3 px-4 align-top text-right">
                            <div className="inline-flex items-center justify-end gap-2">
                              {activeCode === 'R38-F01' && routeIsLocked(record.status) ? (
                                <span className="text-xs" role="status">
                                  {record.status === 'UNCERTAIN'
                                    ? 'Check the provider receipt before retrying.'
                                    : 'Waiting for the provider.'}
                                </span>
                              ) : isConfirming ? (
                                <>
                                  <button
                                    type="button"
                                    disabled={isDeleting}
                                    onClick={() => void handleConfirmDelete(record)}
                                    aria-label={`Confirm delete ${record.name}`}
                                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-[11px] font-medium cursor-pointer disabled:opacity-50"
                                    style={{
                                      background: 'var(--color-error)',
                                      color: 'var(--color-on-accent)',
                                    }}
                                  >
                                    {isDeleting && (
                                      <Loader2 size={11} className="animate-spin" aria-hidden="true" />
                                    )}
                                    Confirm Delete
                                  </button>
                                  <button
                                    type="button"
                                    disabled={isDeleting}
                                    onClick={() => setConfirmDeleteId(null)}
                                    className="px-2 py-1 rounded-md text-[11px] font-medium cursor-pointer"
                                    style={{
                                      background: 'var(--color-bg-secondary)',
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
                                      background: 'var(--color-bg-secondary)',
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
                                      background: 'color-mix(in srgb, var(--color-error) 10%, transparent)',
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

export default ProductionControlPage;
