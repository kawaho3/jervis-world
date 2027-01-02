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
  CheckCircle2,
  Eye,
  EyeOff,
  KeyRound,
  Layers,
  Loader2,
  Mail,
  Mic,
  Network,
  Pencil,
  Plus,
  RefreshCw,
  ScanText,
  Search,
  ShieldCheck,
  Trash2,
  X,
} from 'lucide-react';

type Batch06FeatureCode = 'R38-F26' | 'R38-F27' | 'R38-F28' | 'R38-F29' | 'R38-F30';

type RecordStatus = 'active' | 'draft' | 'paused' | 'archived';

interface FeatureDefinition {
  code: Batch06FeatureCode;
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

const SESSION_STORAGE_TOKEN_KEY = 'jervis_world_batch06_api_token';

const STATUS_OPTIONS: readonly RecordStatus[] = ['active', 'draft', 'paused', 'archived'];

const FEATURES: readonly FeatureDefinition[] = [
  {
    code: 'R38-F26',
    label: 'Branded Email Edge',
    shortTitle: 'Branded Email Edge & Inbound Reply Pipe',
    description:
      'Configure custom outbound sender domains, DKIM/DMARC verification policies, inbound reply routing webhooks, thread correlation, and bounce handling.',
    endpoint: '/api/v2/jervis_world/r25-branded-email-edge-inbound-reply-pipe',
    defaultConfig: {
      sender_domain: 'mail.jervis.world',
      dkim_selector: 'jw2026',
      dmarc_policy: 'reject',
      inbound_reply_pipe_enabled: true,
      thread_header_correlation: 'in_reply_to_and_references',
      max_attachment_size_mb: 25,
    },
  },
  {
    code: 'R38-F27',
    label: 'SSO, SCIM & Audit Log',
    shortTitle: 'Enterprise SSO (SAML/OIDC), SCIM & Immutable Audit Log',
    description:
      'Manage SAML 2.0 and OIDC identity providers, SCIM 2.0 directory provisioning intervals, group-to-role mapping, and tamper-evident audit log retention.',
    endpoint: '/api/v2/jervis_world/sso-saml-oidc-scim-immutable-audit-log',
    defaultConfig: {
      sso_protocols: ['saml2', 'oidc'],
      scim_provisioning_enabled: true,
      scim_sync_interval_minutes: 15,
      enforce_sso_only_login: true,
      audit_log_hash_algorithm: 'sha256_chain',
      audit_retention_days: 365,
    },
  },
  {
    code: 'R38-F28',
    label: 'LightRAG Multi-Hop Graph',
    shortTitle: 'LightRAG Multi-Hop Graph Context Enrichment',
    description:
      'Control knowledge graph extraction depth, multi-hop traversal caps, hybrid vector/graph weighting, entity deduplication thresholds, and context budgets.',
    endpoint: '/api/v2/jervis_world/r42-lightrag-multi-hop-context-enrichment',
    defaultConfig: {
      retrieval_mode: 'hybrid_graph_vector',
      max_hop_depth: 3,
      top_k_entities: 16,
      graph_weight: 0.55,
      vector_weight: 0.45,
      entity_dedup_similarity_threshold: 0.92,
    },
  },
  {
    code: 'R38-F29',
    label: 'Multilingual TTS & Voice',
    shortTitle: 'Multilingual TTS & Voice Command Mode',
    description:
      'Configure neural voice profiles, supported locales, wake-word sensitivity, speech-to-intent latency budgets, barge-in detection, and audio codec streaming.',
    endpoint: '/api/v2/jervis_world/r02-multilingual-tts-r10-voice-command-mode',
    defaultConfig: {
      tts_engine: 'neural_multilingual_v2',
      default_locale: 'en-US',
      supported_locales: ['en-US', 'hi-IN', 'es-ES', 'fr-FR', 'de-DE'],
      voice_command_mode_enabled: true,
      barge_in_enabled: true,
      streaming_audio_codec: 'opus_24khz',
    },
  },
  {
    code: 'R38-F30',
    label: 'Neural OCR & Ingestion',
    shortTitle: 'Neural OCR & Attachment Ingestion Pipeline',
    description:
      'Define layout-aware OCR models, multi-page PDF/image parsing pipelines, table extraction fidelity, malware scanning gates, and chunking strategies.',
    endpoint: '/api/v2/jervis_world/r34-neural-ocr-r43-attachment-ingestion',
    defaultConfig: {
      ocr_model: 'neural_layout_v3',
      supported_mime_types: ['application/pdf', 'image/png', 'image/jpeg', 'image/tiff'],
      extract_tables_markdown: true,
      malware_scan_required: true,
      max_pages_per_document: 200,
      chunk_token_target: 512,
    },
  },
] as const;

function renderFeatureIcon(code: Batch06FeatureCode) {
  switch (code) {
    case 'R38-F26':
      return <Mail size={15} aria-hidden="true" />;
    case 'R38-F27':
      return <ShieldCheck size={15} aria-hidden="true" />;
    case 'R38-F28':
      return <Network size={15} aria-hidden="true" />;
    case 'R38-F29':
      return <Mic size={15} aria-hidden="true" />;
    case 'R38-F30':
      return <ScanText size={15} aria-hidden="true" />;
  }
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function toRecordStatus(value: string): RecordStatus {
  if (value === 'active' || value === 'draft' || value === 'paused' || value === 'archived') {
    return value;
  }
  return 'active';
}

function normalizeRecord(raw: unknown): ControlRecord | null {
  if (!isPlainObject(raw)) {
    return null;
  }
  const rawId = raw.id ?? raw.record_id ?? raw.key;
  if (typeof rawId !== 'string' && typeof rawId !== 'number') {
    return null;
  }
  const id = String(rawId);
  const name = typeof raw.name === 'string' ? raw.name : typeof raw.title === 'string' ? raw.title : id;
  const status = typeof raw.status === 'string' ? raw.status : 'active';
  const description = typeof raw.description === 'string' ? raw.description : '';
  const versionValue = raw.version;
  const version =
    typeof versionValue === 'number' && Number.isFinite(versionValue) && versionValue >= 1
      ? Math.floor(versionValue)
      : 1;
  const config = isPlainObject(raw.config)
    ? raw.config
    : isPlainObject(raw.payload)
      ? raw.payload
      : isPlainObject(raw.settings)
        ? raw.settings
        : {};
  const createdAt = typeof raw.created_at === 'string' ? raw.created_at : undefined;
  const updatedAt = typeof raw.updated_at === 'string' ? raw.updated_at : undefined;

  return {
    id,
    name,
    status,
    description,
    version,
    config,
    created_at: createdAt,
    updated_at: updatedAt,
  };
}

function extractRecordsList(payload: unknown): ControlRecord[] {
  let candidateList: unknown[] = [];
  if (Array.isArray(payload)) {
    candidateList = payload;
  } else if (isPlainObject(payload)) {
    if (Array.isArray(payload.items)) {
      candidateList = payload.items;
    } else if (Array.isArray(payload.records)) {
      candidateList = payload.records;
    } else if (Array.isArray(payload.data)) {
      candidateList = payload.data;
    } else if (Array.isArray(payload.results)) {
      candidateList = payload.results;
    }
  }
  const normalized: ControlRecord[] = [];
  for (const item of candidateList) {
    const rec = normalizeRecord(item);
    if (rec !== null) {
      normalized.push(rec);
    }
  }
  return normalized;
}

function extractErrorDetails(status: number, bodyText: string): ApiErrorState {
  let detail = `Request failed with HTTP ${status}.`;
  let code: string | undefined;

  if (bodyText.trim().length > 0) {
    try {
      const parsed: unknown = JSON.parse(bodyText);
      if (isPlainObject(parsed)) {
        if (typeof parsed.detail === 'string') {
          detail = parsed.detail;
        } else if (typeof parsed.message === 'string') {
          detail = parsed.message;
        } else if (typeof parsed.error === 'string') {
          detail = parsed.error;
        }
        if (typeof parsed.code === 'string') {
          code = parsed.code;
        }
      } else {
        detail = bodyText;
      }
    } catch {
      detail = bodyText;
    }
  }

  return {
    status,
    code,
    detail,
    isConflict: status === 409,
  };
}

function generateIdempotencyKey(featureCode: Batch06FeatureCode): string {
  const timestamp = Date.now().toString(36);
  const randomPart =
    typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
      ? crypto.randomUUID()
      : Math.random().toString(36).slice(2, 12);
  return `${featureCode.toLowerCase()}-${timestamp}-${randomPart}`;
}

function readStoredToken(): string {
  try {
    return window.sessionStorage.getItem(SESSION_STORAGE_TOKEN_KEY) ?? '';
  } catch {
    return '';
  }
}

function writeStoredToken(token: string): void {
  try {
    if (token.trim().length === 0) {
      window.sessionStorage.removeItem(SESSION_STORAGE_TOKEN_KEY);
    } else {
      window.sessionStorage.setItem(SESSION_STORAGE_TOKEN_KEY, token);
    }
  } catch {
    // Ignore storage quota or privacy-mode errors.
  }
}

function statusBadgeClasses(status: string): string {
  switch (status.toLowerCase()) {
    case 'active':
      return 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30';
    case 'draft':
      return 'bg-amber-500/15 text-amber-300 border-amber-500/30';
    case 'paused':
      return 'bg-sky-500/15 text-sky-300 border-sky-500/30';
    case 'archived':
      return 'bg-slate-500/20 text-slate-300 border-slate-500/30';
    default:
      return 'bg-indigo-500/15 text-indigo-300 border-indigo-500/30';
  }
}

function healthBadgeClasses(status: HealthState['status']): string {
  switch (status) {
    case 'healthy':
      return 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30';
    case 'degraded':
      return 'bg-amber-500/15 text-amber-300 border-amber-500/30';
    case 'unavailable':
      return 'bg-rose-500/15 text-rose-300 border-rose-500/30';
    case 'checking':
      return 'bg-sky-500/15 text-sky-300 border-sky-500/30';
    case 'idle':
      return 'bg-slate-700/50 text-slate-300 border-slate-600/60';
  }
}

function createDefaultDraft(feature: FeatureDefinition): FormDraft {
  return {
    name: '',
    status: 'active',
    description: '',
    configText: JSON.stringify(feature.defaultConfig, null, 2),
    expectedVersion: 1,
  };
}

function formatTimestamp(value?: string): string {
  if (!value) {
    return '—';
  }
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) {
    return value;
  }
  return parsed.toLocaleString();
}

export function Batch06ControlPage() {
  const tokenInputId = useId();
  const searchInputId = useId();
  const statusFilterId = useId();
  const idempotencyInputId = useId();
  const formNameId = useId();
  const formStatusId = useId();
  const formDescId = useId();
  const formVersionId = useId();
  const formConfigId = useId();

  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);

  const [activeIndex, setActiveIndex] = useState<number>(0);
  const [bearerToken, setBearerToken] = useState<string>(() => readStoredToken());
  const [showToken, setShowToken] = useState<boolean>(false);

  const [records, setRecords] = useState<ControlRecord[]>([]);
  const [isLoadingList, setIsLoadingList] = useState<boolean>(false);
  const [isSubmitting, setIsSubmitting] = useState<boolean>(false);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);

  const [searchQuery, setSearchQuery] = useState<string>('');
  const [statusFilter, setStatusFilter] = useState<string>('all');

  const [health, setHealth] = useState<HealthState>({
    status: 'idle',
    detail: 'Not checked yet',
  });

  const [errorState, setErrorState] = useState<ApiErrorState | null>(null);
  const [statusNotice, setStatusNotice] = useState<string | null>(null);
  const [jsonValidationError, setJsonValidationError] = useState<string | null>(null);

  const [editingRecord, setEditingRecord] = useState<ControlRecord | null>(null);
  const [draft, setDraft] = useState<FormDraft>(() => createDefaultDraft(FEATURES[0]));
  const [customIdempotencyKey, setCustomIdempotencyKey] = useState<string>('');

  const activeFeature = FEATURES[activeIndex] ?? FEATURES[0];

  const nativeContract = contractFor(activeFeature.code);

  const buildHeaders = useCallback(
    (options?: { includeJson?: boolean; idempotencyKey?: string }): Headers => {
      const headers = new Headers();
      const trimmedToken = bearerToken.trim();
      if (trimmedToken.length > 0) {
        headers.set('Authorization', `Bearer ${trimmedToken}`);
      }
      if (options?.includeJson) {
        headers.set('Content-Type', 'application/json');
      }
      if (options?.idempotencyKey && options.idempotencyKey.trim().length > 0) {
        headers.set('Idempotency-Key', options.idempotencyKey.trim());
      }
      return headers;
    },
    [bearerToken],
  );

  const handleTokenChange = useCallback((nextToken: string) => {
    setBearerToken(nextToken);
    writeStoredToken(nextToken);
  }, []);

  const checkHealth = useCallback(
    async (feature: FeatureDefinition) => {
      setHealth({ status: 'checking', detail: 'Checking endpoint health...' });
      try {
        const response = await platformFetch(`${feature.endpoint}/health`, {
          method: 'GET',
          headers: buildHeaders(),
        });
        const text = await response.text();
        const checkedAt = new Date().toLocaleTimeString();

        if (!response.ok) {
          const parsedErr = extractErrorDetails(response.status, text);
          setHealth({
            status: 'unavailable',
            detail: parsedErr.detail,
            checkedAt,
          });
          return;
        }

        let summary = 'OK';
        let isDegraded = false;
        if (text.trim().length > 0) {
          try {
            const parsed: unknown = JSON.parse(text);
            if (isPlainObject(parsed) && typeof parsed.status === 'string') {
              summary = parsed.status;
              if (
                summary.toLowerCase() === 'degraded' ||
                summary.toLowerCase() === 'warning'
              ) {
                isDegraded = true;
              }
            }
          } catch {
            summary = text.slice(0, 80);
          }
        }

        setHealth({
          status: isDegraded ? 'degraded' : 'healthy',
          detail: `Endpoint responded: ${summary}`,
          checkedAt,
        });
      } catch (err: unknown) {
        const message = err instanceof Error ? err.message : 'Network error checking health';
        setHealth({
          status: 'unavailable',
          detail: message,
          checkedAt: new Date().toLocaleTimeString(),
        });
      }
    },
    [buildHeaders],
  );

  const fetchRecords = useCallback(
    async (feature: FeatureDefinition) => {
      setIsLoadingList(true);
      setErrorState(null);
      try {
        const response = await platformFetch(feature.endpoint, {
          method: 'GET',
          headers: buildHeaders(),
        });
        const text = await response.text();

        if (!response.ok) {
          setErrorState(extractErrorDetails(response.status, text));
          return;
        }

        const parsed: unknown = text.trim().length > 0 ? JSON.parse(text) : [];
        const list = extractRecordsList(parsed);
        setRecords(list);
      } catch (err: unknown) {
        const message = err instanceof Error ? err.message : 'Failed to load records';
        setErrorState({
          status: null,
          detail: message,
          isConflict: false,
        });
      } finally {
        setIsLoadingList(false);
      }
    },
    [buildHeaders],
  );

  const reloadRecordForConflict = useCallback(
    async (recordId: string) => {
      setErrorState(null);
      setStatusNotice(null);
      try {
        const response = await platformFetch(
          `${activeFeature.endpoint}/${encodeURIComponent(recordId)}`,
          {
            method: 'GET',
            headers: buildHeaders(),
          },
        );
        const text = await response.text();
        if (!response.ok) {
          setErrorState(extractErrorDetails(response.status, text));
          return;
        }
        const parsed: unknown = text.trim().length > 0 ? JSON.parse(text) : null;
        const fresh = normalizeRecord(parsed);
        if (fresh === null) {
          await fetchRecords(activeFeature);
          setStatusNotice('Reloaded list because latest record payload could not be parsed.');
          return;
        }
        setEditingRecord(fresh);
        setDraft({
          name: fresh.name,
          status: toRecordStatus(fresh.status),
          description: fresh.description,
          configText: JSON.stringify(fresh.config, null, 2),
          expectedVersion: fresh.version,
        });
        await fetchRecords(activeFeature);
        setStatusNotice(
          `Reloaded latest version (v${fresh.version}) for "${fresh.name}". Review changes and resubmit.`,
        );
      } catch (err: unknown) {
        const message = err instanceof Error ? err.message : 'Failed to reload latest record';
        setErrorState({
          status: null,
          detail: message,
          isConflict: false,
        });
      }
    },
    [activeFeature, buildHeaders, fetchRecords],
  );

  useEffect(() => {
    setEditingRecord(null);
    setConfirmDeleteId(null);
    setErrorState(null);
    setStatusNotice(null);
    setJsonValidationError(null);
    setSearchQuery('');
    setStatusFilter('all');
    setDraft(createDefaultDraft(activeFeature));
    setCustomIdempotencyKey('');
    void checkHealth(activeFeature);
    void fetchRecords(activeFeature);
  }, [activeFeature, checkHealth, fetchRecords]);

  const handleTabKeyDown = useCallback(
    (event: KeyboardEvent<HTMLButtonElement>, currentIndex: number) => {
      let nextIndex: number | null = null;
      if (event.key === 'ArrowRight') {
        nextIndex = (currentIndex + 1) % FEATURES.length;
      } else if (event.key === 'ArrowLeft') {
        nextIndex = (currentIndex - 1 + FEATURES.length) % FEATURES.length;
      } else if (event.key === 'Home') {
        nextIndex = 0;
      } else if (event.key === 'End') {
        nextIndex = FEATURES.length - 1;
      }

      if (nextIndex !== null) {
        event.preventDefault();
        setActiveIndex(nextIndex);
        tabRefs.current[nextIndex]?.focus();
      }
    },
    [],
  );

  const startCreate = useCallback(() => {
    setEditingRecord(null);
    setErrorState(null);
    setStatusNotice(null);
    setJsonValidationError(null);
    setDraft(createDefaultDraft(activeFeature));
    setCustomIdempotencyKey('');
  }, [activeFeature]);

  const startEdit = useCallback((record: ControlRecord) => {
    setEditingRecord(record);
    setConfirmDeleteId(null);
    setErrorState(null);
    setStatusNotice(null);
    setJsonValidationError(null);
    setDraft({
      name: record.name,
      status: toRecordStatus(record.status),
      description: record.description,
      configText: JSON.stringify(record.config, null, 2),
      expectedVersion: record.version,
    });
  }, []);

  const handleSubmit = useCallback(
    async (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      setErrorState(null);
      setStatusNotice(null);
      setJsonValidationError(null);

      const trimmedName = draft.name.trim();
      if (trimmedName.length === 0) {
        setErrorState({
          status: null,
          detail: 'Record name is required.',
          isConflict: false,
        });
        return;
      }

      let parsedConfig: Record<string, unknown>;
      try {
        const rawParsed: unknown = JSON.parse(draft.configText);
        if (!isPlainObject(rawParsed)) {
          setJsonValidationError('Config payload must be a valid JSON object.');
          return;
        }
        parsedConfig = rawParsed;
      } catch (err: unknown) {
        const message = err instanceof Error ? err.message : 'Invalid JSON syntax.';
        setJsonValidationError(`Config JSON error: ${message}`);
        return;
      }

      setIsSubmitting(true);
      try {
        const isUpdate = editingRecord !== null;
        const url = isUpdate
          ? `${activeFeature.endpoint}/${encodeURIComponent(editingRecord.id)}`
          : activeFeature.endpoint;
        const method = isUpdate ? 'PUT' : 'POST';

        const idempotencyKey =
          customIdempotencyKey.trim().length > 0
            ? customIdempotencyKey.trim()
            : generateIdempotencyKey(activeFeature.code);

        const body = isUpdate
          ? {
              name: trimmedName,
              status: draft.status,
              description: draft.description.trim(),
              config: parsedConfig,
              expected_version: draft.expectedVersion,
            }
          : {
              name: trimmedName,
              status: draft.status,
              description: draft.description.trim(),
              config: parsedConfig,
            };

        const response = await platformFetch(url, {
          method,
          headers: buildHeaders({ includeJson: true, idempotencyKey }),
          body: JSON.stringify(body),
        });

        const text = await response.text();
        if (!response.ok) {
          setErrorState(extractErrorDetails(response.status, text));
          return;
        }

        setStatusNotice(
          isUpdate
            ? `Updated "${trimmedName}" (key: ${idempotencyKey}).`
            : `Created "${trimmedName}" (key: ${idempotencyKey}).`,
        );
        setCustomIdempotencyKey('');
        setEditingRecord(null);
        setDraft(createDefaultDraft(activeFeature));
        await fetchRecords(activeFeature);
      } catch (err: unknown) {
        const message = err instanceof Error ? err.message : 'Failed to save record';
        setErrorState({
          status: null,
          detail: message,
          isConflict: false,
        });
      } finally {
        setIsSubmitting(false);
      }
    },
    [activeFeature, buildHeaders, customIdempotencyKey, draft, editingRecord, fetchRecords],
  );

  const handleDelete = useCallback(
    async (record: ControlRecord) => {
      setDeletingId(record.id);
      setErrorState(null);
      setStatusNotice(null);
      try {
        const idempotencyKey = generateIdempotencyKey(activeFeature.code);
        const response = await platformFetch(
          `${activeFeature.endpoint}/${encodeURIComponent(record.id)}`,
          {
            method: 'DELETE',
            headers: buildHeaders({ idempotencyKey }),
          },
        );
        const text = await response.text();
        if (!response.ok) {
          setErrorState(extractErrorDetails(response.status, text));
          return;
        }
        setConfirmDeleteId(null);
        if (editingRecord?.id === record.id) {
          setEditingRecord(null);
          setDraft(createDefaultDraft(activeFeature));
        }
        setStatusNotice(`Deleted "${record.name}".`);
        await fetchRecords(activeFeature);
      } catch (err: unknown) {
        const message = err instanceof Error ? err.message : 'Failed to delete record';
        setErrorState({
          status: null,
          detail: message,
          isConflict: false,
        });
      } finally {
        setDeletingId(null);
      }
    },
    [activeFeature, buildHeaders, editingRecord, fetchRecords],
  );

  const filteredRecords = useMemo(() => {
    const query = searchQuery.trim().toLowerCase();
    return records.filter((rec) => {
      const matchesStatus =
        statusFilter === 'all' || rec.status.toLowerCase() === statusFilter.toLowerCase();
      if (!matchesStatus) {
        return false;
      }
      if (query.length === 0) {
        return true;
      }
      return (
        rec.name.toLowerCase().includes(query) ||
        rec.id.toLowerCase().includes(query) ||
        rec.description.toLowerCase().includes(query) ||
        rec.status.toLowerCase().includes(query)
      );
    });
  }, [records, searchQuery, statusFilter]);

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 px-4 py-6 sm:px-6 lg:px-8">
      <div className="mx-auto max-w-7xl space-y-6">
        <header className="flex flex-col gap-4 rounded-xl border border-slate-800 bg-slate-900/80 p-5 shadow-sm lg:flex-row lg:items-center lg:justify-between">
          <div className="space-y-1">
            <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-indigo-400">
              <Layers size={14} aria-hidden="true" />
              <span>Jervis World · Batch 06 Control Plane</span>
            </div>
            <h1 className="text-2xl font-bold tracking-tight text-white">
              R38-F26..R38-F30 Operations Console
            </h1>
            <p className="text-sm text-slate-400">
              Manage Branded Email Edge, SSO/SCIM &amp; Audit Log, LightRAG Multi-Hop Graph,
              Multilingual TTS &amp; Voice, and Neural OCR &amp; Ingestion.
            </p>
          </div>

          <div className="flex w-full flex-col gap-2 sm:flex-row sm:items-end lg:w-auto">
            <div className="flex-1 lg:w-80">
              <label
                htmlFor={tokenInputId}
                className="mb-1 flex items-center gap-1.5 text-xs font-medium text-slate-300"
              >
                <KeyRound size={13} aria-hidden="true" />
                <span>Bearer API Token (sessionStorage)</span>
              </label>
              <div className="relative flex items-center">
                <input
                  id={tokenInputId}
                  type={showToken ? 'text' : 'password'}
                  value={bearerToken}
                  onChange={(e) => handleTokenChange(e.target.value)}
                  placeholder="Paste Bearer token..."
                  autoComplete="off"
                  spellCheck={false}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 pr-16 text-sm text-slate-100 placeholder-slate-500 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
                />
                <div className="absolute right-1.5 flex items-center gap-1">
                  <button
                    type="button"
                    onClick={() => setShowToken((prev) => !prev)}
                    aria-label={showToken ? 'Hide Bearer token' : 'Show Bearer token'}
                    className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-200 focus:outline-none focus:ring-2 focus:ring-indigo-500"
                  >
                    {showToken ? (
                      <EyeOff size={15} aria-hidden="true" />
                    ) : (
                      <Eye size={15} aria-hidden="true" />
                    )}
                  </button>
                  {bearerToken.length > 0 && (
                    <button
                      type="button"
                      onClick={() => handleTokenChange('')}
                      aria-label="Clear Bearer token"
                      className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-rose-300 focus:outline-none focus:ring-2 focus:ring-rose-500"
                    >
                      <X size={15} aria-hidden="true" />
                    </button>
                  )}
                </div>
              </div>
            </div>
          </div>
        </header>

        <nav aria-label="Batch 06 feature tabs">
          <div
            role="tablist"
            aria-label="Batch 06 Features"
            className="flex gap-2 overflow-x-auto pb-1"
          >
            {FEATURES.map((feature, index) => {
              const isSelected = index === activeIndex;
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
                  onClick={() => setActiveIndex(index)}
                  onKeyDown={(e) => handleTabKeyDown(e, index)}
                  className={`flex shrink-0 items-center gap-2 rounded-lg border px-3.5 py-2.5 text-sm font-medium transition focus:outline-none focus:ring-2 focus:ring-indigo-500 ${
                    isSelected
                      ? 'border-indigo-500 bg-indigo-500/15 text-white'
                      : 'border-slate-800 bg-slate-900/70 text-slate-400 hover:border-slate-700 hover:bg-slate-800/80 hover:text-slate-200'
                  }`}
                >
                  {renderFeatureIcon(feature.code)}
                  <span className="font-mono text-xs opacity-80">{feature.code}</span>
                  <span>{feature.label}</span>
                </button>
              );
            })}
          </div>
        </nav>

        <section
          id={`panel-${activeFeature.code}`}
          role="tabpanel"
          aria-labelledby={`tab-${activeFeature.code}`}
          className="space-y-5"
        >
          <div className="flex flex-col gap-4 rounded-xl border border-slate-800 bg-slate-900/70 p-5 md:flex-row md:items-center md:justify-between">
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2.5">
                <span className="rounded bg-indigo-500/20 px-2 py-0.5 font-mono text-xs font-semibold text-indigo-300">
                  {activeFeature.code}
                </span>
                <h2 className="text-lg font-semibold text-white">
                  {activeFeature.shortTitle}
                </h2>
              </div>
              <p className="text-sm text-slate-400">{activeFeature.description}</p>
              <p className="font-mono text-xs text-slate-500">{activeFeature.endpoint}</p>
            </div>

            <div className="flex flex-wrap items-center gap-3">
              <div
                role="status"
                aria-live="polite"
                className={`inline-flex items-center gap-2 rounded-full border px-3 py-1 text-xs font-medium ${healthBadgeClasses(health.status)}`}
                title={health.detail}
              >
                {health.status === 'checking' && (
                  <Loader2 size={13} className="animate-spin" aria-hidden="true" />
                )}
                {health.status === 'healthy' && (
                  <CheckCircle2 size={13} aria-hidden="true" />
                )}
                {(health.status === 'degraded' || health.status === 'unavailable') && (
                  <AlertCircle size={13} aria-hidden="true" />
                )}
                <span className="capitalize">Health: {health.status}</span>
                {health.checkedAt && (
                  <span className="opacity-75">({health.checkedAt})</span>
                )}
              </div>

              <button
                type="button"
                onClick={() => void checkHealth(activeFeature)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700 focus:outline-none focus:ring-2 focus:ring-indigo-500"
              >
                <Activity size={13} aria-hidden="true" />
                <span>Check Health</span>
              </button>

              <button
                type="button"
                onClick={() => void fetchRecords(activeFeature)}
                disabled={isLoadingList}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700 disabled:opacity-50 focus:outline-none focus:ring-2 focus:ring-indigo-500"
              >
                <RefreshCw
                  size={13}
                  className={isLoadingList ? 'animate-spin' : undefined}
                  aria-hidden="true"
                />
                <span>Refresh</span>
              </button>
            </div>
          </div>

          {errorState?.isConflict && (
            <div
              role="alert"
              className="flex flex-col gap-3 rounded-xl border border-amber-500/40 bg-amber-500/10 p-4 text-amber-200 sm:flex-row sm:items-center sm:justify-between"
            >
              <div className="flex items-start gap-2.5">
                <AlertCircle size={18} className="mt-0.5 shrink-0" aria-hidden="true" />
                <div className="space-y-0.5">
                  <p className="text-sm font-semibold">
                    409 Conflict — Optimistic Locking Mismatch
                  </p>
                  <p className="text-xs text-amber-100/90">
                    {errorState.detail} Another update incremented the record version since
                    you opened it. Reload the latest version before saving again.
                  </p>
                </div>
              </div>
              {editingRecord !== null && (
                <button
                  type="button"
                  onClick={() => void reloadRecordForConflict(editingRecord.id)}
                  className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-amber-400/50 bg-amber-500/20 px-3 py-1.5 text-xs font-semibold text-amber-100 hover:bg-amber-500/30 focus:outline-none focus:ring-2 focus:ring-amber-400"
                >
                  <RefreshCw size={13} aria-hidden="true" />
                  <span>Reload Latest Version</span>
                </button>
              )}
            </div>
          )}

          {errorState !== null && !errorState.isConflict && (
            <div
              role="alert"
              className="flex items-start justify-between gap-3 rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 text-rose-200"
            >
              <div className="flex items-start gap-2.5">
                <AlertCircle size={18} className="mt-0.5 shrink-0" aria-hidden="true" />
                <div className="space-y-0.5">
                  <p className="text-sm font-semibold">
                    API Error{errorState.status !== null ? ` (HTTP ${errorState.status})` : ''}
                    {errorState.code ? ` · ${errorState.code}` : ''}
                  </p>
                  <p className="text-xs text-rose-100/90">{errorState.detail}</p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setErrorState(null)}
                aria-label="Dismiss error alert"
                className="rounded p-1 text-rose-300 hover:bg-rose-500/20 focus:outline-none focus:ring-2 focus:ring-rose-400"
              >
                <X size={15} aria-hidden="true" />
              </button>
            </div>
          )}

          {statusNotice !== null && (
            <div
              role="status"
              aria-live="polite"
              className="flex items-center justify-between gap-3 rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-4 py-3 text-sm text-emerald-200"
            >
              <div className="flex items-center gap-2">
                <CheckCircle2 size={16} aria-hidden="true" />
                <span>{statusNotice}</span>
              </div>
              <button
                type="button"
                onClick={() => setStatusNotice(null)}
                aria-label="Dismiss status message"
                className="rounded p-1 text-emerald-300 hover:bg-emerald-500/20 focus:outline-none focus:ring-2 focus:ring-emerald-400"
              >
                <X size={14} aria-hidden="true" />
              </button>
            </div>
          )}

          <div className="grid gap-6 lg:grid-cols-12">
            <div className="space-y-4 lg:col-span-7">
              <div className="flex flex-col gap-3 rounded-xl border border-slate-800 bg-slate-900/70 p-4 sm:flex-row sm:items-center sm:justify-between">
                <div className="relative flex-1">
                  <label htmlFor={searchInputId} className="sr-only">
                    Filter records
                  </label>
                  <Search
                    size={15}
                    className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-slate-500"
                    aria-hidden="true"
                  />
                  <input
                    id={searchInputId}
                    type="search"
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    placeholder="Search by name, ID, description, or status..."
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 py-2 pl-9 pr-3 text-sm text-slate-100 placeholder-slate-500 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
                  />
                </div>

                <div className="flex items-center gap-2">
                  <label htmlFor={statusFilterId} className="sr-only">
                    Filter by status
                  </label>
                  <select
                    id={statusFilterId}
                    value={statusFilter}
                    onChange={(e) => setStatusFilter(e.target.value)}
                    className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
                  >
                    <option value="all">All statuses</option>
                    {STATUS_OPTIONS.map((opt) => (
                      <option key={opt} value={opt}>
                        {opt}
                      </option>
                    ))}
                  </select>

                  <button
                    type="button"
                    onClick={startCreate}
                    className="inline-flex shrink-0 items-center gap-1.5 rounded-lg bg-indigo-600 px-3 py-2 text-sm font-medium text-white hover:bg-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-400"
                  >
                    <Plus size={15} aria-hidden="true" />
                    <span>New</span>
                  </button>
                </div>
              </div>

              <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/70">
                <div className="flex items-center justify-between border-b border-slate-800 px-4 py-3 text-xs text-slate-400">
                  <span>
                    Showing <strong className="text-slate-200">{filteredRecords.length}</strong>{' '}
                    of <strong className="text-slate-200">{records.length}</strong> records
                  </span>
                  {health.detail && (
                    <span className="hidden truncate sm:inline">{health.detail}</span>
                  )}
                </div>

                {isLoadingList ? (
                  <div className="flex items-center justify-center gap-2 py-14 text-sm text-slate-400">
                    <Loader2 size={18} className="animate-spin" aria-hidden="true" />
                    <span>Loading {activeFeature.code} records...</span>
                  </div>
                ) : filteredRecords.length === 0 ? (
                  <div className="px-6 py-14 text-center">
                    <p className="text-sm font-medium text-slate-300">No records found</p>
                    <p className="mt-1 text-xs text-slate-500">
                      {records.length === 0
                        ? 'Create the first record using the form on the right.'
                        : 'Adjust your search query or status filter.'}
                    </p>
                  </div>
                ) : (
                  <ul className="divide-y divide-slate-800">
                    {filteredRecords.map((record) => {
                      const isEditingThis = editingRecord?.id === record.id;
                      const isConfirmingDelete = confirmDeleteId === record.id;
                      const isDeletingThis = deletingId === record.id;

                      return (
                        <li
                          key={record.id}
                          className={`p-4 transition ${
                            isEditingThis ? 'bg-indigo-500/10' : 'hover:bg-slate-800/40'
                          }`}
                        >
                          <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                            <div className="min-w-0 flex-1 space-y-1">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="truncate text-sm font-semibold text-white">
                                  {record.name}
                                </span>
                                <span
                                  className={`rounded-full border px-2 py-0.5 text-[11px] font-medium capitalize ${statusBadgeClasses(record.status)}`}
                                >
                                  {record.status}
                                </span>
                                <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[11px] text-slate-300">
                                  v{record.version}
                                </span>
                              </div>
                              <p className="font-mono text-xs text-slate-500">{record.id}</p>
                              {record.description && (
                                <p className="text-xs text-slate-400">{record.description}</p>
                              )}
                              <p className="text-[11px] text-slate-500">
                                Updated: {formatTimestamp(record.updated_at ?? record.created_at)}
                              </p>
                            </div>

                            <div className="flex shrink-0 items-center gap-2">
                              <button
                                type="button"
                                onClick={() => startEdit(record)}
                                aria-label={`Edit ${record.name}`}
                                className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700 focus:outline-none focus:ring-2 focus:ring-indigo-500"
                              >
                                <Pencil size={13} aria-hidden="true" />
                                <span>Edit</span>
                              </button>

                              {isConfirmingDelete ? (
                                <div className="flex items-center gap-1.5">
                                  <button
                                    type="button"
                                    onClick={() => void handleDelete(record)}
                                    disabled={isDeletingThis}
                                    aria-label={`Confirm delete ${record.name}`}
                                    className="inline-flex items-center gap-1 rounded-lg bg-rose-600 px-2.5 py-1.5 text-xs font-semibold text-white hover:bg-rose-500 disabled:opacity-50 focus:outline-none focus:ring-2 focus:ring-rose-400"
                                  >
                                    {isDeletingThis && (
                                      <Loader2
                                        size={12}
                                        className="animate-spin"
                                        aria-hidden="true"
                                      />
                                    )}
                                    <span>Confirm</span>
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => setConfirmDeleteId(null)}
                                    disabled={isDeletingThis}
                                    aria-label={`Cancel delete ${record.name}`}
                                    className="rounded-lg border border-slate-700 bg-slate-800 px-2 py-1.5 text-xs text-slate-300 hover:bg-slate-700 focus:outline-none focus:ring-2 focus:ring-slate-500"
                                  >
                                    Cancel
                                  </button>
                                </div>
                              ) : (
                                <button
                                  type="button"
                                  onClick={() => setConfirmDeleteId(record.id)}
                                  aria-label={`Delete ${record.name}`}
                                  className="inline-flex items-center gap-1 rounded-lg border border-rose-500/30 bg-rose-500/10 px-2.5 py-1.5 text-xs font-medium text-rose-300 hover:bg-rose-500/20 focus:outline-none focus:ring-2 focus:ring-rose-500"
                                >
                                  <Trash2 size={13} aria-hidden="true" />
                                  <span>Delete</span>
                                </button>
                              )}
                            </div>
                          </div>
                        </li>
                      );
                    })}
                  </ul>
                )}
              </div>
            </div>

            <div className="lg:col-span-5">
              {nativeContract ? (
                <FeatureRequestEditor
                  code={activeFeature.code} endpoint={activeFeature.endpoint}
                  token={bearerToken} contract={nativeContract}
                  record={editingRecord ?? undefined}
                  cancel={editingRecord ? startCreate : undefined}
                  refresh={() => fetchRecords(activeFeature)}
                />
              ) : <form
                onSubmit={(e) => void handleSubmit(e)}
                className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/70 p-5"
                aria-label={
                  editingRecord
                    ? `Update ${activeFeature.code} record`
                    : `Create ${activeFeature.code} record`
                }
              >
                <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                  <div>
                    <h3 className="text-base font-semibold text-white">
                      {editingRecord ? 'Update Record' : 'Create Record'}
                    </h3>
                    <p className="text-xs text-slate-400">
                      {editingRecord
                        ? `Editing ${editingRecord.id} (optimistic lock v${draft.expectedVersion})`
                        : `POST ${activeFeature.endpoint}`}
                    </p>
                  </div>
                  {editingRecord && (
                    <button
                      type="button"
                      onClick={startCreate}
                      className="rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs text-slate-300 hover:bg-slate-700 focus:outline-none focus:ring-2 focus:ring-indigo-500"
                    >
                      Cancel Edit
                    </button>
                  )}
                </div>

                <div>
                  <label
                    htmlFor={formNameId}
                    className="mb-1 block text-xs font-medium text-slate-300"
                  >
                    Name <span className="text-rose-400">*</span>
                  </label>
                  <input
                    id={formNameId}
                    type="text"
                    required
                    value={draft.name}
                    onChange={(e) => setDraft((prev) => ({ ...prev, name: e.target.value }))}
                    placeholder={`e.g. default-${activeFeature.code.toLowerCase()}-policy`}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder-slate-500 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
                  />
                </div>

                <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                  <div>
                    <label
                      htmlFor={formStatusId}
                      className="mb-1 block text-xs font-medium text-slate-300"
                    >
                      Status
                    </label>
                    <select
                      id={formStatusId}
                      value={draft.status}
                      onChange={(e) =>
                        setDraft((prev) => ({
                          ...prev,
                          status: toRecordStatus(e.target.value),
                        }))
                      }
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
                    >
                      {STATUS_OPTIONS.map((opt) => (
                        <option key={opt} value={opt}>
                          {opt}
                        </option>
                      ))}
                    </select>
                  </div>

                  {editingRecord && (
                    <div>
                      <label
                        htmlFor={formVersionId}
                        className="mb-1 block text-xs font-medium text-slate-300"
                      >
                        expected_version
                      </label>
                      <input
                        id={formVersionId}
                        type="number"
                        min={1}
                        step={1}
                        value={draft.expectedVersion}
                        onChange={(e) => {
                          const parsed = Number.parseInt(e.target.value, 10);
                          setDraft((prev) => ({
                            ...prev,
                            expectedVersion: Number.isFinite(parsed) && parsed >= 1 ? parsed : 1,
                          }));
                        }}
                        className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
                      />
                    </div>
                  )}
                </div>

                <div>
                  <label
                    htmlFor={formDescId}
                    className="mb-1 block text-xs font-medium text-slate-300"
                  >
                    Description
                  </label>
                  <input
                    id={formDescId}
                    type="text"
                    value={draft.description}
                    onChange={(e) =>
                      setDraft((prev) => ({ ...prev, description: e.target.value }))
                    }
                    placeholder="Optional operational summary..."
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder-slate-500 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
                  />
                </div>

                <div>
                  <div className="mb-1 flex items-center justify-between">
                    <label
                      htmlFor={idempotencyInputId}
                      className="text-xs font-medium text-slate-300"
                    >
                      Idempotency-Key (optional)
                    </label>
                    <button
                      type="button"
                      onClick={() =>
                        setCustomIdempotencyKey(generateIdempotencyKey(activeFeature.code))
                      }
                      className="text-[11px] font-medium text-indigo-400 hover:text-indigo-300 focus:outline-none focus:underline"
                    >
                      Generate Key
                    </button>
                  </div>
                  <input
                    id={idempotencyInputId}
                    type="text"
                    value={customIdempotencyKey}
                    onChange={(e) => setCustomIdempotencyKey(e.target.value)}
                    placeholder="Auto-generated on submit if left blank"
                    spellCheck={false}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder-slate-500 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
                  />
                </div>

                <div>
                  <div className="mb-1 flex items-center justify-between">
                    <label
                      htmlFor={formConfigId}
                      className="text-xs font-medium text-slate-300"
                    >
                      Config JSON Payload
                    </label>
                    <button
                      type="button"
                      onClick={() => {
                        setDraft((prev) => ({
                          ...prev,
                          configText: JSON.stringify(activeFeature.defaultConfig, null, 2),
                        }));
                        setJsonValidationError(null);
                      }}
                      className="text-[11px] font-medium text-indigo-400 hover:text-indigo-300 focus:outline-none focus:underline"
                    >
                      Reset Default
                    </button>
                  </div>
                  <textarea
                    id={formConfigId}
                    rows={9}
                    value={draft.configText}
                    onChange={(e) => {
                      setDraft((prev) => ({ ...prev, configText: e.target.value }));
                      if (jsonValidationError !== null) {
                        setJsonValidationError(null);
                      }
                    }}
                    spellCheck={false}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs leading-relaxed text-slate-100 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
                  />
                  {jsonValidationError !== null && (
                    <p role="alert" className="mt-1 text-xs text-rose-400">
                      {jsonValidationError}
                    </p>
                  )}
                </div>

                <div className="flex items-center justify-end gap-2 border-t border-slate-800 pt-4">
                  <button
                    type="button"
                    onClick={startCreate}
                    className="rounded-lg border border-slate-700 bg-slate-800 px-3.5 py-2 text-sm font-medium text-slate-200 hover:bg-slate-700 focus:outline-none focus:ring-2 focus:ring-slate-500"
                  >
                    Reset Form
                  </button>
                  <button
                    type="submit"
                    disabled={isSubmitting}
                    className="inline-flex items-center gap-2 rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500 disabled:opacity-50 focus:outline-none focus:ring-2 focus:ring-indigo-400"
                  >
                    {isSubmitting && (
                      <Loader2 size={15} className="animate-spin" aria-hidden="true" />
                    )}
                    <span>{editingRecord ? 'Save Changes' : 'Create Record'}</span>
                  </button>
                </div>
              </form>}
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}

export default Batch06ControlPage;
