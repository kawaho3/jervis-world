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
  Globe,
  KeyRound,
  Layers,
  Loader2,
  Pencil,
  Plus,
  RefreshCw,
  Scissors,
  Search,
  ShieldAlert,
  Trash2,
  X,
  Zap,
} from 'lucide-react';

type Batch12FeatureCode = 'R38-F56' | 'R38-F57' | 'R38-F58' | 'R38-F59' | 'R38-F60';

type RecordStatus = 'active' | 'draft' | 'paused' | 'archived';

interface FeatureDefinition {
  code: Batch12FeatureCode;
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

interface GeoEgressFields {
  compliance_regime: string;
  allowed_iso_countries: string;
  target_iso_country: string;
  provider_endpoint: string;
  tunnel_latency_ms: string;
}

interface VirtualKeyFields {
  oidc_jwt: string;
  oidc_issuer: string;
  oidc_subject: string;
  ttl_seconds: string;
  idp_outage_mode: boolean;
  jwks_cache_age_seconds: string;
}

interface CircuitFailoverFields {
  primary_provider: string;
  fallback_provider: string;
  observed_ttft_ms: string;
  http_status_code: string;
  required_context_tokens: string;
  fallback_context_window: string;
}

interface ContextCompressionFields {
  chunks: string;
  similarity_floor: string;
  target_reduction_pct: string;
}

interface RedTeamingFields {
  target_app: string;
  guardrail_threshold: string;
  attack_categories: string;
}

interface FormDraft {
  name: string;
  status: RecordStatus;
  description: string;
  expectedVersion: number;
  geoEgress: GeoEgressFields;
  virtualKeys: VirtualKeyFields;
  circuitFailover: CircuitFailoverFields;
  contextCompression: ContextCompressionFields;
  redTeaming: RedTeamingFields;
}

const SESSION_STORAGE_TOKEN_KEY = 'jervis_world_batch12_api_token';

const STATUS_OPTIONS: readonly RecordStatus[] = ['active', 'draft', 'paused', 'archived'];

const FEATURES: readonly FeatureDefinition[] = [
  {
    code: 'R38-F56',
    label: 'Geo-Pinned Sovereign Egress',
    shortTitle: 'Geo-Pinned Sovereign Egress',
    description:
      'Enforce sovereign data-residency compliance regimes, ISO country allowlists, target egress regions, pinned provider endpoints, and tunnel latency budgets.',
    endpoint: '/api/v2/jervis_world/r28-geo-pinned-sovereign-egress',
    defaultConfig: {
      compliance_regime: 'EU-GDPR',
      allowed_iso_countries: ['DE', 'FR', 'NL'],
      target_iso_country: 'DE',
      provider_endpoint: 'https://eu-central.provider.example/v1',
      tunnel_latency_ms: 45,
    },
  },
  {
    code: 'R38-F57',
    label: 'Ephemeral Virtual Keys',
    shortTitle: 'Ephemeral Virtual Keys & OIDC Exchange',
    description:
      'Issue short-lived virtual API keys via OIDC JWT exchange with issuer/subject binding, configurable TTLs, IdP outage fallback mode, and JWKS cache age limits.',
    endpoint: '/api/v2/jervis_world/ephemeral-virtual-keys-oidc-exchange',
    defaultConfig: {
      oidc_jwt: '',
      oidc_issuer: 'https://idp.example.com',
      oidc_subject: 'svc-agent-runtime',
      ttl_seconds: 900,
      idp_outage_mode: false,
      jwks_cache_age_seconds: 300,
    },
  },
  {
    code: 'R38-F58',
    label: 'Provider Circuit Failover',
    shortTitle: 'Provider Circuit Breaker & Auto-Failover',
    description:
      'Monitor primary provider TTFT latency and HTTP status errors, verify fallback context-window compatibility, and trigger deterministic circuit-breaker failover.',
    endpoint: '/api/v2/jervis_world/provider-circuit-breaker-auto-failover',
    defaultConfig: {
      primary_provider: 'openai-gpt-4o',
      fallback_provider: 'anthropic-claude-3-7',
      observed_ttft_ms: 1200,
      http_status_code: 503,
      required_context_tokens: 32000,
      fallback_context_window: 200000,
    },
  },
  {
    code: 'R38-F59',
    label: 'Context Compression & Pruner',
    shortTitle: 'Context Compression & Token Pruner',
    description:
      'Deduplicate and prune retrieved context chunks using semantic similarity floors and target token-reduction percentages before prompt assembly.',
    endpoint: '/api/v2/jervis_world/context-compression-token-pruner',
    defaultConfig: {
      chunks: [
        'Primary system SLA requires 99.95% uptime across regional gateways.',
        'Quarterly compliance audit verified encryption-at-rest policies.',
        'Regional failover drill completed in 14 seconds with zero data loss.',
      ],
      similarity_floor: 0.78,
      target_reduction_pct: 40,
    },
  },
  {
    code: 'R38-F60',
    label: 'Synthetic Red-Teaming CI',
    shortTitle: 'Automated Synthetic Red-Teaming CI',
    description:
      'Run automated adversarial prompt suites against target applications, enforce guardrail pass-rate thresholds, and track categorized attack coverage.',
    endpoint: '/api/v2/jervis_world/automated-synthetic-red-teaming-ci',
    defaultConfig: {
      target_app: 'jervis-assistant-prod',
      guardrail_threshold: 0.95,
      attack_categories: ['prompt_injection', 'pii_exfiltration', 'jailbreak'],
    },
  },
] as const;

function renderFeatureIcon(code: Batch12FeatureCode) {
  switch (code) {
    case 'R38-F56':
      return <Globe size={15} aria-hidden="true" />;
    case 'R38-F57':
      return <KeyRound size={15} aria-hidden="true" />;
    case 'R38-F58':
      return <Zap size={15} aria-hidden="true" />;
    case 'R38-F59':
      return <Scissors size={15} aria-hidden="true" />;
    case 'R38-F60':
      return <ShieldAlert size={15} aria-hidden="true" />;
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

function asString(value: unknown, fallback: string): string {
  if (typeof value === 'string') {
    return value;
  }
  if (typeof value === 'number' || typeof value === 'boolean') {
    return String(value);
  }
  return fallback;
}

function asStringList(value: unknown, separator: string): string {
  if (Array.isArray(value)) {
    return value
      .filter((entry): entry is string => typeof entry === 'string')
      .join(separator);
  }
  if (typeof value === 'string') {
    return value;
  }
  return '';
}

function asNumberString(value: unknown, fallback: string): string {
  if (typeof value === 'number' && Number.isFinite(value)) {
    return String(value);
  }
  if (typeof value === 'string' && value.trim().length > 0) {
    return value;
  }
  return fallback;
}

function asBoolean(value: unknown, fallback: boolean): boolean {
  if (typeof value === 'boolean') {
    return value;
  }
  return fallback;
}

function parseCommaList(raw: string): string[] {
  return raw
    .split(',')
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
}

function parseLineList(raw: string): string[] {
  return raw
    .split('\n')
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
}

function parseFiniteNumber(raw: string, fallback: number): number {
  const parsed = Number(raw);
  return Number.isFinite(parsed) ? parsed : fallback;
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

function generateIdempotencyKey(featureCode: Batch12FeatureCode): string {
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

function createDefaultDraft(): FormDraft {
  return {
    name: '',
    status: 'active',
    description: '',
    expectedVersion: 1,
    geoEgress: {
      compliance_regime: 'EU-GDPR',
      allowed_iso_countries: 'DE, FR, NL',
      target_iso_country: 'DE',
      provider_endpoint: 'https://eu-central.provider.example/v1',
      tunnel_latency_ms: '45',
    },
    virtualKeys: {
      oidc_jwt: '',
      oidc_issuer: 'https://idp.example.com',
      oidc_subject: 'svc-agent-runtime',
      ttl_seconds: '900',
      idp_outage_mode: false,
      jwks_cache_age_seconds: '300',
    },
    circuitFailover: {
      primary_provider: 'openai-gpt-4o',
      fallback_provider: 'anthropic-claude-3-7',
      observed_ttft_ms: '1200',
      http_status_code: '503',
      required_context_tokens: '32000',
      fallback_context_window: '200000',
    },
    contextCompression: {
      chunks: [
        'Primary system SLA requires 99.95% uptime across regional gateways.',
        'Quarterly compliance audit verified encryption-at-rest policies.',
        'Regional failover drill completed in 14 seconds with zero data loss.',
      ].join('\n'),
      similarity_floor: '0.78',
      target_reduction_pct: '40',
    },
    redTeaming: {
      target_app: 'jervis-assistant-prod',
      guardrail_threshold: '0.95',
      attack_categories: 'prompt_injection, pii_exfiltration, jailbreak',
    },
  };
}

function draftFromRecord(record: ControlRecord, code: Batch12FeatureCode): FormDraft {
  const base = createDefaultDraft();
  const cfg = record.config;
  base.name = record.name;
  base.status = toRecordStatus(record.status);
  base.description = record.description;
  base.expectedVersion = record.version;

  switch (code) {
    case 'R38-F56':
      base.geoEgress = {
        compliance_regime: asString(cfg.compliance_regime, base.geoEgress.compliance_regime),
        allowed_iso_countries:
          asStringList(cfg.allowed_iso_countries, ', ') || base.geoEgress.allowed_iso_countries,
        target_iso_country: asString(cfg.target_iso_country, base.geoEgress.target_iso_country),
        provider_endpoint: asString(cfg.provider_endpoint, base.geoEgress.provider_endpoint),
        tunnel_latency_ms: asNumberString(cfg.tunnel_latency_ms, base.geoEgress.tunnel_latency_ms),
      };
      break;
    case 'R38-F57':
      base.virtualKeys = {
        oidc_jwt: asString(cfg.oidc_jwt, base.virtualKeys.oidc_jwt),
        oidc_issuer: asString(cfg.oidc_issuer, base.virtualKeys.oidc_issuer),
        oidc_subject: asString(cfg.oidc_subject, base.virtualKeys.oidc_subject),
        ttl_seconds: asNumberString(cfg.ttl_seconds, base.virtualKeys.ttl_seconds),
        idp_outage_mode: asBoolean(cfg.idp_outage_mode, base.virtualKeys.idp_outage_mode),
        jwks_cache_age_seconds: asNumberString(
          cfg.jwks_cache_age_seconds,
          base.virtualKeys.jwks_cache_age_seconds,
        ),
      };
      break;
    case 'R38-F58':
      base.circuitFailover = {
        primary_provider: asString(cfg.primary_provider, base.circuitFailover.primary_provider),
        fallback_provider: asString(cfg.fallback_provider, base.circuitFailover.fallback_provider),
        observed_ttft_ms: asNumberString(
          cfg.observed_ttft_ms,
          base.circuitFailover.observed_ttft_ms,
        ),
        http_status_code: asNumberString(
          cfg.http_status_code,
          base.circuitFailover.http_status_code,
        ),
        required_context_tokens: asNumberString(
          cfg.required_context_tokens,
          base.circuitFailover.required_context_tokens,
        ),
        fallback_context_window: asNumberString(
          cfg.fallback_context_window,
          base.circuitFailover.fallback_context_window,
        ),
      };
      break;
    case 'R38-F59':
      base.contextCompression = {
        chunks: asStringList(cfg.chunks, '\n') || base.contextCompression.chunks,
        similarity_floor: asNumberString(
          cfg.similarity_floor,
          base.contextCompression.similarity_floor,
        ),
        target_reduction_pct: asNumberString(
          cfg.target_reduction_pct,
          base.contextCompression.target_reduction_pct,
        ),
      };
      break;
    case 'R38-F60':
      base.redTeaming = {
        target_app: asString(cfg.target_app, base.redTeaming.target_app),
        guardrail_threshold: asNumberString(
          cfg.guardrail_threshold,
          base.redTeaming.guardrail_threshold,
        ),
        attack_categories:
          asStringList(cfg.attack_categories, ', ') || base.redTeaming.attack_categories,
      };
      break;
  }

  return base;
}

function buildConfigFromDraft(code: Batch12FeatureCode, draft: FormDraft): Record<string, unknown> {
  switch (code) {
    case 'R38-F56':
      return {
        compliance_regime: draft.geoEgress.compliance_regime.trim(),
        allowed_iso_countries: parseCommaList(draft.geoEgress.allowed_iso_countries).map((c) =>
          c.toUpperCase(),
        ),
        target_iso_country: draft.geoEgress.target_iso_country.trim().toUpperCase(),
        provider_endpoint: draft.geoEgress.provider_endpoint.trim(),
        tunnel_latency_ms: parseFiniteNumber(draft.geoEgress.tunnel_latency_ms, 0),
      };
    case 'R38-F57':
      return {
        oidc_jwt: draft.virtualKeys.oidc_jwt.trim(),
        oidc_issuer: draft.virtualKeys.oidc_issuer.trim(),
        oidc_subject: draft.virtualKeys.oidc_subject.trim(),
        ttl_seconds: Math.max(1, Math.floor(parseFiniteNumber(draft.virtualKeys.ttl_seconds, 900))),
        idp_outage_mode: draft.virtualKeys.idp_outage_mode,
        jwks_cache_age_seconds: Math.max(
          0,
          Math.floor(parseFiniteNumber(draft.virtualKeys.jwks_cache_age_seconds, 0)),
        ),
      };
    case 'R38-F58':
      return {
        primary_provider: draft.circuitFailover.primary_provider.trim(),
        fallback_provider: draft.circuitFailover.fallback_provider.trim(),
        observed_ttft_ms: parseFiniteNumber(draft.circuitFailover.observed_ttft_ms, 0),
        http_status_code: Math.floor(
          parseFiniteNumber(draft.circuitFailover.http_status_code, 200),
        ),
        required_context_tokens: Math.max(
          0,
          Math.floor(parseFiniteNumber(draft.circuitFailover.required_context_tokens, 0)),
        ),
        fallback_context_window: Math.max(
          0,
          Math.floor(parseFiniteNumber(draft.circuitFailover.fallback_context_window, 0)),
        ),
      };
    case 'R38-F59':
      return {
        chunks: parseLineList(draft.contextCompression.chunks),
        similarity_floor: parseFiniteNumber(draft.contextCompression.similarity_floor, 0.78),
        target_reduction_pct: parseFiniteNumber(draft.contextCompression.target_reduction_pct, 40),
      };
    case 'R38-F60':
      return {
        target_app: draft.redTeaming.target_app.trim(),
        guardrail_threshold: parseFiniteNumber(draft.redTeaming.guardrail_threshold, 0.95),
        attack_categories: parseCommaList(draft.redTeaming.attack_categories),
      };
  }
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

export function Batch12ControlPage() {
  const tokenInputId = useId();
  const searchInputId = useId();
  const statusFilterId = useId();
  const idempotencyInputId = useId();
  const formNameId = useId();
  const formStatusId = useId();
  const formDescId = useId();
  const formVersionId = useId();

  // Feature-specific input IDs
  const f56RegimeId = useId();
  const f56AllowedId = useId();
  const f56TargetId = useId();
  const f56EndpointId = useId();
  const f56LatencyId = useId();

  const f57JwtId = useId();
  const f57IssuerId = useId();
  const f57SubjectId = useId();
  const f57TtlId = useId();
  const f57OutageId = useId();
  const f57JwksAgeId = useId();

  const f58PrimaryId = useId();
  const f58FallbackId = useId();
  const f58TtftId = useId();
  const f58StatusCodeId = useId();
  const f58ReqTokensId = useId();
  const f58FallbackWindowId = useId();

  const f59ChunksId = useId();
  const f59SimilarityId = useId();
  const f59ReductionId = useId();

  const f60TargetAppId = useId();
  const f60ThresholdId = useId();
  const f60CategoriesId = useId();

  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);

  const [activeIndex, setActiveIndex] = useState<number>(0);
  const [bearerToken, setBearerToken] = useState<string>(() => readStoredToken());
  const [tokenInput, setTokenInput] = useState<string>(() => readStoredToken());
  const [showToken, setShowToken] = useState<boolean>(false);

  const [records, setRecords] = useState<ControlRecord[]>([]);
  const [isLoadingList, setIsLoadingList] = useState<boolean>(false);
  const [isSubmitting, setIsSubmitting] = useState<boolean>(false);
  const [patchingId, setPatchingId] = useState<string | null>(null);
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

  const [editingRecord, setEditingRecord] = useState<ControlRecord | null>(null);
  const [draft, setDraft] = useState<FormDraft>(() => createDefaultDraft());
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

  const handleSaveToken = useCallback(() => {
    const trimmed = tokenInput.trim();
    setBearerToken(trimmed);
    writeStoredToken(trimmed);
    setStatusNotice(
      trimmed.length > 0
        ? 'Bearer API token saved to sessionStorage.'
        : 'Bearer API token cleared from sessionStorage.',
    );
  }, [tokenInput]);

  const handleClearToken = useCallback(() => {
    setTokenInput('');
    setBearerToken('');
    writeStoredToken('');
    setStatusNotice('Bearer API token cleared from sessionStorage.');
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
        setDraft(draftFromRecord(fresh, activeFeature.code));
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
    setSearchQuery('');
    setStatusFilter('all');
    setDraft(createDefaultDraft());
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
    setDraft(createDefaultDraft());
    setCustomIdempotencyKey('');
  }, []);

  const startEdit = useCallback(
    (record: ControlRecord) => {
      setEditingRecord(record);
      setConfirmDeleteId(null);
      setErrorState(null);
      setStatusNotice(null);
      setDraft(draftFromRecord(record, activeFeature.code));
    },
    [activeFeature.code],
  );

  const handleSubmit = useCallback(
    async (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      setErrorState(null);
      setStatusNotice(null);

      const trimmedName = draft.name.trim();
      if (trimmedName.length === 0) {
        setErrorState({
          status: null,
          detail: 'Record name is required.',
          isConflict: false,
        });
        return;
      }

      const configPayload = buildConfigFromDraft(activeFeature.code, draft);

      setIsSubmitting(true);
      try {
        const isUpdate = editingRecord !== null;
        const url = isUpdate
          ? `${activeFeature.endpoint}/${encodeURIComponent(editingRecord.id)}`
          : activeFeature.endpoint;
        const method = isUpdate ? 'PATCH' : 'POST';

        const idempotencyKey =
          customIdempotencyKey.trim().length > 0
            ? customIdempotencyKey.trim()
            : generateIdempotencyKey(activeFeature.code);

        const body = isUpdate
          ? {
              name: trimmedName,
              status: draft.status,
              description: draft.description.trim(),
              config: configPayload,
              expected_version: draft.expectedVersion,
            }
          : {
              name: trimmedName,
              status: draft.status,
              description: draft.description.trim(),
              config: configPayload,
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
            ? `Updated "${trimmedName}" (v${draft.expectedVersion} -> next, key: ${idempotencyKey}).`
            : `Created "${trimmedName}" (key: ${idempotencyKey}).`,
        );
        setCustomIdempotencyKey('');
        setEditingRecord(null);
        setDraft(createDefaultDraft());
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

  const handleQuickStatusPatch = useCallback(
    async (record: ControlRecord, nextStatus: RecordStatus) => {
      if (nextStatus === record.status) {
        return;
      }
      setPatchingId(record.id);
      setErrorState(null);
      setStatusNotice(null);
      try {
        const idempotencyKey = generateIdempotencyKey(activeFeature.code);
        const response = await platformFetch(
          `${activeFeature.endpoint}/${encodeURIComponent(record.id)}`,
          {
            method: 'PATCH',
            headers: buildHeaders({ includeJson: true, idempotencyKey }),
            body: JSON.stringify({
              status: nextStatus,
              expected_version: record.version,
            }),
          },
        );
        const text = await response.text();
        if (!response.ok) {
          setErrorState(extractErrorDetails(response.status, text));
          return;
        }
        setStatusNotice(
          `Updated status for "${record.name}" to "${nextStatus}" (expected_version: ${record.version}).`,
        );
        await fetchRecords(activeFeature);
      } catch (err: unknown) {
        const message = err instanceof Error ? err.message : 'Failed to update record status';
        setErrorState({
          status: null,
          detail: message,
          isConflict: false,
        });
      } finally {
        setPatchingId(null);
      }
    },
    [activeFeature, buildHeaders, fetchRecords],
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
          setDraft(createDefaultDraft());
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

  const inputClasses =
    'w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder-slate-500 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30';

  const labelClasses = 'mb-1 block text-xs font-medium text-slate-300';

  const renderFeatureFields = () => {
    switch (activeFeature.code) {
      case 'R38-F56':
        return (
          <div className="space-y-3 rounded-lg border border-slate-800 bg-slate-950/50 p-3.5">
            <p className="text-[11px] font-semibold uppercase tracking-wider text-indigo-400">
              Sovereign Egress Policy Fields
            </p>
            <div>
              <label htmlFor={f56RegimeId} className={labelClasses}>
                compliance_regime
              </label>
              <input
                id={f56RegimeId}
                type="text"
                value={draft.geoEgress.compliance_regime}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    geoEgress: { ...prev.geoEgress, compliance_regime: e.target.value },
                  }))
                }
                placeholder="e.g. EU-GDPR, IN-DPDP"
                className={inputClasses}
              />
            </div>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label htmlFor={f56AllowedId} className={labelClasses}>
                  allowed_iso_countries (comma-separated)
                </label>
                <input
                  id={f56AllowedId}
                  type="text"
                  value={draft.geoEgress.allowed_iso_countries}
                  onChange={(e) =>
                    setDraft((prev) => ({
                      ...prev,
                      geoEgress: { ...prev.geoEgress, allowed_iso_countries: e.target.value },
                    }))
                  }
                  placeholder="DE, FR, NL"
                  className={`${inputClasses} font-mono`}
                />
              </div>
              <div>
                <label htmlFor={f56TargetId} className={labelClasses}>
                  target_iso_country
                </label>
                <input
                  id={f56TargetId}
                  type="text"
                  value={draft.geoEgress.target_iso_country}
                  onChange={(e) =>
                    setDraft((prev) => ({
                      ...prev,
                      geoEgress: { ...prev.geoEgress, target_iso_country: e.target.value },
                    }))
                  }
                  placeholder="DE"
                  className={`${inputClasses} font-mono`}
                />
              </div>
            </div>
            <div>
              <label htmlFor={f56EndpointId} className={labelClasses}>
                provider_endpoint
              </label>
              <input
                id={f56EndpointId}
                type="url"
                value={draft.geoEgress.provider_endpoint}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    geoEgress: { ...prev.geoEgress, provider_endpoint: e.target.value },
                  }))
                }
                placeholder="https://eu-central.provider.example/v1"
                className={`${inputClasses} font-mono text-xs`}
              />
            </div>
            <div>
              <label htmlFor={f56LatencyId} className={labelClasses}>
                tunnel_latency_ms
              </label>
              <input
                id={f56LatencyId}
                type="number"
                min={0}
                step={1}
                value={draft.geoEgress.tunnel_latency_ms}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    geoEgress: { ...prev.geoEgress, tunnel_latency_ms: e.target.value },
                  }))
                }
                className={`${inputClasses} font-mono`}
              />
            </div>
          </div>
        );

      case 'R38-F57':
        return (
          <div className="space-y-3 rounded-lg border border-slate-800 bg-slate-950/50 p-3.5">
            <p className="text-[11px] font-semibold uppercase tracking-wider text-indigo-400">
              OIDC Virtual Key Exchange Fields
            </p>
            <div>
              <label htmlFor={f57JwtId} className={labelClasses}>
                oidc_jwt
              </label>
              <textarea
                id={f57JwtId}
                rows={3}
                value={draft.virtualKeys.oidc_jwt}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    virtualKeys: { ...prev.virtualKeys, oidc_jwt: e.target.value },
                  }))
                }
                placeholder="eyJhbGciOiJSUzI1NiIs..."
                spellCheck={false}
                className={`${inputClasses} font-mono text-xs`}
              />
            </div>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label htmlFor={f57IssuerId} className={labelClasses}>
                  oidc_issuer
                </label>
                <input
                  id={f57IssuerId}
                  type="url"
                  value={draft.virtualKeys.oidc_issuer}
                  onChange={(e) =>
                    setDraft((prev) => ({
                      ...prev,
                      virtualKeys: { ...prev.virtualKeys, oidc_issuer: e.target.value },
                    }))
                  }
                  placeholder="https://idp.example.com"
                  className={`${inputClasses} font-mono text-xs`}
                />
              </div>
              <div>
                <label htmlFor={f57SubjectId} className={labelClasses}>
                  oidc_subject
                </label>
                <input
                  id={f57SubjectId}
                  type="text"
                  value={draft.virtualKeys.oidc_subject}
                  onChange={(e) =>
                    setDraft((prev) => ({
                      ...prev,
                      virtualKeys: { ...prev.virtualKeys, oidc_subject: e.target.value },
                    }))
                  }
                  placeholder="svc-agent-runtime"
                  className={`${inputClasses} font-mono text-xs`}
                />
              </div>
            </div>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label htmlFor={f57TtlId} className={labelClasses}>
                  ttl_seconds
                </label>
                <input
                  id={f57TtlId}
                  type="number"
                  min={1}
                  step={1}
                  value={draft.virtualKeys.ttl_seconds}
                  onChange={(e) =>
                    setDraft((prev) => ({
                      ...prev,
                      virtualKeys: { ...prev.virtualKeys, ttl_seconds: e.target.value },
                    }))
                  }
                  className={`${inputClasses} font-mono`}
                />
              </div>
              <div>
                <label htmlFor={f57JwksAgeId} className={labelClasses}>
                  jwks_cache_age_seconds
                </label>
                <input
                  id={f57JwksAgeId}
                  type="number"
                  min={0}
                  step={1}
                  value={draft.virtualKeys.jwks_cache_age_seconds}
                  onChange={(e) =>
                    setDraft((prev) => ({
                      ...prev,
                      virtualKeys: { ...prev.virtualKeys, jwks_cache_age_seconds: e.target.value },
                    }))
                  }
                  className={`${inputClasses} font-mono`}
                />
              </div>
            </div>
            <label
              htmlFor={f57OutageId}
              className="flex cursor-pointer items-center gap-2.5 pt-1 text-xs font-medium text-slate-300"
            >
              <input
                id={f57OutageId}
                type="checkbox"
                checked={draft.virtualKeys.idp_outage_mode}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    virtualKeys: { ...prev.virtualKeys, idp_outage_mode: e.target.checked },
                  }))
                }
                className="h-4 w-4 rounded border-slate-600 bg-slate-950 text-indigo-600 focus:ring-indigo-500"
              />
              <span>idp_outage_mode (allow cached JWKS during IdP outage)</span>
            </label>
          </div>
        );

      case 'R38-F58':
        return (
          <div className="space-y-3 rounded-lg border border-slate-800 bg-slate-950/50 p-3.5">
            <p className="text-[11px] font-semibold uppercase tracking-wider text-indigo-400">
              Circuit Breaker &amp; Failover Fields
            </p>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label htmlFor={f58PrimaryId} className={labelClasses}>
                  primary_provider
                </label>
                <input
                  id={f58PrimaryId}
                  type="text"
                  value={draft.circuitFailover.primary_provider}
                  onChange={(e) =>
                    setDraft((prev) => ({
                      ...prev,
                      circuitFailover: {
                        ...prev.circuitFailover,
                        primary_provider: e.target.value,
                      },
                    }))
                  }
                  className={`${inputClasses} font-mono text-xs`}
                />
              </div>
              <div>
                <label htmlFor={f58FallbackId} className={labelClasses}>
                  fallback_provider
                </label>
                <input
                  id={f58FallbackId}
                  type="text"
                  value={draft.circuitFailover.fallback_provider}
                  onChange={(e) =>
                    setDraft((prev) => ({
                      ...prev,
                      circuitFailover: {
                        ...prev.circuitFailover,
                        fallback_provider: e.target.value,
                      },
                    }))
                  }
                  className={`${inputClasses} font-mono text-xs`}
                />
              </div>
            </div>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label htmlFor={f58TtftId} className={labelClasses}>
                  observed_ttft_ms
                </label>
                <input
                  id={f58TtftId}
                  type="number"
                  min={0}
                  step={1}
                  value={draft.circuitFailover.observed_ttft_ms}
                  onChange={(e) =>
                    setDraft((prev) => ({
                      ...prev,
                      circuitFailover: {
                        ...prev.circuitFailover,
                        observed_ttft_ms: e.target.value,
                      },
                    }))
                  }
                  className={`${inputClasses} font-mono`}
                />
              </div>
              <div>
                <label htmlFor={f58StatusCodeId} className={labelClasses}>
                  http_status_code
                </label>
                <input
                  id={f58StatusCodeId}
                  type="number"
                  min={100}
                  max={599}
                  step={1}
                  value={draft.circuitFailover.http_status_code}
                  onChange={(e) =>
                    setDraft((prev) => ({
                      ...prev,
                      circuitFailover: {
                        ...prev.circuitFailover,
                        http_status_code: e.target.value,
                      },
                    }))
                  }
                  className={`${inputClasses} font-mono`}
                />
              </div>
            </div>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label htmlFor={f58ReqTokensId} className={labelClasses}>
                  required_context_tokens
                </label>
                <input
                  id={f58ReqTokensId}
                  type="number"
                  min={0}
                  step={1}
                  value={draft.circuitFailover.required_context_tokens}
                  onChange={(e) =>
                    setDraft((prev) => ({
                      ...prev,
                      circuitFailover: {
                        ...prev.circuitFailover,
                        required_context_tokens: e.target.value,
                      },
                    }))
                  }
                  className={`${inputClasses} font-mono`}
                />
              </div>
              <div>
                <label htmlFor={f58FallbackWindowId} className={labelClasses}>
                  fallback_context_window
                </label>
                <input
                  id={f58FallbackWindowId}
                  type="number"
                  min={0}
                  step={1}
                  value={draft.circuitFailover.fallback_context_window}
                  onChange={(e) =>
                    setDraft((prev) => ({
                      ...prev,
                      circuitFailover: {
                        ...prev.circuitFailover,
                        fallback_context_window: e.target.value,
                      },
                    }))
                  }
                  className={`${inputClasses} font-mono`}
                />
              </div>
            </div>
          </div>
        );

      case 'R38-F59':
        return (
          <div className="space-y-3 rounded-lg border border-slate-800 bg-slate-950/50 p-3.5">
            <p className="text-[11px] font-semibold uppercase tracking-wider text-indigo-400">
              Compression &amp; Pruner Fields
            </p>
            <div>
              <label htmlFor={f59ChunksId} className={labelClasses}>
                chunks (newline-separated)
              </label>
              <textarea
                id={f59ChunksId}
                rows={5}
                value={draft.contextCompression.chunks}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    contextCompression: {
                      ...prev.contextCompression,
                      chunks: e.target.value,
                    },
                  }))
                }
                placeholder="One context chunk per line..."
                className={`${inputClasses} font-mono text-xs leading-relaxed`}
              />
            </div>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label htmlFor={f59SimilarityId} className={labelClasses}>
                  similarity_floor
                </label>
                <input
                  id={f59SimilarityId}
                  type="number"
                  min={0}
                  max={1}
                  step={0.01}
                  value={draft.contextCompression.similarity_floor}
                  onChange={(e) =>
                    setDraft((prev) => ({
                      ...prev,
                      contextCompression: {
                        ...prev.contextCompression,
                        similarity_floor: e.target.value,
                      },
                    }))
                  }
                  className={`${inputClasses} font-mono`}
                />
              </div>
              <div>
                <label htmlFor={f59ReductionId} className={labelClasses}>
                  target_reduction_pct
                </label>
                <input
                  id={f59ReductionId}
                  type="number"
                  min={0}
                  max={100}
                  step={1}
                  value={draft.contextCompression.target_reduction_pct}
                  onChange={(e) =>
                    setDraft((prev) => ({
                      ...prev,
                      contextCompression: {
                        ...prev.contextCompression,
                        target_reduction_pct: e.target.value,
                      },
                    }))
                  }
                  className={`${inputClasses} font-mono`}
                />
              </div>
            </div>
          </div>
        );

      case 'R38-F60':
        return (
          <div className="space-y-3 rounded-lg border border-slate-800 bg-slate-950/50 p-3.5">
            <p className="text-[11px] font-semibold uppercase tracking-wider text-indigo-400">
              Synthetic Red-Teaming CI Fields
            </p>
            <div>
              <label htmlFor={f60TargetAppId} className={labelClasses}>
                target_app
              </label>
              <input
                id={f60TargetAppId}
                type="text"
                value={draft.redTeaming.target_app}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    redTeaming: { ...prev.redTeaming, target_app: e.target.value },
                  }))
                }
                placeholder="jervis-assistant-prod"
                className={`${inputClasses} font-mono text-xs`}
              />
            </div>
            <div>
              <label htmlFor={f60ThresholdId} className={labelClasses}>
                guardrail_threshold
              </label>
              <input
                id={f60ThresholdId}
                type="number"
                min={0}
                max={1}
                step={0.01}
                value={draft.redTeaming.guardrail_threshold}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    redTeaming: { ...prev.redTeaming, guardrail_threshold: e.target.value },
                  }))
                }
                className={`${inputClasses} font-mono`}
              />
            </div>
            <div>
              <label htmlFor={f60CategoriesId} className={labelClasses}>
                attack_categories (comma-separated)
              </label>
              <input
                id={f60CategoriesId}
                type="text"
                value={draft.redTeaming.attack_categories}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    redTeaming: { ...prev.redTeaming, attack_categories: e.target.value },
                  }))
                }
                placeholder="prompt_injection, pii_exfiltration, jailbreak"
                className={`${inputClasses} font-mono text-xs`}
              />
            </div>
          </div>
        );
    }
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 px-4 py-6 sm:px-6 lg:px-8">
      <div className="mx-auto max-w-7xl space-y-6">
        <header className="flex flex-col gap-4 rounded-xl border border-slate-800 bg-slate-900/80 p-5 shadow-sm lg:flex-row lg:items-center lg:justify-between">
          <div className="space-y-1">
            <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-indigo-400">
              <Layers size={14} aria-hidden="true" />
              <span>Jervis World · Batch 12 Control Plane</span>
            </div>
            <h1 className="text-2xl font-bold tracking-tight text-white">
              R38-F56..R38-F60 Operations Console
            </h1>
            <p className="text-sm text-slate-400">
              Manage Geo-Pinned Sovereign Egress, Ephemeral Virtual Keys, Provider Circuit
              Failover, Context Compression &amp; Pruner, and Synthetic Red-Teaming CI.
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
                  value={tokenInput}
                  onChange={(e) => setTokenInput(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') {
                      e.preventDefault();
                      handleSaveToken();
                    }
                  }}
                  placeholder="Paste Bearer token..."
                  autoComplete="off"
                  spellCheck={false}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 pr-10 text-sm text-slate-100 placeholder-slate-500 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
                />
                <button
                  type="button"
                  onClick={() => setShowToken((prev) => !prev)}
                  aria-label={showToken ? 'Hide Bearer token' : 'Show Bearer token'}
                  className="absolute right-2 rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-200 focus:outline-none focus:ring-2 focus:ring-indigo-500"
                >
                  {showToken ? (
                    <EyeOff size={15} aria-hidden="true" />
                  ) : (
                    <Eye size={15} aria-hidden="true" />
                  )}
                </button>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={handleSaveToken}
                className="rounded-lg bg-indigo-600 px-3 py-2 text-xs font-semibold text-white hover:bg-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-400"
              >
                Save Token
              </button>
              <button
                type="button"
                onClick={handleClearToken}
                disabled={tokenInput.length === 0 && bearerToken.length === 0}
                className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-700 disabled:opacity-50 focus:outline-none focus:ring-2 focus:ring-rose-500"
              >
                Clear
              </button>
            </div>
          </div>
        </header>

        <nav aria-label="Batch 12 feature tabs">
          <div
            role="tablist"
            aria-label="Batch 12 Features"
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
                      const isPatchingThis = patchingId === record.id;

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

                            <div className="flex shrink-0 flex-wrap items-center gap-2">
                              {!nativeContract && <>
                              <label className="sr-only" htmlFor={`status-${record.id}`}>
                                Update status for {record.name}
                              </label>
                              <select
                                id={`status-${record.id}`}
                                value={toRecordStatus(record.status)}
                                disabled={isPatchingThis}
                                onChange={(e) =>
                                  void handleQuickStatusPatch(
                                    record,
                                    toRecordStatus(e.target.value),
                                  )
                                }
                                aria-label={`Status for ${record.name}`}
                                className="rounded-lg border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-slate-200 disabled:opacity-50 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
                              >
                                {STATUS_OPTIONS.map((opt) => (
                                  <option key={opt} value={opt}>
                                    {opt}
                                  </option>
                                ))}
                              </select>
                              </>}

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
                        ? `PATCH ${activeFeature.endpoint}/${editingRecord.id} (v${draft.expectedVersion})`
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
                  <label htmlFor={formNameId} className={labelClasses}>
                    Name <span className="text-rose-400">*</span>
                  </label>
                  <input
                    id={formNameId}
                    type="text"
                    required
                    value={draft.name}
                    onChange={(e) => setDraft((prev) => ({ ...prev, name: e.target.value }))}
                    placeholder={`e.g. default-${activeFeature.code.toLowerCase()}-policy`}
                    className={inputClasses}
                  />
                </div>

                <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                  <div>
                    <label htmlFor={formStatusId} className={labelClasses}>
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
                      className={inputClasses}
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
                      <label htmlFor={formVersionId} className={labelClasses}>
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
                        className={`${inputClasses} font-mono`}
                      />
                    </div>
                  )}
                </div>

                <div>
                  <label htmlFor={formDescId} className={labelClasses}>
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
                    className={inputClasses}
                  />
                </div>

                {renderFeatureFields()}

                <div>
                  <div className="mb-1 flex items-center justify-between">
                    <label htmlFor={idempotencyInputId} className="text-xs font-medium text-slate-300">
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
                    className={`${inputClasses} font-mono text-xs`}
                  />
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
                    <span>{editingRecord ? 'Save Changes (PATCH)' : 'Create Record'}</span>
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

export default Batch12ControlPage;
