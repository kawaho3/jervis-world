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
  Gauge,
  KeyRound,
  Layers,
  Loader2,
  Monitor,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  Server,
  ShieldCheck,
  Sparkles,
  Trash2,
  X,
} from 'lucide-react';

type Batch15FeatureCode = 'R38-F71' | 'R38-F72' | 'R38-F73' | 'R38-F74' | 'R38-F75';

type RecordStatus = 'active' | 'draft' | 'paused' | 'archived';

interface FeatureDefinition {
  code: Batch15FeatureCode;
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

interface SovereignConsoleFields {
  workspace_slug: string;
  dashboard_load_ms: string;
  log_row_count: string;
  policy_prompt: string;
}

interface DesktopAiHubFields {
  runtime_engine: string;
  model_gguf: string;
  available_ram_gb: string;
  required_ram_gb: string;
  model_start_seconds: string;
}

interface AirGappedK8sFields {
  cluster_name: string;
  helm_chart_version: string;
  offline_deploy_minutes: string;
  cve_critical_count: string;
  sbom_slsa_signed: boolean;
}

interface SemanticRateLimiterFields {
  model_tier: string;
  tpm_limit: string;
  requested_tokens: string;
  active_streams: string;
  max_concurrent_streams: string;
  stream_aborted: boolean;
  unused_tokens: string;
}

interface SkillDistillationFields {
  skill_name: string;
  teacher_model: string;
  student_model: string;
  train_score_pct: string;
  holdout_score_pct: string;
  teacher_parity_pct: string;
  cost_reduction_pct: string;
}

interface FormDraft {
  name: string;
  status: RecordStatus;
  description: string;
  expectedVersion: number;
  sovereignConsole: SovereignConsoleFields;
  desktopAiHub: DesktopAiHubFields;
  airGappedK8s: AirGappedK8sFields;
  semanticRateLimiter: SemanticRateLimiterFields;
  skillDistillation: SkillDistillationFields;
}

const SESSION_STORAGE_TOKEN_KEY = 'jervis_world_batch15_api_token';

const STATUS_OPTIONS: readonly RecordStatus[] = ['active', 'draft', 'paused', 'archived'];

const FEATURES: readonly FeatureDefinition[] = [
  {
    code: 'R38-F71',
    label: 'Sovereign Admin Console',
    shortTitle: 'Sovereign Gateway Admin Web Console',
    description:
      'Operate the sovereign gateway console with workspace isolation, dashboard latency budgets, audit log row counts, and policy prompt governance.',
    endpoint: '/api/v2/jervis_world/sovereign-gateway-admin-web-console',
    defaultConfig: {
      workspace_slug: 'acme-sovereign-prod',
      dashboard_load_ms: 480,
      log_row_count: 125000,
      policy_prompt: 'Enforce zero-egress routing and mask PII fields before audit persistence.',
    },
  },
  {
    code: 'R38-F72',
    label: 'Desktop Local AI Hub',
    shortTitle: 'Desktop Local AI Hub (Tauri + llama.cpp)',
    description:
      'Configure local desktop inference bundles across runtime engines, GGUF model artifacts, host RAM thresholds, and cold-start latency targets.',
    endpoint: '/api/v2/jervis_world/desktop-local-ai-hub-tauri-llamacpp',
    defaultConfig: {
      runtime_engine: 'llama.cpp-metal-b4200',
      model_gguf: 'qwen2.5-coder-7b-instruct-q4_k_m.gguf',
      available_ram_gb: 32,
      required_ram_gb: 8,
      model_start_seconds: 3.4,
    },
  },
  {
    code: 'R38-F73',
    label: 'Air-Gapped K8s Suite',
    shortTitle: 'Air-Gapped K8s & Docker Sovereign Suite',
    description:
      'Track offline Kubernetes and container deployment bundles with Helm chart versions, install duration SLAs, critical CVE counts, and SBOM/SLSA signing.',
    endpoint: '/api/v2/jervis_world/air-gapped-k8s-docker-sovereign-suite',
    defaultConfig: {
      cluster_name: 'sovereign-k8s-eu-west-1',
      helm_chart_version: '2.15.0',
      offline_deploy_minutes: 14,
      cve_critical_count: 0,
      sbom_slsa_signed: true,
    },
  },
  {
    code: 'R38-F74',
    label: 'Semantic Rate-Limiter',
    shortTitle: 'Semantic Rate-Limiter & Token Concurrency',
    description:
      'Manage token-per-minute quotas, requested token reservations, concurrent stream ceilings, stream abort flags, and refunded unused tokens by model tier.',
    endpoint: '/api/v2/jervis_world/semantic-rate-limiter-token-concurrency',
    defaultConfig: {
      model_tier: 'frontier-reasoning',
      tpm_limit: 250000,
      requested_tokens: 4096,
      active_streams: 12,
      max_concurrent_streams: 50,
      stream_aborted: false,
      unused_tokens: 1024,
    },
  },
  {
    code: 'R38-F75',
    label: 'Prompt-to-Skill Distillation',
    shortTitle: 'Automated Prompt-to-Skill Distillation',
    description:
      'Distill high-cost teacher prompts into compact student skills while tracking train/holdout scores, teacher parity, and inference cost reduction.',
    endpoint: '/api/v2/jervis_world/automated-prompt-to-skill-distillation',
    defaultConfig: {
      skill_name: 'incident-triage-classifier',
      teacher_model: 'claude-sonnet-4-5',
      student_model: 'qwen2.5-3b-instruct-ft',
      train_score_pct: 94.2,
      holdout_score_pct: 91.8,
      teacher_parity_pct: 97.4,
      cost_reduction_pct: 84.5,
    },
  },
] as const;

function renderFeatureIcon(code: Batch15FeatureCode) {
  switch (code) {
    case 'R38-F71':
      return <ShieldCheck size={15} aria-hidden="true" />;
    case 'R38-F72':
      return <Monitor size={15} aria-hidden="true" />;
    case 'R38-F73':
      return <Server size={15} aria-hidden="true" />;
    case 'R38-F74':
      return <Gauge size={15} aria-hidden="true" />;
    case 'R38-F75':
      return <Sparkles size={15} aria-hidden="true" />;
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

function parseFiniteNumber(raw: string, fallback: number): number {
  const parsed = Number(raw.trim());
  return Number.isFinite(parsed) ? parsed : fallback;
}

function parseNonNegativeInt(raw: string, fallback: number): number {
  const parsed = Number.parseInt(raw.trim(), 10);
  if (Number.isNaN(parsed) || parsed < 0) {
    return fallback;
  }
  return parsed;
}

function generateIdempotencyKey(code: Batch15FeatureCode): string {
  const randomPart =
    typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
      ? crypto.randomUUID()
      : `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
  return `jw-${code.toLowerCase()}-${randomPart}`;
}

function buildAuthHeaders(token: string, idempotencyKey?: string): Record<string, string> {
  const headers: Record<string, string> = {
    Accept: 'application/json',
    'Content-Type': 'application/json',
  };
  const trimmed = token.trim();
  if (trimmed.length > 0) {
    headers.Authorization = `Bearer ${trimmed}`;
  }
  if (idempotencyKey && idempotencyKey.trim().length > 0) {
    headers['Idempotency-Key'] = idempotencyKey.trim();
  }
  return headers;
}

function normalizeRecord(raw: unknown): ControlRecord | null {
  if (!isPlainObject(raw)) {
    return null;
  }
  const id = typeof raw.id === 'string' ? raw.id : typeof raw.id === 'number' ? String(raw.id) : '';
  if (!id) {
    return null;
  }
  const versionRaw = raw.version;
  const version =
    typeof versionRaw === 'number' && Number.isFinite(versionRaw) && versionRaw >= 1
      ? versionRaw
      : 1;
  return {
    id,
    name: asString(raw.name, id),
    status: asString(raw.status, 'active'),
    description: asString(raw.description, ''),
    version,
    config: isPlainObject(raw.config) ? raw.config : {},
    created_at: typeof raw.created_at === 'string' ? raw.created_at : undefined,
    updated_at: typeof raw.updated_at === 'string' ? raw.updated_at : undefined,
  };
}

function extractRecords(payload: unknown): ControlRecord[] {
  const sourceArray: unknown[] = Array.isArray(payload)
    ? payload
    : isPlainObject(payload) && Array.isArray(payload.items)
      ? payload.items
      : isPlainObject(payload) && Array.isArray(payload.data)
        ? payload.data
        : isPlainObject(payload) && Array.isArray(payload.records)
          ? payload.records
          : [];
  const results: ControlRecord[] = [];
  for (const item of sourceArray) {
    const normalized = normalizeRecord(item);
    if (normalized) {
      results.push(normalized);
    }
  }
  return results;
}

async function parseErrorResponse(response: Response): Promise<ApiErrorState> {
  let detail = `Request failed with HTTP ${response.status}`;
  let code: string | undefined;
  try {
    const data: unknown = await response.json();
    if (isPlainObject(data)) {
      if (typeof data.detail === 'string' && data.detail.trim().length > 0) {
        detail = data.detail;
      } else if (typeof data.message === 'string' && data.message.trim().length > 0) {
        detail = data.message;
      } else if (typeof data.error === 'string' && data.error.trim().length > 0) {
        detail = data.error;
      }
      if (typeof data.code === 'string' && data.code.trim().length > 0) {
        code = data.code;
      }
    }
  } catch {
    // Fallback to HTTP status message when response body is not JSON.
  }
  return {
    status: response.status,
    code,
    detail,
    isConflict: response.status === 409,
  };
}

function createDefaultDraft(feature: FeatureDefinition): FormDraft {
  const cfg = feature.defaultConfig;
  return {
    name: `${feature.code} Baseline Profile`,
    status: 'active',
    description: feature.description,
    expectedVersion: 1,
    sovereignConsole: {
      workspace_slug: asString(cfg.workspace_slug, 'acme-sovereign-prod'),
      dashboard_load_ms: asNumberString(cfg.dashboard_load_ms, '480'),
      log_row_count: asNumberString(cfg.log_row_count, '125000'),
      policy_prompt: asString(cfg.policy_prompt, ''),
    },
    desktopAiHub: {
      runtime_engine: asString(cfg.runtime_engine, 'llama.cpp-metal-b4200'),
      model_gguf: asString(cfg.model_gguf, 'qwen2.5-coder-7b-instruct-q4_k_m.gguf'),
      available_ram_gb: asNumberString(cfg.available_ram_gb, '32'),
      required_ram_gb: asNumberString(cfg.required_ram_gb, '8'),
      model_start_seconds: asNumberString(cfg.model_start_seconds, '3.4'),
    },
    airGappedK8s: {
      cluster_name: asString(cfg.cluster_name, 'sovereign-k8s-eu-west-1'),
      helm_chart_version: asString(cfg.helm_chart_version, '2.15.0'),
      offline_deploy_minutes: asNumberString(cfg.offline_deploy_minutes, '14'),
      cve_critical_count: asNumberString(cfg.cve_critical_count, '0'),
      sbom_slsa_signed: asBoolean(cfg.sbom_slsa_signed, true),
    },
    semanticRateLimiter: {
      model_tier: asString(cfg.model_tier, 'frontier-reasoning'),
      tpm_limit: asNumberString(cfg.tpm_limit, '250000'),
      requested_tokens: asNumberString(cfg.requested_tokens, '4096'),
      active_streams: asNumberString(cfg.active_streams, '12'),
      max_concurrent_streams: asNumberString(cfg.max_concurrent_streams, '50'),
      stream_aborted: asBoolean(cfg.stream_aborted, false),
      unused_tokens: asNumberString(cfg.unused_tokens, '1024'),
    },
    skillDistillation: {
      skill_name: asString(cfg.skill_name, 'incident-triage-classifier'),
      teacher_model: asString(cfg.teacher_model, 'claude-sonnet-4-5'),
      student_model: asString(cfg.student_model, 'qwen2.5-3b-instruct-ft'),
      train_score_pct: asNumberString(cfg.train_score_pct, '94.2'),
      holdout_score_pct: asNumberString(cfg.holdout_score_pct, '91.8'),
      teacher_parity_pct: asNumberString(cfg.teacher_parity_pct, '97.4'),
      cost_reduction_pct: asNumberString(cfg.cost_reduction_pct, '84.5'),
    },
  };
}

function draftFromRecord(feature: FeatureDefinition, record: ControlRecord): FormDraft {
  const base = createDefaultDraft(feature);
  const cfg = record.config;
  return {
    ...base,
    name: record.name,
    status: toRecordStatus(record.status),
    description: record.description,
    expectedVersion: record.version,
    sovereignConsole: {
      workspace_slug: asString(cfg.workspace_slug, base.sovereignConsole.workspace_slug),
      dashboard_load_ms: asNumberString(
        cfg.dashboard_load_ms,
        base.sovereignConsole.dashboard_load_ms,
      ),
      log_row_count: asNumberString(cfg.log_row_count, base.sovereignConsole.log_row_count),
      policy_prompt: asString(cfg.policy_prompt, base.sovereignConsole.policy_prompt),
    },
    desktopAiHub: {
      runtime_engine: asString(cfg.runtime_engine, base.desktopAiHub.runtime_engine),
      model_gguf: asString(cfg.model_gguf, base.desktopAiHub.model_gguf),
      available_ram_gb: asNumberString(cfg.available_ram_gb, base.desktopAiHub.available_ram_gb),
      required_ram_gb: asNumberString(cfg.required_ram_gb, base.desktopAiHub.required_ram_gb),
      model_start_seconds: asNumberString(
        cfg.model_start_seconds,
        base.desktopAiHub.model_start_seconds,
      ),
    },
    airGappedK8s: {
      cluster_name: asString(cfg.cluster_name, base.airGappedK8s.cluster_name),
      helm_chart_version: asString(cfg.helm_chart_version, base.airGappedK8s.helm_chart_version),
      offline_deploy_minutes: asNumberString(
        cfg.offline_deploy_minutes,
        base.airGappedK8s.offline_deploy_minutes,
      ),
      cve_critical_count: asNumberString(
        cfg.cve_critical_count,
        base.airGappedK8s.cve_critical_count,
      ),
      sbom_slsa_signed: asBoolean(cfg.sbom_slsa_signed, base.airGappedK8s.sbom_slsa_signed),
    },
    semanticRateLimiter: {
      model_tier: asString(cfg.model_tier, base.semanticRateLimiter.model_tier),
      tpm_limit: asNumberString(cfg.tpm_limit, base.semanticRateLimiter.tpm_limit),
      requested_tokens: asNumberString(
        cfg.requested_tokens,
        base.semanticRateLimiter.requested_tokens,
      ),
      active_streams: asNumberString(cfg.active_streams, base.semanticRateLimiter.active_streams),
      max_concurrent_streams: asNumberString(
        cfg.max_concurrent_streams,
        base.semanticRateLimiter.max_concurrent_streams,
      ),
      stream_aborted: asBoolean(cfg.stream_aborted, base.semanticRateLimiter.stream_aborted),
      unused_tokens: asNumberString(cfg.unused_tokens, base.semanticRateLimiter.unused_tokens),
    },
    skillDistillation: {
      skill_name: asString(cfg.skill_name, base.skillDistillation.skill_name),
      teacher_model: asString(cfg.teacher_model, base.skillDistillation.teacher_model),
      student_model: asString(cfg.student_model, base.skillDistillation.student_model),
      train_score_pct: asNumberString(cfg.train_score_pct, base.skillDistillation.train_score_pct),
      holdout_score_pct: asNumberString(
        cfg.holdout_score_pct,
        base.skillDistillation.holdout_score_pct,
      ),
      teacher_parity_pct: asNumberString(
        cfg.teacher_parity_pct,
        base.skillDistillation.teacher_parity_pct,
      ),
      cost_reduction_pct: asNumberString(
        cfg.cost_reduction_pct,
        base.skillDistillation.cost_reduction_pct,
      ),
    },
  };
}

function buildConfigFromDraft(code: Batch15FeatureCode, draft: FormDraft): Record<string, unknown> {
  switch (code) {
    case 'R38-F71':
      return {
        workspace_slug: draft.sovereignConsole.workspace_slug.trim(),
        dashboard_load_ms: parseFiniteNumber(draft.sovereignConsole.dashboard_load_ms, 0),
        log_row_count: parseNonNegativeInt(draft.sovereignConsole.log_row_count, 0),
        policy_prompt: draft.sovereignConsole.policy_prompt.trim(),
      };
    case 'R38-F72':
      return {
        runtime_engine: draft.desktopAiHub.runtime_engine.trim(),
        model_gguf: draft.desktopAiHub.model_gguf.trim(),
        available_ram_gb: parseFiniteNumber(draft.desktopAiHub.available_ram_gb, 0),
        required_ram_gb: parseFiniteNumber(draft.desktopAiHub.required_ram_gb, 0),
        model_start_seconds: parseFiniteNumber(draft.desktopAiHub.model_start_seconds, 0),
      };
    case 'R38-F73':
      return {
        cluster_name: draft.airGappedK8s.cluster_name.trim(),
        helm_chart_version: draft.airGappedK8s.helm_chart_version.trim(),
        offline_deploy_minutes: parseFiniteNumber(draft.airGappedK8s.offline_deploy_minutes, 0),
        cve_critical_count: parseNonNegativeInt(draft.airGappedK8s.cve_critical_count, 0),
        sbom_slsa_signed: draft.airGappedK8s.sbom_slsa_signed,
      };
    case 'R38-F74':
      return {
        model_tier: draft.semanticRateLimiter.model_tier.trim(),
        tpm_limit: parseNonNegativeInt(draft.semanticRateLimiter.tpm_limit, 0),
        requested_tokens: parseNonNegativeInt(draft.semanticRateLimiter.requested_tokens, 0),
        active_streams: parseNonNegativeInt(draft.semanticRateLimiter.active_streams, 0),
        max_concurrent_streams: parseNonNegativeInt(
          draft.semanticRateLimiter.max_concurrent_streams,
          1,
        ),
        stream_aborted: draft.semanticRateLimiter.stream_aborted,
        unused_tokens: parseNonNegativeInt(draft.semanticRateLimiter.unused_tokens, 0),
      };
    case 'R38-F75':
      return {
        skill_name: draft.skillDistillation.skill_name.trim(),
        teacher_model: draft.skillDistillation.teacher_model.trim(),
        student_model: draft.skillDistillation.student_model.trim(),
        train_score_pct: parseFiniteNumber(draft.skillDistillation.train_score_pct, 0),
        holdout_score_pct: parseFiniteNumber(draft.skillDistillation.holdout_score_pct, 0),
        teacher_parity_pct: parseFiniteNumber(draft.skillDistillation.teacher_parity_pct, 0),
        cost_reduction_pct: parseFiniteNumber(draft.skillDistillation.cost_reduction_pct, 0),
      };
  }
}

function summarizeConfig(code: Batch15FeatureCode, config: Record<string, unknown>): string[] {
  switch (code) {
    case 'R38-F71':
      return [
        `workspace: ${asString(config.workspace_slug, '-')}`,
        `load: ${asNumberString(config.dashboard_load_ms, '-')}ms`,
        `rows: ${asNumberString(config.log_row_count, '-')}`,
      ];
    case 'R38-F72':
      return [
        `engine: ${asString(config.runtime_engine, '-')}`,
        `model: ${asString(config.model_gguf, '-')}`,
        `RAM: ${asNumberString(config.required_ram_gb, '-')}/${asNumberString(config.available_ram_gb, '-')} GB`,
        `start: ${asNumberString(config.model_start_seconds, '-')}s`,
      ];
    case 'R38-F73':
      return [
        `cluster: ${asString(config.cluster_name, '-')}`,
        `helm: ${asString(config.helm_chart_version, '-')}`,
        `deploy: ${asNumberString(config.offline_deploy_minutes, '-')}m`,
        `critical CVEs: ${asNumberString(config.cve_critical_count, '0')}`,
        asBoolean(config.sbom_slsa_signed, false) ? 'SLSA signed' : 'unsigned',
      ];
    case 'R38-F74':
      return [
        `tier: ${asString(config.model_tier, '-')}`,
        `TPM: ${asNumberString(config.tpm_limit, '-')}`,
        `req: ${asNumberString(config.requested_tokens, '-')}`,
        `streams: ${asNumberString(config.active_streams, '0')}/${asNumberString(config.max_concurrent_streams, '0')}`,
        `unused: ${asNumberString(config.unused_tokens, '0')}`,
        asBoolean(config.stream_aborted, false) ? 'aborted' : 'healthy stream',
      ];
    case 'R38-F75':
      return [
        `skill: ${asString(config.skill_name, '-')}`,
        `${asString(config.teacher_model, '-')} -> ${asString(config.student_model, '-')}`,
        `train: ${asNumberString(config.train_score_pct, '-')}%`,
        `holdout: ${asNumberString(config.holdout_score_pct, '-')}%`,
        `parity: ${asNumberString(config.teacher_parity_pct, '-')}%`,
        `cost -${asNumberString(config.cost_reduction_pct, '-')}%`,
      ];
  }
}

function healthBadgeClasses(status: HealthState['status']): string {
  switch (status) {
    case 'healthy':
      return 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300';
    case 'degraded':
      return 'border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300';
    case 'unavailable':
      return 'border-rose-500/40 bg-rose-500/10 text-rose-700 dark:text-rose-300';
    case 'checking':
      return 'border-sky-500/40 bg-sky-500/10 text-sky-700 dark:text-sky-300';
    default:
      return 'border-slate-300 bg-slate-100 text-slate-700 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300';
  }
}

function statusPillClasses(status: string): string {
  switch (status) {
    case 'active':
      return 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300';
    case 'paused':
      return 'bg-amber-500/15 text-amber-700 dark:text-amber-300';
    case 'archived':
      return 'bg-slate-500/15 text-slate-700 dark:text-slate-300';
    default:
      return 'bg-sky-500/15 text-sky-700 dark:text-sky-300';
  }
}

export function Batch15ControlPage() {
  const tokenInputId = useId();
  const searchInputId = useId();
  const formHeadingId = useId();

  const [activeCode, setActiveCode] = useState<Batch15FeatureCode>('R38-F71');
  const [tokenInput, setTokenInput] = useState<string>(() => {
    try {
      return window.sessionStorage.getItem(SESSION_STORAGE_TOKEN_KEY) ?? '';
    } catch {
      return '';
    }
  });
  const [savedToken, setSavedToken] = useState<string>(() => {
    try {
      return window.sessionStorage.getItem(SESSION_STORAGE_TOKEN_KEY) ?? '';
    } catch {
      return '';
    }
  });
  const [showToken, setShowToken] = useState<boolean>(false);
  const [tokenMessage, setTokenMessage] = useState<string | null>(null);

  const [recordsByFeature, setRecordsByFeature] = useState<
    Partial<Record<Batch15FeatureCode, ControlRecord[]>>
  >({});
  const [healthByFeature, setHealthByFeature] = useState<
    Partial<Record<Batch15FeatureCode, HealthState>>
  >({});
  const [loadingList, setLoadingList] = useState<boolean>(false);
  const [submitting, setSubmitting] = useState<boolean>(false);
  const [busyRecordId, setBusyRecordId] = useState<string | null>(null);

  const [errorState, setErrorState] = useState<ApiErrorState | null>(null);
  const [successMessage, setSuccessMessage] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [editingRecordId, setEditingRecordId] = useState<string | null>(null);

  const activeFeature = useMemo(
    () => FEATURES.find((item) => item.code === activeCode) ?? FEATURES[0],
    [activeCode],
  );

  const [draft, setDraft] = useState<FormDraft>(() => createDefaultDraft(FEATURES[0]));
  const tabRefs = useRef<Partial<Record<Batch15FeatureCode, HTMLButtonElement | null>>>({});

  const activeHealth: HealthState = healthByFeature[activeFeature.code] ?? {
    status: 'idle',
    detail: 'Not checked yet',
  };

  const activeRecords = useMemo(
    () => recordsByFeature[activeFeature.code] ?? [],
    [recordsByFeature, activeFeature.code],
  );

  const filteredRecords = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) {
      return activeRecords;
    }
    return activeRecords.filter((rec) => {
      const haystack = `${rec.id} ${rec.name} ${rec.status} ${rec.description} ${JSON.stringify(
        rec.config,
      )}`.toLowerCase();
      return haystack.includes(q);
    });
  }, [activeRecords, searchQuery]);

  const checkHealth = useCallback(
    async (feature: FeatureDefinition) => {
      setHealthByFeature((prev) => ({
        ...prev,
        [feature.code]: { status: 'checking', detail: 'Probing endpoint...' },
      }));
      try {
        const response = await platformFetch(`${feature.endpoint}/health`, {
          method: 'GET',
          headers: buildAuthHeaders(savedToken),
        });
        const checkedAt = new Date().toLocaleTimeString();
        if (response.ok) {
          let label = 'healthy';
          let detail = 'Service operational';
          try {
            const payload: unknown = await response.json();
            if (isPlainObject(payload)) {
              const rawStatus = asString(payload.status, 'healthy').toLowerCase();
              if (rawStatus === 'degraded' || rawStatus === 'warning') {
                label = 'degraded';
              }
              detail = asString(payload.detail ?? payload.message, `HTTP ${response.status}`);
            }
          } catch {
            detail = `HTTP ${response.status}`;
          }
          setHealthByFeature((prev) => ({
            ...prev,
            [feature.code]: {
              status: label === 'degraded' ? 'degraded' : 'healthy',
              detail,
              checkedAt,
            },
          }));
          return;
        }
        setHealthByFeature((prev) => ({
          ...prev,
          [feature.code]: {
            status: 'degraded',
            detail: `HTTP ${response.status}`,
            checkedAt,
          },
        }));
      } catch (err) {
        setHealthByFeature((prev) => ({
          ...prev,
          [feature.code]: {
            status: 'degraded',
            detail: err instanceof Error ? err.message : 'Network error',
            checkedAt: new Date().toLocaleTimeString(),
          },
        }));
      }
    },
    [savedToken],
  );

  const loadRecords = useCallback(
    async (feature: FeatureDefinition) => {
      setLoadingList(true);
      setErrorState(null);
      try {
        const response = await platformFetch(feature.endpoint, {
          method: 'GET',
          headers: buildAuthHeaders(savedToken),
        });
        if (!response.ok) {
          const parsed = await parseErrorResponse(response);
          setErrorState(parsed);
          return;
        }
        const payload: unknown = await response.json();
        const items = extractRecords(payload);
        setRecordsByFeature((prev) => ({
          ...prev,
          [feature.code]: items,
        }));
      } catch (err) {
        setErrorState({
          status: null,
          detail: err instanceof Error ? err.message : 'Failed to fetch records',
          isConflict: false,
        });
      } finally {
        setLoadingList(false);
      }
    },
    [savedToken],
  );

  useEffect(() => {
    setEditingRecordId(null);
    setErrorState(null);
    setSuccessMessage(null);
    setSearchQuery('');
    setDraft(createDefaultDraft(activeFeature));
    void checkHealth(activeFeature);
    void loadRecords(activeFeature);
  }, [activeFeature, checkHealth, loadRecords]);

  const handleSaveToken = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const cleaned = tokenInput.trim();
    try {
      if (cleaned) {
        window.sessionStorage.setItem(SESSION_STORAGE_TOKEN_KEY, cleaned);
      } else {
        window.sessionStorage.removeItem(SESSION_STORAGE_TOKEN_KEY);
      }
      setSavedToken(cleaned);
      setTokenMessage(
        cleaned
          ? 'Bearer token saved in sessionStorage.'
          : 'Bearer token cleared from sessionStorage.',
      );
    } catch {
      setTokenMessage('Unable to access sessionStorage in this browser context.');
    }
  };

  const handleClearToken = () => {
    setTokenInput('');
    setSavedToken('');
    try {
      window.sessionStorage.removeItem(SESSION_STORAGE_TOKEN_KEY);
      setTokenMessage('Bearer token cleared.');
    } catch {
      setTokenMessage('Cleared in memory.');
    }
  };

  const handleTabKeyDown = (event: KeyboardEvent<HTMLButtonElement>, currentIndex: number) => {
    let targetIndex = -1;
    if (event.key === 'ArrowRight') {
      targetIndex = (currentIndex + 1) % FEATURES.length;
    } else if (event.key === 'ArrowLeft') {
      targetIndex = (currentIndex - 1 + FEATURES.length) % FEATURES.length;
    } else if (event.key === 'Home') {
      targetIndex = 0;
    } else if (event.key === 'End') {
      targetIndex = FEATURES.length - 1;
    }
    if (targetIndex >= 0) {
      event.preventDefault();
      const targetFeature = FEATURES[targetIndex];
      setActiveCode(targetFeature.code);
      tabRefs.current[targetFeature.code]?.focus();
    }
  };

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setSubmitting(true);
    setErrorState(null);
    setSuccessMessage(null);

    const trimmedName = draft.name.trim();
    if (!trimmedName) {
      setErrorState({ status: null, detail: 'Name is required.', isConflict: false });
      setSubmitting(false);
      return;
    }

    const config = buildConfigFromDraft(activeFeature.code, draft);

    try {
      if (editingRecordId) {
        const response = await platformFetch(
          `${activeFeature.endpoint}/${encodeURIComponent(editingRecordId)}`,
          {
            method: 'PATCH',
            headers: buildAuthHeaders(savedToken),
            body: JSON.stringify({
              name: trimmedName,
              status: draft.status,
              description: draft.description.trim(),
              expected_version: draft.expectedVersion,
              config,
            }),
          },
        );
        if (!response.ok) {
          setErrorState(await parseErrorResponse(response));
          return;
        }
        setSuccessMessage(
          `Updated ${activeFeature.code} record "${trimmedName}" (expected_version=${draft.expectedVersion}).`,
        );
        setEditingRecordId(null);
        setDraft(createDefaultDraft(activeFeature));
        await loadRecords(activeFeature);
      } else {
        const idempotencyKey = generateIdempotencyKey(activeFeature.code);
        const response = await platformFetch(activeFeature.endpoint, {
          method: 'POST',
          headers: buildAuthHeaders(savedToken, idempotencyKey),
          body: JSON.stringify({
            name: trimmedName,
            status: draft.status,
            description: draft.description.trim(),
            config,
          }),
        });
        if (!response.ok) {
          setErrorState(await parseErrorResponse(response));
          return;
        }
        setSuccessMessage(
          `Created ${activeFeature.code} record "${trimmedName}" (Idempotency-Key: ${idempotencyKey}).`,
        );
        setDraft(createDefaultDraft(activeFeature));
        await loadRecords(activeFeature);
      }
    } catch (err) {
      setErrorState({
        status: null,
        detail: err instanceof Error ? err.message : 'Request failed',
        isConflict: false,
      });
    } finally {
      setSubmitting(false);
    }
  };

  const handleQuickStatusUpdate = async (record: ControlRecord, nextStatus: RecordStatus) => {
    setBusyRecordId(record.id);
    setErrorState(null);
    setSuccessMessage(null);
    try {
      const response = await platformFetch(`${activeFeature.endpoint}/${encodeURIComponent(record.id)}`, {
        method: 'PATCH',
        headers: buildAuthHeaders(savedToken),
        body: JSON.stringify({
          status: nextStatus,
          expected_version: record.version,
        }),
      });
      if (!response.ok) {
        setErrorState(await parseErrorResponse(response));
        return;
      }
      setSuccessMessage(
        `Updated "${record.name}" status to ${nextStatus} (expected_version=${record.version}).`,
      );
      await loadRecords(activeFeature);
    } catch (err) {
      setErrorState({
        status: null,
        detail: err instanceof Error ? err.message : 'Failed to update status',
        isConflict: false,
      });
    } finally {
      setBusyRecordId(null);
    }
  };

  const handleDelete = async (record: ControlRecord) => {
    setBusyRecordId(record.id);
    setErrorState(null);
    setSuccessMessage(null);
    try {
      const response = await platformFetch(`${activeFeature.endpoint}/${encodeURIComponent(record.id)}`, {
        method: 'DELETE',
        headers: buildAuthHeaders(savedToken),
      });
      if (!response.ok) {
        setErrorState(await parseErrorResponse(response));
        return;
      }
      if (editingRecordId === record.id) {
        setEditingRecordId(null);
        setDraft(createDefaultDraft(activeFeature));
      }
      setSuccessMessage(`Deleted "${record.name}".`);
      await loadRecords(activeFeature);
    } catch (err) {
      setErrorState({
        status: null,
        detail: err instanceof Error ? err.message : 'Failed to delete record',
        isConflict: false,
      });
    } finally {
      setBusyRecordId(null);
    }
  };

  const startEditing = (record: ControlRecord) => {
    setEditingRecordId(record.id);
    setDraft(draftFromRecord(activeFeature, record));
    setErrorState(null);
    setSuccessMessage(null);
  };

  const cancelEditing = () => {
    setEditingRecordId(null);
    setDraft(createDefaultDraft(activeFeature));
  };

  const renderDomainFields = () => {
    switch (activeFeature.code) {
      case 'R38-F71':
        return (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            <label className="flex flex-col gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
              workspace_slug
              <input
                type="text"
                value={draft.sovereignConsole.workspace_slug}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    sovereignConsole: { ...prev.sovereignConsole, workspace_slug: e.target.value },
                  }))
                }
                className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                required
              />
            </label>
            <label className="flex flex-col gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
              dashboard_load_ms
              <input
                type="number"
                step="any"
                value={draft.sovereignConsole.dashboard_load_ms}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    sovereignConsole: {
                      ...prev.sovereignConsole,
                      dashboard_load_ms: e.target.value,
                    },
                  }))
                }
                className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                required
              />
            </label>
            <label className="flex flex-col gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
              log_row_count
              <input
                type="number"
                min="0"
                value={draft.sovereignConsole.log_row_count}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    sovereignConsole: { ...prev.sovereignConsole, log_row_count: e.target.value },
                  }))
                }
                className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                required
              />
            </label>
            <label className="flex flex-col gap-1 text-xs font-medium text-slate-700 dark:text-slate-300 md:col-span-2">
              policy_prompt
              <textarea
                rows={2}
                value={draft.sovereignConsole.policy_prompt}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    sovereignConsole: { ...prev.sovereignConsole, policy_prompt: e.target.value },
                  }))
                }
                className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                required
              />
            </label>
          </div>
        );
      case 'R38-F72':
        return (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            <label className="flex flex-col gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
              runtime_engine
              <input
                type="text"
                value={draft.desktopAiHub.runtime_engine}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    desktopAiHub: { ...prev.desktopAiHub, runtime_engine: e.target.value },
                  }))
                }
                className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                required
              />
            </label>
            <label className="flex flex-col gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
              model_gguf
              <input
                type="text"
                value={draft.desktopAiHub.model_gguf}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    desktopAiHub: { ...prev.desktopAiHub, model_gguf: e.target.value },
                  }))
                }
                className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                required
              />
            </label>
            <label className="flex flex-col gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
              available_ram_gb
              <input
                type="number"
                step="any"
                value={draft.desktopAiHub.available_ram_gb}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    desktopAiHub: { ...prev.desktopAiHub, available_ram_gb: e.target.value },
                  }))
                }
                className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                required
              />
            </label>
            <label className="flex flex-col gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
              required_ram_gb
              <input
                type="number"
                step="any"
                value={draft.desktopAiHub.required_ram_gb}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    desktopAiHub: { ...prev.desktopAiHub, required_ram_gb: e.target.value },
                  }))
                }
                className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                required
              />
            </label>
            <label className="flex flex-col gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
              model_start_seconds
              <input
                type="number"
                step="any"
                value={draft.desktopAiHub.model_start_seconds}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    desktopAiHub: { ...prev.desktopAiHub, model_start_seconds: e.target.value },
                  }))
                }
                className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                required
              />
            </label>
          </div>
        );
      case 'R38-F73':
        return (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            <label className="flex flex-col gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
              cluster_name
              <input
                type="text"
                value={draft.airGappedK8s.cluster_name}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    airGappedK8s: { ...prev.airGappedK8s, cluster_name: e.target.value },
                  }))
                }
                className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                required
              />
            </label>
            <label className="flex flex-col gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
              helm_chart_version
              <input
                type="text"
                value={draft.airGappedK8s.helm_chart_version}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    airGappedK8s: { ...prev.airGappedK8s, helm_chart_version: e.target.value },
                  }))
                }
                className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                required
              />
            </label>
            <label className="flex flex-col gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
              offline_deploy_minutes
              <input
                type="number"
                step="any"
                value={draft.airGappedK8s.offline_deploy_minutes}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    airGappedK8s: { ...prev.airGappedK8s, offline_deploy_minutes: e.target.value },
                  }))
                }
                className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                required
              />
            </label>
            <label className="flex flex-col gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
              cve_critical_count
              <input
                type="number"
                min="0"
                value={draft.airGappedK8s.cve_critical_count}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    airGappedK8s: { ...prev.airGappedK8s, cve_critical_count: e.target.value },
                  }))
                }
                className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                required
              />
            </label>
            <label className="flex items-center gap-2 text-xs font-medium text-slate-700 dark:text-slate-300 md:col-span-2">
              <input
                type="checkbox"
                checked={draft.airGappedK8s.sbom_slsa_signed}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    airGappedK8s: { ...prev.airGappedK8s, sbom_slsa_signed: e.target.checked },
                  }))
                }
                className="h-4 w-4 rounded border-slate-300 text-indigo-600"
              />
              sbom_slsa_signed
            </label>
          </div>
        );
      case 'R38-F74':
        return (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            <label className="flex flex-col gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
              model_tier
              <input
                type="text"
                value={draft.semanticRateLimiter.model_tier}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    semanticRateLimiter: { ...prev.semanticRateLimiter, model_tier: e.target.value },
                  }))
                }
                className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                required
              />
            </label>
            <label className="flex flex-col gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
              tpm_limit
              <input
                type="number"
                min="0"
                value={draft.semanticRateLimiter.tpm_limit}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    semanticRateLimiter: { ...prev.semanticRateLimiter, tpm_limit: e.target.value },
                  }))
                }
                className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                required
              />
            </label>
            <label className="flex flex-col gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
              requested_tokens
              <input
                type="number"
                min="0"
                value={draft.semanticRateLimiter.requested_tokens}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    semanticRateLimiter: {
                      ...prev.semanticRateLimiter,
                      requested_tokens: e.target.value,
                    },
                  }))
                }
                className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                required
              />
            </label>
            <label className="flex flex-col gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
              active_streams
              <input
                type="number"
                min="0"
                value={draft.semanticRateLimiter.active_streams}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    semanticRateLimiter: {
                      ...prev.semanticRateLimiter,
                      active_streams: e.target.value,
                    },
                  }))
                }
                className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                required
              />
            </label>
            <label className="flex flex-col gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
              max_concurrent_streams
              <input
                type="number"
                min="1"
                value={draft.semanticRateLimiter.max_concurrent_streams}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    semanticRateLimiter: {
                      ...prev.semanticRateLimiter,
                      max_concurrent_streams: e.target.value,
                    },
                  }))
                }
                className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                required
              />
            </label>
            <label className="flex flex-col gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
              unused_tokens
              <input
                type="number"
                min="0"
                value={draft.semanticRateLimiter.unused_tokens}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    semanticRateLimiter: {
                      ...prev.semanticRateLimiter,
                      unused_tokens: e.target.value,
                    },
                  }))
                }
                className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                required
              />
            </label>
            <label className="flex items-center gap-2 text-xs font-medium text-slate-700 dark:text-slate-300 md:col-span-2">
              <input
                type="checkbox"
                checked={draft.semanticRateLimiter.stream_aborted}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    semanticRateLimiter: {
                      ...prev.semanticRateLimiter,
                      stream_aborted: e.target.checked,
                    },
                  }))
                }
                className="h-4 w-4 rounded border-slate-300 text-indigo-600"
              />
              stream_aborted
            </label>
          </div>
        );
      case 'R38-F75':
        return (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            <label className="flex flex-col gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
              skill_name
              <input
                type="text"
                value={draft.skillDistillation.skill_name}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    skillDistillation: { ...prev.skillDistillation, skill_name: e.target.value },
                  }))
                }
                className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                required
              />
            </label>
            <label className="flex flex-col gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
              teacher_model
              <input
                type="text"
                value={draft.skillDistillation.teacher_model}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    skillDistillation: { ...prev.skillDistillation, teacher_model: e.target.value },
                  }))
                }
                className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                required
              />
            </label>
            <label className="flex flex-col gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
              student_model
              <input
                type="text"
                value={draft.skillDistillation.student_model}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    skillDistillation: { ...prev.skillDistillation, student_model: e.target.value },
                  }))
                }
                className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                required
              />
            </label>
            <label className="flex flex-col gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
              train_score_pct
              <input
                type="number"
                step="any"
                value={draft.skillDistillation.train_score_pct}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    skillDistillation: {
                      ...prev.skillDistillation,
                      train_score_pct: e.target.value,
                    },
                  }))
                }
                className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                required
              />
            </label>
            <label className="flex flex-col gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
              holdout_score_pct
              <input
                type="number"
                step="any"
                value={draft.skillDistillation.holdout_score_pct}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    skillDistillation: {
                      ...prev.skillDistillation,
                      holdout_score_pct: e.target.value,
                    },
                  }))
                }
                className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                required
              />
            </label>
            <label className="flex flex-col gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
              teacher_parity_pct
              <input
                type="number"
                step="any"
                value={draft.skillDistillation.teacher_parity_pct}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    skillDistillation: {
                      ...prev.skillDistillation,
                      teacher_parity_pct: e.target.value,
                    },
                  }))
                }
                className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                required
              />
            </label>
            <label className="flex flex-col gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
              cost_reduction_pct
              <input
                type="number"
                step="any"
                value={draft.skillDistillation.cost_reduction_pct}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    skillDistillation: {
                      ...prev.skillDistillation,
                      cost_reduction_pct: e.target.value,
                    },
                  }))
                }
                className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                required
              />
            </label>
          </div>
        );
    }
  };

  return (
    <div className="mx-auto flex w-full max-w-6xl flex-col gap-6 p-4 md:p-6">
      <header className="flex flex-col gap-3 rounded-xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-950">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-indigo-600 dark:text-indigo-400">
              <Layers size={14} aria-hidden="true" />
              Jervis World · Batch 15 Control Plane (R38-F71..R38-F75)
            </div>
            <h1 className="mt-1 text-xl font-semibold text-slate-900 dark:text-slate-100">
              Sovereign Console, Local AI Hub, Air-Gapped K8s, Rate-Limiter &amp; Skill Distillation
            </h1>
          </div>
          <span
            className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium ${healthBadgeClasses(activeHealth.status)}`}
            aria-live="polite"
          >
            <Activity size={13} aria-hidden="true" />
            {activeFeature.code}: {activeHealth.status}
          </span>
        </div>

        <form
          onSubmit={handleSaveToken}
          className="mt-1 flex flex-wrap items-end gap-2 rounded-lg border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-900/60"
        >
          <div className="flex min-w-[240px] flex-1 flex-col gap-1">
            <label
              htmlFor={tokenInputId}
              className="flex items-center gap-1.5 text-xs font-medium text-slate-700 dark:text-slate-300"
            >
              <KeyRound size={13} aria-hidden="true" />
              Bearer API Token (sessionStorage: {SESSION_STORAGE_TOKEN_KEY})
            </label>
            <div className="relative flex items-center">
              <input
                id={tokenInputId}
                type={showToken ? 'text' : 'password'}
                value={tokenInput}
                onChange={(e) => setTokenInput(e.target.value)}
                placeholder="Paste Bearer token (without 'Bearer ' prefix)"
                autoComplete="off"
                className="w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 pr-9 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
              />
              <button
                type="button"
                onClick={() => setShowToken((prev) => !prev)}
                aria-label={showToken ? 'Hide token' : 'Show token'}
                className="absolute right-2 rounded p-1 text-slate-500 hover:text-slate-700 dark:hover:text-slate-200"
              >
                {showToken ? <EyeOff size={15} /> : <Eye size={15} />}
              </button>
            </div>
          </div>
          <button
            type="submit"
            className="rounded-md bg-indigo-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-indigo-700"
          >
            Save Token
          </button>
          <button
            type="button"
            onClick={handleClearToken}
            className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            Clear
          </button>
          {tokenMessage && (
            <p className="w-full text-xs text-slate-600 dark:text-slate-400" role="status">
              {tokenMessage}
            </p>
          )}
        </form>
      </header>

      <div
        role="tablist"
        aria-label="Batch 15 feature controls"
        className="flex flex-wrap gap-2"
      >
        {FEATURES.map((feature, index) => {
          const isSelected = feature.code === activeFeature.code;
          return (
            <button
              key={feature.code}
              ref={(el) => {
                tabRefs.current[feature.code] = el;
              }}
              id={`tab-${feature.code}`}
              role="tab"
              type="button"
              aria-selected={isSelected}
              aria-controls={`panel-${feature.code}`}
              tabIndex={isSelected ? 0 : -1}
              onClick={() => setActiveCode(feature.code)}
              onKeyDown={(e) => handleTabKeyDown(e, index)}
              className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-2 text-xs font-medium transition ${
                isSelected
                  ? 'border-indigo-500 bg-indigo-600 text-white shadow-sm'
                  : 'border-slate-200 bg-white text-slate-700 hover:bg-slate-50 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-300 dark:hover:bg-slate-900'
              }`}
            >
              {renderFeatureIcon(feature.code)}
              <span>{feature.code}</span>
              <span className="hidden sm:inline">· {feature.label}</span>
            </button>
          );
        })}
      </div>

      <section
        id={`panel-${activeFeature.code}`}
        role="tabpanel"
        aria-labelledby={`tab-${activeFeature.code}`}
        className="flex flex-col gap-5 rounded-xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-950"
      >
        <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 pb-4 dark:border-slate-800">
          <div>
            <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
              {activeFeature.code} — {activeFeature.shortTitle}
            </h2>
            <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
              {activeFeature.description}
            </p>
            <p className="mt-1 font-mono text-xs text-slate-500 dark:text-slate-400">
              Endpoint: {activeFeature.endpoint}
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => void checkHealth(activeFeature)}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
            >
              <Activity size={13} aria-hidden="true" />
              Check Health
            </button>
            <button
              type="button"
              onClick={() => void loadRecords(activeFeature)}
              disabled={loadingList}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
            >
              <RefreshCw
                size={13}
                className={loadingList ? 'animate-spin' : undefined}
                aria-hidden="true"
              />
              Refresh
            </button>
          </div>
        </div>

        {errorState && (
          <div
            role="alert"
            className="flex items-start gap-2 rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-sm text-rose-800 dark:text-rose-200"
          >
            <AlertCircle size={16} className="mt-0.5 shrink-0" aria-hidden="true" />
            <div>
              <p className="font-medium">
                {errorState.isConflict
                  ? 'Version Conflict (HTTP 409)'
                  : errorState.status
                    ? `Request Error (HTTP ${errorState.status})`
                    : 'Validation / Network Error'}
              </p>
              <p className="text-xs opacity-90">{errorState.detail}</p>
            </div>
          </div>
        )}

        {successMessage && (
          <div
            role="status"
            className="flex items-start gap-2 rounded-lg border border-emerald-500/40 bg-emerald-500/10 p-3 text-sm text-emerald-800 dark:text-emerald-200"
          >
            <CheckCircle2 size={16} className="mt-0.5 shrink-0" aria-hidden="true" />
            <p className="text-xs font-medium">{successMessage}</p>
          </div>
        )}

        <form
          onSubmit={handleSubmit}
          aria-labelledby={formHeadingId}
          className="flex flex-col gap-4 rounded-lg border border-slate-200 bg-slate-50 p-4 dark:border-slate-800 dark:bg-slate-900/50"
        >
          <div className="flex items-center justify-between gap-2">
            <h3
              id={formHeadingId}
              className="flex items-center gap-1.5 text-sm font-semibold text-slate-900 dark:text-slate-100"
            >
              {editingRecordId ? (
                <>
                  <Pencil size={14} aria-hidden="true" />
                  Edit Record (expected_version={draft.expectedVersion})
                </>
              ) : (
                <>
                  <Plus size={14} aria-hidden="true" />
                  Create New Record (sends Idempotency-Key)
                </>
              )}
            </h3>
            {editingRecordId && (
              <button
                type="button"
                onClick={cancelEditing}
                className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
              >
                <X size={13} aria-hidden="true" />
                Cancel Edit
              </button>
            )}
          </div>

          <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
            <label className="flex flex-col gap-1 text-xs font-medium text-slate-700 dark:text-slate-300 md:col-span-2">
              Name
              <input
                type="text"
                value={draft.name}
                onChange={(e) => setDraft((prev) => ({ ...prev, name: e.target.value }))}
                className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                required
              />
            </label>
            <label className="flex flex-col gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
              Status
              <select
                value={draft.status}
                onChange={(e) =>
                  setDraft((prev) => ({ ...prev, status: toRecordStatus(e.target.value) }))
                }
                className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
              >
                {STATUS_OPTIONS.map((opt) => (
                  <option key={opt} value={opt}>
                    {opt}
                  </option>
                ))}
              </select>
            </label>
            <label className="flex flex-col gap-1 text-xs font-medium text-slate-700 dark:text-slate-300 md:col-span-3">
              Description
              <input
                type="text"
                value={draft.description}
                onChange={(e) => setDraft((prev) => ({ ...prev, description: e.target.value }))}
                className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
              />
            </label>
          </div>

          {renderDomainFields()}

          <div className="flex items-center justify-end gap-2 pt-1">
            <button
              type="submit"
              disabled={submitting}
              className="inline-flex items-center gap-1.5 rounded-md bg-indigo-600 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
            >
              {submitting ? (
                <Loader2 size={14} className="animate-spin" aria-hidden="true" />
              ) : editingRecordId ? (
                <Pencil size={14} aria-hidden="true" />
              ) : (
                <Plus size={14} aria-hidden="true" />
              )}
              {editingRecordId ? 'Save Changes (PATCH)' : 'Create Record (POST)'}
            </button>
          </div>
        </form>

        <div className="flex flex-col gap-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Records ({filteredRecords.length})
            </h3>
            <div className="relative w-full max-w-xs">
              <Search
                size={14}
                className="pointer-events-none absolute left-2.5 top-2.5 text-slate-400"
                aria-hidden="true"
              />
              <label htmlFor={searchInputId} className="sr-only">
                Filter records
              </label>
              <input
                id={searchInputId}
                type="search"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Filter by name, status, config..."
                className="w-full rounded-md border border-slate-300 bg-white py-1.5 pl-8 pr-3 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
              />
            </div>
          </div>

          {loadingList ? (
            <div className="flex items-center justify-center gap-2 rounded-lg border border-dashed border-slate-300 p-8 text-sm text-slate-500 dark:border-slate-700">
              <Loader2 size={16} className="animate-spin" aria-hidden="true" />
              Loading {activeFeature.code} records...
            </div>
          ) : filteredRecords.length === 0 ? (
            <div className="rounded-lg border border-dashed border-slate-300 p-8 text-center text-sm text-slate-500 dark:border-slate-700">
              No records found for {activeFeature.code}. Use the form above to create one.
            </div>
          ) : (
            <ul className="flex flex-col gap-3">
              {filteredRecords.map((record) => {
                const isBusy = busyRecordId === record.id;
                const chips = summarizeConfig(activeFeature.code, record.config);
                return (
                  <li
                    key={record.id}
                    className="flex flex-col gap-2 rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900/40"
                  >
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-semibold text-slate-900 dark:text-slate-100">
                            {record.name}
                          </span>
                          <span
                            className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${statusPillClasses(record.status)}`}
                          >
                            {record.status}
                          </span>
                          <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[11px] text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                            v{record.version}
                          </span>
                        </div>
                        {record.description && (
                          <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
                            {record.description}
                          </p>
                        )}
                      </div>

                      <div className="flex flex-wrap items-center gap-1.5">
                        <label className="sr-only" htmlFor={`status-${record.id}`}>
                          Update status for {record.name}
                        </label>
                        <select
                          id={`status-${record.id}`}
                          value={toRecordStatus(record.status)}
                          disabled={isBusy}
                          onChange={(e) =>
                            void handleQuickStatusUpdate(record, toRecordStatus(e.target.value))
                          }
                          className="rounded-md border border-slate-300 bg-white px-2 py-1 text-xs text-slate-800 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200"
                        >
                          {STATUS_OPTIONS.map((opt) => (
                            <option key={opt} value={opt}>
                              {opt}
                            </option>
                          ))}
                        </select>
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => startEditing(record)}
                          className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200"
                        >
                          <Pencil size={12} aria-hidden="true" />
                          Edit
                        </button>
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => void handleDelete(record)}
                          className="inline-flex items-center gap-1 rounded-md border border-rose-300 bg-white px-2.5 py-1 text-xs font-medium text-rose-700 hover:bg-rose-50 disabled:opacity-50 dark:border-rose-800 dark:bg-slate-950 dark:text-rose-300 dark:hover:bg-rose-950/40"
                        >
                          {isBusy ? (
                            <Loader2 size={12} className="animate-spin" aria-hidden="true" />
                          ) : (
                            <Trash2 size={12} aria-hidden="true" />
                          )}
                          Delete
                        </button>
                      </div>
                    </div>

                    <div className="flex flex-wrap gap-1.5 pt-1">
                      {chips.map((chip) => (
                        <span
                          key={chip}
                          className="rounded-md border border-slate-200 bg-slate-50 px-2 py-0.5 font-mono text-[11px] text-slate-700 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-300"
                        >
                          {chip}
                        </span>
                      ))}
                    </div>
                  </li>
                );
              })}
            </ul>
          )}
        </div>
      </section>
    </div>
  );
}
