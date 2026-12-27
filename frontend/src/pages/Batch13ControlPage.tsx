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
  Brain,
  CheckCircle2,
  Cpu,
  CreditCard,
  Eye,
  EyeOff,
  FileLock2,
  KeyRound,
  Layers,
  Loader2,
  Network,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  Trash2,
  X,
} from 'lucide-react';

type Batch13FeatureCode = 'R38-F61' | 'R38-F62' | 'R38-F63' | 'R38-F64' | 'R38-F65';

type RecordStatus = 'active' | 'draft' | 'paused' | 'archived';

interface FeatureDefinition {
  code: Batch13FeatureCode;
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

interface GpuAutoscaleFields {
  gpu_sku: string;
  runtime_engine: string;
  queue_depth: string;
  spot_price_usd_hr: string;
  on_demand_price_usd_hr: string;
  cold_start_seconds: string;
  weights_encrypted: boolean;
  spot_preempted: boolean;
}

interface AuditLedgerFields {
  trace_id: string;
  compliance_framework: string;
  prompt_text: string;
  response_text: string;
  archive_to_worm: boolean;
}

interface ReasoningBudgetFields {
  model_id: string;
  complexity_score: string;
  confidence_score: string;
  max_budget_tokens: string;
}

interface ChargebackMeteringFields {
  repo_slug: string;
  input_tokens: string;
  output_tokens: string;
  unit_cost_per_1k_usd: string;
  baseline_hourly_usd: string;
  stripe_customer_id: string;
  late_stream_flush: boolean;
}

interface EdgeMeshFields {
  model_gguf: string;
  peer_nodes: string;
  dropped_peer_id: string;
  pooled_tok_per_sec: string;
  mtls_verified: boolean;
}

interface FormDraft {
  name: string;
  status: RecordStatus;
  description: string;
  expectedVersion: number;
  gpuAutoscale: GpuAutoscaleFields;
  auditLedger: AuditLedgerFields;
  reasoningBudget: ReasoningBudgetFields;
  chargebackMetering: ChargebackMeteringFields;
  edgeMesh: EdgeMeshFields;
}

const SESSION_STORAGE_TOKEN_KEY = 'jervis_world_batch13_api_token';

const STATUS_OPTIONS: readonly RecordStatus[] = ['active', 'draft', 'paused', 'archived'];

const FEATURES: readonly FeatureDefinition[] = [
  {
    code: 'R38-F61',
    label: 'GPU Autoscale & Spot Arbiter',
    shortTitle: 'GPU Autoscale & Spot Instance Arbiter',
    description:
      'Arbitrate between spot and on-demand GPU capacity using queue depth, pricing differentials, cold-start latencies, weight encryption checks, and preemption state.',
    endpoint: '/api/v2/jervis_world/gpu-autoscale-spot-instance-arbiter',
    defaultConfig: {
      gpu_sku: 'H100-80GB',
      runtime_engine: 'vllm',
      queue_depth: 12,
      spot_price_usd_hr: 1.85,
      on_demand_price_usd_hr: 3.49,
      cold_start_seconds: 38,
      weights_encrypted: true,
      spot_preempted: false,
    },
  },
  {
    code: 'R38-F62',
    label: 'Cryptographic Signed Audit Ledger',
    shortTitle: 'Cryptographic Signed Audit Ledger',
    description:
      'Record immutable, cryptographically signed prompt/response audit entries tagged by trace ID and compliance framework with optional WORM archival.',
    endpoint: '/api/v2/jervis_world/cryptographic-signed-audit-ledger',
    defaultConfig: {
      trace_id: 'trc-batch13-0001',
      compliance_framework: 'SOC2-TypeII',
      prompt_text: 'Summarize Q4 risk controls.',
      response_text: 'All Q4 controls passed verification with zero open findings.',
      archive_to_worm: true,
    },
  },
  {
    code: 'R38-F63',
    label: 'Reasoning-Budget Governor',
    shortTitle: 'Reasoning-Budget & Thinking Governor',
    description:
      'Dynamically allocate thinking token budgets per model using task complexity scores, model confidence signals, and hard upper token ceilings.',
    endpoint: '/api/v2/jervis_world/reasoning-budget-thinking-governor',
    defaultConfig: {
      model_id: 'jervis-reasoner-r1',
      complexity_score: 0.72,
      confidence_score: 0.84,
      max_budget_tokens: 4096,
    },
  },
  {
    code: 'R38-F64',
    label: 'Cross-Repo Chargeback & Stripe Metering',
    shortTitle: 'Cross-Repo Chargeback & Stripe Metering',
    description:
      'Attribute input/output token spend and baseline compute rates across repositories with Stripe customer mapping and late-stream flush controls.',
    endpoint: '/api/v2/jervis_world/cross-repo-chargeback-stripe-metering',
    defaultConfig: {
      repo_slug: 'jervis-world/core-runtime',
      input_tokens: 125000,
      output_tokens: 42000,
      unit_cost_per_1k_usd: 0.0085,
      baseline_hourly_usd: 0.45,
      stripe_customer_id: 'cus_example_001',
      late_stream_flush: false,
    },
  },
  {
    code: 'R38-F65',
    label: 'Local Ollama/Llama.cpp Edge Mesh',
    shortTitle: 'Local Ollama/Llama.cpp Edge Mesh',
    description:
      'Coordinate quantized GGUF inference across peer edge nodes with dropout tracking, pooled throughput telemetry, and mTLS verification.',
    endpoint: '/api/v2/jervis_world/local-ollama-llamacpp-edge-mesh',
    defaultConfig: {
      model_gguf: 'llama-3.3-8b-q4_k_m.gguf',
      peer_nodes: ['edge-node-01', 'edge-node-02', 'edge-node-03'],
      dropped_peer_id: '',
      pooled_tok_per_sec: 86.5,
      mtls_verified: true,
    },
  },
] as const;

function renderFeatureIcon(code: Batch13FeatureCode) {
  switch (code) {
    case 'R38-F61':
      return <Cpu size={15} aria-hidden="true" />;
    case 'R38-F62':
      return <FileLock2 size={15} aria-hidden="true" />;
    case 'R38-F63':
      return <Brain size={15} aria-hidden="true" />;
    case 'R38-F64':
      return <CreditCard size={15} aria-hidden="true" />;
    case 'R38-F65':
      return <Network size={15} aria-hidden="true" />;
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

function asBoolean(value: unknown, fallback: boolean): boolean {
  if (typeof value === 'boolean') {
    return value;
  }
  return fallback;
}

function parseFiniteNumber(raw: string, fallback: number): number {
  const parsed = Number(raw);
  return Number.isFinite(parsed) ? parsed : fallback;
}

function parseCommaList(raw: string): string[] {
  return raw
    .split(',')
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
}

function generateIdempotencyKey(featureCode: Batch13FeatureCode): string {
  const randomPart =
    typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
      ? crypto.randomUUID()
      : `${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
  return `jw-${featureCode.toLowerCase()}-${randomPart}`;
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
    if (token.trim().length > 0) {
      window.sessionStorage.setItem(SESSION_STORAGE_TOKEN_KEY, token.trim());
    } else {
      window.sessionStorage.removeItem(SESSION_STORAGE_TOKEN_KEY);
    }
  } catch {
    // sessionStorage may be unavailable in restricted contexts
  }
}

function buildAuthHeaders(token: string, extra?: Record<string, string>): Record<string, string> {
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

function normalizeRecord(raw: unknown): ControlRecord | null {
  if (!isPlainObject(raw)) {
    return null;
  }
  const id = typeof raw.id === 'string' && raw.id.length > 0 ? raw.id : '';
  if (id.length === 0) {
    return null;
  }
  const name = typeof raw.name === 'string' ? raw.name : id;
  const status = typeof raw.status === 'string' ? raw.status : 'active';
  const description = typeof raw.description === 'string' ? raw.description : '';
  const version =
    typeof raw.version === 'number' && Number.isFinite(raw.version) ? raw.version : 1;
  const config = isPlainObject(raw.config) ? raw.config : {};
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
  const candidates: unknown[] = [];
  if (Array.isArray(payload)) {
    candidates.push(...payload);
  } else if (isPlainObject(payload)) {
    if (Array.isArray(payload.items)) {
      candidates.push(...payload.items);
    } else if (Array.isArray(payload.records)) {
      candidates.push(...payload.records);
    } else if (Array.isArray(payload.data)) {
      candidates.push(...payload.data);
    }
  }
  const normalized: ControlRecord[] = [];
  for (const item of candidates) {
    const rec = normalizeRecord(item);
    if (rec !== null) {
      normalized.push(rec);
    }
  }
  return normalized;
}

function parseApiError(status: number | null, payload: unknown, fallback: string): ApiErrorState {
  let detail = fallback;
  let code: string | undefined;
  if (isPlainObject(payload)) {
    if (typeof payload.detail === 'string' && payload.detail.length > 0) {
      detail = payload.detail;
    } else if (typeof payload.message === 'string' && payload.message.length > 0) {
      detail = payload.message;
    } else if (typeof payload.error === 'string' && payload.error.length > 0) {
      detail = payload.error;
    }
    if (typeof payload.code === 'string' && payload.code.length > 0) {
      code = payload.code;
    }
  }
  return {
    status,
    code,
    detail,
    isConflict: status === 409,
  };
}

function createDraftFromConfig(
  feature: FeatureDefinition,
  record?: ControlRecord,
): FormDraft {
  const cfg = record ? record.config : feature.defaultConfig;
  return {
    name: record ? record.name : '',
    status: record ? toRecordStatus(record.status) : 'active',
    description: record ? record.description : '',
    expectedVersion: record ? record.version : 1,
    gpuAutoscale: {
      gpu_sku: asString(cfg.gpu_sku, 'H100-80GB'),
      runtime_engine: asString(cfg.runtime_engine, 'vllm'),
      queue_depth: asString(cfg.queue_depth, '12'),
      spot_price_usd_hr: asString(cfg.spot_price_usd_hr, '1.85'),
      on_demand_price_usd_hr: asString(cfg.on_demand_price_usd_hr, '3.49'),
      cold_start_seconds: asString(cfg.cold_start_seconds, '38'),
      weights_encrypted: asBoolean(cfg.weights_encrypted, true),
      spot_preempted: asBoolean(cfg.spot_preempted, false),
    },
    auditLedger: {
      trace_id: asString(cfg.trace_id, 'trc-batch13-0001'),
      compliance_framework: asString(cfg.compliance_framework, 'SOC2-TypeII'),
      prompt_text: asString(cfg.prompt_text, ''),
      response_text: asString(cfg.response_text, ''),
      archive_to_worm: asBoolean(cfg.archive_to_worm, true),
    },
    reasoningBudget: {
      model_id: asString(cfg.model_id, 'jervis-reasoner-r1'),
      complexity_score: asString(cfg.complexity_score, '0.72'),
      confidence_score: asString(cfg.confidence_score, '0.84'),
      max_budget_tokens: asString(cfg.max_budget_tokens, '4096'),
    },
    chargebackMetering: {
      repo_slug: asString(cfg.repo_slug, 'jervis-world/core-runtime'),
      input_tokens: asString(cfg.input_tokens, '125000'),
      output_tokens: asString(cfg.output_tokens, '42000'),
      unit_cost_per_1k_usd: asString(cfg.unit_cost_per_1k_usd, '0.0085'),
      baseline_hourly_usd: asString(cfg.baseline_hourly_usd, '0.45'),
      stripe_customer_id: asString(cfg.stripe_customer_id, 'cus_example_001'),
      late_stream_flush: asBoolean(cfg.late_stream_flush, false),
    },
    edgeMesh: {
      model_gguf: asString(cfg.model_gguf, 'llama-3.3-8b-q4_k_m.gguf'),
      peer_nodes: asStringList(cfg.peer_nodes, ', '),
      dropped_peer_id: asString(cfg.dropped_peer_id, ''),
      pooled_tok_per_sec: asString(cfg.pooled_tok_per_sec, '86.5'),
      mtls_verified: asBoolean(cfg.mtls_verified, true),
    },
  };
}

function buildConfigPayload(
  code: Batch13FeatureCode,
  draft: FormDraft,
): Record<string, unknown> {
  switch (code) {
    case 'R38-F61':
      return {
        gpu_sku: draft.gpuAutoscale.gpu_sku.trim(),
        runtime_engine: draft.gpuAutoscale.runtime_engine.trim(),
        queue_depth: parseFiniteNumber(draft.gpuAutoscale.queue_depth, 0),
        spot_price_usd_hr: parseFiniteNumber(draft.gpuAutoscale.spot_price_usd_hr, 0),
        on_demand_price_usd_hr: parseFiniteNumber(draft.gpuAutoscale.on_demand_price_usd_hr, 0),
        cold_start_seconds: parseFiniteNumber(draft.gpuAutoscale.cold_start_seconds, 0),
        weights_encrypted: draft.gpuAutoscale.weights_encrypted,
        spot_preempted: draft.gpuAutoscale.spot_preempted,
      };
    case 'R38-F62':
      return {
        trace_id: draft.auditLedger.trace_id.trim(),
        compliance_framework: draft.auditLedger.compliance_framework.trim(),
        prompt_text: draft.auditLedger.prompt_text,
        response_text: draft.auditLedger.response_text,
        archive_to_worm: draft.auditLedger.archive_to_worm,
      };
    case 'R38-F63':
      return {
        model_id: draft.reasoningBudget.model_id.trim(),
        complexity_score: parseFiniteNumber(draft.reasoningBudget.complexity_score, 0),
        confidence_score: parseFiniteNumber(draft.reasoningBudget.confidence_score, 0),
        max_budget_tokens: parseFiniteNumber(draft.reasoningBudget.max_budget_tokens, 0),
      };
    case 'R38-F64':
      return {
        repo_slug: draft.chargebackMetering.repo_slug.trim(),
        input_tokens: parseFiniteNumber(draft.chargebackMetering.input_tokens, 0),
        output_tokens: parseFiniteNumber(draft.chargebackMetering.output_tokens, 0),
        unit_cost_per_1k_usd: parseFiniteNumber(draft.chargebackMetering.unit_cost_per_1k_usd, 0),
        baseline_hourly_usd: parseFiniteNumber(draft.chargebackMetering.baseline_hourly_usd, 0),
        stripe_customer_id: draft.chargebackMetering.stripe_customer_id.trim(),
        late_stream_flush: draft.chargebackMetering.late_stream_flush,
      };
    case 'R38-F65':
      return {
        model_gguf: draft.edgeMesh.model_gguf.trim(),
        peer_nodes: parseCommaList(draft.edgeMesh.peer_nodes),
        dropped_peer_id: draft.edgeMesh.dropped_peer_id.trim(),
        pooled_tok_per_sec: parseFiniteNumber(draft.edgeMesh.pooled_tok_per_sec, 0),
        mtls_verified: draft.edgeMesh.mtls_verified,
      };
  }
}

function summarizeConfig(code: Batch13FeatureCode, config: Record<string, unknown>): string[] {
  switch (code) {
    case 'R38-F61':
      return [
        `SKU: ${asString(config.gpu_sku, '—')}`,
        `Engine: ${asString(config.runtime_engine, '—')}`,
        `Queue: ${asString(config.queue_depth, '0')}`,
        `Spot: $${asString(config.spot_price_usd_hr, '0')}/hr`,
        `On-Demand: $${asString(config.on_demand_price_usd_hr, '0')}/hr`,
        `Cold Start: ${asString(config.cold_start_seconds, '0')}s`,
        `Weights Encrypted: ${asBoolean(config.weights_encrypted, false) ? 'Yes' : 'No'}`,
        `Spot Preempted: ${asBoolean(config.spot_preempted, false) ? 'Yes' : 'No'}`,
      ];
    case 'R38-F62':
      return [
        `Trace ID: ${asString(config.trace_id, '—')}`,
        `Framework: ${asString(config.compliance_framework, '—')}`,
        `WORM Archive: ${asBoolean(config.archive_to_worm, false) ? 'Yes' : 'No'}`,
      ];
    case 'R38-F63':
      return [
        `Model: ${asString(config.model_id, '—')}`,
        `Complexity: ${asString(config.complexity_score, '0')}`,
        `Confidence: ${asString(config.confidence_score, '0')}`,
        `Max Budget: ${asString(config.max_budget_tokens, '0')} tokens`,
      ];
    case 'R38-F64':
      return [
        `Repo: ${asString(config.repo_slug, '—')}`,
        `In/Out Tokens: ${asString(config.input_tokens, '0')} / ${asString(config.output_tokens, '0')}`,
        `Unit Cost/1k: $${asString(config.unit_cost_per_1k_usd, '0')}`,
        `Baseline/hr: $${asString(config.baseline_hourly_usd, '0')}`,
        `Stripe Customer: ${asString(config.stripe_customer_id, '—')}`,
        `Late Stream Flush: ${asBoolean(config.late_stream_flush, false) ? 'Yes' : 'No'}`,
      ];
    case 'R38-F65':
      return [
        `GGUF: ${asString(config.model_gguf, '—')}`,
        `Peers: ${asStringList(config.peer_nodes, ', ') || '—'}`,
        `Dropped Peer: ${asString(config.dropped_peer_id, 'None') || 'None'}`,
        `Pooled: ${asString(config.pooled_tok_per_sec, '0')} tok/s`,
        `mTLS Verified: ${asBoolean(config.mtls_verified, false) ? 'Yes' : 'No'}`,
      ];
  }
}

function getStatusBadgeClasses(status: string): string {
  switch (status) {
    case 'active':
      return 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30';
    case 'draft':
      return 'bg-sky-500/15 text-sky-300 border-sky-500/30';
    case 'paused':
      return 'bg-amber-500/15 text-amber-300 border-amber-500/30';
    case 'archived':
      return 'bg-slate-500/15 text-slate-300 border-slate-500/30';
    default:
      return 'bg-slate-500/15 text-slate-300 border-slate-500/30';
  }
}

function getHealthBadgeClasses(status: HealthState['status']): string {
  switch (status) {
    case 'healthy':
      return 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40';
    case 'degraded':
      return 'bg-amber-500/15 text-amber-300 border-amber-500/40';
    case 'unavailable':
      return 'bg-rose-500/15 text-rose-300 border-rose-500/40';
    case 'checking':
      return 'bg-sky-500/15 text-sky-300 border-sky-500/40';
    default:
      return 'bg-slate-500/15 text-slate-300 border-slate-500/40';
  }
}

async function readJsonSafely(response: Response): Promise<unknown> {
  const text = await response.text();
  if (text.trim().length === 0) {
    return null;
  }
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return { detail: text };
  }
}

export function Batch13ControlPage() {
  const baseId = useId();
  const [activeCode, setActiveCode] = useState<Batch13FeatureCode>('R38-F61');
  const [tokenInput, setTokenInput] = useState<string>(() => readStoredToken());
  const [savedToken, setSavedToken] = useState<string>(() => readStoredToken());
  const [showToken, setShowToken] = useState<boolean>(false);
  const [tokenMessage, setTokenMessage] = useState<string | null>(null);

  const [recordsByFeature, setRecordsByFeature] = useState<Record<Batch13FeatureCode, ControlRecord[]>>({
    'R38-F61': [],
    'R38-F62': [],
    'R38-F63': [],
    'R38-F64': [],
    'R38-F65': [],
  });
  const [healthByFeature, setHealthByFeature] = useState<Record<Batch13FeatureCode, HealthState>>({
    'R38-F61': { status: 'idle', detail: 'Not checked yet.' },
    'R38-F62': { status: 'idle', detail: 'Not checked yet.' },
    'R38-F63': { status: 'idle', detail: 'Not checked yet.' },
    'R38-F64': { status: 'idle', detail: 'Not checked yet.' },
    'R38-F65': { status: 'idle', detail: 'Not checked yet.' },
  });

  const [loadingList, setLoadingList] = useState<boolean>(false);
  const [mutating, setMutating] = useState<boolean>(false);
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [errorState, setErrorState] = useState<ApiErrorState | null>(null);
  const [successMessage, setSuccessMessage] = useState<string | null>(null);
  const [editingRecordId, setEditingRecordId] = useState<string | null>(null);
  const [formDraft, setFormDraft] = useState<FormDraft>(() => createDraftFromConfig(FEATURES[0]));
  const [lastIdempotencyKey, setLastIdempotencyKey] = useState<string | null>(null);

  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);

  const activeFeature = useMemo<FeatureDefinition>(
    () => FEATURES.find((feature) => feature.code === activeCode) ?? FEATURES[0],
    [activeCode],
  );

  const activeRecords = recordsByFeature[activeCode];
  const activeHealth = healthByFeature[activeCode];

  const filteredRecords = useMemo(() => {
    const query = searchQuery.trim().toLowerCase();
    if (query.length === 0) {
      return activeRecords;
    }
    return activeRecords.filter(
      (record) =>
        record.name.toLowerCase().includes(query) ||
        record.id.toLowerCase().includes(query) ||
        record.status.toLowerCase().includes(query) ||
        record.description.toLowerCase().includes(query),
    );
  }, [activeRecords, searchQuery]);

  const checkHealth = useCallback(
    async (feature: FeatureDefinition, bearerToken: string) => {
      setHealthByFeature((prev) => ({
        ...prev,
        [feature.code]: { status: 'checking', detail: 'Checking service health...' },
      }));
      try {
        const response = await platformFetch(`${feature.endpoint}/health`, {
          method: 'GET',
          headers: buildAuthHeaders(bearerToken),
        });
        const payload = await readJsonSafely(response);
        const checkedAt = new Date().toLocaleTimeString();
        if (response.ok) {
          const reportedStatus =
            isPlainObject(payload) && typeof payload.status === 'string'
              ? payload.status.toLowerCase()
              : 'healthy';
          const isDegraded = reportedStatus === 'degraded' || reportedStatus === 'warning';
          const detail =
            isPlainObject(payload) && typeof payload.detail === 'string'
              ? payload.detail
              : isDegraded
                ? 'Service reported degraded health.'
                : 'Service healthy and responding.';
          setHealthByFeature((prev) => ({
            ...prev,
            [feature.code]: {
              status: isDegraded ? 'degraded' : 'healthy',
              detail,
              checkedAt,
            },
          }));
        } else {
          const parsed = parseApiError(response.status, payload, `HTTP ${response.status}`);
          setHealthByFeature((prev) => ({
            ...prev,
            [feature.code]: {
              status: response.status >= 500 ? 'degraded' : 'unavailable',
              detail: parsed.detail,
              checkedAt,
            },
          }));
        }
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Network error checking health.';
        setHealthByFeature((prev) => ({
          ...prev,
          [feature.code]: {
            status: 'unavailable',
            detail: message,
            checkedAt: new Date().toLocaleTimeString(),
          },
        }));
      }
    },
    [],
  );

  const loadRecords = useCallback(
    async (feature: FeatureDefinition, bearerToken: string) => {
      setLoadingList(true);
      setErrorState(null);
      try {
        const response = await platformFetch(feature.endpoint, {
          method: 'GET',
          headers: buildAuthHeaders(bearerToken),
        });
        const payload = await readJsonSafely(response);
        if (!response.ok) {
          setErrorState(
            parseApiError(
              response.status,
              payload,
              `Failed to load ${feature.code} records (HTTP ${response.status}).`,
            ),
          );
          return;
        }
        const items = extractRecordList(payload);
        setRecordsByFeature((prev) => ({
          ...prev,
          [feature.code]: items,
        }));
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Network error while fetching records.';
        setErrorState({
          status: null,
          detail: message,
          isConflict: false,
        });
      } finally {
        setLoadingList(false);
      }
    },
    [],
  );

  useEffect(() => {
    void checkHealth(activeFeature, savedToken);
    void loadRecords(activeFeature, savedToken);
  }, [activeFeature, savedToken, checkHealth, loadRecords]);

  const handleSelectFeature = (code: Batch13FeatureCode) => {
    const nextFeature = FEATURES.find((feature) => feature.code === code) ?? FEATURES[0];
    setActiveCode(nextFeature.code);
    setEditingRecordId(null);
    setErrorState(null);
    setSuccessMessage(null);
    setSearchQuery('');
    setFormDraft(createDraftFromConfig(nextFeature));
  };

  const handleTabKeyDown = (event: KeyboardEvent<HTMLButtonElement>, index: number) => {
    if (event.key === 'ArrowRight') {
      event.preventDefault();
      const nextIndex = (index + 1) % FEATURES.length;
      tabRefs.current[nextIndex]?.focus();
      handleSelectFeature(FEATURES[nextIndex].code);
    } else if (event.key === 'ArrowLeft') {
      event.preventDefault();
      const prevIndex = (index - 1 + FEATURES.length) % FEATURES.length;
      tabRefs.current[prevIndex]?.focus();
      handleSelectFeature(FEATURES[prevIndex].code);
    } else if (event.key === 'Home') {
      event.preventDefault();
      tabRefs.current[0]?.focus();
      handleSelectFeature(FEATURES[0].code);
    } else if (event.key === 'End') {
      event.preventDefault();
      const lastIndex = FEATURES.length - 1;
      tabRefs.current[lastIndex]?.focus();
      handleSelectFeature(FEATURES[lastIndex].code);
    }
  };

  const handleSaveToken = () => {
    const trimmed = tokenInput.trim();
    writeStoredToken(trimmed);
    setSavedToken(trimmed);
    setTokenMessage(
      trimmed.length > 0
        ? `Bearer token saved to sessionStorage (${SESSION_STORAGE_TOKEN_KEY}).`
        : 'Empty token cleared from sessionStorage.',
    );
  };

  const handleClearToken = () => {
    writeStoredToken('');
    setTokenInput('');
    setSavedToken('');
    setTokenMessage(`Bearer token cleared from sessionStorage (${SESSION_STORAGE_TOKEN_KEY}).`);
  };

  const handleStartEdit = (record: ControlRecord) => {
    setEditingRecordId(record.id);
    setFormDraft(createDraftFromConfig(activeFeature, record));
    setErrorState(null);
    setSuccessMessage(null);
  };

  const handleCancelEdit = () => {
    setEditingRecordId(null);
    setFormDraft(createDraftFromConfig(activeFeature));
    setErrorState(null);
  };

  const handleSubmitForm = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const trimmedName = formDraft.name.trim();
    if (trimmedName.length === 0) {
      setErrorState({
        status: null,
        detail: 'Record name is required.',
        isConflict: false,
      });
      return;
    }

    setMutating(true);
    setErrorState(null);
    setSuccessMessage(null);

    const config = buildConfigPayload(activeFeature.code, formDraft);

    try {
      if (editingRecordId === null) {
        const idempotencyKey = generateIdempotencyKey(activeFeature.code);
        setLastIdempotencyKey(idempotencyKey);
        const response = await platformFetch(activeFeature.endpoint, {
          method: 'POST',
          headers: buildAuthHeaders(savedToken, {
            'Content-Type': 'application/json',
            'Idempotency-Key': idempotencyKey,
          }),
          body: JSON.stringify({
            name: trimmedName,
            status: formDraft.status,
            description: formDraft.description.trim(),
            config,
          }),
        });
        const payload = await readJsonSafely(response);
        if (!response.ok) {
          setErrorState(
            parseApiError(
              response.status,
              payload,
              `Failed to create record (HTTP ${response.status}).`,
            ),
          );
          return;
        }
        setSuccessMessage(
          `Created ${activeFeature.code} record "${trimmedName}" (Idempotency-Key: ${idempotencyKey}).`,
        );
        setFormDraft(createDraftFromConfig(activeFeature));
        await loadRecords(activeFeature, savedToken);
      } else {
        const response = await platformFetch(
          `${activeFeature.endpoint}/${encodeURIComponent(editingRecordId)}`,
          {
            method: 'PATCH',
            headers: buildAuthHeaders(savedToken, {
              'Content-Type': 'application/json',
            }),
            body: JSON.stringify({
              name: trimmedName,
              status: formDraft.status,
              description: formDraft.description.trim(),
              expected_version: formDraft.expectedVersion,
              config,
            }),
          },
        );
        const payload = await readJsonSafely(response);
        if (!response.ok) {
          setErrorState(
            parseApiError(
              response.status,
              payload,
              response.status === 409
                ? 'Version conflict detected. Refresh and retry with the latest expected_version.'
                : `Failed to update record (HTTP ${response.status}).`,
            ),
          );
          return;
        }
        setSuccessMessage(`Updated ${activeFeature.code} record "${trimmedName}".`);
        setEditingRecordId(null);
        setFormDraft(createDraftFromConfig(activeFeature));
        await loadRecords(activeFeature, savedToken);
      }
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Network error during save operation.';
      setErrorState({
        status: null,
        detail: message,
        isConflict: false,
      });
    } finally {
      setMutating(false);
    }
  };

  const handleQuickStatusUpdate = async (record: ControlRecord, nextStatus: RecordStatus) => {
    if (record.status === nextStatus) {
      return;
    }
    setMutating(true);
    setErrorState(null);
    setSuccessMessage(null);
    try {
      const response = await platformFetch(`${activeFeature.endpoint}/${encodeURIComponent(record.id)}`, {
        method: 'PATCH',
        headers: buildAuthHeaders(savedToken, {
          'Content-Type': 'application/json',
        }),
        body: JSON.stringify({
          status: nextStatus,
          expected_version: record.version,
        }),
      });
      const payload = await readJsonSafely(response);
      if (!response.ok) {
        setErrorState(
          parseApiError(
            response.status,
            payload,
            response.status === 409
              ? `Version conflict on "${record.name}". Refresh and try again.`
              : `Failed to update status (HTTP ${response.status}).`,
          ),
        );
        return;
      }
      setSuccessMessage(`Status for "${record.name}" changed to "${nextStatus}".`);
      await loadRecords(activeFeature, savedToken);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Network error updating status.';
      setErrorState({
        status: null,
        detail: message,
        isConflict: false,
      });
    } finally {
      setMutating(false);
    }
  };

  const handleDeleteRecord = async (record: ControlRecord) => {
    setMutating(true);
    setErrorState(null);
    setSuccessMessage(null);
    try {
      const response = await platformFetch(`${activeFeature.endpoint}/${encodeURIComponent(record.id)}`, {
        method: 'DELETE',
        headers: buildAuthHeaders(savedToken),
      });
      const payload = await readJsonSafely(response);
      if (!response.ok) {
        setErrorState(
          parseApiError(
            response.status,
            payload,
            `Failed to delete record "${record.name}" (HTTP ${response.status}).`,
          ),
        );
        return;
      }
      if (editingRecordId === record.id) {
        setEditingRecordId(null);
        setFormDraft(createDraftFromConfig(activeFeature));
      }
      setSuccessMessage(`Deleted ${activeFeature.code} record "${record.name}".`);
      await loadRecords(activeFeature, savedToken);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Network error deleting record.';
      setErrorState({
        status: null,
        detail: message,
        isConflict: false,
      });
    } finally {
      setMutating(false);
    }
  };

  const renderFeatureFields = () => {
    switch (activeFeature.code) {
      case 'R38-F61':
        return (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            <div>
              <label
                htmlFor={`${baseId}-gpu-sku`}
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                gpu_sku
              </label>
              <input
                id={`${baseId}-gpu-sku`}
                type="text"
                value={formDraft.gpuAutoscale.gpu_sku}
                onChange={(e) =>
                  setFormDraft((prev) => ({
                    ...prev,
                    gpuAutoscale: { ...prev.gpuAutoscale, gpu_sku: e.target.value },
                  }))
                }
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
                placeholder="H100-80GB"
              />
            </div>
            <div>
              <label
                htmlFor={`${baseId}-runtime-engine`}
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                runtime_engine
              </label>
              <input
                id={`${baseId}-runtime-engine`}
                type="text"
                value={formDraft.gpuAutoscale.runtime_engine}
                onChange={(e) =>
                  setFormDraft((prev) => ({
                    ...prev,
                    gpuAutoscale: { ...prev.gpuAutoscale, runtime_engine: e.target.value },
                  }))
                }
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
                placeholder="vllm"
              />
            </div>
            <div>
              <label
                htmlFor={`${baseId}-queue-depth`}
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                queue_depth
              </label>
              <input
                id={`${baseId}-queue-depth`}
                type="number"
                step="1"
                value={formDraft.gpuAutoscale.queue_depth}
                onChange={(e) =>
                  setFormDraft((prev) => ({
                    ...prev,
                    gpuAutoscale: { ...prev.gpuAutoscale, queue_depth: e.target.value },
                  }))
                }
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label
                htmlFor={`${baseId}-cold-start`}
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                cold_start_seconds
              </label>
              <input
                id={`${baseId}-cold-start`}
                type="number"
                step="0.1"
                value={formDraft.gpuAutoscale.cold_start_seconds}
                onChange={(e) =>
                  setFormDraft((prev) => ({
                    ...prev,
                    gpuAutoscale: { ...prev.gpuAutoscale, cold_start_seconds: e.target.value },
                  }))
                }
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label
                htmlFor={`${baseId}-spot-price`}
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                spot_price_usd_hr
              </label>
              <input
                id={`${baseId}-spot-price`}
                type="number"
                step="0.01"
                value={formDraft.gpuAutoscale.spot_price_usd_hr}
                onChange={(e) =>
                  setFormDraft((prev) => ({
                    ...prev,
                    gpuAutoscale: { ...prev.gpuAutoscale, spot_price_usd_hr: e.target.value },
                  }))
                }
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label
                htmlFor={`${baseId}-on-demand-price`}
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                on_demand_price_usd_hr
              </label>
              <input
                id={`${baseId}-on-demand-price`}
                type="number"
                step="0.01"
                value={formDraft.gpuAutoscale.on_demand_price_usd_hr}
                onChange={(e) =>
                  setFormDraft((prev) => ({
                    ...prev,
                    gpuAutoscale: { ...prev.gpuAutoscale, on_demand_price_usd_hr: e.target.value },
                  }))
                }
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <label className="flex items-center gap-2 rounded-md border border-slate-800 bg-slate-950/70 px-3 py-2 text-sm text-slate-200">
              <input
                type="checkbox"
                checked={formDraft.gpuAutoscale.weights_encrypted}
                onChange={(e) =>
                  setFormDraft((prev) => ({
                    ...prev,
                    gpuAutoscale: { ...prev.gpuAutoscale, weights_encrypted: e.target.checked },
                  }))
                }
                className="h-4 w-4 accent-cyan-500"
              />
              weights_encrypted
            </label>
            <label className="flex items-center gap-2 rounded-md border border-slate-800 bg-slate-950/70 px-3 py-2 text-sm text-slate-200">
              <input
                type="checkbox"
                checked={formDraft.gpuAutoscale.spot_preempted}
                onChange={(e) =>
                  setFormDraft((prev) => ({
                    ...prev,
                    gpuAutoscale: { ...prev.gpuAutoscale, spot_preempted: e.target.checked },
                  }))
                }
                className="h-4 w-4 accent-cyan-500"
              />
              spot_preempted
            </label>
          </div>
        );

      case 'R38-F62':
        return (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            <div>
              <label
                htmlFor={`${baseId}-trace-id`}
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                trace_id
              </label>
              <input
                id={`${baseId}-trace-id`}
                type="text"
                value={formDraft.auditLedger.trace_id}
                onChange={(e) =>
                  setFormDraft((prev) => ({
                    ...prev,
                    auditLedger: { ...prev.auditLedger, trace_id: e.target.value },
                  }))
                }
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
                placeholder="trc-batch13-0001"
              />
            </div>
            <div>
              <label
                htmlFor={`${baseId}-compliance-framework`}
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                compliance_framework
              </label>
              <input
                id={`${baseId}-compliance-framework`}
                type="text"
                value={formDraft.auditLedger.compliance_framework}
                onChange={(e) =>
                  setFormDraft((prev) => ({
                    ...prev,
                    auditLedger: { ...prev.auditLedger, compliance_framework: e.target.value },
                  }))
                }
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
                placeholder="SOC2-TypeII"
              />
            </div>
            <div className="md:col-span-2">
              <label
                htmlFor={`${baseId}-prompt-text`}
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                prompt_text
              </label>
              <textarea
                id={`${baseId}-prompt-text`}
                rows={3}
                value={formDraft.auditLedger.prompt_text}
                onChange={(e) =>
                  setFormDraft((prev) => ({
                    ...prev,
                    auditLedger: { ...prev.auditLedger, prompt_text: e.target.value },
                  }))
                }
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div className="md:col-span-2">
              <label
                htmlFor={`${baseId}-response-text`}
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                response_text
              </label>
              <textarea
                id={`${baseId}-response-text`}
                rows={3}
                value={formDraft.auditLedger.response_text}
                onChange={(e) =>
                  setFormDraft((prev) => ({
                    ...prev,
                    auditLedger: { ...prev.auditLedger, response_text: e.target.value },
                  }))
                }
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <label className="flex items-center gap-2 rounded-md border border-slate-800 bg-slate-950/70 px-3 py-2 text-sm text-slate-200 md:col-span-2">
              <input
                type="checkbox"
                checked={formDraft.auditLedger.archive_to_worm}
                onChange={(e) =>
                  setFormDraft((prev) => ({
                    ...prev,
                    auditLedger: { ...prev.auditLedger, archive_to_worm: e.target.checked },
                  }))
                }
                className="h-4 w-4 accent-cyan-500"
              />
              archive_to_worm
            </label>
          </div>
        );

      case 'R38-F63':
        return (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            <div>
              <label
                htmlFor={`${baseId}-model-id`}
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                model_id
              </label>
              <input
                id={`${baseId}-model-id`}
                type="text"
                value={formDraft.reasoningBudget.model_id}
                onChange={(e) =>
                  setFormDraft((prev) => ({
                    ...prev,
                    reasoningBudget: { ...prev.reasoningBudget, model_id: e.target.value },
                  }))
                }
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
                placeholder="jervis-reasoner-r1"
              />
            </div>
            <div>
              <label
                htmlFor={`${baseId}-max-budget-tokens`}
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                max_budget_tokens
              </label>
              <input
                id={`${baseId}-max-budget-tokens`}
                type="number"
                step="1"
                value={formDraft.reasoningBudget.max_budget_tokens}
                onChange={(e) =>
                  setFormDraft((prev) => ({
                    ...prev,
                    reasoningBudget: { ...prev.reasoningBudget, max_budget_tokens: e.target.value },
                  }))
                }
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label
                htmlFor={`${baseId}-complexity-score`}
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                complexity_score
              </label>
              <input
                id={`${baseId}-complexity-score`}
                type="number"
                step="0.01"
                min="0"
                max="1"
                value={formDraft.reasoningBudget.complexity_score}
                onChange={(e) =>
                  setFormDraft((prev) => ({
                    ...prev,
                    reasoningBudget: { ...prev.reasoningBudget, complexity_score: e.target.value },
                  }))
                }
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label
                htmlFor={`${baseId}-confidence-score`}
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                confidence_score
              </label>
              <input
                id={`${baseId}-confidence-score`}
                type="number"
                step="0.01"
                min="0"
                max="1"
                value={formDraft.reasoningBudget.confidence_score}
                onChange={(e) =>
                  setFormDraft((prev) => ({
                    ...prev,
                    reasoningBudget: { ...prev.reasoningBudget, confidence_score: e.target.value },
                  }))
                }
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>
          </div>
        );

      case 'R38-F64':
        return (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            <div>
              <label
                htmlFor={`${baseId}-repo-slug`}
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                repo_slug
              </label>
              <input
                id={`${baseId}-repo-slug`}
                type="text"
                value={formDraft.chargebackMetering.repo_slug}
                onChange={(e) =>
                  setFormDraft((prev) => ({
                    ...prev,
                    chargebackMetering: { ...prev.chargebackMetering, repo_slug: e.target.value },
                  }))
                }
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
                placeholder="jervis-world/core-runtime"
              />
            </div>
            <div>
              <label
                htmlFor={`${baseId}-stripe-customer-id`}
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                stripe_customer_id
              </label>
              <input
                id={`${baseId}-stripe-customer-id`}
                type="text"
                value={formDraft.chargebackMetering.stripe_customer_id}
                onChange={(e) =>
                  setFormDraft((prev) => ({
                    ...prev,
                    chargebackMetering: {
                      ...prev.chargebackMetering,
                      stripe_customer_id: e.target.value,
                    },
                  }))
                }
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
                placeholder="cus_example_001"
              />
            </div>
            <div>
              <label
                htmlFor={`${baseId}-input-tokens`}
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                input_tokens
              </label>
              <input
                id={`${baseId}-input-tokens`}
                type="number"
                step="1"
                value={formDraft.chargebackMetering.input_tokens}
                onChange={(e) =>
                  setFormDraft((prev) => ({
                    ...prev,
                    chargebackMetering: {
                      ...prev.chargebackMetering,
                      input_tokens: e.target.value,
                    },
                  }))
                }
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label
                htmlFor={`${baseId}-output-tokens`}
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                output_tokens
              </label>
              <input
                id={`${baseId}-output-tokens`}
                type="number"
                step="1"
                value={formDraft.chargebackMetering.output_tokens}
                onChange={(e) =>
                  setFormDraft((prev) => ({
                    ...prev,
                    chargebackMetering: {
                      ...prev.chargebackMetering,
                      output_tokens: e.target.value,
                    },
                  }))
                }
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label
                htmlFor={`${baseId}-unit-cost`}
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                unit_cost_per_1k_usd
              </label>
              <input
                id={`${baseId}-unit-cost`}
                type="number"
                step="0.0001"
                value={formDraft.chargebackMetering.unit_cost_per_1k_usd}
                onChange={(e) =>
                  setFormDraft((prev) => ({
                    ...prev,
                    chargebackMetering: {
                      ...prev.chargebackMetering,
                      unit_cost_per_1k_usd: e.target.value,
                    },
                  }))
                }
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label
                htmlFor={`${baseId}-baseline-hourly`}
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                baseline_hourly_usd
              </label>
              <input
                id={`${baseId}-baseline-hourly`}
                type="number"
                step="0.01"
                value={formDraft.chargebackMetering.baseline_hourly_usd}
                onChange={(e) =>
                  setFormDraft((prev) => ({
                    ...prev,
                    chargebackMetering: {
                      ...prev.chargebackMetering,
                      baseline_hourly_usd: e.target.value,
                    },
                  }))
                }
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <label className="flex items-center gap-2 rounded-md border border-slate-800 bg-slate-950/70 px-3 py-2 text-sm text-slate-200 md:col-span-2">
              <input
                type="checkbox"
                checked={formDraft.chargebackMetering.late_stream_flush}
                onChange={(e) =>
                  setFormDraft((prev) => ({
                    ...prev,
                    chargebackMetering: {
                      ...prev.chargebackMetering,
                      late_stream_flush: e.target.checked,
                    },
                  }))
                }
                className="h-4 w-4 accent-cyan-500"
              />
              late_stream_flush
            </label>
          </div>
        );

      case 'R38-F65':
        return (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            <div>
              <label
                htmlFor={`${baseId}-model-gguf`}
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                model_gguf
              </label>
              <input
                id={`${baseId}-model-gguf`}
                type="text"
                value={formDraft.edgeMesh.model_gguf}
                onChange={(e) =>
                  setFormDraft((prev) => ({
                    ...prev,
                    edgeMesh: { ...prev.edgeMesh, model_gguf: e.target.value },
                  }))
                }
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
                placeholder="llama-3.3-8b-q4_k_m.gguf"
              />
            </div>
            <div>
              <label
                htmlFor={`${baseId}-dropped-peer`}
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                dropped_peer_id
              </label>
              <input
                id={`${baseId}-dropped-peer`}
                type="text"
                value={formDraft.edgeMesh.dropped_peer_id}
                onChange={(e) =>
                  setFormDraft((prev) => ({
                    ...prev,
                    edgeMesh: { ...prev.edgeMesh, dropped_peer_id: e.target.value },
                  }))
                }
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
                placeholder="edge-node-02"
              />
            </div>
            <div className="md:col-span-2">
              <label
                htmlFor={`${baseId}-peer-nodes`}
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                peer_nodes (comma-separated)
              </label>
              <input
                id={`${baseId}-peer-nodes`}
                type="text"
                value={formDraft.edgeMesh.peer_nodes}
                onChange={(e) =>
                  setFormDraft((prev) => ({
                    ...prev,
                    edgeMesh: { ...prev.edgeMesh, peer_nodes: e.target.value },
                  }))
                }
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
                placeholder="edge-node-01, edge-node-02, edge-node-03"
              />
            </div>
            <div>
              <label
                htmlFor={`${baseId}-pooled-tok`}
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                pooled_tok_per_sec
              </label>
              <input
                id={`${baseId}-pooled-tok`}
                type="number"
                step="0.1"
                value={formDraft.edgeMesh.pooled_tok_per_sec}
                onChange={(e) =>
                  setFormDraft((prev) => ({
                    ...prev,
                    edgeMesh: { ...prev.edgeMesh, pooled_tok_per_sec: e.target.value },
                  }))
                }
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <label className="flex items-center gap-2 rounded-md border border-slate-800 bg-slate-950/70 px-3 py-2 text-sm text-slate-200">
              <input
                type="checkbox"
                checked={formDraft.edgeMesh.mtls_verified}
                onChange={(e) =>
                  setFormDraft((prev) => ({
                    ...prev,
                    edgeMesh: { ...prev.edgeMesh, mtls_verified: e.target.checked },
                  }))
                }
                className="h-4 w-4 accent-cyan-500"
              />
              mtls_verified
            </label>
          </div>
        );
    }
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <div className="mx-auto max-w-7xl space-y-6 px-4 py-6 sm:px-6 lg:px-8">
        <header className="rounded-xl border border-slate-800 bg-slate-900/80 p-5 shadow-lg">
          <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
            <div>
              <div className="flex items-center gap-2 text-cyan-400">
                <Layers size={18} aria-hidden="true" />
                <span className="text-xs font-semibold uppercase tracking-wider">
                  Jervis World · Batch 13 Control Plane
                </span>
              </div>
              <h1 className="mt-1 text-2xl font-bold tracking-tight text-white">
                Batch 13 Operations (R38-F61..R38-F65)
              </h1>
              <p className="mt-1 text-sm text-slate-400">
                Manage GPU spot arbitration, signed audit ledgers, reasoning-budget governors,
                cross-repo chargeback metering, and local edge meshes with strict Bearer auth.
              </p>
            </div>

            <div className="flex flex-col gap-2 rounded-lg border border-slate-800 bg-slate-950/80 p-3 sm:min-w-[360px]">
              <label
                htmlFor={`${baseId}-token-input`}
                className="flex items-center gap-1.5 text-xs font-medium text-slate-300"
              >
                <KeyRound size={13} aria-hidden="true" />
                API Bearer Token (sessionStorage: {SESSION_STORAGE_TOKEN_KEY})
              </label>
              <div className="flex items-center gap-2">
                <div className="relative flex-1">
                  <input
                    id={`${baseId}-token-input`}
                    type={showToken ? 'text' : 'password'}
                    value={tokenInput}
                    onChange={(e) => setTokenInput(e.target.value)}
                    placeholder="Paste Bearer JWT token"
                    autoComplete="off"
                    className="w-full rounded-md border border-slate-700 bg-slate-900 py-1.5 pl-3 pr-9 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={() => setShowToken((prev) => !prev)}
                    aria-label={showToken ? 'Hide token' : 'Show token'}
                    className="absolute right-2 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-200"
                  >
                    {showToken ? <EyeOff size={14} aria-hidden="true" /> : <Eye size={14} aria-hidden="true" />}
                  </button>
                </div>
                <button
                  type="button"
                  onClick={handleSaveToken}
                  className="rounded-md bg-cyan-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-cyan-500"
                >
                  Save
                </button>
                <button
                  type="button"
                  onClick={handleClearToken}
                  className="rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-800"
                >
                  Clear
                </button>
              </div>
              {tokenMessage && (
                <p className="text-[11px] text-cyan-300" role="status">
                  {tokenMessage}
                </p>
              )}
            </div>
          </div>
        </header>

        <nav aria-label="Batch 13 features" className="overflow-x-auto">
          <div
            role="tablist"
            aria-label="Batch 13 feature tabs"
            className="flex min-w-max gap-2 border-b border-slate-800 pb-2"
          >
            {FEATURES.map((feature, index) => {
              const isSelected = feature.code === activeCode;
              return (
                <button
                  key={feature.code}
                  ref={(el) => {
                    tabRefs.current[index] = el;
                  }}
                  id={`${baseId}-tab-${feature.code}`}
                  type="button"
                  role="tab"
                  aria-selected={isSelected}
                  aria-controls={`${baseId}-panel-${feature.code}`}
                  tabIndex={isSelected ? 0 : -1}
                  onClick={() => handleSelectFeature(feature.code)}
                  onKeyDown={(e) => handleTabKeyDown(e, index)}
                  className={`flex items-center gap-2 rounded-lg border px-3.5 py-2 text-left text-xs font-medium transition ${
                    isSelected
                      ? 'border-cyan-500/60 bg-cyan-500/15 text-cyan-200'
                      : 'border-slate-800 bg-slate-900/60 text-slate-400 hover:border-slate-700 hover:text-slate-200'
                  }`}
                >
                  {renderFeatureIcon(feature.code)}
                  <span className="font-mono text-[11px] font-semibold">{feature.code}</span>
                  <span>{feature.label}</span>
                </button>
              );
            })}
          </div>
        </nav>

        <section
          id={`${baseId}-panel-${activeFeature.code}`}
          role="tabpanel"
          aria-labelledby={`${baseId}-tab-${activeFeature.code}`}
          className="space-y-5"
        >
          <div className="flex flex-col gap-3 rounded-xl border border-slate-800 bg-slate-900/70 p-4 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-xs text-cyan-300">
                  {activeFeature.code}
                </span>
                <h2 className="text-lg font-semibold text-white">{activeFeature.shortTitle}</h2>
                <span
                  className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${getHealthBadgeClasses(
                    activeHealth.status,
                  )}`}
                >
                  <Activity size={12} aria-hidden="true" />
                  {activeHealth.status}
                </span>
              </div>
              <p className="mt-1 text-xs text-slate-400">{activeFeature.description}</p>
              <p className="mt-1 font-mono text-[11px] text-slate-500">
                Endpoint: {activeFeature.endpoint} · Health: {activeHealth.detail}
                {activeHealth.checkedAt ? ` (${activeHealth.checkedAt})` : ''}
              </p>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => {
                  void checkHealth(activeFeature, savedToken);
                  void loadRecords(activeFeature, savedToken);
                }}
                disabled={loadingList}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50"
              >
                <RefreshCw
                  size={14}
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
              className="flex items-start gap-2.5 rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-sm text-rose-200"
            >
              <AlertCircle size={18} className="mt-0.5 shrink-0 text-rose-400" aria-hidden="true" />
              <div className="flex-1">
                <p className="font-semibold">
                  {errorState.isConflict
                    ? 'Optimistic concurrency conflict (HTTP 409)'
                    : errorState.status !== null
                      ? `Request failed (HTTP ${errorState.status})`
                      : 'Request error'}
                </p>
                <p className="text-xs text-rose-100/90">{errorState.detail}</p>
              </div>
              <button
                type="button"
                onClick={() => setErrorState(null)}
                aria-label="Dismiss error"
                className="text-rose-300 hover:text-white"
              >
                <X size={16} aria-hidden="true" />
              </button>
            </div>
          )}

          {successMessage && (
            <div
              role="status"
              className="flex items-start gap-2.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 p-3 text-sm text-emerald-200"
            >
              <CheckCircle2
                size={18}
                className="mt-0.5 shrink-0 text-emerald-400"
                aria-hidden="true"
              />
              <p className="flex-1 text-xs">{successMessage}</p>
              <button
                type="button"
                onClick={() => setSuccessMessage(null)}
                aria-label="Dismiss notification"
                className="text-emerald-300 hover:text-white"
              >
                <X size={16} aria-hidden="true" />
              </button>
            </div>
          )}

          <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
            <form
              onSubmit={(e) => {
                void handleSubmitForm(e);
              }}
              className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/70 p-4 xl:col-span-5"
            >
              <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                <h3 className="flex items-center gap-2 text-sm font-semibold text-white">
                  {editingRecordId === null ? (
                    <>
                      <Plus size={16} className="text-cyan-400" aria-hidden="true" />
                      Create {activeFeature.code} Record
                    </>
                  ) : (
                    <>
                      <Pencil size={16} className="text-amber-400" aria-hidden="true" />
                      Edit Record (v{formDraft.expectedVersion})
                    </>
                  )}
                </h3>
                {editingRecordId !== null && (
                  <button
                    type="button"
                    onClick={handleCancelEdit}
                    className="rounded border border-slate-700 px-2 py-1 text-xs text-slate-300 hover:bg-slate-800"
                  >
                    Cancel Edit
                  </button>
                )}
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div className="sm:col-span-2">
                  <label
                    htmlFor={`${baseId}-record-name`}
                    className="mb-1 block text-xs font-medium text-slate-300"
                  >
                    Name *
                  </label>
                  <input
                    id={`${baseId}-record-name`}
                    type="text"
                    required
                    value={formDraft.name}
                    onChange={(e) => setFormDraft((prev) => ({ ...prev, name: e.target.value }))}
                    placeholder={`Enter ${activeFeature.code} policy/entry name`}
                    className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
                  />
                </div>

                <div>
                  <label
                    htmlFor={`${baseId}-record-status`}
                    className="mb-1 block text-xs font-medium text-slate-300"
                  >
                    Status
                  </label>
                  <select
                    id={`${baseId}-record-status`}
                    value={formDraft.status}
                    onChange={(e) =>
                      setFormDraft((prev) => ({ ...prev, status: toRecordStatus(e.target.value) }))
                    }
                    className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
                  >
                    {STATUS_OPTIONS.map((statusOption) => (
                      <option key={statusOption} value={statusOption}>
                        {statusOption}
                      </option>
                    ))}
                  </select>
                </div>

                {editingRecordId !== null && (
                  <div>
                    <label
                      htmlFor={`${baseId}-expected-version`}
                      className="mb-1 block text-xs font-medium text-slate-300"
                    >
                      expected_version
                    </label>
                    <input
                      id={`${baseId}-expected-version`}
                      type="number"
                      min="1"
                      step="1"
                      value={formDraft.expectedVersion}
                      onChange={(e) =>
                        setFormDraft((prev) => ({
                          ...prev,
                          expectedVersion: Math.max(1, parseFiniteNumber(e.target.value, 1)),
                        }))
                      }
                      className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
                    />
                  </div>
                )}

                <div className="sm:col-span-2">
                  <label
                    htmlFor={`${baseId}-record-description`}
                    className="mb-1 block text-xs font-medium text-slate-300"
                  >
                    Description
                  </label>
                  <textarea
                    id={`${baseId}-record-description`}
                    rows={2}
                    value={formDraft.description}
                    onChange={(e) =>
                      setFormDraft((prev) => ({ ...prev, description: e.target.value }))
                    }
                    placeholder="Optional operational notes"
                    className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
                  />
                </div>
              </div>

              <div className="border-t border-slate-800 pt-3">
                <h4 className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-400">
                  {activeFeature.code} Configuration
                </h4>
                {renderFeatureFields()}
              </div>

              {lastIdempotencyKey && editingRecordId === null && (
                <p className="font-mono text-[11px] text-slate-500">
                  Last Idempotency-Key: {lastIdempotencyKey}
                </p>
              )}

              <div className="flex items-center justify-end gap-2 pt-2">
                <button
                  type="submit"
                  disabled={mutating}
                  className="inline-flex items-center gap-2 rounded-md bg-cyan-600 px-4 py-2 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
                >
                  {mutating && <Loader2 size={14} className="animate-spin" aria-hidden="true" />}
                  {editingRecordId === null ? 'Create Record' : 'Save Changes (PATCH)'}
                </button>
              </div>
            </form>

            <div className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/70 p-4 xl:col-span-7">
              <div className="flex flex-col gap-3 border-b border-slate-800 pb-3 sm:flex-row sm:items-center sm:justify-between">
                <h3 className="text-sm font-semibold text-white">
                  Records ({filteredRecords.length}
                  {filteredRecords.length !== activeRecords.length ? ` of ${activeRecords.length}` : ''}
                  )
                </h3>
                <div className="relative w-full sm:w-64">
                  <Search
                    size={14}
                    className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-slate-500"
                    aria-hidden="true"
                  />
                  <input
                    type="search"
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    placeholder="Filter by name, id, status..."
                    aria-label="Filter records"
                    className="w-full rounded-md border border-slate-700 bg-slate-950 py-1.5 pl-8 pr-3 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                  />
                </div>
              </div>

              {loadingList ? (
                <div className="flex items-center justify-center gap-2 py-12 text-sm text-slate-400">
                  <Loader2 size={16} className="animate-spin" aria-hidden="true" />
                  Loading {activeFeature.code} records...
                </div>
              ) : filteredRecords.length === 0 ? (
                <div className="rounded-lg border border-dashed border-slate-800 bg-slate-950/50 py-12 text-center text-sm text-slate-400">
                  {activeRecords.length === 0
                    ? `No ${activeFeature.code} records found yet. Create one using the form.`
                    : 'No records match your current search filter.'}
                </div>
              ) : (
                <ul className="space-y-3">
                  {filteredRecords.map((record) => {
                    const summaryChips = summarizeConfig(activeFeature.code, record.config);
                    return (
                      <li
                        key={record.id}
                        className="rounded-lg border border-slate-800 bg-slate-950/70 p-3.5"
                      >
                        <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                          <div className="min-w-0 flex-1 space-y-1.5">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="truncate text-sm font-semibold text-white">
                                {record.name}
                              </span>
                              <span
                                className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${getStatusBadgeClasses(
                                  record.status,
                                )}`}
                              >
                                {record.status}
                              </span>
                              <span className="font-mono text-[11px] text-slate-500">
                                v{record.version}
                              </span>
                            </div>
                            <p className="font-mono text-[11px] text-slate-500">ID: {record.id}</p>
                            {record.description && (
                              <p className="text-xs text-slate-300">{record.description}</p>
                            )}
                            <div className="flex flex-wrap gap-1.5 pt-1">
                              {summaryChips.map((chip) => (
                                <span
                                  key={chip}
                                  className="rounded border border-slate-800 bg-slate-900 px-2 py-0.5 text-[11px] text-slate-300"
                                >
                                  {chip}
                                </span>
                              ))}
                            </div>
                          </div>

                          <div className="flex shrink-0 flex-wrap items-center gap-2">
                            <select
                              aria-label={`Update status for ${record.name}`}
                              value={toRecordStatus(record.status)}
                              disabled={mutating}
                              onChange={(e) => {
                                void handleQuickStatusUpdate(
                                  record,
                                  toRecordStatus(e.target.value),
                                );
                              }}
                              className="rounded-md border border-slate-700 bg-slate-900 px-2 py-1 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none disabled:opacity-50"
                            >
                              {STATUS_OPTIONS.map((statusOption) => (
                                <option key={statusOption} value={statusOption}>
                                  {statusOption}
                                </option>
                              ))}
                            </select>

                            <button
                              type="button"
                              onClick={() => handleStartEdit(record)}
                              disabled={mutating}
                              className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs text-slate-200 hover:bg-slate-800 disabled:opacity-50"
                            >
                              <Pencil size={12} aria-hidden="true" />
                              Edit
                            </button>

                            <button
                              type="button"
                              onClick={() => {
                                void handleDeleteRecord(record);
                              }}
                              disabled={mutating}
                              className="inline-flex items-center gap-1 rounded-md border border-rose-500/40 bg-rose-500/10 px-2.5 py-1 text-xs text-rose-300 hover:bg-rose-500/20 disabled:opacity-50"
                            >
                              <Trash2 size={12} aria-hidden="true" />
                              Delete
                            </button>
                          </div>
                        </div>
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}
