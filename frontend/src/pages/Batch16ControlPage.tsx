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
  ArrowRightLeft,
  Bot,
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
  Scale,
  Search,
  ShieldAlert,
  Trash2,
  X,
} from 'lucide-react';

type Batch16FeatureCode = 'R38-F76' | 'R38-F77' | 'R38-F78' | 'R38-F79' | 'R38-F80';
type TlsInspectMode = 'inspect' | 'approved_bypass';
type SourceGateway = 'litellm' | 'portkey' | 'openrouter';
type WeightLicense = 'Apache-2.0' | 'MIT' | 'Custom' | 'MaaS-Restricted';
type HardwareCombo = 'budget_a40' | 'balanced_2x_l40s' | 'enterprise_h100_h200';
type McpTool =
  | 'route_optimal_model'
  | 'scan_prompt_and_tool_security'
  | 'retrieve_rust_faiss'
  | 'train_grpo_router_policy'
  | 'exec_coding_or_research_agent';

interface FeatureDefinition {
  code: Batch16FeatureCode;
  label: string;
  shortTitle: string;
  description: string;
  endpoint: string;
  statuses: readonly string[];
  defaultStatus: string;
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

interface ShadowAiFields {
  target_domain: string;
  sni_hostname: string;
  tls_inspect_mode: TlsInspectMode;
  approved_bypass_ticket: string;
  intent_category: string;
  payload_sample: string;
}

interface MultiRegionFields {
  primary_region: string;
  replica_regions: string;
  gdpr_eu_pinned: boolean;
  local_pop_hop_ms: string;
  split_brain_detected: boolean;
}

interface MigrationFields {
  source_gateway: SourceGateway;
  config_routes: string;
  virtual_keys_count: string;
  custom_hooks: string;
  dual_run_enabled: boolean;
  cutover_minutes: string;
}

interface LicensingAuditFields {
  model_name: string;
  weight_license: WeightLicense;
  hardware_combo: HardwareCombo;
  vram_gb: string;
  blended_cost_per_1m_usd: string;
}

interface AutonomousExecFields {
  mcp_tool: McpTool;
  prompt_summary: string;
  max_cost_usd_per_request: string;
  latency_sla_ms: string;
  requires_hitl_approval: boolean;
  hitl_approved: boolean;
  rollback_policy_version: string;
}

interface FormDraft {
  name: string;
  status: string;
  description: string;
  expectedVersion: number;
  shadowAi: ShadowAiFields;
  multiRegion: MultiRegionFields;
  migration: MigrationFields;
  licensingAudit: LicensingAuditFields;
  autonomousExec: AutonomousExecFields;
}

const SESSION_STORAGE_TOKEN_KEY = 'jervis_world_batch16_api_token';

const TLS_MODES: readonly TlsInspectMode[] = ['inspect', 'approved_bypass'];
const SOURCE_GATEWAYS: readonly SourceGateway[] = ['litellm', 'portkey', 'openrouter'];
const WEIGHT_LICENSES: readonly WeightLicense[] = ['Apache-2.0', 'MIT', 'Custom', 'MaaS-Restricted'];
const HARDWARE_COMBOS: readonly HardwareCombo[] = [
  'budget_a40',
  'balanced_2x_l40s',
  'enterprise_h100_h200',
];
const MCP_TOOLS: readonly McpTool[] = [
  'route_optimal_model',
  'scan_prompt_and_tool_security',
  'retrieve_rust_faiss',
  'train_grpo_router_policy',
  'exec_coding_or_research_agent',
];

const FEATURES: readonly FeatureDefinition[] = [
  {
    code: 'R38-F76',
    label: 'Shadow-AI Egress',
    shortTitle: 'Shadow-AI Discovery & Egress Proxy',
    description:
      'Discover unsanctioned AI egress via SNI and TLS inspection with ticketed bypass governance and payload classification.',
    endpoint: '/api/v2/jervis_world/shadow-ai-discovery-egress-proxy',
    statuses: ['logged', 'blocked', 'bypassed', 'archived'],
    defaultStatus: 'logged',
    defaultConfig: {
      target_domain: 'api.openai.com',
      sni_hostname: 'api.openai.com',
      tls_inspect_mode: 'inspect',
      approved_bypass_ticket: '',
      intent_category: 'code_generation',
      payload_sample: 'REDACTED_PROMPT_SUMMARY',
    },
  },
  {
    code: 'R38-F77',
    label: 'Multi-Region Sync',
    shortTitle: 'Multi-Region Active-Active Control Sync',
    description:
      'Synchronize control-plane state across active-active regions with EU GDPR pinning, PoP latency SLAs, and split-brain checks.',
    endpoint: '/api/v2/jervis_world/multi-region-active-active-control-sync',
    statuses: ['synced', 'crdt_reconciled', 'degraded', 'archived'],
    defaultStatus: 'synced',
    defaultConfig: {
      primary_region: 'eu-central-1',
      replica_regions: ['eu-west-1', 'us-east-1'],
      gdpr_eu_pinned: true,
      local_pop_hop_ms: 14,
      split_brain_detected: false,
    },
  },
  {
    code: 'R38-F78',
    label: 'Gateway Migration',
    shortTitle: 'One-Click LiteLLM/Portkey/OpenRouter Migration',
    description:
      'Migrate routes, virtual keys, and custom hooks from legacy gateways using dual-run verification and timed cutovers.',
    endpoint: '/api/v2/jervis_world/one-click-litellm-portkey-openrouter-mig',
    statuses: ['dual_run', 'cutover_complete', 'shim_generated', 'archived'],
    defaultStatus: 'dual_run',
    defaultConfig: {
      source_gateway: 'litellm',
      config_routes: ['/v1/chat/completions', '/v1/embeddings'],
      virtual_keys_count: 24,
      custom_hooks: ['cost_tracker', 'pii_redactor'],
      dual_run_enabled: true,
      cutover_minutes: 15,
    },
  },
  {
    code: 'R38-F79',
    label: 'Licensing Audit',
    shortTitle: 'Open-Weight AI Model Research & Licensing Audit',
    description:
      'Audit open-weight model licenses, target GPU hardware combos, VRAM footprints, and blended inference cost per 1M tokens.',
    endpoint: '/api/v2/jervis_world/open-weight-ai-model-research-licensing-audit',
    statuses: ['approved', 'quarantined', 'deprecated', 'archived'],
    defaultStatus: 'approved',
    defaultConfig: {
      model_name: 'Qwen2.5-Coder-32B-Instruct',
      weight_license: 'Apache-2.0',
      hardware_combo: 'balanced_2x_l40s',
      vram_gb: 96,
      blended_cost_per_1m_usd: 0.42,
    },
  },
  {
    code: 'R38-F80',
    label: 'Autonomous Exec',
    shortTitle: 'Autonomous Natural-Language AI Execution',
    description:
      'Execute governed MCP tool pipelines with cost/latency guardrails, HITL approval gates, and rollback policy versioning.',
    endpoint: '/api/v2/jervis_world/autonomous-natural-language-ai-execution',
    statuses: ['executed', 'pending_hitl', 'blocked_security', 'rolled_back', 'archived'],
    defaultStatus: 'pending_hitl',
    defaultConfig: {
      mcp_tool: 'route_optimal_model',
      prompt_summary: 'Route batch summarization under strict latency SLA.',
      max_cost_usd_per_request: 0.05,
      latency_sla_ms: 900,
      requires_hitl_approval: true,
      hitl_approved: false,
      rollback_policy_version: 'v1.0.0',
    },
  },
] as const;

function renderFeatureIcon(code: Batch16FeatureCode) {
  switch (code) {
    case 'R38-F76':
      return <ShieldAlert size={15} aria-hidden="true" />;
    case 'R38-F77':
      return <Globe size={15} aria-hidden="true" />;
    case 'R38-F78':
      return <ArrowRightLeft size={15} aria-hidden="true" />;
    case 'R38-F79':
      return <Scale size={15} aria-hidden="true" />;
    case 'R38-F80':
      return <Bot size={15} aria-hidden="true" />;
  }
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function asString(value: unknown, fallback: string): string {
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  return fallback;
}

function asNumberString(value: unknown, fallback: string): string {
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  if (typeof value === 'string' && value.trim().length > 0) return value;
  return fallback;
}

function asBoolean(value: unknown, fallback: boolean): boolean {
  return typeof value === 'boolean' ? value : fallback;
}

function asCsvString(value: unknown, fallback: string): string {
  if (Array.isArray(value)) {
    return value.filter((item): item is string => typeof item === 'string').join(', ');
  }
  return typeof value === 'string' ? value : fallback;
}

function parseCsvArray(raw: string): string[] {
  return raw
    .split(',')
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
}

function parseFiniteNumber(raw: string, fallback: number): number {
  const parsed = Number(raw.trim());
  return Number.isFinite(parsed) ? parsed : fallback;
}

function parseNonNegativeInt(raw: string, fallback: number): number {
  const parsed = Number.parseInt(raw.trim(), 10);
  return Number.isNaN(parsed) || parsed < 0 ? fallback : parsed;
}

function asEnumValue<T extends string>(value: unknown, allowed: readonly T[], fallback: T): T {
  return typeof value === 'string' && (allowed as readonly string[]).includes(value)
    ? (value as T)
    : fallback;
}

function generateIdempotencyKey(code: Batch16FeatureCode): string {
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

function normalizeRecord(raw: unknown, fallbackStatus: string): ControlRecord | null {
  if (!isPlainObject(raw)) return null;
  const id = typeof raw.id === 'string' ? raw.id : typeof raw.id === 'number' ? String(raw.id) : '';
  if (!id) return null;
  const versionRaw = raw.version;
  const version =
    typeof versionRaw === 'number' && Number.isFinite(versionRaw) && versionRaw >= 1
      ? versionRaw
      : 1;
  return {
    id,
    name: asString(raw.name, id),
    status: asString(raw.status, fallbackStatus),
    description: asString(raw.description, ''),
    version,
    config: isPlainObject(raw.config) ? raw.config : {},
    created_at: typeof raw.created_at === 'string' ? raw.created_at : undefined,
    updated_at: typeof raw.updated_at === 'string' ? raw.updated_at : undefined,
  };
}

function extractRecords(payload: unknown, fallbackStatus: string): ControlRecord[] {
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
    const normalized = normalizeRecord(item, fallbackStatus);
    if (normalized) results.push(normalized);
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
    // Non-JSON response body.
  }
  return { status: response.status, code, detail, isConflict: response.status === 409 };
}

function draftFromConfig(feature: FeatureDefinition, cfg: Record<string, unknown>): FormDraft {
  return {
    name: `${feature.code} Baseline Profile`,
    status: feature.defaultStatus,
    description: feature.description,
    expectedVersion: 1,
    shadowAi: {
      target_domain: asString(cfg.target_domain, 'api.openai.com'),
      sni_hostname: asString(cfg.sni_hostname, 'api.openai.com'),
      tls_inspect_mode: asEnumValue(cfg.tls_inspect_mode, TLS_MODES, 'inspect'),
      approved_bypass_ticket: asString(cfg.approved_bypass_ticket, ''),
      intent_category: asString(cfg.intent_category, 'code_generation'),
      payload_sample: asString(cfg.payload_sample, ''),
    },
    multiRegion: {
      primary_region: asString(cfg.primary_region, 'eu-central-1'),
      replica_regions: asCsvString(cfg.replica_regions, 'eu-west-1, us-east-1'),
      gdpr_eu_pinned: asBoolean(cfg.gdpr_eu_pinned, true),
      local_pop_hop_ms: asNumberString(cfg.local_pop_hop_ms, '14'),
      split_brain_detected: asBoolean(cfg.split_brain_detected, false),
    },
    migration: {
      source_gateway: asEnumValue(cfg.source_gateway, SOURCE_GATEWAYS, 'litellm'),
      config_routes: asCsvString(cfg.config_routes, '/v1/chat/completions, /v1/embeddings'),
      virtual_keys_count: asNumberString(cfg.virtual_keys_count, '24'),
      custom_hooks: asCsvString(cfg.custom_hooks, 'cost_tracker, pii_redactor'),
      dual_run_enabled: asBoolean(cfg.dual_run_enabled, true),
      cutover_minutes: asNumberString(cfg.cutover_minutes, '15'),
    },
    licensingAudit: {
      model_name: asString(cfg.model_name, 'Qwen2.5-Coder-32B-Instruct'),
      weight_license: asEnumValue(cfg.weight_license, WEIGHT_LICENSES, 'Apache-2.0'),
      hardware_combo: asEnumValue(cfg.hardware_combo, HARDWARE_COMBOS, 'balanced_2x_l40s'),
      vram_gb: asNumberString(cfg.vram_gb, '96'),
      blended_cost_per_1m_usd: asNumberString(cfg.blended_cost_per_1m_usd, '0.42'),
    },
    autonomousExec: {
      mcp_tool: asEnumValue(cfg.mcp_tool, MCP_TOOLS, 'route_optimal_model'),
      prompt_summary: asString(cfg.prompt_summary, ''),
      max_cost_usd_per_request: asNumberString(cfg.max_cost_usd_per_request, '0.05'),
      latency_sla_ms: asNumberString(cfg.latency_sla_ms, '900'),
      requires_hitl_approval: asBoolean(cfg.requires_hitl_approval, true),
      hitl_approved: asBoolean(cfg.hitl_approved, false),
      rollback_policy_version: asString(cfg.rollback_policy_version, 'v1.0.0'),
    },
  };
}

function buildConfigPayload(code: Batch16FeatureCode, draft: FormDraft): Record<string, unknown> {
  switch (code) {
    case 'R38-F76':
      return {
        target_domain: draft.shadowAi.target_domain.trim(),
        sni_hostname: draft.shadowAi.sni_hostname.trim(),
        tls_inspect_mode: draft.shadowAi.tls_inspect_mode,
        approved_bypass_ticket: draft.shadowAi.approved_bypass_ticket.trim(),
        intent_category: draft.shadowAi.intent_category.trim(),
        payload_sample: draft.shadowAi.payload_sample.trim(),
      };
    case 'R38-F77':
      return {
        primary_region: draft.multiRegion.primary_region.trim(),
        replica_regions: parseCsvArray(draft.multiRegion.replica_regions),
        gdpr_eu_pinned: draft.multiRegion.gdpr_eu_pinned,
        local_pop_hop_ms: parseFiniteNumber(draft.multiRegion.local_pop_hop_ms, 0),
        split_brain_detected: draft.multiRegion.split_brain_detected,
      };
    case 'R38-F78':
      return {
        source_gateway: draft.migration.source_gateway,
        config_routes: parseCsvArray(draft.migration.config_routes),
        virtual_keys_count: parseNonNegativeInt(draft.migration.virtual_keys_count, 0),
        custom_hooks: parseCsvArray(draft.migration.custom_hooks),
        dual_run_enabled: draft.migration.dual_run_enabled,
        cutover_minutes: parseFiniteNumber(draft.migration.cutover_minutes, 0),
      };
    case 'R38-F79':
      return {
        model_name: draft.licensingAudit.model_name.trim(),
        weight_license: draft.licensingAudit.weight_license,
        hardware_combo: draft.licensingAudit.hardware_combo,
        vram_gb: parseFiniteNumber(draft.licensingAudit.vram_gb, 0),
        blended_cost_per_1m_usd: parseFiniteNumber(draft.licensingAudit.blended_cost_per_1m_usd, 0),
      };
    case 'R38-F80':
      return {
        mcp_tool: draft.autonomousExec.mcp_tool,
        prompt_summary: draft.autonomousExec.prompt_summary.trim(),
        max_cost_usd_per_request: parseFiniteNumber(
          draft.autonomousExec.max_cost_usd_per_request,
          0,
        ),
        latency_sla_ms: parseFiniteNumber(draft.autonomousExec.latency_sla_ms, 0),
        requires_hitl_approval: draft.autonomousExec.requires_hitl_approval,
        hitl_approved: draft.autonomousExec.hitl_approved,
        rollback_policy_version: draft.autonomousExec.rollback_policy_version.trim(),
      };
  }
}

function statusBadgeClass(status: string): string {
  if (
    status === 'synced' ||
    status === 'approved' ||
    status === 'executed' ||
    status === 'cutover_complete'
  ) {
    return 'bg-emerald-50 text-emerald-700 border-emerald-200';
  }
  if (
    status === 'blocked' ||
    status === 'blocked_security' ||
    status === 'degraded' ||
    status === 'quarantined'
  ) {
    return 'bg-rose-50 text-rose-700 border-rose-200';
  }
  if (
    status === 'pending_hitl' ||
    status === 'dual_run' ||
    status === 'crdt_reconciled' ||
    status === 'bypassed'
  ) {
    return 'bg-amber-50 text-amber-700 border-amber-200';
  }
  return 'bg-slate-100 text-slate-700 border-slate-200';
}

const INPUT_CLASS =
  'w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/20';

export function Batch16ControlPage() {
  const baseId = useId();
  const [activeCode, setActiveCode] = useState<Batch16FeatureCode>('R38-F76');
  const [token, setToken] = useState<string>(() => {
    try {
      return sessionStorage.getItem(SESSION_STORAGE_TOKEN_KEY) ?? '';
    } catch {
      return '';
    }
  });
  const [showToken, setShowToken] = useState(false);
  const [records, setRecords] = useState<ControlRecord[]>([]);
  const [loading, setLoading] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [error, setError] = useState<ApiErrorState | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [health, setHealth] = useState<HealthState>({ status: 'idle', detail: 'Not checked' });
  const [editingId, setEditingId] = useState<string | null>(null);
  const [formOpen, setFormOpen] = useState(false);
  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);

  const activeFeature = useMemo(
    () => FEATURES.find((feature) => feature.code === activeCode) ?? FEATURES[0],
    [activeCode],
  );
  const [draft, setDraft] = useState<FormDraft>(() =>
    draftFromConfig(FEATURES[0], FEATURES[0].defaultConfig),
  );

  useEffect(() => {
    try {
      if (token.trim().length > 0) {
        sessionStorage.setItem(SESSION_STORAGE_TOKEN_KEY, token.trim());
      } else {
        sessionStorage.removeItem(SESSION_STORAGE_TOKEN_KEY);
      }
    } catch {
      // Ignore storage access errors in restricted contexts.
    }
  }, [token]);

  const fetchRecords = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const response = await platformFetch(activeFeature.endpoint, {
        method: 'GET',
        headers: buildAuthHeaders(token),
      });
      if (!response.ok) {
        setError(await parseErrorResponse(response));
        setRecords([]);
        return;
      }
      const payload: unknown = await response.json();
      setRecords(extractRecords(payload, activeFeature.defaultStatus));
    } catch (err: unknown) {
      setError({
        status: null,
        detail: err instanceof Error ? err.message : 'Network error loading records.',
        isConflict: false,
      });
    } finally {
      setLoading(false);
    }
  }, [activeFeature, token]);

  const runHealthCheck = useCallback(async () => {
    setHealth({ status: 'checking', detail: 'Checking endpoint health...' });
    try {
      const response = await platformFetch(`${activeFeature.endpoint}/health`, {
        method: 'GET',
        headers: buildAuthHeaders(token),
      });
      const checkedAt = new Date().toLocaleTimeString();
      if (!response.ok) {
        setHealth({ status: 'unavailable', detail: `HTTP ${response.status}`, checkedAt });
        return;
      }
      const data: unknown = await response.json();
      const statusText = isPlainObject(data) ? asString(data.status, 'ok').toLowerCase() : 'ok';
      const isHealthy = statusText === 'ok' || statusText === 'healthy' || statusText === 'up';
      setHealth({
        status: isHealthy ? 'healthy' : 'degraded',
        detail: `Status: ${statusText}`,
        checkedAt,
      });
    } catch (err: unknown) {
      setHealth({
        status: 'unavailable',
        detail: err instanceof Error ? err.message : 'Health check failed',
        checkedAt: new Date().toLocaleTimeString(),
      });
    }
  }, [activeFeature, token]);

  useEffect(() => {
    setEditingId(null);
    setFormOpen(false);
    setNotice(null);
    setSearchQuery('');
    setDraft(draftFromConfig(activeFeature, activeFeature.defaultConfig));
    void fetchRecords();
    void runHealthCheck();
  }, [activeFeature, fetchRecords, runHealthCheck]);

  const openCreateForm = () => {
    setEditingId(null);
    setError(null);
    setNotice(null);
    setDraft(draftFromConfig(activeFeature, activeFeature.defaultConfig));
    setFormOpen(true);
  };

  const openEditForm = (record: ControlRecord) => {
    const nextDraft = draftFromConfig(activeFeature, record.config);
    setEditingId(record.id);
    setError(null);
    setNotice(null);
    setDraft({
      ...nextDraft,
      name: record.name,
      status: record.status,
      description: record.description,
      expectedVersion: record.version,
    });
    setFormOpen(true);
  };

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setSubmitting(true);
    setError(null);
    setNotice(null);
    const configPayload = buildConfigPayload(activeFeature.code, draft);
    const body = editingId
      ? {
          name: draft.name.trim(),
          status: draft.status,
          description: draft.description.trim(),
          expected_version: draft.expectedVersion,
          config: configPayload,
        }
      : {
          name: draft.name.trim(),
          status: draft.status,
          description: draft.description.trim(),
          config: configPayload,
        };
    const url = editingId
      ? `${activeFeature.endpoint}/${encodeURIComponent(editingId)}`
      : activeFeature.endpoint;
    try {
      const response = await platformFetch(url, {
        method: editingId ? 'PATCH' : 'POST',
        headers: buildAuthHeaders(token, generateIdempotencyKey(activeFeature.code)),
        body: JSON.stringify(body),
      });
      if (!response.ok) {
        setError(await parseErrorResponse(response));
        return;
      }
      setNotice(editingId ? `Updated ${draft.name.trim()}.` : `Created ${draft.name.trim()}.`);
      setFormOpen(false);
      setEditingId(null);
      await fetchRecords();
    } catch (err: unknown) {
      setError({
        status: null,
        detail: err instanceof Error ? err.message : 'Network error saving record.',
        isConflict: false,
      });
    } finally {
      setSubmitting(false);
    }
  };

  const handleQuickStatusUpdate = async (record: ControlRecord, nextStatus: string) => {
    setError(null);
    setNotice(null);
    try {
      const response = await platformFetch(`${activeFeature.endpoint}/${encodeURIComponent(record.id)}`, {
        method: 'PATCH',
        headers: buildAuthHeaders(token, generateIdempotencyKey(activeFeature.code)),
        body: JSON.stringify({ status: nextStatus, expected_version: record.version }),
      });
      if (!response.ok) {
        setError(await parseErrorResponse(response));
        return;
      }
      setNotice(`Status updated to ${nextStatus} for ${record.name}.`);
      await fetchRecords();
    } catch (err: unknown) {
      setError({
        status: null,
        detail: err instanceof Error ? err.message : 'Failed to update status.',
        isConflict: false,
      });
    }
  };

  const handleDelete = async (record: ControlRecord) => {
    setError(null);
    setNotice(null);
    try {
      const response = await platformFetch(
        `${activeFeature.endpoint}/${encodeURIComponent(record.id)}?expected_version=${record.version}`,
        {
          method: 'DELETE',
          headers: buildAuthHeaders(token, generateIdempotencyKey(activeFeature.code)),
        },
      );
      if (!response.ok) {
        setError(await parseErrorResponse(response));
        return;
      }
      setNotice(`Deleted ${record.name}.`);
      await fetchRecords();
    } catch (err: unknown) {
      setError({
        status: null,
        detail: err instanceof Error ? err.message : 'Failed to delete record.',
        isConflict: false,
      });
    }
  };

  const handleTabKeyDown = (event: KeyboardEvent<HTMLButtonElement>, index: number) => {
    let nextIndex = -1;
    if (event.key === 'ArrowRight') nextIndex = (index + 1) % FEATURES.length;
    else if (event.key === 'ArrowLeft') nextIndex = (index - 1 + FEATURES.length) % FEATURES.length;
    else if (event.key === 'Home') nextIndex = 0;
    else if (event.key === 'End') nextIndex = FEATURES.length - 1;
    if (nextIndex >= 0) {
      event.preventDefault();
      setActiveCode(FEATURES[nextIndex].code);
      tabRefs.current[nextIndex]?.focus();
    }
  };

  const filteredRecords = useMemo(() => {
    const query = searchQuery.trim().toLowerCase();
    if (!query) return records;
    return records.filter(
      (rec) =>
        rec.name.toLowerCase().includes(query) ||
        rec.status.toLowerCase().includes(query) ||
        rec.description.toLowerCase().includes(query),
    );
  }, [records, searchQuery]);

  const renderFeatureFields = () => {
    switch (activeFeature.code) {
      case 'R38-F76':
        return (
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            <div>
              <label htmlFor={`${baseId}-target-domain`} className="mb-1 block text-xs font-medium text-slate-700">
                Target Domain
              </label>
              <input
                id={`${baseId}-target-domain`}
                type="text"
                required
                className={INPUT_CLASS}
                value={draft.shadowAi.target_domain}
                onChange={(e) =>
                  setDraft((prev) => ({ ...prev, shadowAi: { ...prev.shadowAi, target_domain: e.target.value } }))
                }
              />
            </div>
            <div>
              <label htmlFor={`${baseId}-sni-hostname`} className="mb-1 block text-xs font-medium text-slate-700">
                SNI Hostname
              </label>
              <input
                id={`${baseId}-sni-hostname`}
                type="text"
                required
                className={INPUT_CLASS}
                value={draft.shadowAi.sni_hostname}
                onChange={(e) =>
                  setDraft((prev) => ({ ...prev, shadowAi: { ...prev.shadowAi, sni_hostname: e.target.value } }))
                }
              />
            </div>
            <div>
              <label htmlFor={`${baseId}-tls-mode`} className="mb-1 block text-xs font-medium text-slate-700">
                TLS Inspect Mode
              </label>
              <select
                id={`${baseId}-tls-mode`}
                className={INPUT_CLASS}
                value={draft.shadowAi.tls_inspect_mode}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    shadowAi: {
                      ...prev.shadowAi,
                      tls_inspect_mode: asEnumValue(e.target.value, TLS_MODES, 'inspect'),
                    },
                  }))
                }
              >
                {TLS_MODES.map((mode) => (
                  <option key={mode} value={mode}>
                    {mode}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor={`${baseId}-bypass-ticket`} className="mb-1 block text-xs font-medium text-slate-700">
                Approved Bypass Ticket
              </label>
              <input
                id={`${baseId}-bypass-ticket`}
                type="text"
                className={INPUT_CLASS}
                value={draft.shadowAi.approved_bypass_ticket}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    shadowAi: { ...prev.shadowAi, approved_bypass_ticket: e.target.value },
                  }))
                }
              />
            </div>
            <div>
              <label htmlFor={`${baseId}-intent`} className="mb-1 block text-xs font-medium text-slate-700">
                Intent Category
              </label>
              <input
                id={`${baseId}-intent`}
                type="text"
                className={INPUT_CLASS}
                value={draft.shadowAi.intent_category}
                onChange={(e) =>
                  setDraft((prev) => ({ ...prev, shadowAi: { ...prev.shadowAi, intent_category: e.target.value } }))
                }
              />
            </div>
            <div>
              <label htmlFor={`${baseId}-payload-sample`} className="mb-1 block text-xs font-medium text-slate-700">
                Payload Sample
              </label>
              <input
                id={`${baseId}-payload-sample`}
                type="text"
                className={INPUT_CLASS}
                value={draft.shadowAi.payload_sample}
                onChange={(e) =>
                  setDraft((prev) => ({ ...prev, shadowAi: { ...prev.shadowAi, payload_sample: e.target.value } }))
                }
              />
            </div>
          </div>
        );
      case 'R38-F77':
        return (
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            <div>
              <label htmlFor={`${baseId}-primary-region`} className="mb-1 block text-xs font-medium text-slate-700">
                Primary Region
              </label>
              <input
                id={`${baseId}-primary-region`}
                type="text"
                required
                className={INPUT_CLASS}
                value={draft.multiRegion.primary_region}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    multiRegion: { ...prev.multiRegion, primary_region: e.target.value },
                  }))
                }
              />
            </div>
            <div>
              <label htmlFor={`${baseId}-replica-regions`} className="mb-1 block text-xs font-medium text-slate-700">
                Replica Regions (comma-separated)
              </label>
              <input
                id={`${baseId}-replica-regions`}
                type="text"
                className={INPUT_CLASS}
                value={draft.multiRegion.replica_regions}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    multiRegion: { ...prev.multiRegion, replica_regions: e.target.value },
                  }))
                }
              />
            </div>
            <div>
              <label htmlFor={`${baseId}-pop-hop`} className="mb-1 block text-xs font-medium text-slate-700">
                Local PoP Hop (ms)
              </label>
              <input
                id={`${baseId}-pop-hop`}
                type="number"
                min={0}
                step="any"
                className={INPUT_CLASS}
                value={draft.multiRegion.local_pop_hop_ms}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    multiRegion: { ...prev.multiRegion, local_pop_hop_ms: e.target.value },
                  }))
                }
              />
            </div>
            <div className="flex flex-col justify-center gap-2 pt-4">
              <label className="inline-flex items-center gap-2 text-sm text-slate-700">
                <input
                  type="checkbox"
                  checked={draft.multiRegion.gdpr_eu_pinned}
                  onChange={(e) =>
                    setDraft((prev) => ({
                      ...prev,
                      multiRegion: { ...prev.multiRegion, gdpr_eu_pinned: e.target.checked },
                    }))
                  }
                />
                GDPR EU Pinned
              </label>
              <label className="inline-flex items-center gap-2 text-sm text-slate-700">
                <input
                  type="checkbox"
                  checked={draft.multiRegion.split_brain_detected}
                  onChange={(e) =>
                    setDraft((prev) => ({
                      ...prev,
                      multiRegion: { ...prev.multiRegion, split_brain_detected: e.target.checked },
                    }))
                  }
                />
                Split-Brain Detected
              </label>
            </div>
          </div>
        );
      case 'R38-F78':
        return (
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            <div>
              <label htmlFor={`${baseId}-source-gw`} className="mb-1 block text-xs font-medium text-slate-700">
                Source Gateway
              </label>
              <select
                id={`${baseId}-source-gw`}
                className={INPUT_CLASS}
                value={draft.migration.source_gateway}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    migration: {
                      ...prev.migration,
                      source_gateway: asEnumValue(e.target.value, SOURCE_GATEWAYS, 'litellm'),
                    },
                  }))
                }
              >
                {SOURCE_GATEWAYS.map((gw) => (
                  <option key={gw} value={gw}>
                    {gw}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor={`${baseId}-config-routes`} className="mb-1 block text-xs font-medium text-slate-700">
                Config Routes (comma-separated)
              </label>
              <input
                id={`${baseId}-config-routes`}
                type="text"
                className={INPUT_CLASS}
                value={draft.migration.config_routes}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    migration: { ...prev.migration, config_routes: e.target.value },
                  }))
                }
              />
            </div>
            <div>
              <label htmlFor={`${baseId}-virtual-keys`} className="mb-1 block text-xs font-medium text-slate-700">
                Virtual Keys Count
              </label>
              <input
                id={`${baseId}-virtual-keys`}
                type="number"
                min={0}
                className={INPUT_CLASS}
                value={draft.migration.virtual_keys_count}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    migration: { ...prev.migration, virtual_keys_count: e.target.value },
                  }))
                }
              />
            </div>
            <div>
              <label htmlFor={`${baseId}-custom-hooks`} className="mb-1 block text-xs font-medium text-slate-700">
                Custom Hooks (comma-separated)
              </label>
              <input
                id={`${baseId}-custom-hooks`}
                type="text"
                className={INPUT_CLASS}
                value={draft.migration.custom_hooks}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    migration: { ...prev.migration, custom_hooks: e.target.value },
                  }))
                }
              />
            </div>
            <div>
              <label htmlFor={`${baseId}-cutover-min`} className="mb-1 block text-xs font-medium text-slate-700">
                Cutover Minutes
              </label>
              <input
                id={`${baseId}-cutover-min`}
                type="number"
                min={0}
                step="any"
                className={INPUT_CLASS}
                value={draft.migration.cutover_minutes}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    migration: { ...prev.migration, cutover_minutes: e.target.value },
                  }))
                }
              />
            </div>
            <div className="flex items-center pt-5">
              <label className="inline-flex items-center gap-2 text-sm text-slate-700">
                <input
                  type="checkbox"
                  checked={draft.migration.dual_run_enabled}
                  onChange={(e) =>
                    setDraft((prev) => ({
                      ...prev,
                      migration: { ...prev.migration, dual_run_enabled: e.target.checked },
                    }))
                  }
                />
                Dual-Run Enabled
              </label>
            </div>
          </div>
        );
      case 'R38-F79':
        return (
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            <div>
              <label htmlFor={`${baseId}-model-name`} className="mb-1 block text-xs font-medium text-slate-700">
                Model Name
              </label>
              <input
                id={`${baseId}-model-name`}
                type="text"
                required
                className={INPUT_CLASS}
                value={draft.licensingAudit.model_name}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    licensingAudit: { ...prev.licensingAudit, model_name: e.target.value },
                  }))
                }
              />
            </div>
            <div>
              <label htmlFor={`${baseId}-weight-license`} className="mb-1 block text-xs font-medium text-slate-700">
                Weight License
              </label>
              <select
                id={`${baseId}-weight-license`}
                className={INPUT_CLASS}
                value={draft.licensingAudit.weight_license}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    licensingAudit: {
                      ...prev.licensingAudit,
                      weight_license: asEnumValue(e.target.value, WEIGHT_LICENSES, 'Apache-2.0'),
                    },
                  }))
                }
              >
                {WEIGHT_LICENSES.map((lic) => (
                  <option key={lic} value={lic}>
                    {lic}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor={`${baseId}-hw-combo`} className="mb-1 block text-xs font-medium text-slate-700">
                Hardware Combo
              </label>
              <select
                id={`${baseId}-hw-combo`}
                className={INPUT_CLASS}
                value={draft.licensingAudit.hardware_combo}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    licensingAudit: {
                      ...prev.licensingAudit,
                      hardware_combo: asEnumValue(e.target.value, HARDWARE_COMBOS, 'balanced_2x_l40s'),
                    },
                  }))
                }
              >
                {HARDWARE_COMBOS.map((combo) => (
                  <option key={combo} value={combo}>
                    {combo}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor={`${baseId}-vram-gb`} className="mb-1 block text-xs font-medium text-slate-700">
                VRAM (GB)
              </label>
              <input
                id={`${baseId}-vram-gb`}
                type="number"
                min={0}
                step="any"
                className={INPUT_CLASS}
                value={draft.licensingAudit.vram_gb}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    licensingAudit: { ...prev.licensingAudit, vram_gb: e.target.value },
                  }))
                }
              />
            </div>
            <div>
              <label htmlFor={`${baseId}-blended-cost`} className="mb-1 block text-xs font-medium text-slate-700">
                Blended Cost per 1M USD
              </label>
              <input
                id={`${baseId}-blended-cost`}
                type="number"
                min={0}
                step="any"
                className={INPUT_CLASS}
                value={draft.licensingAudit.blended_cost_per_1m_usd}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    licensingAudit: { ...prev.licensingAudit, blended_cost_per_1m_usd: e.target.value },
                  }))
                }
              />
            </div>
          </div>
        );
      case 'R38-F80':
        return (
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            <div>
              <label htmlFor={`${baseId}-mcp-tool`} className="mb-1 block text-xs font-medium text-slate-700">
                MCP Tool
              </label>
              <select
                id={`${baseId}-mcp-tool`}
                className={INPUT_CLASS}
                value={draft.autonomousExec.mcp_tool}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    autonomousExec: {
                      ...prev.autonomousExec,
                      mcp_tool: asEnumValue(e.target.value, MCP_TOOLS, 'route_optimal_model'),
                    },
                  }))
                }
              >
                {MCP_TOOLS.map((tool) => (
                  <option key={tool} value={tool}>
                    {tool}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor={`${baseId}-rollback-ver`} className="mb-1 block text-xs font-medium text-slate-700">
                Rollback Policy Version
              </label>
              <input
                id={`${baseId}-rollback-ver`}
                type="text"
                className={INPUT_CLASS}
                value={draft.autonomousExec.rollback_policy_version}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    autonomousExec: { ...prev.autonomousExec, rollback_policy_version: e.target.value },
                  }))
                }
              />
            </div>
            <div className="md:col-span-2">
              <label htmlFor={`${baseId}-prompt-summary`} className="mb-1 block text-xs font-medium text-slate-700">
                Prompt Summary
              </label>
              <input
                id={`${baseId}-prompt-summary`}
                type="text"
                required
                className={INPUT_CLASS}
                value={draft.autonomousExec.prompt_summary}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    autonomousExec: { ...prev.autonomousExec, prompt_summary: e.target.value },
                  }))
                }
              />
            </div>
            <div>
              <label htmlFor={`${baseId}-max-cost`} className="mb-1 block text-xs font-medium text-slate-700">
                Max Cost USD / Request
              </label>
              <input
                id={`${baseId}-max-cost`}
                type="number"
                min={0}
                step="any"
                className={INPUT_CLASS}
                value={draft.autonomousExec.max_cost_usd_per_request}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    autonomousExec: { ...prev.autonomousExec, max_cost_usd_per_request: e.target.value },
                  }))
                }
              />
            </div>
            <div>
              <label htmlFor={`${baseId}-latency-sla`} className="mb-1 block text-xs font-medium text-slate-700">
                Latency SLA (ms)
              </label>
              <input
                id={`${baseId}-latency-sla`}
                type="number"
                min={0}
                step="any"
                className={INPUT_CLASS}
                value={draft.autonomousExec.latency_sla_ms}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    autonomousExec: { ...prev.autonomousExec, latency_sla_ms: e.target.value },
                  }))
                }
              />
            </div>
            <div className="flex flex-wrap gap-6 md:col-span-2">
              <label className="inline-flex items-center gap-2 text-sm text-slate-700">
                <input
                  type="checkbox"
                  checked={draft.autonomousExec.requires_hitl_approval}
                  onChange={(e) =>
                    setDraft((prev) => ({
                      ...prev,
                      autonomousExec: { ...prev.autonomousExec, requires_hitl_approval: e.target.checked },
                    }))
                  }
                />
                Requires HITL Approval
              </label>
              <label className="inline-flex items-center gap-2 text-sm text-slate-700">
                <input
                  type="checkbox"
                  checked={draft.autonomousExec.hitl_approved}
                  onChange={(e) =>
                    setDraft((prev) => ({
                      ...prev,
                      autonomousExec: { ...prev.autonomousExec, hitl_approved: e.target.checked },
                    }))
                  }
                />
                HITL Approved
              </label>
            </div>
          </div>
        );
    }
  };

  return (
    <main className="mx-auto max-w-7xl space-y-6 p-6">
      <header className="flex flex-col gap-4 rounded-xl border border-slate-200 bg-white p-6 shadow-sm md:flex-row md:items-center md:justify-between">
        <div>
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wide text-indigo-600">
            <Layers size={14} aria-hidden="true" />
            Jervis World · Batch 16 (R38-F76–R38-F80)
          </div>
          <h1 className="mt-1 text-2xl font-semibold text-slate-900">Batch 16 Control Plane</h1>
          <p className="mt-1 text-sm text-slate-600">
            Manage Shadow-AI egress, active-active sync, gateway migrations, licensing audits, and autonomous MCP execution.
          </p>
        </div>
        <div className="flex w-full flex-col gap-2 md:w-80">
          <label htmlFor={`${baseId}-bearer-token`} className="flex items-center gap-1.5 text-xs font-medium text-slate-700">
            <KeyRound size={13} aria-hidden="true" />
            API Bearer Token
          </label>
          <div className="relative flex items-center">
            <input
              id={`${baseId}-bearer-token`}
              type={showToken ? 'text' : 'password'}
              placeholder="Paste bearer token..."
              value={token}
              onChange={(e) => setToken(e.target.value)}
              className="w-full rounded-md border border-slate-300 bg-slate-50 py-2 pl-3 pr-9 text-sm text-slate-900 focus:border-indigo-500 focus:bg-white focus:outline-none focus:ring-2 focus:ring-indigo-500/20"
            />
            <button
              type="button"
              onClick={() => setShowToken((prev) => !prev)}
              aria-label={showToken ? 'Hide bearer token' : 'Show bearer token'}
              className="absolute right-2 rounded p-1 text-slate-500 hover:bg-slate-200 hover:text-slate-800"
            >
              {showToken ? <EyeOff size={15} aria-hidden="true" /> : <Eye size={15} aria-hidden="true" />}
            </button>
          </div>
        </div>
      </header>

      <nav aria-label="Batch 16 features" className="overflow-x-auto">
        <div role="tablist" aria-label="Batch 16 control tabs" className="flex gap-2 border-b border-slate-200 pb-2">
          {FEATURES.map((feature, index) => {
            const isSelected = feature.code === activeFeature.code;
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
                onClick={() => setActiveCode(feature.code)}
                onKeyDown={(e) => handleTabKeyDown(e, index)}
                className={`inline-flex shrink-0 items-center gap-2 rounded-lg border px-3.5 py-2 text-sm font-medium transition ${
                  isSelected
                    ? 'border-indigo-600 bg-indigo-600 text-white shadow-sm'
                    : 'border-slate-200 bg-white text-slate-700 hover:bg-slate-50'
                }`}
              >
                {renderFeatureIcon(feature.code)}
                <span>{feature.code}</span>
                <span className="hidden sm:inline">{feature.label}</span>
              </button>
            );
          })}
        </div>
      </nav>

      <section
        id={`${baseId}-panel-${activeFeature.code}`}
        role="tabpanel"
        aria-labelledby={`${baseId}-tab-${activeFeature.code}`}
        className="space-y-4 rounded-xl border border-slate-200 bg-white p-6 shadow-sm"
      >
        <div className="flex flex-col gap-3 md:flex-row md:items-start md:justify-between">
          <div>
            <h2 className="text-lg font-semibold text-slate-900">
              {activeFeature.code}: {activeFeature.shortTitle}
            </h2>
            <p className="mt-0.5 text-sm text-slate-600">{activeFeature.description}</p>
            <p className="mt-1 font-mono text-xs text-slate-500">{activeFeature.endpoint}</p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <span
              role="status"
              aria-live="polite"
              className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-medium ${
                health.status === 'healthy'
                  ? 'border-emerald-200 bg-emerald-50 text-emerald-700'
                  : health.status === 'degraded'
                    ? 'border-amber-200 bg-amber-50 text-amber-700'
                    : 'border-slate-200 bg-slate-50 text-slate-700'
              }`}
            >
              <Activity size={12} aria-hidden="true" />
              {health.status === 'checking' ? 'Checking...' : `${health.status}: ${health.detail}`}
            </span>
            <button
              type="button"
              onClick={() => void runHealthCheck()}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              <RefreshCw size={13} aria-hidden="true" />
              Health
            </button>
            <button
              type="button"
              onClick={() => void fetchRecords()}
              disabled={loading}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
            >
              <RefreshCw size={13} className={loading ? 'animate-spin' : ''} aria-hidden="true" />
              Refresh
            </button>
            <button
              type="button"
              onClick={openCreateForm}
              className="inline-flex items-center gap-1.5 rounded-md bg-indigo-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-indigo-700"
            >
              <Plus size={14} aria-hidden="true" />
              New Record
            </button>
          </div>
        </div>

        {error && (
          <div role="alert" className="flex items-start justify-between gap-3 rounded-lg border border-rose-200 bg-rose-50 p-3 text-sm text-rose-800">
            <div className="flex items-start gap-2">
              <AlertCircle size={16} className="mt-0.5 shrink-0" aria-hidden="true" />
              <div>
                <p className="font-medium">
                  {error.isConflict ? 'Version Conflict (HTTP 409)' : `Error${error.status ? ` (HTTP ${error.status})` : ''}`}
                </p>
                <p className="text-xs text-rose-700">
                  {error.detail}
                  {error.isConflict ? ' Refresh records to load the latest version before retrying.' : ''}
                </p>
              </div>
            </div>
            <button type="button" onClick={() => setError(null)} aria-label="Dismiss error" className="rounded p-1 hover:bg-rose-100">
              <X size={14} aria-hidden="true" />
            </button>
          </div>
        )}

        {notice && (
          <div role="status" aria-live="polite" className="flex items-center justify-between gap-3 rounded-lg border border-emerald-200 bg-emerald-50 p-3 text-sm text-emerald-800">
            <span className="inline-flex items-center gap-2">
              <CheckCircle2 size={16} aria-hidden="true" />
              {notice}
            </span>
            <button type="button" onClick={() => setNotice(null)} aria-label="Dismiss notification" className="rounded p-1 hover:bg-emerald-100">
              <X size={14} aria-hidden="true" />
            </button>
          </div>
        )}

        {formOpen && (
          <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4 rounded-lg border border-indigo-200 bg-indigo-50/40 p-4">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-slate-900">
                {editingId ? `Edit Record (v${draft.expectedVersion})` : `Create ${activeFeature.code} Record`}
              </h3>
              <button
                type="button"
                onClick={() => {
                  setFormOpen(false);
                  setEditingId(null);
                }}
                aria-label="Close form"
                className="rounded p-1 text-slate-500 hover:bg-slate-200"
              >
                <X size={15} aria-hidden="true" />
              </button>
            </div>
            <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
              <div>
                <label htmlFor={`${baseId}-rec-name`} className="mb-1 block text-xs font-medium text-slate-700">
                  Name
                </label>
                <input
                  id={`${baseId}-rec-name`}
                  type="text"
                  required
                  className={INPUT_CLASS}
                  value={draft.name}
                  onChange={(e) => setDraft((prev) => ({ ...prev, name: e.target.value }))}
                />
              </div>
              <div>
                <label htmlFor={`${baseId}-rec-status`} className="mb-1 block text-xs font-medium text-slate-700">
                  Status
                </label>
                <select
                  id={`${baseId}-rec-status`}
                  className={INPUT_CLASS}
                  value={draft.status}
                  onChange={(e) => setDraft((prev) => ({ ...prev, status: e.target.value }))}
                >
                  {activeFeature.statuses.map((st) => (
                    <option key={st} value={st}>
                      {st}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label htmlFor={`${baseId}-rec-desc`} className="mb-1 block text-xs font-medium text-slate-700">
                  Description
                </label>
                <input
                  id={`${baseId}-rec-desc`}
                  type="text"
                  className={INPUT_CLASS}
                  value={draft.description}
                  onChange={(e) => setDraft((prev) => ({ ...prev, description: e.target.value }))}
                />
              </div>
            </div>
            {renderFeatureFields()}
            <div className="flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => {
                  setFormOpen(false);
                  setEditingId(null);
                }}
                className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={submitting}
                className="inline-flex items-center gap-1.5 rounded-md bg-indigo-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-indigo-700 disabled:opacity-50"
              >
                {submitting && <Loader2 size={13} className="animate-spin" aria-hidden="true" />}
                {editingId ? 'Save Changes' : 'Create Record'}
              </button>
            </div>
          </form>
        )}

        <div className="relative max-w-sm">
          <Search size={14} className="pointer-events-none absolute left-3 top-2.5 text-slate-400" aria-hidden="true" />
          <input
            type="search"
            aria-label={`Filter ${activeFeature.code} records`}
            placeholder="Filter by name, status, or description..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="w-full rounded-md border border-slate-300 bg-white py-2 pl-9 pr-3 text-sm text-slate-900 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/20"
          />
        </div>

        <div className="overflow-x-auto rounded-lg border border-slate-200">
          <table className="min-w-full divide-y divide-slate-200 text-left text-sm">
            <thead className="bg-slate-50 text-xs font-semibold uppercase tracking-wide text-slate-600">
              <tr>
                <th scope="col" className="px-4 py-3">Name</th>
                <th scope="col" className="px-4 py-3">Status</th>
                <th scope="col" className="px-4 py-3">Version</th>
                <th scope="col" className="px-4 py-3">Configuration</th>
                <th scope="col" className="px-4 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 bg-white">
              {loading && records.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-4 py-8 text-center text-slate-500">
                    <span className="inline-flex items-center gap-2">
                      <Loader2 size={16} className="animate-spin" aria-hidden="true" />
                      Loading records...
                    </span>
                  </td>
                </tr>
              ) : filteredRecords.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-4 py-8 text-center text-slate-500">
                    No records found for {activeFeature.code}.
                  </td>
                </tr>
              ) : (
                filteredRecords.map((record) => (
                  <tr key={record.id} className="hover:bg-slate-50">
                    <td className="px-4 py-3">
                      <div className="font-medium text-slate-900">{record.name}</div>
                      {record.description && <div className="text-xs text-slate-500">{record.description}</div>}
                    </td>
                    <td className="px-4 py-3">
                      <select
                        aria-label={`Change status for ${record.name}`}
                        value={record.status}
                        onChange={(e) => void handleQuickStatusUpdate(record, e.target.value)}
                        className={`rounded-full border px-2.5 py-0.5 text-xs font-medium focus:outline-none focus:ring-2 focus:ring-indigo-500/20 ${statusBadgeClass(record.status)}`}
                      >
                        {activeFeature.statuses.map((st) => (
                          <option key={st} value={st}>
                            {st}
                          </option>
                        ))}
                      </select>
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-slate-600">v{record.version}</td>
                    <td className="max-w-xs truncate px-4 py-3 font-mono text-xs text-slate-600">
                      {JSON.stringify(record.config)}
                    </td>
                    <td className="px-4 py-3 text-right">
                      <div className="inline-flex items-center gap-1">
                        <button
                          type="button"
                          onClick={() => openEditForm(record)}
                          aria-label={`Edit ${record.name}`}
                          className="rounded p-1.5 text-slate-600 hover:bg-slate-100 hover:text-indigo-700"
                        >
                          <Pencil size={14} aria-hidden="true" />
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleDelete(record)}
                          aria-label={`Delete ${record.name}`}
                          className="rounded p-1.5 text-slate-600 hover:bg-rose-50 hover:text-rose-700"
                        >
                          <Trash2 size={14} aria-hidden="true" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </main>
  );
}

export default Batch16ControlPage;
