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
  AudioLines,
  CheckCircle2,
  Database,
  Eye,
  EyeOff,
  FileCheck2,
  KeyRound,
  Layers,
  Loader2,
  Pencil,
  Plug,
  Plus,
  RefreshCw,
  Repeat,
  Search,
  Trash2,
  X,
} from 'lucide-react';

type Batch14FeatureCode = 'R38-F66' | 'R38-F67' | 'R38-F68' | 'R38-F69' | 'R38-F70';

type RecordStatus = 'active' | 'draft' | 'paused' | 'archived';

interface FeatureDefinition {
  code: Batch14FeatureCode;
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

interface VoiceProxyFields {
  tts_provider: string;
  stt_provider: string;
  vad_threshold: string;
  proxy_jitter_ms: string;
  end_to_end_latency_ms: string;
  ws_dropped: boolean;
}

interface EuAiActFields {
  model_id: string;
  risk_tier: string;
  template_version: string;
  intended_purpose: string;
  training_data_summary: string;
  human_oversight_protocol: string;
}

interface DatasetCuratorFields {
  dataset_name: string;
  min_feedback_score: string;
  sample_trace_id: string;
  sample_prompt: string;
  sample_completion: string;
  sample_feedback_score: string;
}

interface RecursionGuardFields {
  trace_id: string;
  agent_id: string;
  tool_name: string;
  current_depth: string;
  max_depth: string;
  steps_used: string;
  step_budget: string;
  repeated_cycle_count: string;
}

interface VpcPluginFields {
  plugin_name: string;
  adapter_type: string;
  vpc_endpoint_url: string;
  onboard_minutes: string;
  mtls_enabled: boolean;
  schema_drift_detected: boolean;
}

interface FormDraft {
  name: string;
  status: RecordStatus;
  description: string;
  expectedVersion: number;
  voiceProxy: VoiceProxyFields;
  euAiAct: EuAiActFields;
  datasetCurator: DatasetCuratorFields;
  recursionGuard: RecursionGuardFields;
  vpcPlugin: VpcPluginFields;
}

const SESSION_STORAGE_TOKEN_KEY = 'jervis_world_batch14_api_token';

const STATUS_OPTIONS: readonly RecordStatus[] = ['active', 'draft', 'paused', 'archived'];

const FEATURES: readonly FeatureDefinition[] = [
  {
    code: 'R38-F66',
    label: 'Streaming Audio/Voice Proxy',
    shortTitle: 'Real-Time Streaming Audio & Voice Proxy',
    description:
      'Manage low-latency bidirectional voice proxy profiles across TTS/STT providers, VAD thresholds, jitter buffers, end-to-end latency targets, and WebSocket drop handling.',
    endpoint: '/api/v2/jervis_world/real-time-streaming-audio-voice-proxy',
    defaultConfig: {
      tts_provider: 'elevenlabs-turbo',
      stt_provider: 'deepgram-nova-2',
      vad_threshold: 0.55,
      proxy_jitter_ms: 18,
      end_to_end_latency_ms: 420,
      ws_dropped: false,
    },
  },
  {
    code: 'R38-F67',
    label: 'EU AI Act Evidence Pack',
    shortTitle: 'EU AI Act Compliance Evidence Pack',
    description:
      'Assemble model-level regulatory documentation with risk-tier classification, template versions, intended purpose statements, training data summaries, and human oversight protocols.',
    endpoint: '/api/v2/jervis_world/eu-ai-act-compliance-evidence-pack',
    defaultConfig: {
      model_id: 'jervis-core-v4',
      risk_tier: 'limited',
      template_version: 'eu-ai-act-2026.1',
      intended_purpose: 'Enterprise workflow assistance with human review gates.',
      training_data_summary: 'Curated licensed technical docs and anonymized internal tickets.',
      human_oversight_protocol: 'Mandatory operator sign-off for high-impact actions.',
    },
  },
  {
    code: 'R38-F68',
    label: 'Fine-Tuning Dataset Curator',
    shortTitle: 'Fine-Tuning Dataset Curator from Logs',
    description:
      'Curate high-signal supervised fine-tuning datasets from production interaction logs with feedback score thresholds and sample prompt/completion trace inspection.',
    endpoint: '/api/v2/jervis_world/fine-tuning-dataset-curator-from-logs',
    defaultConfig: {
      dataset_name: 'jervis-sft-q4-curated',
      min_feedback_score: 4.0,
      sample_trace_id: 'trc-batch14-0001',
      sample_prompt: 'Draft a concise incident rollback checklist for service A.',
      sample_completion: '1. Freeze deploys. 2. Restore previous image tag. 3. Verify health checks.',
      sample_feedback_score: 4.8,
    },
  },
  {
    code: 'R38-F69',
    label: 'Swarm Loop & Recursion Guard',
    shortTitle: 'Per-Agent Swarm Loop & Recursion Guard',
    description:
      'Enforce deterministic depth ceilings, step budgets, and cycle detection rules per agent and tool call to prevent runaway multi-agent swarm recursion.',
    endpoint: '/api/v2/jervis_world/per-agent-swarm-loop-recursion-guard',
    defaultConfig: {
      trace_id: 'trc-swarm-0001',
      agent_id: 'planner-agent-01',
      tool_name: 'search_knowledge_base',
      current_depth: 2,
      max_depth: 6,
      steps_used: 5,
      step_budget: 20,
      repeated_cycle_count: 0,
    },
  },
  {
    code: 'R38-F70',
    label: 'Custom VPC Provider Plugin',
    shortTitle: 'Custom Provider Plugin & Private VPC SDK',
    description:
      'Register and validate private VPC model provider plugins with adapter types, internal endpoint URLs, onboarding SLA metrics, mTLS enforcement, and schema drift detection.',
    endpoint: '/api/v2/jervis_world/custom-provider-plugin-private-vpc-sdk',
    defaultConfig: {
      plugin_name: 'acme-private-llm-plugin',
      adapter_type: 'openai-compatible',
      vpc_endpoint_url: 'https://llm-gateway.internal.vpc.local:8443/v1',
      onboard_minutes: 15,
      mtls_enabled: true,
      schema_drift_detected: false,
    },
  },
] as const;

function renderFeatureIcon(code: Batch14FeatureCode) {
  switch (code) {
    case 'R38-F66':
      return <AudioLines size={15} aria-hidden="true" />;
    case 'R38-F67':
      return <FileCheck2 size={15} aria-hidden="true" />;
    case 'R38-F68':
      return <Database size={15} aria-hidden="true" />;
    case 'R38-F69':
      return <Repeat size={15} aria-hidden="true" />;
    case 'R38-F70':
      return <Plug size={15} aria-hidden="true" />;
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

function asBoolean(value: unknown, fallback: boolean): boolean {
  if (typeof value === 'boolean') {
    return value;
  }
  return fallback;
}

function parseNumberField(raw: string, fallback: number): number {
  const trimmed = raw.trim();
  if (trimmed === '') {
    return fallback;
  }
  const parsed = Number(trimmed);
  return Number.isFinite(parsed) ? parsed : fallback;
}

function generateIdempotencyKey(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return `b14-${crypto.randomUUID()}`;
  }
  return `b14-${Date.now()}-${Math.random().toString(36).slice(2, 12)}`;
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
    if (token === '') {
      window.sessionStorage.removeItem(SESSION_STORAGE_TOKEN_KEY);
    } else {
      window.sessionStorage.setItem(SESSION_STORAGE_TOKEN_KEY, token);
    }
  } catch {
    // Ignore storage quota or sandbox restrictions.
  }
}

function createAuthHeaders(token: string, idempotencyKey?: string): HeadersInit {
  const headers: Record<string, string> = {
    Accept: 'application/json',
    'Content-Type': 'application/json',
  };
  const trimmed = token.trim();
  if (trimmed !== '') {
    headers.Authorization = `Bearer ${trimmed}`;
  }
  if (idempotencyKey) {
    headers['Idempotency-Key'] = idempotencyKey;
  }
  return headers;
}

function parseControlRecord(raw: unknown): ControlRecord | null {
  if (!isPlainObject(raw)) {
    return null;
  }
  const id = typeof raw.id === 'string' ? raw.id : typeof raw.record_id === 'string' ? raw.record_id : '';
  if (id === '') {
    return null;
  }
  const versionRaw = raw.version;
  const version =
    typeof versionRaw === 'number' && Number.isFinite(versionRaw) && versionRaw >= 1
      ? Math.floor(versionRaw)
      : 1;
  const configRaw = isPlainObject(raw.config) ? raw.config : {};
  return {
    id,
    name: asString(raw.name, id),
    status: asString(raw.status, 'active'),
    description: asString(raw.description, ''),
    version,
    config: configRaw,
    created_at: typeof raw.created_at === 'string' ? raw.created_at : undefined,
    updated_at: typeof raw.updated_at === 'string' ? raw.updated_at : undefined,
  };
}

function parseRecordList(payload: unknown): ControlRecord[] {
  if (Array.isArray(payload)) {
    return payload
      .map(parseControlRecord)
      .filter((item): item is ControlRecord => item !== null);
  }
  if (isPlainObject(payload)) {
    const candidates = [payload.items, payload.records, payload.data];
    for (const candidate of candidates) {
      if (Array.isArray(candidate)) {
        return candidate
          .map(parseControlRecord)
          .filter((item): item is ControlRecord => item !== null);
      }
    }
  }
  return [];
}

async function parseApiError(response: Response): Promise<ApiErrorState> {
  let detail = `Request failed with HTTP ${response.status}`;
  let code: string | undefined;
  try {
    const text = await response.text();
    if (text.trim() !== '') {
      const parsed: unknown = JSON.parse(text);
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
        detail = text.slice(0, 240);
      }
    }
  } catch {
    // Keep default HTTP status message.
  }
  return {
    status: response.status,
    code,
    detail,
    isConflict: response.status === 409,
  };
}

function buildDefaultDraft(feature: FeatureDefinition): FormDraft {
  const cfg = feature.defaultConfig;
  const voiceCfg = FEATURES[0].defaultConfig;
  const euCfg = FEATURES[1].defaultConfig;
  const curatorCfg = FEATURES[2].defaultConfig;
  const guardCfg = FEATURES[3].defaultConfig;
  const vpcCfg = FEATURES[4].defaultConfig;

  const sourceVoice = feature.code === 'R38-F66' ? cfg : voiceCfg;
  const sourceEu = feature.code === 'R38-F67' ? cfg : euCfg;
  const sourceCurator = feature.code === 'R38-F68' ? cfg : curatorCfg;
  const sourceGuard = feature.code === 'R38-F69' ? cfg : guardCfg;
  const sourceVpc = feature.code === 'R38-F70' ? cfg : vpcCfg;

  return {
    name: `${feature.code} Default Profile`,
    status: 'active',
    description: '',
    expectedVersion: 1,
    voiceProxy: {
      tts_provider: asString(sourceVoice.tts_provider, 'elevenlabs-turbo'),
      stt_provider: asString(sourceVoice.stt_provider, 'deepgram-nova-2'),
      vad_threshold: asString(sourceVoice.vad_threshold, '0.55'),
      proxy_jitter_ms: asString(sourceVoice.proxy_jitter_ms, '18'),
      end_to_end_latency_ms: asString(sourceVoice.end_to_end_latency_ms, '420'),
      ws_dropped: asBoolean(sourceVoice.ws_dropped, false),
    },
    euAiAct: {
      model_id: asString(sourceEu.model_id, 'jervis-core-v4'),
      risk_tier: asString(sourceEu.risk_tier, 'limited'),
      template_version: asString(sourceEu.template_version, 'eu-ai-act-2026.1'),
      intended_purpose: asString(sourceEu.intended_purpose, ''),
      training_data_summary: asString(sourceEu.training_data_summary, ''),
      human_oversight_protocol: asString(sourceEu.human_oversight_protocol, ''),
    },
    datasetCurator: {
      dataset_name: asString(sourceCurator.dataset_name, 'jervis-sft-q4-curated'),
      min_feedback_score: asString(sourceCurator.min_feedback_score, '4.0'),
      sample_trace_id: asString(sourceCurator.sample_trace_id, 'trc-batch14-0001'),
      sample_prompt: asString(sourceCurator.sample_prompt, ''),
      sample_completion: asString(sourceCurator.sample_completion, ''),
      sample_feedback_score: asString(sourceCurator.sample_feedback_score, '4.8'),
    },
    recursionGuard: {
      trace_id: asString(sourceGuard.trace_id, 'trc-swarm-0001'),
      agent_id: asString(sourceGuard.agent_id, 'planner-agent-01'),
      tool_name: asString(sourceGuard.tool_name, 'search_knowledge_base'),
      current_depth: asString(sourceGuard.current_depth, '2'),
      max_depth: asString(sourceGuard.max_depth, '6'),
      steps_used: asString(sourceGuard.steps_used, '5'),
      step_budget: asString(sourceGuard.step_budget, '20'),
      repeated_cycle_count: asString(sourceGuard.repeated_cycle_count, '0'),
    },
    vpcPlugin: {
      plugin_name: asString(sourceVpc.plugin_name, 'acme-private-llm-plugin'),
      adapter_type: asString(sourceVpc.adapter_type, 'openai-compatible'),
      vpc_endpoint_url: asString(
        sourceVpc.vpc_endpoint_url,
        'https://llm-gateway.internal.vpc.local:8443/v1',
      ),
      onboard_minutes: asString(sourceVpc.onboard_minutes, '15'),
      mtls_enabled: asBoolean(sourceVpc.mtls_enabled, true),
      schema_drift_detected: asBoolean(sourceVpc.schema_drift_detected, false),
    },
  };
}

function draftFromRecord(feature: FeatureDefinition, record: ControlRecord): FormDraft {
  const base = buildDefaultDraft(feature);
  const cfg = record.config;
  base.name = record.name;
  base.status = toRecordStatus(record.status);
  base.description = record.description;
  base.expectedVersion = record.version;

  switch (feature.code) {
    case 'R38-F66':
      base.voiceProxy = {
        tts_provider: asString(cfg.tts_provider, base.voiceProxy.tts_provider),
        stt_provider: asString(cfg.stt_provider, base.voiceProxy.stt_provider),
        vad_threshold: asString(cfg.vad_threshold, base.voiceProxy.vad_threshold),
        proxy_jitter_ms: asString(cfg.proxy_jitter_ms, base.voiceProxy.proxy_jitter_ms),
        end_to_end_latency_ms: asString(
          cfg.end_to_end_latency_ms,
          base.voiceProxy.end_to_end_latency_ms,
        ),
        ws_dropped: asBoolean(cfg.ws_dropped, base.voiceProxy.ws_dropped),
      };
      break;
    case 'R38-F67':
      base.euAiAct = {
        model_id: asString(cfg.model_id, base.euAiAct.model_id),
        risk_tier: asString(cfg.risk_tier, base.euAiAct.risk_tier),
        template_version: asString(cfg.template_version, base.euAiAct.template_version),
        intended_purpose: asString(cfg.intended_purpose, base.euAiAct.intended_purpose),
        training_data_summary: asString(
          cfg.training_data_summary,
          base.euAiAct.training_data_summary,
        ),
        human_oversight_protocol: asString(
          cfg.human_oversight_protocol,
          base.euAiAct.human_oversight_protocol,
        ),
      };
      break;
    case 'R38-F68':
      base.datasetCurator = {
        dataset_name: asString(cfg.dataset_name, base.datasetCurator.dataset_name),
        min_feedback_score: asString(
          cfg.min_feedback_score,
          base.datasetCurator.min_feedback_score,
        ),
        sample_trace_id: asString(cfg.sample_trace_id, base.datasetCurator.sample_trace_id),
        sample_prompt: asString(cfg.sample_prompt, base.datasetCurator.sample_prompt),
        sample_completion: asString(cfg.sample_completion, base.datasetCurator.sample_completion),
        sample_feedback_score: asString(
          cfg.sample_feedback_score,
          base.datasetCurator.sample_feedback_score,
        ),
      };
      break;
    case 'R38-F69':
      base.recursionGuard = {
        trace_id: asString(cfg.trace_id, base.recursionGuard.trace_id),
        agent_id: asString(cfg.agent_id, base.recursionGuard.agent_id),
        tool_name: asString(cfg.tool_name, base.recursionGuard.tool_name),
        current_depth: asString(cfg.current_depth, base.recursionGuard.current_depth),
        max_depth: asString(cfg.max_depth, base.recursionGuard.max_depth),
        steps_used: asString(cfg.steps_used, base.recursionGuard.steps_used),
        step_budget: asString(cfg.step_budget, base.recursionGuard.step_budget),
        repeated_cycle_count: asString(
          cfg.repeated_cycle_count,
          base.recursionGuard.repeated_cycle_count,
        ),
      };
      break;
    case 'R38-F70':
      base.vpcPlugin = {
        plugin_name: asString(cfg.plugin_name, base.vpcPlugin.plugin_name),
        adapter_type: asString(cfg.adapter_type, base.vpcPlugin.adapter_type),
        vpc_endpoint_url: asString(cfg.vpc_endpoint_url, base.vpcPlugin.vpc_endpoint_url),
        onboard_minutes: asString(cfg.onboard_minutes, base.vpcPlugin.onboard_minutes),
        mtls_enabled: asBoolean(cfg.mtls_enabled, base.vpcPlugin.mtls_enabled),
        schema_drift_detected: asBoolean(
          cfg.schema_drift_detected,
          base.vpcPlugin.schema_drift_detected,
        ),
      };
      break;
  }
  return base;
}

function buildConfigPayload(feature: FeatureDefinition, draft: FormDraft): Record<string, unknown> {
  switch (feature.code) {
    case 'R38-F66':
      return {
        tts_provider: draft.voiceProxy.tts_provider.trim(),
        stt_provider: draft.voiceProxy.stt_provider.trim(),
        vad_threshold: parseNumberField(draft.voiceProxy.vad_threshold, 0.55),
        proxy_jitter_ms: parseNumberField(draft.voiceProxy.proxy_jitter_ms, 0),
        end_to_end_latency_ms: parseNumberField(draft.voiceProxy.end_to_end_latency_ms, 0),
        ws_dropped: draft.voiceProxy.ws_dropped,
      };
    case 'R38-F67':
      return {
        model_id: draft.euAiAct.model_id.trim(),
        risk_tier: draft.euAiAct.risk_tier.trim(),
        template_version: draft.euAiAct.template_version.trim(),
        intended_purpose: draft.euAiAct.intended_purpose.trim(),
        training_data_summary: draft.euAiAct.training_data_summary.trim(),
        human_oversight_protocol: draft.euAiAct.human_oversight_protocol.trim(),
      };
    case 'R38-F68':
      return {
        dataset_name: draft.datasetCurator.dataset_name.trim(),
        min_feedback_score: parseNumberField(draft.datasetCurator.min_feedback_score, 4.0),
        sample_trace_id: draft.datasetCurator.sample_trace_id.trim(),
        sample_prompt: draft.datasetCurator.sample_prompt.trim(),
        sample_completion: draft.datasetCurator.sample_completion.trim(),
        sample_feedback_score: parseNumberField(draft.datasetCurator.sample_feedback_score, 0),
      };
    case 'R38-F69':
      return {
        trace_id: draft.recursionGuard.trace_id.trim(),
        agent_id: draft.recursionGuard.agent_id.trim(),
        tool_name: draft.recursionGuard.tool_name.trim(),
        current_depth: parseNumberField(draft.recursionGuard.current_depth, 0),
        max_depth: parseNumberField(draft.recursionGuard.max_depth, 6),
        steps_used: parseNumberField(draft.recursionGuard.steps_used, 0),
        step_budget: parseNumberField(draft.recursionGuard.step_budget, 20),
        repeated_cycle_count: parseNumberField(draft.recursionGuard.repeated_cycle_count, 0),
      };
    case 'R38-F70':
      return {
        plugin_name: draft.vpcPlugin.plugin_name.trim(),
        adapter_type: draft.vpcPlugin.adapter_type.trim(),
        vpc_endpoint_url: draft.vpcPlugin.vpc_endpoint_url.trim(),
        onboard_minutes: parseNumberField(draft.vpcPlugin.onboard_minutes, 0),
        mtls_enabled: draft.vpcPlugin.mtls_enabled,
        schema_drift_detected: draft.vpcPlugin.schema_drift_detected,
      };
  }
}

function getStatusBadgeClass(status: string): string {
  switch (status) {
    case 'active':
      return 'border-emerald-500/30 bg-emerald-500/15 text-emerald-300';
    case 'draft':
      return 'border-sky-500/30 bg-sky-500/15 text-sky-300';
    case 'paused':
      return 'border-amber-500/30 bg-amber-500/15 text-amber-300';
    case 'archived':
      return 'border-slate-500/30 bg-slate-500/15 text-slate-300';
    default:
      return 'border-slate-600 bg-slate-800 text-slate-300';
  }
}

function getHealthBadgeClass(status: HealthState['status']): string {
  switch (status) {
    case 'healthy':
      return 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300';
    case 'degraded':
      return 'border-amber-500/40 bg-amber-500/15 text-amber-300';
    case 'unavailable':
      return 'border-rose-500/40 bg-rose-500/15 text-rose-300';
    case 'checking':
      return 'border-sky-500/40 bg-sky-500/15 text-sky-300';
    case 'idle':
      return 'border-slate-600 bg-slate-800 text-slate-300';
  }
}

function formatConfigHighlights(code: Batch14FeatureCode, cfg: Record<string, unknown>): string[] {
  switch (code) {
    case 'R38-F66':
      return [
        `TTS: ${asString(cfg.tts_provider, '—')}`,
        `STT: ${asString(cfg.stt_provider, '—')}`,
        `VAD: ${asString(cfg.vad_threshold, '—')}`,
        `Jitter: ${asString(cfg.proxy_jitter_ms, '—')} ms`,
        `E2E: ${asString(cfg.end_to_end_latency_ms, '—')} ms`,
        `WS dropped: ${asBoolean(cfg.ws_dropped, false) ? 'yes' : 'no'}`,
      ];
    case 'R38-F67':
      return [
        `Model: ${asString(cfg.model_id, '—')}`,
        `Risk: ${asString(cfg.risk_tier, '—')}`,
        `Template: ${asString(cfg.template_version, '—')}`,
      ];
    case 'R38-F68':
      return [
        `Dataset: ${asString(cfg.dataset_name, '—')}`,
        `Min score: ${asString(cfg.min_feedback_score, '—')}`,
        `Sample trace: ${asString(cfg.sample_trace_id, '—')}`,
        `Sample score: ${asString(cfg.sample_feedback_score, '—')}`,
      ];
    case 'R38-F69':
      return [
        `Trace: ${asString(cfg.trace_id, '—')}`,
        `Agent: ${asString(cfg.agent_id, '—')}`,
        `Tool: ${asString(cfg.tool_name, '—')}`,
        `Depth: ${asString(cfg.current_depth, '0')}/${asString(cfg.max_depth, '0')}`,
        `Steps: ${asString(cfg.steps_used, '0')}/${asString(cfg.step_budget, '0')}`,
        `Cycles: ${asString(cfg.repeated_cycle_count, '0')}`,
      ];
    case 'R38-F70':
      return [
        `Plugin: ${asString(cfg.plugin_name, '—')}`,
        `Adapter: ${asString(cfg.adapter_type, '—')}`,
        `Onboard: ${asString(cfg.onboard_minutes, '—')} min`,
        `mTLS: ${asBoolean(cfg.mtls_enabled, false) ? 'on' : 'off'}`,
        `Drift: ${asBoolean(cfg.schema_drift_detected, false) ? 'detected' : 'clean'}`,
      ];
  }
}

export function Batch14ControlPage() {
  const tokenInputId = useId();
  const searchInputId = useId();
  const statusFilterId = useId();
  const formHeadingId = useId();

  const tabRefs = useRef<Partial<Record<Batch14FeatureCode, HTMLButtonElement | null>>>({});

  const [activeCode, setActiveCode] = useState<Batch14FeatureCode>('R38-F66');
  const [tokenInput, setTokenInput] = useState<string>(() => readStoredToken());
  const [savedToken, setSavedToken] = useState<string>(() => readStoredToken());
  const [showToken, setShowToken] = useState<boolean>(false);

  const [recordsByFeature, setRecordsByFeature] = useState<Record<Batch14FeatureCode, ControlRecord[]>>({
    'R38-F66': [],
    'R38-F67': [],
    'R38-F68': [],
    'R38-F69': [],
    'R38-F70': [],
  });
  const [healthByFeature, setHealthByFeature] = useState<Record<Batch14FeatureCode, HealthState>>({
    'R38-F66': { status: 'idle', detail: 'Not checked yet.' },
    'R38-F67': { status: 'idle', detail: 'Not checked yet.' },
    'R38-F68': { status: 'idle', detail: 'Not checked yet.' },
    'R38-F69': { status: 'idle', detail: 'Not checked yet.' },
    'R38-F70': { status: 'idle', detail: 'Not checked yet.' },
  });

  const [loading, setLoading] = useState<boolean>(false);
  const [submitting, setSubmitting] = useState<boolean>(false);
  const [busyRecordId, setBusyRecordId] = useState<string | null>(null);
  const [error, setError] = useState<ApiErrorState | null>(null);
  const [successMessage, setSuccessMessage] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [editingRecordId, setEditingRecordId] = useState<string | null>(null);
  const [draft, setDraft] = useState<FormDraft>(() => buildDefaultDraft(FEATURES[0]));

  const activeFeature = useMemo(
    () => FEATURES.find((item) => item.code === activeCode) ?? FEATURES[0],
    [activeCode],
  );

  const activeHealth = healthByFeature[activeCode];
  const activeRecords = recordsByFeature[activeCode];

  const filteredRecords = useMemo(() => {
    const query = searchQuery.trim().toLowerCase();
    return activeRecords.filter((record) => {
      if (statusFilter !== 'all' && record.status !== statusFilter) {
        return false;
      }
      if (query === '') {
        return true;
      }
      const configText = JSON.stringify(record.config).toLowerCase();
      return (
        record.name.toLowerCase().includes(query) ||
        record.description.toLowerCase().includes(query) ||
        record.id.toLowerCase().includes(query) ||
        configText.includes(query)
      );
    });
  }, [activeRecords, searchQuery, statusFilter]);

  const checkHealth = useCallback(
    async (feature: FeatureDefinition, bearerToken: string) => {
      setHealthByFeature((prev) => ({
        ...prev,
        [feature.code]: { status: 'checking', detail: 'Checking endpoint health...' },
      }));
      try {
        const response = await platformFetch(`${feature.endpoint}/health`, {
          method: 'GET',
          headers: createAuthHeaders(bearerToken),
        });
        const checkedAt = new Date().toLocaleTimeString();
        if (response.ok) {
          let statusValue: HealthState['status'] = 'healthy';
          let detail = 'Service healthy.';
          try {
            const body: unknown = await response.json();
            if (isPlainObject(body)) {
              const rawStatus = asString(body.status, 'healthy').toLowerCase();
              if (rawStatus === 'degraded' || rawStatus === 'warn' || rawStatus === 'warning') {
                statusValue = 'degraded';
              } else if (rawStatus === 'unhealthy' || rawStatus === 'down' || rawStatus === 'error') {
                statusValue = 'unavailable';
              }
              if (typeof body.detail === 'string' && body.detail.trim() !== '') {
                detail = body.detail;
              } else if (typeof body.message === 'string' && body.message.trim() !== '') {
                detail = body.message;
              } else {
                detail = `Status: ${rawStatus}`;
              }
            }
          } catch {
            detail = 'HTTP 200 OK';
          }
          setHealthByFeature((prev) => ({
            ...prev,
            [feature.code]: { status: statusValue, detail, checkedAt },
          }));
        } else {
          setHealthByFeature((prev) => ({
            ...prev,
            [feature.code]: {
              status: response.status >= 500 ? 'unavailable' : 'degraded',
              detail: `HTTP ${response.status}`,
              checkedAt,
            },
          }));
        }
      } catch (err) {
        setHealthByFeature((prev) => ({
          ...prev,
          [feature.code]: {
            status: 'unavailable',
            detail: err instanceof Error ? err.message : 'Network error',
            checkedAt: new Date().toLocaleTimeString(),
          },
        }));
      }
    },
    [],
  );

  const loadRecords = useCallback(
    async (feature: FeatureDefinition, bearerToken: string) => {
      setLoading(true);
      setError(null);
      try {
        const response = await platformFetch(feature.endpoint, {
          method: 'GET',
          headers: createAuthHeaders(bearerToken),
        });
        if (!response.ok) {
          setError(await parseApiError(response));
          return;
        }
        const payload: unknown = await response.json();
        const items = parseRecordList(payload);
        setRecordsByFeature((prev) => ({
          ...prev,
          [feature.code]: items,
        }));
      } catch (err) {
        setError({
          status: null,
          detail: err instanceof Error ? err.message : 'Unable to reach API endpoint.',
          isConflict: false,
        });
      } finally {
        setLoading(false);
      }
    },
    [],
  );

  const refreshActiveTab = useCallback(async () => {
    setSuccessMessage(null);
    await Promise.all([
      checkHealth(activeFeature, savedToken),
      loadRecords(activeFeature, savedToken),
    ]);
  }, [activeFeature, checkHealth, loadRecords, savedToken]);

  useEffect(() => {
    setEditingRecordId(null);
    setDraft(buildDefaultDraft(activeFeature));
    setSearchQuery('');
    setStatusFilter('all');
    setError(null);
    setSuccessMessage(null);
    void checkHealth(activeFeature, savedToken);
    void loadRecords(activeFeature, savedToken);
  }, [activeFeature, checkHealth, loadRecords, savedToken]);

  const handleSaveToken = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const cleaned = tokenInput.trim();
    writeStoredToken(cleaned);
    setSavedToken(cleaned);
    setTokenInput(cleaned);
    setSuccessMessage(
      cleaned === ''
        ? 'Bearer token cleared from sessionStorage.'
        : 'Bearer token saved to sessionStorage.',
    );
    setError(null);
  };

  const handleClearToken = () => {
    writeStoredToken('');
    setTokenInput('');
    setSavedToken('');
    setSuccessMessage('Bearer token cleared from sessionStorage.');
    setError(null);
  };

  const handleTabKeyDown = (event: KeyboardEvent<HTMLButtonElement>, currentIndex: number) => {
    if (event.key !== 'ArrowRight' && event.key !== 'ArrowLeft' && event.key !== 'Home' && event.key !== 'End') {
      return;
    }
    event.preventDefault();
    let nextIndex = currentIndex;
    if (event.key === 'ArrowRight') {
      nextIndex = (currentIndex + 1) % FEATURES.length;
    } else if (event.key === 'ArrowLeft') {
      nextIndex = (currentIndex - 1 + FEATURES.length) % FEATURES.length;
    } else if (event.key === 'Home') {
      nextIndex = 0;
    } else if (event.key === 'End') {
      nextIndex = FEATURES.length - 1;
    }
    const nextFeature = FEATURES[nextIndex];
    setActiveCode(nextFeature.code);
    tabRefs.current[nextFeature.code]?.focus();
  };

  const handleResetForm = () => {
    setEditingRecordId(null);
    setDraft(buildDefaultDraft(activeFeature));
    setError(null);
  };

  const handleStartEdit = (record: ControlRecord) => {
    setEditingRecordId(record.id);
    setDraft(draftFromRecord(activeFeature, record));
    setError(null);
    setSuccessMessage(null);
  };

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const trimmedName = draft.name.trim();
    if (trimmedName === '') {
      setError({ status: null, detail: 'Record name is required.', isConflict: false });
      return;
    }

    setSubmitting(true);
    setError(null);
    setSuccessMessage(null);
    const configPayload = buildConfigPayload(activeFeature, draft);

    try {
      if (editingRecordId === null) {
        const idempotencyKey = generateIdempotencyKey();
        const response = await platformFetch(activeFeature.endpoint, {
          method: 'POST',
          headers: createAuthHeaders(savedToken, idempotencyKey),
          body: JSON.stringify({
            name: trimmedName,
            status: draft.status,
            description: draft.description.trim(),
            config: configPayload,
          }),
        });
        if (!response.ok) {
          setError(await parseApiError(response));
          return;
        }
        setSuccessMessage(
          `Created ${activeFeature.code} record "${trimmedName}" (Idempotency-Key: ${idempotencyKey}).`,
        );
      } else {
        const response = await platformFetch(
          `${activeFeature.endpoint}/${encodeURIComponent(editingRecordId)}`,
          {
            method: 'PATCH',
            headers: createAuthHeaders(savedToken),
            body: JSON.stringify({
              name: trimmedName,
              status: draft.status,
              description: draft.description.trim(),
              expected_version: draft.expectedVersion,
              config: configPayload,
            }),
          },
        );
        if (!response.ok) {
          setError(await parseApiError(response));
          return;
        }
        setSuccessMessage(`Updated ${activeFeature.code} record "${trimmedName}".`);
      }

      setEditingRecordId(null);
      setDraft(buildDefaultDraft(activeFeature));
      await loadRecords(activeFeature, savedToken);
    } catch (err) {
      setError({
        status: null,
        detail: err instanceof Error ? err.message : 'Request failed.',
        isConflict: false,
      });
    } finally {
      setSubmitting(false);
    }
  };

  const handleQuickStatusUpdate = async (record: ControlRecord, nextStatus: RecordStatus) => {
    setBusyRecordId(record.id);
    setError(null);
    setSuccessMessage(null);
    try {
      const response = await platformFetch(
        `${activeFeature.endpoint}/${encodeURIComponent(record.id)}`,
        {
          method: 'PATCH',
          headers: createAuthHeaders(savedToken),
          body: JSON.stringify({
            status: nextStatus,
            expected_version: record.version,
          }),
        },
      );
      if (!response.ok) {
        setError(await parseApiError(response));
        return;
      }
      setSuccessMessage(`Updated "${record.name}" status to ${nextStatus}.`);
      await loadRecords(activeFeature, savedToken);
    } catch (err) {
      setError({
        status: null,
        detail: err instanceof Error ? err.message : 'Status update failed.',
        isConflict: false,
      });
    } finally {
      setBusyRecordId(null);
    }
  };

  const handleDelete = async (record: ControlRecord) => {
    const confirmed = window.confirm(`Delete "${record.name}" (${record.id})?`);
    if (!confirmed) {
      return;
    }
    setBusyRecordId(record.id);
    setError(null);
    setSuccessMessage(null);
    try {
      const response = await platformFetch(
        `${activeFeature.endpoint}/${encodeURIComponent(record.id)}`,
        {
          method: 'DELETE',
          headers: createAuthHeaders(savedToken),
        },
      );
      if (!response.ok) {
        setError(await parseApiError(response));
        return;
      }
      if (editingRecordId === record.id) {
        setEditingRecordId(null);
        setDraft(buildDefaultDraft(activeFeature));
      }
      setSuccessMessage(`Deleted "${record.name}".`);
      await loadRecords(activeFeature, savedToken);
    } catch (err) {
      setError({
        status: null,
        detail: err instanceof Error ? err.message : 'Delete failed.',
        isConflict: false,
      });
    } finally {
      setBusyRecordId(null);
    }
  };

  const renderFeatureSpecificFields = () => {
    switch (activeFeature.code) {
      case 'R38-F66':
        return (
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
            <div>
              <label htmlFor="f66-tts" className="mb-1 block text-xs font-medium text-slate-300">
                TTS Provider (<code>tts_provider</code>)
              </label>
              <input
                id="f66-tts"
                type="text"
                value={draft.voiceProxy.tts_provider}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    voiceProxy: { ...prev.voiceProxy, tts_provider: e.target.value },
                  }))
                }
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
              />
            </div>
            <div>
              <label htmlFor="f66-stt" className="mb-1 block text-xs font-medium text-slate-300">
                STT Provider (<code>stt_provider</code>)
              </label>
              <input
                id="f66-stt"
                type="text"
                value={draft.voiceProxy.stt_provider}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    voiceProxy: { ...prev.voiceProxy, stt_provider: e.target.value },
                  }))
                }
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
              />
            </div>
            <div>
              <label htmlFor="f66-vad" className="mb-1 block text-xs font-medium text-slate-300">
                VAD Threshold (<code>vad_threshold</code>)
              </label>
              <input
                id="f66-vad"
                type="number"
                step="0.01"
                min="0"
                max="1"
                value={draft.voiceProxy.vad_threshold}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    voiceProxy: { ...prev.voiceProxy, vad_threshold: e.target.value },
                  }))
                }
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
              />
            </div>
            <div>
              <label htmlFor="f66-jitter" className="mb-1 block text-xs font-medium text-slate-300">
                Proxy Jitter ms (<code>proxy_jitter_ms</code>)
              </label>
              <input
                id="f66-jitter"
                type="number"
                step="1"
                min="0"
                value={draft.voiceProxy.proxy_jitter_ms}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    voiceProxy: { ...prev.voiceProxy, proxy_jitter_ms: e.target.value },
                  }))
                }
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
              />
            </div>
            <div>
              <label htmlFor="f66-latency" className="mb-1 block text-xs font-medium text-slate-300">
                End-to-End Latency ms (<code>end_to_end_latency_ms</code>)
              </label>
              <input
                id="f66-latency"
                type="number"
                step="1"
                min="0"
                value={draft.voiceProxy.end_to_end_latency_ms}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    voiceProxy: { ...prev.voiceProxy, end_to_end_latency_ms: e.target.value },
                  }))
                }
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
              />
            </div>
            <div className="flex items-end pb-2">
              <label className="inline-flex cursor-pointer items-center gap-2 text-sm text-slate-200">
                <input
                  type="checkbox"
                  checked={draft.voiceProxy.ws_dropped}
                  onChange={(e) =>
                    setDraft((prev) => ({
                      ...prev,
                      voiceProxy: { ...prev.voiceProxy, ws_dropped: e.target.checked },
                    }))
                  }
                  className="h-4 w-4 rounded border-slate-600 bg-slate-950 text-indigo-500 focus:ring-indigo-500"
                />
                WebSocket Dropped (<code>ws_dropped</code>)
              </label>
            </div>
          </div>
        );

      case 'R38-F67':
        return (
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
            <div>
              <label htmlFor="f67-model" className="mb-1 block text-xs font-medium text-slate-300">
                Model ID (<code>model_id</code>)
              </label>
              <input
                id="f67-model"
                type="text"
                value={draft.euAiAct.model_id}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    euAiAct: { ...prev.euAiAct, model_id: e.target.value },
                  }))
                }
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
              />
            </div>
            <div>
              <label htmlFor="f67-risk" className="mb-1 block text-xs font-medium text-slate-300">
                Risk Tier (<code>risk_tier</code>)
              </label>
              <select
                id="f67-risk"
                value={draft.euAiAct.risk_tier}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    euAiAct: { ...prev.euAiAct, risk_tier: e.target.value },
                  }))
                }
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
              >
                <option value="minimal">minimal</option>
                <option value="limited">limited</option>
                <option value="high">high</option>
                <option value="unacceptable">unacceptable</option>
              </select>
            </div>
            <div>
              <label htmlFor="f67-template" className="mb-1 block text-xs font-medium text-slate-300">
                Template Version (<code>template_version</code>)
              </label>
              <input
                id="f67-template"
                type="text"
                value={draft.euAiAct.template_version}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    euAiAct: { ...prev.euAiAct, template_version: e.target.value },
                  }))
                }
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
              />
            </div>
            <div className="sm:col-span-3">
              <label htmlFor="f67-purpose" className="mb-1 block text-xs font-medium text-slate-300">
                Intended Purpose (<code>intended_purpose</code>)
              </label>
              <textarea
                id="f67-purpose"
                rows={2}
                value={draft.euAiAct.intended_purpose}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    euAiAct: { ...prev.euAiAct, intended_purpose: e.target.value },
                  }))
                }
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
              />
            </div>
            <div className="sm:col-span-3">
              <label htmlFor="f67-training" className="mb-1 block text-xs font-medium text-slate-300">
                Training Data Summary (<code>training_data_summary</code>)
              </label>
              <textarea
                id="f67-training"
                rows={2}
                value={draft.euAiAct.training_data_summary}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    euAiAct: { ...prev.euAiAct, training_data_summary: e.target.value },
                  }))
                }
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
              />
            </div>
            <div className="sm:col-span-3">
              <label htmlFor="f67-oversight" className="mb-1 block text-xs font-medium text-slate-300">
                Human Oversight Protocol (<code>human_oversight_protocol</code>)
              </label>
              <textarea
                id="f67-oversight"
                rows={2}
                value={draft.euAiAct.human_oversight_protocol}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    euAiAct: { ...prev.euAiAct, human_oversight_protocol: e.target.value },
                  }))
                }
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
              />
            </div>
          </div>
        );

      case 'R38-F68':
        return (
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <div className="sm:col-span-2">
              <label htmlFor="f68-dataset" className="mb-1 block text-xs font-medium text-slate-300">
                Dataset Name (<code>dataset_name</code>)
              </label>
              <input
                id="f68-dataset"
                type="text"
                value={draft.datasetCurator.dataset_name}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    datasetCurator: { ...prev.datasetCurator, dataset_name: e.target.value },
                  }))
                }
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
              />
            </div>
            <div>
              <label htmlFor="f68-min-score" className="mb-1 block text-xs font-medium text-slate-300">
                Min Feedback Score (<code>min_feedback_score</code>)
              </label>
              <input
                id="f68-min-score"
                type="number"
                step="0.1"
                min="0"
                max="5"
                value={draft.datasetCurator.min_feedback_score}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    datasetCurator: { ...prev.datasetCurator, min_feedback_score: e.target.value },
                  }))
                }
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
              />
            </div>
            <div>
              <label htmlFor="f68-sample-score" className="mb-1 block text-xs font-medium text-slate-300">
                Sample Feedback Score
              </label>
              <input
                id="f68-sample-score"
                type="number"
                step="0.1"
                min="0"
                max="5"
                value={draft.datasetCurator.sample_feedback_score}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    datasetCurator: {
                      ...prev.datasetCurator,
                      sample_feedback_score: e.target.value,
                    },
                  }))
                }
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
              />
            </div>
            <div className="sm:col-span-2 lg:col-span-4">
              <label htmlFor="f68-trace" className="mb-1 block text-xs font-medium text-slate-300">
                Sample Trace ID (<code>sample_trace_id</code>)
              </label>
              <input
                id="f68-trace"
                type="text"
                value={draft.datasetCurator.sample_trace_id}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    datasetCurator: { ...prev.datasetCurator, sample_trace_id: e.target.value },
                  }))
                }
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
              />
            </div>
            <div className="sm:col-span-2">
              <label htmlFor="f68-prompt" className="mb-1 block text-xs font-medium text-slate-300">
                Sample Prompt Trace (<code>sample_prompt</code>)
              </label>
              <textarea
                id="f68-prompt"
                rows={3}
                value={draft.datasetCurator.sample_prompt}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    datasetCurator: { ...prev.datasetCurator, sample_prompt: e.target.value },
                  }))
                }
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
              />
            </div>
            <div className="sm:col-span-2">
              <label htmlFor="f68-completion" className="mb-1 block text-xs font-medium text-slate-300">
                Sample Completion Trace (<code>sample_completion</code>)
              </label>
              <textarea
                id="f68-completion"
                rows={3}
                value={draft.datasetCurator.sample_completion}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    datasetCurator: { ...prev.datasetCurator, sample_completion: e.target.value },
                  }))
                }
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
              />
            </div>
          </div>
        );

      case 'R38-F69':
        return (
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <div>
              <label htmlFor="f69-trace" className="mb-1 block text-xs font-medium text-slate-300">
                Trace ID (<code>trace_id</code>)
              </label>
              <input
                id="f69-trace"
                type="text"
                value={draft.recursionGuard.trace_id}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    recursionGuard: { ...prev.recursionGuard, trace_id: e.target.value },
                  }))
                }
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
              />
            </div>
            <div>
              <label htmlFor="f69-agent" className="mb-1 block text-xs font-medium text-slate-300">
                Agent ID (<code>agent_id</code>)
              </label>
              <input
                id="f69-agent"
                type="text"
                value={draft.recursionGuard.agent_id}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    recursionGuard: { ...prev.recursionGuard, agent_id: e.target.value },
                  }))
                }
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
              />
            </div>
            <div className="sm:col-span-2">
              <label htmlFor="f69-tool" className="mb-1 block text-xs font-medium text-slate-300">
                Tool Name (<code>tool_name</code>)
              </label>
              <input
                id="f69-tool"
                type="text"
                value={draft.recursionGuard.tool_name}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    recursionGuard: { ...prev.recursionGuard, tool_name: e.target.value },
                  }))
                }
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
              />
            </div>
            <div>
              <label htmlFor="f69-cur-depth" className="mb-1 block text-xs font-medium text-slate-300">
                Current Depth (<code>current_depth</code>)
              </label>
              <input
                id="f69-cur-depth"
                type="number"
                step="1"
                min="0"
                value={draft.recursionGuard.current_depth}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    recursionGuard: { ...prev.recursionGuard, current_depth: e.target.value },
                  }))
                }
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
              />
            </div>
            <div>
              <label htmlFor="f69-max-depth" className="mb-1 block text-xs font-medium text-slate-300">
                Max Depth (<code>max_depth</code>)
              </label>
              <input
                id="f69-max-depth"
                type="number"
                step="1"
                min="1"
                value={draft.recursionGuard.max_depth}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    recursionGuard: { ...prev.recursionGuard, max_depth: e.target.value },
                  }))
                }
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
              />
            </div>
            <div>
              <label htmlFor="f69-steps-used" className="mb-1 block text-xs font-medium text-slate-300">
                Steps Used (<code>steps_used</code>)
              </label>
              <input
                id="f69-steps-used"
                type="number"
                step="1"
                min="0"
                value={draft.recursionGuard.steps_used}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    recursionGuard: { ...prev.recursionGuard, steps_used: e.target.value },
                  }))
                }
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
              />
            </div>
            <div>
              <label htmlFor="f69-step-budget" className="mb-1 block text-xs font-medium text-slate-300">
                Step Budget (<code>step_budget</code>)
              </label>
              <input
                id="f69-step-budget"
                type="number"
                step="1"
                min="1"
                value={draft.recursionGuard.step_budget}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    recursionGuard: { ...prev.recursionGuard, step_budget: e.target.value },
                  }))
                }
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
              />
            </div>
            <div>
              <label htmlFor="f69-cycles" className="mb-1 block text-xs font-medium text-slate-300">
                Repeated Cycles (<code>repeated_cycle_count</code>)
              </label>
              <input
                id="f69-cycles"
                type="number"
                step="1"
                min="0"
                value={draft.recursionGuard.repeated_cycle_count}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    recursionGuard: {
                      ...prev.recursionGuard,
                      repeated_cycle_count: e.target.value,
                    },
                  }))
                }
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
              />
            </div>
          </div>
        );

      case 'R38-F70':
        return (
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
            <div>
              <label htmlFor="f70-plugin" className="mb-1 block text-xs font-medium text-slate-300">
                Plugin Name (<code>plugin_name</code>)
              </label>
              <input
                id="f70-plugin"
                type="text"
                value={draft.vpcPlugin.plugin_name}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    vpcPlugin: { ...prev.vpcPlugin, plugin_name: e.target.value },
                  }))
                }
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
              />
            </div>
            <div>
              <label htmlFor="f70-adapter" className="mb-1 block text-xs font-medium text-slate-300">
                Adapter Type (<code>adapter_type</code>)
              </label>
              <input
                id="f70-adapter"
                type="text"
                value={draft.vpcPlugin.adapter_type}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    vpcPlugin: { ...prev.vpcPlugin, adapter_type: e.target.value },
                  }))
                }
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
              />
            </div>
            <div>
              <label htmlFor="f70-onboard" className="mb-1 block text-xs font-medium text-slate-300">
                Onboard Minutes (<code>onboard_minutes</code>)
              </label>
              <input
                id="f70-onboard"
                type="number"
                step="1"
                min="0"
                value={draft.vpcPlugin.onboard_minutes}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    vpcPlugin: { ...prev.vpcPlugin, onboard_minutes: e.target.value },
                  }))
                }
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
              />
            </div>
            <div className="sm:col-span-2 lg:col-span-3">
              <label htmlFor="f70-url" className="mb-1 block text-xs font-medium text-slate-300">
                VPC Endpoint URL (<code>vpc_endpoint_url</code>)
              </label>
              <input
                id="f70-url"
                type="url"
                value={draft.vpcPlugin.vpc_endpoint_url}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    vpcPlugin: { ...prev.vpcPlugin, vpc_endpoint_url: e.target.value },
                  }))
                }
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
              />
            </div>
            <div className="flex items-center gap-6 sm:col-span-2 lg:col-span-3">
              <label className="inline-flex cursor-pointer items-center gap-2 text-sm text-slate-200">
                <input
                  type="checkbox"
                  checked={draft.vpcPlugin.mtls_enabled}
                  onChange={(e) =>
                    setDraft((prev) => ({
                      ...prev,
                      vpcPlugin: { ...prev.vpcPlugin, mtls_enabled: e.target.checked },
                    }))
                  }
                  className="h-4 w-4 rounded border-slate-600 bg-slate-950 text-indigo-500 focus:ring-indigo-500"
                />
                mTLS Enabled (<code>mtls_enabled</code>)
              </label>
              <label className="inline-flex cursor-pointer items-center gap-2 text-sm text-slate-200">
                <input
                  type="checkbox"
                  checked={draft.vpcPlugin.schema_drift_detected}
                  onChange={(e) =>
                    setDraft((prev) => ({
                      ...prev,
                      vpcPlugin: { ...prev.vpcPlugin, schema_drift_detected: e.target.checked },
                    }))
                  }
                  className="h-4 w-4 rounded border-slate-600 bg-slate-950 text-indigo-500 focus:ring-indigo-500"
                />
                Schema Drift Detected (<code>schema_drift_detected</code>)
              </label>
            </div>
          </div>
        );
    }
  };

  return (
    <main className="mx-auto min-h-screen max-w-7xl space-y-6 bg-slate-950 px-4 py-6 text-slate-100 sm:px-6 lg:px-8">
      <header className="flex flex-col gap-4 rounded-2xl border border-slate-800 bg-slate-900/70 p-5 sm:flex-row sm:items-center sm:justify-between">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-indigo-300">
            <Layers size={15} aria-hidden="true" />
            Jervis World • Batch 14 Control Plane (R38-F66..R38-F70)
          </div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">
            Voice Proxy, EU AI Act, SFT Curation, Swarm Guards &amp; VPC Plugins
          </h1>
          <p className="text-sm text-slate-400">
            Authenticated strictly with Bearer tokens stored in sessionStorage. Versioned updates use{' '}
            <code className="text-slate-300">expected_version</code>; creates include generated{' '}
            <code className="text-slate-300">Idempotency-Key</code> headers.
          </p>
        </div>

        <button
          type="button"
          onClick={() => void refreshActiveTab()}
          disabled={loading}
          className="inline-flex shrink-0 items-center justify-center gap-2 rounded-lg border border-slate-700 bg-slate-800 px-3.5 py-2 text-sm font-medium text-slate-100 transition hover:bg-slate-700 focus:outline-none focus:ring-2 focus:ring-indigo-500 disabled:cursor-not-allowed disabled:opacity-60"
        >
          <RefreshCw size={15} className={loading ? 'animate-spin' : ''} aria-hidden="true" />
          Refresh Tab
        </button>
      </header>

      <section
        aria-label="Bearer token authentication"
        className="rounded-2xl border border-slate-800 bg-slate-900/60 p-4"
      >
        <form onSubmit={handleSaveToken} className="flex flex-col gap-3 sm:flex-row sm:items-end">
          <div className="flex-1">
            <label
              htmlFor={tokenInputId}
              className="mb-1 flex items-center gap-1.5 text-xs font-medium text-slate-300"
            >
              <KeyRound size={13} aria-hidden="true" />
              API Bearer Token (<code>{SESSION_STORAGE_TOKEN_KEY}</code>)
            </label>
            <div className="relative">
              <input
                id={tokenInputId}
                type={showToken ? 'text' : 'password'}
                value={tokenInput}
                onChange={(e) => setTokenInput(e.target.value)}
                placeholder="Paste Bearer token (stored only in sessionStorage)"
                autoComplete="off"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 py-2 pl-3 pr-10 text-sm text-slate-100 placeholder:text-slate-500 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
              />
              <button
                type="button"
                onClick={() => setShowToken((prev) => !prev)}
                aria-label={showToken ? 'Hide Bearer token' : 'Show Bearer token'}
                className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-200 focus:outline-none focus:ring-2 focus:ring-indigo-500"
              >
                {showToken ? <EyeOff size={16} aria-hidden="true" /> : <Eye size={16} aria-hidden="true" />}
              </button>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="submit"
              className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white transition hover:bg-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-400"
            >
              Save Token
            </button>
            <button
              type="button"
              onClick={handleClearToken}
              className="rounded-lg border border-slate-700 bg-slate-800 px-4 py-2 text-sm font-medium text-slate-200 transition hover:bg-slate-700 focus:outline-none focus:ring-2 focus:ring-slate-500"
            >
              Clear
            </button>
          </div>
        </form>
        <p className="mt-2 text-xs text-slate-400">
          Status:{' '}
          {savedToken === '' ? (
            <span className="text-amber-300">No Bearer token saved</span>
          ) : (
            <span className="text-emerald-300">Bearer token active in sessionStorage</span>
          )}
        </p>
      </section>

      <div
        role="tablist"
        aria-label="Batch 14 features"
        className="flex flex-wrap gap-2 rounded-2xl border border-slate-800 bg-slate-900/60 p-2"
      >
        {FEATURES.map((feature, index) => {
          const isSelected = feature.code === activeCode;
          return (
            <button
              key={feature.code}
              ref={(el) => {
                tabRefs.current[feature.code] = el;
              }}
              id={`tab-${feature.code}`}
              type="button"
              role="tab"
              aria-selected={isSelected}
              aria-controls={`panel-${feature.code}`}
              tabIndex={isSelected ? 0 : -1}
              onClick={() => setActiveCode(feature.code)}
              onKeyDown={(e) => handleTabKeyDown(e, index)}
              className={`inline-flex items-center gap-2 rounded-xl px-3.5 py-2 text-sm font-medium transition focus:outline-none focus:ring-2 focus:ring-indigo-500 ${
                isSelected
                  ? 'bg-indigo-600 text-white shadow-sm'
                  : 'text-slate-300 hover:bg-slate-800 hover:text-white'
              }`}
            >
              {renderFeatureIcon(feature.code)}
              <span className="font-mono text-xs opacity-90">{feature.code}</span>
              <span className="hidden sm:inline">{feature.label}</span>
            </button>
          );
        })}
      </div>

      <section
        id={`panel-${activeFeature.code}`}
        role="tabpanel"
        aria-labelledby={`tab-${activeFeature.code}`}
        className="space-y-6"
      >
        <div className="flex flex-col gap-3 rounded-2xl border border-slate-800 bg-slate-900/70 p-5 sm:flex-row sm:items-start sm:justify-between">
          <div className="space-y-1">
            <h2 className="text-lg font-semibold text-white">
              {activeFeature.code} — {activeFeature.shortTitle}
            </h2>
            <p className="text-sm text-slate-400">{activeFeature.description}</p>
            <p className="font-mono text-xs text-slate-500">{activeFeature.endpoint}</p>
          </div>

          <div
            className={`inline-flex shrink-0 items-center gap-2 rounded-full border px-3 py-1.5 text-xs font-medium ${getHealthBadgeClass(activeHealth.status)}`}
            title={activeHealth.detail}
            aria-live="polite"
          >
            <Activity size={13} aria-hidden="true" />
            <span className="uppercase">{activeHealth.status}</span>
            <span className="hidden text-[11px] opacity-80 sm:inline">• {activeHealth.detail}</span>
          </div>
        </div>

        {error && (
          <div
            role="alert"
            className="flex items-start justify-between gap-3 rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200"
          >
            <div className="flex items-start gap-2.5">
              <AlertCircle size={18} className="mt-0.5 shrink-0 text-rose-300" aria-hidden="true" />
              <div>
                <p className="font-medium">
                  {error.isConflict ? 'Version conflict detected (HTTP 409)' : 'Request failed'}
                  {error.status !== null ? ` (${error.status})` : ''}
                </p>
                <p className="mt-0.5 text-rose-100/90">{error.detail}</p>
              </div>
            </div>
            <button
              type="button"
              onClick={() => setError(null)}
              aria-label="Dismiss error"
              className="rounded p-1 text-rose-300 hover:bg-rose-500/20 focus:outline-none focus:ring-2 focus:ring-rose-400"
            >
              <X size={16} aria-hidden="true" />
            </button>
          </div>
        )}

        {successMessage && (
          <div
            role="status"
            aria-live="polite"
            className="flex items-start justify-between gap-3 rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-4 text-sm text-emerald-200"
          >
            <div className="flex items-start gap-2.5">
              <CheckCircle2
                size={18}
                className="mt-0.5 shrink-0 text-emerald-300"
                aria-hidden="true"
              />
              <p>{successMessage}</p>
            </div>
            <button
              type="button"
              onClick={() => setSuccessMessage(null)}
              aria-label="Dismiss message"
              className="rounded p-1 text-emerald-300 hover:bg-emerald-500/20 focus:outline-none focus:ring-2 focus:ring-emerald-400"
            >
              <X size={16} aria-hidden="true" />
            </button>
          </div>
        )}

        <form
          onSubmit={handleSubmit}
          aria-labelledby={formHeadingId}
          className="space-y-5 rounded-2xl border border-slate-800 bg-slate-900/70 p-5"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 id={formHeadingId} className="text-base font-semibold text-white">
              {editingRecordId === null
                ? `Create ${activeFeature.code} Record`
                : `Edit Record (${editingRecordId}) • expected_version=${draft.expectedVersion}`}
            </h3>
            {editingRecordId !== null && (
              <button
                type="button"
                onClick={handleResetForm}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700 focus:outline-none focus:ring-2 focus:ring-slate-500"
              >
                <X size={13} aria-hidden="true" />
                Cancel Edit
              </button>
            )}
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
            <div className="sm:col-span-2">
              <label htmlFor="record-name" className="mb-1 block text-xs font-medium text-slate-300">
                Name *
              </label>
              <input
                id="record-name"
                type="text"
                required
                value={draft.name}
                onChange={(e) => setDraft((prev) => ({ ...prev, name: e.target.value }))}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
              />
            </div>
            <div>
              <label htmlFor="record-status" className="mb-1 block text-xs font-medium text-slate-300">
                Status
              </label>
              <select
                id="record-status"
                value={draft.status}
                onChange={(e) =>
                  setDraft((prev) => ({ ...prev, status: toRecordStatus(e.target.value) }))
                }
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
              >
                {STATUS_OPTIONS.map((status) => (
                  <option key={status} value={status}>
                    {status}
                  </option>
                ))}
              </select>
            </div>
            <div className="sm:col-span-3">
              <label
                htmlFor="record-description"
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                Description
              </label>
              <input
                id="record-description"
                type="text"
                value={draft.description}
                onChange={(e) => setDraft((prev) => ({ ...prev, description: e.target.value }))}
                placeholder="Optional operator notes..."
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
              />
            </div>
          </div>

          <div className="border-t border-slate-800 pt-4">
            <h4 className="mb-3 text-xs font-semibold uppercase tracking-wider text-slate-400">
              {activeFeature.code} Configuration Fields
            </h4>
            {renderFeatureSpecificFields()}
          </div>

          <div className="flex flex-wrap items-center gap-3 pt-1">
            <button
              type="submit"
              disabled={submitting}
              className="inline-flex items-center gap-2 rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white transition hover:bg-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-400 disabled:cursor-not-allowed disabled:opacity-60"
            >
              {submitting ? (
                <Loader2 size={15} className="animate-spin" aria-hidden="true" />
              ) : (
                <Plus size={15} aria-hidden="true" />
              )}
              {editingRecordId === null ? 'Create Record' : 'Save Changes'}
            </button>
            <button
              type="button"
              onClick={handleResetForm}
              className="rounded-lg border border-slate-700 bg-slate-800 px-4 py-2 text-sm font-medium text-slate-200 transition hover:bg-slate-700 focus:outline-none focus:ring-2 focus:ring-slate-500"
            >
              Reset
            </button>
          </div>
        </form>

        <div className="space-y-4 rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <h3 className="text-base font-semibold text-white">
              Records ({filteredRecords.length})
            </h3>
            <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
              <div className="relative">
                <Search
                  size={15}
                  aria-hidden="true"
                  className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-slate-400"
                />
                <label htmlFor={searchInputId} className="sr-only">
                  Search records
                </label>
                <input
                  id={searchInputId}
                  type="search"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Filter by name, ID, or config..."
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 py-1.5 pl-9 pr-3 text-sm text-slate-100 placeholder:text-slate-500 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30 sm:w-64"
                />
              </div>
              <label htmlFor={statusFilterId} className="sr-only">
                Filter by status
              </label>
              <select
                id={statusFilterId}
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-slate-100 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
              >
                <option value="all">All statuses</option>
                {STATUS_OPTIONS.map((status) => (
                  <option key={status} value={status}>
                    {status}
                  </option>
                ))}
              </select>
            </div>
          </div>

          {loading ? (
            <div className="flex items-center justify-center gap-2 py-12 text-sm text-slate-400">
              <Loader2 size={18} className="animate-spin" aria-hidden="true" />
              Loading {activeFeature.code} records...
            </div>
          ) : filteredRecords.length === 0 ? (
            <div className="rounded-xl border border-dashed border-slate-700 bg-slate-950/50 py-10 text-center text-sm text-slate-400">
              No records found for {activeFeature.code}.
            </div>
          ) : (
            <ul className="space-y-3">
              {filteredRecords.map((record) => {
                const isBusy = busyRecordId === record.id;
                const highlights = formatConfigHighlights(activeFeature.code, record.config);
                return (
                  <li
                    key={record.id}
                    className="rounded-xl border border-slate-800 bg-slate-950/70 p-4"
                  >
                    <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                      <div className="min-w-0 space-y-1.5">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-semibold text-white">{record.name}</span>
                          <span
                            className={`rounded-full border px-2 py-0.5 text-xs font-medium ${getStatusBadgeClass(record.status)}`}
                          >
                            {record.status}
                          </span>
                          <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[11px] text-slate-300">
                            v{record.version}
                          </span>
                          <span className="font-mono text-xs text-slate-500">{record.id}</span>
                        </div>
                        {record.description !== '' && (
                          <p className="text-sm text-slate-300">{record.description}</p>
                        )}
                        <div className="flex flex-wrap gap-2 pt-1">
                          {highlights.map((chip) => (
                            <span
                              key={chip}
                              className="rounded-md border border-slate-800 bg-slate-900 px-2 py-0.5 font-mono text-xs text-slate-300"
                            >
                              {chip}
                            </span>
                          ))}
                        </div>
                      </div>

                      <div className="flex shrink-0 flex-wrap items-center gap-2">
                        <label htmlFor={`status-${record.id}`} className="sr-only">
                          Update status for {record.name}
                        </label>
                        <select
                          id={`status-${record.id}`}
                          value={toRecordStatus(record.status)}
                          disabled={isBusy}
                          onChange={(e) =>
                            void handleQuickStatusUpdate(record, toRecordStatus(e.target.value))
                          }
                          className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-200 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30 disabled:opacity-50"
                        >
                          {STATUS_OPTIONS.map((status) => (
                            <option key={status} value={status}>
                              {status}
                            </option>
                          ))}
                        </select>
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => handleStartEdit(record)}
                          className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700 focus:outline-none focus:ring-2 focus:ring-indigo-500 disabled:opacity-50"
                        >
                          <Pencil size={13} aria-hidden="true" />
                          Edit
                        </button>
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => void handleDelete(record)}
                          className="inline-flex items-center gap-1 rounded-lg border border-rose-500/40 bg-rose-500/10 px-2.5 py-1.5 text-xs font-medium text-rose-200 hover:bg-rose-500/20 focus:outline-none focus:ring-2 focus:ring-rose-400 disabled:opacity-50"
                        >
                          {isBusy ? (
                            <Loader2 size={13} className="animate-spin" aria-hidden="true" />
                          ) : (
                            <Trash2 size={13} aria-hidden="true" />
                          )}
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
      </section>
    </main>
  );
}
