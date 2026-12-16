import { createContext, useContext, useEffect, useMemo, useReducer, useRef, type Dispatch, type ReactNode } from "react";
import {
  AGENT_MODELS,
  AGENT_PROMPTS,
  AGENT_TOKEN_SHARE,
  AUDIT_SEED,
  CASES,
  CHANNEL_LABEL,
  DATA_SOURCES,
  DETECTIONS,
  GUARDRAILS,
  HERO,
  KPIS,
  DAILY_HISTORY,
  DUTY_RANGE_META,
  DUTY_TODAY,
  MCP_SEED,
  mcpSeed,
  MODEL_CATALOG,
  QUOTA_DEFAULT,
  seedRuleHistory,
  USAGE_MCP,
  USAGE_RULE_BY_KIND,
  type DutyRange,
  PIPELINE,
  PUSH_SEED,
  TASK_TOKEN_SEED,
  tenantById,
} from "./data";
import { applyEvent, createInvestigation, nextStatusAfterPipeline, type InvestigationState } from "./engine";
import { hitPipeline } from "./runtime";
import {
  catalogMcp,
  isBuiltinMcp,
  isBuiltinSource,
  normalizeServers,
  SOURCE_ID_PATTERN,
} from "./catalog";
import { ingestBySource } from "./sourceCatalog";
import { loadBackendState, saveBackendState, type BackendStatus } from "./backendState";
import { RISK_LEVELS, type RiskDraft, type RuleRevision } from "./riskRuleMeta";
import type { AssetRun } from "./assetRisk";
import { SSH_BRUTE_RULE_ID, type SshReplayResult } from "./sshReplay";
import {
  buildDispositionReview,
  caseFromSshReplay,
  sshContainmentPlan,
  type ContainmentExecution,
  type SshBaseline,
} from "./controlPlane";
import type {
  AgentId,
  AgentModelBind,
  AgentPrompt,
  AlertMin,
  AuditEntry,
  CaseRecord,
  CaseDrill,
  CaseStatus,
  DayRollup,
  GateMode,
  GuideState,
  Guardrail,
  McpBind,
  McpServer,
  NotifyChannel,
  NotifyState,
  Page,
  PipelineEvent,
  PushItem,
  QuotaKind,
  QuotaLevel,
  SourceIngest,
  UsageQuota,
} from "./types";

export type ChatOpsState = {
  open: boolean;
  sent: boolean;
  reply: "yes" | "no" | null;
};

export type AppState = {
  page: Page;
  selectedId: string;
  /** Denoise event opened in 事件和调查. Kept off the seeded case catalog. */
  focusCase: CaseRecord | null;
  cases: CaseRecord[];
  caseFeedback: Record<string, { falsePositive: boolean; updatedAt: string }>;
  investigation: InvestigationState;
  chatops: ChatOpsState;
  audit: AuditEntry[];
  contained: string[];
  clock: string;
  models: AgentModelBind[];
  guardrails: Guardrail[];
  prompts: AgentPrompt[];
  taskTokens: Record<string, number>;
  /** Wall-clock seconds for investigations finished in this session; feeds the real median. */
  durations: number[];
  guide: GuideState;
  notify: NotifyState;
  caseDrill: CaseDrill | null;
  detectionOff: string[];
  quota: UsageQuota;
  mcp: Record<string, McpBind>;
  /** Saved rule intake, keyed by rule id. Only saved drafts land here. */
  riskDrafts: Record<string, RiskDraft>;
  /** Published Python per rule id, after any regeneration from the intake form. */
  ruleCode: Record<string, string>;
  /** Newest-first version log per rule id. */
  ruleHistory: Record<string, RuleRevision[]>;
  selectedRuleId: string;
  /** Saved ingest bindings per source id; falls back to the catalog when absent. */
  ingest: Record<string, SourceIngest>;
  /** Operator-added data sources, persisted with ingest/MCP binds. */
  extraSources: McpServer[];
  /** Operator-added control-plane MCP servers. */
  extraMcp: McpServer[];
  selectedAssetId: string;
  assetRun: AssetRun | null;
  /** Contain actions already executed for a case id. */
  containDone: Record<string, string[]>;
  controlRuns: Record<string, ContainmentExecution>;
  backend: BackendStatus;
};

type Action =
  | { type: "goto"; page: Page; caseId?: string }
  | { type: "toggle-case-false-positive"; caseId: string }
  | { type: "open-rule"; ruleId: string }
  | { type: "select"; caseId: string }
  | { type: "focus-noise-case"; case: CaseRecord }
  | { type: "open-disposition"; case: CaseRecord }
  | { type: "pipeline-start" }
  | { type: "pipeline-tick" }
  | { type: "pipeline-finish" }
  | { type: "chatops-send" }
  | { type: "chatops-reply"; reply: "yes" | "no" }
  | { type: "contain-progress"; execution: ContainmentExecution }
  | { type: "contain-complete"; execution: ContainmentExecution }
  | { type: "contain-cancel"; execution?: ContainmentExecution }
  | { type: "disposition-withdraw" }
  | { type: "disposition-restore" }
  | { type: "disposition-ack"; ack: "ok" | "hurt" }
  | { type: "tick-clock"; clock: string }
  | { type: "bind-model"; agentId: AgentId; modelId: string }
  | { type: "set-model-param"; agentId: AgentId; temperature?: number; maxTokens?: number }
  | { type: "set-guardrail"; id: string; mode: GateMode }
  | { type: "set-prompt"; agentId: AgentId; body: string }
  | { type: "guide-data" }
  | { type: "guide-models" }
  | { type: "guide-skip" }
  | { type: "guide-toggle" }
  | { type: "guide-close" }
  | { type: "drill-cases"; drill: CaseDrill }
  | { type: "drill-clear" }
  | { type: "set-detection"; id: string; enabled: boolean }
  | { type: "set-detections"; ids: string[]; enabled: boolean }
  | { type: "set-quota"; patch: Partial<UsageQuota> }
  | { type: "quota-sync" }
  | { type: "set-mcp"; id: string; patch: Partial<McpBind> }
  | { type: "notify-toggle"; channel: NotifyChannel }
  | { type: "notify-min"; min: AlertMin }
  | { type: "notify-ticket"; field: "ticketAuto" | "ticketOnContain" }
  | { type: "notify-project"; project: string }
  | { type: "notify-test"; kind: "alert" | "ticket" }
  | { type: "save-risk-draft"; id: string; draft: RiskDraft; code?: string }
  | { type: "record-rule-replay"; result: SshReplayResult; baseline?: SshBaseline }
  | { type: "save-ingest"; id: string; name: string; bind: SourceIngest }
  | { type: "add-source"; server: McpServer; bind: SourceIngest }
  | { type: "remove-source"; id: string }
  | { type: "add-mcp"; server: McpServer; bind: McpBind }
  | { type: "remove-mcp"; id: string }
  | { type: "select-asset"; assetId: string }
  | { type: "run-asset-analysis"; run: AssetRun }
  | { type: "asset-hemostasis"; execution: ContainmentExecution }
  | { type: "backend-hydrate"; patch: Partial<AppState> | null }
  | { type: "backend-status"; status: BackendStatus };

const GUIDE_KEY = "omnibrain.guide";
const RULE_KEY = "omnibrain.rules";
const INGEST_KEY = "omnibrain.ingest";
const NOTIFY_KEY = "omnibrain.notify";
const DET_KEY = "omnibrain.detections";
const QUOTA_KEY = "omnibrain.quota";
const MCP_KEY = "omnibrain.mcp";
const CATALOG_KEY = "omnibrain.catalog";

const RISK_LEVEL_LAB = Object.fromEntries(RISK_LEVELS.map((lv) => [lv.id, lv.label]));

export const SEV_RANK: Record<CaseRecord["severity"], number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
};

function loadGuide(): GuideState {
  const fallback: GuideState = { dataOk: false, modelOk: false, skipped: false, open: true };
  try {
    const raw = localStorage.getItem(GUIDE_KEY);
    const loaded = raw ? { ...fallback, ...JSON.parse(raw) } : fallback;
    const done = loaded.skipped || (loaded.dataOk && loaded.modelOk);
    return { ...loaded, open: done ? false : typeof loaded.open === "boolean" ? loaded.open : true };
  } catch {
    return fallback;
  }
}

type RuleStore = {
  drafts: Record<string, RiskDraft>;
  code: Record<string, string>;
  history: Record<string, RuleRevision[]>;
};

const HISTORY_CAP = 12;

function remapSourceId(id: string) {
  return id === "huying-zt" ? "zt-access" : id;
}

function bumpVer(ver: string) {
  const m = /^v?(\d+)\.(\d+)\.(\d+)$/.exec(ver.trim());
  if (!m) return "v0.1.0";
  return `v${m[1]}.${m[2]}.${Number(m[3]) + 1}`;
}

function loadRules(): RuleStore {
  const seed = seedRuleHistory();
  const empty: RuleStore = { drafts: {}, code: {}, history: seed };
  try {
    const raw = localStorage.getItem(RULE_KEY);
    if (!raw) return empty;
    const parsed = JSON.parse(raw) as Partial<RuleStore>;
    const drafts = Object.fromEntries(
      Object.entries(parsed.drafts ?? {}).map(([id, draft]) => [
        id,
        {
          ...draft,
          sourceIds: (draft.sourceIds ?? []).map(remapSourceId),
        },
      ]),
    );
    return {
      drafts,
      code: parsed.code ?? {},
      history: { ...seed, ...(parsed.history ?? {}) },
    };
  } catch {
    return empty;
  }
}

function loadIngest(): Record<string, SourceIngest> {
  try {
    const raw = localStorage.getItem(INGEST_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw) as Record<string, SourceIngest>;
    if (parsed["huying-zt"] && !parsed["zt-access"]) {
      parsed["zt-access"] = parsed["huying-zt"];
      delete parsed["huying-zt"];
    }
    return parsed;
  } catch {
    return {};
  }
}

function loadDetectionOff(): string[] {
  try {
    const raw = localStorage.getItem(DET_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as unknown;
    return Array.isArray(parsed) ? parsed.filter((id): id is string => typeof id === "string") : [];
  } catch {
    return [];
  }
}

function loadQuota(): UsageQuota {
  try {
    const raw = localStorage.getItem(QUOTA_KEY);
    if (!raw) return { ...QUOTA_DEFAULT, fired: {} };
    const parsed = JSON.parse(raw) as Partial<UsageQuota>;
    return {
      ...QUOTA_DEFAULT,
      ...parsed,
      fired: parsed.fired ?? {},
    };
  } catch {
    return { ...QUOTA_DEFAULT, fired: {} };
  }
}

function loadMcp(): Record<string, McpBind> {
  const seed: Record<string, McpBind> = {};
  for (const [id, bind] of Object.entries(MCP_SEED)) seed[id] = { ...bind, tools: [...bind.tools], forbid: [...bind.forbid], agents: [...bind.agents] };
  try {
    const raw = localStorage.getItem(MCP_KEY);
    if (!raw) return seed;
    const parsed = JSON.parse(raw) as Record<string, Partial<McpBind>>;
    for (const [id, patch] of Object.entries(parsed)) {
      if (!patch) continue;
      const base = seed[id];
      seed[id] = {
        ...(base ?? {
          id,
          enabled: true,
          endpoint: `https://mcp-gw.internal/v1/${id}`,
          transport: "SSE" as const,
          auth: "MCP token",
          credentialRef: `vault://soc/mcp/${id}/token`,
          timeoutMs: 8000,
          qps: 10,
          tools: ["mcp.search", "mcp.schema", "mcp.count"],
          forbid: ["_raw"],
          agents: [],
        }),
        ...patch,
        id,
        tools: patch.tools ?? base?.tools ?? ["mcp.search", "mcp.schema", "mcp.count"],
        forbid: patch.forbid ?? base?.forbid ?? ["_raw"],
        agents: patch.agents ?? base?.agents ?? [],
      };
    }
    return seed;
  } catch {
    return seed;
  }
}

function loadCatalogExtras() {
  try {
    const raw = localStorage.getItem(CATALOG_KEY);
    if (!raw) return { extraSources: [] as McpServer[], extraMcp: [] as McpServer[] };
    const parsed = JSON.parse(raw) as { extraSources?: unknown; extraMcp?: unknown };
    return {
      extraSources: normalizeServers(parsed.extraSources, "source"),
      extraMcp: normalizeServers(parsed.extraMcp, "control"),
    };
  } catch {
    return { extraSources: [] as McpServer[], extraMcp: [] as McpServer[] };
  }
}

function mergeServers(base: McpServer[], incoming: unknown, kind?: McpServer["kind"]) {
  const extra = normalizeServers(incoming, kind);
  if (extra.length === 0) return base;
  const map = new Map(base.map((server) => [server.id, server]));
  for (const server of extra) map.set(server.id, server);
  return [...map.values()];
}

function bindIngest(id: string, saved?: SourceIngest): SourceIngest {
  const fallback = ingestBySource(id);
  return saved
    ? {
        ...fallback,
        ...saved,
        authConfig: { ...fallback.authConfig, ...saved.authConfig },
        connection: saved.connection ?? fallback.connection,
      }
    : fallback;
}

function loadNotify(): NotifyState {
  const fallback: NotifyState = {
    alert: { dingtalk: true, email: true, sms: false, webhook: false },
    alertMin: "high",
    ticketAuto: true,
    ticketOnContain: true,
    ticketProject: "HDG",
    log: [...PUSH_SEED],
  };
  try {
    const raw = localStorage.getItem(NOTIFY_KEY);
    if (!raw) return fallback;
    const parsed = JSON.parse(raw) as Partial<NotifyState>;
    return {
      ...fallback,
      ...parsed,
      alert: { ...fallback.alert, ...parsed.alert },
      log: parsed.log ?? fallback.log,
    };
  } catch {
    return fallback;
  }
}

function alertChannelName(n: NotifyState) {
  const id = (["dingtalk", "email", "sms", "webhook"] as NotifyChannel[]).find((c) => n.alert[c]);
  return id ? CHANNEL_LABEL[id] : CHANNEL_LABEL.dingtalk;
}

function ticketNo(id: string, project: string) {
  const n = Number(id.replace(/\D/g, "").slice(-4) || "8821");
  return `${project}-${8800 + (n % 200)}`;
}

function sevWord(sev: CaseRecord["severity"]) {
  return sev === "critical" ? "严重" : sev === "high" ? "高危" : sev === "medium" ? "中" : "低";
}

function maybeAlert(state: AppState, rec: CaseRecord): PushItem | null {
  if (!Object.values(state.notify.alert).some(Boolean)) return null;
  if (SEV_RANK[rec.severity] > SEV_RANK[state.notify.alertMin]) return null;
  return {
    ts: state.clock,
    kind: "alert",
    channel: alertChannelName(state.notify),
    title: `${sevWord(rec.severity)} · ${rec.id} ${rec.title}`,
    ok: true,
    mode: "reserved",
  };
}

function maybeTicket(state: AppState, rec: CaseRecord, reason: string): PushItem | null {
  return {
    ts: state.clock,
    kind: "ticket",
    channel: `Jira ${ticketNo(rec.id, state.notify.ticketProject)}`,
    title: `${ticketNo(rec.id, state.notify.ticketProject)} ${reason}`,
    ok: true,
    mode: "reserved",
  };
}

const nowClock = () =>
  new Date().toLocaleTimeString("zh-CN", { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" });

const bootGuide = loadGuide();
const bootRules = loadRules();
const savedIngest = loadIngest();
const bootCatalog = loadCatalogExtras();
const bootIngest = Object.fromEntries(
  [...DATA_SOURCES, ...bootCatalog.extraSources].map((source) => [source.id, bindIngest(source.id, savedIngest[source.id])]),
);
const bootMcp = (() => {
  const mcp = loadMcp();
  for (const server of [...bootCatalog.extraSources, ...bootCatalog.extraMcp]) {
    if (!mcp[server.id]) mcp[server.id] = mcpSeed(server);
  }
  return mcp;
})();
const bootSshRevision = (bootRules.history[SSH_BRUTE_RULE_ID] ?? []).find(
  (revision) => revision.replay && revision.baseline,
);
const bootSshCase =
  bootSshRevision?.replay && bootSshRevision.baseline
    ? caseFromSshReplay(
        bootSshRevision.replay,
        bootSshRevision.baseline,
        sshContainmentPlan(bootSshRevision.replay, bootSshRevision.baseline),
      )
    : null;

const initial: AppState = {
  page: "command",
  selectedId: HERO,
  focusCase: null,
  cases: bootSshCase ? [bootSshCase, ...CASES.map((c) => ({ ...c }))] : CASES.map((c) => ({ ...c })),
  caseFeedback: {},
  investigation: createInvestigation(HERO),
  chatops: { open: false, sent: false, reply: null },
  audit: [...AUDIT_SEED],
  contained: [],
  clock: nowClock(),
  models: AGENT_MODELS.map((m) => ({ ...m })),
  guardrails: GUARDRAILS.map((g) => ({ ...g })),
  prompts: AGENT_PROMPTS.map((p) => ({ ...p })),
  taskTokens: { ...TASK_TOKEN_SEED },
  durations: [],
  guide: bootGuide,
  notify: loadNotify(),
  caseDrill: null,
  detectionOff: loadDetectionOff(),
  quota: loadQuota(),
  mcp: bootMcp,
  riskDrafts: bootRules.drafts,
  ruleCode: bootRules.code,
  ruleHistory: bootRules.history,
  selectedRuleId: DETECTIONS[0].id,
  ingest: bootIngest,
  extraSources: bootCatalog.extraSources,
  extraMcp: bootCatalog.extraMcp,
  selectedAssetId: "h-10-0-6-201",
  assetRun: null,
  containDone: {},
  controlRuns: {},
  backend: { state: "loading", message: "正在连接 PostgreSQL 后端" },
};

function patchCase(cases: CaseRecord[], id: string, patch: Partial<CaseRecord>) {
  return cases.map((c) => (c.id === id ? { ...c, ...patch } : c));
}

function recordById(state: AppState, id: string) {
  if (state.focusCase?.id === id) return state.focusCase;
  return state.cases.find((c) => c.id === id);
}

function withRecordPatch(state: AppState, id: string, patch: Partial<CaseRecord>) {
  if (state.focusCase?.id === id) {
    return { cases: state.cases, focusCase: { ...state.focusCase, ...patch } };
  }
  return { cases: patchCase(state.cases, id, patch), focusCase: state.focusCase };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function mergeRecords<T>(base: Record<string, T>, incoming: unknown): Record<string, T> {
  if (!isRecord(incoming) || Object.keys(incoming).length === 0) return base;
  return { ...base, ...(incoming as Record<string, T>) };
}

function normalizeCase(raw: unknown, fallback?: CaseRecord): CaseRecord | null {
  if (!isRecord(raw) || typeof raw.id !== "string" || !raw.id) return fallback ?? null;
  const severity =
    raw.severity === "critical" || raw.severity === "high" || raw.severity === "medium" || raw.severity === "low"
      ? raw.severity
      : (fallback?.severity ?? "medium");
  const status = (
    ["queued", "investigating", "awaiting_chatops", "awaiting_containment", "contained", "closed_authorized", "auto_closed"] as const
  ).includes(raw.status as CaseRecord["status"])
    ? (raw.status as CaseRecord["status"])
    : (fallback?.status ?? "queued");
  return {
    id: raw.id,
    title: String(raw.title ?? fallback?.title ?? raw.id)
      .replace(/^SSH 账号喷洒暴力破解$/, "远程登录暴力破解")
      .replace(/^SSH 暴力破解$/, "远程登录暴力破解"),
    why: String(raw.why ?? fallback?.why ?? ""),
    family: String(raw.family ?? fallback?.family ?? "未分类"),
    severity,
    status,
    nextStatus: (raw.nextStatus as CaseRecord["nextStatus"]) ?? fallback?.nextStatus ?? "investigating",
    tenantFrom: String(raw.tenantFrom ?? fallback?.tenantFrom ?? "hq"),
    tenantTo: String(raw.tenantTo ?? fallback?.tenantTo ?? "hq"),
    actor: String(raw.actor ?? fallback?.actor ?? ""),
    asset: String(raw.asset ?? fallback?.asset ?? ""),
    receivedAt: String(raw.receivedAt ?? fallback?.receivedAt ?? ""),
    waitMin: Number.isFinite(Number(raw.waitMin)) ? Number(raw.waitMin) : (fallback?.waitMin ?? 0),
    alertCount: Number.isFinite(Number(raw.alertCount)) ? Number(raw.alertCount) : (fallback?.alertCount ?? 1),
    confidence: Number.isFinite(Number(raw.confidence)) ? Number(raw.confidence) : (fallback?.confidence ?? 0),
    mitre: Array.isArray(raw.mitre) ? (raw.mitre as CaseRecord["mitre"]) : (fallback?.mitre ?? []),
    mitreAfter: Array.isArray(raw.mitreAfter) ? (raw.mitreAfter as CaseRecord["mitreAfter"]) : fallback?.mitreAfter,
    ocsf: String(raw.ocsf ?? fallback?.ocsf ?? ""),
    ocsfAfter: typeof raw.ocsfAfter === "string" ? raw.ocsfAfter : fallback?.ocsfAfter,
    wait: String(raw.wait ?? fallback?.wait ?? ""),
    ruleId: typeof raw.ruleId === "string" ? raw.ruleId : fallback?.ruleId,
    snippet: typeof raw.snippet === "string" ? raw.snippet : fallback?.snippet,
    sourceId: typeof raw.sourceId === "string" ? raw.sourceId : fallback?.sourceId,
    sourceQuery: typeof raw.sourceQuery === "string" ? raw.sourceQuery : fallback?.sourceQuery,
    queryLang: (raw.queryLang as CaseRecord["queryLang"]) ?? fallback?.queryLang,
    containItems: Array.isArray(raw.containItems) ? raw.containItems.map(String) : fallback?.containItems,
    controlPlan: Array.isArray(raw.controlPlan) ? (raw.controlPlan as CaseRecord["controlPlan"]) : fallback?.controlPlan,
    sshBaseline: isRecord(raw.sshBaseline) ? (raw.sshBaseline as CaseRecord["sshBaseline"]) : fallback?.sshBaseline,
  };
}

function mergeCases(seed: CaseRecord[], incoming: unknown): CaseRecord[] {
  const byId = new Map(seed.map((row) => [row.id, row]));
  if (Array.isArray(incoming)) {
    for (const row of incoming) {
      const id = isRecord(row) && typeof row.id === "string" ? row.id : "";
      if (!id) continue;
      const next = normalizeCase(row, byId.get(id));
      if (next) byId.set(id, next);
    }
  }
  return [...byId.values()];
}

function resolveEvent(ev: PipelineEvent, guardrails: Guardrail[]): PipelineEvent {
  if (ev.kind !== "tool" || !ev.tool) return ev;
  const g = guardrails.find((x) => x.tool === ev.tool);
  if (!g) return ev;
  const next = { ...ev, risk: g.risk };
  if (g.mode === "deny") {
    next.gated = true;
    next.text = `${ev.tool} · 安全控制拒绝，未执行`;
  } else if (g.mode === "approve") {
    next.gated = true;
    if (g.risk === "high") {
      next.text = ev.text ?? `${ev.tool} · 安全控制拦截，未执行`;
    }
  } else {
    next.gated = false;
    if (g.risk === "high") next.text = `${ev.tool} · 已按当前策略自动放行`;
  }
  return next;
}

function auditLine(
  state: AppState,
  actor: string,
  action: string,
  detail: string,
  tokens = 0,
): AuditEntry {
  return {
    ts: state.clock,
    actor,
    action,
    tenant: tenantOf(state),
    tokens,
    detail,
  };
}

function reducer(state: AppState, action: Action): AppState {
  switch (action.type) {
    case "backend-hydrate": {
      const patch = action.patch;
      if (!patch) {
        return { ...state, backend: { state: "connected", message: "数据库为空，正在初始化" } };
      }
      const cases = mergeCases(state.cases, patch.cases);
      // Denoise focus cases live in focusCase, not the seeded catalog. Do not
      // clobber an INT-* / focus selection back onto cases[0] during hydrate.
      const focusId = state.focusCase?.id;
      const keepFocusSelection =
        Boolean(state.selectedId) &&
        (state.selectedId === focusId ||
          state.selectedId.startsWith("INT-") ||
          state.selectedId.startsWith("HIT-"));
      const selectedId = keepFocusSelection
        ? state.selectedId
        : cases.some((rec) => rec.id === state.selectedId)
          ? state.selectedId
          : (cases[0]?.id ?? state.selectedId);
      const extraSources = mergeServers(state.extraSources, patch.extraSources, "source");
      const extraMcp = mergeServers(state.extraMcp, patch.extraMcp, "control");
      const ingest = { ...mergeRecords(state.ingest, patch.ingest) };
      const mcp = { ...mergeRecords(state.mcp, patch.mcp) };
      for (const server of DATA_SOURCES) {
        if (!ingest[server.id]) ingest[server.id] = ingestBySource(server.id);
        if (!mcp[server.id]) mcp[server.id] = mcpSeed(server);
      }
      for (const server of extraSources) {
        if (!ingest[server.id]) ingest[server.id] = ingestBySource(server.id);
        if (!mcp[server.id]) mcp[server.id] = mcpSeed(server);
      }
      for (const server of extraMcp) {
        if (!mcp[server.id]) mcp[server.id] = mcpSeed(server);
      }
      return {
        ...state,
        cases,
        caseFeedback: mergeRecords(state.caseFeedback, patch.caseFeedback),
        audit: Array.isArray(patch.audit) && patch.audit.length > 0 ? patch.audit : state.audit,
        ruleHistory: mergeRecords(state.ruleHistory, patch.ruleHistory),
        riskDrafts: mergeRecords(state.riskDrafts, patch.riskDrafts),
        ruleCode: mergeRecords(state.ruleCode, patch.ruleCode),
        ingest,
        mcp,
        extraSources,
        extraMcp,
        controlRuns: mergeRecords(state.controlRuns, patch.controlRuns),
        models: Array.isArray(patch.models) && patch.models.length > 0 ? patch.models : state.models,
        guardrails: Array.isArray(patch.guardrails) && patch.guardrails.length > 0 ? patch.guardrails : state.guardrails,
        prompts: Array.isArray(patch.prompts) && patch.prompts.length > 0 ? patch.prompts : state.prompts,
        taskTokens: mergeRecords(state.taskTokens, patch.taskTokens),
        durations: Array.isArray(patch.durations) ? patch.durations : state.durations,
        guide: patch.guide ?? state.guide,
        notify: patch.notify ?? state.notify,
        contained: Array.isArray(patch.contained) ? patch.contained : state.contained,
        detectionOff: Array.isArray(patch.detectionOff) ? patch.detectionOff : state.detectionOff,
        quota: patch.quota ?? state.quota,
        selectedAssetId: patch.selectedAssetId ?? state.selectedAssetId,
        containDone: mergeRecords(state.containDone, patch.containDone),
        selectedId,
        investigation:
          selectedId === state.investigation.caseId ? state.investigation : createInvestigation(selectedId),
        backend: { state: "connected", message: "已从 PostgreSQL 恢复平台状态" },
      };
    }
    case "backend-status":
      return { ...state, backend: action.status };
    case "toggle-case-false-positive": {
      const current = state.caseFeedback[action.caseId] ?? { falsePositive: false, updatedAt: "" };
      const next = { falsePositive: !current.falsePositive, updatedAt: new Date().toISOString() };
      return {
        ...state,
        caseFeedback: { ...state.caseFeedback, [action.caseId]: next },
        audit: [auditLine(state, "Analyst", "case.false_positive", `${action.caseId} · ${next.falsePositive ? "标记" : "取消"}误报`), ...state.audit],
      };
    }
    case "open-rule":
      return DETECTIONS.some((rule) => rule.id === action.ruleId)
        ? { ...state, page: "dac", selectedRuleId: action.ruleId }
        : state;
    case "goto":
      return {
        ...state,
        page: action.page,
        selectedId: action.caseId ?? state.selectedId,
        caseDrill: action.page === "command" ? null : state.caseDrill,
        investigation:
          action.caseId && action.caseId !== state.investigation.caseId
            ? createInvestigation(action.caseId)
            : state.investigation,
        chatops:
          action.caseId && action.caseId !== state.selectedId
            ? { open: false, sent: false, reply: null }
            : state.chatops,
      };
    case "drill-cases":
      return { ...state, page: "cases", caseDrill: action.drill };
    case "drill-clear":
      return { ...state, caseDrill: null };
    case "focus-noise-case":
      if (state.focusCase?.id === action.case.id && state.selectedId === action.case.id) return state;
      return {
        ...state,
        focusCase: action.case,
        selectedId: action.case.id,
        page: state.page === "investigation" ? "cases" : state.page,
        investigation: createInvestigation(action.case.id),
        chatops: { open: false, sent: false, reply: null },
      };
    case "open-disposition": {
      const existing = state.focusCase?.id === action.case.id ? state.focusCase : action.case;
      const same = state.selectedId === existing.id && state.investigation.caseId === existing.id;
      return {
        ...state,
        focusCase: existing,
        selectedId: existing.id,
        page: "cases",
        caseDrill: null,
        investigation: same ? state.investigation : createInvestigation(existing.id),
        chatops: same ? state.chatops : { open: false, sent: false, reply: null },
      };
    }
    case "select":
      return {
        ...state,
        selectedId: action.caseId,
        page: "cases",
        investigation:
          action.caseId === state.investigation.caseId
            ? state.investigation
            : createInvestigation(action.caseId),
        chatops:
          action.caseId === state.selectedId ? state.chatops : { open: false, sent: false, reply: null },
      };
    case "pipeline-start": {
      if (state.investigation.running) return state;
      const rec = recordById(state, state.selectedId);
      if (!rec) return state;
      const snap = quotaSnapshot(state, "day");
      // Only day budget hard-stop blocks new investigations (warn / other-task burn do not).
      if (snap.blocked) {
        return {
          ...state,
          audit: [
            auditLine(state, "Orchestrator", "quota.block", `日配额已满，未启动调查 ${state.selectedId}`),
            ...state.audit,
          ],
        };
      }
      const restart =
        state.investigation.finished || state.investigation.startedAt != null || rec.status !== "queued";
      return {
        ...state,
        investigation: { ...createInvestigation(state.selectedId), running: true, startedAt: Date.now() },
        chatops: { open: false, sent: false, reply: null },
        ...withRecordPatch(state, state.selectedId, {
          status: "investigating",
          wait: restart ? "重新调查中" : rec.wait,
        }),
        audit: [
          auditLine(
            state,
            "Orchestrator",
            restart ? "investigate.restart" : "investigate.start",
            restart ? `重新调查 ${state.selectedId}` : `启动 6 Agent 调查 ${state.selectedId}`,
          ),
          ...state.audit,
        ],
      };
    }
    case "pipeline-tick": {
      const rec = recordById(state, state.selectedId);
      const seq = PIPELINE[state.selectedId] ?? (rec?.ruleId ? hitPipeline(rec, state.ingest) : []);
      if (!state.investigation.running) return state;
      if (state.investigation.cursor >= seq.length) return state;
      const ev = resolveEvent(seq[state.investigation.cursor], state.guardrails);
      const next = applyEvent(state.investigation, ev);
      next.cursor = state.investigation.cursor + 1;
      next.running = true;
      return { ...state, investigation: next };
    }
    case "pipeline-finish": {
      if (state.investigation.finished) return state;
      const rec = recordById(state, state.selectedId);
      if (!rec) return state;
      const keepContained =
        Boolean(state.containDone[rec.id]?.length) || state.contained.includes(rec.id);
      const status = keepContained ? "contained" : nextStatusAfterPipeline(rec);
      const inv = { ...state.investigation, running: false, finished: true };
      const extra: PushItem[] = [];
      const alert = maybeAlert(state, rec);
      if (alert) extra.push(alert);
      if (state.notify.ticketAuto) {
        const ticket = maybeTicket(state, rec, rec.title);
        if (ticket) extra.push(ticket);
      }
      const elapsed = inv.startedAt ? Math.max(1, Math.round((Date.now() - inv.startedAt) / 1000)) : null;
      return {
        ...state,
        investigation: inv,
        taskTokens: {
          ...state.taskTokens,
          [rec.id]: (state.taskTokens[rec.id] ?? 0) + inv.tokens,
        },
        durations: elapsed ? [...state.durations, elapsed] : state.durations,
        ...withRecordPatch(state, rec.id, {
          status,
          confidence: inv.confidence,
          mitre: rec.mitreAfter ?? rec.mitre,
          ocsf: rec.ocsfAfter ?? rec.ocsf,
          // The clock restarts: the case now waits on a human, not on the pipeline.
          waitMin: 0,
          wait: keepContained
            ? "遏制仍有效 · 调查已重跑"
            : status === "awaiting_chatops"
              ? "待 ChatOps 确认"
              : status === "awaiting_containment"
                ? "待批准遏制"
                : status === "auto_closed"
                  ? "自动关闭"
                  : rec.wait,
        }),
        chatops: keepContained
          ? { ...state.chatops, open: false }
          : { ...state.chatops, open: status === "awaiting_chatops" },
        notify: extra.length ? { ...state.notify, log: [...extra, ...state.notify.log] } : state.notify,
        audit: [
          auditLine(
            state,
            "Agent F",
            "investigate.done",
            `裁决 ${inv.verdict} · 置信 ${inv.confidence.toFixed(2)} · 任务 ${rec.id}`,
            inv.tokens,
          ),
          ...state.audit,
        ],
      };
    }
    case "chatops-send": {
      const rec = recordById(state, state.selectedId);
      const ping: PushItem | null = rec
        ? {
            ts: state.clock,
            kind: "alert",
            channel: CHANNEL_LABEL.dingtalk,
            title: `ChatOps · ${rec.id} 待负责人确认`,
            ok: true,
            mode: "reserved",
          }
        : null;
      return {
        ...state,
        chatops: { ...state.chatops, sent: true, open: true },
        notify: ping ? { ...state.notify, log: [ping, ...state.notify.log] } : state.notify,
        audit: [
          auditLine(state, "Agent F", "chatops.reserve", "ChatOps 消息进入待发送队列；未连接真实钉钉 MCP", 180),
          ...state.audit,
        ],
      };
    }
    case "chatops-reply": {
      const authorized = action.reply === "yes";
      const rec = recordById(state, state.selectedId);
      const extra: PushItem[] = [];
      if (!authorized && rec && state.notify.ticketOnContain) {
        const ticket = maybeTicket(state, rec, "否认本人 · 待批准遏制");
        if (ticket) extra.push(ticket);
      }
      return {
        ...state,
        chatops: { ...state.chatops, reply: action.reply },
        ...withRecordPatch(state, state.selectedId, {
          status: authorized ? "closed_authorized" : "awaiting_containment",
          wait: authorized ? "本人确认 · 已关闭" : "否认本人 · 待批准遏制",
        }),
        notify: extra.length ? { ...state.notify, log: [...extra, ...state.notify.log] } : state.notify,
        audit: [
          auditLine(
            state,
            "周晏 / 星河",
            "chatops.reply",
            authorized ? "确认是授权调阅" : "否认本人操作，疑似凭证被盗",
          ),
          ...state.audit,
        ],
      };
    }
    case "select-asset":
      return { ...state, selectedAssetId: action.assetId, page: "asset-risk" };
    case "run-asset-analysis":
      return {
        ...state,
        assetRun: action.run,
        selectedAssetId: action.run.assetId,
        audit: [
          auditLine(
            state,
            "Analyst",
            "asset.analyze",
            `${action.run.assetId} · 业务分 ${action.run.score} · 路径 ${action.run.path.edges.length} 步`,
          ),
          ...state.audit,
        ],
      };
    case "asset-hemostasis": {
      const execution = action.execution;
      const run = state.assetRun;
      if (!run || execution.caseId !== `ASSET-${run.assetId}`) return state;
      return {
        ...state,
        assetRun: { ...run, hemostasisRun: execution },
        controlRuns: { ...state.controlRuns, [execution.caseId]: execution },
        audit: [
          auditLine(
            state,
            execution.approvedBy,
            execution.ok ? "asset.hemostasis" : "asset.hemostasis.fail",
            `${run.assetId} · ${execution.results.length} 步 · ${execution.ok ? "已执行" : "未全部落地"}`,
          ),
          ...execution.results.map((result) =>
            auditLine(
              state,
              "MCP Gateway",
              result.status === "applied" ? "asset.hemostasis.exec" : "asset.hemostasis.fail",
              `${run.assetId} · ${result.tool} · ${result.message}`,
            ),
          ),
          ...state.audit,
        ],
      };
    }
    case "contain-progress": {
      const execution = action.execution;
      if (!recordById(state, execution.caseId)) return state;
      return { ...state, controlRuns: { ...state.controlRuns, [execution.caseId]: { ...execution, pending: true } } };
    }
    case "disposition-withdraw": {
      const rec = recordById(state, state.selectedId);
      if (!rec || rec.status === "contained" || rec.status === "closed_authorized") return state;
      const now = new Date().toISOString();
      const execution: ContainmentExecution = {
        caseId: rec.id,
        approvedBy: "Analyst",
        startedAt: now,
        finishedAt: now,
        ok: true,
        kind: "withdraw",
        results: [],
      };
      execution.review = buildDispositionReview(rec, execution);
      return {
        ...state,
        controlRuns: { ...state.controlRuns, [rec.id]: execution },
        ...withRecordPatch(state, rec.id, { wait: "已撤回，未调用 MCP" }),
        audit: [auditLine(state, "Analyst", "contain.withdraw", `撤回 ${rec.id} 待批准遏制`), ...state.audit],
      };
    }
    case "disposition-restore": {
      const rec = recordById(state, state.selectedId);
      const run = rec ? state.controlRuns[rec.id] : undefined;
      if (!rec || run?.kind !== "withdraw") return state;
      const controlRuns = { ...state.controlRuns };
      delete controlRuns[rec.id];
      return {
        ...state,
        controlRuns,
        ...withRecordPatch(state, rec.id, { wait: rec.wait === "已撤回，未调用 MCP" ? "待处置" : rec.wait }),
      };
    }
    case "disposition-ack": {
      const rec = recordById(state, state.selectedId);
      const run = rec ? state.controlRuns[rec.id] : undefined;
      if (!rec || !run || run.kind === "withdraw") return state;
      const review = buildDispositionReview(rec, run, action.ack);
      return {
        ...state,
        controlRuns: { ...state.controlRuns, [rec.id]: { ...run, review } },
        audit: [
          auditLine(state, "Analyst", "contain.verify", `${rec.id} · 业务${action.ack === "ok" ? "正常" : "受影响"}`),
          ...state.audit,
        ],
      };
    }
    case "contain-complete": {
      const execution = action.execution;
      const rec = recordById(state, execution.caseId);
      const executable = rec && ["queued", "investigating", "awaiting_chatops", "awaiting_containment"].includes(rec.status);
      if (!rec || !executable) return state;
      execution.review = buildDispositionReview(rec, execution, execution.review?.businessAck);
      execution.pending = false;
      const successful = execution.results
        .filter((result) => result.status === "applied")
        .map((result) => rec.controlPlan?.find((call) => call.tool === result.tool)?.label ?? result.tool);
      const extra: PushItem[] = [];
      if (state.notify.ticketOnContain && execution.ok) {
        const ticket = maybeTicket(state, rec, `遏制已批准 · ${successful[0] ?? "控制面动作"}`);
        if (ticket) extra.push(ticket);
      }
      const audits = [
        auditLine(state, execution.approvedBy, "contain.approve", `批准遏制 ${rec.id} · MCP 动作 ${execution.results.length}`),
        ...execution.results.map((result) =>
          auditLine(
            state,
            "MCP Gateway",
            result.status === "applied" ? "contain.exec" : "contain.fail",
            `${rec.id} · ${result.tool} · ${result.actionId} · ${result.message}`,
          ),
        ),
      ];
      return {
        ...state,
        contained: execution.ok ? [rec.id, ...state.contained.filter((id) => id !== rec.id)] : state.contained,
        containDone: execution.ok ? { ...state.containDone, [rec.id]: successful } : state.containDone,
        controlRuns: { ...state.controlRuns, [rec.id]: execution },
        ...withRecordPatch(state, rec.id, {
          status: execution.ok ? "contained" : "awaiting_containment",
          waitMin: execution.ok ? 0 : rec.waitMin,
          wait: execution.ok
            ? `遏制已批准 ${successful.length} 步`
            : `MCP 执行失败 ${execution.results.filter((result) => result.status === "failed").length} 项`,
        }),
        notify: extra.length ? { ...state.notify, log: [...extra, ...state.notify.log] } : state.notify,
        audit: [...audits, ...state.audit],
      };
    }
    case "contain-cancel": {
      const execution = action.execution;
      const rec = recordById(state, execution?.caseId ?? state.selectedId);
      if (!rec) return state;
      const pending = rec.status === "awaiting_containment";
      const active = rec.status === "contained";
      if (!pending && !active) return state;
      if (execution && !execution.ok) {
        return {
          ...state,
          controlRuns: { ...state.controlRuns, [rec.id]: execution },
          audit: [
            auditLine(
              state,
              execution.approvedBy,
              "contain.rollback.fail",
              `回滚失败 ${rec.id} · 已执行步骤未改动`,
            ),
            ...execution.results.map((result) =>
              auditLine(
                state,
                "MCP Gateway",
                "contain.rollback.fail",
                `${rec.id} · ${result.tool} · ${result.actionId} · ${result.message}`,
              ),
            ),
            ...state.audit,
          ],
        };
      }
      const containDone = { ...state.containDone };
      delete containDone[rec.id];
      const nextStatus = pending
        ? state.chatops.reply
          ? "awaiting_chatops"
          : "investigating"
        : "awaiting_containment";
      return {
        ...state,
        contained: state.contained.filter((id) => id !== rec.id),
        containDone,
        controlRuns: execution ? { ...state.controlRuns, [rec.id]: execution } : state.controlRuns,
        ...withRecordPatch(state, rec.id, {
          status: nextStatus,
          waitMin: 0,
          wait: pending ? "已撤回遏制" : "遏制已回滚 · 待重新批准",
        }),
        audit: [
          auditLine(
            state,
            execution?.approvedBy ?? "Analyst",
            pending ? "contain.withdraw" : "contain.rollback",
            pending ? `撤回 ${rec.id} 待批准遏制` : `回滚 ${rec.id} 遏制`,
          ),
          ...(execution?.results ?? []).map((result) =>
            auditLine(
              state,
              "MCP Gateway",
              result.status === "failed" ? "contain.rollback.fail" : "contain.rollback.exec",
              `${rec.id} · ${result.tool} · ${result.actionId} · ${result.message}`,
            ),
          ),
          ...state.audit,
        ],
      };
    }
    case "tick-clock":
      return { ...state, clock: action.clock };
    case "bind-model": {
      const models = state.models.map((m) =>
        m.agentId === action.agentId ? { ...m, modelId: action.modelId } : m,
      );
      return {
        ...state,
        models,
        audit: [
          auditLine(state, "Analyst", "model.bind", `Agent ${action.agentId} → ${action.modelId}`),
          ...state.audit,
        ],
      };
    }
    case "set-model-param": {
      const models = state.models.map((m) =>
        m.agentId === action.agentId
          ? {
              ...m,
              temperature: action.temperature ?? m.temperature,
              maxTokens: action.maxTokens ?? m.maxTokens,
            }
          : m,
      );
      return { ...state, models };
    }
    case "set-guardrail": {
      const guardrails = state.guardrails.map((g) =>
        g.id === action.id ? { ...g, mode: action.mode } : g,
      );
      return {
        ...state,
        guardrails,
        audit: [
          auditLine(state, "Analyst", "guardrail.set", `${action.id} → ${action.mode}`),
          ...state.audit,
        ],
      };
    }
    case "save-ingest": {
      const { id, name, bind } = action;
      return {
        ...state,
        ingest: { ...state.ingest, [id]: bind },
        audit: [
          auditLine(
            state,
            "Analyst",
            "ingest.save",
            `${name} · ${bind.kind} · ${bind.region} · ${bind.endpoint} · ${bind.dataset}`,
          ),
          ...state.audit,
        ],
      };
    }
    case "add-source": {
      const id = action.server.id;
      if (!SOURCE_ID_PATTERN.test(id) || catalogMcp(state).some((server) => server.id === id)) return state;
      const server = { ...action.server, id, kind: "source" as const, protocol: "MCP" as const, callsToday: 0 };
      return {
        ...state,
        extraSources: [...state.extraSources, server],
        ingest: { ...state.ingest, [id]: action.bind },
        mcp: { ...state.mcp, [id]: { ...(state.mcp[id] ?? mcpSeed(server)), enabled: true } },
        audit: [auditLine(state, "Analyst", "source.add", `${server.name} · ${id} · ${action.bind.kind}`), ...state.audit],
      };
    }
    case "remove-source": {
      if (isBuiltinSource(action.id)) return state;
      const { [action.id]: _ingest, ...ingest } = state.ingest;
      const { [action.id]: _mcp, ...mcp } = state.mcp;
      return {
        ...state,
        extraSources: state.extraSources.filter((server) => server.id !== action.id),
        ingest,
        mcp,
        audit: [auditLine(state, "Analyst", "source.remove", action.id), ...state.audit],
      };
    }
    case "add-mcp": {
      const id = action.server.id;
      if (!SOURCE_ID_PATTERN.test(id) || catalogMcp(state).some((server) => server.id === id)) return state;
      const kind: McpServer["kind"] = action.server.kind === "control" ? "control" : "source";
      const server: McpServer = { ...action.server, id, kind, protocol: "MCP", callsToday: 0 };
      return {
        ...state,
        extraSources: kind === "source" ? [...state.extraSources, server] : state.extraSources,
        extraMcp: kind === "control" ? [...state.extraMcp, server] : state.extraMcp,
        ingest: kind === "source" && !state.ingest[id] ? { ...state.ingest, [id]: ingestBySource(id) } : state.ingest,
        mcp: { ...state.mcp, [id]: { ...action.bind, id } },
        audit: [auditLine(state, "Analyst", "mcp.add", `${server.name} · ${id} · ${kind}`), ...state.audit],
      };
    }
    case "remove-mcp": {
      if (isBuiltinMcp(action.id)) return state;
      const { [action.id]: _mcp, ...mcp } = state.mcp;
      const { [action.id]: _ingest, ...ingest } = state.ingest;
      return {
        ...state,
        extraSources: state.extraSources.filter((server) => server.id !== action.id),
        extraMcp: state.extraMcp.filter((server) => server.id !== action.id),
        ingest,
        mcp,
        audit: [auditLine(state, "Analyst", "mcp.remove", action.id), ...state.audit],
      };
    }
    case "save-risk-draft": {
      const { id, draft, code } = action;
      const published = code ?? state.ruleCode[id] ?? DETECTIONS.find((d) => d.id === id)?.code ?? "";
      const catalog = DETECTIONS.find((d) => d.id === id);
      const prev = state.ruleHistory[id] ?? [];
      const ver = bumpVer(prev[0]?.ver ?? catalog?.version ?? "v0.0.0");
      const rev: RuleRevision = {
        ver,
        when: `${DUTY_TODAY} ${state.clock.slice(0, 5)}`,
        what: code ? "发布 detect()" : "保存排查口径",
        tests: catalog?.tests ?? "未跑回归",
        code: published,
        draft,
      };
      return {
        ...state,
        riskDrafts: { ...state.riskDrafts, [id]: draft },
        ruleCode: code ? { ...state.ruleCode, [id]: code } : state.ruleCode,
        ruleHistory: { ...state.ruleHistory, [id]: [rev, ...prev].slice(0, HISTORY_CAP) },
        audit: [
          auditLine(
            state,
            "Analyst",
            code ? "detection.publish" : "detection.intake",
            `${id} · ${ver} · ${draft.name} · ${RISK_LEVEL_LAB[draft.riskLevel]} · 数据源 ${draft.sourceIds.length} 个`,
          ),
          ...state.audit,
        ],
      };
    }
    case "record-rule-replay": {
      const result = action.result;
      const catalog = DETECTIONS.find((d) => d.id === result.ruleId);
      if (!catalog) return state;
      const prev = state.ruleHistory[result.ruleId] ?? [];
      const ver = prev[0]?.ver ?? catalog.version;
      const hits = result.findings.length;
      const rev: RuleRevision = {
        ver,
        when: new Date(result.executedAt).toLocaleString("zh-CN", {
          hour12: false,
          month: "2-digit",
          day: "2-digit",
          hour: "2-digit",
          minute: "2-digit",
        }),
        what: hits > 0 ? `内网真实回放 · 命中 ${hits}` : "内网真实回放 · 空窗",
        tests: `${result.scanned} 行 · ${hits} 命中 · ${result.elapsedMs}ms`,
        code: state.ruleCode[result.ruleId] ?? catalog.code,
        draft: state.riskDrafts[result.ruleId],
        replay: result,
        baseline: action.baseline,
      };
      const plan = action.baseline ? sshContainmentPlan(result, action.baseline) : [];
      const incoming = action.baseline ? caseFromSshReplay(result, action.baseline, plan) : null;
      const existing = incoming ? state.cases.find((rec) => rec.id === incoming.id) : null;
      const cases =
        incoming && existing?.status !== "contained"
          ? [
              {
                ...incoming,
                status: existing && existing.status !== "queued" ? existing.status : incoming.status,
                waitMin: existing?.waitMin ?? incoming.waitMin,
                confidence: existing?.confidence ?? incoming.confidence,
              },
              ...state.cases.filter((rec) => rec.id !== incoming.id),
            ]
          : incoming
            ? [incoming, ...state.cases]
            : state.cases;
      return {
        ...state,
        cases,
        ruleHistory: {
          ...state.ruleHistory,
          [result.ruleId]: [rev, ...prev].slice(0, HISTORY_CAP),
        },
        audit: [
          auditLine(
            state,
            "Detection Runner",
            "detection.replay",
            `${result.ruleId} · ${result.sourceId} · ${result.executor} · 扫描 ${result.scanned} · 命中 ${hits}`,
          ),
          ...state.audit,
        ],
      };
    }
    case "set-detection": {
      const detectionOff = action.enabled
        ? state.detectionOff.filter((id) => id !== action.id)
        : state.detectionOff.includes(action.id)
          ? state.detectionOff
          : [...state.detectionOff, action.id];
      return {
        ...state,
        detectionOff,
        audit: [
          auditLine(state, "Analyst", "detection.set", `${action.id} → ${action.enabled ? "启用" : "停用"}`),
          ...state.audit,
        ],
      };
    }
    case "set-detections": {
      if (action.ids.length === 0) return state;
      const set = new Set(action.ids);
      const detectionOff = action.enabled
        ? state.detectionOff.filter((id) => !set.has(id))
        : [...state.detectionOff, ...action.ids.filter((id) => !state.detectionOff.includes(id))];
      const unchanged =
        detectionOff.length === state.detectionOff.length && detectionOff.every((id) => state.detectionOff.includes(id));
      if (unchanged) return state;
      return {
        ...state,
        detectionOff,
        audit: [
          auditLine(state, "Analyst", "detection.batch", `${action.enabled ? "启用" : "停用"} ${action.ids.length} 条`),
          ...state.audit,
        ],
      };
    }
    case "set-quota":
      return { ...state, quota: { ...state.quota, ...action.patch, fired: state.quota.fired } };
    case "quota-sync":
      return applyQuotaSync(state);
    case "set-mcp": {
      const listed = catalogMcp(state).find((server) => server.id === action.id);
      const cur = state.mcp[action.id] ?? (listed ? mcpSeed(listed) : null);
      if (!cur) return state;
      const mcp = { ...state.mcp, [action.id]: { ...cur, ...action.patch, id: action.id } };
      const bits = Object.entries(action.patch)
        .map(([k, v]) => `${k}=${Array.isArray(v) ? v.join(",") : String(v)}`)
        .join(" ");
      return {
        ...state,
        mcp,
        audit: [auditLine(state, "Analyst", "mcp.set", `${action.id} ${bits}`), ...state.audit],
      };
    }
    case "set-prompt": {
      const prompts = state.prompts.map((p) =>
        p.agentId === action.agentId ? { ...p, body: action.body } : p,
      );
      return {
        ...state,
        prompts,
        audit: [auditLine(state, "Analyst", "prompt.set", `Agent ${action.agentId} 提示词已更新`), ...state.audit],
      };
    }
    case "guide-data": {
      const guide = { ...state.guide, dataOk: true };
      if (guide.modelOk) guide.open = false;
      return { ...state, guide };
    }
    case "guide-models": {
      const guide = { ...state.guide, modelOk: true };
      if (guide.dataOk) guide.open = false;
      return { ...state, guide };
    }
    case "guide-skip":
      return { ...state, guide: { ...state.guide, skipped: true, open: false }, page: "command" };
    case "guide-toggle":
      return { ...state, guide: { ...state.guide, open: !state.guide.open } };
    case "guide-close":
      return { ...state, guide: { ...state.guide, open: false } };
    case "notify-toggle":
      return {
        ...state,
        notify: { ...state.notify, alert: { ...state.notify.alert, [action.channel]: !state.notify.alert[action.channel] } },
      };
    case "notify-min":
      return { ...state, notify: { ...state.notify, alertMin: action.min } };
    case "notify-ticket":
      return { ...state, notify: { ...state.notify, [action.field]: !state.notify[action.field] } };
    case "notify-project":
      return { ...state, notify: { ...state.notify, ticketProject: action.project } };
    case "notify-test": {
      const item: PushItem =
        action.kind === "alert"
          ? {
              ts: state.clock,
              kind: "alert",
              channel: alertChannelName(state.notify),
              title: "试推送 · 值守队列严重未关闭",
              ok: true,
              mode: "preview",
            }
          : {
              ts: state.clock,
              kind: "ticket",
              channel: `Jira ${state.notify.ticketProject}-试`,
              title: `${state.notify.ticketProject}-试 值守队列开单`,
              ok: true,
              mode: "preview",
            };
      return {
        ...state,
        notify: { ...state.notify, log: [item, ...state.notify.log] },
        audit: [
          auditLine(state, "Analyst", action.kind === "alert" ? "notify.alert" : "notify.ticket", item.title),
          ...state.audit,
        ],
      };
    }
    default:
      return state;
  }
}

function tenantOf(state: AppState) {
  const rec = recordById(state, state.selectedId);
  return rec?.tenantFrom ?? "hq";
}

const Ctx = createContext<{ state: AppState; dispatch: Dispatch<Action> } | null>(null);

export function AppProvider({ children }: { children: ReactNode }) {
  const [state, dispatch] = useReducer(reducer, initial);
  const hydrated = useRef(false);
  const backendRevision = useRef(0);
  const saveSequence = useRef(Promise.resolve());
  useEffect(() => {
    const controller = new AbortController();
    void loadBackendState(controller.signal)
      .then(({ patch, revision }) => {
        backendRevision.current = revision;
        hydrated.current = true;
        dispatch({ type: "backend-hydrate", patch });
      })
      .catch((error) => {
        if (controller.signal.aborted) return;
        dispatch({
          type: "backend-status",
          status: {
            state: "offline",
            message: error instanceof Error ? error.message : "PostgreSQL 后端不可用",
          },
        });
      });
    return () => controller.abort();
  }, []);
  useEffect(() => {
    if (!hydrated.current || state.backend.state !== "connected") return;
    const snapshot = state;
    const timer = window.setTimeout(() => {
      saveSequence.current = saveSequence.current
        .then(() => saveBackendState(snapshot, backendRevision.current))
        .then(({ savedAt: lastSavedAt, revision }) => {
          backendRevision.current = revision;
          dispatch({
            type: "backend-status",
            status: { state: "connected", message: "PostgreSQL 已同步", lastSavedAt },
          });
        })
        .catch((error) => {
          dispatch({
            type: "backend-status",
            status: {
              state: "offline",
              message: error instanceof Error ? error.message : "PostgreSQL 保存失败",
            },
          });
        });
    }, 600);
    return () => window.clearTimeout(timer);
  }, [
    state.backend.state,
    state.cases,
    state.caseFeedback,
    state.audit,
    state.ruleHistory,
    state.riskDrafts,
    state.ruleCode,
    state.ingest,
    state.mcp,
    state.extraSources,
    state.extraMcp,
    state.controlRuns,
    state.models,
    state.guardrails,
    state.prompts,
    state.taskTokens,
    state.durations,
    state.guide,
    state.notify,
    state.contained,
    state.detectionOff,
    state.quota,
    state.selectedAssetId,
    state.containDone,
  ]);
  useEffect(() => {
    localStorage.setItem(GUIDE_KEY, JSON.stringify(state.guide));
  }, [state.guide]);
  useEffect(() => {
    localStorage.setItem(
      NOTIFY_KEY,
      JSON.stringify({ ...state.notify, log: state.notify.log.slice(0, 40) }),
    );
  }, [state.notify]);
  useEffect(() => {
    localStorage.setItem(DET_KEY, JSON.stringify(state.detectionOff));
  }, [state.detectionOff]);
  useEffect(() => {
    localStorage.setItem(QUOTA_KEY, JSON.stringify(state.quota));
  }, [state.quota]);
  useEffect(() => {
    localStorage.setItem(MCP_KEY, JSON.stringify(state.mcp));
  }, [state.mcp]);
  useEffect(() => {
    localStorage.setItem(
      CATALOG_KEY,
      JSON.stringify({ extraSources: state.extraSources, extraMcp: state.extraMcp }),
    );
  }, [state.extraSources, state.extraMcp]);
  useEffect(() => {
    localStorage.setItem(RULE_KEY, JSON.stringify({ drafts: state.riskDrafts, code: state.ruleCode, history: state.ruleHistory }));
  }, [state.riskDrafts, state.ruleCode, state.ruleHistory]);
  useEffect(() => {
    localStorage.setItem(INGEST_KEY, JSON.stringify(state.ingest));
  }, [state.ingest]);
  useEffect(() => {
    dispatch({ type: "quota-sync" });
  }, [
    dispatch,
    state.taskTokens,
    state.investigation.tokens,
    state.investigation.finished,
    state.quota.tokenDay,
    state.quota.yuanDay,
    state.quota.tokenTask,
    state.quota.mcpDay,
    state.quota.warnPct,
    state.quota.alert,
    state.detectionOff,
    state.models,
  ]);
  const value = useMemo(() => ({ state, dispatch }), [state]);
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useApp() {
  const ctx = useContext(Ctx);
  if (!ctx) throw new Error("useApp outside provider");
  return ctx;
}

export function detectionOn(state: AppState, id: string) {
  return !state.detectionOff.includes(id);
}

export function useSelectedCase() {
  const { state } = useApp();
  if (state.focusCase?.id === state.selectedId) return state.focusCase;
  return state.cases.find((c) => c.id === state.selectedId) ?? state.cases[0];
}

export function openQueue(cases: CaseRecord[]) {
  return cases.filter((c) =>
    ["queued", "investigating", "awaiting_chatops", "awaiting_containment"].includes(c.status),
  );
}

export function needHuman(cases: CaseRecord[]) {
  return openQueue(cases);
}

export function sortDutyQueue(cases: CaseRecord[]) {
  return sortBySeverity(cases, "high-first");
}

export function sortBySeverity(cases: CaseRecord[], dir: "high-first" | "low-first" = "high-first") {
  const sign = dir === "high-first" ? 1 : -1;
  return [...cases].sort((a, b) => {
    const bySev = (SEV_RANK[a.severity] - SEV_RANK[b.severity]) * sign;
    if (bySev !== 0) return bySev;
    if (b.waitMin !== a.waitMin) return b.waitMin - a.waitMin;
    return a.id.localeCompare(b.id);
  });
}

/** Free-text part of `wait`; the minute count now lives in `waitMin`. */
export function waitNote(c: CaseRecord) {
  return /已等\s*\d+\s*分钟/.test(c.wait) ? "" : c.wait;
}

export function formatMedian(sec: number) {
  const m = Math.floor(sec / 60);
  const s = Math.abs(sec % 60);
  return `${m}m ${String(s).padStart(2, "0")}s`;
}

export function momPct(current: number, previous: number) {
  if (previous === 0 && current === 0) return { pct: 0, text: "持平" };
  if (previous === 0) return { pct: 100, text: "+100%" };
  const pct = ((current - previous) / previous) * 100;
  if (Math.abs(pct) < 0.05) return { pct: 0, text: "持平" };
  const sign = pct > 0 ? "+" : "";
  return { pct, text: `${sign}${pct.toFixed(1)}%` };
}

export function momTone(pct: number, preferDown: boolean): "good" | "bad" | "flat" {
  if (Math.abs(pct) < 0.05) return "flat";
  const down = pct < 0;
  return preferDown === down ? "good" : "bad";
}

export function receivedHour(at: string) {
  const n = Number((at.match(/(?:^|\s|T)(\d{1,2})/) ?? [])[1]);
  return Number.isFinite(n) ? Math.min(23, Math.max(0, n)) : 0;
}

function pad2(n: number) {
  return String(n).padStart(2, "0");
}

function parseIsoDay(iso: string) {
  const [y, m, d] = iso.split("-").map(Number);
  return { y, m, d };
}

function isoDay(y: number, m: number, d: number) {
  return `${y}-${pad2(m)}-${pad2(d)}`;
}

function shiftIso(iso: string, days: number) {
  const { y, m, d } = parseIsoDay(iso);
  const dt = new Date(y, m - 1, d + days);
  return isoDay(dt.getFullYear(), dt.getMonth() + 1, dt.getDate());
}

function md(iso: string) {
  const { m, d } = parseIsoDay(iso);
  return `${pad2(m)}-${pad2(d)}`;
}

export function caseReceivedDay(at: string) {
  const iso = at.match(/^(\d{4}-\d{2}-\d{2})/);
  return iso ? iso[1] : DUTY_TODAY;
}

export type VolumeBucket = {
  label: string;
  tickDate: string;
  tickTime?: string;
  n: number;
  alerts: number;
  hourFrom?: number;
  hourTo?: number;
  dateFrom: string;
  dateTo: string;
  /** Past days come from daily rollups, so there are no per-case rows to drill into. */
  drillable: boolean;
};

function rangeDays(end: string, count: number) {
  return Array.from({ length: count }, (_, i) => shiftIso(end, -(count - 1 - i)));
}

export function dutyVolumeTrend(cases: CaseRecord[], range: DutyRange = "day") {
  const list = cases.filter((c) => c.status !== "auto_closed");
  const today = DUTY_TODAY;
  const buckets: VolumeBucket[] =
    range === "week"
      ? dayRangeBuckets(today, DUTY_RANGE_META.week.days)
      : range === "month"
        ? dayRangeBuckets(today, DUTY_RANGE_META.month.days)
        : dayBuckets(today);

  if (range === "day") {
    for (const c of list) {
      const day = caseReceivedDay(c.receivedAt);
      const hour = receivedHour(c.receivedAt);
      const slot = buckets.find(
        (b) => hour >= (b.hourFrom ?? 0) && hour < (b.hourTo ?? 24) && day >= b.dateFrom && day <= b.dateTo,
      );
      if (!slot) continue;
      slot.n += 1;
      slot.alerts += c.alertCount;
    }
  } else {
    const byDate = new Map(DAILY_HISTORY.map((r) => [r.date, r]));
    for (const b of buckets) {
      if (b.dateFrom === today) {
        b.n = list.length;
        b.alerts = cases.reduce((n, c) => n + c.alertCount, 0);
        continue;
      }
      const row = byDate.get(b.dateFrom);
      if (!row) continue;
      b.n = row.incidents;
      b.alerts = row.alerts;
    }
  }
  const peak = buckets.reduce((a, b) => (b.n > a.n ? b : a), buckets[0]);
  const span = `${buckets[0].dateFrom}～${buckets[buckets.length - 1].dateTo}`;
  const total = buckets.reduce((n, b) => n + b.n, 0);
  return { buckets, peak, total, span };
}

function dayBuckets(today: string): VolumeBucket[] {
  return Array.from({ length: 24 }, (_, start) => ({
    label: `${today} ${pad2(start)}:00–${start === 23 ? "24:00" : `${pad2(start + 1)}:00`}`,
    tickDate: start === 0 ? md(today) : "",
    tickTime: `${pad2(start)}:00`,
    n: 0,
    alerts: 0,
    hourFrom: start,
    hourTo: start + 1,
    dateFrom: today,
    dateTo: today,
    drillable: true,
  }));
}

function dayRangeBuckets(today: string, count: number): VolumeBucket[] {
  return rangeDays(today, count).map((date) => ({
    label: date === today ? `${date}（今日）` : date,
    tickDate: md(date),
    n: 0,
    alerts: 0,
    dateFrom: date,
    dateTo: date,
    drillable: date === today,
  }));
}

export function dutyAssetTop(cases: CaseRecord[]) {
  const list = openQueue(cases);
  const map = new Map<string, number>();
  for (const c of list) {
    const asset = c.asset.trim() || "未标注";
    map.set(asset, (map.get(asset) ?? 0) + 1);
  }
  const rows = [...map.entries()]
    .map(([asset, n]) => ({ asset, n }))
    .sort((a, b) => b.n - a.n || a.asset.localeCompare(b.asset));
  return { total: list.length, rows };
}

/** Charts on the duty board share the open queue with the KPI cards so the numbers agree. */
export function dutySevShare(cases: CaseRecord[]) {
  const list = openQueue(cases);
  const order: CaseRecord["severity"][] = ["critical", "high", "medium", "low"];
  const map = new Map<CaseRecord["severity"], number>(order.map((s) => [s, 0]));
  for (const c of list) map.set(c.severity, (map.get(c.severity) ?? 0) + 1);
  const rows = order.map((severity) => ({ severity, n: map.get(severity) ?? 0 }));
  return { total: list.length, rows };
}

export function dutyFamilyShare(cases: CaseRecord[]) {
  const list = openQueue(cases);
  const map = new Map<string, number>();
  for (const c of list) map.set(c.family, (map.get(c.family) ?? 0) + 1);
  const rows = [...map.entries()]
    .map(([family, n]) => ({ family, n }))
    .sort((a, b) => b.n - a.n || a.family.localeCompare(b.family));
  return { total: list.length, rows };
}

/**
 * Current-state duty numbers. Deliberately not range-scoped: these describe the
 * queue right now, so a day/week/month toggle must not change them.
 */
export function dutyMetrics(cases: CaseRecord[]) {
  const open = openQueue(cases);
  const human = needHuman(cases);
  const chatops = cases.filter((c) => c.status === "awaiting_chatops");
  const contain = cases.filter((c) => c.status === "awaiting_containment");
  const confirm = [...chatops, ...contain];
  const critical = open.filter((c) => c.severity === "critical");
  const high = open.filter((c) => c.severity === "high");
  const queued = cases.filter((c) => c.status === "queued");
  const closed = cases.filter((c) => CLOSED_STATUSES.includes(c.status));
  const oldest = open.reduce((n, c) => Math.max(n, c.waitMin), 0);
  const breached = open.filter((c) => c.waitMin > KPIS.slaMinutes);
  return { open, human, confirm, chatops, contain, critical, high, queued, closed, oldest, breached };
}

export const CONFIRM_STATUSES: CaseStatus[] = ["awaiting_chatops", "awaiting_containment"];
export const CLOSED_STATUSES: CaseStatus[] = ["contained", "closed_authorized", "auto_closed"];
export const OPEN_STATUSES: CaseStatus[] = [
  "queued",
  "investigating",
  "awaiting_chatops",
  "awaiting_containment",
];

export function billedTokens(state: AppState) {
  const seeded = Object.values(TASK_TOKEN_SEED).reduce((a, b) => a + b, 0);
  const settled = Object.values(state.taskTokens).reduce((a, b) => a + b, 0);
  const live = state.investigation.finished ? 0 : state.investigation.tokens;
  return KPIS.tokenToday - seeded + settled + live;
}

export function blendedYuanPerK(models: AgentModelBind[]) {
  return models.reduce((sum, bind) => {
    const share = AGENT_TOKEN_SHARE[bind.agentId] ?? 0;
    const rate = MODEL_CATALOG.find((m) => m.id === bind.modelId)?.yuanPerKTok ?? 0;
    return sum + share * rate;
  }, 0);
}

export function tokensToYuan(tokens: number, models: AgentModelBind[]) {
  return (tokens / 1000) * blendedYuanPerK(models);
}

export function formatYuan(n: number) {
  const abs = Math.abs(n);
  const body = abs >= 100 ? abs.toFixed(0) : abs >= 10 ? abs.toFixed(1) : abs.toFixed(2);
  return `${n < 0 ? "-" : ""}¥${body}`;
}

export function modelCostRows(tokens: number, models: AgentModelBind[]) {
  const byModel = new Map<
    string,
    { id: string; name: string; yuanPerKTok: number; share: number; tokens: number; yuan: number }
  >();
  for (const bind of models) {
    const cat = MODEL_CATALOG.find((m) => m.id === bind.modelId);
    const share = AGENT_TOKEN_SHARE[bind.agentId] ?? 0;
    const tok = tokens * share;
    const cur = byModel.get(bind.modelId) ?? {
      id: bind.modelId,
      name: cat?.name ?? bind.modelId,
      yuanPerKTok: cat?.yuanPerKTok ?? 0,
      share: 0,
      tokens: 0,
      yuan: 0,
    };
    cur.share += share;
    cur.tokens += tok;
    cur.yuan += (tok / 1000) * cur.yuanPerKTok;
    byModel.set(bind.modelId, cur);
  }
  return [...byModel.values()].sort((a, b) => b.yuan - a.yuan);
}

export function auditYuan(tokens: number, actor: string, models: AgentModelBind[]) {
  const id = actor.match(/Agent\s+([A-F])/)?.[1] as AgentId | undefined;
  if (!id) return tokensToYuan(tokens, models);
  const bind = models.find((m) => m.agentId === id);
  const rate = MODEL_CATALOG.find((m) => m.id === bind?.modelId)?.yuanPerKTok ?? blendedYuanPerK(models);
  return (tokens / 1000) * rate;
}

/** Median of a sample; returns null for an empty sample rather than inventing a number. */
function median(xs: number[]) {
  if (xs.length === 0) return null;
  const s = [...xs].sort((a, b) => a - b);
  const mid = Math.floor(s.length / 2);
  return s.length % 2 ? s[mid] : Math.round((s[mid - 1] + s[mid]) / 2);
}

/**
 * Today's rollup, computed from live cases rather than seeded, so the day view
 * always agrees with the queue on screen.
 */
export function todayRollup(state: AppState): DayRollup {
  const cases = state.cases;
  const surfaced = cases.filter((c) => c.status !== "auto_closed");
  const sev = (s: CaseRecord["severity"]) => surfaced.filter((c) => c.severity === s).length;
  const live = median(state.durations);
  const seed = DAILY_HISTORY[DAILY_HISTORY.length - 1];
  return {
    date: DUTY_TODAY,
    incidents: surfaced.length,
    // Everything ingested today, including the volume that noise rules suppressed.
    alerts: cases.reduce((n, c) => n + c.alertCount, 0) + KPIS.noiseAlerts,
    autoClosed: cases.filter((c) => CLOSED_STATUSES.includes(c.status)).length,
    critical: sev("critical"),
    high: sev("high"),
    medium: sev("medium"),
    low: sev("low"),
    medianSec: live ?? seed.medianSec,
    ackSec: seed.ackSec,
    mttrSec: seed.mttrSec,
    tokens: billedTokens(state),
  };
}

export type DutyFlow = {
  days: number;
  incidents: number;
  alerts: number;
  autoClosed: number;
  compression: number;
  medianSec: number;
  ackSec: number;
  mttrSec: number;
  tokens: number;
  /** True when the window's median came from investigations finished in this session. */
  medianLive: boolean;
};

function foldFlow(rows: DayRollup[], medianLive: boolean): DutyFlow {
  const incidents = rows.reduce((n, r) => n + r.incidents, 0);
  const alerts = rows.reduce((n, r) => n + r.alerts, 0);
  const weight = Math.max(1, incidents);
  const wmean = (pick: (r: DayRollup) => number) =>
    Math.round(rows.reduce((n, r) => n + pick(r) * r.incidents, 0) / weight);
  return {
    days: rows.length,
    incidents,
    alerts,
    autoClosed: rows.reduce((n, r) => n + r.autoClosed, 0),
    compression: alerts / weight,
    medianSec: wmean((r) => r.medianSec),
    ackSec: wmean((r) => r.ackSec),
    mttrSec: wmean((r) => r.mttrSec),
    tokens: rows.reduce((n, r) => n + r.tokens, 0),
    medianLive,
  };
}

/**
 * Period flow metrics with a real previous window of the same length, so 环比 is
 * an actual comparison instead of two constants.
 */
export function dutyFlow(state: AppState, range: DutyRange): { current: DutyFlow; prev: DutyFlow } {
  const days = DUTY_RANGE_META[range].days;
  const today = todayRollup(state);
  const history = DAILY_HISTORY;
  const curPast = days > 1 ? history.slice(history.length - (days - 1)) : [];
  const prevRows = history.slice(Math.max(0, history.length - (days - 1) - days), history.length - (days - 1));
  return {
    current: foldFlow([...curPast, today], state.durations.length > 0),
    prev: foldFlow(prevRows, false),
  };
}

export function periodTokens(state: AppState, range: DutyRange) {
  return dutyFlow(state, range).current.tokens;
}

export function taskUsageRows(state: AppState) {
  return state.cases.map((c) => {
    const stored = state.taskTokens[c.id] ?? 0;
    const live =
      c.id === state.investigation.caseId && state.investigation.running
        ? state.investigation.tokens
        : 0;
    return { ...c, tokens: stored + live };
  });
}

const LEVEL_RANK: Record<QuotaLevel, number> = { ok: 0, warn: 1, halt: 2 };

function quotaLevel(used: number, cap: number, warnPct: number): QuotaLevel {
  if (!(cap > 0)) return "ok";
  const pct = (used / cap) * 100;
  if (pct >= 100) return "halt";
  if (pct >= warnPct) return "warn";
  return "ok";
}

export type QuotaBar = {
  kind: QuotaKind;
  label: string;
  used: number;
  cap: number;
  pct: number;
  level: QuotaLevel;
  text: string;
};

export type QuotaSnap = {
  bars: QuotaBar[];
  overall: QuotaLevel;
  blocked: boolean;
  hits: Record<string, boolean>;
  hottestId: string | null;
};

export function quotaSnapshot(state: AppState, range: DutyRange = "day"): QuotaSnap {
  const scale = range === "week" ? 7 : range === "month" ? 30 : 1;
  const q = state.quota;
  const tokens = range === "day" ? billedTokens(state) : periodTokens(state, range);
  const yuan = tokensToYuan(tokens, state.models);
  const mcp = USAGE_MCP[range].current;
  const rows = taskUsageRows(state);
  const hottest = rows.reduce(
    (best, c) => (c.tokens > best.tokens ? c : best),
    rows[0] ?? { id: "", tokens: 0 },
  );
  const tokenCap = q.tokenDay * scale;
  const yuanCap = q.yuanDay * scale;
  const mcpCap = q.mcpDay * scale;
  const tokenLabel = range === "day" ? "今日 Token" : range === "week" ? "本周 Token" : "本月 Token";
  const yuanLabel = range === "day" ? "今日成本" : range === "week" ? "本周成本" : "本月成本";
  const bars: QuotaBar[] = [
    {
      kind: "token",
      label: tokenLabel,
      used: tokens,
      cap: tokenCap,
      pct: tokenCap > 0 ? (tokens / tokenCap) * 100 : 0,
      level: quotaLevel(tokens, tokenCap, q.warnPct),
      text: `${tokens.toLocaleString()} / ${tokenCap.toLocaleString()}`,
    },
    {
      kind: "yuan",
      label: yuanLabel,
      used: yuan,
      cap: yuanCap,
      pct: yuanCap > 0 ? (yuan / yuanCap) * 100 : 0,
      level: quotaLevel(yuan, yuanCap, q.warnPct),
      text: `${formatYuan(yuan)} / ${formatYuan(yuanCap)}`,
    },
    {
      kind: "mcp",
      label: "MCP 调用",
      used: mcp,
      cap: mcpCap,
      pct: mcpCap > 0 ? (mcp / mcpCap) * 100 : 0,
      level: quotaLevel(mcp, mcpCap, q.warnPct),
      text: `${mcp.toLocaleString()} / ${mcpCap.toLocaleString()}`,
    },
    {
      kind: "task",
      label: "单任务上限",
      used: hottest.tokens,
      cap: q.tokenTask,
      pct: q.tokenTask > 0 ? (hottest.tokens / q.tokenTask) * 100 : 0,
      level: quotaLevel(hottest.tokens, q.tokenTask, q.warnPct),
      text: `${hottest.tokens.toLocaleString()} / ${q.tokenTask.toLocaleString()}${
        hottest.id ? ` · ${hottest.id.replace("INC-2026-", "")}` : ""
      }`,
    },
  ];
  const overall = bars.reduce<QuotaLevel>(
    (acc, b) => (LEVEL_RANK[b.level] > LEVEL_RANK[acc] ? b.level : acc),
    "ok",
  );
  const tokenLv = bars.find((b) => b.kind === "token")?.level ?? "ok";
  const yuanLv = bars.find((b) => b.kind === "yuan")?.level ?? "ok";
  const mcpLv = bars.find((b) => b.kind === "mcp")?.level ?? "ok";
  const costHit = bars.some((b) => (b.kind === "yuan" || b.kind === "mcp") && b.level !== "ok");
  const taskLv = bars.find((b) => b.kind === "task")?.level ?? "ok";
  // Hard-stop only when a day-level budget is exhausted. Warn stays advisory;
  // a single other task hitting tokenTask must not freeze every new investigation.
  const dayExhausted = tokenLv === "halt" || yuanLv === "halt" || mcpLv === "halt";
  return {
    bars,
    overall,
    blocked: q.hardStop && dayExhausted,
    hits: {
      "DET-TOKEN-DAY-QUOTA": tokenLv !== "ok",
      "DET-COST-SPIKE": costHit,
      "DET-TOKEN-TASK-BURN": taskLv !== "ok",
    },
    hottestId: hottest.id || null,
  };
}

function applyQuotaSync(state: AppState): AppState {
  const snap = quotaSnapshot(state, "day");
  const fired: UsageQuota["fired"] = { ...state.quota.fired };
  const pushes: PushItem[] = [];
  const audits: ReturnType<typeof auditLine>[] = [];
  for (const bar of snap.bars) {
    const prev = fired[bar.kind] ?? "ok";
    fired[bar.kind] = bar.level;
    if (LEVEL_RANK[bar.level] <= LEVEL_RANK[prev]) continue;
    const ruleId = USAGE_RULE_BY_KIND[bar.kind];
    if (!state.quota.alert || !detectionOn(state, ruleId)) continue;
    const title =
      bar.level === "halt"
        ? `配额熔断 · ${bar.label}已满 ${bar.text}`
        : `配额预警 · ${bar.label}已用 ${Math.round(bar.pct)}%（${bar.text}）`;
    pushes.push({
      ts: state.clock,
      kind: "alert",
      channel: alertChannelName(state.notify),
      title: `${title} · ${ruleId}`,
      ok: true,
      mode: "reserved",
    });
    audits.push(auditLine(state, "Meter", "quota.alert", title));
  }
  const firedSame = JSON.stringify(fired) === JSON.stringify(state.quota.fired);
  if (firedSame && pushes.length === 0) return state;
  return {
    ...state,
    quota: { ...state.quota, fired },
    notify: pushes.length ? { ...state.notify, log: [...pushes, ...state.notify.log] } : state.notify,
    audit: audits.length ? [...audits, ...state.audit] : state.audit,
  };
}

export { tenantById };
