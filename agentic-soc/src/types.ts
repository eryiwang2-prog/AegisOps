import type { ControlToolCall, SshBaseline } from "./controlPlane";

export type Page =
  | "command"
  | "command-v2"
  | "cases"
  | "investigation"
  | "graph"
  | "asset-risk"
  | "agents"
  | "models"
  | "dac"
  | "noise"
  | "notify"
  | "tenancy"
  | "data"
  | "mcp";

export type NotifyChannel = "dingtalk" | "email" | "sms" | "webhook";
export type AlertMin = "critical" | "high" | "medium";
export type PushKind = "alert" | "ticket";

export type PushItem = {
  ts: string;
  kind: PushKind;
  channel: string;
  title: string;
  ok: boolean;
  mode?: "live" | "preview" | "reserved";
};

export type GuideState = {
  dataOk: boolean;
  modelOk: boolean;
  skipped: boolean;
  open: boolean;
};

export type NotifyState = {
  alert: Record<NotifyChannel, boolean>;
  alertMin: AlertMin;
  ticketAuto: boolean;
  ticketOnContain: boolean;
  ticketProject: string;
  log: PushItem[];
};

export type QuotaLevel = "ok" | "warn" | "halt";
export type QuotaKind = "token" | "yuan" | "task" | "mcp";

export type UsageQuota = {
  tokenDay: number;
  yuanDay: number;
  tokenTask: number;
  mcpDay: number;
  warnPct: number;
  hardStop: boolean;
  alert: boolean;
  fired: Partial<Record<QuotaKind, QuotaLevel>>;
};

export type Severity = "critical" | "high" | "medium" | "low";
export type Verdict = "malicious" | "suspicious" | "benign" | "pending";
export type Finding = {
  kind: "finding";
  severity: Severity;
  reason: string;
  mitre?: string[];
  contain?: string;
};
export type EvalResult =
  | Finding
  | { kind: "none" }
  | { kind: "drop"; reason: string }
  | { kind: "unsupported" };
export type CaseStatus =
  | "queued"
  | "investigating"
  | "awaiting_chatops"
  | "awaiting_containment"
  | "contained"
  | "closed_authorized"
  | "auto_closed";

export type CaseDrill = {
  label: string;
  severity?: Severity;
  statuses?: CaseStatus[];
  family?: string;
  asset?: string;
  hourFrom?: number;
  hourTo?: number;
  dateFrom?: string;
  dateTo?: string;
};

export type AgentId = "A" | "B" | "C" | "D" | "E" | "F";

export type ToolRisk = "read" | "write" | "high";
export type GateMode = "auto" | "approve" | "deny";

export type AgentDef = {
  id: AgentId;
  role: string;
  title: string;
  mandate: string;
  tools: string[];
  mcp: string[];
};

export type ModelCatalogItem = {
  id: string;
  name: string;
  kind: "general" | "adjudication";
  runtime: string;
  note: string;
  yuanPerKTok: number;
};

export type AgentModelBind = {
  agentId: AgentId;
  modelId: string;
  temperature: number;
  maxTokens: number;
};

export type Guardrail = {
  id: string;
  tool: string;
  risk: ToolRisk;
  mode: GateMode;
  note: string;
};

export type AgentPrompt = {
  agentId: AgentId;
  title: string;
  body: string;
};

export type Tenant = {
  id: string;
  name: string;
  kind: "hq" | "lab" | "vendor";
  region: string;
  cloud: string;
  compliance: string[];
  weight: number;
  indices: number;
  tokenToday: number;
  isolation: string;
};

export type Asset = {
  id: string;
  name: string;
  tenantId: string;
  type: string;
  phi: boolean;
  weight: number;
};

export type IngestKind = "MCP" | "SLS" | "ES" | "ClickHouse" | "API";

export type McpKind = "source" | "control";

export type SourceIngest = {
  kind: IngestKind;
  endpoint: string;
  dataset: string;
  auth: string;
  authConfig?: {
    credentialRef?: string;
    username?: string;
    roleArn?: string;
    accessKeyId?: string;
    headerName?: string;
    tokenUrl?: string;
    clientId?: string;
    scope?: string;
    tlsServerName?: string;
  };
  queryLang: "ES-DSL" | "SPL" | "SQL" | "MCP" | "API";
  region: string;
  connection?: ConnectionCheck;
};

export type ConnectionCheck = {
  state: "untested" | "connected" | "reserved" | "failed";
  checkedAt?: string;
  latencyMs?: number;
  message: string;
  adapter?: string;
};

export type FieldMap = {
  raw: string;
  ocsf: string;
  note: string;
};

export type SourceSchema = {
  sourceId: string;
  format: string;
  fields: string[];
  sample: string | null;
  minimize: string[];
  ocsf?: FieldMap[];
};

export type McpServer = {
  id: string;
  name: string;
  vendor: string;
  protocol: "MCP";
  status: "connected" | "degraded" | "reserved" | "dev";
  scope: string;
  callsToday: number;
  kind: McpKind;
};

export type McpBind = {
  id: string;
  enabled: boolean;
  endpoint: string;
  transport: "SSE" | "HTTP";
  auth: string;
  credentialRef?: string;
  timeoutMs: number;
  qps: number;
  tools: string[];
  forbid: string[];
  agents: AgentId[];
  connection?: ConnectionCheck;
};

export type Evidence = {
  id: string;
  source: string;
  queryLang: "ES-DSL" | "SPL" | "KQL";
  query: string;
  hits: number;
  snippet: string;
  minimized: string[];
};

export type MitreHit = { tactic: string; technique: string; id: string };

export type EntityKind = "actor" | "host" | "asset" | "session" | "dest";

export type RouteEntity = {
  id: string;
  kind: EntityKind;
  label: string;
  sub: string;
  severity?: Severity;
};

export type CaseIssue = {
  id: string;
  title: string;
  detail: string;
  at: string;
  severity: Severity;
  entities: string[];
};

export type CaseWorkspace = {
  summaryPending: string[];
  summaryDone: string[];
  entities: RouteEntity[];
  issues: CaseIssue[];
  inventory: {
    users: string[];
    hosts: string[];
    artifacts: string[];
    ips: string[];
  };
  chatops?: { to: string; body: string };
  contain?: string[];
};

export type CaseRecord = {
  id: string;
  title: string;
  why: string;
  family: string;
  severity: Severity;
  status: CaseStatus;
  nextStatus: CaseStatus;
  tenantFrom: string;
  tenantTo: string;
  actor: string;
  asset: string;
  receivedAt: string;
  /** Minutes the case has been waiting for a human. Single source of truth for SLA and sorting. */
  waitMin: number;
  alertCount: number;
  confidence: number;
  mitre: MitreHit[];
  mitreAfter?: MitreHit[];
  ocsf: string;
  ocsfAfter?: string;
  wait: string;
  /** Populated when a bounded rule execution creates the case. */
  ruleId?: string;
  snippet?: string;
  sourceId?: string;
  sourceQuery?: string;
  queryLang?: Evidence["queryLang"];
  containItems?: string[];
  controlPlan?: ControlToolCall[];
  sshBaseline?: SshBaseline;
};

export type PipelineKind = "start" | "thought" | "tool" | "artifact" | "done";

export type PipelineEvent = {
  delay: number;
  agent: AgentId;
  kind: PipelineKind;
  text: string;
  query?: string;
  queryLang?: string;
  evidenceId?: string;
  confidence?: number;
  verdict?: Verdict;
  tokens?: number;
  tool?: string;
  risk?: ToolRisk;
  gated?: boolean;
};

export type ChatOpsMessage = {
  channel: string;
  to: string;
  body: string;
  reply?: "yes" | "no";
};

/** One day of closed-book duty numbers. Today's row is recomputed from live cases. */
export type DayRollup = {
  date: string;
  /** Incidents that surfaced to a human. */
  incidents: number;
  /** Raw alerts ingested, including everything suppressed by noise rules. */
  alerts: number;
  autoClosed: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  /** Median investigation wall time, seconds. */
  medianSec: number;
  /** Median time to acknowledge, seconds. */
  ackSec: number;
  /** Median time to resolve, seconds. */
  mttrSec: number;
  tokens: number;
};

export type AuditEntry = {
  ts: string;
  actor: string;
  action: string;
  tenant: string;
  tokens: number;
  detail: string;
};

export type RiskLevel = "critical" | "high" | "medium" | "low";
export type RiskSubject = "ip" | "account" | "asset" | "host" | "session";
export type RuleMaturity = "L3" | "L4";

export type DetectionRule = {
  id: string;
  name: string;
  version: string;
  status: "prod" | "canary" | "rollback";
  coverage: string;
  tests: string;
  owner: string;
  code: string;
  prompt: string;
  riskLevel?: RiskLevel;
  score?: number;
  subject?: RiskSubject;
  assetTypes?: string[];
  eventTypes?: string[];
  /** L3 可默认执行；L4 真实验证后才默认挂上资产。 */
  maturity?: RuleMaturity;
  tags?: string[];
  maxRows?: number;
  /** Detection lookback. 30 seconds and 1 minute are the short windows. */
  windowSec?: number;
  description?: string;
  sourceIds?: string[];
  fields?: string;
  sourceQuery?: string;
  judge?: string;
  evidence?: string;
};
