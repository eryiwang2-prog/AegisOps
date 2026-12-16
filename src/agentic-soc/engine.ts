import { AGENTS } from "./data";
import type { AgentId, CaseRecord, GateMode, PipelineEvent, ToolRisk, Verdict } from "./types";

export type TimelineKind = PipelineEvent["kind"];

export type TimelineEntry = {
  agent: AgentId;
  kind: TimelineKind;
  text: string;
  query?: string;
  queryLang?: string;
  at: string;
  elapsedMs: number;
  tool?: string;
  risk?: ToolRisk;
  gated?: boolean;
};

export type AgentRuntime = {
  id: AgentId;
  status: "idle" | "running" | "done";
  tool?: string;
  risk?: ToolRisk;
  gated?: boolean;
};

export type InvestigationState = {
  caseId: string;
  running: boolean;
  finished: boolean;
  cursor: number;
  startedAt: number | null;
  agents: Record<AgentId, AgentRuntime>;
  log: TimelineEntry[];
  evidenceIds: string[];
  confidence: number;
  verdict: Verdict;
  tokens: number;
  lastAgent: AgentId | null;
};

export const KIND_LABEL: Record<TimelineKind, string> = {
  start: "计划",
  thought: "研判",
  tool: "动作",
  artifact: "发现",
  done: "完成",
};

export const RISK_LABEL: Record<ToolRisk, string> = {
  read: "只读",
  write: "写入",
  high: "高危",
};

export const GATE_LABEL: Record<GateMode, string> = {
  auto: "自动执行",
  approve: "须批准",
  deny: "禁止",
};

export function emptyAgents(): Record<AgentId, AgentRuntime> {
  const ids: AgentId[] = ["A", "B", "C", "D", "E", "F"];
  const agents = {} as Record<AgentId, AgentRuntime>;
  for (const id of ids) {
    agents[id] = { id, status: "idle" };
  }
  return agents;
}

export function createInvestigation(caseId: string): InvestigationState {
  return {
    caseId,
    running: false,
    finished: false,
    cursor: 0,
    startedAt: null,
    agents: emptyAgents(),
    log: [],
    evidenceIds: [],
    confidence: 0,
    verdict: "pending",
    tokens: 0,
    lastAgent: null,
  };
}

function stamp(): string {
  return new Date().toLocaleTimeString("zh-CN", {
    hour12: false,
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function applyEvent(state: InvestigationState, ev: PipelineEvent): InvestigationState {
  const startedAt = state.startedAt ?? Date.now();
  const agents = { ...state.agents };
  const current = { ...agents[ev.agent] };
  if (ev.kind === "start") {
    current.status = "running";
    current.tool = undefined;
    current.risk = undefined;
    current.gated = undefined;
  }
  if (ev.kind === "tool") {
    current.status = "running";
    current.tool = ev.tool;
    current.risk = ev.risk;
    current.gated = ev.gated;
  }
  if (ev.kind === "done") current.status = "done";
  agents[ev.agent] = current;
  const text =
    ev.text ||
    (ev.tool ? `${ev.tool}${ev.queryLang ? ` · ${ev.queryLang}` : ""}` : "");
  const entry: TimelineEntry = {
    agent: ev.agent,
    kind: ev.kind,
    text,
    query: ev.query,
    queryLang: ev.queryLang,
    at: stamp(),
    elapsedMs: Date.now() - startedAt,
    tool: ev.tool,
    risk: ev.risk,
    gated: ev.gated,
  };
  return {
    ...state,
    startedAt,
    agents,
    lastAgent: ev.agent,
    log: [...state.log, entry],
    evidenceIds: ev.evidenceId ? [...state.evidenceIds, ev.evidenceId] : state.evidenceIds,
    confidence: ev.confidence ?? state.confidence,
    verdict: ev.verdict ?? state.verdict,
    tokens: ev.tokens ?? state.tokens,
  };
}

export function groupTimeline(log: TimelineEntry[]): TimelineEntry[][] {
  const groups: TimelineEntry[][] = [];
  for (const e of log) {
    const last = groups[groups.length - 1];
    if (last && last[0].agent === e.agent) last.push(e);
    else groups.push([e]);
  }
  return groups;
}

export function formatElapsed(ms: number): string {
  if (ms < 1000) return `${ms}ms`;
  const s = ms / 1000;
  if (s < 60) return `${s.toFixed(1)}s`;
  const m = Math.floor(s / 60);
  const rem = s - m * 60;
  return `${m}m ${rem.toFixed(0)}s`;
}

export function agentDuration(log: TimelineEntry[], id: AgentId): number | null {
  const items = log.filter((e) => e.agent === id);
  if (items.length === 0) return null;
  return items[items.length - 1].elapsedMs - items[0].elapsedMs;
}

export function nextStatusAfterPipeline(c: CaseRecord): CaseRecord["status"] {
  return c.nextStatus;
}

export function agentDef(id: AgentId) {
  return AGENTS.find((a) => a.id === id) ?? AGENTS[0];
}

export function workLabel(rt: AgentRuntime): string {
  if (rt.status === "idle") return "待命";
  if (rt.status === "done") return "完成";
  if (rt.tool) {
    if (rt.gated) return `${rt.tool} · 未执行`;
    if (rt.risk === "high") return `${rt.tool} · 已执行`;
    if (rt.risk === "write") return `${rt.tool} · 写入`;
    return `${rt.tool} · 只读`;
  }
  return "推理中";
}

export function riskTag(risk?: ToolRisk, gated?: boolean): string | null {
  if (!risk) return null;
  if (gated) return "高危·未执行";
  if (risk === "high") return "高危·已执行";
  if (risk === "write") return "写入·已执行";
  return "只读·已执行";
}

export function pendingGated(log: TimelineEntry[]) {
  return log.filter((e) => e.kind === "tool" && e.gated && e.tool);
}
