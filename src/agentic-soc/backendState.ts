import type { AppState } from "./state";

export type BackendStatus = {
  state: "loading" | "connected" | "offline";
  message: string;
  lastSavedAt?: string;
  revision?: number;
};

const persistedKeys = [
  "models",
  "guardrails",
  "prompts",
  "taskTokens",
  "durations",
  "guide",
  "notify",
  "contained",
  "detectionOff",
  "quota",
  "selectedAssetId",
  "containDone",
  "caseFeedback",
  "extraSources",
  "extraMcp",
] as const;

export function persistentPayload(state: AppState, revision: number) {
  const settings = Object.fromEntries(persistedKeys.map((key) => [key, state[key]]));
  return {
    revision,
    cases: state.cases,
    audit: state.audit,
    ruleHistory: state.ruleHistory,
    riskDrafts: state.riskDrafts,
    ruleCode: state.ruleCode,
    ingest: state.ingest,
    mcp: state.mcp,
    controlRuns: state.controlRuns,
    settings: { state: settings },
  };
}

export async function loadBackendState(signal?: AbortSignal): Promise<{ patch: Partial<AppState> | null; revision: number }> {
  const response = await fetch("/agentic-soc/api/backend/state", { signal, headers: { accept: "application/json" } });
  const payload = (await response.json().catch(() => null)) as
    | { initialized?: boolean; state?: Partial<AppState>; revision?: number; error?: string }
    | null;
  if (!response.ok || !payload) throw new Error(payload?.error || `后端读取失败（HTTP ${response.status}）`);
  return { patch: payload.initialized ? (payload.state ?? null) : null, revision: payload.revision ?? 0 };
}

export async function saveBackendState(state: AppState, revision: number, signal?: AbortSignal) {
  const response = await fetch("/agentic-soc/api/backend/state", {
    method: "PUT",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(persistentPayload(state, revision)),
    signal,
  });
  const payload = (await response.json().catch(() => null)) as { ok?: boolean; revision?: number; savedAt?: string; error?: string } | null;
  if (!response.ok || !payload?.ok) throw new Error(payload?.error || `后端保存失败（HTTP ${response.status}）`);
  return { savedAt: payload.savedAt ?? new Date().toISOString(), revision: payload.revision ?? revision + 1 };
}

