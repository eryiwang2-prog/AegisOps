import type { ConnectionCheck, McpBind, SourceIngest } from "./types";

async function post(path: string, body: unknown): Promise<ConnectionCheck> {
  const started = performance.now();
  try {
    const response = await fetch(path, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
    const payload = (await response.json().catch(() => null)) as (ConnectionCheck & { error?: string }) | null;
    if (!response.ok || !payload) {
      return {
        state: "failed",
        checkedAt: new Date().toISOString(),
        latencyMs: Math.round(performance.now() - started),
        message: payload?.error || `连接测试失败（HTTP ${response.status}）`,
      };
    }
    return { ...payload, latencyMs: payload.latencyMs ?? Math.round(performance.now() - started) };
  } catch (error) {
    return {
      state: "failed",
      checkedAt: new Date().toISOString(),
      latencyMs: Math.round(performance.now() - started),
      message: error instanceof Error ? error.message : "连接测试失败",
    };
  }
}

export function probeDataSource(sourceId: string, bind: SourceIngest) {
  return post("/agentic-soc/api/private-cloud/data-source/probe", { sourceId, bind });
}

export function probeMcp(serverId: string, bind: McpBind) {
  return post("/agentic-soc/api/private-cloud/mcp/probe", { serverId, bind });
}

