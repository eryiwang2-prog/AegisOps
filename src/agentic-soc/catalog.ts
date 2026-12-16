import { CONTROL_MCP, DATA_SOURCES } from "./data";
import type { McpKind, McpServer } from "./types";

export type CatalogState = {
  extraSources: McpServer[];
  extraMcp: McpServer[];
};

export const SOURCE_ID_PATTERN = /^[a-z][a-z0-9-]{1,39}$/;

export function suggestCatalogId(name: string, fallback = "source") {
  const ascii = name
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 40);
  return SOURCE_ID_PATTERN.test(ascii) ? ascii : fallback;
}

export function isBuiltinSource(id: string) {
  return DATA_SOURCES.some((server) => server.id === id);
}

export function isBuiltinMcp(id: string) {
  return DATA_SOURCES.some((server) => server.id === id) || CONTROL_MCP.some((server) => server.id === id);
}

function dedupe(servers: McpServer[]) {
  const seen = new Set<string>();
  const out: McpServer[] = [];
  for (const server of servers) {
    if (!server.id || seen.has(server.id)) continue;
    seen.add(server.id);
    out.push(server);
  }
  return out;
}

export function catalogSources(state: CatalogState): McpServer[] {
  return dedupe([
    ...DATA_SOURCES,
    ...state.extraSources.filter((server) => server.kind !== "control" && !isBuiltinSource(server.id)),
  ]);
}

export function catalogMcp(state: CatalogState): McpServer[] {
  return dedupe([
    ...catalogSources(state),
    ...CONTROL_MCP,
    ...state.extraMcp.filter((server) => server.kind === "control" && !isBuiltinMcp(server.id)),
  ]);
}

export function resolveServer(state: CatalogState, id: string) {
  return catalogMcp(state).find((server) => server.id === id);
}

export function makeCatalogServer(meta: {
  id: string;
  name: string;
  vendor?: string;
  scope?: string;
  kind?: McpKind;
}): McpServer {
  const kind = meta.kind === "control" ? "control" : "source";
  return {
    id: meta.id,
    name: meta.name.trim() || meta.id,
    vendor: meta.vendor?.trim() || "私有云",
    protocol: "MCP",
    status: "reserved",
    scope:
      meta.scope?.trim() ||
      (kind === "control"
        ? "自定义控制面 MCP，高危写入仍受安全控制门闩约束。"
        : "自定义数据源，经 MCP 网关只读查询。"),
    callsToday: 0,
    kind,
  };
}

export function normalizeServers(raw: unknown, kind?: McpKind): McpServer[] {
  if (!Array.isArray(raw)) return [];
  const out: McpServer[] = [];
  for (const item of raw) {
    if (!item || typeof item !== "object" || Array.isArray(item)) continue;
    const rec = item as Record<string, unknown>;
    if (typeof rec.id !== "string" || !SOURCE_ID_PATTERN.test(rec.id)) continue;
    if (isBuiltinMcp(rec.id)) continue;
    const serverKind = rec.kind === "control" ? "control" : "source";
    if (kind && serverKind !== kind) continue;
    const status =
      rec.status === "connected" || rec.status === "dev" || rec.status === "degraded" || rec.status === "reserved"
        ? rec.status
        : "reserved";
    out.push({
      id: rec.id,
      name: typeof rec.name === "string" && rec.name.trim() ? rec.name.trim() : rec.id,
      vendor: typeof rec.vendor === "string" && rec.vendor.trim() ? rec.vendor.trim() : "私有云",
      protocol: "MCP",
      status,
      scope: typeof rec.scope === "string" ? rec.scope : "",
      callsToday: typeof rec.callsToday === "number" && Number.isFinite(rec.callsToday) ? rec.callsToday : 0,
      kind: serverKind,
    });
  }
  return dedupe(out);
}
