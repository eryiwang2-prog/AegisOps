import { windowLabel } from "./detectionEngine";
import { SOURCE_INGEST } from "./sourceCatalog";
import type { RiskSubject } from "./types";

const GROUP_FIELD: Record<RiskSubject, string> = {
  ip: "src_ip",
  account: "account",
  asset: "asset",
  host: "host",
  session: "session_id",
};

/**
 * Logs are not in one lake. Each source keeps its own query language,
 * and the count runs there so the model only sees the aggregate.
 */
export function countQueryFor(sourceId: string, windowSec: number, groupBy: string) {
  const ingest = SOURCE_INGEST[sourceId];
  const kind = ingest?.kind ?? "MCP";
  const dataset = ingest?.dataset ?? sourceId;
  const label = windowLabel(windowSec);
  if (kind === "SLS") {
    return [
      `-- ${sourceId} · SLS SPL · ${dataset} · 窗口 ${label}`,
      `* | SELECT ${groupBy}, count(*) AS cnt`,
      `GROUP BY ${groupBy}`,
      `HAVING cnt >= 1`,
      `LIMIT 500`,
    ].join("\n");
  }
  if (kind === "ES") {
    return [
      `-- ${sourceId} · Elasticsearch SQL · ${dataset} · 窗口 ${label}`,
      `SELECT ${groupBy}, COUNT(*) AS cnt`,
      `FROM "${dataset}"`,
      `WHERE "@timestamp" >= NOW() - INTERVAL ${windowSec} SECONDS`,
      `GROUP BY ${groupBy}`,
      `HAVING COUNT(*) >= 1`,
    ].join("\n");
  }
  if (kind === "ClickHouse") {
    return [
      `-- ${sourceId} · ClickHouse SQL · ${dataset} · 窗口 ${label}`,
      `SELECT ${groupBy}, count() AS cnt`,
      `FROM ${dataset}`,
      `WHERE timestamp >= now() - INTERVAL ${windowSec} SECOND`,
      `GROUP BY ${groupBy}`,
      `HAVING cnt >= 1`,
    ].join("\n");
  }
  if (kind === "API") {
    return [
      `-- ${sourceId} · API 不能写 SQL · ${ingest?.endpoint ?? dataset} · 窗口 ${label}`,
      `GET ${dataset}?windowSec=${windowSec}&groupBy=${groupBy}&agg=count`,
    ].join("\n");
  }
  return [
    `-- ${sourceId} · MCP 没有统一 SQL · ${dataset} · 窗口 ${label}`,
    `search({ "dataset": "${dataset}", "windowSec": ${windowSec}, "groupBy": "${groupBy}", "agg": "count" })`,
  ].join("\n");
}

export function countQueries(sourceIds: string[], windowSec: number, subject: RiskSubject) {
  const groupBy = GROUP_FIELD[subject] ?? "src_ip";
  const header = "计数在查询里完成，静态判断只读 cnt。日志没有进同一个日志湖，下面按每个源自己的查询语言适配。";
  if (sourceIds.length === 0) return "尚未选择数据源。选好后按该源的查询语言生成 count。";
  const body = sourceIds.map((id) => countQueryFor(id, windowSec, groupBy)).join("\n\n");
  return `${header}\n\n${body}`;
}
