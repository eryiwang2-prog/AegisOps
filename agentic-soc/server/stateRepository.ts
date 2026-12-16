import type { PoolClient } from "pg";
import { pool, stableKey } from "./db.js";
import { canTransitionCase } from "../src/caseWorkflow.js";
import type { WorkflowCaseStatus } from "../src/caseWorkflow.js";

type JsonObject = Record<string, unknown>;

const CASE_STATUSES = new Set([
  "queued", "investigating", "awaiting_chatops", "awaiting_containment",
  "contained", "closed_authorized", "auto_closed",
]);
const SEVERITIES = new Set(["critical", "high", "medium", "low"]);
const ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

export class StateConflictError extends Error {
  statusCode = 409;
  constructor(public readonly currentRevision: number) {
    super(`平台状态已被其他会话更新（当前版本 ${currentRevision}），请刷新后重试`);
  }
}

export class CaseTransitionError extends Error {
  statusCode = 409;
  constructor(caseId: string, from: string, to: string) {
    super(`案件 ${caseId} 不允许从 ${from} 迁移到 ${to}`);
  }
}

export type PersistedStateInput = {
  revision: number;
  cases: JsonObject[];
  audit: JsonObject[];
  ruleHistory: Record<string, JsonObject[]>;
  riskDrafts: Record<string, unknown>;
  ruleCode: Record<string, string>;
  ingest: Record<string, JsonObject>;
  mcp: Record<string, JsonObject>;
  controlRuns: Record<string, JsonObject>;
  settings: JsonObject;
};

function object(value: unknown): JsonObject {
  return value && typeof value === "object" && !Array.isArray(value) ? value as JsonObject : {};
}

function arrayOfObjects(value: unknown): JsonObject[] {
  return Array.isArray(value) ? value.map(object).filter((row) => Object.keys(row).length > 0) : [];
}

function boundedRecord(value: unknown, label: string, max = 2_000): Record<string, JsonObject> {
  const entries = Object.entries(object(value));
  if (entries.length > max) throw Object.assign(new Error(`${label} 数量超过上限 ${max}`), { statusCode: 413 });
  for (const [id] of entries) {
    if (!ID_PATTERN.test(id)) throw Object.assign(new Error(`${label} 包含非法 ID: ${id}`), { statusCode: 400 });
  }
  return Object.fromEntries(entries.map(([id, row]) => [id, object(row)]));
}

export function validatePersistedState(value: unknown): PersistedStateInput {
  const body = object(value);
  for (const key of ["cases", "audit"]) {
    if (!Array.isArray(body[key]) || body[key].some(row => !Object.keys(object(row)).length))
      throw Object.assign(new Error(`快照字段 ${key} 必须为记录数组`), { statusCode: 400 });
  }
  for (const key of ["ruleHistory", "riskDrafts", "ruleCode", "ingest", "mcp", "controlRuns", "settings"]) {
    if (!body[key] || typeof body[key] !== "object" || Array.isArray(body[key]))
      throw Object.assign(new Error(`快照字段 ${key} 必须为对象`), { statusCode: 400 });
  }
  if (Object.values(object(body.ruleHistory)).some(rows => !Array.isArray(rows) || rows.some(row => !Object.keys(object(row)).length)))
    throw Object.assign(new Error("规则历史格式无效"), { statusCode: 400 });
  const historyRaw = object(body.ruleHistory);
  const cases = arrayOfObjects(body.cases);
  if (cases.length > 10_000) throw Object.assign(new Error("案件数量超过单次同步上限"), { statusCode: 413 });
  const ids = new Set<string>();
  for (const row of cases) {
    const id = String(row.id ?? "");
    if (!ID_PATTERN.test(id)) throw Object.assign(new Error(`案件 ID 非法: ${id || "(空)"}`), { statusCode: 400 });
    if (ids.has(id)) throw Object.assign(new Error(`案件 ID 重复: ${id}`), { statusCode: 400 });
    ids.add(id);
    if (!CASE_STATUSES.has(String(row.status))) throw Object.assign(new Error(`案件 ${id} 状态非法`), { statusCode: 400 });
    if (!SEVERITIES.has(String(row.severity))) throw Object.assign(new Error(`案件 ${id} 严重级别非法`), { statusCode: 400 });
    if (!String(row.title ?? "").trim()) throw Object.assign(new Error(`案件 ${id} 标题为空`), { statusCode: 400 });
  }
  const revision = Number(body.revision);
  if (!Number.isSafeInteger(revision) || revision < 0)
    throw Object.assign(new Error("缺少有效的平台状态版本"), { statusCode: 400 });
  return {
    revision,
    cases,
    audit: arrayOfObjects(body.audit).slice(0, 2_000),
    ruleHistory: Object.fromEntries(
      Object.entries(historyRaw).map(([id, rows]) => [id, arrayOfObjects(rows).slice(0, 100)]),
    ),
    riskDrafts: object(body.riskDrafts),
    ruleCode: object(body.ruleCode) as Record<string, string>,
    ingest: boundedRecord(body.ingest, "数据源"),
    mcp: boundedRecord(body.mcp, "MCP 服务"),
    controlRuns: boundedRecord(body.controlRuns, "控制执行记录", 10_000),
    settings: object(body.settings),
  };
}

async function deleteMissing(client: PoolClient, table: string, column: string, ids: string[]) {
  await client.query(`DELETE FROM ${table} WHERE NOT (${column} = ANY($1::text[]))`, [ids]);
}

async function upsertCases(client: PoolClient, rows: JsonObject[]) {
  for (const [position, row] of rows.entries()) {
    const id = String(row.id ?? "");
    if (!id) continue;
    await client.query(
      `INSERT INTO cases(id, status, severity, title, position, payload, updated_at)
       VALUES ($1,$2,$3,$4,$5,$6,now())
       ON CONFLICT (id) DO UPDATE SET
         status=excluded.status, severity=excluded.severity, title=excluded.title,
         position=excluded.position, payload=excluded.payload, updated_at=now()`,
      [id, String(row.status ?? "queued"), String(row.severity ?? "medium"), String(row.title ?? id), position, row],
    );
  }
}

async function upsertRuleRevisions(client: PoolClient, history: Record<string, JsonObject[]>) {
  for (const [ruleId, revisions] of Object.entries(history)) {
    for (const [position, revision] of revisions.entries()) {
      const key = stableKey({ ruleId, revision });
      await client.query(
        `INSERT INTO rule_revisions(revision_key, rule_id, version, position, payload)
         VALUES ($1,$2,$3,$4,$5)
         ON CONFLICT (revision_key) DO UPDATE SET position=excluded.position, payload=excluded.payload`,
        [key, ruleId, String(revision.ver ?? "unknown"), position, revision],
      );
    }
  }
}

async function upsertDataSources(client: PoolClient, rows: Record<string, JsonObject>) {
  for (const [id, row] of Object.entries(rows)) {
    await client.query(
      `INSERT INTO data_sources(id, name, kind, endpoint, dataset, auth_mode, payload, updated_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7,now())
       ON CONFLICT (id) DO UPDATE SET
         name=excluded.name, kind=excluded.kind, endpoint=excluded.endpoint,
         dataset=excluded.dataset, auth_mode=excluded.auth_mode,
         payload=excluded.payload, updated_at=now()`,
      [id, String(row.name ?? id), String(row.kind ?? ""), String(row.endpoint ?? ""), String(row.dataset ?? ""), String(row.auth ?? ""), row],
    );
  }
}

async function upsertMcp(client: PoolClient, rows: Record<string, JsonObject>) {
  for (const [id, row] of Object.entries(rows)) {
    await client.query(
      `INSERT INTO mcp_servers(id, endpoint, enabled, payload, updated_at)
       VALUES ($1,$2,$3,$4,now())
       ON CONFLICT (id) DO UPDATE SET
         endpoint=excluded.endpoint, enabled=excluded.enabled,
         payload=excluded.payload, updated_at=now()`,
      [id, String(row.endpoint ?? ""), row.enabled !== false, row],
    );
  }
}

async function upsertAudit(client: PoolClient, rows: JsonObject[]) {
  for (const [position, row] of rows.entries()) {
    const key = stableKey(row);
    await client.query(
      `INSERT INTO audit_events(event_key, occurred_at, actor, action, position, payload)
       VALUES ($1,$2,$3,$4,$5,$6)
       ON CONFLICT (event_key) DO NOTHING`,
      [key, String(row.ts ?? ""), String(row.actor ?? ""), String(row.action ?? ""), position, row],
    );
  }
}

async function upsertControlRuns(client: PoolClient, rows: Record<string, JsonObject>) {
  for (const [caseId, row] of Object.entries(rows)) {
    await client.query(
      `INSERT INTO control_runs(case_id, ok, payload, updated_at)
       VALUES ($1,$2,$3,now())
       ON CONFLICT (case_id) DO UPDATE SET ok=excluded.ok, payload=excluded.payload, updated_at=now()`,
      [caseId, row.ok === true, row],
    );
  }
}

export async function saveState(state: PersistedStateInput) {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const locked = await client.query<{ revision: string }>(
      "SELECT revision::text FROM platform_state_meta WHERE singleton=true FOR UPDATE",
    );
    const currentRevision = Number(locked.rows[0]?.revision ?? 0);
    if (currentRevision !== state.revision) throw new StateConflictError(currentRevision);
    const existing = await client.query<{ id: string; status: string }>("SELECT id, status FROM cases FOR UPDATE");
    const previousStatus = new Map(existing.rows.map((row) => [row.id, row.status]));
    for (const row of state.cases) {
      const id = String(row.id);
      const from = previousStatus.get(id);
      const to = String(row.status) as WorkflowCaseStatus;
      if (from && !canTransitionCase(from as WorkflowCaseStatus, to)) throw new CaseTransitionError(id, from, to);
    }
    await upsertCases(client, state.cases);
    await upsertRuleRevisions(client, state.ruleHistory);
    await upsertDataSources(client, state.ingest);
    await upsertMcp(client, state.mcp);
    await upsertAudit(client, state.audit);
    await upsertControlRuns(client, state.controlRuns);
    await deleteMissing(client, "cases", "id", state.cases.map((row) => String(row.id)));
    await deleteMissing(client, "data_sources", "id", Object.keys(state.ingest));
    await deleteMissing(client, "mcp_servers", "id", Object.keys(state.mcp));
    await deleteMissing(client, "control_runs", "case_id", Object.keys(state.controlRuns));
    const revisionKeys = Object.entries(state.ruleHistory).flatMap(([ruleId, revisions]) =>
      revisions.map((revision) => stableKey({ ruleId, revision })),
    );
    await deleteMissing(client, "rule_revisions", "revision_key", revisionKeys);
    await client.query(
      `INSERT INTO platform_settings(key, payload, updated_at)
       VALUES ('app',$1,now())
       ON CONFLICT (key) DO UPDATE SET payload=excluded.payload, updated_at=now()`,
      [{ ...state.settings, riskDrafts: state.riskDrafts, ruleCode: state.ruleCode }],
    );
    const nextRevision = currentRevision + 1;
    for (const row of state.cases) {
      const id = String(row.id);
      const from = previousStatus.get(id) ?? null;
      const to = String(row.status);
      if (from === to) continue;
      await client.query(
        `INSERT INTO case_status_history(case_id, from_status, to_status, state_revision)
         VALUES ($1,$2,$3,$4) ON CONFLICT (case_id, state_revision) DO NOTHING`,
        [id, from, to, nextRevision],
      );
    }
    await client.query(
      "UPDATE platform_state_meta SET revision=$1, updated_at=now() WHERE singleton=true",
      [nextRevision],
    );
    await client.query("COMMIT");
    return nextRevision;
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

export async function loadState() {
  const [cases, revisions, sources, mcp, audit, controls, settings, meta] = await Promise.all([
    pool.query("SELECT payload FROM cases ORDER BY position, updated_at"),
    pool.query("SELECT rule_id, payload FROM rule_revisions ORDER BY rule_id, position, created_at DESC"),
    pool.query("SELECT id, payload FROM data_sources ORDER BY id"),
    pool.query("SELECT id, payload FROM mcp_servers ORDER BY id"),
    pool.query("SELECT payload FROM audit_events ORDER BY position, created_at DESC LIMIT 2000"),
    pool.query("SELECT case_id, payload FROM control_runs ORDER BY updated_at DESC"),
    pool.query("SELECT payload FROM platform_settings WHERE key='app'"),
    pool.query<{ revision: string }>("SELECT revision::text FROM platform_state_meta WHERE singleton=true"),
  ]);
  const app = object(settings.rows[0]?.payload);
  const ruleHistory: Record<string, JsonObject[]> = {};
  for (const row of revisions.rows) {
    (ruleHistory[row.rule_id] ??= []).push(object(row.payload));
  }
  const keyed = (rows: Array<{ id?: string; case_id?: string; payload: unknown }>, key: "id" | "case_id") =>
    Object.fromEntries(rows.map((row) => [String(row[key]), object(row.payload)]));
  const initialized =
    (cases.rowCount ?? 0) > 0 || (sources.rowCount ?? 0) > 0 || (settings.rowCount ?? 0) > 0;
  return {
    revision: Number(meta.rows[0]?.revision ?? 0),
    initialized,
    state: initialized
      ? {
          cases: cases.rows.map((row) => object(row.payload)),
          audit: audit.rows.map((row) => object(row.payload)),
          ruleHistory,
          riskDrafts: object(app.riskDrafts),
          ruleCode: object(app.ruleCode),
          ingest: keyed(sources.rows, "id"),
          mcp: keyed(mcp.rows, "id"),
          controlRuns: keyed(controls.rows, "case_id"),
          ...object(app.state),
        }
      : null,
  };
}

