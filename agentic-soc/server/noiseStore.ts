import type { PoolClient } from "pg";
import { pool } from "./db.js";
import { runNoiseSimulation, type AlertRow, type IntentEvent, type LogRow, type NoiseRun } from "../src/noiseReduction.js";

const SIM_REVISION = 2;

type RunRow = {
  seed: number;
  day: string;
  semantic_adapter: NoiseRun["semanticAdapter"];
  semantic_note: string;
  log_count: number;
  benign_skipped: number;
  static_alerts: number;
  suppressed: number;
  funnel: NoiseRun["funnel"];
  rule_drops: NoiseRun["ruleDrops"];
  routes: NoiseRun["routes"];
};

function chunk<T>(rows: T[], size: number) {
  const out: T[][] = [];
  for (let i = 0; i < rows.length; i += size) out.push(rows.slice(i, i + size));
  return out;
}

async function insertLogs(client: PoolClient, seed: number, rows: LogRow[]) {
  for (const [offset, part] of chunk(rows, 400).entries()) {
    const base = offset * 400;
    await client.query(
      `INSERT INTO sim_logs(seed, id, at, family, line, src, asset, account, alert_id, rule_id, verdict, position)
       SELECT $1, id, at, family, line, src, asset, account, alert_id, rule_id, verdict, position
       FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[], $9::text[], $10::text[], $11::text[], $12::int[])
         AS row(id, at, family, line, src, asset, account, alert_id, rule_id, verdict, position)`,
      [
        seed,
        part.map((row) => row.id),
        part.map((row) => row.at),
        part.map((row) => row.family),
        part.map((row) => row.line),
        part.map((row) => row.src),
        part.map((row) => row.asset),
        part.map((row) => row.account),
        part.map((row) => row.alertId),
        part.map((row) => row.ruleId),
        part.map((row) => row.verdict),
        part.map((_, index) => base + index),
      ],
    );
  }
}

async function insertAlerts(client: PoolClient, seed: number, rows: AlertRow[]) {
  for (const [offset, part] of chunk(rows, 400).entries()) {
    const base = offset * 400;
    await client.query(
      `INSERT INTO sim_alerts(
         seed, id, at, log_id, line, family, rule_id, src, asset, account, outcome, fingerprint,
         layer1, intent_id, intent_title, semantic, note, position
       )
       SELECT $1, id, at, log_id, line, family, rule_id, src, asset, account, outcome, fingerprint,
              layer1, intent_id, intent_title, semantic, note, position
       FROM unnest(
         $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[], $9::text[], $10::text[],
         $11::text[], $12::text[], $13::text[], $14::text[], $15::text[], $16::text[], $17::text[], $18::int[]
       ) AS row(
         id, at, log_id, line, family, rule_id, src, asset, account, outcome, fingerprint,
         layer1, intent_id, intent_title, semantic, note, position
       )`,
      [
        seed,
        part.map((row) => row.id),
        part.map((row) => row.at),
        part.map((row) => row.logId),
        part.map((row) => row.line),
        part.map((row) => row.family),
        part.map((row) => row.ruleId),
        part.map((row) => row.src),
        part.map((row) => row.asset),
        part.map((row) => row.account),
        part.map((row) => row.outcome),
        part.map((row) => row.fingerprint),
        part.map((row) => row.layer1),
        part.map((row) => row.intentId),
        part.map((row) => row.intentTitle),
        part.map((row) => row.semantic),
        part.map((row) => row.note),
        part.map((_, index) => base + index),
      ],
    );
  }
}

async function insertEvents(client: PoolClient, seed: number, rows: IntentEvent[]) {
  for (const [offset, part] of chunk(rows, 200).entries()) {
    const base = offset * 200;
    await client.query(
      `INSERT INTO sim_events(
         seed, id, title, family, src, asset, account, alerts, first_at, last_at, hour, priority, keep,
         why, suggestion, route, alert_ids, hits, group_key, group_by, window_sec, extended, segments, span_sec, rule_id, position
       )
       SELECT $1, id, title, family, src, asset, account, alerts, first_at, last_at, hour, priority, keep,
              why, suggestion, route, alert_ids::jsonb, hits, group_key, group_by, window_sec, extended, segments, span_sec, rule_id, position
       FROM unnest(
         $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::int[], $9::text[], $10::text[],
         $11::int[], $12::text[], $13::bool[], $14::text[], $15::text[], $16::text[], $17::text[], $18::int[],
         $19::text[], $20::text[], $21::int[], $22::bool[], $23::int[], $24::int[], $25::text[], $26::int[]
       ) AS row(
         id, title, family, src, asset, account, alerts, first_at, last_at, hour, priority, keep,
         why, suggestion, route, alert_ids, hits, group_key, group_by, window_sec, extended, segments, span_sec, rule_id, position
       )`,
      [
        seed,
        part.map((row) => row.id),
        part.map((row) => row.title),
        part.map((row) => row.family),
        part.map((row) => row.src),
        part.map((row) => row.asset),
        part.map((row) => row.account),
        part.map((row) => row.alerts),
        part.map((row) => row.first),
        part.map((row) => row.last),
        part.map((row) => row.hour),
        part.map((row) => row.priority),
        part.map((row) => row.keep),
        part.map((row) => row.why),
        part.map((row) => row.suggestion),
        part.map((row) => row.route),
        part.map((row) => JSON.stringify(row.alertIds)),
        part.map((row) => row.hits),
        part.map((row) => row.groupKey),
        part.map((row) => row.groupBy),
        part.map((row) => row.windowSec),
        part.map((row) => row.extended),
        part.map((row) => row.segments),
        part.map((row) => row.spanSec),
        part.map((row) => row.ruleId),
        part.map((_, index) => base + index),
      ],
    );
  }
}

export async function saveNoiseRun(run: NoiseRun) {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query(
      `INSERT INTO sim_runs(
         seed, day, semantic_adapter, semantic_note, log_count, benign_skipped, static_alerts, suppressed,
         funnel, rule_drops, routes, revision, updated_at
       )
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,now())
       ON CONFLICT (seed) DO UPDATE SET
         day=excluded.day, semantic_adapter=excluded.semantic_adapter, semantic_note=excluded.semantic_note,
         log_count=excluded.log_count, benign_skipped=excluded.benign_skipped, static_alerts=excluded.static_alerts,
         suppressed=excluded.suppressed, funnel=excluded.funnel, rule_drops=excluded.rule_drops,
         routes=excluded.routes, revision=excluded.revision, updated_at=now()`,
      [
        run.seed,
        run.day,
        run.semanticAdapter,
        run.semanticNote,
        run.logs,
        run.benignSkipped,
        run.staticAlerts,
        run.suppressed,
        JSON.stringify(run.funnel),
        JSON.stringify(run.ruleDrops),
        JSON.stringify(run.routes),
        SIM_REVISION,
      ],
    );
    await client.query("DELETE FROM sim_logs WHERE seed=$1", [run.seed]);
    await client.query("DELETE FROM sim_alerts WHERE seed=$1", [run.seed]);
    await client.query("DELETE FROM sim_events WHERE seed=$1", [run.seed]);
    await insertLogs(client, run.seed, run.logsDetail);
    await insertAlerts(client, run.seed, run.alertsDetail);
    await insertEvents(client, run.seed, run.events);
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

function asLogs(rows: Array<Record<string, unknown>>): LogRow[] {
  return rows.map((row) => ({
    id: String(row.id),
    at: String(row.at),
    family: String(row.family) as LogRow["family"],
    line: String(row.line),
    src: String(row.src),
    asset: String(row.asset),
    account: String(row.account),
    alertId: row.alert_id == null ? null : String(row.alert_id),
    ruleId: row.rule_id == null ? null : String(row.rule_id),
    verdict: String(row.verdict) as LogRow["verdict"],
  }));
}

function asAlerts(rows: Array<Record<string, unknown>>): AlertRow[] {
  return rows.map((row) => ({
    id: String(row.id),
    at: String(row.at),
    logId: String(row.log_id),
    line: String(row.line),
    family: String(row.family) as AlertRow["family"],
    ruleId: String(row.rule_id),
    src: String(row.src),
    asset: String(row.asset),
    account: String(row.account),
    outcome: String(row.outcome),
    fingerprint: String(row.fingerprint),
    layer1: String(row.layer1) as AlertRow["layer1"],
    intentId: row.intent_id == null ? null : String(row.intent_id),
    intentTitle: row.intent_title == null ? null : String(row.intent_title),
    semantic: String(row.semantic) as AlertRow["semantic"],
    note: String(row.note),
  }));
}

function asEvents(rows: Array<Record<string, unknown>>): IntentEvent[] {
  return rows.map((row) => ({
    id: String(row.id),
    title: String(row.title),
    family: String(row.family) as IntentEvent["family"],
    src: String(row.src),
    asset: String(row.asset),
    account: String(row.account),
    alerts: Number(row.alerts),
    first: String(row.first_at),
    last: String(row.last_at),
    hour: Number(row.hour),
    priority: String(row.priority) as IntentEvent["priority"],
    keep: row.keep === true,
    why: String(row.why),
    suggestion: String(row.suggestion),
    route: String(row.route),
    alertIds: Array.isArray(row.alert_ids) ? row.alert_ids.map(String) : [],
    hits: Number(row.hits),
    groupKey: String(row.group_key),
    groupBy: String(row.group_by),
    windowSec: Number(row.window_sec),
    extended: row.extended === true,
    segments: Number(row.segments),
    spanSec: Number(row.span_sec),
    ruleId: String(row.rule_id),
  }));
}

export async function loadNoiseRun(seed: number): Promise<NoiseRun | null> {
  const head = await pool.query<RunRow>("SELECT * FROM sim_runs WHERE seed=$1", [seed]);
  const run = head.rows[0];
  if (!run) return null;
  const [logs, alerts, events] = await Promise.all([
    pool.query("SELECT * FROM sim_logs WHERE seed=$1 ORDER BY position, id", [seed]),
    pool.query("SELECT * FROM sim_alerts WHERE seed=$1 ORDER BY position, id", [seed]),
    pool.query("SELECT * FROM sim_events WHERE seed=$1 ORDER BY position, id", [seed]),
  ]);
  return {
    day: run.day,
    seed: run.seed,
    semanticAdapter: run.semantic_adapter,
    semanticNote: run.semantic_note,
    logs: run.log_count,
    benignSkipped: run.benign_skipped,
    staticAlerts: run.static_alerts,
    funnel: run.funnel,
    ruleDrops: run.rule_drops,
    routes: run.routes,
    logsDetail: asLogs(logs.rows),
    alertsDetail: asAlerts(alerts.rows),
    events: asEvents(events.rows),
    suppressed: run.suppressed,
  };
}

export async function ensureNoiseRun(seed = 1) {
  const head = await pool.query<{ revision: number }>("SELECT revision FROM sim_runs WHERE seed=$1", [seed]);
  if (head.rows[0]?.revision === SIM_REVISION) {
    const stored = await loadNoiseRun(seed);
    if (stored && stored.logsDetail.length > 0) return stored;
  }
  const run = runNoiseSimulation(seed);
  await saveNoiseRun(run);
  return run;
}
