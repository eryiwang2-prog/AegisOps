import { createHash, randomUUID } from "node:crypto";
import type { FastifyInstance, FastifyRequest } from "fastify";
import type { PoolClient } from "pg";
import { requestIdentity, requireRole } from "./auth.js";
import { pool } from "./db.js";

type Json = Record<string, unknown>;

function record(value: unknown): Json {
  return value && typeof value === "object" && !Array.isArray(value) ? value as Json : {};
}

function text(value: unknown, label: string, max = 256) {
  const result = String(value ?? "").trim();
  if (!result || result.length > max) throw Object.assign(new Error(`${label} 无效`), { statusCode: 400 });
  return result;
}

function iso(value: unknown, label: string) {
  const result = new Date(String(value ?? ""));
  if (!Number.isFinite(result.getTime())) throw Object.assign(new Error(`${label} 不是有效时间`), { statusCode: 400 });
  return result.toISOString();
}

function hash(value: unknown) {
  return createHash("sha256").update(JSON.stringify(value)).digest("hex");
}

function ocsfEvent(value: unknown) {
  const event = record(value);
  const required = ["class_uid", "category_uid", "activity_id", "type_uid", "severity_id"] as const;
  for (const key of required) {
    if (!Number.isInteger(event[key]) || Number(event[key]) < 0) throw new Error(`OCSF 缺少整数 ${key}`);
  }
  if (!Object.keys(record(event.metadata)).length) throw new Error("OCSF 缺少 metadata");
  const eventTime = iso(event.time, "OCSF time");
  return { event, eventTime, eventHash: hash(event) };
}

function tenant(request: FastifyRequest, requested: unknown) {
  const identity = requestIdentity(request);
  const target = requested ? String(requested) : identity.tenantId;
  if (target !== identity.tenantId && !identity.roles.includes("soc.lead")) {
    throw Object.assign(new Error("禁止写入其他租户"), { statusCode: 403 });
  }
  return { identity, target };
}

const RULE_NEXT: Record<string, string[]> = {
  draft: ["validating", "disabled"],
  validating: ["draft", "test"],
  test: ["draft", "canary"],
  canary: ["draft", "prod", "disabled"],
  prod: ["disabled", "deprecated"],
  disabled: ["canary", "deprecated"],
  deprecated: [],
};

function validateSigma(content: Json, correlationType: string | null) {
  if (!content.title) throw new Error("Sigma 规则缺少 title");
  if (correlationType) {
    const correlation = record(content.correlation);
    if (String(correlation.type ?? "") !== correlationType) throw new Error("Sigma correlation.type 与元数据不一致");
    if (!Array.isArray(correlation.rules) || correlation.rules.length === 0) throw new Error("Sigma correlation 缺少 rules");
    if (!correlation.timespan) throw new Error("Sigma correlation 缺少 timespan");
    if (!["temporal", "temporal_ordered"].includes(correlationType) && !Object.keys(record(correlation.condition)).length)
      throw new Error("Sigma correlation 缺少 condition");
  } else if (!content.detection) {
    throw new Error("Sigma 单事件规则缺少 detection");
  }
}

async function transaction<T>(fn: (client: PoolClient) => Promise<T>) {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const result = await fn(client);
    await client.query("COMMIT");
    return result;
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

export async function registerSocPlatformRoutes(app: FastifyInstance) {
  app.post("/api/v1/data-sources/register", async (request) => {
    const identity = requestIdentity(request);
    requireRole(identity, "soc.lead", "detection.eng");
    const body = record(request.body);
    const id = text(body.id, "source id", 128);
    const name = text(body.name ?? id, "source name", 256);
    const kind = text(body.kind ?? "http", "source kind", 64);
    const endpoint = text(body.endpoint ?? "internal://log-simulator", "source endpoint", 512);
    const dataset = text(body.dataset ?? id, "source dataset", 256);
    const authMode = text(body.authMode ?? "service-identity", "source auth mode", 64);
    const payload = { ...body, id, name, kind, endpoint, dataset, auth: authMode, managedBy: identity.actor };
    await pool.query(
      `INSERT INTO data_sources(id,name,kind,endpoint,dataset,auth_mode,payload,updated_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7,now())
       ON CONFLICT(id) DO UPDATE SET name=excluded.name,kind=excluded.kind,endpoint=excluded.endpoint,
         dataset=excluded.dataset,auth_mode=excluded.auth_mode,payload=excluded.payload,updated_at=now()`,
      [id, name, kind, endpoint, dataset, authMode, payload],
    );
    return { id, registered: true };
  });

  app.post("/api/v1/cases", async (request, reply) => {
    const identity = requestIdentity(request);
    requireRole(identity, "soc.analyst", "soc.lead");
    const body = record(request.body);
    const severity = text(body.severity, "severity");
    if (!["critical","high","medium","low"].includes(severity)) return reply.code(400).send({ error: "严重等级无效" });
    const item = { id: randomUUID(), tenantFrom: identity.tenantId, title: text(body.title,"title"), severity, status: "queued", createdBy: identity.actor };
    await pool.query("INSERT INTO cases(id,title,severity,status,payload) VALUES ($1,$2,$3,$4,$5)", [item.id,item.title,severity,item.status,item]);
    return reply.code(201).send(item);
  });
  app.post("/api/v1/ingestion/batches", async (request) => {
    const body = record(request.body);
    const { target: tenantId } = tenant(request, body.tenantId);
    const sourceId = text(body.sourceId, "sourceId", 128);
    const partitionKey = text(body.partitionKey ?? "default", "partitionKey", 128);
    const cursorValue = text(body.cursor, "cursor", 512);
    const events = Array.isArray(body.events) ? body.events : [];
    if (events.length === 0 || events.length > 1_000) throw Object.assign(new Error("events 必须为 1–1000 条"), { statusCode: 400 });
    const batchId = String(body.batchId ?? randomUUID());
    return transaction(async (client) => {
      const source = await client.query("SELECT 1 FROM data_sources WHERE id=$1", [sourceId]);
      if (!source.rowCount) throw Object.assign(new Error(`数据源不存在: ${sourceId}`), { statusCode: 404 });
      await client.query(
        `INSERT INTO ingestion_batches(id,source_id,tenant_id,partition_key,cursor_value,status)
         VALUES ($1,$2,$3,$4,$5,'processing')`,
        [batchId, sourceId, tenantId, partitionKey, cursorValue],
      );
      let accepted = 0;
      let rejected = 0;
      let lastEventMs: number | null = null;
      for (const raw of events) {
        try {
          const parsed = ocsfEvent(raw);
          const eventId = String(record(parsed.event.metadata).uid ?? parsed.eventHash);
          const inserted = await client.query(
            `INSERT INTO normalized_event_refs(event_id,batch_id,source_id,tenant_id,class_uid,category_uid,activity_id,type_uid,severity_id,event_time,event_hash,payload)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) ON CONFLICT (event_hash) DO NOTHING`,
            [eventId, batchId, sourceId, tenantId, parsed.event.class_uid, parsed.event.category_uid, parsed.event.activity_id,
              parsed.event.type_uid, parsed.event.severity_id, parsed.eventTime, parsed.eventHash, parsed.event],
          );
          if (inserted.rowCount) accepted += 1;
          const eventMs = Date.parse(parsed.eventTime);
          lastEventMs = lastEventMs == null ? eventMs : Math.max(lastEventMs, eventMs);
        } catch (error) {
          rejected += 1;
          await client.query(
            "INSERT INTO ingestion_dead_letters(batch_id,source_id,reason,payload) VALUES ($1,$2,$3,$4)",
            [batchId, sourceId, error instanceof Error ? error.message : "OCSF 校验失败", record(raw)],
          );
        }
      }
      const status = rejected === 0 ? "completed" : accepted > 0 ? "partial" : "failed";
      await client.query(
        `UPDATE ingestion_batches SET status=$2,accepted_count=$3,rejected_count=$4,completed_at=now() WHERE id=$1`,
        [batchId, status, accepted, rejected],
      );
      await client.query(
        `INSERT INTO ingestion_checkpoints(source_id,partition_key,cursor_value,watermark,last_event_at,accepted_count,rejected_count)
         VALUES ($1,$2,$3,$4,$5,$6,$7)
         ON CONFLICT(source_id,partition_key) DO UPDATE SET cursor_value=excluded.cursor_value,watermark=excluded.watermark,
           last_event_at=excluded.last_event_at,last_success_at=now(),accepted_count=ingestion_checkpoints.accepted_count+excluded.accepted_count,
           rejected_count=ingestion_checkpoints.rejected_count+excluded.rejected_count`,
        [sourceId, partitionKey, cursorValue, body.watermark ? iso(body.watermark, "watermark") : null,
          lastEventMs == null ? null : new Date(lastEventMs).toISOString(), accepted, rejected],
      );
      return { batchId, status, accepted, rejected, deduplicated: events.length - accepted - rejected };
    });
  });

  app.get("/api/v1/ingestion/health", async (request) => {
    requestIdentity(request);
    const result = await pool.query(
      `SELECT source_id,partition_key,cursor_value,watermark,last_event_at,last_success_at,accepted_count,rejected_count
       FROM ingestion_checkpoints ORDER BY source_id,partition_key`,
    );
    return { checkpoints: result.rows };
  });

  app.post("/api/v1/rules/revisions", async (request) => {
    const body = record(request.body);
    const identity = requestIdentity(request);
    requireRole(identity, "detection.eng", "soc.lead");
    const ruleId = text(body.ruleId, "ruleId", 128);
    const revisionId = String(body.revisionId ?? randomUUID());
    const format = body.format === "sigma" ? "sigma" : "native";
    const correlationType = body.correlationType ? String(body.correlationType) : null;
    const content = record(body.content);
    if (format === "sigma") validateSigma(content, correlationType);
    await transaction(async (client) => {
      await client.query(
        `INSERT INTO detection_rules_v2(id,name,owner) VALUES ($1,$2,$3)
         ON CONFLICT(id) DO UPDATE SET name=excluded.name,updated_at=now()`,
        [ruleId, text(body.name, "name"), identity.actor],
      );
      await client.query(
        `INSERT INTO detection_rule_revisions_v2(id,rule_id,version,state,format,correlation_type,content,created_by)
         VALUES ($1,$2,$3,'draft',$4,$5,$6,$7)`,
        [revisionId, ruleId, text(body.version, "version", 64), format, correlationType, content, identity.actor],
      );
    });
    return { ruleId, revisionId, state: "draft" };
  });

  app.post("/api/v1/rules/revisions/:id/transition", async (request) => {
    const identity = requestIdentity(request);
    requireRole(identity, "detection.eng", "soc.lead");
    const id = text(record(request.params).id, "revision id", 128);
    const body = record(request.body);
    const target = text(body.state, "state", 32);
    return transaction(async (client) => {
      const found = await client.query<{ rule_id: string; state: string; test_result: unknown }>(
        "SELECT rule_id,state,test_result FROM detection_rule_revisions_v2 WHERE id=$1 FOR UPDATE", [id],
      );
      if (!found.rowCount) throw Object.assign(new Error("规则版本不存在"), { statusCode: 404 });
      const current = found.rows[0];
      if (!RULE_NEXT[current.state]?.includes(target)) throw Object.assign(new Error(`规则不允许从 ${current.state} 迁移到 ${target}`), { statusCode: 409 });
      const testResult = body.testResult ?? current.test_result;
      if (["canary", "prod"].includes(target) && !record(testResult).passed) throw Object.assign(new Error("进入 canary/prod 前必须有通过的测试结果"), { statusCode: 409 });
      if (target === "prod" && !identity.roles.includes("soc.lead")) throw Object.assign(new Error("发布生产规则需要 soc.lead"), { statusCode: 403 });
      await client.query(
        "UPDATE detection_rule_revisions_v2 SET state=$2,test_result=$3,approved_by=CASE WHEN $2='prod' THEN $4 ELSE approved_by END WHERE id=$1",
        [id, target, testResult ?? null, identity.actor],
      );
      if (target === "prod") await client.query("UPDATE detection_rules_v2 SET active_revision_id=$2,updated_at=now() WHERE id=$1", [current.rule_id, id]);
      return { revisionId: id, from: current.state, state: target };
    });
  });

  app.post("/api/v1/detections/runs", async (request) => {
    const body = record(request.body);
    const { identity, target: tenantId } = tenant(request, body.tenantId);
    requireRole(identity,"soc.analyst","soc.lead","detection.eng");
    const runId = String(body.id ?? randomUUID());
    const revisionId = text(body.ruleRevisionId, "ruleRevisionId", 128);
    const sourceId = text(body.sourceId, "sourceId", 128);
    const alerts = Array.isArray(body.alerts) ? body.alerts.map(record) : [];
    if (alerts.length > 2_000) throw Object.assign(new Error("单次检测命中超过 2000 条"), { statusCode: 413 });
    return transaction(async (client) => {
      const revision = await client.query<{ state: string }>("SELECT state FROM detection_rule_revisions_v2 WHERE id=$1", [revisionId]);
      if (!revision.rowCount || !["canary", "prod"].includes(revision.rows[0].state))
        throw Object.assign(new Error("检测只能使用 canary/prod 规则版本"), { statusCode: 409 });
      await client.query(
        `INSERT INTO detection_runs(id,rule_revision_id,source_id,tenant_id,window_start,window_end,watermark,status,input_count,match_count,started_at,completed_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,'completed',$8,$9,now(),now())`,
        [runId, revisionId, sourceId, tenantId, iso(body.windowStart, "windowStart"), iso(body.windowEnd, "windowEnd"),
          body.watermark ? iso(body.watermark, "watermark") : null, Number(body.inputCount ?? 0), alerts.length],
      );
      const eventIds = new Set<string>();
      for (const item of alerts) {
        const fingerprint = text(item.fingerprint, "alert fingerprint", 256);
        const severity = text(item.severity, "alert severity", 16);
        if (!["critical", "high", "medium", "low"].includes(severity)) throw new Error("alert severity 非法");
        const firstSeen = iso(item.firstSeenAt, "firstSeenAt");
        const lastSeen = iso(item.lastSeenAt ?? item.firstSeenAt, "lastSeenAt");
        const alertId = String(item.id ?? `ALT-${hash({ tenantId, revisionId, fingerprint }).slice(0, 24)}`);
        const saved = await client.query<{ id: string }>(
          `INSERT INTO alerts_v2(id,detection_run_id,rule_revision_id,tenant_id,fingerprint,severity,title,first_seen_at,last_seen_at,hit_count,evidence_refs,status)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'new')
           ON CONFLICT(tenant_id,fingerprint,rule_revision_id) DO UPDATE SET
             detection_run_id=excluded.detection_run_id,last_seen_at=GREATEST(alerts_v2.last_seen_at,excluded.last_seen_at),
             hit_count=alerts_v2.hit_count+excluded.hit_count,evidence_refs=excluded.evidence_refs
           RETURNING id`,
          [alertId, runId, revisionId, tenantId, fingerprint, severity, text(item.title, "alert title"), firstSeen, lastSeen,
            Number(item.hitCount ?? 1), JSON.stringify(Array.isArray(item.evidenceRefs) ? item.evidenceRefs : [])],
        );
        const groupKey = text(item.groupKey ?? fingerprint, "groupKey", 256);
        const eventId = `EVT-${hash({ tenantId, groupKey }).slice(0, 24)}`;
        await client.query(
          `INSERT INTO security_events_v2(id,tenant_id,group_key,title,severity,status,first_seen_at,last_seen_at)
           VALUES ($1,$2,$3,$4,$5,'open',$6,$7)
           ON CONFLICT(tenant_id,group_key) DO UPDATE SET last_seen_at=GREATEST(security_events_v2.last_seen_at,excluded.last_seen_at),
             severity=CASE WHEN excluded.severity='critical' THEN 'critical' ELSE security_events_v2.severity END`,
          [eventId, tenantId, groupKey, text(item.eventTitle ?? item.title, "event title"), severity, firstSeen, lastSeen],
        );
        await client.query("INSERT INTO event_alert_links(event_id,alert_id) VALUES ($1,$2) ON CONFLICT DO NOTHING", [eventId, saved.rows[0].id]);
        await client.query("UPDATE alerts_v2 SET status='correlated' WHERE id=$1", [saved.rows[0].id]);
        await client.query("INSERT INTO incident_tickets(event_id) VALUES ($1) ON CONFLICT DO NOTHING",[eventId]);
        eventIds.add(eventId);
      }
      return { runId, alerts: alerts.length, events: [...eventIds] };
    });
  });

  app.get("/api/v1/incident-tickets", async request => {
    const user=requestIdentity(request);
    requireRole(user,"soc.analyst","soc.lead","auditor");
    const days=Number(record(request.query).days ?? 30);
    if (!Number.isInteger(days)||days<1||days>366) throw Object.assign(new Error("统计范围无效"),{statusCode:400});
    const result=await pool.query(`WITH cohort AS (
      SELECT e.id,CASE WHEN e.title LIKE '模拟多阶段入侵 CAM-%' THEN 'Web 服务器遭入侵并发生提权与数据外传' ELSE e.title END AS title,e.severity,e.status,e.first_seen_at,e.created_at,t.assignee,t.acknowledged_at,t.resolved_at
      FROM incident_tickets t JOIN security_events_v2 e ON e.id=t.event_id
      WHERE e.tenant_id=$1 AND e.created_at>=now()-$2::int*interval '1 day'
    ) SELECT count(*)::int AS total,count(resolved_at)::int AS resolved,count(acknowledged_at)::int AS acknowledged,
      avg(extract(epoch FROM created_at-first_seen_at)) FILTER(WHERE created_at>=first_seen_at)::float AS mttd,
      avg(extract(epoch FROM acknowledged_at-created_at))::float AS mtta,
      avg(extract(epoch FROM resolved_at-created_at))::float AS mttr,
      percentile_cont(0.9) WITHIN GROUP(ORDER BY extract(epoch FROM resolved_at-created_at)) AS p90,
      (SELECT coalesce(jsonb_agg(x),'[]') FROM (SELECT * FROM cohort ORDER BY resolved_at NULLS FIRST,created_at DESC) x) AS tickets
      FROM cohort`,[user.tenantId,days]);
    return result.rows[0];
  });
  app.get("/api/v1/incident-tickets/:id", async (request, reply) => {
    const user = requestIdentity(request);
    requireRole(user, "soc.analyst", "soc.lead", "auditor");
    const id = text(record(request.params).id, "事件 ID");
    const result = await pool.query(`SELECT e.id,CASE WHEN e.title LIKE '模拟多阶段入侵 CAM-%' THEN 'Web 服务器遭入侵并发生提权与数据外传' ELSE e.title END AS title,e.status,e.severity,e.group_key,e.first_seen_at,e.last_seen_at,e.created_at,
      t.assignee,t.acknowledged_at,t.resolved_at,t.resolution,t.judgment,t.response_action,
      COALESCE((SELECT jsonb_agg(jsonb_build_object('actor',h.actor,'action',h.action,'details',h.details,'created_at',h.created_at) ORDER BY h.id) FROM incident_ticket_history h WHERE h.event_id=e.id),'[]'::jsonb) AS history,
      COALESCE((SELECT jsonb_agg(jsonb_build_object('id',a.id,'title',a.title,'severity',a.severity,
        'first_seen_at',a.first_seen_at,'last_seen_at',a.last_seen_at,'hit_count',a.hit_count,'evidence_refs',a.evidence_refs))
        FROM event_alert_links l JOIN alerts_v2 a ON a.id=l.alert_id AND a.tenant_id=e.tenant_id WHERE l.event_id=e.id),'[]'::jsonb) AS alerts
      FROM incident_tickets t JOIN security_events_v2 e ON e.id=t.event_id WHERE e.id=$1 AND e.tenant_id=$2`, [id,user.tenantId]);
    if (!result.rowCount) return reply.code(404).send({ error: "工单不存在" });
    const detail = result.rows[0];
    const refs = [...new Set((detail.alerts as Array<{evidence_refs: unknown}>).flatMap(a => Array.isArray(a.evidence_refs) ? a.evidence_refs.filter((v): v is string => typeof v === "string") : []))];
    const evidence = await pool.query(`SELECT event_id,event_time,source_id,payload FROM normalized_event_refs
      WHERE tenant_id=$1 AND event_id=ANY($2::text[]) ORDER BY event_time,event_id`, [user.tenantId, refs]);
    return { ...detail, evidence: evidence.rows, missingEvidenceCount: refs.length-evidence.rowCount! };
  });
  app.patch("/api/v1/incident-tickets/:id", async(request,reply)=>{
    const user=requestIdentity(request);
    requireRole(user,"soc.analyst","soc.lead");
    const id=text(record(request.params).id,"事件 ID"), body=record(request.body);
    const action=String(body.action ?? "");
    if (!["claim","update","resolve"].includes(action)) return reply.code(400).send({error:"未知工单操作"});
    const claim=action==="claim";
    const judgment=claim?null:text(body.judgment,"调查判断",4000);
    const responseAction=claim?null:text(body.responseAction,"响应动作",4000);
    const resolution=action==="resolve"?text(body.resolution,"最终结论",4000):null;
    return transaction(async client=>{
      const updated=await client.query(`UPDATE incident_tickets t SET
        assignee=COALESCE(t.assignee,$3),acknowledged_at=COALESCE(t.acknowledged_at,now()),
        resolved_at=CASE WHEN $4='resolve' THEN now() ELSE t.resolved_at END,
        judgment=COALESCE($5,t.judgment),response_action=COALESCE($6,t.response_action),resolution=COALESCE($7,t.resolution)
        FROM security_events_v2 e WHERE e.id=t.event_id AND e.tenant_id=$2 AND e.id=$1
        AND t.resolved_at IS NULL AND (($4='claim' AND t.acknowledged_at IS NULL) OR
        ($4 IN ('update','resolve') AND t.acknowledged_at IS NOT NULL AND (t.assignee=$3 OR $8)))`,
        [id,user.tenantId,user.actor,action,judgment,responseAction,resolution,user.roles.includes("soc.lead")]);
      if (!updated.rowCount) throw Object.assign(new Error("工单不可操作，请刷新并检查权限"),{statusCode:409});
      await client.query("UPDATE security_events_v2 SET status=$2 WHERE id=$1",[id,action==="resolve"?"resolved":"responding"]);
      await client.query("INSERT INTO incident_ticket_history(event_id,actor,action,details) VALUES ($1,$2,$3,$4)", [id,user.actor,action,{judgment,responseAction,resolution}]);
      return {ok:true};
    });
  });

  app.post("/api/v1/investigations", async (request) => {
    const body = record(request.body);
    const { identity, target: tenantId } = tenant(request, body.tenantId);
    const id = String(body.id ?? randomUUID());
    requireRole(identity, "soc.analyst", "soc.lead");
    const inserted = await pool.query(
      `INSERT INTO investigation_runs(id,case_id,tenant_id,model_policy_version,status,created_at)
       SELECT $1,id,$3,$4,'queued',now() FROM cases WHERE id=$2 AND payload->>'tenantFrom'=$3`,
      [id, text(body.caseId, "caseId", 128), tenantId, text(body.modelPolicyVersion, "modelPolicyVersion", 128)],
    );
    if (!inserted.rowCount) throw Object.assign(new Error("案件不存在"), { statusCode: 404 });
    return { id, status: "queued", createdBy: identity.actor };
  });

  app.post("/api/v1/investigations/:id/steps", async (request) => {
    const identity = requestIdentity(request);
    const runId = text(record(request.params).id, "run id", 128);
    const body = record(request.body);
    const id = String(body.id ?? randomUUID());
    const sequence = Number(body.sequence);
    if (!Number.isSafeInteger(sequence) || sequence < 0) throw Object.assign(new Error("sequence 无效"), { statusCode: 400 });
    const inserted = await pool.query(
      `INSERT INTO agent_steps(id,run_id,agent_id,sequence,status,output_schema,input_summary,attempt)
       SELECT $1,id,$3,$4,'queued',$5,$6,$7 FROM investigation_runs WHERE id=$2 AND tenant_id=$8`,
      [id, runId, text(body.agentId, "agentId", 32), sequence, text(body.outputSchema, "outputSchema", 128), record(body.inputSummary), Number(body.attempt ?? 1), identity.tenantId],
    );
    if (!inserted.rowCount) throw Object.assign(new Error("调查运行不存在"), { statusCode: 404 });
    return { id, runId, status: "queued", requestedBy: identity.actor };
  });

  app.patch("/api/v1/investigations/:runId/steps/:stepId", async (request) => {
    const identity = requestIdentity(request);
    const params = record(request.params);
    const runId = text(params.runId, "run id", 128);
    const stepId = text(params.stepId, "step id", 128);
    const body = record(request.body);
    const status = text(body.status, "status", 32);
    if (!["running", "completed", "failed", "skipped"].includes(status)) throw Object.assign(new Error("step status 非法"), { statusCode: 400 });
    const result = await pool.query(
      `UPDATE agent_steps SET status=$3,output=$4,error=$5,
         started_at=CASE WHEN $3='running' THEN COALESCE(started_at,now()) ELSE started_at END,
         completed_at=CASE WHEN $3 IN ('completed','failed','skipped') THEN now() ELSE completed_at END
       WHERE id=$1 AND run_id=$2 AND EXISTS (SELECT 1 FROM investigation_runs WHERE id=$2 AND tenant_id=$6)`,
      [stepId, runId, status, body.output ? record(body.output) : null, body.error ? String(body.error) : null, identity.tenantId],
    );
    if (!result.rowCount) throw Object.assign(new Error("Agent step 不存在"), { statusCode: 404 });
    return { id: stepId, runId, status };
  });

  app.patch("/api/v1/investigations/:id", async (request) => {
    const identity = requestIdentity(request);
    const id = text(record(request.params).id, "run id", 128);
    const body = record(request.body);
    const status = text(body.status, "status", 32);
    if (!["running", "completed", "failed", "cancelled"].includes(status)) throw Object.assign(new Error("run status 非法"), { statusCode: 400 });
    const confidence = body.confidence == null ? null : Number(body.confidence);
    if (confidence != null && (!Number.isFinite(confidence) || confidence < 0 || confidence > 1)) throw Object.assign(new Error("confidence 必须在 0–1"), { statusCode: 400 });
    const result = await pool.query(
      `UPDATE investigation_runs SET status=$2,verdict=COALESCE($3,verdict),confidence=COALESCE($4,confidence),
         tokens=COALESCE($5,tokens),cost_yuan=COALESCE($6,cost_yuan),
         started_at=CASE WHEN $2='running' THEN COALESCE(started_at,now()) ELSE started_at END,
         completed_at=CASE WHEN $2 IN ('completed','failed','cancelled') THEN now() ELSE completed_at END
       WHERE id=$1 AND tenant_id=$7`,
      [id, status, body.verdict ? String(body.verdict) : null, confidence, body.tokens == null ? null : Number(body.tokens),
        body.costYuan == null ? null : Number(body.costYuan), identity.tenantId],
    );
    if (!result.rowCount) throw Object.assign(new Error("调查运行不存在"), { statusCode: 404 });
    return { id, status };
  });

  app.post("/api/v1/tasks", async (request) => {
    const body = record(request.body);
    const { identity, target: tenantId } = tenant(request, body.tenantId);
    const id = String(body.id ?? randomUUID());
    requireRole(identity, "soc.analyst", "soc.lead");
    const inserted = await pool.query(
      `INSERT INTO case_tasks(id,case_id,tenant_id,kind,status,priority,assignee,due_at)
       SELECT $1,id,$3,$4,'queued',$5,$6,$7 FROM cases WHERE id=$2 AND payload->>'tenantFrom'=$3`,
      [id, text(body.caseId, "caseId", 128), tenantId, text(body.kind, "kind", 64), text(body.priority, "priority", 32), body.assignee ? String(body.assignee) : null, iso(body.dueAt, "dueAt")],
    );
    if (!inserted.rowCount) throw Object.assign(new Error("案件不存在"), { statusCode: 404 });
    return { id, status: "queued", createdBy: identity.actor };
  });

  app.get("/api/v1/tasks/due", async (request) => {
    const identity = requestIdentity(request);
    const result = await pool.query(
      `SELECT * FROM case_tasks WHERE tenant_id=$1 AND status IN ('queued','claimed','blocked')
       ORDER BY due_at,priority LIMIT 500`,
      [identity.tenantId],
    );
    return { tasks: result.rows, overdue: result.rows.filter((row) => new Date(row.due_at).getTime() < Date.now()).length };
  });

  app.patch("/api/v1/tasks/:id", async (request) => {
    const identity = requestIdentity(request);
    const id = text(record(request.params).id, "task id", 128);
    const body = record(request.body);
    const status = text(body.status, "status", 32);
    if (!["claimed", "blocked", "completed", "cancelled"].includes(status)) throw Object.assign(new Error("task status 非法"), { statusCode: 400 });
    if (status === "blocked" && !body.blockedReason) throw Object.assign(new Error("阻塞任务必须填写 blockedReason"), { statusCode: 400 });
    const result = await pool.query(
      `UPDATE case_tasks SET status=$3,assignee=CASE WHEN $3='claimed' THEN $2 ELSE COALESCE(assignee,$2) END,
         claimed_at=CASE WHEN $3='claimed' THEN COALESCE(claimed_at,now()) ELSE claimed_at END,
         completed_at=CASE WHEN $3 IN ('completed','cancelled') THEN now() ELSE completed_at END,
         blocked_reason=CASE WHEN $3='blocked' THEN $4 ELSE NULL END,updated_at=now()
       WHERE id=$1 AND tenant_id=$5`,
      [id, identity.actor, status, body.blockedReason ? String(body.blockedReason) : null, identity.tenantId],
    );
    if (!result.rowCount) throw Object.assign(new Error("任务不存在或不属于当前租户"), { statusCode: 404 });
    return { id, status, actor: identity.actor };
  });
}
