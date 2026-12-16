export const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS schema_migrations (
  version integer PRIMARY KEY,
  applied_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS cases (
  id text PRIMARY KEY,
  status text NOT NULL,
  severity text NOT NULL,
  title text NOT NULL,
  position integer NOT NULL DEFAULT 0,
  payload jsonb NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS cases_status_severity_idx ON cases (status, severity);

CREATE TABLE IF NOT EXISTS case_status_history (
  id bigserial PRIMARY KEY,
  case_id text NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  from_status text,
  to_status text NOT NULL,
  state_revision bigint NOT NULL,
  changed_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (case_id, state_revision)
);
CREATE INDEX IF NOT EXISTS case_status_history_case_time_idx
  ON case_status_history (case_id, changed_at DESC);

CREATE TABLE IF NOT EXISTS rule_revisions (
  revision_key text PRIMARY KEY,
  rule_id text NOT NULL,
  version text NOT NULL,
  position integer NOT NULL DEFAULT 0,
  payload jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS rule_revisions_rule_created_idx ON rule_revisions (rule_id, created_at DESC);

CREATE TABLE IF NOT EXISTS data_sources (
  id text PRIMARY KEY,
  name text NOT NULL,
  kind text NOT NULL,
  endpoint text NOT NULL,
  dataset text NOT NULL,
  auth_mode text NOT NULL,
  payload jsonb NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS mcp_servers (
  id text PRIMARY KEY,
  endpoint text NOT NULL,
  enabled boolean NOT NULL,
  payload jsonb NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS audit_events (
  event_key text PRIMARY KEY,
  occurred_at text NOT NULL,
  actor text NOT NULL,
  action text NOT NULL,
  position integer NOT NULL DEFAULT 0,
  payload jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS audit_events_created_idx ON audit_events (created_at DESC);

CREATE TABLE IF NOT EXISTS control_runs (
  case_id text PRIMARY KEY,
  ok boolean NOT NULL,
  payload jsonb NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS mcp_invocations (
  idempotency_key text PRIMARY KEY,
  server_id text NOT NULL,
  tool text NOT NULL,
  response jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS platform_settings (
  key text PRIMARY KEY,
  payload jsonb NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS platform_state_meta (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  revision bigint NOT NULL DEFAULT 0,
  updated_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO platform_state_meta(singleton, revision) VALUES (true, 0)
ON CONFLICT (singleton) DO NOTHING;

ALTER TABLE cases ADD COLUMN IF NOT EXISTS position integer NOT NULL DEFAULT 0;
ALTER TABLE rule_revisions ADD COLUMN IF NOT EXISTS position integer NOT NULL DEFAULT 0;
ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS position integer NOT NULL DEFAULT 0;

INSERT INTO schema_migrations(version) VALUES (1)
ON CONFLICT (version) DO NOTHING;

CREATE TABLE IF NOT EXISTS sim_runs (
  seed integer PRIMARY KEY,
  day text NOT NULL,
  semantic_adapter text NOT NULL,
  semantic_note text NOT NULL,
  log_count integer NOT NULL,
  benign_skipped integer NOT NULL,
  static_alerts integer NOT NULL,
  suppressed integer NOT NULL,
  funnel jsonb NOT NULL,
  rule_drops jsonb NOT NULL,
  routes jsonb NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS sim_logs (
  seed integer NOT NULL REFERENCES sim_runs(seed) ON DELETE CASCADE,
  id text NOT NULL,
  at text NOT NULL,
  family text NOT NULL,
  line text NOT NULL,
  src text NOT NULL,
  asset text NOT NULL,
  account text NOT NULL,
  alert_id text,
  rule_id text,
  verdict text NOT NULL,
  position integer NOT NULL,
  PRIMARY KEY (seed, id)
);
CREATE INDEX IF NOT EXISTS sim_logs_seed_position_idx ON sim_logs (seed, position);

CREATE TABLE IF NOT EXISTS sim_alerts (
  seed integer NOT NULL REFERENCES sim_runs(seed) ON DELETE CASCADE,
  id text NOT NULL,
  at text NOT NULL,
  log_id text NOT NULL,
  line text NOT NULL,
  family text NOT NULL,
  rule_id text NOT NULL,
  src text NOT NULL,
  asset text NOT NULL,
  account text NOT NULL,
  outcome text NOT NULL,
  fingerprint text NOT NULL,
  layer1 text NOT NULL,
  intent_id text,
  intent_title text,
  semantic text NOT NULL,
  note text NOT NULL,
  position integer NOT NULL,
  PRIMARY KEY (seed, id)
);
CREATE INDEX IF NOT EXISTS sim_alerts_seed_position_idx ON sim_alerts (seed, position);

CREATE TABLE IF NOT EXISTS sim_events (
  seed integer NOT NULL REFERENCES sim_runs(seed) ON DELETE CASCADE,
  id text NOT NULL,
  title text NOT NULL,
  family text NOT NULL,
  src text NOT NULL,
  asset text NOT NULL,
  account text NOT NULL,
  alerts integer NOT NULL,
  first_at text NOT NULL,
  last_at text NOT NULL,
  hour integer NOT NULL,
  priority text NOT NULL,
  keep boolean NOT NULL,
  why text NOT NULL,
  suggestion text NOT NULL,
  route text NOT NULL,
  alert_ids jsonb NOT NULL,
  hits integer NOT NULL,
  group_key text NOT NULL,
  group_by text NOT NULL,
  window_sec integer NOT NULL,
  extended boolean NOT NULL,
  segments integer NOT NULL,
  span_sec integer NOT NULL,
  rule_id text NOT NULL,
  position integer NOT NULL,
  PRIMARY KEY (seed, id)
);
CREATE INDEX IF NOT EXISTS sim_events_seed_position_idx ON sim_events (seed, position);

ALTER TABLE sim_runs ADD COLUMN IF NOT EXISTS revision integer NOT NULL DEFAULT 0;

INSERT INTO schema_migrations(version) VALUES (2)
ON CONFLICT (version) DO NOTHING;

INSERT INTO schema_migrations(version) VALUES (3)
ON CONFLICT (version) DO NOTHING;

INSERT INTO schema_migrations(version) VALUES (4)
ON CONFLICT (version) DO NOTHING;

CREATE TABLE IF NOT EXISTS ingestion_checkpoints (
  source_id text NOT NULL REFERENCES data_sources(id) ON DELETE CASCADE,
  partition_key text NOT NULL DEFAULT 'default',
  cursor_value text NOT NULL,
  watermark timestamptz,
  last_event_at timestamptz,
  last_success_at timestamptz NOT NULL DEFAULT now(),
  accepted_count bigint NOT NULL DEFAULT 0,
  rejected_count bigint NOT NULL DEFAULT 0,
  PRIMARY KEY (source_id, partition_key)
);

CREATE TABLE IF NOT EXISTS ingestion_batches (
  id text PRIMARY KEY,
  source_id text NOT NULL REFERENCES data_sources(id) ON DELETE RESTRICT,
  tenant_id text NOT NULL,
  partition_key text NOT NULL,
  cursor_value text NOT NULL,
  received_at timestamptz NOT NULL DEFAULT now(),
  completed_at timestamptz,
  status text NOT NULL CHECK (status IN ('processing','completed','partial','failed')),
  accepted_count integer NOT NULL DEFAULT 0,
  rejected_count integer NOT NULL DEFAULT 0,
  error text
);

CREATE TABLE IF NOT EXISTS normalized_event_refs (
  event_id text PRIMARY KEY,
  batch_id text NOT NULL REFERENCES ingestion_batches(id) ON DELETE CASCADE,
  source_id text NOT NULL,
  tenant_id text NOT NULL,
  class_uid integer NOT NULL,
  category_uid integer NOT NULL,
  activity_id integer NOT NULL,
  type_uid integer NOT NULL,
  severity_id integer NOT NULL,
  event_time timestamptz NOT NULL,
  event_hash text NOT NULL UNIQUE,
  payload jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS normalized_event_refs_source_time_idx
  ON normalized_event_refs(source_id, event_time DESC);

CREATE TABLE IF NOT EXISTS ingestion_dead_letters (
  id bigserial PRIMARY KEY,
  batch_id text NOT NULL REFERENCES ingestion_batches(id) ON DELETE CASCADE,
  source_id text NOT NULL,
  reason text NOT NULL,
  payload jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS detection_rules_v2 (
  id text PRIMARY KEY,
  name text NOT NULL,
  owner text NOT NULL,
  active_revision_id text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS detection_rule_revisions_v2 (
  id text PRIMARY KEY,
  rule_id text NOT NULL REFERENCES detection_rules_v2(id) ON DELETE CASCADE,
  version text NOT NULL,
  state text NOT NULL CHECK (state IN ('draft','validating','test','canary','prod','disabled','deprecated')),
  format text NOT NULL CHECK (format IN ('native','sigma')),
  correlation_type text CHECK (correlation_type IS NULL OR correlation_type IN ('event_count','value_count','temporal','temporal_ordered','value_sum','value_avg','value_percentile')),
  content jsonb NOT NULL,
  test_result jsonb,
  created_by text NOT NULL,
  approved_by text,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(rule_id, version)
);
ALTER TABLE detection_rules_v2 DROP CONSTRAINT IF EXISTS detection_rules_v2_active_revision_id_fkey;
ALTER TABLE detection_rules_v2 ADD CONSTRAINT detection_rules_v2_active_revision_id_fkey
  FOREIGN KEY (active_revision_id) REFERENCES detection_rule_revisions_v2(id) DEFERRABLE INITIALLY DEFERRED;

CREATE TABLE IF NOT EXISTS detection_runs (
  id text PRIMARY KEY,
  rule_revision_id text NOT NULL REFERENCES detection_rule_revisions_v2(id),
  source_id text NOT NULL,
  tenant_id text NOT NULL,
  window_start timestamptz NOT NULL,
  window_end timestamptz NOT NULL,
  watermark timestamptz,
  status text NOT NULL CHECK (status IN ('queued','running','completed','failed')),
  input_count integer NOT NULL DEFAULT 0,
  match_count integer NOT NULL DEFAULT 0,
  error text,
  started_at timestamptz,
  completed_at timestamptz
);

CREATE TABLE IF NOT EXISTS alerts_v2 (
  id text PRIMARY KEY,
  detection_run_id text NOT NULL REFERENCES detection_runs(id),
  rule_revision_id text NOT NULL REFERENCES detection_rule_revisions_v2(id),
  tenant_id text NOT NULL,
  fingerprint text NOT NULL,
  severity text NOT NULL,
  title text NOT NULL,
  first_seen_at timestamptz NOT NULL,
  last_seen_at timestamptz NOT NULL,
  hit_count integer NOT NULL DEFAULT 1,
  evidence_refs jsonb NOT NULL DEFAULT '[]'::jsonb,
  status text NOT NULL CHECK (status IN ('new','correlated','suppressed','escalated','closed')),
  UNIQUE(tenant_id, fingerprint, rule_revision_id)
);

CREATE TABLE IF NOT EXISTS security_events_v2 (
  id text PRIMARY KEY,
  tenant_id text NOT NULL,
  group_key text NOT NULL,
  title text NOT NULL,
  severity text NOT NULL,
  status text NOT NULL CHECK (status IN ('open','triaged','investigating','decision_required','responding','monitoring','resolved','closed')),
  first_seen_at timestamptz NOT NULL,
  last_seen_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(tenant_id, group_key)
);

CREATE TABLE IF NOT EXISTS event_alert_links (
  event_id text NOT NULL REFERENCES security_events_v2(id) ON DELETE CASCADE,
  alert_id text NOT NULL REFERENCES alerts_v2(id) ON DELETE RESTRICT,
  linked_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY(event_id, alert_id)
);

CREATE TABLE IF NOT EXISTS investigation_runs (
  id text PRIMARY KEY,
  case_id text NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  tenant_id text NOT NULL,
  model_policy_version text NOT NULL,
  status text NOT NULL CHECK (status IN ('queued','running','completed','failed','cancelled')),
  verdict text,
  confidence numeric(5,4),
  tokens bigint NOT NULL DEFAULT 0,
  cost_yuan numeric(14,4) NOT NULL DEFAULT 0,
  started_at timestamptz,
  completed_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS agent_steps (
  id text PRIMARY KEY,
  run_id text NOT NULL REFERENCES investigation_runs(id) ON DELETE CASCADE,
  agent_id text NOT NULL,
  sequence integer NOT NULL,
  status text NOT NULL CHECK (status IN ('queued','running','completed','failed','skipped')),
  output_schema text NOT NULL,
  input_summary jsonb NOT NULL DEFAULT '{}'::jsonb,
  output jsonb,
  attempt integer NOT NULL DEFAULT 1,
  error text,
  started_at timestamptz,
  completed_at timestamptz,
  UNIQUE(run_id, sequence, attempt)
);

CREATE TABLE IF NOT EXISTS case_tasks (
  id text PRIMARY KEY,
  case_id text NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  tenant_id text NOT NULL,
  kind text NOT NULL,
  status text NOT NULL CHECK (status IN ('queued','claimed','blocked','completed','cancelled','expired')),
  priority text NOT NULL,
  assignee text,
  due_at timestamptz NOT NULL,
  claimed_at timestamptz,
  completed_at timestamptz,
  blocked_reason text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS case_tasks_queue_idx ON case_tasks(status, due_at, priority);

INSERT INTO schema_migrations(version) VALUES (5)
ON CONFLICT (version) DO NOTHING;

CREATE TABLE IF NOT EXISTS task_escalations (
  task_id text PRIMARY KEY REFERENCES case_tasks(id) ON DELETE CASCADE,
  tenant_id text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  attempts integer NOT NULL DEFAULT 0,
  next_attempt timestamptz NOT NULL DEFAULT now(),
  delivered_at timestamptz
);
INSERT INTO schema_migrations(version) VALUES (6) ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS model_connections(
 tenant text NOT NULL,id text NOT NULL,endpoint text NOT NULL,model text NOT NULL,
 checked_at timestamptz,ok boolean,PRIMARY KEY(tenant,id)
);
INSERT INTO schema_migrations(version) VALUES (7) ON CONFLICT DO NOTHING;
ALTER TABLE model_connections ADD COLUMN IF NOT EXISTS encrypted_key text;
INSERT INTO schema_migrations(version) VALUES (8) ON CONFLICT DO NOTHING;
WITH mapping(old_id,new_id) AS (VALUES ('qwen2.5-32b','qwen3.5-35b-a3b'),('qwen2.5-14b','qwen3.5-9b'))
UPDATE model_connections c SET id=m.new_id,
 model=CASE WHEN lower(c.model)=m.old_id THEN m.new_id ELSE c.model END,
 checked_at=NULL,ok=NULL FROM mapping m WHERE c.id=m.old_id
 AND NOT EXISTS(SELECT 1 FROM model_connections n WHERE n.tenant=c.tenant AND n.id=m.new_id);
UPDATE platform_settings SET payload=jsonb_set(payload,'{state,models}',(
 SELECT jsonb_agg(CASE b->>'modelId'
 WHEN 'qwen2.5-32b' THEN b || '{"modelId":"qwen3.5-35b-a3b"}'::jsonb
 WHEN 'qwen2.5-14b' THEN b || '{"modelId":"qwen3.5-9b"}'::jsonb ELSE b END ORDER BY i)
 FROM jsonb_array_elements(payload#>'{state,models}') WITH ORDINALITY AS bindings(b,i)))
 WHERE key='app' AND (payload#>'{state,models}' @> '[{"modelId":"qwen2.5-32b"}]' OR payload#>'{state,models}' @> '[{"modelId":"qwen2.5-14b"}]');
INSERT INTO schema_migrations(version) VALUES (9) ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS incident_tickets (
  event_id text PRIMARY KEY REFERENCES security_events_v2(id),
  assignee text,
  acknowledged_at timestamptz,
  resolved_at timestamptz,
  resolution text
);
INSERT INTO incident_tickets(event_id) SELECT id FROM security_events_v2 WHERE status NOT IN ('resolved','closed')
ON CONFLICT DO NOTHING;
INSERT INTO schema_migrations(version) VALUES (10) ON CONFLICT DO NOTHING;
ALTER TABLE incident_tickets ADD COLUMN IF NOT EXISTS judgment text;
ALTER TABLE incident_tickets ADD COLUMN IF NOT EXISTS response_action text;
CREATE TABLE IF NOT EXISTS incident_ticket_history (
  id bigserial PRIMARY KEY, event_id text NOT NULL REFERENCES incident_tickets(event_id),
  actor text NOT NULL, action text NOT NULL, details jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO schema_migrations(version) VALUES (11) ON CONFLICT DO NOTHING;
`;
