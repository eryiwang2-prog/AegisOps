import type {
  AiChannel,
  AiGeneratedRule,
  AlertChannel,
  AlertLog,
  AlertSubscription,
  AuthUser,
  DashboardData,
  LoginAuditLog,
  SyncLog,
  SyncSource,
  TimeRange,
  VendorSummary,
  VulnFilterState,
  VulnerabilityDetail,
  VulnerabilityItem,
} from './types';

const TOKEN_STORAGE_KEY = 'vulnhub_auth_token';

export function getStoredToken(): string {
  return localStorage.getItem(TOKEN_STORAGE_KEY) || '';
}

export function setStoredToken(token: string | null) {
  if (token) localStorage.setItem(TOKEN_STORAGE_KEY, token);
  else localStorage.removeItem(TOKEN_STORAGE_KEY);
}

async function fetchJson<T>(url: string, init?: RequestInit): Promise<T> {
  const token = getStoredToken();
  const headers = new Headers(init?.headers || {});
  if (token && !headers.has('Authorization')) {
    headers.set('Authorization', `Bearer ${token}`);
  }
  const res = await fetch(url, { ...init, headers });
  if (!res.ok) {
    let msg = `Request failed (${res.status})`;
    try {
      const errBody = await res.json();
      if (errBody?.error) msg = errBody.error;
    } catch {
      // ignore
    }
    throw new Error(msg);
  }
  return res.json();
}

export function fetchDashboard(range: TimeRange): Promise<DashboardData> {
  return fetchJson<DashboardData>(`/api/dashboard?range=${encodeURIComponent(range)}`);
}

export interface VulnListSummary {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  kev: number;
  exploitable: number;
}

export function fetchVulnerabilities(filters: VulnFilterState): Promise<{
  total: number;
  summary?: VulnListSummary;
  page: number;
  pageSize: number;
  totalPages: number;
  items: VulnerabilityItem[];
}> {
  const params = new URLSearchParams();
  if (filters.q) params.set('q', filters.q);
  if (filters.severity) params.set('severity', filters.severity);
  if (filters.is_kev) params.set('is_kev', '1');
  if (filters.has_public_exploit) params.set('has_public_exploit', '1');
  if (filters.is_remotely_exploitable) params.set('is_remotely_exploitable', '1');
  if (filters.is_solvable) params.set('is_solvable', '1');
  if (filters.poc_source) params.set('poc_source', filters.poc_source);
  if (filters.ecosystem) params.set('ecosystem', filters.ecosystem);
  if (filters.vendor) params.set('vendor', filters.vendor);
  if (filters.cvss_min) params.set('cvss_min', filters.cvss_min);
  if (filters.venn_region) params.set('venn_region', filters.venn_region);
  if (filters.range) params.set('range', filters.range);
  if (filters.date_from) params.set('date_from', filters.date_from);
  if (filters.date_to) params.set('date_to', filters.date_to);
  if (filters.sort) params.set('sort', filters.sort);
  params.set('page', String(filters.page || 1));
  params.set('pageSize', String(filters.pageSize || 15));

  return fetchJson(`/api/vulnerabilities?${params.toString()}`);
}

export function fetchSuggestions(q: string): Promise<{
  cves: Array<{
    cve_id: string;
    avd_id: string;
    title: string;
    severity: string;
    cvss_v3_score: number | null;
    is_kev: number;
    has_public_exploit: number;
  }>;
  vendors: Array<{ vendor: string; count: number }>;
}> {
  return fetchJson(`/api/vulnerabilities/suggest?q=${encodeURIComponent(q)}`);
}

export function fetchVulnerabilityDetail(cveId: string): Promise<VulnerabilityDetail> {
  return fetchJson<VulnerabilityDetail>(`/api/vulnerabilities/${encodeURIComponent(cveId)}`);
}

export interface VendorRiskSummary {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  kev: number;
}

export function fetchVendors(params?: {
  range?: string;
  date_from?: string;
  date_to?: string;
}): Promise<{
  vendors: VendorSummary[];
  ecosystems: Array<{ ecosystem: string; count: number }>;
  summary?: VendorRiskSummary;
}> {
  const qs = new URLSearchParams();
  if (params?.range) qs.set('range', params.range);
  if (params?.date_from) qs.set('date_from', params.date_from);
  if (params?.date_to) qs.set('date_to', params.date_to);
  const suffix = qs.toString() ? `?${qs.toString()}` : '';
  return fetchJson(`/api/vendors${suffix}`);
}

export function fetchSyncSources(): Promise<{ sources: SyncSource[]; logs: SyncLog[] }> {
  return fetchJson('/api/sync/sources');
}

export function createSyncSource(payload: Partial<SyncSource>): Promise<{ source: SyncSource }> {
  return fetchJson('/api/sync/sources', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function updateSyncSource(id: string, payload: Partial<SyncSource>): Promise<{ source: SyncSource }> {
  return fetchJson(`/api/sync/sources/${encodeURIComponent(id)}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function deleteSyncSource(id: string): Promise<{ ok: boolean }> {
  return fetchJson(`/api/sync/sources/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export function triggerSyncSource(sourceId = 'all'): Promise<{
  ok: boolean;
  syncedAt: string;
  results: Array<{ id: string; status: string; note?: string; message?: string }>;
  sources: SyncSource[];
  logs: SyncLog[];
}> {
  return fetchJson('/api/sync/trigger', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ sourceId }),
  });
}

// Alerts API
export function fetchAlertsOverview(): Promise<{
  channels: AlertChannel[];
  subscriptions: AlertSubscription[];
  logs: AlertLog[];
}> {
  return fetchJson('/api/alerts/overview');
}

export function createAlertChannel(payload: Partial<AlertChannel>): Promise<{ channel: AlertChannel }> {
  return fetchJson('/api/alerts/channels', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function updateAlertChannel(id: string, payload: Partial<AlertChannel>): Promise<{ channel: AlertChannel }> {
  return fetchJson(`/api/alerts/channels/${encodeURIComponent(id)}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function deleteAlertChannel(id: string): Promise<{ ok: boolean }> {
  return fetchJson(`/api/alerts/channels/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export function testAlertChannel(id: string): Promise<{ ok: boolean; result: any }> {
  return fetchJson(`/api/alerts/channels/${encodeURIComponent(id)}/test`, { method: 'POST' });
}

export function createAlertSubscription(payload: Partial<AlertSubscription>): Promise<{ subscription: AlertSubscription }> {
  return fetchJson('/api/alerts/subscriptions', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function updateAlertSubscription(id: string, payload: Partial<AlertSubscription>): Promise<{ subscription: AlertSubscription }> {
  return fetchJson(`/api/alerts/subscriptions/${encodeURIComponent(id)}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function deleteAlertSubscription(id: string): Promise<{ ok: boolean }> {
  return fetchJson(`/api/alerts/subscriptions/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export function dispatchAlertSubscription(id: string): Promise<{ ok: boolean; matchedCount: number; dispatches: any[] }> {
  return fetchJson(`/api/alerts/subscriptions/${encodeURIComponent(id)}/dispatch`, { method: 'POST' });
}

// AI Channels & Rule Generation API
export function fetchAiOverview(): Promise<{ channels: AiChannel[]; rules: AiGeneratedRule[] }> {
  return fetchJson('/api/ai/overview');
}

export function createAiChannel(payload: Partial<AiChannel>): Promise<{ channel: AiChannel }> {
  return fetchJson('/api/ai/channels', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function updateAiChannel(id: string, payload: Partial<AiChannel>): Promise<{ channel: AiChannel }> {
  return fetchJson(`/api/ai/channels/${encodeURIComponent(id)}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function deleteAiChannel(id: string): Promise<{ ok: boolean }> {
  return fetchJson(`/api/ai/channels/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export interface AiTestResult {
  ok: boolean;
  httpStatus: number;
  durationMs: number;
  endpoint: string;
  model?: string;
  reply?: string;
  errorCategory?: string;
  rawError?: string;
}

export function testAiChannel(id: string): Promise<AiTestResult> {
  return fetchJson(`/api/ai/channels/${encodeURIComponent(id)}/test`, { method: 'POST' });
}

export function testAiChannelDraft(payload: {
  id?: string | null;
  provider: string;
  base_url: string;
  api_key: string;
  model_name: string;
}): Promise<AiTestResult> {
  return fetchJson('/api/ai/channels/test-draft', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function generateAiRule(payload: {
  cveId?: string;
  aiChannelId?: string;
  ruleType: string;
  inputPoc?: string;
  forceRegenerate?: boolean;
}): Promise<{ ok: boolean; reused?: boolean; rule: AiGeneratedRule }> {
  return fetchJson('/api/ai/generate', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function deleteAiRule(id: string): Promise<{ ok: boolean }> {
  return fetchJson(`/api/ai/rules/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

// Auth & Login Audit API
export function fetchCaptcha(): Promise<{ captchaId: string; svg: string }> {
  return fetchJson('/api/auth/captcha');
}

export function registerAccount(payload: {
  username: string;
  password: string;
  captchaId: string;
  captchaCode: string;
}): Promise<{ ok: boolean; token: string; user: AuthUser }> {
  return fetchJson('/api/auth/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function loginWithPassword(payload: {
  account: string;
  password: string;
  captchaId: string;
  captchaCode: string;
}): Promise<{
  ok: boolean;
  token: string;
  user: AuthUser;
}> {
  return fetchJson('/api/auth/login/password', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function fetchCurrentUser(): Promise<{ authenticated: boolean; user: AuthUser | null }> {
  return fetchJson('/api/auth/me');
}

export function logoutAccount(): Promise<{ ok: boolean }> {
  return fetchJson('/api/auth/logout', { method: 'POST' });
}

export function fetchLoginAuditLogs(params?: {
  status?: string;
  method?: string;
  q?: string;
}): Promise<{
  logs: LoginAuditLog[];
  stats: {
    today_events: number;
    total_failed: number;
    active_sessions: number;
    total_users: number;
    mfa_users: number;
  };
  users: AuthUser[];
}> {
  const qs = new URLSearchParams();
  if (params?.status) qs.set('status', params.status);
  if (params?.method) qs.set('method', params.method);
  if (params?.q) qs.set('q', params.q);
  return fetchJson(`/api/auth/audit-logs?${qs.toString()}`);
}

export interface SystemMetrics {
  cpuPct: number;
  memPct: number;
  memUsedGb: number;
  memTotalGb: number;
  dbSize: string;
  onlineUsers: number;
}

export function fetchSystemMetrics(): Promise<SystemMetrics> {
  return fetchJson('/api/system/metrics');
}

// =========================================================================
// SOAR Emergency Response API (proxied via /soar/ -> FastAPI :8000)
// =========================================================================
export interface SoarOverview {
  total_incidents: number;
  active_incidents: number;
  closed_incidents: number;
  total_assets: number;
  total_work_orders: number;
  verified_work_orders: number;
  protected_work_orders: number;
  overdue_work_orders: number;
  overall_progress: number;
  avg_mttr_hours: number;
  sla_rate: number;
}

export interface SoarIncidentSummary {
  id: string;
  tenant_id: string;
  incident_no: string;
  cve_id: string | null;
  title: string;
  summary: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  severity_label: string;
  severity_color: string;
  status: 'triage' | 'remediating' | 'verifying' | 'closed';
  status_label: string;
  commander: string;
  trigger_source: string;
  sla_deadline_at: string | null;
  closed_at: string | null;
  linked_rule_count: number;
  total_work_orders: number;
  verified_work_orders: number;
  overdue_work_orders: number;
  progress_pct: number;
  created_at: string | null;
}

export interface SoarWorkOrder {
  id: string;
  incident_id: string;
  work_order_no: string;
  asset_id: string | null;
  hostname: string;
  ip_address: string;
  business_unit: string;
  owner: string;
  component: string;
  status: 'unclaimed' | 'claimed' | 'waf_patched' | 'upgraded' | 'verified' | 'exempted';
  status_label: string;
  overdue: boolean;
  due_at: string | null;
  claimed_at: string | null;
  fixed_at: string | null;
  verified_at: string | null;
  note: string;
  external_ticket_system?: string;
  external_ticket_id?: string;
  external_ticket_url?: string;
  external_sync_status?: 'unsynced' | 'synced' | 'failed' | 'closed_remote' | string;
  external_synced_at?: string | null;
  created_at: string | null;
}

export interface SoarWorkOrderLedgerItem extends SoarWorkOrder {
  incident_no: string;
  incident_title: string;
  incident_severity: string;
  incident_severity_label: string;
  incident_severity_color: string;
  incident_status: string;
  cve_id: string | null;
}

export interface SoarWorkOrdersLedgerResponse {
  items: SoarWorkOrderLedgerItem[];
  stats: {
    total: number;
    open: number;
    verified: number;
    overdue: number;
    synced_external: number;
  };
  business_units: string[];
}

export interface SoarTicketConnector {
  id: string;
  name: string;
  platform: 'jira' | 'servicenow' | 'feishu_approval' | 'dingtalk_oa' | 'zentao' | 'custom_rest';
  base_url: string;
  auth_type: 'none' | 'bearer' | 'basic' | 'api_key';
  auth_username: string;
  has_secret: boolean;
  secret_masked: string;
  auth_header: string;
  project_key: string;
  issue_type: string;
  custom_headers_json: Record<string, string>;
  payload_template: string;
  enabled: boolean;
  is_default: boolean;
  last_test_status: string;
  last_test_message: string;
  created_at: string | null;
  updated_at: string | null;
}

export interface SoarTimelineEvent {
  id: string;
  incident_id: string;
  sequence_no: number;
  category: string;
  action_type: string;
  level: string;
  title: string;
  summary: string | null;
  actor: { type?: string; name?: string };
  occurred_at: string;
}

export interface SoarLinkedRule {
  id: string;
  cve_id: string;
  rule_type: string;
  title: string;
  content?: string;
  explanation?: string;
  mode: string;
  linked: boolean;
  created_at: string | null;
}

export interface SoarResponder {
  id: string;
  name: string;
  role: string;
  business_unit: string;
  phone: string;
  email: string;
  im_user_id: string;
  on_call: boolean;
  created_at: string | null;
}

export interface SoarPlaybookStep {
  id: string;
  name: string;
  type: 'role_assign' | 'asset_match' | 'edr_scan_fix' | 'ai_rule_bind' | 'itsm_ticket' | 'im_webhook' | 'http_callback';
  target_role?: string;
  assignees?: string[];
  enabled: boolean;
  config: Record<string, any>;
}

export interface SoarPlaybook {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  is_default: boolean;
  trigger_severities: string[];
  commander_name: string;
  sla_hours: number;
  steps_json: SoarPlaybookStep[];
  created_at: string | null;
  updated_at: string | null;
}

export interface SoarPlaybookRun {
  id: string;
  playbook_id: string | null;
  playbook_name: string;
  status: 'SUCCESS' | 'PARTIAL' | 'FAILED';
  step_results: Array<{
    id: string;
    name: string;
    type: string;
    target_role?: string;
    resolved_assignees?: string[];
    status: string;
    http_status?: number;
    duration_ms: number;
    detail: string;
  }>;
  executed_by: string;
  executed_at: string | null;
}

export interface SoarImApp {
  platform: 'feishu' | 'dingtalk' | 'wecom';
  app_id: string;
  has_secret: boolean;
  secret_masked: string;
  enabled: boolean;
}

export interface SoarChatGroup {
  id: string;
  platform: 'feishu' | 'dingtalk' | 'wecom';
  chat_id: string;
  chat_name: string;
  members: Array<{ name: string; role: string; im_user_id: string }>;
  created_by: string;
  created_at: string | null;
}

export interface SoarIncidentDetail {
  incident: SoarIncidentSummary & { linked_rule_ids: string[]; battle_report_revision: number };
  tip_cve: Record<string, any> | null;
  osv_affected: Array<{ ecosystem: string; package_name: string; affected_range: string; fixed_version: string }>;
  work_orders: SoarWorkOrder[];
  timelines: SoarTimelineEvent[];
  linked_rules: SoarLinkedRule[];
  playbook_runs?: SoarPlaybookRun[];
  chat_groups?: SoarChatGroup[];
  battle_report: Record<string, any>;
  im_cards: Record<string, { content_type: string; supports_in_place_update: boolean; payload: Record<string, any> }>;
}

export interface SoarAsset {
  id: string;
  hostname: string;
  ip_address: string;
  business_unit: string;
  owner: string;
  vendor: string;
  product: string;
  version: string;
  ecosystem: string;
  edr_status: 'online' | 'offline';
  waf_protected: boolean;
  created_at: string | null;
}

export function fetchSoarOverview(): Promise<SoarOverview> {
  return fetchJson('/soar/api/v1/overview');
}

export function fetchSoarIncidents(params?: { status?: string; cve_id?: string }): Promise<{ items: SoarIncidentSummary[] }> {
  const qs = new URLSearchParams();
  if (params?.status) qs.set('status', params.status);
  if (params?.cve_id) qs.set('cve_id', params.cve_id);
  const suffix = qs.toString() ? `?${qs.toString()}` : '';
  return fetchJson(`/soar/api/v1/incidents${suffix}`);
}

export function createSoarIncident(payload: {
  cve_id?: string;
  title?: string;
  summary?: string;
  severity?: 'critical' | 'high' | 'medium' | 'low';
  commander?: string;
  trigger_source?: string;
  sla_hours?: number;
  playbook_id?: string;
}): Promise<{
  ok: boolean;
  reused: boolean;
  incident: { id: string; incident_no: string; cve_id: string | null; title: string };
  playbook_run?: SoarPlaybookRun | null;
}> {
  return fetchJson('/soar/api/v1/incidents', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function fetchSoarIncidentDetail(incidentId: string): Promise<SoarIncidentDetail> {
  return fetchJson(`/soar/api/v1/incidents/${encodeURIComponent(incidentId)}`);
}

export function updateSoarIncidentStatus(
  incidentId: string,
  payload: { status: 'triage' | 'remediating' | 'verifying' | 'closed'; note?: string; actor_name?: string }
): Promise<{ ok: boolean; status: string }> {
  return fetchJson(`/soar/api/v1/incidents/${encodeURIComponent(incidentId)}/status`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function linkSoarAiRule(
  incidentId: string,
  payload: { rule_id: string; rule_title: string; rule_type: string; apply_waf_patch?: boolean; actor_name?: string }
): Promise<{ ok: boolean; patched_count: number }> {
  return fetchJson(`/soar/api/v1/incidents/${encodeURIComponent(incidentId)}/link-rule`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function updateSoarWorkOrder(
  workOrderId: string,
  payload: { status: SoarWorkOrder['status']; note?: string; actor_name?: string }
): Promise<{ ok: boolean; work_order: SoarWorkOrder; incident_status: string }> {
  return fetchJson(`/soar/api/v1/work-orders/${encodeURIComponent(workOrderId)}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function appendSoarTimelineNote(
  incidentId: string,
  payload: { title: string; summary?: string; level?: 'info' | 'warning' | 'error' | 'critical'; actor_name?: string }
): Promise<SoarTimelineEvent> {
  return fetchJson(`/soar/api/v1/incidents/${encodeURIComponent(incidentId)}/timeline/events`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ category: 'command', action_type: 'commander.note', ...payload }),
  });
}

export function dispatchSoarBattleReport(
  incidentId: string,
  payload: { platforms?: Array<'dingtalk' | 'feishu' | 'wecom'>; actor_name?: string }
): Promise<{ ok: boolean; revision: number; results: Array<{ platform: string; ok: boolean; message: string }> }> {
  return fetchJson(`/soar/api/v1/incidents/${encodeURIComponent(incidentId)}/battle-report/dispatch`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function fetchSoarAssets(): Promise<{ items: SoarAsset[] }> {
  return fetchJson('/soar/api/v1/assets');
}

export function createSoarAsset(payload: Omit<SoarAsset, 'id' | 'created_at'>): Promise<{ ok: boolean; asset: SoarAsset }> {
  return fetchJson('/soar/api/v1/assets', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function deleteSoarAsset(assetId: string): Promise<{ ok: boolean }> {
  return fetchJson(`/soar/api/v1/assets/${encodeURIComponent(assetId)}`, { method: 'DELETE' });
}

export function triggerSoarSlaCheck(): Promise<{ ok: boolean; overdue_work_orders: number; incidents_reminded: number }> {
  return fetchJson('/soar/api/v1/sla/check', { method: 'POST' });
}

export function fetchSoarResponders(): Promise<{ items: SoarResponder[] }> {
  return fetchJson('/soar/api/v1/responders');
}

export function createSoarResponder(payload: Omit<SoarResponder, 'id' | 'created_at'>): Promise<{ ok: boolean; responder: SoarResponder }> {
  return fetchJson('/soar/api/v1/responders', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function deleteSoarResponder(id: string): Promise<{ ok: boolean }> {
  return fetchJson(`/soar/api/v1/responders/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export function fetchSoarPlaybooks(): Promise<{ items: SoarPlaybook[] }> {
  return fetchJson('/soar/api/v1/playbooks');
}

export function createSoarPlaybook(payload: Omit<SoarPlaybook, 'id' | 'created_at' | 'updated_at'>): Promise<{ ok: boolean; playbook: SoarPlaybook }> {
  return fetchJson('/soar/api/v1/playbooks', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function updateSoarPlaybook(id: string, payload: Omit<SoarPlaybook, 'id' | 'created_at' | 'updated_at'>): Promise<{ ok: boolean; playbook: SoarPlaybook }> {
  return fetchJson(`/soar/api/v1/playbooks/${encodeURIComponent(id)}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function deleteSoarPlaybook(id: string): Promise<{ ok: boolean }> {
  return fetchJson(`/soar/api/v1/playbooks/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export function runIncidentPlaybook(
  incidentId: string,
  payload: { playbook_id: string; actor_name?: string }
): Promise<{ ok: boolean; run: SoarPlaybookRun }> {
  return fetchJson(`/soar/api/v1/incidents/${encodeURIComponent(incidentId)}/run-playbook`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function fetchSoarWorkOrders(params?: {
  q?: string;
  status?: string;
  overdue?: boolean;
  external_sync?: string;
  business_unit?: string;
  limit?: number;
}): Promise<SoarWorkOrdersLedgerResponse> {
  const qs = new URLSearchParams();
  if (params?.q) qs.set('q', params.q);
  if (params?.status) qs.set('status', params.status);
  if (params?.overdue) qs.set('overdue', 'true');
  if (params?.external_sync) qs.set('external_sync', params.external_sync);
  if (params?.business_unit) qs.set('business_unit', params.business_unit);
  if (params?.limit) qs.set('limit', String(params.limit));
  const suffix = qs.toString() ? `?${qs.toString()}` : '';
  return fetchJson(`/soar/api/v1/work-orders${suffix}`);
}

export function dispatchSoarWorkOrderExternal(
  workOrderId: string,
  payload: { connector_id?: string; priority_override?: string; extra_note?: string; actor_name?: string }
): Promise<{ ok: boolean; dispatch: Record<string, any>; work_order: SoarWorkOrder }> {
  return fetchJson(`/soar/api/v1/work-orders/${encodeURIComponent(workOrderId)}/dispatch-external`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function fetchSoarTicketConnectors(): Promise<{ items: SoarTicketConnector[] }> {
  return fetchJson('/soar/api/v1/ticket-connectors');
}

export function createSoarTicketConnector(payload: {
  name: string;
  platform: SoarTicketConnector['platform'];
  base_url: string;
  auth_type: SoarTicketConnector['auth_type'];
  auth_username?: string;
  auth_secret?: string;
  auth_header?: string;
  project_key?: string;
  issue_type?: string;
  custom_headers_json?: Record<string, string>;
  payload_template?: string;
  enabled?: boolean;
  is_default?: boolean;
}): Promise<{ ok: boolean; connector: SoarTicketConnector }> {
  return fetchJson('/soar/api/v1/ticket-connectors', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function updateSoarTicketConnector(
  id: string,
  payload: {
    name: string;
    platform: SoarTicketConnector['platform'];
    base_url: string;
    auth_type: SoarTicketConnector['auth_type'];
    auth_username?: string;
    auth_secret?: string;
    auth_header?: string;
    project_key?: string;
    issue_type?: string;
    custom_headers_json?: Record<string, string>;
    payload_template?: string;
    enabled?: boolean;
    is_default?: boolean;
  }
): Promise<{ ok: boolean; connector: SoarTicketConnector }> {
  return fetchJson(`/soar/api/v1/ticket-connectors/${encodeURIComponent(id)}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function deleteSoarTicketConnector(id: string): Promise<{ ok: boolean }> {
  return fetchJson(`/soar/api/v1/ticket-connectors/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export function testSoarTicketConnector(id: string): Promise<{
  ok: boolean;
  result: { ok: boolean; http_status: number; latency_ms: number; message: string };
  connector: SoarTicketConnector;
}> {
  return fetchJson(`/soar/api/v1/ticket-connectors/${encodeURIComponent(id)}/test`, { method: 'POST' });
}

export function fetchSoarImApps(): Promise<{ items: SoarImApp[] }> {
  return fetchJson('/soar/api/v1/im-apps');
}

export function saveSoarImApp(
  platform: 'feishu' | 'dingtalk' | 'wecom',
  payload: { app_id: string; app_secret?: string; enabled?: boolean }
): Promise<{ ok: boolean }> {
  return fetchJson(`/soar/api/v1/im-apps/${encodeURIComponent(platform)}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function createIncidentChatGroup(
  incidentId: string,
  payload: { platform: 'feishu' | 'dingtalk' | 'wecom'; group_name?: string; member_names: string[]; actor_name?: string }
): Promise<{ ok: boolean; group: SoarChatGroup }> {
  return fetchJson(`/soar/api/v1/incidents/${encodeURIComponent(incidentId)}/chat-group/create`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function inviteIncidentChatGroup(
  incidentId: string,
  payload: { group_id: string; member_names: string[]; actor_name?: string }
): Promise<{ ok: boolean; members: SoarChatGroup['members'] }> {
  return fetchJson(`/soar/api/v1/incidents/${encodeURIComponent(incidentId)}/chat-group/invite`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

// =========================================================================
// EDR / CNAPP Runtime Asset Discovery & Vulnerability Governance API
// =========================================================================
export interface SoarEdrImpact {
  connected: boolean;
  error?: string;
  overview?: Record<string, any> | null;
  total_edr_hosts?: number;
  matched_vulns: Array<Record<string, any>>;
  matched_hosts: Array<{
    host_id: string;
    hit_id: string;
    rule_id: string;
    hostname: string;
    ip: string;
    os: string;
    component: string;
    version: string;
    pid: number | null;
    ports: string;
    severity: string;
    fixable: boolean;
    status: string;
    public_exposed: boolean;
  }>;
  exposures?: Array<Record<string, any>>;
  recent_jobs: Array<Record<string, any>>;
}

export function fetchIncidentEdrImpact(incidentId: string): Promise<SoarEdrImpact> {
  return fetchJson(`/soar/api/v1/incidents/${encodeURIComponent(incidentId)}/edr-impact`);
}

export function syncIncidentEdrWorkOrders(
  incidentId: string,
  actorName?: string
): Promise<{ ok: boolean; created: number; matched_hosts: number }> {
  return fetchJson(`/soar/api/v1/incidents/${encodeURIComponent(incidentId)}/edr-sync-workorders`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ actor_name: actorName }),
  });
}

export function runIncidentEdrAction(
  incidentId: string,
  payload: { action: 'scan' | 'fix' | 'rollback'; rule_ids?: string[]; hit_ids?: string[]; job_id?: string; actor_name?: string }
): Promise<{ ok: boolean; action: string; result: any }> {
  return fetchJson(`/soar/api/v1/incidents/${encodeURIComponent(incidentId)}/edr-action`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function fetchEdrOverview(): Promise<Record<string, any>> {
  return fetchJson('/edr/api/overview');
}

export function fetchEdrMetrics(): Promise<Record<string, any>> {
  return fetchJson('/edr/api/inventory/metrics');
}

export function fetchEdrHosts(q = ''): Promise<Record<string, any>> {
  const qs = q ? `?q=${encodeURIComponent(q)}` : '';
  return fetchJson(`/edr/api/hosts${qs}`);
}

export function fetchEdrHostDetail(hostId: string): Promise<Record<string, any>> {
  return fetchJson(`/edr/api/hosts/${encodeURIComponent(hostId)}`);
}

export function deleteEdrHost(hostId: string): Promise<Record<string, any>> {
  return fetchJson(`/edr/api/hosts/${encodeURIComponent(hostId)}`, { method: 'DELETE' });
}

export function fetchEdrSoftware(): Promise<Record<string, any>> {
  return fetchJson('/edr/api/software');
}

export function fetchEdrVulns(params?: { type?: string; status?: string; asset_type?: string }): Promise<Record<string, any>> {
  const qs = new URLSearchParams();
  if (params?.type && params.type !== 'all') qs.set('type', params.type);
  if (params?.status && params.status !== 'all') qs.set('status', params.status);
  if (params?.asset_type && params.asset_type !== 'all') qs.set('asset_type', params.asset_type);
  const s = qs.toString() ? `?${qs.toString()}` : '';
  return fetchJson(`/edr/api/vulns${s}`);
}

export function fetchEdrJobs(): Promise<Record<string, any>> {
  return fetchJson('/edr/api/vulns/jobs');
}

export function triggerEdrVulnScan(): Promise<Record<string, any>> {
  return fetchJson('/edr/api/vulns/scan', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
}

export function triggerEdrVulnFix(payload: { rule_ids?: string[]; hit_ids?: string[] }): Promise<Record<string, any>> {
  return fetchJson('/edr/api/vulns/fix', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function triggerEdrVulnIgnore(payload: { rule_ids?: string[]; hit_ids?: string[] }): Promise<Record<string, any>> {
  return fetchJson('/edr/api/vulns/ignore', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function triggerEdrVulnRollback(jobId: string): Promise<Record<string, any>> {
  return fetchJson('/edr/api/vulns/rollback', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ job_id: jobId }),
  });
}

export function fetchEdrExposures(scope = ''): Promise<Record<string, any>> {
  const qs = scope ? `?scope=${encodeURIComponent(scope)}` : '';
  return fetchJson(`/edr/api/exposures${qs}`);
}

export function fetchEdrConnectors(): Promise<Record<string, any>> {
  return fetchJson('/edr/api/connectors');
}

export function createEdrConnector(payload: Record<string, any>): Promise<Record<string, any>> {
  return fetchJson('/edr/api/connectors', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function testEdrConnector(id: string): Promise<Record<string, any>> {
  return fetchJson(`/edr/api/connectors/${encodeURIComponent(id)}/test`, { method: 'POST' });
}

export function runEdrConnector(id: string): Promise<Record<string, any>> {
  return fetchJson(`/edr/api/connectors/${encodeURIComponent(id)}/run`, { method: 'POST' });
}

export function deleteEdrConnector(id: string): Promise<Record<string, any>> {
  return fetchJson(`/edr/api/connectors/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export async function uploadEdrSnapshot(file: File): Promise<Record<string, any>> {
  const form = new FormData();
  form.append('file', file);
  const token = getStoredToken();
  const headers: Record<string, string> = token ? { Authorization: `Bearer ${token}` } : {};
  const res = await fetch('/edr/api/ingest', { method: 'POST', headers, body: form });
  if (!res.ok) {
    throw new Error(`Upload failed (${res.status})`);
  }
  return res.json();
}

// =========================================================================
// Hot Threat Intelligence Radar (Media Hype + Exploit Ease + 90+ Enterprise Components)
// =========================================================================
export interface HotIntelItem {
  cve_id: string;
  avd_id: string;
  title: string;
  severity: string;
  cvss_v3_score: number | null;
  epss_score: number;
  is_kev: number;
  has_public_exploit: number;
  exploit_maturity: string;
  poc_count: number;
  github_stars: number;
  vendor: string;
  product: string;
  published_date: string;
  matched_components: string[];
  media_mentions: number;
  media_sources: string[];
  click_count: number;
  hype_score: number;
  exploit_ease_score: number;
  exploit_difficulty: { label: string; color: string };
  emergency_score: number;
  priority_tier: 'P0_IMMEDIATE' | 'P1_WATCH' | 'P2_BASELINE';
  ai_verdict: string | null;
  ai_exploit_difficulty: string | null;
  ai_summary: string | null;
  ai_analyzed_at: string | null;
}

export interface IntelArticle {
  id: string;
  source_domain: string;
  source_name: string;
  title: string;
  url: string;
  summary: string;
  published_at: string;
  extracted_cves: string[];
  matched_components: string[];
  hype_keywords: string[];
}

export interface HotIntelMediaFeed {
  id: string;
  domain: string;
  name: string;
  url: string;
  weight: number;
  enabled: boolean;
  last_synced_at?: string | null;
  last_status?: string;
  last_count?: number;
  last_error?: string;
}

export interface HotIntelBroadcastSettings {
  enabled: boolean;
  interval_minutes: number;
  include_media_in_marquee: boolean;
}

export interface HotIntelResponse {
  rankings: HotIntelItem[];
  articles: IntelArticle[];
  feeds: HotIntelMediaFeed[];
  settings?: HotIntelBroadcastSettings;
  componentGroups: Array<{ category: string; items: string[] }>;
  stats: {
    mediaSources: number;
    totalArticles: number;
    matchedHotVulns: number;
    p0Immediate: number;
    totalComponents: number;
    lastRefreshedAt?: string | null;
  };
}

export function fetchHotIntelRankings(params?: {
  category?: string;
  component?: string;
  days?: number;
  source?: string;
}): Promise<HotIntelResponse> {
  const qs = new URLSearchParams();
  if (params?.category) qs.set('category', params.category);
  if (params?.component) qs.set('component', params.component);
  if (params?.days) qs.set('days', String(params.days));
  if (params?.source) qs.set('source', params.source);
  return fetchJson(`/api/hot-intel/rankings?${qs.toString()}`);
}

export function fetchHotIntelConfig(): Promise<{
  feeds: HotIntelMediaFeed[];
  settings: HotIntelBroadcastSettings;
  lastRefreshedAt: string | null;
}> {
  return fetchJson('/api/hot-intel/config');
}

export function saveHotIntelBroadcastSettings(
  patch: Partial<HotIntelBroadcastSettings>
): Promise<{ ok: boolean; settings: HotIntelBroadcastSettings }> {
  return fetchJson('/api/hot-intel/settings', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(patch),
  });
}

export function createHotIntelFeed(payload: {
  name: string;
  domain?: string;
  url: string;
  weight?: number;
  enabled?: boolean;
}): Promise<{ ok: boolean; feed: HotIntelMediaFeed }> {
  return fetchJson('/api/hot-intel/feeds', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function updateHotIntelFeed(
  id: string,
  payload: Partial<HotIntelMediaFeed>
): Promise<{ ok: boolean; feed: HotIntelMediaFeed }> {
  return fetchJson(`/api/hot-intel/feeds/${encodeURIComponent(id)}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function deleteHotIntelFeed(id: string): Promise<{ ok: boolean }> {
  return fetchJson(`/api/hot-intel/feeds/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
}

export function refreshHotIntelMedia(): Promise<{
  ok: boolean;
  totalInserted: number;
  lastRefreshedAt?: string | null;
  sources: Array<{ id: string; name: string; ok: boolean; count: number; error?: string; ms: number }>;
}> {
  return fetchJson('/api/hot-intel/refresh', { method: 'POST' });
}

export function trackHotIntelClick(cveId: string): Promise<{ ok: boolean; click_count: number }> {
  return fetchJson(`/api/hot-intel/${encodeURIComponent(cveId)}/click`, { method: 'POST' });
}

export function analyzeHotIntelWithAi(cveId: string): Promise<{
  ok: boolean;
  cve_id: string;
  mode: string;
  ai_verdict: string;
  ai_exploit_difficulty: string;
  ai_summary: string;
}> {
  return fetchJson(`/api/hot-intel/${encodeURIComponent(cveId)}/ai-analyze`, { method: 'POST' });
}

// =========================================================================
// AgenticSOC (Native Unified API Client under /agentic-soc/api/*)
// =========================================================================
export interface AgenticSocTicketSummary {
  id: string;
  title: string;
  severity: string;
  status?: string;
  assignee: string | null;
  first_seen_at: string;
  created_at?: string;
  acknowledged_at?: string | null;
  resolved_at: string | null;
}

export interface AgenticSocTicketsResponse {
  total: number;
  resolved: number;
  acknowledged: number;
  mttd: number | null;
  mtta: number | null;
  mttr: number | null;
  p90: number | null;
  tickets: AgenticSocTicketSummary[];
}

export interface AgenticSocEvidence {
  event_id: string;
  event_time: string;
  source_id: string;
  payload: Record<string, any>;
}

export interface AgenticSocTicketDetail extends AgenticSocTicketSummary {
  status: string;
  group_key: string;
  last_seen_at: string;
  created_at: string;
  acknowledged_at: string | null;
  resolution: string | null;
  judgment: string | null;
  response_action: string | null;
  evidence: AgenticSocEvidence[];
  missingEvidenceCount: number;
  history: Array<{
    actor: string;
    action: string;
    created_at: string;
    details: { judgment?: string; responseAction?: string; resolution?: string };
  }>;
  alerts: Array<{
    id: string;
    title: string;
    severity: string;
    hit_count: number;
    evidence_refs: string[];
  }>;
}

export interface AgenticSocNoiseRun {
  day: string;
  seed: number;
  semanticAdapter: string;
  semanticNote: string;
  logs: number;
  benignSkipped: number;
  staticAlerts: number;
  suppressed: number;
  funnel: Array<{ id: string; name: string; input: number; output: number; detail: string }>;
  ruleDrops: Array<{ reason: string; count: number }>;
  routes: Array<{ channel: string; count: number }>;
  logsDetail: Array<{
    id: string;
    at: string;
    family: string;
    line: string;
    src: string;
    asset: string;
    account: string;
    alertId: string | null;
    ruleId: string | null;
    verdict: string;
  }>;
  alertsDetail: Array<{
    id: string;
    at: string;
    logId: string;
    line: string;
    family: string;
    ruleId: string;
    src: string;
    asset: string;
    account: string;
    outcome: string;
    layer1: string;
    intentId: string | null;
    intentTitle: string | null;
    semantic: string;
    note: string;
  }>;
  events: Array<{
    id: string;
    title: string;
    family: string;
    src: string;
    asset: string;
    account: string;
    alerts: number;
    first: string;
    last: string;
    priority: string;
    keep: boolean;
    why: string;
    suggestion: string;
    route: string;
    hits: number;
    groupKey: string;
    groupBy: string;
    windowSec: number;
    spanSec: number;
    ruleId: string;
  }>;
}

export interface AgenticSocSshReplayResult {
  runId: string;
  ruleId: string;
  sourceId: string;
  executor: string;
  executedAt: string;
  from: string;
  to: string;
  query: string;
  scanned: number;
  elapsedMs: number;
  findings: Array<{
    src_ip: string;
    account: string;
    host: string;
    first_seen: string;
    last_seen: string;
    failures_15m: number;
    attempts_1m: number;
    distinct_accounts: number;
    accounts: string[];
    success_after: boolean;
    severity: 'critical' | 'high' | 'medium' | 'low';
    reason: string;
  }>;
}

export interface AgenticSocModelConnection {
  id: string;
  endpoint: string;
  model: string;
  checked_at: string | null;
  ok: boolean | null;
  has_key: boolean;
}

export function fetchAgenticSocHealth(): Promise<{
  service: string;
  ok: boolean;
  latencyMs?: number;
  serverTime?: string;
  schemaVersion?: number;
  error?: string;
}> {
  return fetchJson('/agentic-soc/api/health');
}

export function fetchAgenticSocTicketsSummary(): Promise<{
  total: number;
  resolved: number;
  tickets?: Array<Record<string, any>>;
}> {
  return fetchJson('/agentic-soc/api/v1/incident-tickets?days=366');
}

export function fetchAgenticSocTickets(days = 366): Promise<AgenticSocTicketsResponse> {
  return fetchJson(`/agentic-soc/api/v1/incident-tickets?days=${days}`);
}

export function fetchAgenticSocTicketDetail(id: string): Promise<AgenticSocTicketDetail> {
  return fetchJson(`/agentic-soc/api/v1/incident-tickets/${encodeURIComponent(id)}`);
}

export function patchAgenticSocTicket(
  id: string,
  body: { action: 'claim' | 'update' | 'resolve'; judgment?: string; responseAction?: string; resolution?: string }
): Promise<{ ok?: boolean }> {
  return fetchJson(`/agentic-soc/api/v1/incident-tickets/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
}

export function fetchAgenticSocNoiseSim(seed = 1, refresh = false): Promise<AgenticSocNoiseRun> {
  if (refresh) {
    return fetchJson('/agentic-soc/api/private-cloud/noise-sim', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ seed }),
    });
  }
  return fetchJson(`/agentic-soc/api/private-cloud/noise-sim?seed=${seed}`);
}

export function triggerAgenticSocSshReplay(): Promise<AgenticSocSshReplayResult> {
  return fetchJson('/agentic-soc/api/private-cloud/ssh-replay', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      ruleId: 'DET-SSH-BRUTE-001',
      sourceId: 'linux-audit',
      from: '2026-09-20T06:00:00+08:00',
      to: '2026-09-20T06:30:00+08:00',
      maxRows: 500,
    }),
  });
}

export function fetchAgenticSocModels(): Promise<AgenticSocModelConnection[]> {
  return fetchJson('/agentic-soc/api/v1/models');
}

export function saveAgenticSocModel(
  id: string,
  endpoint: string,
  model: string,
  apiKey?: string
): Promise<{ ok: boolean }> {
  return fetchJson(`/agentic-soc/api/v1/models/${encodeURIComponent(id)}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ endpoint, model, ...(apiKey ? { apiKey } : {}) }),
  });
}

export function testAgenticSocModel(id: string): Promise<{ ok: boolean; error?: string }> {
  return fetchJson(`/agentic-soc/api/v1/models/${encodeURIComponent(id)}/test`, {
    method: 'POST',
  });
}

export function fetchAgenticSocIngestionHealth(): Promise<{
  checkpoints: Array<{ source_id?: string; last_event_time?: string; updated_at?: string; lag_seconds?: number }>;
}> {
  return fetchJson('/agentic-soc/api/v1/ingestion/health');
}

export function fetchAgenticSocBackendState(): Promise<{
  revision: number;
  initialized: boolean;
  state: Record<string, any> | null;
}> {
  return fetchJson('/agentic-soc/api/backend/state');
}

// =========================================================================
// Data Security Center (DSC)
// =========================================================================
export interface DataSecurityOverview {
  totalAssets: number;
  byType: { db_table: number; api_endpoint: number; account_data: number };
  byLevel: { L1: number; L2: number; L3: number; L4: number };
  protectedAssets: number;
  lineageEdges: number;
  rulesTotal: number;
  rulesActive: number;
  maskingTotal: number;
  maskingActive: number;
  baselineScore: number;
  baselinePass: number;
  baselineTotal: number;
  openRiskEvents: number;
  totalRiskEvents: number;
}

export interface DataSecurityAsset {
  id: string;
  asset_type: 'db_table' | 'api_endpoint' | 'account_data';
  name: string;
  source_system: string;
  schema_name: string;
  record_count: number;
  sensitivity_level: 'L1' | 'L2' | 'L3' | 'L4';
  category: string;
  owner: string;
  encryption_status: string;
  masking_policy: string;
  columns_json: Array<{ name: string; type: string }>;
  last_scanned_at: string;
}

export interface DataLineageEdge {
  id: string;
  source_asset_id: string;
  target_asset_id: string;
  transform_type: string;
  pipeline_name: string;
  sensitivity_propagated: string;
  source: { id: string; name: string; asset_type: string; sensitivity_level: string };
  target: { id: string; name: string; asset_type: string; sensitivity_level: string };
}

export interface DataClassificationRule {
  id: string;
  name: string;
  pattern: string;
  target_category: string;
  sensitivity_level: 'L1' | 'L2' | 'L3' | 'L4';
  enabled: boolean;
  hit_count: number;
}

export interface DataMaskingPolicy {
  id: string;
  policy_mode: 'column_encryption' | 'data_encryption' | 'api_dynamic';
  name: string;
  algorithm: string;
  scope: string;
  target_table: string;
  target_column: string;
  kms_key_alias: string;
  api_endpoint: string;
  sample_before: string;
  sample_after: string;
  enabled: boolean;
}

export interface DataBaselineCheck {
  id: string;
  category: string;
  check_domain: string;
  risk_level: 'high' | 'medium' | 'low';
  affected_asset: string;
  title: string;
  standard: string;
  status: 'pass' | 'warn' | 'fail';
  detail: string;
  remediation: string;
  checked_at: string;
}

export interface DataRiskEvent {
  id: string;
  event_type: string;
  scenario: 'data_exfiltration' | 'privilege_abuse' | 'db_risk_op' | 'api_security' | 'host_intrusion';
  rule_id?: string;
  log_source: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  asset_name: string;
  actor: string;
  source_ip: string;
  detail: string;
  raw_log?: string;
  status: 'open' | 'investigating' | 'resolved';
  occurred_at: string;
  readonly?: boolean;
}

export interface DataAuditRule {
  id: string;
  name: string;
  scenario: 'data_exfiltration' | 'privilege_abuse' | 'db_risk_op' | 'api_security' | 'host_intrusion';
  severity: 'critical' | 'high' | 'medium' | 'low';
  log_source: string;
  match_pattern: string;
  threshold_count: number;
  action: 'alert' | 'block' | 'soar';
  description: string;
  enabled: boolean;
  hit_count: number;
}

export interface UnifiedAuditResponse {
  items: DataRiskEvent[];
  scenarioCounts: {
    all: number;
    data_exfiltration: number;
    privilege_abuse: number;
    db_risk_op: number;
    api_security: number;
    host_intrusion: number;
  };
  stats: {
    total: number;
    open: number;
    criticalOrHigh: number;
  };
}

export interface ApiMaskTransformResult {
  ok: boolean;
  mode: string;
  algorithm: string;
  hitCount: number;
  matchedFields: string[];
  elapsedMs: number;
  transformed: any;
}

export function fetchDataSecurityOverview(): Promise<DataSecurityOverview> {
  return fetchJson('/api/data-security/overview');
}

export function triggerDataSecurityDiscover(): Promise<{ ok: boolean; overview: DataSecurityOverview }> {
  return fetchJson('/api/data-security/discover', { method: 'POST' });
}

export function fetchDataAssets(params?: { asset_type?: string; sensitivity?: string; q?: string }): Promise<{ items: DataSecurityAsset[] }> {
  const qs = new URLSearchParams();
  if (params?.asset_type) qs.set('asset_type', params.asset_type);
  if (params?.sensitivity) qs.set('sensitivity', params.sensitivity);
  if (params?.q) qs.set('q', params.q);
  const s = qs.toString() ? `?${qs.toString()}` : '';
  return fetchJson(`/api/data-security/assets${s}`);
}

export function fetchDataLineage(): Promise<{ nodes: DataSecurityAsset[]; edges: DataLineageEdge[] }> {
  return fetchJson('/api/data-security/lineage');
}

export function fetchDataCatalog(q = ''): Promise<{
  groups: Array<{ category: string; count: number; maxSensitivity: string; items: DataSecurityAsset[] }>;
}> {
  const qs = q ? `?q=${encodeURIComponent(q)}` : '';
  return fetchJson(`/api/data-security/catalog${qs}`);
}

export function fetchClassificationRules(): Promise<{ items: DataClassificationRule[] }> {
  return fetchJson('/api/data-security/rules');
}

export function createClassificationRule(payload: {
  name: string;
  pattern: string;
  target_category: string;
  sensitivity_level: 'L1' | 'L2' | 'L3' | 'L4';
}): Promise<{ ok: boolean; rule: DataClassificationRule }> {
  return fetchJson('/api/data-security/rules', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function toggleClassificationRule(id: string, enabled: boolean): Promise<{ ok: boolean; rule: DataClassificationRule }> {
  return fetchJson(`/api/data-security/rules/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ enabled }),
  });
}

export function fetchMaskingPolicies(): Promise<{ items: DataMaskingPolicy[] }> {
  return fetchJson('/api/data-security/masking');
}

export function createMaskingPolicy(payload: {
  policy_mode: 'column_encryption' | 'data_encryption' | 'api_dynamic';
  name: string;
  algorithm: string;
  scope?: string;
  target_table?: string;
  target_column?: string;
  kms_key_alias?: string;
  api_endpoint?: string;
}): Promise<{ ok: boolean; policy: DataMaskingPolicy }> {
  return fetchJson('/api/data-security/masking', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function transformApiMasking(payload: {
  mode: 'auto_mask' | 'field_encrypt' | 'field_decrypt' | 'field_hash';
  fields?: string[];
  payload: any;
}): Promise<ApiMaskTransformResult> {
  return fetchJson('/api/data-security/api-masking/transform', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function toggleMaskingPolicy(id: string, enabled: boolean): Promise<{ ok: boolean; policy: DataMaskingPolicy }> {
  return fetchJson(`/api/data-security/masking/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ enabled }),
  });
}

export function fetchDataBaselines(): Promise<{ items: DataBaselineCheck[] }> {
  return fetchJson('/api/data-security/baselines');
}

export function triggerBaselineScan(): Promise<{ ok: boolean; items: DataBaselineCheck[]; overview: DataSecurityOverview }> {
  return fetchJson('/api/data-security/baselines/scan', { method: 'POST' });
}

export function fetchAuditRules(scenario = 'all'): Promise<{ items: DataAuditRule[] }> {
  const qs = scenario && scenario !== 'all' ? `?scenario=${encodeURIComponent(scenario)}` : '';
  return fetchJson(`/api/data-security/audit-rules${qs}`);
}

export function createAuditRule(payload: {
  name: string;
  scenario: DataAuditRule['scenario'];
  severity: DataAuditRule['severity'];
  log_source: string;
  match_pattern: string;
  action: DataAuditRule['action'];
  description?: string;
}): Promise<{ ok: boolean; rule: DataAuditRule }> {
  return fetchJson('/api/data-security/audit-rules', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function toggleAuditRule(id: string, enabled: boolean): Promise<{ ok: boolean; rule: DataAuditRule }> {
  return fetchJson(`/api/data-security/audit-rules/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ enabled }),
  });
}

export function fetchUnifiedAuditEvents(params?: {
  scenario?: string;
  status?: string;
  severity?: string;
  q?: string;
}): Promise<UnifiedAuditResponse> {
  const qs = new URLSearchParams();
  if (params?.scenario) qs.set('scenario', params.scenario);
  if (params?.status) qs.set('status', params.status);
  if (params?.severity) qs.set('severity', params.severity);
  if (params?.q) qs.set('q', params.q);
  const s = qs.toString() ? `?${qs.toString()}` : '';
  return fetchJson(`/api/data-security/unified-audit${s}`);
}

export function ingestAuditLog(payload: {
  log_source: string;
  actor: string;
  source_ip: string;
  asset_name: string;
  message: string;
  scenario?: string;
}): Promise<{ ok: boolean; matchedRules: DataAuditRule[]; event: DataRiskEvent }> {
  return fetchJson('/api/data-security/audit/ingest', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function fetchDataRiskEvents(params?: { status?: string; severity?: string }): Promise<{ items: DataRiskEvent[] }> {
  const qs = new URLSearchParams();
  if (params?.status) qs.set('status', params.status);
  if (params?.severity) qs.set('severity', params.severity);
  const s = qs.toString() ? `?${qs.toString()}` : '';
  return fetchJson(`/api/data-security/risk-events${s}`);
}

export function updateDataRiskEventStatus(id: string, status: 'open' | 'investigating' | 'resolved'): Promise<{ ok: boolean; event: DataRiskEvent }> {
  return fetchJson(`/api/data-security/risk-events/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ status }),
  });
}

// =========================================================================
// Asset Governance Platform (Cloud API / PAM / Manual Hosts, DB, Web, Open Agents)
// =========================================================================
export interface PlatformHost {
  id: string;
  hostname: string;
  ip_address: string;
  public_ip: string;
  os_name: string;
  vendor: string;
  region: string;
  business_unit: string;
  owner: string;
  source_type: string;
  source_id: string;
  ports: string;
  components_json: Array<Record<string, any>>;
  status: string;
  last_synced_at: string;
}

export interface PlatformDatabase {
  id: string;
  name: string;
  engine: string;
  version: string;
  host: string;
  port: number;
  business_unit: string;
  owner: string;
  source_type: string;
  status: string;
  latency_ms: number | null;
  detected_banner: string;
  tls_enabled: boolean;
  last_scanned_at: string | null;
}

export interface PlatformWebsite {
  id: string;
  target: string;
  target_type: 'domain' | 'ip';
  root_domain: string;
  protocol: string;
  port: number;
  resolved_ip: string;
  http_status: number | null;
  title: string;
  server_header: string;
  tech_stack: string;
  tls_issuer: string;
  business_unit: string;
  owner: string;
  source_type: string;
  status: string;
  last_scanned_at: string | null;
}

export interface AssetIntegration {
  id: string;
  name: string;
  category: 'cloud_api' | 'pam_bastion' | 'db_api';
  provider: string;
  endpoint: string;
  region: string;
  auth_key: string;
  has_secret: boolean;
  secret_masked: string;
  enabled: boolean;
  last_status: string;
  last_message: string;
  synced_count: number;
  last_synced_at: string | null;
}

export function fetchPlatformHosts(): Promise<{ items: PlatformHost[] }> {
  return fetchJson('/api/asset-platform/hosts');
}

export function createPlatformHost(payload: Partial<PlatformHost> & { components?: Array<Record<string, any>> }): Promise<{ ok: boolean; host: PlatformHost }> {
  return fetchJson('/api/asset-platform/hosts', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function deletePlatformHost(id: string): Promise<{ ok: boolean }> {
  return fetchJson(`/api/asset-platform/hosts/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export function fetchPlatformDatabases(): Promise<{ items: PlatformDatabase[] }> {
  return fetchJson('/api/asset-platform/databases');
}

export function createPlatformDatabase(payload: Partial<PlatformDatabase>): Promise<{ ok: boolean; database: PlatformDatabase }> {
  return fetchJson('/api/asset-platform/databases', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function scanPlatformDatabase(id: string): Promise<{ ok: boolean; database: PlatformDatabase }> {
  return fetchJson(`/api/asset-platform/databases/${encodeURIComponent(id)}/scan`, { method: 'POST' });
}

export function deletePlatformDatabase(id: string): Promise<{ ok: boolean }> {
  return fetchJson(`/api/asset-platform/databases/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export function fetchPlatformWebsites(): Promise<{ items: PlatformWebsite[] }> {
  return fetchJson('/api/asset-platform/websites');
}

export function createPlatformWebsite(payload: Partial<PlatformWebsite>): Promise<{ ok: boolean; website: PlatformWebsite }> {
  return fetchJson('/api/asset-platform/websites', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function scanPlatformWebsite(id: string): Promise<{ ok: boolean; website: PlatformWebsite }> {
  return fetchJson(`/api/asset-platform/websites/${encodeURIComponent(id)}/scan`, { method: 'POST' });
}

export function discoverRootDomain(payload: {
  root_domain: string;
  custom_subdomains?: string;
  business_unit?: string;
  owner?: string;
}): Promise<{ ok: boolean; root_domain: string; checkedCount: number; resolvedCount: number; discovered: PlatformWebsite[] }> {
  return fetchJson('/api/asset-platform/websites/discover-domain', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function deletePlatformWebsite(id: string): Promise<{ ok: boolean }> {
  return fetchJson(`/api/asset-platform/websites/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export function fetchAssetIntegrations(): Promise<{ items: AssetIntegration[] }> {
  return fetchJson('/api/asset-platform/integrations');
}

export function createAssetIntegration(payload: {
  name: string;
  category: 'cloud_api' | 'pam_bastion' | 'db_api';
  provider: string;
  endpoint: string;
  region?: string;
  auth_key?: string;
  auth_secret?: string;
}): Promise<{ ok: boolean; integration: AssetIntegration }> {
  return fetchJson('/api/asset-platform/integrations', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function syncAssetIntegration(id: string): Promise<{ ok: boolean; status: string; message: string; synced: number }> {
  return fetchJson(`/api/asset-platform/integrations/${encodeURIComponent(id)}/sync`, { method: 'POST' });
}

export function deleteAssetIntegration(id: string): Promise<{ ok: boolean }> {
  return fetchJson(`/api/asset-platform/integrations/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export function ingestOpenAgentHeartbeat(payload: {
  agent_type: string;
  hostname: string;
  ip_address?: string;
  os_name?: string;
  ports?: string | number[];
  components?: Array<Record<string, any>>;
  business_unit?: string;
}): Promise<{ ok: boolean; host: PlatformHost }> {
  return fetchJson('/api/asset-platform/agents/heartbeat', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}
