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
  created_at: string | null;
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
  type: 'role_assign' | 'asset_match' | 'edr_scan_fix' | 'ai_rule_bind' | 'im_webhook' | 'http_callback';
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

export function fetchEdrVulns(params?: { type?: string; status?: string }): Promise<Record<string, any>> {
  const qs = new URLSearchParams();
  if (params?.type && params.type !== 'all') qs.set('type', params.type);
  if (params?.status && params.status !== 'all') qs.set('status', params.status);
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
