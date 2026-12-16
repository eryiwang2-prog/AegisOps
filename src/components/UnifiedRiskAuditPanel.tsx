import React, { useCallback, useEffect, useState } from 'react';
import { Activity, CheckCircle2, Search, Siren, Terminal } from 'lucide-react';
import {
  createAuditRule,
  fetchAuditRules,
  fetchUnifiedAuditEvents,
  ingestAuditLog,
  toggleAuditRule,
  updateDataRiskEventStatus,
  type DataAuditRule,
  type UnifiedAuditResponse,
} from '../api';

type AuditScenario = 'all' | 'data_exfiltration' | 'privilege_abuse' | 'db_risk_op' | 'api_security' | 'host_intrusion';

interface UnifiedRiskAuditPanelProps {
  onLaunchSoar: (cveId: string, title: string, severity?: 'critical' | 'high' | 'medium' | 'low') => Promise<void> | void;
}

const SCENARIO_META: Record<Exclude<AuditScenario, 'all'>, { label: string; badgeCls: string }> = {
  data_exfiltration: { label: '数据防泄漏与导出', badgeCls: 'bg-rose-50 text-rose-700 border-rose-200' },
  privilege_abuse: { label: '特权账号与越权', badgeCls: 'bg-amber-50 text-amber-700 border-amber-200' },
  db_risk_op: { label: '数据库高危操作', badgeCls: 'bg-purple-50 text-purple-700 border-purple-200' },
  api_security: { label: 'API 异常调用', badgeCls: 'bg-sky-50 text-sky-700 border-sky-200' },
  host_intrusion: { label: '主机入侵威胁', badgeCls: 'bg-red-100 text-red-800 border-red-300' },
};

const INGEST_PRESETS = [
  {
    label: 'L4敏感表批量导出',
    scenario: 'data_exfiltration' as const,
    log_source: 'postgres_audit',
    actor: 'ops-export',
    source_ip: '10.18.2.41',
    asset_name: 'public.ai_providers',
    message: 'COPY (SELECT * FROM ai_providers) TO STDOUT CSV HEADER',
  },
  {
    label: '生产库 DROP 操作',
    scenario: 'db_risk_op' as const,
    log_source: 'postgres_audit',
    actor: 'dba-temp',
    source_ip: '10.18.9.12',
    asset_name: 'public.incident_work_orders',
    message: 'DROP TABLE incident_work_orders CASCADE',
  },
  {
    label: 'API 返回疑似明文密钥',
    scenario: 'data_exfiltration' as const,
    log_source: 'api_gateway',
    actor: 'svc-report',
    source_ip: '172.20.0.15',
    asset_name: '/api/ai/providers',
    message: 'response body exposed plaintext sk-live-91f8c2a4d09b3e77 leak',
  },
  {
    label: 'SSH 暴破后登录成功',
    scenario: 'host_intrusion' as const,
    log_source: 'linux_audit',
    actor: 'root',
    source_ip: '203.0.113.88',
    asset_name: 'prod-app-01',
    message: 'sshd ssh_brute_force_success Accepted password after 26 failed attempts',
  },
];

function mapSeverityToSoar(sev?: string): 'critical' | 'high' | 'medium' | 'low' {
  const s = String(sev || '').toLowerCase();
  if (s === 'critical' || s === '严重') return 'critical';
  if (s === 'high' || s === '高') return 'high';
  if (s === 'low' || s === '低') return 'low';
  return 'medium';
}

export const UnifiedRiskAuditPanel: React.FC<UnifiedRiskAuditPanelProps> = ({ onLaunchSoar }) => {
  const [unifiedAudit, setUnifiedAudit] = useState<UnifiedAuditResponse | null>(null);
  const [auditRules, setAuditRules] = useState<DataAuditRule[]>([]);
  const [auditScenario, setAuditScenario] = useState<AuditScenario>('all');
  const [auditStatusFilter, setAuditStatusFilter] = useState<'all' | 'open' | 'investigating' | 'resolved'>('all');
  const [auditQuery, setAuditQuery] = useState('');
  const [busyMsg, setBusyMsg] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);

  const [ingestForm, setIngestForm] = useState({
    log_source: 'postgres_audit',
    scenario: 'data_exfiltration' as Exclude<AuditScenario, 'all'>,
    actor: 'ops-export',
    source_ip: '10.18.2.41',
    asset_name: 'public.ai_providers',
    message: 'COPY (SELECT * FROM ai_providers) TO STDOUT CSV HEADER',
  });

  const [newAuditRule, setNewAuditRule] = useState({
    name: '',
    scenario: 'data_exfiltration' as DataAuditRule['scenario'],
    severity: 'high' as DataAuditRule['severity'],
    log_source: 'postgres_audit',
    match_pattern: '',
    action: 'alert' as DataAuditRule['action'],
    description: '',
  });

  const showToast = (msg: string) => {
    setToast(msg);
    setTimeout(() => setToast((prev) => (prev === msg ? null : prev)), 5000);
  };

  const loadAudit = useCallback(async () => {
    const [ua, ar] = await Promise.all([
      fetchUnifiedAuditEvents({ scenario: auditScenario, status: auditStatusFilter, q: auditQuery }).catch(() => null),
      fetchAuditRules(auditScenario).catch(() => ({ items: [] })),
    ]);
    if (ua) setUnifiedAudit(ua);
    if (ar?.items) setAuditRules(ar.items);
  }, [auditScenario, auditStatusFilter, auditQuery]);

  useEffect(() => {
    loadAudit();
  }, [loadAudit]);

  return (
    <div className="space-y-4 text-xs">
      {toast && (
        <div className="px-4 py-2.5 rounded-xl bg-indigo-50 border border-indigo-200 text-indigo-900 flex items-center justify-between gap-2">
          <span>{toast}</span>
          <button type="button" onClick={() => setToast(null)} className="text-indigo-500 font-bold cursor-pointer">
            ✕
          </button>
        </div>
      )}

      {/* 5-Scenario Filter Bar */}
      <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-3 shadow-2xs flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5">
          {(
            [
              ['all', `全部审计场景 (${unifiedAudit?.scenarioCounts.all ?? 0})`],
              ['data_exfiltration', `数据防泄漏与导出 (${unifiedAudit?.scenarioCounts.data_exfiltration ?? 0})`],
              ['privilege_abuse', `特权账号与越权 (${unifiedAudit?.scenarioCounts.privilege_abuse ?? 0})`],
              ['db_risk_op', `数据库高危操作 (${unifiedAudit?.scenarioCounts.db_risk_op ?? 0})`],
              ['api_security', `API 异常调用 (${unifiedAudit?.scenarioCounts.api_security ?? 0})`],
              ['host_intrusion', `主机入侵威胁 (${unifiedAudit?.scenarioCounts.host_intrusion ?? 0})`],
            ] as Array<[AuditScenario, string]>
          ).map(([sc, label]) => (
            <button
              key={sc}
              type="button"
              onClick={() => setAuditScenario(sc)}
              className={`px-3 py-1.5 rounded-lg font-semibold cursor-pointer transition-colors ${
                auditScenario === sc
                  ? 'bg-indigo-600 text-white shadow-2xs'
                  : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
              }`}
            >
              {label}
            </button>
          ))}
        </div>
        <div className="flex items-center gap-2">
          <select
            value={auditStatusFilter}
            onChange={(e) => setAuditStatusFilter(e.target.value as any)}
            className="px-2.5 py-1.5 border border-slate-200 rounded-lg bg-slate-50"
          >
            <option value="all">全部状态</option>
            <option value="open">待处置</option>
            <option value="investigating">排查中</option>
            <option value="resolved">已闭环</option>
          </select>
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
            <input
              value={auditQuery}
              onChange={(e) => setAuditQuery(e.target.value)}
              placeholder="检索日志源 / 资产 / 账号 / 详情..."
              className="pl-8 pr-3 py-1.5 border border-slate-200 rounded-lg w-52 focus:outline-none focus:border-indigo-500"
            />
          </div>
        </div>
      </div>

      {/* Unified Log Ingestion & Scenario Audit Matching Console */}
      <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="font-bold text-slate-900 flex items-center gap-1.5">
            <Terminal className="w-4 h-4 text-indigo-600" />
            统一安全日志接入与分场景审计规则实时匹配
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-[11px] text-slate-400">快捷演练模板：</span>
            {INGEST_PRESETS.map((p) => (
              <button
                key={p.label}
                type="button"
                onClick={() =>
                  setIngestForm({
                    log_source: p.log_source,
                    scenario: p.scenario,
                    actor: p.actor,
                    source_ip: p.source_ip,
                    asset_name: p.asset_name,
                    message: p.message,
                  })
                }
                className="px-2 py-1 rounded bg-slate-100 hover:bg-indigo-50 text-slate-700 hover:text-indigo-700 font-medium cursor-pointer"
              >
                {p.label}
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-12 gap-2">
          <select
            value={ingestForm.log_source}
            onChange={(e) => setIngestForm((p) => ({ ...p, log_source: e.target.value }))}
            className="md:col-span-2 px-2.5 py-1.5 border border-slate-200 rounded-lg bg-slate-50 font-mono"
          >
            <option value="postgres_audit">postgres_audit</option>
            <option value="api_gateway">api_gateway</option>
            <option value="iam_auth">iam_auth</option>
            <option value="linux_audit">linux_audit</option>
            <option value="edr_agent">edr_agent</option>
            <option value="dsc_audit">dsc_audit</option>
          </select>
          <input
            value={ingestForm.asset_name}
            onChange={(e) => setIngestForm((p) => ({ ...p, asset_name: e.target.value }))}
            placeholder="目标表 / API / 主机"
            className="md:col-span-2 px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
          />
          <input
            value={ingestForm.actor}
            onChange={(e) => setIngestForm((p) => ({ ...p, actor: e.target.value }))}
            placeholder="操作主体"
            className="md:col-span-1 px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
          />
          <input
            value={ingestForm.source_ip}
            onChange={(e) => setIngestForm((p) => ({ ...p, source_ip: e.target.value }))}
            placeholder="源 IP"
            className="md:col-span-1 px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
          />
          <input
            value={ingestForm.message}
            onChange={(e) => setIngestForm((p) => ({ ...p, message: e.target.value }))}
            placeholder="输入原始审计日志或行为载荷..."
            className="md:col-span-4 px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
          />
          <button
            type="button"
            disabled={busyMsg === 'ingest'}
            onClick={async () => {
              setBusyMsg('ingest');
              try {
                const res = await ingestAuditLog(ingestForm);
                await loadAudit();
                showToast(
                  res.matchedRules.length > 0
                    ? `日志已接入并命中 ${res.matchedRules.length} 条场景规则（主规则：${res.matchedRules[0].name}）`
                    : '日志已接入统一审计事件库'
                );
              } catch (e: any) {
                showToast(`日志接入失败：${e?.message}`);
              } finally {
                setBusyMsg(null);
              }
            }}
            className="md:col-span-2 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer"
          >
            {busyMsg === 'ingest' ? '审计匹配中...' : '接入并审计匹配'}
          </button>
        </div>
      </div>

      {/* Unified Risk Events Table */}
      <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-100 flex items-center justify-between">
          <span className="font-bold text-slate-900 flex items-center gap-1.5">
            <Activity className="w-4 h-4 text-rose-600" /> 统一风险事件审计流 ({unifiedAudit?.items.length ?? 0})
          </span>
          <span className="text-[11px] text-slate-400">
            融合数据库审计、API 安全、数据防泄漏、特权认证失败与主机入侵日志
          </span>
        </div>
        <div className="overflow-x-auto max-h-[420px] overflow-y-auto">
          <table className="w-full text-left">
            <thead className="bg-slate-50 text-slate-500 border-b border-slate-100 sticky top-0">
              <tr>
                <th className="py-2.5 px-4">审计场景与风险事件</th>
                <th className="py-2.5 px-3">等级 / 来源</th>
                <th className="py-2.5 px-3">受影响资产</th>
                <th className="py-2.5 px-3">详情与操作主体</th>
                <th className="py-2.5 px-3">状态</th>
                <th className="py-2.5 px-4 text-right">协同处置</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {(unifiedAudit?.items || []).map((ev) => {
                const scMeta = SCENARIO_META[ev.scenario] || SCENARIO_META.data_exfiltration;
                return (
                  <tr key={ev.id} className="hover:bg-slate-50/70">
                    <td className="py-2.5 px-4">
                      <div className="flex items-center gap-1.5 flex-wrap">
                        <span className={`px-1.5 py-0.5 rounded border text-[10px] font-semibold ${scMeta.badgeCls}`}>
                          {scMeta.label}
                        </span>
                        <span className="font-bold text-slate-900">{ev.event_type}</span>
                      </div>
                      {ev.raw_log && (
                        <div className="font-mono text-[10px] text-slate-400 mt-0.5 truncate max-w-md">{ev.raw_log}</div>
                      )}
                    </td>
                    <td className="py-2.5 px-3">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                          ev.severity === 'critical' || ev.severity === 'high'
                            ? 'bg-rose-100 text-rose-700'
                            : ev.severity === 'medium'
                            ? 'bg-amber-100 text-amber-700'
                            : 'bg-slate-100 text-slate-600'
                        }`}
                      >
                        {ev.severity}
                      </span>
                      <div className="font-mono text-[10px] text-slate-400 mt-0.5">{ev.log_source}</div>
                    </td>
                    <td className="py-2.5 px-3 font-mono text-indigo-700 font-semibold">{ev.asset_name}</td>
                    <td className="py-2.5 px-3 max-w-xs">
                      <div className="text-slate-700">{ev.detail}</div>
                      <div className="text-[10px] text-slate-400 font-mono">
                        {ev.actor} ({ev.source_ip}) · {new Date(ev.occurred_at).toLocaleString()}
                      </div>
                    </td>
                    <td className="py-2.5 px-3">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                          ev.status === 'resolved'
                            ? 'bg-emerald-50 text-emerald-700'
                            : ev.status === 'investigating'
                            ? 'bg-sky-50 text-sky-700'
                            : 'bg-rose-50 text-rose-700'
                        }`}
                      >
                        {ev.status === 'resolved' ? '已闭环' : ev.status === 'investigating' ? '排查中' : '待处置'}
                      </span>
                    </td>
                    <td className="py-2.5 px-4 text-right whitespace-nowrap space-x-1">
                      {!ev.readonly && ev.status !== 'resolved' && (
                        <button
                          type="button"
                          onClick={async () => {
                            await updateDataRiskEventStatus(ev.id, ev.status === 'open' ? 'investigating' : 'resolved');
                            await loadAudit();
                          }}
                          className="inline-flex items-center gap-1 px-2 py-1 rounded bg-emerald-600 text-white font-semibold text-[11px] cursor-pointer"
                        >
                          <CheckCircle2 className="w-3 h-3" /> {ev.status === 'open' ? '排查' : '闭环'}
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() =>
                          onLaunchSoar(
                            '',
                            `[统一审计/${scMeta.label}] ${ev.event_type} (${ev.asset_name})`,
                            mapSeverityToSoar(ev.severity)
                          )
                        }
                        className="inline-flex items-center gap-1 px-2 py-1 rounded bg-rose-600 text-white font-semibold text-[11px] cursor-pointer"
                      >
                        <Siren className="w-3 h-3" /> 转SOAR
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Scenario-Based Audit Rules Matrix + Create Rule */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        <div className="xl:col-span-8 bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-100 font-bold text-slate-900">
            分场景审计规则库 ({auditRules.length})
          </div>
          <div className="divide-y divide-slate-100 max-h-[380px] overflow-y-auto">
            {auditRules.map((r) => {
              const scMeta = SCENARIO_META[r.scenario] || SCENARIO_META.data_exfiltration;
              return (
                <div key={r.id} className="p-3.5 flex items-start justify-between gap-3">
                  <div className="space-y-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className={`px-1.5 py-0.5 rounded border text-[10px] font-semibold ${scMeta.badgeCls}`}>
                        {scMeta.label}
                      </span>
                      <span className="font-bold text-slate-900">{r.name}</span>
                      <span className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-600 font-mono text-[10px]">
                        {r.log_source} · {r.action}
                      </span>
                    </div>
                    <div className="text-[11px] text-slate-500">{r.description}</div>
                    <div className="font-mono text-[10px] text-indigo-700 truncate">
                      Regex: {r.match_pattern} · 累计命中 <b className="text-slate-900">{r.hit_count}</b> 次
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={async () => {
                      await toggleAuditRule(r.id, !r.enabled);
                      await loadAudit();
                    }}
                    className={`shrink-0 px-2.5 py-1 rounded-lg font-semibold cursor-pointer ${
                      r.enabled ? 'bg-emerald-50 text-emerald-700' : 'bg-slate-100 text-slate-500'
                    }`}
                  >
                    {r.enabled ? '已启用' : '已停用'}
                  </button>
                </div>
              );
            })}
          </div>
        </div>

        <form
          onSubmit={async (e) => {
            e.preventDefault();
            if (!newAuditRule.name.trim() || !newAuditRule.match_pattern.trim()) return;
            setBusyMsg('new-audit-rule');
            try {
              await createAuditRule(newAuditRule);
              setNewAuditRule({
                name: '',
                scenario: 'data_exfiltration',
                severity: 'high',
                log_source: 'postgres_audit',
                match_pattern: '',
                action: 'alert',
                description: '',
              });
              await loadAudit();
              showToast('已新增分场景审计规则并即时生效');
            } finally {
              setBusyMsg(null);
            }
          }}
          className="xl:col-span-4 bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-2.5"
        >
          <h3 className="text-sm font-bold text-slate-900">新增场景审计规则</h3>
          <input
            required
            value={newAuditRule.name}
            onChange={(e) => setNewAuditRule((p) => ({ ...p, name: e.target.value }))}
            placeholder="规则名称，如：境外 IP 大批量查询用户表"
            className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg"
          />
          <div className="grid grid-cols-2 gap-2">
            <select
              value={newAuditRule.scenario}
              onChange={(e) => setNewAuditRule((p) => ({ ...p, scenario: e.target.value as any }))}
              className="px-2.5 py-1.5 border border-slate-200 rounded-lg bg-slate-50"
            >
              <option value="data_exfiltration">数据防泄漏与导出</option>
              <option value="privilege_abuse">特权账号与越权</option>
              <option value="db_risk_op">数据库高危操作</option>
              <option value="api_security">API 异常调用</option>
              <option value="host_intrusion">主机入侵威胁</option>
            </select>
            <select
              value={newAuditRule.severity}
              onChange={(e) => setNewAuditRule((p) => ({ ...p, severity: e.target.value as any }))}
              className="px-2.5 py-1.5 border border-slate-200 rounded-lg bg-slate-50"
            >
              <option value="critical">严重 Critical</option>
              <option value="high">高危 High</option>
              <option value="medium">中危 Medium</option>
              <option value="low">低危 Low</option>
            </select>
          </div>
          <input
            required
            value={newAuditRule.match_pattern}
            onChange={(e) => setNewAuditRule((p) => ({ ...p, match_pattern: e.target.value }))}
            placeholder="日志匹配正则，如: EXPORT_ALL|bulk_dump"
            className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
          />
          <input
            value={newAuditRule.description}
            onChange={(e) => setNewAuditRule((p) => ({ ...p, description: e.target.value }))}
            placeholder="审计规则说明..."
            className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg"
          />
          <button
            type="submit"
            disabled={busyMsg === 'new-audit-rule'}
            className="w-full py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold cursor-pointer"
          >
            保存场景审计规则
          </button>
        </form>
      </div>
    </div>
  );
};
