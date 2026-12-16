import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Lock,
  Radar,
  RefreshCw,
  Server,
  ShieldAlert,
  Siren,
} from 'lucide-react';
import {
  fetchDataSecurityOverview,
  fetchEdrExposures,
  fetchEdrHosts,
  fetchEdrVulns,
  fetchPlatformHosts,
  fetchUnifiedAuditEvents,
  type DataRiskEvent,
  type DataSecurityOverview,
  type PlatformHost,
} from '../api';
import { useNoiseRun } from '../agentic-soc/dutyNoise';

interface AssetToxicCombinationsPanelProps {
  onLaunchSoar: (cveId: string, title: string, severity?: 'critical' | 'high' | 'medium' | 'low') => Promise<void> | void;
  onJumpToAssets?: () => void;
  onJumpToExposure?: () => void;
}

interface UnifiedRiskHost {
  key: string;
  hostname: string;
  ip: string;
  os: string;
  source: string;
  internetExposed: boolean;
  highRiskPorts: string[];
  weakFindings: string[];
  vulns: string[];
  socIntents: Array<{ title: string; priority: string; src: string }>;
  auditEvents: Array<{ title: string; severity: string; actor: string }>;
  score: number;
  dimensions: string[];
  isToxic: boolean;
}

function norm(val: unknown): string {
  return String(val || '').trim().toLowerCase();
}

export const AssetToxicCombinationsPanel: React.FC<AssetToxicCombinationsPanelProps> = ({
  onLaunchSoar,
  onJumpToAssets,
  onJumpToExposure,
}) => {
  const noise = useNoiseRun();
  const [edrHosts, setEdrHosts] = useState<Array<Record<string, any>>>([]);
  const [platformHosts, setPlatformHosts] = useState<PlatformHost[]>([]);
  const [exposures, setExposures] = useState<Array<Record<string, any>>>([]);
  const [vulns, setVulns] = useState<Array<Record<string, any>>>([]);
  const [auditEvents, setAuditEvents] = useState<DataRiskEvent[]>([]);
  const [dscOverview, setDscOverview] = useState<DataSecurityOverview | null>(null);
  const [loading, setLoading] = useState(true);
  const [filterMode, setFilterMode] = useState<'all' | 'toxic' | 'soc'>('all');
  const [launchingKey, setLaunchingKey] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [eh, ph, ex, vl, au, dsc] = await Promise.all([
        fetchEdrHosts().catch(() => ({ items: [] } as Record<string, any>)),
        fetchPlatformHosts().catch(() => ({ items: [] as PlatformHost[] })),
        fetchEdrExposures('all').catch(() => ({ items: [] } as Record<string, any>)),
        fetchEdrVulns({ type: 'all', asset_type: 'all' }).catch(() => ({ items: [] } as Record<string, any>)),
        fetchUnifiedAuditEvents({ status: 'open' }).catch(() => null),
        fetchDataSecurityOverview().catch(() => null),
      ]);
      setEdrHosts(eh?.items || eh?.hosts || (Array.isArray(eh) ? eh : []));
      setPlatformHosts(ph?.items || []);
      setExposures(ex?.items || ex?.exposures || (Array.isArray(ex) ? ex : []));
      setVulns(vl?.items || vl?.vulns || (Array.isArray(vl) ? vl : []));
      setAuditEvents(au?.items || []);
      setDscOverview(dsc);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const keptSocIntents = useMemo(() => (noise?.events || []).filter((e) => e.keep), [noise]);

  const mergedHosts = useMemo<UnifiedRiskHost[]>(() => {
    const byKey = new Map<string, UnifiedRiskHost>();
    const aliasToKey = new Map<string, string>();

    const getOrCreate = (rawHost: string, rawIp: string, defaults?: { os?: string; source?: string }): UnifiedRiskHost => {
      const hKey = norm(rawHost);
      const iKey = norm(rawIp);
      const existingKey = (hKey && aliasToKey.get(hKey)) || (iKey && aliasToKey.get(iKey));
      if (existingKey && byKey.has(existingKey)) {
        const cur = byKey.get(existingKey)!;
        if (!cur.ip && rawIp) cur.ip = rawIp;
        if ((!cur.hostname || cur.hostname === cur.ip) && rawHost) cur.hostname = rawHost;
        if (defaults?.os && !cur.os) cur.os = defaults.os;
        if (hKey) aliasToKey.set(hKey, existingKey);
        if (iKey) aliasToKey.set(iKey, existingKey);
        return cur;
      }
      const key = hKey || iKey || `host-${byKey.size + 1}`;
      const entry: UnifiedRiskHost = {
        key,
        hostname: rawHost || rawIp || key,
        ip: rawIp || '',
        os: defaults?.os || '',
        source: defaults?.source || '自动关联',
        internetExposed: false,
        highRiskPorts: [],
        weakFindings: [],
        vulns: [],
        socIntents: [],
        auditEvents: [],
        score: 0,
        dimensions: [],
        isToxic: false,
      };
      byKey.set(key, entry);
      if (hKey) aliasToKey.set(hKey, key);
      if (iKey) aliasToKey.set(iKey, key);
      return entry;
    };

    for (const h of edrHosts) {
      getOrCreate(String(h.hostname || ''), String(h.ip_address || h.ip || ''), {
        os: String(h.os_name || h.os || ''),
        source: '暴露面采集器',
      });
    }

    for (const ph of platformHosts) {
      getOrCreate(ph.hostname, ph.ip_address || ph.public_ip || '', {
        os: ph.os_name || '',
        source: ph.source_type === 'open_agent' ? `Agent (${ph.source_id || 'open'})` : '资产中心',
      });
    }

    for (const ex of exposures) {
      const host = getOrCreate(String(ex.hostname || ''), String(ex.ip || ex.ip_address || ''), { source: '暴露面检测' });
      const text = `${ex.kind || ''} ${ex.category || ''} ${ex.title || ''} ${ex.detail || ''} ${ex.id || ''}`;
      if (/external|public|公网|互联网|0\.0\.0\.0/i.test(`${ex.scope || ''} ${ex.exposure_scope || ''} ${text}`)) {
        host.internetExposed = true;
      }
      if (/weak|pass|auth|unauth|弱口令|未授权/i.test(text)) {
        const label = String(ex.title || ex.id || '弱口令/认证风险');
        if (!host.weakFindings.includes(label)) host.weakFindings.push(label);
      } else {
        const portLabel = String(ex.port ? `${ex.port}/${ex.service || ex.kind || 'port'}` : ex.title || ex.id || '高危端口');
        if (!host.highRiskPorts.includes(portLabel)) host.highRiskPorts.push(portLabel);
      }
    }

    for (const v of vulns) {
      const host = getOrCreate(String(v.hostname || ''), String(v.ip || v.ip_address || ''), { source: '漏洞扫描' });
      const cve = String(v.cve_id || v.title || v.rule_id || '主机漏洞');
      if (!host.vulns.includes(cve)) host.vulns.push(cve);
    }

    for (const ev of keptSocIntents) {
      const target = String(ev.asset || '').trim();
      if (!target) continue;
      const host = getOrCreate(target, /^\d+\.\d+\.\d+\.\d+$/.test(target) ? target : '', { source: 'AgenticSOC' });
      host.socIntents.push({
        title: ev.title,
        priority: ev.priority,
        src: ev.src || '-',
      });
    }

    for (const ae of auditEvents) {
      const target = String(ae.asset_name || '').trim();
      if (!target) continue;
      const host = getOrCreate(target, /^\d+\.\d+\.\d+\.\d+$/.test(target) ? target : '', { source: '统一风险审计' });
      host.auditEvents.push({
        title: ae.event_type,
        severity: ae.severity,
        actor: ae.actor || '-',
      });
    }

    const out: UnifiedRiskHost[] = [];
    for (const host of byKey.values()) {
      const dims: string[] = [];
      let score = 0;
      if (host.internetExposed) {
        dims.push('公网暴露');
        score += 20;
      }
      if (host.highRiskPorts.length > 0) {
        dims.push('高危端口');
        score += Math.min(20, host.highRiskPorts.length * 8);
      }
      if (host.weakFindings.length > 0) {
        dims.push('弱口令/弱流量');
        score += 25;
      }
      if (host.vulns.length > 0) {
        dims.push('主机漏洞');
        score += Math.min(25, host.vulns.length * 10);
      }
      if (host.socIntents.length > 0) {
        dims.push('SOC入侵告警');
        score += Math.min(35, host.socIntents.length * 18);
      }
      if (host.auditEvents.length > 0) {
        dims.push('数据审计告警');
        score += Math.min(30, host.auditEvents.length * 15);
      }
      host.dimensions = dims;
      host.score = Math.min(100, score);
      host.isToxic = dims.length >= 2;
      out.push(host);
    }

    out.sort((a, b) => {
      if (a.isToxic !== b.isToxic) return a.isToxic ? -1 : 1;
      if (b.score !== a.score) return b.score - a.score;
      return b.dimensions.length - a.dimensions.length;
    });
    return out;
  }, [edrHosts, platformHosts, exposures, vulns, keptSocIntents, auditEvents]);

  const toxicCount = useMemo(() => mergedHosts.filter((h) => h.isToxic).length, [mergedHosts]);
  const visibleHosts = useMemo(() => {
    if (filterMode === 'toxic') return mergedHosts.filter((h) => h.isToxic);
    if (filterMode === 'soc') return mergedHosts.filter((h) => h.socIntents.length > 0 || h.auditEvents.length > 0);
    return mergedHosts;
  }, [mergedHosts, filterMode]);

  const l3l4Assets = (dscOverview?.byLevel?.L3 ?? 0) + (dscOverview?.byLevel?.L4 ?? 0);

  return (
    <div className="space-y-4 text-xs">
      {/* Top Summary Strip */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-sm font-bold text-slate-900 flex items-center gap-1.5">
            <ShieldAlert className="w-4 h-4 text-rose-600" />
            暴露与有毒组合（暴露面 × 漏洞 × 运行时 SOC 告警 × 敏感数据联动）
          </h3>
          <p className="text-[11px] text-slate-500 mt-0.5">
            聚合资产中心、暴露面检测、AgenticSOC 攻击意图与统一风险审计，自动识别叠加 2 类及以上风险的优先止血资产。
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          {onJumpToAssets && (
            <button
              type="button"
              onClick={onJumpToAssets}
              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-700 font-semibold cursor-pointer"
            >
              进入资产中心 <ArrowRight className="w-3 h-3" />
            </button>
          )}
          {onJumpToExposure && (
            <button
              type="button"
              onClick={onJumpToExposure}
              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-700 font-semibold cursor-pointer"
            >
              进入暴露面检测 <ArrowRight className="w-3 h-3" />
            </button>
          )}
          <button
            type="button"
            onClick={loadAll}
            disabled={loading}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            刷新关联分析
          </button>
        </div>
      </div>

      {/* 4 KPI Cards */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="p-3.5 rounded-xl border border-rose-200/80 bg-rose-50/40">
          <div className="flex items-center justify-between text-[11px] font-semibold text-rose-700">
            <span>有毒组合资产</span>
            <AlertTriangle className="w-4 h-4 text-rose-600" />
          </div>
          <div className="mt-1 text-2xl font-extrabold font-mono text-rose-700">{toxicCount}</div>
          <div className="text-[10px] text-rose-600/80">叠加 2+ 风险维度优先处置</div>
        </div>
        <div className="p-3.5 rounded-xl border border-slate-200/80 bg-slate-50/60">
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-600">
            <span>关联资产实体</span>
            <Server className="w-4 h-4 text-indigo-600" />
          </div>
          <div className="mt-1 text-2xl font-extrabold font-mono text-slate-900">{mergedHosts.length}</div>
          <div className="text-[10px] text-slate-500">
            采集器 {edrHosts.length} · 平台主机 {platformHosts.length}
          </div>
        </div>
        <div className="p-3.5 rounded-xl border border-amber-200/80 bg-amber-50/40">
          <div className="flex items-center justify-between text-[11px] font-semibold text-amber-800">
            <span>暴露面与主机漏洞</span>
            <Radar className="w-4 h-4 text-amber-600" />
          </div>
          <div className="mt-1 text-2xl font-extrabold font-mono text-amber-800">{exposures.length + vulns.length}</div>
          <div className="text-[10px] text-amber-700">
            端口/弱口令 {exposures.length} · 漏洞 {vulns.length}
          </div>
        </div>
        <div className="p-3.5 rounded-xl border border-purple-200/80 bg-purple-50/40">
          <div className="flex items-center justify-between text-[11px] font-semibold text-purple-800">
            <span>SOC 入侵 & 审计 & 高敏资产</span>
            <Lock className="w-4 h-4 text-purple-600" />
          </div>
          <div className="mt-1 text-2xl font-extrabold font-mono text-purple-900">
            {keptSocIntents.length + auditEvents.length}
          </div>
          <div className="text-[10px] text-purple-700">
            攻击意图 {keptSocIntents.length} · 审计 {auditEvents.length} · L3/L4 {l3l4Assets}
          </div>
        </div>
      </div>

      {/* Filter Pills */}
      <div className="flex flex-wrap items-center gap-1.5">
        {(
          [
            ['all', `全部风险资产 (${mergedHosts.length})`],
            ['toxic', `仅看有毒组合 (${toxicCount})`],
            ['soc', `命中 SOC / 审计告警 (${mergedHosts.filter((h) => h.socIntents.length > 0 || h.auditEvents.length > 0).length})`],
          ] as const
        ).map(([k, label]) => (
          <button
            key={k}
            type="button"
            onClick={() => setFilterMode(k)}
            className={`px-3 py-1.5 rounded-lg font-semibold cursor-pointer transition-colors ${
              filterMode === k
                ? 'bg-indigo-600 text-white shadow-2xs'
                : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {/* Unified Asset Risk List */}
      <div className="border border-slate-200/80 rounded-xl overflow-hidden bg-white">
        {loading && mergedHosts.length === 0 ? (
          <div className="p-10 text-center text-slate-400">正在跨引擎关联分析资产暴露面与 SOC 运行时威胁...</div>
        ) : visibleHosts.length === 0 ? (
          <div className="p-10 text-center text-slate-400">当前筛选条件下暂无风险资产记录</div>
        ) : (
          <div className="divide-y divide-slate-100">
            {visibleHosts.map((h) => {
              const severity: 'critical' | 'high' | 'medium' =
                h.score >= 50 || (h.isToxic && h.socIntents.length > 0) ? 'critical' : h.score >= 25 ? 'high' : 'medium';
              return (
                <div key={h.key} className="p-3.5 hover:bg-slate-50/70 flex flex-wrap items-center justify-between gap-3">
                  <div className="min-w-0 flex-1 space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-bold text-slate-900 text-sm">{h.hostname}</span>
                      {h.ip && <span className="font-mono text-[11px] text-slate-500">{h.ip}</span>}
                      <span className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-600 text-[10px] font-semibold">
                        {h.source}
                      </span>
                      {h.isToxic && (
                        <span className="px-2 py-0.5 rounded-full bg-rose-100 text-rose-800 border border-rose-200 text-[10px] font-bold">
                          有毒组合 ({h.dimensions.length} 维叠加)
                        </span>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5 text-[10px]">
                      {h.dimensions.length === 0 ? (
                        <span className="px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 font-semibold">
                          暂未发现叠加风险
                        </span>
                      ) : (
                        h.dimensions.map((d) => (
                          <span
                            key={d}
                            className={`px-2 py-0.5 rounded font-semibold border ${
                              d.includes('SOC') || d.includes('审计')
                                ? 'bg-purple-50 text-purple-700 border-purple-200'
                                : d.includes('弱') || d.includes('公网')
                                ? 'bg-rose-50 text-rose-700 border-rose-200'
                                : 'bg-amber-50 text-amber-800 border-amber-200'
                            }`}
                          >
                            {d}
                          </span>
                        ))
                      )}
                      {h.highRiskPorts.slice(0, 3).map((p) => (
                        <span key={p} className="font-mono text-slate-500">
                          · {p}
                        </span>
                      ))}
                      {h.socIntents.slice(0, 2).map((si, idx) => (
                        <span key={idx} className="inline-flex items-center gap-1 text-purple-700 font-medium">
                          · <Activity className="w-3 h-3" /> {si.title}
                        </span>
                      ))}
                      {h.auditEvents.slice(0, 1).map((ae, idx) => (
                        <span key={idx} className="text-rose-700 font-medium">
                          · {ae.title}
                        </span>
                      ))}
                    </div>
                  </div>

                  <div className="flex items-center gap-3 shrink-0">
                    <div className="text-right">
                      <div className="text-[10px] text-slate-400">综合风险分</div>
                      <div
                        className={`text-lg font-extrabold font-mono ${
                          h.score >= 50 ? 'text-rose-600' : h.score >= 25 ? 'text-amber-600' : 'text-slate-600'
                        }`}
                      >
                        {h.score}
                      </div>
                    </div>
                    <button
                      type="button"
                      disabled={launchingKey === h.key}
                      onClick={async () => {
                        setLaunchingKey(h.key);
                        try {
                          const summaryParts = h.dimensions.length ? h.dimensions.join(' + ') : '资产风险协同排查';
                          await onLaunchSoar(
                            '',
                            `[${h.isToxic ? '有毒组合' : 'AgenticSOC资产'}] ${h.hostname}${h.ip ? ` (${h.ip})` : ''} - ${summaryParts}`,
                            severity
                          );
                        } finally {
                          setLaunchingKey(null);
                        }
                      }}
                      className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-700 text-white font-semibold cursor-pointer disabled:opacity-50"
                    >
                      <Siren className="w-3.5 h-3.5" />
                      {launchingKey === h.key ? '立案中...' : '转交 SOAR 应急'}
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
};
