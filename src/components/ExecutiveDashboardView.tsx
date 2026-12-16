import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Bell,
  CheckCircle2,
  Database,
  ExternalLink,
  FileSearch,
  Flame,
  Lock,
  Newspaper,
  Radar,
  Search,
  Shield,
  ShieldAlert,
  Siren,
  TrendingUp,
} from 'lucide-react';
import {
  fetchAgenticSocNoiseSim,
  fetchAgenticSocTickets,
  fetchAiOverview,
  fetchAlertsOverview,
  fetchDataBaselines,
  fetchDataSecurityOverview,
  fetchEdrOverview,
  fetchHotIntelRankings,
  fetchSoarIncidents,
  fetchSoarOverview,
  fetchSyncSources,
  fetchUnifiedAuditEvents,
  type AgenticSocNoiseRun,
  type AgenticSocTicketsResponse,
  type DataBaselineCheck,
  type DataSecurityOverview,
  type HotIntelResponse,
  type SoarIncidentSummary,
  type SoarOverview,
  type UnifiedAuditResponse,
} from '../api';
import type { DataSecuritySection } from './DataSecurityView';
import type { AiGeneratedRule, DashboardData, NavTab, SyncSource, TrendPoint } from '../types';
import { safeExternalUrl } from '../utils/safeUrl';
import { SeverityBadge } from './SeverityBadge';

/** Builds a smooth Catmull-Rom cubic Bezier SVG path for trend curve plotting. */
function buildSmoothSvgPath(points: Array<{ x: number; y: number }>): string {
  if (points.length === 0) return '';
  if (points.length === 1) return `M ${points[0].x.toFixed(1)} ${points[0].y.toFixed(1)}`;
  let d = `M ${points[0].x.toFixed(1)} ${points[0].y.toFixed(1)}`;
  for (let i = 0; i < points.length - 1; i++) {
    const p0 = points[i === 0 ? i : i - 1];
    const p1 = points[i];
    const p2 = points[i + 1];
    const p3 = points[i + 2 < points.length ? i + 2 : i + 1];
    const cp1x = p1.x + (p2.x - p0.x) / 6;
    const cp1y = p1.y + (p2.y - p0.y) / 6;
    const cp2x = p2.x - (p3.x - p1.x) / 6;
    const cp2y = p2.y - (p3.y - p1.y) / 6;
    d += ` C ${cp1x.toFixed(1)} ${cp1y.toFixed(1)}, ${cp2x.toFixed(1)} ${cp2y.toFixed(1)}, ${p2.x.toFixed(1)} ${p2.y.toFixed(1)}`;
  }
  return d;
}

interface ExecutiveDashboardViewProps {
  dashboardData: DashboardData | null;
  onNavigate: (tab: NavTab) => void;
  onOpenDataSecurity?: (section: DataSecuritySection) => void;
  onOpenAgenticSoc?: (tab: 'command' | 'audit') => void;
  onOpenMediaConfig?: () => void;
  onOpenCveDetail: (cveId: string) => void;
  onOpenSoarIncident: (incidentId: string) => void;
  onStartSoarIncident: (cveId: string) => Promise<void> | void;
  onStartCustomSoarIncident?: (title: string, severity?: 'critical' | 'high' | 'medium' | 'low') => Promise<void> | void;
}

const AUDIT_SCENARIO_LABELS: Record<string, { label: string; cls: string }> = {
  data_exfiltration: { label: '数据防泄漏', cls: 'bg-rose-50 text-rose-700 border-rose-200' },
  privilege_abuse: { label: '特权与越权', cls: 'bg-amber-50 text-amber-700 border-amber-200' },
  db_risk_op: { label: '数据库高危', cls: 'bg-purple-50 text-purple-700 border-purple-200' },
  api_security: { label: 'API 异常', cls: 'bg-sky-50 text-sky-700 border-sky-200' },
  host_intrusion: { label: '主机入侵', cls: 'bg-red-100 text-red-800 border-red-300' },
};

export const ExecutiveDashboardView: React.FC<ExecutiveDashboardViewProps> = ({
  dashboardData,
  onNavigate,
  onOpenDataSecurity,
  onOpenAgenticSoc,
  onOpenMediaConfig,
  onOpenCveDetail,
  onOpenSoarIncident,
  onStartSoarIncident,
  onStartCustomSoarIncident,
}) => {
  const cachedSnap = useMemo(() => {
    try {
      const raw = sessionStorage.getItem('aegisops_exec_cache_v2');
      return raw ? JSON.parse(raw) : null;
    } catch {
      return null;
    }
  }, []);

  const [hotIntel, setHotIntel] = useState<HotIntelResponse | null>(cachedSnap?.hotIntel || null);
  const [soarOverview, setSoarOverview] = useState<SoarOverview | null>(cachedSnap?.soarOverview || null);
  const [incidents, setIncidents] = useState<SoarIncidentSummary[]>(cachedSnap?.incidents || []);
  const [aiRules, setAiRules] = useState<AiGeneratedRule[]>(cachedSnap?.aiRules || []);
  const [sources, setSources] = useState<SyncSource[]>(cachedSnap?.sources || []);
  const [edrOverview, setEdrOverview] = useState<Record<string, any> | null>(cachedSnap?.edrOverview || null);
  const [alertStats, setAlertStats] = useState(cachedSnap?.alertStats || { channels: 0, subscriptions: 0 });
  const [socTickets, setSocTickets] = useState<AgenticSocTicketsResponse | null>(cachedSnap?.socTickets || null);
  const [socNoise, setSocNoise] = useState<AgenticSocNoiseRun | null>(cachedSnap?.socNoise || null);
  const [dscOverview, setDscOverview] = useState<DataSecurityOverview | null>(cachedSnap?.dscOverview || null);
  const [dscBaselines, setDscBaselines] = useState<DataBaselineCheck[]>(cachedSnap?.dscBaselines || []);
  const [unifiedAudit, setUnifiedAudit] = useState<UnifiedAuditResponse | null>(cachedSnap?.unifiedAudit || null);
  const [loading, setLoading] = useState(!cachedSnap);
  const [launchingCve, setLaunchingCve] = useState<string | null>(null);
  const [lastSyncedAt, setLastSyncedAt] = useState<string | null>(cachedSnap?.lastSyncedAt || null);
  const [hoveredTrendIdx, setHoveredTrendIdx] = useState<number | null>(null);

  useEffect(() => {
    let active = true;
    const persistSnap = (patch: Record<string, any>) => {
      try {
        const cur = JSON.parse(sessionStorage.getItem('aegisops_exec_cache_v2') || '{}');
        sessionStorage.setItem('aegisops_exec_cache_v2', JSON.stringify({ ...cur, ...patch }));
      } catch {
        // ignore storage quota errors
      }
    };

    // Progressive non-blocking loading: fast APIs paint immediately without waiting for slower ones
    const loadAll = (initial: boolean) => {
      if (initial && !cachedSnap) setLoading(true);

      fetchSoarOverview()
        .then((soarOv) => {
          if (!active || !soarOv) return;
          setSoarOverview(soarOv);
          persistSnap({ soarOverview: soarOv });
        })
        .catch(() => {});

      fetchSoarIncidents()
        .then((soarInc) => {
          if (!active) return;
          const list = soarInc?.items || [];
          setIncidents(list);
          persistSnap({ incidents: list });
        })
        .catch(() => {});

      fetchAiOverview()
        .then((ai) => {
          if (!active) return;
          const rules = ai?.rules || [];
          setAiRules(rules);
          persistSnap({ aiRules: rules });
        })
        .catch(() => {});

      fetchSyncSources()
        .then((sync) => {
          if (!active) return;
          const srcs = sync?.sources || [];
          setSources(srcs);
          persistSnap({ sources: srcs });
        })
        .catch(() => {});

      fetchEdrOverview()
        .then((edrOv) => {
          if (!active || !edrOv) return;
          setEdrOverview(edrOv);
          persistSnap({ edrOverview: edrOv });
        })
        .catch(() => {});

      fetchAlertsOverview()
        .then((alert) => {
          if (!active) return;
          const st = {
            channels: (alert?.channels || []).filter((c) => c.enabled).length,
            subscriptions: (alert?.subscriptions || []).filter((s) => s.enabled).length,
          };
          setAlertStats(st);
          persistSnap({ alertStats: st });
        })
        .catch(() => {});

      fetchAgenticSocTickets(366)
        .then((t) => {
          if (!active || !t) return;
          setSocTickets(t);
          persistSnap({ socTickets: t });
        })
        .catch(() => {});

      fetchAgenticSocNoiseSim(1, false)
        .then((n) => {
          if (!active || !n) return;
          setSocNoise(n);
          persistSnap({ socNoise: n });
        })
        .catch(() => {});

      fetchDataSecurityOverview()
        .then((ov) => {
          if (!active || !ov) return;
          setDscOverview(ov);
          persistSnap({ dscOverview: ov });
        })
        .catch(() => {});

      fetchDataBaselines()
        .then((bs) => {
          if (!active || !bs?.items) return;
          setDscBaselines(bs.items);
          persistSnap({ dscBaselines: bs.items });
        })
        .catch(() => {});

      fetchUnifiedAuditEvents({ status: 'all' })
        .then((ua) => {
          if (!active || !ua) return;
          setUnifiedAudit(ua);
          persistSnap({ unifiedAudit: ua });
        })
        .catch(() => {});

      fetchHotIntelRankings({ days: 365 })
        .then((hot) => {
          if (!active || !hot) return;
          setHotIntel(hot);
          const synced = (hot?.stats as any)?.lastRefreshedAt || new Date().toISOString();
          setLastSyncedAt(synced);
          persistSnap({ hotIntel: hot, lastSyncedAt: synced });
        })
        .catch(() => {})
        .finally(() => {
          if (active && initial) setLoading(false);
        });
    };

    loadAll(true);
    // Real-time SSE subscription: immediately sync frontend whenever backend updates media/hot-intel/settings
    let es: EventSource | null = null;
    try {
      es = new EventSource('/api/hot-intel/stream');
      es.addEventListener('hot_intel_updated', () => {
        if (active) loadAll(false);
      });
    } catch {
      // fallback to polling below if EventSource unavailable
    }
    const timer = setInterval(() => loadAll(false), 180_000);
    return () => {
      active = false;
      clearInterval(timer);
      if (es) es.close();
    };
  }, []);

  const aiStageCounts = useMemo(() => {
    let discovery = 0;
    let detection = 0;
    let protection = 0;
    for (const r of aiRules) {
      if (r.rule_type === 'waf_modsec') protection += 1;
      else if (r.rule_type === 'suricata' || r.rule_type === 'sigma') detection += 1;
      else discovery += 1;
    }
    return { total: aiRules.length, discovery, detection, protection };
  }, [aiRules]);

  const marqueeEntries = useMemo(() => {
    const cveItems = (hotIntel?.rankings || []).slice(0, 6).map((item) => ({
      kind: 'cve' as const,
      key: `cve-${item.cve_id}`,
      cve: item,
    }));
    const includeMedia = hotIntel?.settings?.include_media_in_marquee !== false;
    const mediaItems = includeMedia
      ? (hotIntel?.articles || []).slice(0, 4).map((art) => ({
          kind: 'media' as const,
          key: `media-${art.id}`,
          article: art,
        }))
      : [];
    return [...cveItems, ...mediaItems];
  }, [hotIntel]);

  const topHotVulns = (hotIntel?.rankings || []).slice(0, 6);
  const activeIncidents = incidents.slice(0, 4);
  const recentArticles = (hotIntel?.articles || []).slice(0, 4);

  const openSocTicketsCount = socTickets ? Math.max(0, Number(socTickets.total || 0) - Number(socTickets.resolved || 0)) : 0;
  const keptSocIntents = useMemo(() => (socNoise?.events || []).filter((e) => e.keep), [socNoise]);
  const totalNetEventsCount = (soarOverview?.active_incidents ?? 0) + openSocTicketsCount;

  const l3l4SensitiveCount = (dscOverview?.byLevel?.L3 ?? 0) + (dscOverview?.byLevel?.L4 ?? 0);
  const sortedBaselines = useMemo(() => {
    const rank: Record<string, number> = { fail: 0, warn: 1, pass: 2 };
    return [...dscBaselines].sort((a, b) => (rank[a.status] ?? 9) - (rank[b.status] ?? 9));
  }, [dscBaselines]);
  const baselineIssuesCount = useMemo(
    () => dscBaselines.filter((b) => b.status === 'fail' || b.status === 'warn').length,
    [dscBaselines]
  );
  const topAuditEvents = useMemo(() => {
    const items = unifiedAudit?.items || [];
    const rankStatus: Record<string, number> = { open: 0, investigating: 1, resolved: 2 };
    const rankSev: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };
    return [...items]
      .sort((a, b) => (rankStatus[a.status] ?? 9) - (rankStatus[b.status] ?? 9) || (rankSev[a.severity] ?? 9) - (rankSev[b.severity] ?? 9))
      .slice(0, 5);
  }, [unifiedAudit]);

  const currentYear = new Date().getFullYear();
  const yearlyIncidents = useMemo(() => {
    if (!incidents.length) return soarOverview?.total_incidents ?? 0;
    const yr = String(currentYear);
    const matched = incidents.filter((i) => i.created_at && i.created_at.startsWith(yr)).length;
    return matched || soarOverview?.total_incidents || incidents.length;
  }, [incidents, soarOverview, currentYear]);

  const edrHosts = Number(edrOverview?.hosts ?? 0);
  const edrComponents = Number(edrOverview?.components ?? 0);
  const edrPortExposures = Number(edrOverview?.exposure?.all?.ports ?? 0);
  const edrUnfixedVulns = Number(edrOverview?.vulns?.unfixed ?? 0);
  const edrFixedVulns = Number(edrOverview?.vulns?.fixed ?? 0);
  const currentWeaknesses = edrPortExposures + edrUnfixedVulns;

  const soarTotalWo = Number(soarOverview?.total_work_orders ?? 0);
  const soarVerifiedWo = Number(soarOverview?.verified_work_orders ?? 0);
  const soarProtectedWo = Number(soarOverview?.protected_work_orders ?? 0);
  const soarOverdueWo = Number(soarOverview?.overdue_work_orders ?? 0);

  const totalRemediable = soarTotalWo + edrUnfixedVulns + edrFixedVulns;
  const totalFixed = soarVerifiedWo + edrFixedVulns;
  const remediationRate =
    totalRemediable > 0
      ? Math.round((totalFixed / totalRemediable) * 1000) / 10
      : soarOverview?.overall_progress ?? 0;

  const coveredRuleCves = useMemo(
    () => new Set(aiRules.map((r) => r.cve_id).filter(Boolean)).size,
    [aiRules]
  );

  const trendChart = useMemo(() => {
    const pts: TrendPoint[] = (dashboardData?.trendSeries || []).slice(-30);
    if (pts.length < 2) return null;
    const W = 640;
    const H = 195;
    const padL = 42;
    const padR = 14;
    const padT = 14;
    const padB = 24;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;
    const rawMax = Math.max(10, ...pts.map((p) => Math.max(p.totalNew, p.highCritical)));
    const maxY = Math.ceil(rawMax / 10) * 10;

    const xFor = (i: number) => padL + (i / (pts.length - 1)) * plotW;
    const yFor = (v: number) => padT + plotH - (v / maxY) * plotH;

    const totalCoords = pts.map((p, i) => ({ x: xFor(i), y: yFor(p.totalNew) }));
    const highCoords = pts.map((p, i) => ({ x: xFor(i), y: yFor(p.highCritical) }));
    const totalLine = buildSmoothSvgPath(totalCoords);
    const highLine = buildSmoothSvgPath(highCoords);
    const baseY = (padT + plotH).toFixed(1);
    const totalArea = `${totalLine} L ${totalCoords[totalCoords.length - 1].x.toFixed(1)} ${baseY} L ${totalCoords[0].x.toFixed(1)} ${baseY} Z`;
    const highArea = `${highLine} L ${highCoords[highCoords.length - 1].x.toFixed(1)} ${baseY} L ${highCoords[0].x.toFixed(1)} ${baseY} Z`;

    const ticks = [0, Math.round(maxY / 3), Math.round((maxY * 2) / 3), maxY];
    return {
      pts,
      W,
      H,
      padL,
      padR,
      padT,
      padB,
      plotW,
      plotH,
      ticks,
      xFor,
      yFor,
      totalCoords,
      highCoords,
      totalLine,
      highLine,
      totalArea,
      highArea,
    };
  }, [dashboardData?.trendSeries]);

  const activeTrendIdx =
    trendChart && hoveredTrendIdx !== null && hoveredTrendIdx < trendChart.pts.length
      ? hoveredTrendIdx
      : trendChart
        ? trendChart.pts.length - 1
        : null;
  const activeTrendPoint = trendChart && activeTrendIdx !== null ? trendChart.pts[activeTrendIdx] : null;

  const woMitigatedOnly = Math.max(0, soarProtectedWo - soarVerifiedWo);
  const woRemainingOpen = Math.max(0, soarTotalWo - soarVerifiedWo - woMitigatedOnly);

  const syncedClock = lastSyncedAt
    ? new Date(lastSyncedAt).toLocaleTimeString('zh-CN', { hour: '2-digit', minute: '2-digit', hour12: false })
    : '';

  return (
    <div className="space-y-4">
      {/* 1. Heat-Driven & Live Media Real-Time Emergency Marquee Ticker */}
      {marqueeEntries.length > 0 && (
        <div className="bg-white rounded-xl border border-rose-200/80 px-3.5 py-2 shadow-2xs flex items-center gap-3 overflow-hidden">
          <div className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-rose-600 text-white text-[11px] font-bold shrink-0">
            <Flame className="w-3.5 h-3.5" />
            高热应急播报
          </div>
          <div className="flex-1 overflow-hidden relative">
            <div className="animate-vuln-marquee items-center gap-6 whitespace-nowrap">
              {[...marqueeEntries, ...marqueeEntries].map((entry, idx) =>
                entry.kind === 'cve' ? (
                  <button
                    key={`${entry.key}-${idx}`}
                    onClick={() => onOpenCveDetail(entry.cve.cve_id)}
                    className="inline-flex items-center gap-2 text-xs text-slate-700 hover:text-indigo-700 cursor-pointer"
                  >
                    <span className="px-1.5 py-0.5 rounded bg-rose-50 text-rose-700 font-mono text-[10px] font-bold">
                      应急分 {entry.cve.emergency_score}
                    </span>
                    <span className="font-mono font-bold text-slate-900">{entry.cve.cve_id}</span>
                    {entry.cve.matched_components[0] && (
                      <span className="px-1.5 py-0.5 rounded bg-indigo-50 text-indigo-700 text-[10px] font-semibold">
                        {entry.cve.matched_components[0]}
                      </span>
                    )}
                    <span className="max-w-[260px] truncate text-slate-700 font-semibold">{entry.cve.title}</span>
                  </button>
                ) : (
                  <a
                    key={`${entry.key}-${idx}`}
                    href={safeExternalUrl(entry.article.url) || '#'}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-2 text-xs text-slate-700 hover:text-indigo-700"
                  >
                    <span className="px-1.5 py-0.5 rounded bg-slate-800 text-white text-[10px] font-bold">
                      {entry.article.source_name}
                    </span>
                    <span className="max-w-[280px] truncate text-slate-800 font-semibold">{entry.article.title}</span>
                  </a>
                )
              )}
            </div>
          </div>
        </div>
      )}

      {/* 2. Top 6 Multi-Dimensional Executive KPIs (Network Security + Data Security + Risk) */}
      <div className={`grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-3 transition-opacity ${loading ? 'opacity-70' : ''}`}>
        <button
          onClick={() => onNavigate('hot_intel')}
          className="text-left bg-white rounded-xl border border-slate-200/80 hover:border-rose-300 px-3.5 py-3 shadow-2xs transition-all cursor-pointer"
        >
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
            <span>网安 · P0 应急漏洞</span>
            <Flame className="w-4 h-4 text-rose-600" />
          </div>
          <div className="mt-1 text-2xl font-extrabold text-rose-600 font-mono tabular-nums">
            {hotIntel?.stats.p0Immediate ?? 0}
          </div>
          <div className="mt-0.5 text-[11px] text-slate-400 truncate">
            暴露弱点 {currentWeaknesses} · 全量 CVE {dashboardData ? dashboardData.kpis.totalVulnerabilities.toLocaleString() : '—'}
          </div>
        </button>

        <button
          onClick={() => (onOpenAgenticSoc ? onOpenAgenticSoc('command') : onNavigate('agentic_soc'))}
          className="text-left bg-white rounded-xl border border-slate-200/80 hover:border-indigo-300 px-3.5 py-3 shadow-2xs transition-all cursor-pointer"
        >
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
            <span>网安 · 网络安全事件</span>
            <Siren className="w-4 h-4 text-indigo-600" />
          </div>
          <div className="mt-1 text-2xl font-extrabold text-slate-900 font-mono tabular-nums">
            {totalNetEventsCount}
          </div>
          <div className="mt-0.5 text-[11px] text-slate-400 truncate">
            SOAR活跃 {soarOverview?.active_incidents ?? 0} · SOC意图 {keptSocIntents.length} · 年累计 {yearlyIncidents}
          </div>
        </button>

        <button
          onClick={() => onNavigate('edr')}
          title={`SOAR 已闭环工单 ${soarVerifiedWo}/${soarTotalWo} · 主机已治漏洞 ${edrFixedVulns}/${edrUnfixedVulns + edrFixedVulns}`}
          className="text-left bg-white rounded-xl border border-slate-200/80 hover:border-emerald-300 px-3.5 py-3 shadow-2xs transition-all cursor-pointer"
        >
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
            <span>网安 · 漏洞弱点修复率</span>
            <CheckCircle2 className="w-4 h-4 text-emerald-600" />
          </div>
          <div className="mt-1 text-2xl font-extrabold text-emerald-600 font-mono tabular-nums">
            {remediationRate}%
          </div>
          <div className="mt-0.5 text-[11px] text-slate-400 truncate">
            已修复 {totalFixed}/{totalRemediable} · MTTR {soarOverview?.avg_mttr_hours ?? 0}h
          </div>
        </button>

        <button
          onClick={() => (onOpenDataSecurity ? onOpenDataSecurity('baselines') : onNavigate('data_security'))}
          className="text-left bg-white rounded-xl border border-slate-200/80 hover:border-sky-300 px-3.5 py-3 shadow-2xs transition-all cursor-pointer"
        >
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
            <span>数安 · 基线合规得分</span>
            <FileSearch className="w-4 h-4 text-sky-600" />
          </div>
          <div className="mt-1 text-2xl font-extrabold text-sky-700 font-mono tabular-nums">
            {dscOverview?.baselineScore ?? 100}%
          </div>
          <div className="mt-0.5 text-[11px] text-slate-400 truncate">
            待整改 <b className={baselineIssuesCount > 0 ? 'text-amber-600' : 'text-emerald-600'}>{baselineIssuesCount}</b> 项 · 通过 {dscOverview?.baselinePass ?? 0}/{dscOverview?.baselineTotal ?? 0}
          </div>
        </button>

        <button
          onClick={() => (onOpenDataSecurity ? onOpenDataSecurity('assets') : onNavigate('data_security'))}
          className="text-left bg-white rounded-xl border border-slate-200/80 hover:border-purple-300 px-3.5 py-3 shadow-2xs transition-all cursor-pointer"
        >
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
            <span>数安 · 高敏数据 (L3/L4)</span>
            <Lock className="w-4 h-4 text-purple-600" />
          </div>
          <div className="mt-1 text-2xl font-extrabold text-purple-700 font-mono tabular-nums">
            {l3l4SensitiveCount}
          </div>
          <div className="mt-0.5 text-[11px] text-slate-400 truncate">
            总资产 {dscOverview?.totalAssets ?? 0} · 加密脱敏 {dscOverview?.maskingActive ?? 0}/{dscOverview?.maskingTotal ?? 0}
          </div>
        </button>

        <button
          onClick={() => (onOpenAgenticSoc ? onOpenAgenticSoc('audit') : onNavigate('agentic_soc'))}
          className="text-left bg-white rounded-xl border border-slate-200/80 hover:border-amber-300 px-3.5 py-3 shadow-2xs transition-all cursor-pointer"
        >
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
            <span>风控 · 待处置风险事件</span>
            <AlertTriangle className="w-4 h-4 text-amber-600" />
          </div>
          <div className="mt-1 text-2xl font-extrabold text-amber-600 font-mono tabular-nums">
            {unifiedAudit?.stats.open ?? 0}
          </div>
          <div className="mt-0.5 text-[11px] text-slate-400 truncate">
            高危/严重 {unifiedAudit?.stats.criticalOrHigh ?? 0} · 累计审计 {unifiedAudit?.stats.total ?? 0}
          </div>
        </button>
      </div>

      {/* 3. Main Operational Row: Left (Hot TOP 6 + Real CVE Trend Curve) + Right (Active SOAR Incidents) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        {/* Left: TOP 6 + Interactive 30-Day Trend Curve */}
        <div className="xl:col-span-7 flex flex-col gap-4">
          <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden flex flex-col">
            <div className="px-4 py-3 border-b border-slate-100 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Flame className="w-4 h-4 text-rose-600" />
                <span className="text-sm font-bold text-slate-900">高热应急漏洞 TOP 6</span>
              </div>
              <button
                onClick={() => onNavigate('hot_intel')}
                className="inline-flex items-center gap-1 text-xs font-semibold text-indigo-600 hover:underline cursor-pointer"
              >
                全部热点研判 <ArrowRight className="w-3.5 h-3.5" />
              </button>
            </div>
            <div className="divide-y divide-slate-100">
              {topHotVulns.length === 0 ? (
                <div className="p-8 text-center text-xs text-slate-400">正在加载高热企业组件漏洞排行...</div>
              ) : (
                topHotVulns.map((item, idx) => (
                  <div key={item.cve_id} className="px-4 py-2.5 hover:bg-slate-50/70 flex items-center gap-2 text-xs">
                    <span className="font-mono font-bold text-slate-400 shrink-0 w-5">#{idx + 1}</span>
                    <button
                      onClick={() => onOpenCveDetail(item.cve_id)}
                      className="font-mono font-bold text-indigo-700 hover:underline cursor-pointer shrink-0"
                    >
                      {item.cve_id}
                    </button>
                    <span className="shrink-0">
                      <SeverityBadge severity={item.severity as any} compact />
                    </span>
                    {item.matched_components[0] && (
                      <span className="px-1.5 py-0.5 rounded bg-indigo-50 text-indigo-700 text-[10px] font-semibold shrink-0">
                        {item.matched_components[0]}
                      </span>
                    )}
                    <button
                      type="button"
                      onClick={() => onOpenCveDetail(item.cve_id)}
                      title={item.title}
                      className="flex-1 min-w-0 text-left truncate font-bold text-slate-900 hover:text-indigo-700 cursor-pointer"
                    >
                      {item.title}
                    </button>
                    <span
                      className="font-mono text-[11px] text-slate-400 shrink-0 tabular-nums"
                      title={`披露时间：${item.published_date ? String(item.published_date).slice(0, 10) : '未知'}`}
                    >
                      {item.published_date ? String(item.published_date).slice(0, 10) : '—'}
                    </span>
                    <span
                      className="font-mono text-[11px] font-bold text-rose-600 shrink-0"
                      title={`炒作热度 ${item.hype_score} · 利用易度 ${item.exploit_ease_score} · 媒体提及 ${item.media_mentions} 篇`}
                    >
                      应急分 {item.emergency_score}
                    </span>
                    <button
                      disabled={launchingCve === item.cve_id}
                      onClick={async () => {
                        setLaunchingCve(item.cve_id);
                        try {
                          await onStartSoarIncident(item.cve_id);
                        } finally {
                          setLaunchingCve(null);
                        }
                      }}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-rose-600 hover:bg-rose-700 text-white text-[11px] font-semibold shrink-0 cursor-pointer disabled:opacity-50"
                    >
                      <Siren className="w-3 h-3" />
                      {launchingCve === item.cve_id ? '立案中...' : '应急'}
                    </button>
                  </div>
                ))
              )}
            </div>
          </div>

          {/* Interactive Dual-Curve Vulnerability Trend Chart */}
          <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden flex-1 flex flex-col">
            <div className="px-4 py-3 border-b border-slate-100 flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <TrendingUp className="w-4 h-4 text-indigo-600" />
                <span className="text-sm font-bold text-slate-900">近期漏洞与高危披露趋势曲线</span>
                {dashboardData?.meta?.dynamicLabel && (
                  <span className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-600 text-[10px] font-semibold">
                    {dashboardData.meta.dynamicLabel}
                  </span>
                )}
              </div>
              <div className="flex items-center gap-3">
                {dashboardData && (
                  <span
                    className={`px-1.5 py-0.5 rounded text-[11px] font-mono font-semibold ${
                      dashboardData.kpis.periodNewDelta > 0
                        ? 'bg-rose-50 text-rose-600'
                        : 'bg-emerald-50 text-emerald-700'
                    }`}
                  >
                    环比 {dashboardData.kpis.periodNewDelta > 0 ? '+' : ''}
                    {dashboardData.kpis.periodNewDelta}%
                  </span>
                )}
                <button
                  onClick={() => onNavigate('trends')}
                  className="inline-flex items-center gap-1 text-xs font-semibold text-indigo-600 hover:underline cursor-pointer"
                >
                  查看全量趋势 <ArrowRight className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>

            <div className="px-4 pt-2.5 pb-3 flex-1 flex flex-col justify-between gap-2">
              <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                <div className="flex items-center gap-3 text-slate-500">
                  <span className="inline-flex items-center gap-1.5">
                    <span className="w-2.5 h-2.5 rounded-full bg-indigo-600 inline-block" />
                    新增 CVE
                  </span>
                  <span className="inline-flex items-center gap-1.5">
                    <span className="w-2.5 h-2.5 rounded-full bg-rose-600 inline-block" />
                    高危 / 超危
                  </span>
                </div>
                {activeTrendPoint && (
                  <div className="flex items-center gap-3 font-mono tabular-nums text-slate-600">
                    <span className="font-semibold text-slate-800">{activeTrendPoint.label}</span>
                    <span className="text-indigo-600 font-bold">新增 {activeTrendPoint.totalNew}</span>
                    <span className="text-rose-600 font-bold">高危 {activeTrendPoint.highCritical}</span>
                    <span className="text-amber-600">可利用 {activeTrendPoint.exploitable}</span>
                  </div>
                )}
              </div>

              {!trendChart ? (
                <div className="h-[190px] flex items-center justify-center text-xs text-slate-400">
                  正在加载全库 CVE 披露走势曲线...
                </div>
              ) : (
                <svg
                  viewBox={`0 0 ${trendChart.W} ${trendChart.H}`}
                  className="w-full h-[195px] select-none"
                  onMouseLeave={() => setHoveredTrendIdx(null)}
                >
                  <defs>
                    <linearGradient id="execTrendTotalGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#4f46e5" stopOpacity="0.22" />
                      <stop offset="100%" stopColor="#4f46e5" stopOpacity="0.01" />
                    </linearGradient>
                    <linearGradient id="execTrendHighGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#e11d48" stopOpacity="0.20" />
                      <stop offset="100%" stopColor="#e11d48" stopOpacity="0.01" />
                    </linearGradient>
                  </defs>

                  {trendChart.ticks.map((tick) => {
                    const y = trendChart.yFor(tick);
                    return (
                      <g key={tick}>
                        <line
                          x1={trendChart.padL}
                          y1={y}
                          x2={trendChart.W - trendChart.padR}
                          y2={y}
                          stroke="#e2e8f0"
                          strokeDasharray="3 3"
                        />
                        <text
                          x={trendChart.padL - 8}
                          y={y + 4}
                          textAnchor="end"
                          fontSize="11"
                          fill="#94a3b8"
                          fontFamily="ui-monospace, SFMono-Regular, monospace"
                        >
                          {tick}
                        </text>
                      </g>
                    );
                  })}

                  {trendChart.pts.map((pt, i) => {
                    const len = trendChart.pts.length;
                    const step = Math.max(1, Math.floor((len - 1) / 4));
                    if (i !== 0 && i !== len - 1 && i % step !== 0) return null;
                    if (i !== len - 1 && len - 1 - i < Math.max(1, Math.floor(step / 2))) return null;
                    return (
                      <text
                        key={`${pt.label}-${i}`}
                        x={trendChart.xFor(i)}
                        y={trendChart.H - 5}
                        textAnchor={i === 0 ? 'start' : i === len - 1 ? 'end' : 'middle'}
                        fontSize="11"
                        fill="#94a3b8"
                        fontFamily="ui-monospace, SFMono-Regular, monospace"
                      >
                        {pt.label}
                      </text>
                    );
                  })}

                  <path d={trendChart.totalArea} fill="url(#execTrendTotalGrad)" />
                  <path d={trendChart.highArea} fill="url(#execTrendHighGrad)" />
                  <path d={trendChart.totalLine} fill="none" stroke="#4f46e5" strokeWidth="2.4" strokeLinecap="round" />
                  <path d={trendChart.highLine} fill="none" stroke="#e11d48" strokeWidth="2.1" strokeLinecap="round" />

                  {activeTrendIdx !== null && (
                    <g>
                      <line
                        x1={trendChart.xFor(activeTrendIdx)}
                        y1={trendChart.padT}
                        x2={trendChart.xFor(activeTrendIdx)}
                        y2={trendChart.padT + trendChart.plotH}
                        stroke="#94a3b8"
                        strokeDasharray="3 3"
                      />
                      <circle
                        cx={trendChart.totalCoords[activeTrendIdx].x}
                        cy={trendChart.totalCoords[activeTrendIdx].y}
                        r="4"
                        fill="#4f46e5"
                        stroke="#ffffff"
                        strokeWidth="2"
                      />
                      <circle
                        cx={trendChart.highCoords[activeTrendIdx].x}
                        cy={trendChart.highCoords[activeTrendIdx].y}
                        r="4"
                        fill="#e11d48"
                        stroke="#ffffff"
                        strokeWidth="2"
                      />
                    </g>
                  )}

                  {trendChart.pts.map((pt, i) => {
                    const segW = trendChart.plotW / Math.max(1, trendChart.pts.length - 1);
                    const rx = Math.max(trendChart.padL, trendChart.xFor(i) - segW / 2);
                    const rw = i === 0 || i === trendChart.pts.length - 1 ? segW / 2 : segW;
                    return (
                      <rect
                        key={`hit-${pt.label}-${i}`}
                        x={rx}
                        y={trendChart.padT}
                        width={rw}
                        height={trendChart.plotH}
                        fill="transparent"
                        className="cursor-crosshair"
                        onMouseEnter={() => setHoveredTrendIdx(i)}
                      />
                    );
                  })}
                </svg>
              )}
            </div>
          </div>
        </div>

        {/* Right: Network Security Events (SOAR Active Incidents + AgenticSOC Live Detections) */}
        <div className="xl:col-span-5 bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden flex flex-col">
          <div className="px-4 py-3 border-b border-slate-100 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Siren className="w-4 h-4 text-indigo-600" />
              <span className="text-sm font-bold text-slate-900">网络安全事件与应急处置</span>
            </div>
            <div className="flex items-center gap-3 text-xs">
              <button
                onClick={() => (onOpenAgenticSoc ? onOpenAgenticSoc('command') : onNavigate('agentic_soc'))}
                className="font-semibold text-slate-600 hover:text-indigo-600 cursor-pointer"
              >
                AgenticSOC →
              </button>
              <button
                onClick={() => onNavigate('soar')}
                className="inline-flex items-center gap-1 font-semibold text-indigo-600 hover:underline cursor-pointer"
              >
                SOAR指挥台 <ArrowRight className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>

          <div className="divide-y divide-slate-100">
            {activeIncidents.length === 0 ? (
              <div className="p-6 text-center text-xs text-slate-400 space-y-1.5">
                <div>当前暂无活跃 SOAR 应急事件</div>
                <div>点击左侧高热漏洞「应急」即可启动全链路处置</div>
              </div>
            ) : (
              activeIncidents.map((inc) => (
                <button
                  key={inc.id}
                  onClick={() => onOpenSoarIncident(inc.id)}
                  className="w-full text-left px-4 py-2.5 hover:bg-indigo-50/40 transition-colors cursor-pointer space-y-1"
                >
                  <div className="flex items-center justify-between gap-2 text-[11px]">
                    <div className="flex items-center gap-1.5">
                      <span className="font-mono font-bold text-indigo-700">{inc.incident_no}</span>
                      <span
                        className="px-1.5 py-0.5 rounded text-[10px] font-bold text-white"
                        style={{ backgroundColor: inc.severity_color }}
                      >
                        {inc.severity_label}
                      </span>
                    </div>
                    <span
                      className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                        inc.status === 'closed' ? 'bg-emerald-50 text-emerald-700' : 'bg-amber-50 text-amber-700'
                      }`}
                    >
                      {inc.status_label} · {inc.progress_pct}%
                    </span>
                  </div>
                  <div className="text-xs font-semibold text-slate-800 line-clamp-1">{inc.title}</div>
                  <div className="flex items-center justify-between text-[11px] text-slate-500">
                    <span>负责人：{inc.commander} · 工单 {inc.verified_work_orders}/{inc.total_work_orders}</span>
                    <span className="font-mono text-[10px] text-slate-400">{inc.cve_id || '自定义'}</span>
                  </div>
                </button>
              ))
            )}
          </div>

          {/* AgenticSOC Network Security Event & High-Value Intent Highlights */}
          <div className="border-t border-slate-200/80 bg-slate-50/60 px-4 py-3 space-y-2 flex-1">
            <div className="flex items-center justify-between text-xs">
              <span className="font-bold text-slate-800 flex items-center gap-1.5">
                <Activity className="w-3.5 h-3.5 text-rose-600" />
                AgenticSOC 检出高危网络攻击意图 ({keptSocIntents.length})
              </span>
              <span className="text-[10px] font-mono text-slate-400">
                日志 {socNoise?.logs ?? 0} → {keptSocIntents.length} 条高危意图
              </span>
            </div>
            <div className="space-y-1.5">
              {keptSocIntents.slice(0, 3).map((ev) => (
                <div
                  key={ev.id}
                  className="rounded-lg bg-white border border-slate-200/80 px-3 py-2 flex items-center justify-between gap-2 text-xs"
                >
                  <button
                    type="button"
                    onClick={() => (onOpenAgenticSoc ? onOpenAgenticSoc('command') : onNavigate('agentic_soc'))}
                    className="min-w-0 flex-1 text-left cursor-pointer"
                  >
                    <div className="flex items-center gap-1.5">
                      <span
                        className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                          ev.priority === '严重'
                            ? 'bg-rose-100 text-rose-700'
                            : ev.priority === '高'
                            ? 'bg-orange-100 text-orange-700'
                            : 'bg-sky-100 text-sky-700'
                        }`}
                      >
                        {ev.priority}
                      </span>
                      <span className="font-semibold text-slate-800 truncate">{ev.title}</span>
                    </div>
                    <div className="text-[10px] text-slate-500 font-mono truncate mt-0.5">
                      {ev.src} → {ev.asset} · 命中 {ev.hits} 次 · {ev.why}
                    </div>
                  </button>
                  {onStartCustomSoarIncident && (
                    <button
                      type="button"
                      onClick={() =>
                        onStartCustomSoarIncident(
                          `[AgenticSOC] ${ev.title} (${ev.src} -> ${ev.asset})`,
                          ev.priority === '严重' ? 'critical' : 'high'
                        )
                      }
                      className="shrink-0 px-2 py-1 rounded bg-rose-50 hover:bg-rose-600 text-rose-700 hover:text-white border border-rose-200 text-[10px] font-semibold cursor-pointer transition-colors"
                    >
                      转SOAR
                    </button>
                  )}
                </div>
              ))}
              {keptSocIntents.length === 0 && (
                <div className="text-[11px] text-slate-400 py-2">正在同步 AgenticSOC 网络攻击意图与事件队列...</div>
              )}
            </div>
          </div>
        </div>
      </div>

      {/* 4. Focused Data Security Compliance & Cross-Scenario Risk Events Row */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        {/* Left: Data Security Baseline Compliance Issues */}
        <div className="xl:col-span-6 bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden flex flex-col">
          <div className="px-4 py-3 border-b border-slate-100 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <FileSearch className="w-4 h-4 text-sky-600" />
              <span className="text-sm font-bold text-slate-900">数据安全基线合规问题</span>
              <span
                className={`px-2 py-0.5 rounded-full font-mono text-[10px] font-bold ${
                  (dscOverview?.baselineScore ?? 100) >= 85
                    ? 'bg-emerald-50 text-emerald-700'
                    : 'bg-amber-50 text-amber-700'
                }`}
              >
                合规率 {dscOverview?.baselineScore ?? 100}% · 待整改 {baselineIssuesCount}
              </span>
            </div>
            <button
              onClick={() => (onOpenDataSecurity ? onOpenDataSecurity('baselines') : onNavigate('data_security'))}
              className="inline-flex items-center gap-1 text-xs font-semibold text-indigo-600 hover:underline cursor-pointer"
            >
              基线与脱敏治理 <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>

          <div className="divide-y divide-slate-100 flex-1">
            {sortedBaselines.slice(0, 5).map((b) => (
              <div key={b.id} className="px-4 py-2.5 hover:bg-slate-50/70 flex items-start justify-between gap-3 text-xs">
                <div className="min-w-0 flex-1 space-y-0.5">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span
                      className={`px-1.5 py-0.5 rounded text-[10px] font-bold uppercase ${
                        b.status === 'fail'
                          ? 'bg-rose-100 text-rose-700'
                          : b.status === 'warn'
                          ? 'bg-amber-100 text-amber-700'
                          : 'bg-emerald-50 text-emerald-700'
                      }`}
                    >
                      {b.status === 'fail' ? '不合规' : b.status === 'warn' ? '告警' : '通过'}
                    </span>
                    <span
                      className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                        b.risk_level === 'high'
                          ? 'bg-rose-50 text-rose-700'
                          : b.risk_level === 'medium'
                          ? 'bg-orange-50 text-orange-700'
                          : 'bg-slate-100 text-slate-600'
                      }`}
                    >
                      {b.risk_level === 'high' ? '高危' : b.risk_level === 'medium' ? '中危' : '低危'}
                    </span>
                    <span className="font-bold text-slate-900">{b.title}</span>
                  </div>
                  <div className="text-[11px] text-slate-600 line-clamp-1">{b.detail}</div>
                  {b.status !== 'pass' && (
                    <div className="text-[10px] text-amber-700 truncate">整改建议：{b.remediation}</div>
                  )}
                </div>
                <span className="shrink-0 px-2 py-0.5 rounded bg-indigo-50 text-indigo-700 text-[10px] font-semibold">
                  {b.check_domain || b.category}
                </span>
              </div>
            ))}
            {sortedBaselines.length === 0 && (
              <div className="p-8 text-center text-xs text-slate-400">正在加载数据安全基线检查项...</div>
            )}
          </div>

          {/* Data Assets & Encryption Quick Summary */}
          <div className="px-4 py-2.5 bg-slate-50/70 border-t border-slate-100 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-600">
            <span>
              纳管数据资产 <b className="font-mono text-slate-900">{dscOverview?.totalAssets ?? 0}</b>（库表{' '}
              {dscOverview?.byType?.db_table ?? 0} · API {dscOverview?.byType?.api_endpoint ?? 0} · 账号{' '}
              {dscOverview?.byType?.account_data ?? 0}）
            </span>
            <button
              type="button"
              onClick={() => (onOpenDataSecurity ? onOpenDataSecurity('masking') : onNavigate('data_security'))}
              className="font-semibold text-indigo-600 hover:underline cursor-pointer"
            >
              列加密/API动态脱敏 {dscOverview?.maskingActive ?? 0}/{dscOverview?.maskingTotal ?? 0} →
            </button>
          </div>
        </div>

        {/* Right: Cross-Scenario Unified Risk Events */}
        <div className="xl:col-span-6 bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden flex flex-col">
          <div className="px-4 py-3 border-b border-slate-100 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-amber-600" />
              <span className="text-sm font-bold text-slate-900">跨场景统一风险事件审计</span>
              <span className="px-2 py-0.5 rounded-full bg-amber-50 text-amber-700 font-mono text-[10px] font-bold">
                待处置 {unifiedAudit?.stats.open ?? 0} · 高危 {unifiedAudit?.stats.criticalOrHigh ?? 0}
              </span>
            </div>
            <button
              onClick={() => (onOpenAgenticSoc ? onOpenAgenticSoc('audit') : onNavigate('agentic_soc'))}
              className="inline-flex items-center gap-1 text-xs font-semibold text-indigo-600 hover:underline cursor-pointer"
            >
              进入统一风险审计 <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>

          {/* 5-Scenario Summary Pills */}
          <div className="px-4 py-2 bg-slate-50/70 border-b border-slate-100 flex flex-wrap items-center gap-1.5 text-[11px]">
            {(
              [
                ['data_exfiltration', unifiedAudit?.scenarioCounts.data_exfiltration ?? 0],
                ['privilege_abuse', unifiedAudit?.scenarioCounts.privilege_abuse ?? 0],
                ['db_risk_op', unifiedAudit?.scenarioCounts.db_risk_op ?? 0],
                ['api_security', unifiedAudit?.scenarioCounts.api_security ?? 0],
                ['host_intrusion', unifiedAudit?.scenarioCounts.host_intrusion ?? 0],
              ] as const
            ).map(([sc, cnt]) => {
              const meta = AUDIT_SCENARIO_LABELS[sc];
              return (
                <button
                  key={sc}
                  type="button"
                  onClick={() => (onOpenAgenticSoc ? onOpenAgenticSoc('audit') : onNavigate('agentic_soc'))}
                  className={`px-2 py-0.5 rounded border font-semibold cursor-pointer ${meta.cls}`}
                >
                  {meta.label} <span className="font-mono font-bold ml-0.5">{cnt}</span>
                </button>
              );
            })}
          </div>

          <div className="divide-y divide-slate-100 flex-1">
            {topAuditEvents.map((ev) => {
              const scMeta = AUDIT_SCENARIO_LABELS[ev.scenario] || AUDIT_SCENARIO_LABELS.data_exfiltration;
              return (
                <button
                  key={ev.id}
                  type="button"
                  onClick={() => (onOpenAgenticSoc ? onOpenAgenticSoc('audit') : onNavigate('agentic_soc'))}
                  className="w-full text-left px-4 py-2.5 hover:bg-slate-50/80 flex items-start justify-between gap-3 text-xs cursor-pointer"
                >
                  <div className="min-w-0 flex-1 space-y-0.5">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className={`px-1.5 py-0.5 rounded border text-[10px] font-semibold ${scMeta.cls}`}>
                        {scMeta.label}
                      </span>
                      <span
                        className={`px-1.5 py-0.5 rounded text-[10px] font-bold uppercase ${
                          ev.severity === 'critical' || ev.severity === 'high'
                            ? 'bg-rose-100 text-rose-700'
                            : ev.severity === 'medium'
                            ? 'bg-amber-100 text-amber-700'
                            : 'bg-slate-100 text-slate-600'
                        }`}
                      >
                        {ev.severity}
                      </span>
                      <span className="font-bold text-slate-900 truncate">{ev.event_type}</span>
                    </div>
                    <div className="text-[11px] text-slate-600 truncate">
                      <span className="font-mono text-indigo-700 font-semibold">{ev.asset_name}</span> · {ev.detail}
                    </div>
                  </div>
                  <div className="text-right shrink-0 space-y-0.5">
                    <span
                      className={`inline-block px-2 py-0.5 rounded text-[10px] font-bold ${
                        ev.status === 'resolved'
                          ? 'bg-emerald-50 text-emerald-700'
                          : ev.status === 'investigating'
                          ? 'bg-sky-50 text-sky-700'
                          : 'bg-rose-50 text-rose-700'
                      }`}
                    >
                      {ev.status === 'resolved' ? '已闭环' : ev.status === 'investigating' ? '排查中' : '待处置'}
                    </span>
                    <div className="font-mono text-[10px] text-slate-400">{ev.log_source}</div>
                  </div>
                </button>
              );
            })}
            {topAuditEvents.length === 0 && (
              <div className="p-8 text-center text-xs text-slate-400">正在加载统一风险审计事件流...</div>
            )}
          </div>
        </div>
      </div>

      {/* 5. Bottom Row: Live Security Media Feed + Defense & Platform Health */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        {/* Left: Live Security Media Articles */}
        <div className="xl:col-span-6 bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-100 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Newspaper className="w-4 h-4 text-indigo-600" />
              <span className="text-sm font-bold text-slate-900">全网权威安全媒体最新情报</span>
              <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-emerald-50 text-emerald-700 text-[10px] font-semibold">
                <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 animate-pulse" />
                实时自动同步{syncedClock ? ` · ${syncedClock}` : ''}
              </span>
            </div>
            <div className="flex items-center gap-3">
              {onOpenMediaConfig && (
                <button
                  type="button"
                  onClick={onOpenMediaConfig}
                  className="text-xs font-medium text-slate-500 hover:text-indigo-600 cursor-pointer"
                >
                  配置源
                </button>
              )}
              <button
                onClick={() => onNavigate('hot_intel')}
                className="text-xs font-semibold text-indigo-600 hover:underline cursor-pointer"
              >
                更多媒体流 →
              </button>
            </div>
          </div>
          <div className="divide-y divide-slate-100">
            {recentArticles.length === 0 ? (
              <div className="p-6 text-center text-xs text-slate-400">暂无媒体文章，可前往「热点情报研判」一键拉取</div>
            ) : (
              recentArticles.map((art) => {
                const href = safeExternalUrl(art.url);
                return (
                  <div key={art.id} className="px-4 py-2.5 hover:bg-slate-50/70 flex items-start justify-between gap-3 text-xs">
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-1.5 mb-0.5">
                        <span className="px-1.5 py-0.5 rounded bg-slate-800 text-white text-[10px] font-bold">
                          {art.source_name}
                        </span>
                        {art.extracted_cves.slice(0, 2).map((cve) => (
                          <button
                            key={cve}
                            onClick={() => onOpenCveDetail(cve)}
                            className="px-1.5 py-0.5 rounded bg-rose-50 text-rose-700 font-mono text-[10px] font-bold cursor-pointer"
                          >
                            {cve}
                          </button>
                        ))}
                        {art.matched_components.slice(0, 2).map((c) => (
                          <span key={c} className="px-1.5 py-0.5 rounded bg-indigo-50 text-indigo-700 text-[10px] font-semibold">
                            {c}
                          </span>
                        ))}
                      </div>
                      {href ? (
                        <a
                          href={href}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="font-semibold text-slate-800 hover:text-indigo-700 line-clamp-1 inline-flex items-center gap-1"
                        >
                          {art.title} <ExternalLink className="w-3 h-3 text-slate-400 shrink-0" />
                        </a>
                      ) : (
                        <div className="font-semibold text-slate-800 line-clamp-1">{art.title}</div>
                      )}
                    </div>
                    <span className="font-mono text-[10px] text-slate-400 whitespace-nowrap pt-0.5">
                      {new Date(art.published_at).toLocaleDateString()}
                    </span>
                  </div>
                );
              })
            )}
          </div>
        </div>

        {/* Right: 3-Stage AI Defense Coverage + 7 Data Sources + Alert Channels Health */}
        <div className="xl:col-span-6 bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-4">
          <div className="flex items-center justify-between">
            <span className="text-sm font-bold text-slate-900 flex items-center gap-2">
              <Activity className="w-4 h-4 text-emerald-600" />
              防线覆盖与平台运行健康
            </span>
            <button
              onClick={() => onNavigate('trends')}
              className="text-xs font-semibold text-indigo-600 hover:underline cursor-pointer"
            >
              查看CVE趋势大盘 →
            </button>
          </div>

          {/* 3-Stage Discovery -> Detection -> Protection Rules */}
          <div className="grid grid-cols-3 gap-2.5 text-xs">
            <button
              onClick={() => onNavigate('ai')}
              className="p-3 rounded-xl border border-sky-200/80 bg-sky-50/50 text-left cursor-pointer hover:bg-sky-50"
            >
              <div className="flex items-center gap-1.5 text-sky-800 font-bold">
                <Search className="w-3.5 h-3.5" /> 01 发现规则
              </div>
              <div className="mt-1 text-xl font-extrabold font-mono text-sky-900">{aiStageCounts.discovery}</div>
              <div className="text-[10px] text-slate-500">Nuclei / Python 暴露发现</div>
            </button>
            <button
              onClick={() => onNavigate('ai')}
              className="p-3 rounded-xl border border-purple-200/80 bg-purple-50/50 text-left cursor-pointer hover:bg-purple-50"
            >
              <div className="flex items-center gap-1.5 text-purple-800 font-bold">
                <Radar className="w-3.5 h-3.5" /> 02 检测规则
              </div>
              <div className="mt-1 text-xl font-extrabold font-mono text-purple-900">{aiStageCounts.detection}</div>
              <div className="text-[10px] text-slate-500">Suricata IDS / Sigma 流量检测</div>
            </button>
            <button
              onClick={() => onNavigate('ai')}
              className="p-3 rounded-xl border border-emerald-200/80 bg-emerald-50/50 text-left cursor-pointer hover:bg-emerald-50"
            >
              <div className="flex items-center gap-1.5 text-emerald-800 font-bold">
                <Shield className="w-3.5 h-3.5" /> 03 防护规则
              </div>
              <div className="mt-1 text-xl font-extrabold font-mono text-emerald-900">{aiStageCounts.protection}</div>
              <div className="text-[10px] text-slate-500">ModSecurity / 云WAF 阻断</div>
            </button>
          </div>

          {/* SOAR SLA & Exposure Governance Micro-Widgets */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
            <button
              type="button"
              onClick={() => onNavigate('soar')}
              className="p-3 rounded-xl border border-slate-200/80 bg-slate-50/60 hover:border-indigo-300 text-left space-y-2 cursor-pointer transition-colors"
            >
              <div className="flex items-center justify-between font-bold text-slate-800">
                <span>SOAR 工单处置与 SLA</span>
                <span className="font-mono text-emerald-600">SLA {soarOverview?.sla_rate ?? 100}%</span>
              </div>
              <div className="h-2.5 w-full rounded-full overflow-hidden flex bg-slate-200">
                {soarTotalWo > 0 && (
                  <>
                    <div
                      className="bg-emerald-500 h-full"
                      style={{ width: `${(soarVerifiedWo / soarTotalWo) * 100}%` }}
                      title={`已闭环验证 ${soarVerifiedWo}`}
                    />
                    <div
                      className="bg-sky-500 h-full"
                      style={{ width: `${(woMitigatedOnly / soarTotalWo) * 100}%` }}
                      title={`已防护待验证 ${woMitigatedOnly}`}
                    />
                    <div
                      className="bg-amber-400 h-full"
                      style={{ width: `${(woRemainingOpen / soarTotalWo) * 100}%` }}
                      title={`处置中/待认领 ${woRemainingOpen}`}
                    />
                  </>
                )}
              </div>
              <div className="flex items-center justify-between text-[11px] text-slate-500 font-mono tabular-nums">
                <span>闭环 {soarVerifiedWo}/{soarTotalWo}</span>
                <span>防护 {soarProtectedWo}</span>
                <span className={soarOverdueWo > 0 ? 'text-rose-600 font-bold' : ''}>超期 {soarOverdueWo}</span>
              </div>
            </button>

            <button
              type="button"
              onClick={() => onNavigate('edr')}
              className="p-3 rounded-xl border border-slate-200/80 bg-slate-50/60 hover:border-amber-300 text-left space-y-2 cursor-pointer transition-colors"
            >
              <div className="flex items-center justify-between font-bold text-slate-800">
                <span>暴露面资产与弱点治理</span>
                <span className="text-[11px] text-indigo-600 font-semibold">进入治理 →</span>
              </div>
              <div className="grid grid-cols-4 gap-1.5 text-center font-mono tabular-nums">
                <div className="rounded-lg bg-white border border-slate-200/70 py-1">
                  <div className="text-[10px] text-slate-400 font-sans">主机</div>
                  <div className="text-xs font-bold text-slate-900">{edrHosts}</div>
                </div>
                <div className="rounded-lg bg-white border border-slate-200/70 py-1">
                  <div className="text-[10px] text-slate-400 font-sans">组件</div>
                  <div className="text-xs font-bold text-slate-900">{edrComponents}</div>
                </div>
                <div className="rounded-lg bg-white border border-slate-200/70 py-1">
                  <div className="text-[10px] text-slate-400 font-sans">暴露端口</div>
                  <div className="text-xs font-bold text-amber-600">{edrPortExposures}</div>
                </div>
                <div className="rounded-lg bg-white border border-slate-200/70 py-1">
                  <div className="text-[10px] text-slate-400 font-sans">待治/已治</div>
                  <div className="text-xs font-bold text-rose-600">
                    {edrUnfixedVulns}<span className="text-emerald-600">/{edrFixedVulns}</span>
                  </div>
                </div>
              </div>
            </button>
          </div>

          {/* 7 Official Sources & Alert Channels Status */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs pt-1">
            <div className="p-3 rounded-xl border border-slate-200/80 bg-slate-50/60 space-y-1.5">
              <div className="flex items-center justify-between font-bold text-slate-800">
                <span className="inline-flex items-center gap-1.5">
                  <Database className="w-3.5 h-3.5 text-indigo-600" /> 官方漏洞数据源
                </span>
                <button onClick={() => onNavigate('sync')} className="text-[11px] text-indigo-600 font-semibold cursor-pointer">
                  管理 →
                </button>
              </div>
              <div className="flex flex-wrap gap-1">
                {sources.map((s) => (
                  <span
                    key={s.id}
                    className={`px-1.5 py-0.5 rounded text-[10px] font-semibold ${
                      s.enabled ? 'bg-emerald-50 text-emerald-700 border border-emerald-200/70' : 'bg-slate-200 text-slate-500'
                    }`}
                  >
                    {s.name}
                  </span>
                ))}
              </div>
            </div>

            <div className="p-3 rounded-xl border border-slate-200/80 bg-slate-50/60 space-y-1.5">
              <div className="flex items-center justify-between font-bold text-slate-800">
                <span className="inline-flex items-center gap-1.5">
                  <Bell className="w-3.5 h-3.5 text-amber-600" /> 高危预警与多IM联动
                </span>
                <button onClick={() => onNavigate('alerts')} className="text-[11px] text-indigo-600 font-semibold cursor-pointer">
                  配置 →
                </button>
              </div>
              <div className="text-[11px] text-slate-600 leading-relaxed">
                已启用 <b className="font-mono text-slate-900">{alertStats.channels}</b> 个通知通道 ·{' '}
                <b className="font-mono text-slate-900">{alertStats.subscriptions}</b> 条高危订阅策略，命中 P0/KEV 自动触发 SOAR 立案与多 IM 战报下发。
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
