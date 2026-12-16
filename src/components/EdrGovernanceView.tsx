import React, { useCallback, useEffect, useState } from 'react';
import {
  CheckCircle2,
  ExternalLink,
  HardDrive,
  Plug,
  Radar,
  RefreshCw,
  RotateCcw,
  Server,
  ShieldAlert,
  ShieldCheck,
  Siren,
  Wrench,
} from 'lucide-react';
import {
  fetchEdrConnectors,
  fetchEdrExposures,
  fetchEdrHostDetail,
  fetchEdrHosts,
  fetchEdrJobs,
  fetchEdrMetrics,
  fetchEdrOverview,
  fetchEdrSoftware,
  fetchEdrVulns,
  triggerEdrVulnFix,
  triggerEdrVulnIgnore,
  triggerEdrVulnRollback,
  triggerEdrVulnScan,
} from '../api';

interface EdrGovernanceViewProps {
  activeSection: 'exposures' | 'vulns';
  onChangeSection: (section: 'exposures' | 'vulns') => void;
  onOpenAssetCenter?: () => void;
  onLaunchSoar: (cveOrTitle: string, title?: string, severity?: 'critical' | 'high' | 'medium' | 'low') => void;
}

const ASSET_TYPE_LABELS: Record<string, string> = {
  host: '主机',
  database: '数据库',
  container: '容器',
  web: '网站',
};

export const EdrGovernanceView: React.FC<EdrGovernanceViewProps> = ({
  activeSection,
  onChangeSection,
  onOpenAssetCenter,
  onLaunchSoar,
}) => {
  const [overview, setOverview] = useState<Record<string, any> | null>(null);
  const [metrics, setMetrics] = useState<Record<string, any> | null>(null);
  const [vulns, setVulns] = useState<Array<Record<string, any>>>([]);
  const [assetCounts, setAssetCounts] = useState<Array<{ id: string; label: string; count: number }>>([]);
  const [jobs, setJobs] = useState<Array<Record<string, any>>>([]);
  const [hosts, setHosts] = useState<Array<Record<string, any>>>([]);
  const [software, setSoftware] = useState<Array<Record<string, any>>>([]);
  const [exposures, setExposures] = useState<Array<Record<string, any>>>([]);
  const [connectors, setConnectors] = useState<Array<Record<string, any>>>([]);
  const [selectedExposure, setSelectedExposure] = useState<Record<string, any> | null>(null);
  const [selectedExposureHost, setSelectedExposureHost] = useState<Record<string, any> | null>(null);
  const [expDetailLoading, setExpDetailLoading] = useState(false);
  const [vulnType, setVulnType] = useState('all');
  const [vulnAssetType, setVulnAssetType] = useState<'all' | 'host' | 'database' | 'container' | 'web'>('all');
  const [expScope, setExpScope] = useState('');
  const [expKind, setExpKind] = useState<'all' | 'port' | 'weak_pass' | 'vuln'>('all');
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  const showToast = (msg: string) => {
    setNotice(msg);
    setTimeout(() => setNotice((prev) => (prev === msg ? null : prev)), 5000);
  };

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [ov, mt, vl, jb, hs, sw, ex, cn] = await Promise.all([
        fetchEdrOverview().catch(() => null),
        fetchEdrMetrics().catch(() => null),
        fetchEdrVulns({ type: vulnType, asset_type: vulnAssetType }).catch(() => ({ items: [] } as Record<string, any>)),
        fetchEdrJobs().catch(() => ({ items: [] } as Record<string, any>)),
        fetchEdrHosts().catch(() => ({ items: [] } as Record<string, any>)),
        fetchEdrSoftware().catch(() => ({ items: [] } as Record<string, any>)),
        fetchEdrExposures(expScope).catch(() => ({ items: [] } as Record<string, any>)),
        fetchEdrConnectors().catch(() => ({ items: [] } as Record<string, any>)),
      ]);
      setOverview(ov);
      setMetrics(mt);
      setVulns(vl?.items || vl?.vulns || (Array.isArray(vl) ? vl : []));
      if (Array.isArray(vl?.asset_counts)) setAssetCounts(vl.asset_counts);
      setJobs(jb?.items || jb?.jobs || (Array.isArray(jb) ? jb : []));
      setHosts(hs?.items || hs?.hosts || (Array.isArray(hs) ? hs : []));
      setSoftware(sw?.items || sw?.software || (Array.isArray(sw) ? sw : []));
      setExposures(ex?.items || ex?.exposures || (Array.isArray(ex) ? ex : []));
      setConnectors(cn?.items || cn?.connectors || (Array.isArray(cn) ? cn : []));
    } finally {
      setLoading(false);
    }
  }, [vulnType, vulnAssetType, expScope]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const handleScan = async () => {
    setBusy(true);
    try {
      await triggerEdrVulnScan();
      await loadAll();
      showToast('已完成 EDR 全量主机快照漏洞重算扫描');
    } catch (e: any) {
      showToast(`EDR 扫描失败：${e?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleFixRule = async (ruleId: string, title: string) => {
    setBusy(true);
    try {
      const res = await triggerEdrVulnFix({ rule_ids: [ruleId] });
      await loadAll();
      showToast(`已发起 EDR Ansible 一键修复「${title}」：${res?.message || res?.status || '任务已创建'}`);
    } catch (e: any) {
      showToast(`一键修复失败：${e?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleIgnoreRule = async (ruleId: string) => {
    setBusy(true);
    try {
      await triggerEdrVulnIgnore({ rule_ids: [ruleId] });
      await loadAll();
      showToast(`已忽略 EDR 漏洞规则 ${ruleId}`);
    } catch (e: any) {
      showToast(`忽略失败：${e?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleRollback = async (jobId: string) => {
    setBusy(true);
    try {
      const res = await triggerEdrVulnRollback(jobId);
      await loadAll();
      showToast(`已触发包版本回滚 (${jobId})：${res?.status || '已执行'}`);
    } catch (e: any) {
      showToast(`回滚失败：${e?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const totalHosts = overview?.hosts ?? overview?.total_hosts ?? hosts.length;
  const totalComponents = overview?.components ?? overview?.total_components ?? software.length;
  const openVulns = overview?.open_vulns ?? overview?.vulns_open ?? vulns.length;
  const toxicCount = metrics?.toxic_combinations ?? metrics?.toxic ?? 0;
  const exposedInternet = metrics?.internet_exposures ?? exposures.filter((x) => x.scope === 'internet').length;

  return (
    <div className="space-y-4">
      {notice && (
        <div className="px-4 py-2.5 rounded-xl bg-indigo-50 border border-indigo-200 text-xs text-indigo-800 flex items-center justify-between">
          <span>{notice}</span>
          <button onClick={() => setNotice(null)} className="text-indigo-500 hover:text-indigo-800 font-bold cursor-pointer">
            ✕
          </button>
        </div>
      )}

      {/* In-Page Exposure / Multi-Asset Vuln Tabs + Compact Metrics Strip */}
      <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-2.5 shadow-2xs flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <div className="inline-flex rounded-lg border border-slate-200 bg-slate-50 p-0.5 mr-2">
            {(
              [
                ['exposures', `内外网暴露与弱口令 (${exposures.length})`],
                ['vulns', `多资产漏洞检测 (${openVulns})`],
              ] as const
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                onClick={() => onChangeSection(key)}
                className={`px-3 py-1.5 rounded-md font-semibold cursor-pointer transition-colors ${
                  activeSection === key
                    ? 'bg-indigo-600 text-white shadow-2xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
          <button
            type="button"
            onClick={() => onOpenAssetCenter?.()}
            className="inline-flex items-center gap-1.5 text-slate-600 hover:text-indigo-700 cursor-pointer"
          >
            <Server className="w-3.5 h-3.5 text-indigo-500" />
            <span>资产主机</span>
            <b className="font-mono text-sm text-slate-900">{totalHosts}</b>
          </button>
          <span className="inline-flex items-center gap-1.5 text-slate-600">
            <HardDrive className="w-3.5 h-3.5 text-sky-500" />
            <span>组件</span>
            <b className="font-mono text-sm text-slate-900">{totalComponents}</b>
          </span>
          <button
            type="button"
            onClick={() => onChangeSection('exposures')}
            className="inline-flex items-center gap-1.5 text-slate-600 hover:text-amber-700 cursor-pointer"
            title={`公网暴露 ${exposedInternet} · 有毒组合主机 ${toxicCount} 台`}
          >
            <Radar className="w-3.5 h-3.5 text-amber-500" />
            <span>暴露项</span>
            <b className="font-mono text-sm text-amber-600">{exposures.length}</b>
          </button>
          <button
            type="button"
            onClick={() => onChangeSection('vulns')}
            className="inline-flex items-center gap-1.5 text-slate-600 hover:text-rose-700 cursor-pointer"
          >
            <ShieldAlert className="w-3.5 h-3.5 text-rose-500" />
            <span>待治理漏洞</span>
            <b className="font-mono text-sm text-rose-600">{openVulns}</b>
          </button>
          <span className="inline-flex items-center gap-1.5 text-slate-600">
            <Plug className="w-3.5 h-3.5 text-emerald-500" />
            <span>连接器</span>
            <b className="font-mono text-sm text-emerald-600">{connectors.length}</b>
          </span>
        </div>

        <div className="flex items-center gap-2 text-xs">
          <button
            disabled={busy}
            onClick={handleScan}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${busy ? 'animate-spin' : ''}`} />
            重算扫描
          </button>
          <a
            href="/edr/"
            target="_blank"
            rel="noopener noreferrer"
            title="打开原生暴露面控制台"
            className="inline-flex items-center justify-center p-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-500 hover:text-slate-800"
          >
            <ExternalLink className="w-3.5 h-3.5" />
          </a>
        </div>
      </div>

      {/* SECTION 1: 多资产漏洞检测与修复 (主机 / 数据库 / 容器 / 网站) */}
      {activeSection === 'vulns' && (
        <div className="space-y-4">
          <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-100 space-y-2.5 text-xs">
              {/* Asset Type Switcher (Hosts / Databases / Containers / Websites) */}
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="text-[11px] font-bold text-slate-500 mr-1">资产维度：</span>
                  {(
                    [
                      ['all', '全部资产'],
                      ['host', '主机漏洞'],
                      ['database', '数据库漏洞'],
                      ['container', '容器漏洞'],
                      ['web', '网站与Web漏洞'],
                    ] as const
                  ).map(([k, label]) => {
                    const cnt = assetCounts.find((a) => a.id === k)?.count;
                    return (
                      <button
                        key={k}
                        onClick={() => setVulnAssetType(k)}
                        className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-lg font-semibold cursor-pointer ${
                          vulnAssetType === k ? 'bg-indigo-600 text-white' : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
                        }`}
                      >
                        <span>{label}</span>
                        {k !== 'all' && cnt !== undefined && (
                          <span className={`font-mono text-[10px] ${vulnAssetType === k ? 'text-indigo-100' : 'text-slate-400'}`}>
                            {cnt}
                          </span>
                        )}
                      </button>
                    );
                  })}
                </div>
                <span
                  className="text-[11px] text-slate-400"
                  title="一键修复通过已启用的 Ansible SSH 连接器调用 yum/dnf/apt 更新白名单包并支持版本回滚"
                >
                  支持主机/数据库/容器/网站全资产检测与 Ansible 一键修复
                </span>
              </div>

              {/* Vulnerability Rule Type Filter */}
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-[11px] font-bold text-slate-500 mr-1">漏洞类型：</span>
                {[
                  ['all', '全部类型'],
                  ['linux', 'Linux软件'],
                  ['windows', 'Windows'],
                  ['webcms', 'Web-CMS'],
                  ['app', '应用组件'],
                  ['emergency', '应急漏洞'],
                ].map(([k, label]) => (
                  <button
                    key={k}
                    onClick={() => setVulnType(k)}
                    className={`px-2.5 py-1 rounded-md font-semibold cursor-pointer ${
                      vulnType === k ? 'bg-indigo-50 text-indigo-700 border border-indigo-200' : 'text-slate-600 hover:bg-slate-100'
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>

            {loading ? (
              <div className="p-8 text-center text-xs text-slate-400">正在加载多资产漏洞检测数据...</div>
            ) : vulns.length === 0 ? (
              <div className="p-10 text-center space-y-2">
                <ShieldCheck className="w-8 h-8 text-emerald-500 mx-auto" />
                <div className="text-sm font-bold text-slate-700">当前资产维度暂无未治理漏洞</div>
                <div className="text-xs text-slate-400">
                  前往「资产中心 → 采集与连接器」上传资产快照或配置 Ansible SSH 采集后，点击「重算扫描」即可覆盖主机、数据库、容器与网站检测
                </div>
              </div>
            ) : (
              <div className="overflow-x-auto text-xs">
                <table className="w-full text-left">
                  <thead className="bg-slate-50 text-slate-500 border-b border-slate-100">
                    <tr>
                      <th className="py-2.5 px-3">漏洞 / CVE</th>
                      <th className="py-2.5 px-3">资产类型</th>
                      <th className="py-2.5 px-3">受影响组件</th>
                      <th className="py-2.5 px-3">等级</th>
                      <th className="py-2.5 px-3">命中数</th>
                      <th className="py-2.5 px-3">治理能力</th>
                      <th className="py-2.5 px-3 text-right">操作</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {vulns.map((v, i) => {
                      const rid = String(v.rule_id || v.id || i);
                      const cve = v.cve || (Array.isArray(v.cves) ? v.cves[0] : '') || '';
                      const sev = String(v.severity || 'high').toLowerCase();
                      const atype = String(v.asset_type || 'host');
                      return (
                        <tr key={rid} className="hover:bg-slate-50/70">
                          <td className="py-2.5 px-3">
                            <div className="font-bold text-slate-900">{v.title || v.name || rid}</div>
                            <div className="text-[11px] font-mono text-indigo-600">{cve || rid}</div>
                          </td>
                          <td className="py-2.5 px-3">
                            <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-700 text-[10px] font-semibold">
                              {ASSET_TYPE_LABELS[atype] || atype}
                            </span>
                          </td>
                          <td className="py-2.5 px-3 text-slate-700">{v.product || v.component || v.package || '-'}</td>
                          <td className="py-2.5 px-3">
                            <span
                              className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                                sev === 'critical'
                                  ? 'bg-rose-100 text-rose-700'
                                  : sev === 'high'
                                  ? 'bg-orange-100 text-orange-700'
                                  : 'bg-amber-100 text-amber-700'
                              }`}
                            >
                              {sev}
                            </span>
                          </td>
                          <td className="py-2.5 px-3 font-mono font-bold text-slate-800">
                            {v.affected_hosts ?? v.host_count ?? v.hits ?? 1} 台
                          </td>
                          <td className="py-2.5 px-3">
                            {v.fixable ? (
                              <span className="px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 font-semibold text-[10px]">
                                支持一键修复
                              </span>
                            ) : (
                              <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-500 text-[10px]">人工/升级建议</span>
                            )}
                          </td>
                          <td className="py-2.5 px-3 text-right space-x-1.5 whitespace-nowrap">
                            <button
                              onClick={() =>
                                onLaunchSoar(
                                  cve || '',
                                  v.title || v.name || rid,
                                  sev === 'critical' ? 'critical' : 'high'
                                )
                              }
                              className="inline-flex items-center gap-1 px-2 py-1 rounded bg-rose-600 hover:bg-rose-700 text-white text-[11px] font-semibold cursor-pointer"
                            >
                              <Siren className="w-3 h-3" /> 发起SOAR应急
                            </button>
                            {v.fixable && (
                              <button
                                disabled={busy}
                                onClick={() => handleFixRule(rid, v.title || rid)}
                                className="inline-flex items-center gap-1 px-2 py-1 rounded bg-emerald-600 hover:bg-emerald-700 text-white text-[11px] font-semibold cursor-pointer disabled:opacity-50"
                              >
                                <Wrench className="w-3 h-3" /> 一键修复
                              </button>
                            )}
                            <button
                              disabled={busy}
                              onClick={() => handleIgnoreRule(rid)}
                              className="px-2 py-1 rounded border border-slate-200 text-slate-500 hover:bg-slate-100 text-[11px] cursor-pointer"
                            >
                              忽略
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {/* Remediation Jobs & Rollback */}
          {jobs.length > 0 && (
            <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-2 text-xs">
              <div className="font-bold text-slate-800 flex items-center gap-1.5">
                <Wrench className="w-4 h-4 text-emerald-600" /> EDR 修复与回滚任务实录 ({jobs.length})
              </div>
              <div className="divide-y divide-slate-100">
                {jobs.slice(0, 8).map((j) => (
                  <div key={j.id} className="py-2 flex items-center justify-between gap-2">
                    <div>
                      <span className="font-mono font-bold text-slate-800">{j.id}</span>
                      <span className="ml-2 text-slate-600">{j.summary || j.action || 'Ansible Package Remediation'}</span>
                      <span className="ml-2 px-1.5 py-0.5 rounded bg-slate-100 text-slate-600 text-[10px] font-mono">
                        {j.status}
                      </span>
                    </div>
                    {j.can_rollback && (
                      <button
                        disabled={busy}
                        onClick={() => handleRollback(String(j.id))}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-amber-300 bg-amber-50 hover:bg-amber-100 text-amber-800 font-semibold cursor-pointer"
                      >
                        <RotateCcw className="w-3 h-3" /> 一键回滚
                      </button>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* SECTION 2: 内外网暴露、高危端口与弱口令管理 */}
      {activeSection === 'exposures' && (() => {
        const filteredExposures = exposures.filter((ex) => {
          if (expKind === 'all') return true;
          const k = String(ex.kind || ex.type || '').toLowerCase();
          const detail = `${ex.issue || ''} ${ex.reason || ''} ${ex.component || ''} ${ex.title || ''} ${ex.detail || ''} ${ex.port || ''}`.toLowerCase();
          if (expKind === 'port') return k.includes('port') || /\b(22|23|3389|445|6379|3306|5432|27017|9200)\b/.test(detail);
          if (expKind === 'weak_pass') return k.includes('weak') || k.includes('pass') || k.includes('auth') || /弱口令|密码|未授权|password|unauth|ssh|rdp|redis|mysql|mongo|postgres/.test(detail);
          return k.includes('vuln') || k.includes('cve');
        });

        const openExposureDetail = async (ex: Record<string, any>) => {
          setSelectedExposure(ex);
          setSelectedExposureHost(null);
          const hid = ex.host_id ?? ex.id;
          if (hid) {
            setExpDetailLoading(true);
            try {
              const hDetail = await fetchEdrHostDetail(String(ex.host_id || ex.hostname));
              setSelectedExposureHost(hDetail);
            } catch {
              setSelectedExposureHost(null);
            } finally {
              setExpDetailLoading(false);
            }
          }
        };

        return (
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 text-xs">
            <div className={`${selectedExposure ? 'xl:col-span-7' : 'xl:col-span-12'} bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden`}>
              <div className="px-4 py-3 border-b border-slate-100 flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-1.5">
                  {[
                    ['', '全部位置'],
                    ['internet', '外部公网'],
                    ['internal', '内部网络'],
                  ].map(([sc, label]) => (
                    <button
                      key={sc}
                      onClick={() => setExpScope(sc)}
                      className={`px-2.5 py-1 rounded-md font-semibold cursor-pointer ${
                        expScope === sc ? 'bg-indigo-600 text-white' : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                  <span className="text-slate-300 mx-1">|</span>
                  {(
                    [
                      ['all', '全部风险'],
                      ['port', '高危端口'],
                      ['weak_pass', '弱口令/认证'],
                      ['vuln', '暴露漏洞'],
                    ] as const
                  ).map(([k, label]) => (
                    <button
                      key={k}
                      onClick={() => setExpKind(k)}
                      className={`px-2.5 py-1 rounded-md font-semibold cursor-pointer ${
                        expKind === k ? 'bg-rose-50 text-rose-700 border border-rose-200' : 'text-slate-600 hover:bg-slate-100'
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>
                <span className="text-[11px] text-slate-400">点击任意行查看端口与主机详情</span>
              </div>
              {filteredExposures.length === 0 ? (
                <div className="p-8 text-center text-slate-400">
                  当前筛选条件下暂无风险记录
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left">
                    <thead className="bg-slate-50 text-slate-500 border-b border-slate-100">
                      <tr>
                        <th className="py-2 px-3">主机 / IP</th>
                        <th className="py-2 px-3">位置</th>
                        <th className="py-2 px-3">风险分类</th>
                        <th className="py-2 px-3">暴露端口与服务详情</th>
                        <th className="py-2 px-3">等级</th>
                        <th className="py-2 px-3 text-right">操作</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {filteredExposures.slice(0, 60).map((ex, idx) => {
                        const isSel = selectedExposure?.id && selectedExposure.id === ex.id;
                        const kindLabel =
                          ex.kind === 'port'
                            ? '高危端口'
                            : ex.kind === 'weak_pass'
                            ? '弱口令/认证'
                            : ex.kind === 'vuln'
                            ? '暴露漏洞'
                            : ex.kind || ex.type || '-';
                        return (
                          <tr
                            key={ex.id || idx}
                            onClick={() => openExposureDetail(ex)}
                            className={`cursor-pointer transition-colors ${
                              isSel ? 'bg-indigo-50/70' : 'hover:bg-slate-50/70'
                            }`}
                          >
                            <td className="py-2.5 px-3 font-mono">
                              <div className="font-bold text-slate-900">{ex.hostname || '-'}</div>
                              <div className="text-[11px] text-slate-500">{ex.ip || '-'}</div>
                            </td>
                            <td className="py-2.5 px-3">
                              <span
                                className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                                  ex.scope === 'internet' ? 'bg-rose-100 text-rose-700' : 'bg-slate-100 text-slate-600'
                                }`}
                              >
                                {ex.scope === 'internet' ? '外部公网' : '内部网络'}
                              </span>
                            </td>
                            <td className="py-2.5 px-3 text-slate-700 font-medium">{kindLabel}</td>
                            <td className="py-2.5 px-3">
                              <div className="flex flex-wrap items-center gap-1.5">
                                {ex.port && (
                                  <span className="px-1.5 py-0.5 rounded bg-amber-50 border border-amber-200 text-amber-800 font-mono font-bold text-[11px]">
                                    :{ex.port}
                                  </span>
                                )}
                                <span className="font-semibold text-slate-900">
                                  {ex.issue || ex.reason || ex.component || ex.detail || ex.title || '-'}
                                </span>
                                {ex.category && (
                                  <span className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-600 text-[10px]">
                                    {ex.category}
                                  </span>
                                )}
                                {ex.running && (
                                  <span className="px-1.5 py-0.5 rounded bg-emerald-50 text-emerald-700 text-[10px] font-semibold">
                                    运行中
                                  </span>
                                )}
                                {ex.cve && (
                                  <span className="font-mono text-[10px] text-indigo-700 font-bold">{ex.cve}</span>
                                )}
                              </div>
                            </td>
                            <td className="py-2.5 px-3 font-bold uppercase text-rose-600">
                              {ex.severity || 'high'}
                            </td>
                            <td className="py-2.5 px-3 text-right">
                              <button
                                type="button"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  openExposureDetail(ex);
                                }}
                                className="px-2 py-1 rounded border border-slate-200 hover:border-indigo-300 hover:bg-indigo-50 text-indigo-700 font-semibold text-[11px] cursor-pointer"
                              >
                                详情
                              </button>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            {selectedExposure && (
              <div className="xl:col-span-5 bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-3.5">
                <div className="flex items-start justify-between gap-2 pb-2.5 border-b border-slate-100">
                  <div>
                    <div className="flex items-center gap-1.5">
                      <span className="px-2 py-0.5 rounded bg-rose-600 text-white text-[10px] font-bold uppercase">
                        {selectedExposure.severity || 'high'}
                      </span>
                      <span className="font-mono font-bold text-slate-900 text-sm">
                        {selectedExposure.hostname}
                      </span>
                    </div>
                    <div className="mt-1 font-mono text-[11px] text-slate-500">
                      {selectedExposure.ip} · {selectedExposure.os_family || 'Linux'} · {selectedExposure.scope === 'internet' ? '外部公网暴露' : '内部横向暴露'}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      setSelectedExposure(null);
                      setSelectedExposureHost(null);
                    }}
                    className="text-slate-400 hover:text-slate-700 font-bold px-1.5 py-0.5 cursor-pointer"
                  >
                    ✕
                  </button>
                </div>

                {/* Risk Detail Grid */}
                <div className="grid grid-cols-2 gap-2 text-[11px]">
                  <div className="p-2.5 rounded-lg bg-slate-50 border border-slate-100">
                    <div className="text-slate-400">暴露端口</div>
                    <div className="mt-0.5 font-mono font-bold text-amber-700 text-sm">
                      {selectedExposure.port ? `TCP ${selectedExposure.port}` : '—'}
                    </div>
                  </div>
                  <div className="p-2.5 rounded-lg bg-slate-50 border border-slate-100">
                    <div className="text-slate-400">关联服务 / 分类</div>
                    <div className="mt-0.5 font-bold text-slate-900">
                      {selectedExposure.component || selectedExposure.reason || '—'}
                      {selectedExposure.category ? ` (${selectedExposure.category})` : ''}
                    </div>
                  </div>
                  <div className="p-2.5 rounded-lg bg-slate-50 border border-slate-100">
                    <div className="text-slate-400">运行状态</div>
                    <div className="mt-0.5 font-semibold text-emerald-700">
                      {selectedExposure.running ? '● 监听运行中' : '未监听 / 已停止'}
                    </div>
                  </div>
                  <div className="p-2.5 rounded-lg bg-slate-50 border border-slate-100">
                    <div className="text-slate-400">当前状态</div>
                    <div className="mt-0.5 font-semibold text-rose-600 uppercase">
                      {selectedExposure.status || 'open'}
                    </div>
                  </div>
                </div>

                {/* Remediation Hint */}
                <div className="p-3 rounded-lg bg-amber-50/70 border border-amber-200/80 text-[11px] text-amber-900 space-y-1">
                  <div className="font-bold">风险研判与加固建议</div>
                  <div>
                    主机 <b className="font-mono">{selectedExposure.ip}</b> 对
                    {selectedExposure.scope === 'internet' ? '公网' : '内网'}开放高危服务端口{' '}
                    <b className="font-mono">{selectedExposure.issue || selectedExposure.port}</b>
                    。建议核查访问白名单（安全组/iptables）、关闭非必要监听地址，并校验是否存在默认口令或未授权访问。
                  </div>
                </div>

                {/* Live Host Fingerprints */}
                <div className="space-y-1.5">
                  <div className="font-bold text-slate-800 text-xs">该主机已采集组件指纹</div>
                  {expDetailLoading ? (
                    <div className="text-slate-400 py-3">加载主机指纹中...</div>
                  ) : (selectedExposureHost?.components || selectedExposureHost?.items || []).length === 0 ? (
                    <div className="text-slate-400 py-2">暂无额外组件指纹</div>
                  ) : (
                    <div className="space-y-1.5 max-h-[200px] overflow-y-auto">
                      {(selectedExposureHost?.components || selectedExposureHost?.items || []).map((c: any, idx: number) => (
                        <div key={idx} className="p-2 rounded-lg border border-slate-100 bg-slate-50/70 flex items-center justify-between gap-2">
                          <div className="min-w-0">
                            <div className="font-bold text-slate-800">
                              {c.name || c.software} <span className="font-mono text-indigo-600">{c.version || ''}</span>
                            </div>
                            <div className="text-[10px] text-slate-500 truncate">{c.path || c.install_path || c.category || '-'}</div>
                          </div>
                          <div className="text-right font-mono text-[10px] shrink-0">
                            {c.ports && <div className="text-amber-700 font-bold">:{c.ports}</div>}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <div className="pt-2 border-t border-slate-100 flex items-center justify-end gap-2">
                  <button
                    type="button"
                    onClick={() =>
                      onLaunchSoar(
                        selectedExposure.cve || `EXP-${selectedExposure.hostname}-${selectedExposure.port || 'RISK'}`,
                        `${selectedExposure.hostname} (${selectedExposure.ip}) 高危暴露：${selectedExposure.issue || selectedExposure.port}`,
                        (String(selectedExposure.severity || 'high').toLowerCase() as any)
                      )
                    }
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-700 text-white font-semibold cursor-pointer"
                  >
                    <Siren className="w-3.5 h-3.5" /> 启动应急处置
                  </button>
                </div>
              </div>
            )}
          </div>
        );
      })()}
    </div>
  );
};
