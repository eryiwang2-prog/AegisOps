import React, { useCallback, useEffect, useState } from 'react';
import {
  CheckCircle2,
  Copy,
  ExternalLink,
  HardDrive,
  Play,
  Plug,
  Radar,
  RefreshCw,
  RotateCcw,
  Server,
  ShieldAlert,
  ShieldCheck,
  Siren,
  Terminal,
  Trash2,
  Upload,
  Wrench,
} from 'lucide-react';
import {
  createEdrConnector,
  deleteEdrConnector,
  deleteEdrHost,
  fetchEdrConnectors,
  fetchEdrExposures,
  fetchEdrHostDetail,
  fetchEdrHosts,
  fetchEdrJobs,
  fetchEdrMetrics,
  fetchEdrOverview,
  fetchEdrSoftware,
  fetchEdrVulns,
  runEdrConnector,
  testEdrConnector,
  triggerEdrVulnFix,
  triggerEdrVulnIgnore,
  triggerEdrVulnRollback,
  triggerEdrVulnScan,
  uploadEdrSnapshot,
} from '../api';

interface EdrGovernanceViewProps {
  activeSection: 'exposures' | 'assets' | 'vulns';
  onChangeSection: (section: 'exposures' | 'assets' | 'vulns') => void;
  onLaunchSoar: (cveOrTitle: string, title?: string, severity?: 'critical' | 'high' | 'medium' | 'low') => void;
}

export const EdrGovernanceView: React.FC<EdrGovernanceViewProps> = ({
  activeSection,
  onChangeSection,
  onLaunchSoar,
}) => {
  const [assetSubTab, setAssetSubTab] = useState<'hosts' | 'ingest'>('hosts');
  const [overview, setOverview] = useState<Record<string, any> | null>(null);
  const [metrics, setMetrics] = useState<Record<string, any> | null>(null);
  const [vulns, setVulns] = useState<Array<Record<string, any>>>([]);
  const [jobs, setJobs] = useState<Array<Record<string, any>>>([]);
  const [hosts, setHosts] = useState<Array<Record<string, any>>>([]);
  const [software, setSoftware] = useState<Array<Record<string, any>>>([]);
  const [exposures, setExposures] = useState<Array<Record<string, any>>>([]);
  const [connectors, setConnectors] = useState<Array<Record<string, any>>>([]);
  const [selectedHost, setSelectedHost] = useState<Record<string, any> | null>(null);
  const [selectedExposure, setSelectedExposure] = useState<Record<string, any> | null>(null);
  const [selectedExposureHost, setSelectedExposureHost] = useState<Record<string, any> | null>(null);
  const [expDetailLoading, setExpDetailLoading] = useState(false);
  const [vulnType, setVulnType] = useState('all');
  const [expScope, setExpScope] = useState('');
  const [expKind, setExpKind] = useState<'all' | 'port' | 'weak_pass' | 'vuln'>('all');
  const [hostQuery, setHostQuery] = useState('');
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [copiedCmd, setCopiedCmd] = useState(false);

  const [connForm, setConnForm] = useState({
    name: '',
    kind: 'ansible_ssh',
    hosts: '',
    ssh_user: 'root',
    ssh_port: 22,
    ssh_password: '',
    api_url: '',
  });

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
        fetchEdrVulns({ type: vulnType }).catch(() => ({ items: [] })),
        fetchEdrJobs().catch(() => ({ items: [] })),
        fetchEdrHosts(hostQuery).catch(() => ({ items: [] })),
        fetchEdrSoftware().catch(() => ({ items: [] })),
        fetchEdrExposures(expScope).catch(() => ({ items: [] })),
        fetchEdrConnectors().catch(() => ({ items: [] })),
      ]);
      setOverview(ov);
      setMetrics(mt);
      setVulns(vl?.items || vl?.vulns || (Array.isArray(vl) ? vl : []));
      setJobs(jb?.items || jb?.jobs || (Array.isArray(jb) ? jb : []));
      setHosts(hs?.items || hs?.hosts || (Array.isArray(hs) ? hs : []));
      setSoftware(sw?.items || sw?.software || (Array.isArray(sw) ? sw : []));
      setExposures(ex?.items || ex?.exposures || (Array.isArray(ex) ? ex : []));
      setConnectors(cn?.items || cn?.connectors || (Array.isArray(cn) ? cn : []));
    } finally {
      setLoading(false);
    }
  }, [vulnType, hostQuery, expScope]);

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

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setBusy(true);
    try {
      const res = await uploadEdrSnapshot(file);
      await triggerEdrVulnScan().catch(() => null);
      await loadAll();
      showToast(`已成功导入采集文件「${file.name}」（入库主机/组件：${res?.hosts ?? res?.rows ?? '已更新'}）并完成漏洞重算`);
    } catch (err: any) {
      showToast(`导入失败：${err?.message}`);
    } finally {
      setBusy(false);
      e.target.value = '';
    }
  };

  const handleCreateConnector = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const payload: Record<string, any> = {
        name: connForm.name.trim(),
        kind: connForm.kind,
        enabled: true,
      };
      if (connForm.kind === 'ansible_ssh') {
        payload.config = {
          hosts: connForm.hosts.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean),
          user: connForm.ssh_user || 'root',
          port: Number(connForm.ssh_port) || 22,
          password: connForm.ssh_password,
        };
      } else {
        payload.config = {
          mode: connForm.api_url.trim() ? 'pull' : 'push',
          url: connForm.api_url.trim(),
        };
      }
      await createEdrConnector(payload);
      setConnForm({ name: '', kind: 'ansible_ssh', hosts: '', ssh_user: 'root', ssh_port: 22, ssh_password: '', api_url: '' });
      await loadAll();
      showToast(`已创建 EDR 连接器「${payload.name}」`);
    } catch (err: any) {
      showToast(`创建连接器失败：${err?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const hostOrigin = typeof window !== 'undefined' ? window.location.origin : 'http://localhost:8080';
  const collectorCmd = `python3 edr/client/python/collect_server_info_v1.6.12_20261211.py -r edr/client/rules/services.yaml --submit ${hostOrigin}/edr/api/ingest`;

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

      {/* Compact Metrics & Action Strip (Navigation lives in left 3-level sidebar) */}
      <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-2.5 shadow-2xs flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-4 text-xs">
          <button
            type="button"
            onClick={() => onChangeSection('assets')}
            className="inline-flex items-center gap-1.5 text-slate-600 hover:text-indigo-700 cursor-pointer"
          >
            <Server className="w-3.5 h-3.5 text-indigo-500" />
            <span>主机</span>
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

      {/* SECTION 3: 漏洞管理 (5-Type Detection & One-Click Fix / Rollback) */}
      {activeSection === 'vulns' && (
        <div className="space-y-4">
          <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-100 flex flex-wrap items-center justify-between gap-2 text-xs">
              <div className="flex items-center gap-1.5">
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
              <span
                className="text-[11px] text-slate-400"
                title="一键修复通过已启用的 Ansible SSH 连接器调用 yum/dnf/apt 更新白名单包并支持版本回滚"
              >
                支持 Ansible 一键修复与回滚
              </span>
            </div>

            {loading ? (
              <div className="p-8 text-center text-xs text-slate-400">正在加载 EDR 主机漏洞发现数据...</div>
            ) : vulns.length === 0 ? (
              <div className="p-10 text-center space-y-2">
                <ShieldCheck className="w-8 h-8 text-emerald-500 mx-auto" />
                <div className="text-sm font-bold text-slate-700">当前暂无未治理的主机漏洞</div>
                <div className="text-xs text-slate-400">
                  前往「采集接入与连接器」上传主机采集快照 CSV/JSON 或配置 Ansible SSH 自动采集后，点击「重算扫描」即可实时发现风险
                </div>
              </div>
            ) : (
              <div className="overflow-x-auto text-xs">
                <table className="w-full text-left">
                  <thead className="bg-slate-50 text-slate-500 border-b border-slate-100">
                    <tr>
                      <th className="py-2.5 px-3">漏洞 / CVE</th>
                      <th className="py-2.5 px-3">受影响组件</th>
                      <th className="py-2.5 px-3">等级</th>
                      <th className="py-2.5 px-3">命中主机</th>
                      <th className="py-2.5 px-3">治理能力</th>
                      <th className="py-2.5 px-3 text-right">操作</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {vulns.map((v, i) => {
                      const rid = String(v.rule_id || v.id || i);
                      const cve = v.cve || (Array.isArray(v.cves) ? v.cves[0] : '') || '';
                      const sev = String(v.severity || 'high').toLowerCase();
                      return (
                        <tr key={rid} className="hover:bg-slate-50/70">
                          <td className="py-2.5 px-3">
                            <div className="font-bold text-slate-900">{v.title || v.name || rid}</div>
                            <div className="text-[11px] font-mono text-indigo-600">{cve || rid}</div>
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

      {/* SECTION 2: 资产中心 (主机指纹台账 + Agent采集接入与连接器) */}
      {activeSection === 'assets' && (
        <div className="space-y-3">
          <div className="flex items-center gap-2 text-xs">
            <button
              onClick={() => setAssetSubTab('hosts')}
              className={`px-3 py-1.5 rounded-lg font-semibold border cursor-pointer ${
                assetSubTab === 'hosts'
                  ? 'bg-indigo-50 text-indigo-700 border-indigo-200'
                  : 'bg-white text-slate-600 border-slate-200 hover:bg-slate-50'
              }`}
            >
              主机与进程/端口/软件指纹 ({hosts.length})
            </button>
            <button
              onClick={() => setAssetSubTab('ingest')}
              className={`px-3 py-1.5 rounded-lg font-semibold border cursor-pointer ${
                assetSubTab === 'ingest'
                  ? 'bg-indigo-50 text-indigo-700 border-indigo-200'
                  : 'bg-white text-slate-600 border-slate-200 hover:bg-slate-50'
              }`}
            >
              Agent 采集接入与连接器 ({connectors.length})
            </button>
          </div>
          {assetSubTab === 'hosts' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 text-xs">
          <div className="xl:col-span-7 bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-100 flex items-center justify-between gap-2">
              <span className="font-bold text-slate-800">已采集主机台账 ({hosts.length})</span>
              <input
                value={hostQuery}
                onChange={(e) => setHostQuery(e.target.value)}
                placeholder="搜索主机名 / IP / OS..."
                className="px-2.5 py-1 border border-slate-200 rounded-lg text-xs"
              />
            </div>
            {hosts.length === 0 ? (
              <div className="p-8 text-center text-slate-400">暂无已上报主机，请先在「采集接入与连接器」导入快照或执行 Ansible 采集</div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left">
                  <thead className="bg-slate-50 text-slate-500 border-b border-slate-100">
                    <tr>
                      <th className="py-2 px-3">主机名 / IP</th>
                      <th className="py-2 px-3">OS / 架构</th>
                      <th className="py-2 px-3">组件数</th>
                      <th className="py-2 px-3 text-right">操作</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {hosts.map((h) => {
                      const hid = String(h.id || h.host_id || h.hostname);
                      return (
                        <tr
                          key={hid}
                          onClick={async () => {
                            const detail = await fetchEdrHostDetail(hid).catch(() => h);
                            setSelectedHost(detail);
                          }}
                          className="hover:bg-indigo-50/50 cursor-pointer"
                        >
                          <td className="py-2 px-3">
                            <div className="font-bold text-slate-900">{h.hostname}</div>
                            <div className="font-mono text-[11px] text-slate-500">{h.ip || h.ip_address || '-'}</div>
                          </td>
                          <td className="py-2 px-3 text-slate-600">
                            {h.os || h.os_name || '-'} · {h.arch || '-'}
                          </td>
                          <td className="py-2 px-3 font-mono font-bold text-indigo-700">{h.component_count ?? h.components ?? '-'}</td>
                          <td className="py-2 px-3 text-right">
                            <button
                              onClick={async (e) => {
                                e.stopPropagation();
                                await deleteEdrHost(hid);
                                if (selectedHost?.id === hid) setSelectedHost(null);
                                await loadAll();
                              }}
                              className="text-slate-400 hover:text-rose-600 cursor-pointer"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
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

          <div className="xl:col-span-5 bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-3">
            <h3 className="font-bold text-slate-900 text-sm">
              {selectedHost ? `主机组件指纹：${selectedHost.hostname || selectedHost.host?.hostname}` : '跨主机软件指纹分布 Top 15'}
            </h3>
            {selectedHost ? (
              <div className="space-y-1.5 max-h-[420px] overflow-y-auto">
                {(selectedHost.components || selectedHost.items || []).map((c: any, idx: number) => (
                  <div key={idx} className="p-2 rounded-lg border border-slate-100 bg-slate-50/70 flex items-center justify-between gap-2">
                    <div className="min-w-0">
                      <div className="font-bold text-slate-800">
                        {c.name || c.software} <span className="font-mono text-indigo-600">{c.version || ''}</span>
                      </div>
                      <div className="text-[10px] text-slate-500 truncate">{c.path || c.install_path || c.category || '-'}</div>
                    </div>
                    <div className="text-right font-mono text-[10px] shrink-0">
                      <div className={c.pid ? 'text-emerald-700 font-bold' : 'text-slate-400'}>
                        {c.pid ? `PID ${c.pid}` : '未运行'}
                      </div>
                      {c.ports && <div className="text-amber-700">:{c.ports}</div>}
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <div className="space-y-1.5 max-h-[420px] overflow-y-auto">
                {software.length === 0 ? (
                  <div className="text-slate-400 py-6 text-center">暂无软件聚合数据</div>
                ) : (
                  software.slice(0, 15).map((sw, idx) => (
                    <div key={idx} className="p-2 rounded-lg border border-slate-100 flex items-center justify-between">
                      <span className="font-semibold text-slate-800">{sw.name || sw.software}</span>
                      <span className="font-mono text-indigo-700 font-bold">{sw.host_count ?? sw.hosts ?? sw.count ?? 0} 台</span>
                    </div>
                  ))
                )}
              </div>
            )}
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

      {/* Asset Center Sub-Tab: Collector Ingest & Connectors */}
      {activeSection === 'assets' && assetSubTab === 'ingest' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 text-xs">
          {/* Quick Ingest & Collector Command */}
          <div className="xl:col-span-5 space-y-4">
            <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-3">
              <h3 className="font-bold text-slate-900 text-sm flex items-center gap-1.5">
                <Terminal className="w-4 h-4 text-indigo-600" /> 采集端一键上报 (v1.6.12 · 205条规则)
              </h3>
              <p className="text-[11px] text-slate-500">
                在目标 Linux/macOS/Windows 服务器运行只读采集器（不执行业务程序、不侵入系统），自动上报主机信封、运行进程 PID/端口及软件/库版本至本平台：
              </p>
              <div className="p-2.5 rounded-lg bg-slate-900 text-emerald-300 font-mono text-[11px] break-all">
                {collectorCmd}
              </div>
              <div className="flex items-center gap-2">
                <button
                  onClick={() => {
                    navigator.clipboard?.writeText(collectorCmd);
                    setCopiedCmd(true);
                    setTimeout(() => setCopiedCmd(false), 2000);
                  }}
                  className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer"
                >
                  {copiedCmd ? <CheckCircle2 className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                  {copiedCmd ? '已复制命令' : '复制直报命令'}
                </button>
                <label className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-700 font-semibold cursor-pointer">
                  <Upload className="w-3.5 h-3.5 text-indigo-600" />
                  导入 CSV / JSON 快照
                  <input type="file" accept=".csv,.json" onChange={handleFileUpload} className="hidden" />
                </label>
              </div>
            </div>

            <form onSubmit={handleCreateConnector} className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-2.5">
              <h3 className="font-bold text-slate-900 text-sm flex items-center gap-1.5">
                <Plug className="w-4 h-4 text-indigo-600" /> 新增资产采集与修复连接器
              </h3>
              <div className="grid grid-cols-2 gap-2">
                <input
                  required
                  value={connForm.name}
                  onChange={(e) => setConnForm({ ...connForm, name: e.target.value })}
                  placeholder="连接器名称（如生产集群SSH）*"
                  className="px-2.5 py-1.5 border border-slate-200 rounded-lg"
                />
                <select
                  value={connForm.kind}
                  onChange={(e) => setConnForm({ ...connForm, kind: e.target.value })}
                  className="px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white"
                >
                  <option value="ansible_ssh">Ansible SSH（采集 + 一键修复）</option>
                  <option value="api">API 连接器（Push令牌 / Pull拉取）</option>
                </select>
              </div>
              {connForm.kind === 'ansible_ssh' ? (
                <>
                  <textarea
                    rows={2}
                    required
                    value={connForm.hosts}
                    onChange={(e) => setConnForm({ ...connForm, hosts: e.target.value })}
                    placeholder="纳管主机IP列表（逗号或换行分隔，如 10.21.8.31, 10.21.8.32）*"
                    className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
                  />
                  <div className="grid grid-cols-3 gap-2">
                    <input
                      value={connForm.ssh_user}
                      onChange={(e) => setConnForm({ ...connForm, ssh_user: e.target.value })}
                      placeholder="SSH 用户名"
                      className="px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
                    />
                    <input
                      type="number"
                      value={connForm.ssh_port}
                      onChange={(e) => setConnForm({ ...connForm, ssh_port: Number(e.target.value) })}
                      placeholder="端口 22"
                      className="px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
                    />
                    <input
                      type="password"
                      value={connForm.ssh_password}
                      onChange={(e) => setConnForm({ ...connForm, ssh_password: e.target.value })}
                      placeholder="SSH 密码（可选）"
                      className="px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
                    />
                  </div>
                </>
              ) : (
                <input
                  value={connForm.api_url}
                  onChange={(e) => setConnForm({ ...connForm, api_url: e.target.value })}
                  placeholder="资产 Pull API URL（留空则创建 Push 令牌模式）"
                  className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
                />
              )}
              <button
                disabled={busy}
                type="submit"
                className="w-full py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold cursor-pointer disabled:opacity-50"
              >
                保存连接器
              </button>
            </form>
          </div>

          {/* Connector List */}
          <div className="xl:col-span-7 bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-100 font-bold text-slate-800">
              已配置连接器清单 ({connectors.length})
            </div>
            {connectors.length === 0 ? (
              <div className="p-8 text-center text-slate-400">暂无连接器，可在左侧新增 Ansible SSH 或 API 连接器</div>
            ) : (
              <div className="divide-y divide-slate-100">
                {connectors.map((c) => {
                  const cid = String(c.id);
                  return (
                    <div key={cid} className="p-3.5 flex items-center justify-between gap-2">
                      <div>
                        <div className="font-bold text-slate-900 flex items-center gap-2">
                          <span>{c.name}</span>
                          <span className="px-1.5 py-0.5 rounded bg-indigo-50 text-indigo-700 text-[10px] font-mono">
                            {c.kind}
                          </span>
                        </div>
                        <div className="text-[11px] text-slate-500 mt-0.5">
                          状态：{c.last_status || '待执行'} · 最近采集：{c.last_run_at || '-'}
                        </div>
                      </div>
                      <div className="flex items-center gap-1.5">
                        <button
                          disabled={busy}
                          onClick={async () => {
                            setBusy(true);
                            try {
                              const r = await testEdrConnector(cid);
                              showToast(`连接器「${c.name}」连通性测试：${JSON.stringify(r).slice(0, 120)}`);
                            } catch (e: any) {
                              showToast(`测试失败：${e?.message}`);
                            } finally {
                              setBusy(false);
                            }
                          }}
                          className="px-2.5 py-1 rounded border border-slate-200 hover:bg-slate-50 text-slate-700 font-semibold cursor-pointer"
                        >
                          测试
                        </button>
                        <button
                          disabled={busy}
                          onClick={async () => {
                            setBusy(true);
                            try {
                              const r = await runEdrConnector(cid);
                              await loadAll();
                              showToast(`连接器「${c.name}」已执行扫描：${JSON.stringify(r).slice(0, 120)}`);
                            } catch (e: any) {
                              showToast(`执行失败：${e?.message}`);
                            } finally {
                              setBusy(false);
                            }
                          }}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-emerald-600 hover:bg-emerald-700 text-white font-semibold cursor-pointer"
                        >
                          <Play className="w-3 h-3" /> 执行采集
                        </button>
                        <button
                          onClick={async () => {
                            await deleteEdrConnector(cid);
                            await loadAll();
                          }}
                          className="p-1 text-slate-400 hover:text-rose-600 cursor-pointer"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
