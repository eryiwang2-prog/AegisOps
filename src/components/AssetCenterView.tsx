import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  Box,
  CheckCircle2,
  Cloud,
  Copy,
  Database,
  Globe,
  HardDrive,
  KeyRound,
  Play,
  Plug,
  Plus,
  Radar,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
  Siren,
  Terminal,
  Trash2,
  Upload,
} from 'lucide-react';
import {
  createAssetIntegration,
  createEdrConnector,
  createPlatformDatabase,
  createPlatformHost,
  createPlatformWebsite,
  deleteAssetIntegration,
  deleteEdrConnector,
  deleteEdrHost,
  deletePlatformDatabase,
  deletePlatformHost,
  deletePlatformWebsite,
  discoverRootDomain,
  fetchAssetIntegrations,
  fetchEdrConnectors,
  fetchEdrExposures,
  fetchEdrHostDetail,
  fetchEdrHosts,
  fetchEdrOverview,
  fetchEdrSoftware,
  fetchPlatformDatabases,
  fetchPlatformHosts,
  fetchPlatformWebsites,
  ingestOpenAgentHeartbeat,
  runEdrConnector,
  scanPlatformDatabase,
  scanPlatformWebsite,
  syncAssetIntegration,
  testEdrConnector,
  uploadEdrSnapshot,
  type AssetIntegration,
  type PlatformDatabase,
  type PlatformHost,
  type PlatformWebsite,
} from '../api';

interface AssetCenterViewProps {
  onLaunchSoar: (cveId: string, title: string, severity?: 'critical' | 'high') => Promise<void> | void;
  onJumpToExposure: () => void;
}

type AssetTab = 'hosts' | 'databases' | 'containers' | 'websites' | 'ingest';
type OpenAgentType = 'osquery' | 'telegraf' | 'node_exporter' | 'wazuh' | 'zabbix' | 'salt_minion';

const DB_KEYWORDS = ['postgres', 'mysql', 'mariadb', 'redis', 'mongo', 'clickhouse', 'elastic', 'oracle', 'mssql', 'sqlite'];
const WEB_KEYWORDS = ['nginx', 'apache', 'tomcat', 'httpd', 'iis', 'caddy', 'node', 'next', 'spring', 'jetty', 'gunicorn', 'uvicorn', 'fastapi', 'express'];
const CONTAINER_KEYWORDS = ['docker', 'containerd', 'kube', 'podman', 'runc'];

const OPEN_AGENT_TEMPLATES: Record<OpenAgentType, { label: string; desc: string; port: string }> = {
  osquery: { label: 'osquery / FleetDM Agent', desc: '通过 osqueryd 定时上报主机 OS、进程、监听端口与已安装软件包', port: '22,80,443' },
  telegraf: { label: 'InfluxData Telegraf Agent', desc: '轻量级指标与主机指纹采集 Agent，支持 HTTP Webhook 直报', port: '9100,8086' },
  node_exporter: { label: 'Prometheus Node Exporter', desc: '开源主机硬件、操作系统与容器节点指标暴露与纳管', port: '9100' },
  wazuh: { label: 'Wazuh / OSSEC HIDS Agent', desc: '开源主机安全 Agent 上报 FIM、软件包清单与运行时进程', port: '1514,1515' },
  zabbix: { label: 'Zabbix Agent 2', desc: '企业广泛部署的开源监控 Agent，联动同步主机清单与端口状态', port: '10050' },
  salt_minion: { label: 'SaltStack Minion / Ansible Pull', desc: '开源自动化运维与配置管理节点，周期性推送资产 Grains 快照', port: '4505,4506' },
};

const DB_DEFAULT_PORTS: Record<string, number> = {
  PostgreSQL: 5432,
  MySQL: 3306,
  Redis: 6379,
  MongoDB: 27017,
  ClickHouse: 8123,
  Oracle: 1521,
  'SQL Server': 1433,
};

function inferVendor(publisher: string | undefined, name: string | undefined): string {
  if (publisher && publisher.trim() && publisher !== '-') return publisher.trim();
  const low = (name || '').toLowerCase();
  if (low.includes('postgres')) return 'PostgreSQL Global Dev Group';
  if (low.includes('redis')) return 'Redis Ltd.';
  if (low.includes('nginx')) return 'F5 / NGINX';
  if (low.includes('tomcat') || low.includes('apache')) return 'Apache Software Foundation';
  if (low.includes('node')) return 'OpenJS Foundation';
  if (low.includes('python')) return 'Python Software Foundation';
  if (low.includes('docker')) return 'Docker Inc.';
  if (low.includes('mysql')) return 'Oracle / MySQL';
  if (low.includes('openssl')) return 'OpenSSL Project';
  if (low.includes('glibc') || low.includes('gnu')) return 'GNU Project';
  if (low.includes('debian')) return 'Debian Project';
  if (low.includes('alpine')) return 'Alpine Linux';
  return '开源 / 系统组件';
}

function sourceBadgeMeta(src?: string): { label: string; cls: string } {
  switch (src) {
    case 'cloud_api':
      return { label: '云平台 API', cls: 'bg-sky-50 text-sky-700 border-sky-200' };
    case 'pam_bastion':
      return { label: 'PAM / 堡垒机', cls: 'bg-purple-50 text-purple-700 border-purple-200' };
    case 'open_agent':
      return { label: '开源 Agent', cls: 'bg-emerald-50 text-emerald-700 border-emerald-200' };
    case 'manual':
      return { label: '手工补录', cls: 'bg-amber-50 text-amber-700 border-amber-200' };
    default:
      return { label: '指纹采集', cls: 'bg-indigo-50 text-indigo-700 border-indigo-200' };
  }
}

export const AssetCenterView: React.FC<AssetCenterViewProps> = ({
  onLaunchSoar,
  onJumpToExposure,
}) => {
  const [tab, setTab] = useState<AssetTab>('hosts');
  const [hosts, setHosts] = useState<Array<Record<string, any>>>([]);
  const [platformHosts, setPlatformHosts] = useState<PlatformHost[]>([]);
  const [platformDbs, setPlatformDbs] = useState<PlatformDatabase[]>([]);
  const [platformWebs, setPlatformWebs] = useState<PlatformWebsite[]>([]);
  const [integrations, setIntegrations] = useState<AssetIntegration[]>([]);

  const [hostDetailsMap, setHostDetailsMap] = useState<Record<string, Record<string, any>>>({});
  const [software, setSoftware] = useState<Array<Record<string, any>>>([]);
  const [exposures, setExposures] = useState<Array<Record<string, any>>>([]);
  const [connectors, setConnectors] = useState<Array<Record<string, any>>>([]);
  const [overview, setOverview] = useState<Record<string, any> | null>(null);
  const [selectedHostDetail, setSelectedHostDetail] = useState<Record<string, any> | null>(null);

  const [query, setQuery] = useState('');
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [copiedCmd, setCopiedCmd] = useState(false);
  const [copiedOpenAgent, setCopiedOpenAgent] = useState(false);

  // Manual Host Form
  const [hostFormOpen, setHostFormOpen] = useState(false);
  const [hostForm, setHostForm] = useState({
    hostname: '',
    ip_address: '',
    public_ip: '',
    os_name: 'Ubuntu 22.04 LTS',
    vendor: '自建 / IDC',
    region: 'cn-east-1',
    business_unit: '核心业务线',
    owner: '运维值班',
    ports: '22,80,443',
  });

  // Manual / API Database Form
  const [dbFormOpen, setDbFormOpen] = useState(false);
  const [dbForm, setDbForm] = useState({
    name: '',
    engine: 'PostgreSQL',
    version: '16',
    host: '',
    port: 5432,
    business_unit: '数据中心',
    owner: 'DBA团队',
  });

  // Website Discovery & Manual Domain/IP Form
  const [rootDomainInput, setRootDomainInput] = useState('');
  const [customSubdomains, setCustomSubdomains] = useState('');
  const [webFormOpen, setWebFormOpen] = useState(false);
  const [webForm, setWebForm] = useState({
    target: '',
    protocol: 'https',
    port: 443,
    business_unit: 'Web业务线',
    owner: '安全运营',
  });

  // Open-Source Agent Onboarding
  const [openAgentType, setOpenAgentType] = useState<OpenAgentType>('osquery');

  // Ansible / EDR Connector Form
  const [connForm, setConnForm] = useState({
    name: '',
    kind: 'ansible_ssh',
    hosts: '',
    ssh_user: 'root',
    ssh_port: 22,
    ssh_password: '',
    api_url: '',
  });

  // Cloud / PAM / DB API Integration Form
  const [intForm, setIntForm] = useState({
    name: '',
    category: 'cloud_api' as 'cloud_api' | 'pam_bastion' | 'db_api',
    provider: 'aliyun_ecs',
    endpoint: '',
    region: 'cn-hangzhou',
    auth_key: '',
    auth_secret: '',
  });

  const showToast = (msg: string) => {
    setNotice(msg);
    setTimeout(() => setNotice((prev) => (prev === msg ? null : prev)), 5000);
  };

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [ov, hs, sw, ex, cn, pHosts, pDbs, pWebs, ints] = await Promise.all([
        fetchEdrOverview().catch(() => null),
        fetchEdrHosts().catch(() => ({ items: [] } as Record<string, any>)),
        fetchEdrSoftware().catch(() => ({ items: [] } as Record<string, any>)),
        fetchEdrExposures('').catch(() => ({ items: [] } as Record<string, any>)),
        fetchEdrConnectors().catch(() => ({ items: [] } as Record<string, any>)),
        fetchPlatformHosts().catch(() => ({ items: [] as PlatformHost[] })),
        fetchPlatformDatabases().catch(() => ({ items: [] as PlatformDatabase[] })),
        fetchPlatformWebsites().catch(() => ({ items: [] as PlatformWebsite[] })),
        fetchAssetIntegrations().catch(() => ({ items: [] as AssetIntegration[] })),
      ]);
      const hostList = hs?.items || hs?.hosts || (Array.isArray(hs) ? hs : []);
      setOverview(ov);
      setHosts(hostList);
      setSoftware(sw?.items || sw?.software || (Array.isArray(sw) ? sw : []));
      setExposures(ex?.items || ex?.exposures || (Array.isArray(ex) ? ex : []));
      setConnectors(cn?.items || cn?.connectors || (Array.isArray(cn) ? cn : []));
      setPlatformHosts(pHosts?.items || []);
      setPlatformDbs(pDbs?.items || []);
      setPlatformWebs(pWebs?.items || []);
      setIntegrations(ints?.items || []);

      const detailEntries = await Promise.all(
        hostList.slice(0, 40).map(async (h: Record<string, any>) => {
          const hid = String(h.id || h.host_id || h.hostname);
          const d = await fetchEdrHostDetail(hid).catch(() => null);
          return [hid, d] as const;
        })
      );
      const map: Record<string, Record<string, any>> = {};
      for (const [hid, d] of detailEntries) {
        if (d) map[hid] = d;
      }
      setHostDetailsMap(map);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const exposedHostIds = useMemo(() => {
    const s = new Set<string>();
    for (const e of exposures) {
      if (e.host_id) s.add(String(e.host_id));
      if (e.hostname) s.add(String(e.hostname));
    }
    return s;
  }, [exposures]);

  const componentAssets = useMemo(() => {
    const rows: Array<{
      id: string;
      hostId: string;
      hostname: string;
      ip: string;
      osName: string;
      hostKind: string;
      vendor: string;
      name: string;
      version: string;
      category: string;
      ports: string;
      pid: number | null;
      running: boolean;
      risk: boolean;
      installPath: string;
      isExposed: boolean;
      kindGroup: 'database' | 'container' | 'web' | 'other';
    }> = [];

    for (const h of hosts) {
      const hid = String(h.id || h.host_id || h.hostname);
      const detail = hostDetailsMap[hid];
      const comps: any[] = detail?.components || detail?.items || [];
      const hostInfo = detail?.host || h;
      const isExposed = exposedHostIds.has(hid) || exposedHostIds.has(String(hostInfo.hostname || ''));
      const hk = String(hostInfo.host_kind || h.host_kind || '');

      for (let i = 0; i < comps.length; i++) {
        const c = comps[i];
        const cname = String(c.name || c.software || '');
        const lowName = cname.toLowerCase();
        const lowCat = String(c.category || '').toLowerCase();
        if (lowCat === '主机' && lowName === 'host') continue;

        let kindGroup: 'database' | 'container' | 'web' | 'other' = 'other';
        if (hk.toLowerCase().includes('docker') || CONTAINER_KEYWORDS.some((k) => lowName.includes(k) || lowCat.includes(k))) {
          kindGroup = 'container';
        } else if (lowCat.includes('数据库') || lowCat.includes('缓存') || DB_KEYWORDS.some((k) => lowName.includes(k))) {
          kindGroup = 'database';
        } else if (lowCat.includes('web') || lowCat.includes('中间件') || WEB_KEYWORDS.some((k) => lowName.includes(k))) {
          kindGroup = 'web';
        }

        rows.push({
          id: `${hid}-${i}-${cname}`,
          hostId: hid,
          hostname: String(hostInfo.hostname || h.hostname || '-'),
          ip: String(hostInfo.ip || h.ip || h.ip_address || '-'),
          osName: String(hostInfo.os_name || h.os || '-'),
          hostKind: hk || 'Host',
          vendor: inferVendor(c.publisher, cname),
          name: cname,
          version: String(c.version || '-'),
          category: String(c.category || '-'),
          ports: String(c.ports || ''),
          pid: c.pid || null,
          running: Boolean(c.running || c.pid),
          risk: Boolean(c.risk),
          installPath: String(c.install_path || c.path || '-'),
          isExposed,
          kindGroup,
        });
      }
    }
    return rows;
  }, [hosts, hostDetailsMap, exposedHostIds]);

  const databaseAssets = useMemo(() => componentAssets.filter((r) => r.kindGroup === 'database'), [componentAssets]);
  const containerWorkloads = useMemo(() => {
    const dockerHosts = hosts.filter((h) => String(h.host_kind || '').toLowerCase().includes('docker'));
    const containerComps = componentAssets.filter((r) => r.kindGroup === 'container');
    return { dockerHosts, containerComps };
  }, [hosts, componentAssets]);
  const websiteAssets = useMemo(() => componentAssets.filter((r) => r.kindGroup === 'web'), [componentAssets]);

  const qLow = query.trim().toLowerCase();

  // Merge EDR Hosts + Cloud/PAM/OpenAgent/Manual Hosts
  const unifiedHosts = useMemo(() => {
    const edrRows = hosts.map((h) => {
      const hid = String(h.id || h.host_id || h.hostname);
      const detail = hostDetailsMap[hid];
      return {
        _kind: 'edr' as const,
        id: hid,
        hostname: String(h.hostname || '-'),
        ip: String(h.ip || h.ip_address || '-'),
        public_ip: '',
        os: String(h.os || h.os_name || '-'),
        vendor: h.os_family || inferVendor(undefined, h.os || h.os_name),
        region: h.host_kind || 'Linux Host',
        business_unit: 'EDR运行态',
        owner: 'Agent采集',
        source_type: 'edr_fingerprint',
        ports: '',
        compCount: h.component_count ?? h.components ?? detail?.components?.length ?? 0,
        riskCount: Number(h.risk_count || 0),
        isExposed: exposedHostIds.has(hid) || exposedHostIds.has(String(h.hostname || '')),
        raw: h,
      };
    });
    const platRows = platformHosts.map((p) => ({
      _kind: 'platform' as const,
      id: p.id,
      hostname: p.hostname,
      ip: p.ip_address || '-',
      public_ip: p.public_ip || '',
      os: p.os_name || '-',
      vendor: p.vendor || '自建 / 云平台',
      region: p.region || 'default',
      business_unit: p.business_unit || '核心业务线',
      owner: p.owner || '运维值班',
      source_type: p.source_type || 'manual',
      ports: p.ports || '',
      compCount: Array.isArray(p.components_json) ? p.components_json.length : 0,
      riskCount: 0,
      isExposed: Boolean(p.public_ip),
      raw: p,
    }));
    return [...platRows, ...edrRows].filter((item) => {
      if (!qLow) return true;
      return `${item.hostname} ${item.ip} ${item.public_ip} ${item.os} ${item.vendor} ${item.business_unit} ${item.source_type}`
        .toLowerCase()
        .includes(qLow);
    });
  }, [hosts, platformHosts, hostDetailsMap, exposedHostIds, qLow]);

  const filteredPlatformDbs = useMemo(
    () =>
      platformDbs.filter((d) => {
        if (!qLow) return true;
        return `${d.name} ${d.engine} ${d.version} ${d.host} ${d.port} ${d.business_unit}`.toLowerCase().includes(qLow);
      }),
    [platformDbs, qLow]
  );

  const filteredPlatformWebs = useMemo(
    () =>
      platformWebs.filter((w) => {
        if (!qLow) return true;
        return `${w.target} ${w.root_domain} ${w.resolved_ip} ${w.title} ${w.server_header} ${w.tech_stack}`
          .toLowerCase()
          .includes(qLow);
      }),
    [platformWebs, qLow]
  );

  const filterComps = (list: typeof componentAssets) =>
    list.filter((r) => {
      if (!qLow) return true;
      return `${r.hostname} ${r.ip} ${r.vendor} ${r.name} ${r.version} ${r.category} ${r.ports}`.toLowerCase().includes(qLow);
    });

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0];
    if (!f) return;
    setBusy(true);
    try {
      const res = await uploadEdrSnapshot(f);
      await loadAll();
      showToast(`已导入资产快照「${f.name}」：新增/更新 ${res?.hosts ?? 1} 台主机指纹`);
    } catch (err: any) {
      showToast(`上传快照失败：${err?.message}`);
    } finally {
      setBusy(false);
      e.target.value = '';
    }
  };

  const handleCreateConnector = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!connForm.name.trim()) return;
    setBusy(true);
    try {
      const payload: Record<string, any> = { name: connForm.name.trim(), kind: connForm.kind };
      if (connForm.kind === 'ansible_ssh') {
        payload.config = {
          hosts: connForm.hosts.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean),
          ssh_user: connForm.ssh_user || 'root',
          ssh_port: Number(connForm.ssh_port || 22),
          ssh_password: connForm.ssh_password || '',
        };
      } else {
        payload.config = { mode: connForm.api_url.trim() ? 'pull' : 'push', url: connForm.api_url.trim() };
      }
      await createEdrConnector(payload);
      setConnForm({ name: '', kind: 'ansible_ssh', hosts: '', ssh_user: 'root', ssh_port: 22, ssh_password: '', api_url: '' });
      await loadAll();
      showToast(`已创建采集连接器「${payload.name}」`);
    } catch (err: any) {
      showToast(`创建连接器失败：${err?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const hostOrigin = typeof window !== 'undefined' ? window.location.origin : 'http://localhost:8080';
  const collectorCmd = `python3 edr/client/python/collect_server_info_v1.6.12_20261211.py -r edr/client/rules/services.yaml --submit ${hostOrigin}/edr/api/ingest`;
  const openAgentCurl = `curl -X POST ${hostOrigin}/api/asset-platform/agents/heartbeat -H 'Content-Type: application/json' -d '{"agent_type":"${openAgentType}","hostname":"node-prod-01","ip_address":"10.18.1.25","os_name":"Ubuntu 22.04","ports":"${OPEN_AGENT_TEMPLATES[openAgentType].port}"}'`;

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

      {/* Top Asset Governance Platform KPI & Tab Bar */}
      <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-3 shadow-2xs flex flex-wrap items-center justify-between gap-3 text-xs">
        <div className="flex flex-wrap items-center gap-1.5">
          {(
            [
              { id: 'hosts', label: '主机资产', count: hosts.length + platformHosts.length, icon: <Server className="w-3.5 h-3.5" /> },
              { id: 'databases', label: '数据库资产', count: platformDbs.length + databaseAssets.length, icon: <Database className="w-3.5 h-3.5" /> },
              { id: 'containers', label: '容器工作负载', count: Math.max(containerWorkloads.dockerHosts.length, containerWorkloads.containerComps.length), icon: <Box className="w-3.5 h-3.5" /> },
              { id: 'websites', label: '网站与域名', count: platformWebs.length + websiteAssets.length, icon: <Globe className="w-3.5 h-3.5" /> },
              { id: 'ingest', label: '采集与平台对接', count: connectors.length + integrations.length, icon: <Plug className="w-3.5 h-3.5" /> },
            ] as const
          ).map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => setTab(t.id)}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg font-semibold cursor-pointer transition-colors ${
                tab === t.id ? 'bg-indigo-600 text-white' : 'bg-slate-100 text-slate-600 hover:bg-slate-200 hover:text-slate-900'
              }`}
            >
              {t.icon}
              <span>{t.label}</span>
              <span className={`font-mono text-[10px] px-1.5 py-0.2 rounded-full ${tab === t.id ? 'bg-white/20 text-white' : 'bg-white text-slate-700'}`}>
                {t.count}
              </span>
            </button>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {tab !== 'ingest' && (
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="搜资产名 / IP / 域名 / 厂商 / 版本..."
                className="pl-8 pr-3 py-1.5 border border-slate-200 rounded-lg text-xs w-60 focus:outline-none focus:border-indigo-500"
              />
            </div>
          )}
          <button
            type="button"
            onClick={onJumpToExposure}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-amber-200 bg-amber-50 text-amber-800 font-semibold cursor-pointer hover:bg-amber-100"
          >
            <ShieldAlert className="w-3.5 h-3.5" /> 暴露面与漏洞检测 →
          </button>
          <button
            type="button"
            onClick={loadAll}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-white font-semibold cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} /> 刷新台账
          </button>
        </div>
      </div>

      {/* TAB 1: HOSTS (Cloud API + PAM/Bastion + Open Agent + EDR + Manual Entry) */}
      {tab === 'hosts' && (
        <div className="space-y-4 text-xs">
          <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-2.5 shadow-2xs flex flex-wrap items-center justify-between gap-2">
            <div className="text-slate-600">
              主机统一纳管：支持 <b className="text-slate-900">云平台 API</b>、<b className="text-slate-900">PAM / 堡垒机接口</b>、<b className="text-slate-900">开源 Agent / Ansible SSH</b> 及 <b className="text-slate-900">手工补录</b>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => setTab('ingest')}
                className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-indigo-200 bg-indigo-50 text-indigo-700 font-semibold cursor-pointer hover:bg-indigo-100"
              >
                <Cloud className="w-3.5 h-3.5" /> 云平台 / PAM 堡垒机对接 →
              </button>
              <button
                type="button"
                onClick={() => setHostFormOpen((v) => !v)}
                className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" /> 手工补录主机
              </button>
            </div>
          </div>

          {hostFormOpen && (
            <form
              onSubmit={async (e) => {
                e.preventDefault();
                setBusy(true);
                try {
                  await createPlatformHost({ ...hostForm, source_type: 'manual' });
                  setHostForm({ hostname: '', ip_address: '', public_ip: '', os_name: 'Ubuntu 22.04 LTS', vendor: '自建 / IDC', region: 'cn-east-1', business_unit: '核心业务线', owner: '运维值班', ports: '22,80,443' });
                  setHostFormOpen(false);
                  await loadAll();
                  showToast('已手工补录主机资产并写入中台台账');
                } catch (err: any) {
                  showToast(`补录主机失败：${err?.message}`);
                } finally {
                  setBusy(false);
                }
              }}
              className="bg-white rounded-xl border border-indigo-200 p-4 shadow-2xs grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-2.5"
            >
              <input
                required
                value={hostForm.hostname}
                onChange={(e) => setHostForm((p) => ({ ...p, hostname: e.target.value }))}
                placeholder="主机名 * (如 web-prod-01)"
                className="px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
              />
              <input
                value={hostForm.ip_address}
                onChange={(e) => setHostForm((p) => ({ ...p, ip_address: e.target.value }))}
                placeholder="内网 IP (如 10.18.1.10)"
                className="px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
              />
              <input
                value={hostForm.public_ip}
                onChange={(e) => setHostForm((p) => ({ ...p, public_ip: e.target.value }))}
                placeholder="公网 IP（可选）"
                className="px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
              />
              <input
                value={hostForm.os_name}
                onChange={(e) => setHostForm((p) => ({ ...p, os_name: e.target.value }))}
                placeholder="操作系统版本"
                className="px-2.5 py-1.5 border border-slate-200 rounded-lg"
              />
              <input
                value={hostForm.vendor}
                onChange={(e) => setHostForm((p) => ({ ...p, vendor: e.target.value }))}
                placeholder="云厂商 / 机房 (如 阿里云 ECS)"
                className="px-2.5 py-1.5 border border-slate-200 rounded-lg"
              />
              <input
                value={hostForm.region}
                onChange={(e) => setHostForm((p) => ({ ...p, region: e.target.value }))}
                placeholder="区域 / VPC"
                className="px-2.5 py-1.5 border border-slate-200 rounded-lg"
              />
              <input
                value={hostForm.business_unit}
                onChange={(e) => setHostForm((p) => ({ ...p, business_unit: e.target.value }))}
                placeholder="所属业务线"
                className="px-2.5 py-1.5 border border-slate-200 rounded-lg"
              />
              <input
                value={hostForm.owner}
                onChange={(e) => setHostForm((p) => ({ ...p, owner: e.target.value }))}
                placeholder="责任人"
                className="px-2.5 py-1.5 border border-slate-200 rounded-lg"
              />
              <input
                value={hostForm.ports}
                onChange={(e) => setHostForm((p) => ({ ...p, ports: e.target.value }))}
                placeholder="开放端口 (如 22,80,443)"
                className="px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
              />
              <button
                type="submit"
                disabled={busy}
                className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white font-bold cursor-pointer"
              >
                确认入库
              </button>
            </form>
          )}

          <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
            <div className="xl:col-span-7 bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
              <div className="px-4 py-3 border-b border-slate-100 flex items-center justify-between">
                <span className="font-bold text-slate-900">统一主机资产台账 ({unifiedHosts.length})</span>
                <span className="text-[11px] text-slate-400">总运行态组件 {overview?.components ?? componentAssets.length} · 205条指纹规则</span>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left">
                  <thead className="bg-slate-50 text-slate-500 border-b border-slate-100">
                    <tr>
                      <th className="py-2 px-3">主机名 / IP</th>
                      <th className="py-2 px-3">厂商 / OS版本</th>
                      <th className="py-2 px-3">接入方式</th>
                      <th className="py-2 px-3">归属 / 指纹</th>
                      <th className="py-2 px-3">状态</th>
                      <th className="py-2 px-3 text-right">操作</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {unifiedHosts.map((item) => {
                      const srcMeta = sourceBadgeMeta(item.source_type);
                      const isSel = selectedHostDetail && String(selectedHostDetail.id || selectedHostDetail.hostname) === item.id;
                      return (
                        <tr
                          key={`${item._kind}-${item.id}`}
                          onClick={async () => {
                            if (item._kind === 'edr') {
                              const d = hostDetailsMap[item.id] || (await fetchEdrHostDetail(item.id).catch(() => item.raw));
                              setSelectedHostDetail({ ...d, id: item.id, hostname: item.hostname, ip: item.ip });
                            } else {
                              setSelectedHostDetail({
                                id: item.id,
                                hostname: item.hostname,
                                ip: item.ip,
                                components: (item.raw as PlatformHost).components_json || [],
                                host: item.raw,
                              });
                            }
                          }}
                          className={`cursor-pointer transition-colors ${isSel ? 'bg-indigo-50/70' : 'hover:bg-slate-50/70'}`}
                        >
                          <td className="py-2.5 px-3">
                            <div className="font-bold text-slate-900">{item.hostname}</div>
                            <div className="font-mono text-[11px] text-slate-500">
                              {item.ip}
                              {item.public_ip && <span className="text-amber-700 ml-1">· 公网 {item.public_ip}</span>}
                            </div>
                          </td>
                          <td className="py-2.5 px-3">
                            <div className="font-semibold text-slate-800">{item.vendor}</div>
                            <div className="text-[11px] text-slate-500 font-mono">{item.os}</div>
                          </td>
                          <td className="py-2.5 px-3">
                            <span className={`px-2 py-0.5 rounded border text-[10px] font-semibold ${srcMeta.cls}`}>
                              {srcMeta.label}
                            </span>
                          </td>
                          <td className="py-2.5 px-3">
                            <div className="text-slate-700">{item.business_unit}</div>
                            <div className="text-[10px] font-mono text-indigo-700">
                              {item.compCount > 0 ? `${item.compCount} 组件` : item.ports ? `端口 ${item.ports}` : item.owner}
                            </div>
                          </td>
                          <td className="py-2.5 px-3">
                            <div className="flex flex-wrap gap-1">
                              {item.isExposed && <span className="px-1.5 py-0.5 rounded bg-amber-50 text-amber-700 text-[10px] font-bold">暴露面</span>}
                              {item.riskCount > 0 ? (
                                <span className="px-1.5 py-0.5 rounded bg-rose-50 text-rose-700 text-[10px] font-bold">高危 {item.riskCount}</span>
                              ) : !item.isExposed ? (
                                <span className="px-1.5 py-0.5 rounded bg-emerald-50 text-emerald-700 text-[10px] font-semibold">在线</span>
                              ) : null}
                            </div>
                          </td>
                          <td className="py-2.5 px-3 text-right">
                            <button
                              onClick={async (e) => {
                                e.stopPropagation();
                                if (item._kind === 'edr') {
                                  await deleteEdrHost(item.id);
                                } else {
                                  await deletePlatformHost(item.id);
                                }
                                if (selectedHostDetail?.id === item.id) setSelectedHostDetail(null);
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
            </div>

            <div className="xl:col-span-5 bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-3">
              <h3 className="font-bold text-slate-900 text-sm flex items-center justify-between">
                <span>{selectedHostDetail ? `资产栈指纹：${selectedHostDetail.hostname || selectedHostDetail.host?.hostname}` : '跨主机组件指纹分布 Top 15'}</span>
                {selectedHostDetail && (
                  <button
                    type="button"
                    onClick={() => onLaunchSoar('', `主机资产安全核查：${selectedHostDetail.hostname}`, 'high')}
                    className="inline-flex items-center gap-1 px-2 py-1 rounded bg-rose-600 text-white text-[11px] font-semibold cursor-pointer"
                  >
                    <Siren className="w-3 h-3" /> 发起SOAR应急
                  </button>
                )}
              </h3>
              {selectedHostDetail ? (
                <div className="space-y-1.5 max-h-[520px] overflow-y-auto">
                  {(selectedHostDetail.components || selectedHostDetail.items || []).length === 0 ? (
                    <div className="p-4 rounded-lg bg-slate-50 border border-slate-200 text-slate-500 space-y-1">
                      <div>主机已通过中台接口或手工方式录入纳管：</div>
                      <div className="font-mono text-[11px] text-slate-700">
                        IP: {selectedHostDetail.ip} · 区域: {selectedHostDetail.host?.region || '-'} · 开放端口: {selectedHostDetail.host?.ports || '-'}
                      </div>
                      <div className="text-[11px]">如需深入提取进程级 205 规则组件指纹，可在「采集与平台对接」下发 Ansible SSH 或开源 Agent 采集任务。</div>
                    </div>
                  ) : (
                    (selectedHostDetail.components || selectedHostDetail.items || []).map((c: any, idx: number) => (
                      <div key={idx} className="p-2.5 rounded-lg border border-slate-100 bg-slate-50/70 flex items-center justify-between gap-2">
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="font-bold text-slate-900">{c.name || c.software}</span>
                            <span className="px-1.5 py-0.5 rounded bg-indigo-50 text-indigo-700 font-mono text-[10px] font-bold">
                              v{c.version || '-'}
                            </span>
                            <span className="text-[10px] text-slate-500">{inferVendor(c.publisher, c.name || c.software)}</span>
                          </div>
                          <div className="text-[10px] text-slate-400 truncate mt-0.5">
                            分类：{c.category || '-'} · 路径：{c.path || c.install_path || '-'}
                          </div>
                        </div>
                        <div className="text-right font-mono text-[10px] shrink-0">
                          <div className={c.pid ? 'text-emerald-700 font-bold' : 'text-slate-400'}>
                            {c.pid ? `PID ${c.pid}` : '已安装'}
                          </div>
                          {c.ports && <div className="text-amber-700">:{c.ports}</div>}
                        </div>
                      </div>
                    ))
                  )}
                </div>
              ) : (
                <div className="space-y-1.5 max-h-[520px] overflow-y-auto">
                  {software.slice(0, 15).map((sw, idx) => (
                    <div key={idx} className="p-2.5 rounded-lg border border-slate-100 flex items-center justify-between gap-2">
                      <div className="min-w-0">
                        <div className="font-bold text-slate-900">
                          {sw.name || sw.software}{' '}
                          <span className="font-mono text-indigo-600 text-[11px]">{sw.version || ''}</span>
                        </div>
                        <div className="text-[10px] text-slate-400">
                          {inferVendor(sw.publisher, sw.name)} · {sw.category || '组件'}
                        </div>
                      </div>
                      <span className="font-mono text-indigo-700 font-bold">{sw.hosts ?? sw.host_count ?? 1} 台</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: DATABASES (API / Manual Register + Live TCP/Protocol Probe + EDR DB Fingerprints) */}
      {tab === 'databases' && (
        <div className="space-y-4 text-xs">
          <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-2.5 shadow-2xs flex flex-wrap items-center justify-between gap-2">
            <div className="text-slate-600">
              数据库纳管与探测：支持 <b className="text-slate-900">手工添加数据库实例</b>、<b className="text-slate-900">云 RDS/API 接口对接</b> 及 <b className="text-slate-900">实时 TCP / 协议握手扫描</b>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => setTab('ingest')}
                className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-indigo-200 bg-indigo-50 text-indigo-700 font-semibold cursor-pointer hover:bg-indigo-100"
              >
                <Plug className="w-3.5 h-3.5" /> 数据库 API 对接 →
              </button>
              <button
                type="button"
                onClick={() => setDbFormOpen((v) => !v)}
                className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" /> 手工添加数据库
              </button>
            </div>
          </div>

          {dbFormOpen && (
            <form
              onSubmit={async (e) => {
                e.preventDefault();
                setBusy(true);
                try {
                  const res = await createPlatformDatabase({ ...dbForm, source_type: 'manual' });
                  await scanPlatformDatabase(res.database.id).catch(() => null);
                  setDbForm({ name: '', engine: 'PostgreSQL', version: '16', host: '', port: 5432, business_unit: '数据中心', owner: 'DBA团队' });
                  setDbFormOpen(false);
                  await loadAll();
                  showToast('已添加数据库实例并完成首次连通性与协议探测');
                } catch (err: any) {
                  showToast(`添加数据库失败：${err?.message}`);
                } finally {
                  setBusy(false);
                }
              }}
              className="bg-white rounded-xl border border-indigo-200 p-4 shadow-2xs grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-7 gap-2.5"
            >
              <input
                required
                value={dbForm.name}
                onChange={(e) => setDbForm((p) => ({ ...p, name: e.target.value }))}
                placeholder="实例名称 * (如 核心交易库)"
                className="px-2.5 py-1.5 border border-slate-200 rounded-lg"
              />
              <select
                value={dbForm.engine}
                onChange={(e) => {
                  const eng = e.target.value;
                  setDbForm((p) => ({ ...p, engine: eng, port: DB_DEFAULT_PORTS[eng] || p.port }));
                }}
                className="px-2.5 py-1.5 border border-slate-200 rounded-lg bg-slate-50"
              >
                {Object.keys(DB_DEFAULT_PORTS).map((eng) => (
                  <option key={eng} value={eng}>
                    {eng}
                  </option>
                ))}
              </select>
              <input
                required
                value={dbForm.host}
                onChange={(e) => setDbForm((p) => ({ ...p, host: e.target.value }))}
                placeholder="主机 IP / 域名 *"
                className="px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
              />
              <input
                type="number"
                value={dbForm.port}
                onChange={(e) => setDbForm((p) => ({ ...p, port: Number(e.target.value) }))}
                placeholder="端口"
                className="px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
              />
              <input
                value={dbForm.version}
                onChange={(e) => setDbForm((p) => ({ ...p, version: e.target.value }))}
                placeholder="版本 (如 16.4)"
                className="px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
              />
              <input
                value={dbForm.business_unit}
                onChange={(e) => setDbForm((p) => ({ ...p, business_unit: e.target.value }))}
                placeholder="业务域"
                className="px-2.5 py-1.5 border border-slate-200 rounded-lg"
              />
              <button
                type="submit"
                disabled={busy}
                className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white font-bold cursor-pointer"
              >
                添加并探测
              </button>
            </form>
          )}

          {/* Registered / API-Synced Databases with Live Probe Scan */}
          <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-100 flex items-center justify-between">
              <span className="font-bold text-slate-900">纳管数据库实例与协议扫描 ({filteredPlatformDbs.length})</span>
              <span className="text-[11px] text-slate-400">支持 Redis PING / PostgreSQL SSLRequest 握手与端口时延探测</span>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left">
                <thead className="bg-slate-50 text-slate-500 border-b border-slate-100">
                  <tr>
                    <th className="py-2.5 px-4">实例名称</th>
                    <th className="py-2.5 px-3">引擎 / 版本</th>
                    <th className="py-2.5 px-3">连接端点</th>
                    <th className="py-2.5 px-3">连通与协议探针结果</th>
                    <th className="py-2.5 px-3">归属 / 责任人</th>
                    <th className="py-2.5 px-4 text-right">扫描与应急</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {filteredPlatformDbs.map((db) => (
                    <tr key={db.id} className="hover:bg-slate-50/70">
                      <td className="py-2.5 px-4 font-bold text-slate-900">{db.name}</td>
                      <td className="py-2.5 px-3">
                        <span className="px-2 py-0.5 rounded bg-indigo-50 text-indigo-700 font-semibold">{db.engine}</span>
                        {db.version && <span className="font-mono text-slate-500 ml-1.5">v{db.version}</span>}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-slate-700">
                        {db.host}:{db.port}
                      </td>
                      <td className="py-2.5 px-3">
                        <div className="flex items-center gap-1.5">
                          <span
                            className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                              db.status === 'online'
                                ? 'bg-emerald-50 text-emerald-700'
                                : db.status === 'offline'
                                ? 'bg-rose-50 text-rose-700'
                                : 'bg-slate-100 text-slate-600'
                            }`}
                          >
                            {db.status === 'online' ? '在线可达' : db.status === 'offline' ? '连接失败' : '待扫描'}
                          </span>
                          {db.latency_ms !== null && <span className="font-mono text-[10px] text-slate-500">{db.latency_ms}ms</span>}
                        </div>
                        {db.detected_banner && (
                          <div className="font-mono text-[10px] text-slate-500 mt-0.5 truncate max-w-xs">{db.detected_banner}</div>
                        )}
                      </td>
                      <td className="py-2.5 px-3 text-slate-600">
                        {db.business_unit} · {db.owner}
                      </td>
                      <td className="py-2.5 px-4 text-right whitespace-nowrap space-x-1.5">
                        <button
                          type="button"
                          disabled={busy}
                          onClick={async () => {
                            setBusy(true);
                            try {
                              const r = await scanPlatformDatabase(db.id);
                              await loadAll();
                              showToast(`数据库「${db.name}」扫描完成：${r.database.status} (${r.database.detected_banner})`);
                            } finally {
                              setBusy(false);
                            }
                          }}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer"
                        >
                          <Radar className="w-3 h-3" /> 探测扫描
                        </button>
                        <button
                          type="button"
                          onClick={() => onLaunchSoar('', `[数据库核查] ${db.name} (${db.host}:${db.port})`, 'high')}
                          className="inline-flex items-center gap-1 px-2 py-1 rounded bg-rose-50 hover:bg-rose-100 text-rose-700 font-semibold cursor-pointer"
                        >
                          <Siren className="w-3 h-3" /> 应急
                        </button>
                        <button
                          type="button"
                          onClick={async () => {
                            await deletePlatformDatabase(db.id);
                            await loadAll();
                          }}
                          className="p-1 text-slate-400 hover:text-rose-600 cursor-pointer align-middle"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* EDR Fingerprinted DB Runtime Processes */}
          <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-100 font-bold text-slate-900">
              主机进程自动发现的数据库与缓存组件指纹 ({filterComps(databaseAssets).length})
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left">
                <thead className="bg-slate-50 text-slate-500 border-b border-slate-100">
                  <tr>
                    <th className="py-2 px-4">厂商 (Vendor)</th>
                    <th className="py-2 px-3">组件名称</th>
                    <th className="py-2 px-3">版本</th>
                    <th className="py-2 px-3">所在主机 / IP</th>
                    <th className="py-2 px-3">监听端口</th>
                    <th className="py-2 px-4 text-right">应急联动</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {filterComps(databaseAssets).map((r) => (
                    <tr key={r.id} className="hover:bg-slate-50/70">
                      <td className="py-2 px-4 font-semibold text-slate-700">{r.vendor}</td>
                      <td className="py-2 px-3 font-bold text-slate-900">{r.name}</td>
                      <td className="py-2 px-3 font-mono font-bold text-indigo-700">{r.version}</td>
                      <td className="py-2 px-3 font-mono">{r.hostname} ({r.ip})</td>
                      <td className="py-2 px-3 font-mono text-amber-700 font-semibold">{r.ports || '-'}</td>
                      <td className="py-2 px-4 text-right">
                        <button
                          type="button"
                          onClick={() => onLaunchSoar('', `${r.name} ${r.version} (${r.hostname}) 数据库核查`, r.isExposed ? 'critical' : 'high')}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-rose-50 text-rose-700 hover:bg-rose-100 font-semibold cursor-pointer"
                        >
                          <Siren className="w-3 h-3" /> 立案排查
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* TAB 3: CONTAINERS */}
      {tab === 'containers' && (
        <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden text-xs">
          <div className="px-4 py-3 border-b border-slate-100 flex flex-wrap items-center justify-between gap-2">
            <span className="font-bold text-slate-900">容器镜像 / 运行时与云原生负载 ({filterComps(containerWorkloads.containerComps).length})</span>
            <span className="text-[11px] text-indigo-600 font-mono">Docker 节点 {containerWorkloads.dockerHosts.length} 台</span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left">
              <thead className="bg-slate-50 text-slate-500 border-b border-slate-100">
                <tr>
                  <th className="py-2.5 px-4">厂商 (Vendor)</th>
                  <th className="py-2.5 px-3">组件名称</th>
                  <th className="py-2.5 px-3">精准版本</th>
                  <th className="py-2.5 px-3">所在主机 / IP</th>
                  <th className="py-2.5 px-3">分类 / 路径</th>
                  <th className="py-2.5 px-3">监听端口</th>
                  <th className="py-2.5 px-3">运行与暴露</th>
                  <th className="py-2.5 px-4 text-right">应急联动</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {filterComps(containerWorkloads.containerComps).map((r) => (
                  <tr key={r.id} className="hover:bg-slate-50/70">
                    <td className="py-2.5 px-4 font-semibold text-slate-700">{r.vendor}</td>
                    <td className="py-2.5 px-3 font-bold text-slate-900">{r.name}</td>
                    <td className="py-2.5 px-3 font-mono font-bold text-indigo-700">{r.version}</td>
                    <td className="py-2.5 px-3 font-mono">
                      <div className="font-semibold text-slate-800">{r.hostname}</div>
                      <div className="text-[10px] text-slate-400">{r.ip} · {r.hostKind}</div>
                    </td>
                    <td className="py-2.5 px-3 max-w-[240px]">
                      <div className="text-slate-700">{r.category}</div>
                      <div className="text-[10px] font-mono text-slate-400 truncate">{r.installPath}</div>
                    </td>
                    <td className="py-2.5 px-3 font-mono text-amber-700 font-semibold">{r.ports || '-'}</td>
                    <td className="py-2.5 px-3">
                      <span className={`px-1.5 py-0.5 rounded text-[10px] font-semibold ${r.running ? 'bg-emerald-50 text-emerald-700' : 'bg-slate-100 text-slate-500'}`}>
                        {r.running ? (r.pid ? `运行 PID ${r.pid}` : '运行中') : '静态安装'}
                      </span>
                    </td>
                    <td className="py-2.5 px-4 text-right">
                      <button
                        type="button"
                        onClick={() => onLaunchSoar('', `${r.name} ${r.version} (${r.hostname}) 容器资产核查`, 'high')}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-rose-50 text-rose-700 hover:bg-rose-100 font-semibold cursor-pointer"
                      >
                        <Siren className="w-3 h-3" /> 立案排查
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 4: WEBSITES (Root-Domain Subdomain Discovery + Domain/IP Manual Entry & Live HTTP/TLS Probe) */}
      {tab === 'websites' && (
        <div className="space-y-4 text-xs">
          {/* Root Domain Discovery Bar + Manual Button */}
          <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="font-bold text-slate-900 text-sm flex items-center gap-1.5">
                  <Globe className="w-4 h-4 text-indigo-600" /> 一级域名子域探测与网站资产纳管
                </h3>
                <p className="text-[11px] text-slate-500 mt-0.5">
                  输入一级域名自动执行常见子域 DNS 解析及 HTTPS/HTTP 指纹探测，或直接手工录入域名 / IP 站点：
                </p>
              </div>
              <button
                type="button"
                onClick={() => setWebFormOpen((v) => !v)}
                className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-white font-semibold cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" /> 手工添加网站 (域名 / IP)
              </button>
            </div>

            <form
              onSubmit={async (e) => {
                e.preventDefault();
                if (!rootDomainInput.trim()) return;
                setBusy(true);
                try {
                  const res = await discoverRootDomain({
                    root_domain: rootDomainInput.trim(),
                    custom_subdomains: customSubdomains,
                  });
                  await loadAll();
                  showToast(
                    `一级域名 ${res.root_domain} 探测完成：检测 ${res.checkedCount} 个子域候选，解析命中 ${res.resolvedCount} 个站点`
                  );
                } catch (err: any) {
                  showToast(`域名探测失败：${err?.message}`);
                } finally {
                  setBusy(false);
                }
              }}
              className="grid grid-cols-1 md:grid-cols-12 gap-2"
            >
              <input
                required
                value={rootDomainInput}
                onChange={(e) => setRootDomainInput(e.target.value)}
                placeholder="输入一级域名 *，例如 example.com"
                className="md:col-span-4 px-3 py-1.5 border border-slate-200 rounded-lg font-mono"
              />
              <input
                value={customSubdomains}
                onChange={(e) => setCustomSubdomains(e.target.value)}
                placeholder="可选追加子域前缀（逗号分隔，如 vpn,oa,erp）"
                className="md:col-span-5 px-3 py-1.5 border border-slate-200 rounded-lg font-mono"
              />
              <button
                type="submit"
                disabled={busy}
                className="md:col-span-3 inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold cursor-pointer disabled:opacity-50"
              >
                <Radar className="w-3.5 h-3.5" />
                {busy ? '正在解析探测...' : '一级域名扫描探测'}
              </button>
            </form>

            {webFormOpen && (
              <form
                onSubmit={async (e) => {
                  e.preventDefault();
                  setBusy(true);
                  try {
                    const res = await createPlatformWebsite({ ...webForm, source_type: 'manual' });
                    await scanPlatformWebsite(res.website.id).catch(() => null);
                    setWebForm({ target: '', protocol: 'https', port: 443, business_unit: 'Web业务线', owner: '安全运营' });
                    setWebFormOpen(false);
                    await loadAll();
                    showToast('已添加网站资产并完成 HTTP/TLS 指纹探测');
                  } catch (err: any) {
                    showToast(`添加网站失败：${err?.message}`);
                  } finally {
                    setBusy(false);
                  }
                }}
                className="pt-3 border-t border-slate-100 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-2.5"
              >
                <input
                  required
                  value={webForm.target}
                  onChange={(e) => setWebForm((p) => ({ ...p, target: e.target.value }))}
                  placeholder="域名或 IP * (如 portal.corp.com 或 10.18.0.6)"
                  className="lg:col-span-2 px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
                />
                <select
                  value={webForm.protocol}
                  onChange={(e) => {
                    const proto = e.target.value;
                    setWebForm((p) => ({ ...p, protocol: proto, port: proto === 'http' ? 80 : 443 }));
                  }}
                  className="px-2.5 py-1.5 border border-slate-200 rounded-lg bg-slate-50"
                >
                  <option value="https">HTTPS</option>
                  <option value="http">HTTP</option>
                </select>
                <input
                  type="number"
                  value={webForm.port}
                  onChange={(e) => setWebForm((p) => ({ ...p, port: Number(e.target.value) }))}
                  placeholder="端口"
                  className="px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
                />
                <input
                  value={webForm.business_unit}
                  onChange={(e) => setWebForm((p) => ({ ...p, business_unit: e.target.value }))}
                  placeholder="所属业务线"
                  className="px-2.5 py-1.5 border border-slate-200 rounded-lg"
                />
                <button
                  type="submit"
                  disabled={busy}
                  className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white font-bold cursor-pointer"
                >
                  添加并探测
                </button>
              </form>
            )}
          </div>

          {/* Website Discovery & Manual Targets Table */}
          <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-100 flex items-center justify-between">
              <span className="font-bold text-slate-900">域名与 IP 站点台账 ({filteredPlatformWebs.length})</span>
              <span className="text-[11px] text-slate-400">支持 HTTP 状态、页面标题、Server 技术栈与 TLS 证书颁发机构识别</span>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left">
                <thead className="bg-slate-50 text-slate-500 border-b border-slate-100">
                  <tr>
                    <th className="py-2.5 px-4">站点地址 (域名 / IP)</th>
                    <th className="py-2.5 px-3">类型 / 解析IP</th>
                    <th className="py-2.5 px-3">HTTP状态 / 标题</th>
                    <th className="py-2.5 px-3">技术栈 / TLS证书</th>
                    <th className="py-2.5 px-3">来源</th>
                    <th className="py-2.5 px-4 text-right">操作</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {filteredPlatformWebs.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="px-4 py-8 text-center text-slate-400">
                        暂无纳管网站记录，可在上方输入一级域名进行子域发现或手工添加域名/IP 站点
                      </td>
                    </tr>
                  ) : (
                    filteredPlatformWebs.map((w) => (
                      <tr key={w.id} className="hover:bg-slate-50/70">
                        <td className="py-2.5 px-4">
                          <div className="font-mono font-bold text-indigo-700">
                            {w.protocol}://{w.target}:{w.port}
                          </div>
                          {w.root_domain && <div className="text-[10px] text-slate-400">一级域名：{w.root_domain}</div>}
                        </td>
                        <td className="py-2.5 px-3">
                          <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${w.target_type === 'ip' ? 'bg-amber-50 text-amber-700' : 'bg-sky-50 text-sky-700'}`}>
                            {w.target_type === 'ip' ? 'IP站点' : '域名'}
                          </span>
                          <div className="font-mono text-[10px] text-slate-500 mt-0.5">{w.resolved_ip || '-'}</div>
                        </td>
                        <td className="py-2.5 px-3 max-w-xs">
                          <span
                            className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold ${
                              w.http_status && w.http_status < 400
                                ? 'bg-emerald-50 text-emerald-700'
                                : w.http_status
                                ? 'bg-amber-50 text-amber-700'
                                : 'bg-slate-100 text-slate-500'
                            }`}
                          >
                            {w.http_status ? `HTTP ${w.http_status}` : w.status}
                          </span>
                          <div className="text-slate-700 truncate mt-0.5">{w.title || '-'}</div>
                        </td>
                        <td className="py-2.5 px-3 max-w-xs">
                          <div className="font-mono text-[11px] text-slate-700 truncate">{w.tech_stack || w.server_header || '-'}</div>
                          {w.tls_issuer && <div className="text-[10px] text-emerald-700 truncate">TLS: {w.tls_issuer}</div>}
                        </td>
                        <td className="py-2.5 px-3">
                          <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-600 text-[10px]">
                            {w.source_type === 'root_domain_discovery' ? '一级域名发现' : '手工添加'}
                          </span>
                        </td>
                        <td className="py-2.5 px-4 text-right whitespace-nowrap space-x-1.5">
                          <button
                            type="button"
                            disabled={busy}
                            onClick={async () => {
                              setBusy(true);
                              try {
                                const r = await scanPlatformWebsite(w.id);
                                await loadAll();
                                showToast(`站点「${w.target}」探测完成：HTTP ${r.website.http_status || r.website.status}`);
                              } finally {
                                setBusy(false);
                              }
                            }}
                            className="inline-flex items-center gap-1 px-2 py-1 rounded bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer"
                          >
                            <Radar className="w-3 h-3" /> 探测
                          </button>
                          <button
                            type="button"
                            onClick={() => onLaunchSoar('', `[网站安全核查] ${w.protocol}://${w.target}:${w.port}`, 'high')}
                            className="inline-flex items-center gap-1 px-2 py-1 rounded bg-rose-50 text-rose-700 hover:bg-rose-100 font-semibold cursor-pointer"
                          >
                            <Siren className="w-3 h-3" /> 应急
                          </button>
                          <button
                            type="button"
                            onClick={async () => {
                              await deletePlatformWebsite(w.id);
                              await loadAll();
                            }}
                            className="p-1 text-slate-400 hover:text-rose-600 cursor-pointer align-middle"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* EDR Fingerprinted Web Servers */}
          <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-100 font-bold text-slate-900">
              主机指纹识别的 Web 服务与中间件 ({filterComps(websiteAssets).length})
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left">
                <thead className="bg-slate-50 text-slate-500 border-b border-slate-100">
                  <tr>
                    <th className="py-2 px-4">厂商 (Vendor)</th>
                    <th className="py-2 px-3">组件名称</th>
                    <th className="py-2 px-3">版本</th>
                    <th className="py-2 px-3">所在主机 / IP</th>
                    <th className="py-2 px-3">监听端口</th>
                    <th className="py-2 px-4 text-right">应急联动</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {filterComps(websiteAssets).map((r) => (
                    <tr key={r.id} className="hover:bg-slate-50/70">
                      <td className="py-2 px-4 font-semibold text-slate-700">{r.vendor}</td>
                      <td className="py-2 px-3 font-bold text-slate-900">{r.name}</td>
                      <td className="py-2 px-3 font-mono font-bold text-indigo-700">{r.version}</td>
                      <td className="py-2 px-3 font-mono">{r.hostname} ({r.ip})</td>
                      <td className="py-2 px-3 font-mono text-amber-700 font-semibold">{r.ports || '-'}</td>
                      <td className="py-2 px-4 text-right">
                        <button
                          type="button"
                          onClick={() => onLaunchSoar('', `${r.name} ${r.version} (${r.hostname}) Web资产核查`, r.isExposed ? 'critical' : 'high')}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-rose-50 text-rose-700 hover:bg-rose-100 font-semibold cursor-pointer"
                        >
                          <Siren className="w-3 h-3" /> 立案排查
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* TAB 5: AGENT INGEST + OPEN-SOURCE AGENTS + CLOUD/PAM/DB INTEGRATIONS */}
      {tab === 'ingest' && (
        <div className="space-y-4 text-xs">
          {/* Top Row: Open-Source Agent Gateway + Native AegisOps Agent */}
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
            <div className="xl:col-span-6 bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="font-bold text-slate-900 text-sm flex items-center gap-1.5">
                  <Activity className="w-4 h-4 text-emerald-600" /> 开源公开 Agent 接入网关 (osquery / Telegraf / Wazuh / Zabbix / Ansible)
                </h3>
                <span className="px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 text-[10px] font-bold">POST /api/asset-platform/agents/heartbeat</span>
              </div>
              <div className="flex flex-wrap gap-1.5">
                {(Object.keys(OPEN_AGENT_TEMPLATES) as OpenAgentType[]).map((key) => (
                  <button
                    key={key}
                    type="button"
                    onClick={() => setOpenAgentType(key)}
                    className={`px-2.5 py-1 rounded-lg font-semibold cursor-pointer ${
                      openAgentType === key ? 'bg-emerald-600 text-white' : 'bg-slate-100 text-slate-700 hover:bg-slate-200'
                    }`}
                  >
                    {OPEN_AGENT_TEMPLATES[key].label}
                  </button>
                ))}
              </div>
              <p className="text-[11px] text-slate-500">{OPEN_AGENT_TEMPLATES[openAgentType].desc}</p>
              <div className="p-2.5 rounded-lg bg-slate-900 text-emerald-300 font-mono text-[11px] break-all">
                {openAgentCurl}
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => {
                    navigator.clipboard?.writeText(openAgentCurl);
                    setCopiedOpenAgent(true);
                    setTimeout(() => setCopiedOpenAgent(false), 2000);
                  }}
                  className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-900 text-white font-semibold cursor-pointer"
                >
                  {copiedOpenAgent ? <CheckCircle2 className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                  {copiedOpenAgent ? '已复制接入指令' : '复制 Agent 上报命令'}
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={async () => {
                    setBusy(true);
                    try {
                      const res = await ingestOpenAgentHeartbeat({
                        agent_type: openAgentType,
                        hostname: `${openAgentType}-node-01`,
                        ip_address: '10.18.1.25',
                        os_name: 'Ubuntu 22.04 LTS',
                        ports: OPEN_AGENT_TEMPLATES[openAgentType].port,
                      });
                      await loadAll();
                      showToast(`开源 Agent (${openAgentType}) 心跳上报成功：已纳管 ${res.host.hostname}`);
                    } finally {
                      setBusy(false);
                    }
                  }}
                  className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white font-semibold cursor-pointer"
                >
                  <Play className="w-3.5 h-3.5" /> 测试上报开源 Agent 心跳
                </button>
              </div>
            </div>

            <div className="xl:col-span-6 bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-3">
              <h3 className="font-bold text-slate-900 text-sm flex items-center gap-1.5">
                <Terminal className="w-4 h-4 text-indigo-600" /> AegisOps 原生只读采集器 (v1.6.12 · 205条指纹规则) & 快照导入
              </h3>
              <p className="text-[11px] text-slate-500">
                在目标服务器执行无侵入只读采集脚本，或导入外部 CMDB 导出文件，自动识别全栈组件与版本：
              </p>
              <div className="p-2.5 rounded-lg bg-slate-900 text-sky-300 font-mono text-[11px] break-all">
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
          </div>

          {/* Middle Row: Cloud Platform API / PAM Bastion / DB API Integrations */}
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
            <form
              onSubmit={async (e) => {
                e.preventDefault();
                setBusy(true);
                try {
                  await createAssetIntegration(intForm);
                  setIntForm({ name: '', category: 'cloud_api', provider: 'aliyun_ecs', endpoint: '', region: 'cn-hangzhou', auth_key: '', auth_secret: '' });
                  await loadAll();
                  showToast('已加密保存云平台 / PAM / 数据库 API 对接配置');
                } catch (err: any) {
                  showToast(`保存对接失败：${err?.message}`);
                } finally {
                  setBusy(false);
                }
              }}
              className="xl:col-span-5 bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-2.5"
            >
              <h3 className="font-bold text-slate-900 text-sm flex items-center gap-1.5">
                <KeyRound className="w-4 h-4 text-purple-600" /> 云平台 API · PAM 堡垒机 · 数据库接口对接
              </h3>
              <div className="grid grid-cols-2 gap-2">
                <select
                  value={intForm.category}
                  onChange={(e) => setIntForm((p) => ({ ...p, category: e.target.value as any }))}
                  className="px-2.5 py-1.5 border border-slate-200 rounded-lg bg-slate-50"
                >
                  <option value="cloud_api">云平台主机 API</option>
                  <option value="pam_bastion">PAM / 堡垒机接口</option>
                  <option value="db_api">数据库实例 API</option>
                </select>
                <select
                  value={intForm.provider}
                  onChange={(e) => setIntForm((p) => ({ ...p, provider: e.target.value }))}
                  className="px-2.5 py-1.5 border border-slate-200 rounded-lg bg-slate-50"
                >
                  <option value="aliyun_ecs">阿里云 ECS / RDS</option>
                  <option value="tencent_cvm">腾讯云 CVM</option>
                  <option value="huawei_ecs">华为云 ECS</option>
                  <option value="aws_ec2">AWS EC2 / RDS</option>
                  <option value="jumpserver">JumpServer 堡垒机</option>
                  <option value="cyberark_pam">PAM / Bastion REST API</option>
                  <option value="custom_api">通用 CMDB / REST API</option>
                </select>
              </div>
              <input
                required
                value={intForm.name}
                onChange={(e) => setIntForm((p) => ({ ...p, name: e.target.value }))}
                placeholder="对接名称 * (如 阿里云生产ECS / JumpServer堡垒机)"
                className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg"
              />
              <input
                required
                value={intForm.endpoint}
                onChange={(e) => setIntForm((p) => ({ ...p, endpoint: e.target.value }))}
                placeholder="API Endpoint URL * (如 https://pam.corp.local/api/v1/assets/hosts/)"
                className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
              />
              <div className="grid grid-cols-3 gap-2">
                <input
                  value={intForm.region}
                  onChange={(e) => setIntForm((p) => ({ ...p, region: e.target.value }))}
                  placeholder="Region / 租户"
                  className="px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
                />
                <input
                  value={intForm.auth_key}
                  onChange={(e) => setIntForm((p) => ({ ...p, auth_key: e.target.value }))}
                  placeholder="AccessKey / AppID"
                  className="px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
                />
                <input
                  type="password"
                  value={intForm.auth_secret}
                  onChange={(e) => setIntForm((p) => ({ ...p, auth_secret: e.target.value }))}
                  placeholder="Token / Secret (AES加密)"
                  className="px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
                />
              </div>
              <button
                disabled={busy}
                type="submit"
                className="w-full py-2 rounded-lg bg-purple-600 hover:bg-purple-700 text-white font-bold cursor-pointer"
              >
                保存平台接口对接
              </button>
            </form>

            <div className="xl:col-span-7 bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
              <div className="px-4 py-3 border-b border-slate-100 font-bold text-slate-800">
                已接入云平台 / PAM 堡垒机 / 数据库接口 ({integrations.length})
              </div>
              {integrations.length === 0 ? (
                <div className="p-8 text-center text-slate-400">
                  暂无外部资产对接，可在左侧配置云平台 API、JumpServer/PAM 堡垒机或数据库发现接口（凭证采用 AES-256-GCM 静态加密存储）
                </div>
              ) : (
                <div className="divide-y divide-slate-100">
                  {integrations.map((it) => (
                    <div key={it.id} className="p-3.5 flex items-center justify-between gap-2">
                      <div className="min-w-0">
                        <div className="font-bold text-slate-900 flex flex-wrap items-center gap-1.5">
                          <span>{it.name}</span>
                          <span className="px-1.5 py-0.5 rounded bg-purple-50 text-purple-700 text-[10px] font-mono">{it.category}</span>
                          <span className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-600 text-[10px] font-mono">{it.provider}</span>
                        </div>
                        <div className="font-mono text-[10px] text-slate-500 truncate mt-0.5">{it.endpoint}</div>
                        <div className="text-[11px] text-slate-500 mt-0.5">
                          状态：<b>{it.last_status}</b> · {it.last_message || '等待同步'} · 已同步 {it.synced_count} 项
                        </div>
                      </div>
                      <div className="flex items-center gap-1.5 shrink-0">
                        <button
                          type="button"
                          disabled={busy}
                          onClick={async () => {
                            setBusy(true);
                            try {
                              const r = await syncAssetIntegration(it.id);
                              await loadAll();
                              showToast(`接口「${it.name}」同步结果：${r.message}`);
                            } finally {
                              setBusy(false);
                            }
                          }}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-emerald-600 hover:bg-emerald-700 text-white font-semibold cursor-pointer"
                        >
                          <RefreshCw className="w-3 h-3" /> 同步拉取
                        </button>
                        <button
                          type="button"
                          onClick={async () => {
                            await deleteAssetIntegration(it.id);
                            await loadAll();
                          }}
                          className="p-1 text-slate-400 hover:text-rose-600 cursor-pointer"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>

          {/* Bottom Row: Ansible SSH 无代理采集与修复连接器 */}
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
            <form onSubmit={handleCreateConnector} className="xl:col-span-5 bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-2.5">
              <h3 className="font-bold text-slate-900 text-sm flex items-center gap-1.5">
                <HardDrive className="w-4 h-4 text-indigo-600" /> 新增 Ansible SSH 无代理采集 / Push 连接器
              </h3>
              <div className="grid grid-cols-2 gap-2">
                <input
                  required
                  value={connForm.name}
                  onChange={(e) => setConnForm({ ...connForm, name: e.target.value })}
                  placeholder="连接器名称 *"
                  className="px-2.5 py-1.5 border border-slate-200 rounded-lg"
                />
                <select
                  value={connForm.kind}
                  onChange={(e) => setConnForm({ ...connForm, kind: e.target.value })}
                  className="px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white"
                >
                  <option value="ansible_ssh">Ansible SSH（采集 + 修复）</option>
                  <option value="api">API 连接器（Push / Pull）</option>
                </select>
              </div>
              {connForm.kind === 'ansible_ssh' ? (
                <>
                  <textarea
                    rows={2}
                    required
                    value={connForm.hosts}
                    onChange={(e) => setConnForm({ ...connForm, hosts: e.target.value })}
                    placeholder="目标主机IP列表（逗号或换行分隔）*"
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
                  placeholder="Pull API URL（留空则启用 Push 模式）"
                  className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
                />
              )}
              <button
                disabled={busy}
                type="submit"
                className="w-full py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold cursor-pointer disabled:opacity-50"
              >
                保存 Ansible / API 连接器
              </button>
            </form>

            <div className="xl:col-span-7 bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
              <div className="px-4 py-3 border-b border-slate-100 font-bold text-slate-800">
                已配置 Ansible SSH / 运行态采集连接器 ({connectors.length})
              </div>
              {connectors.length === 0 ? (
                <div className="p-8 text-center text-slate-400">暂无 Ansible SSH 连接器，可在左侧新增目标主机 SSH 批采与漏洞修复连接器</div>
              ) : (
                <div className="divide-y divide-slate-100">
                  {connectors.map((c) => {
                    const cid = String(c.id);
                    return (
                      <div key={cid} className="p-3.5 flex items-center justify-between gap-2">
                        <div>
                          <div className="font-bold text-slate-900 flex items-center gap-2">
                            <span>{c.name}</span>
                            <span className="px-1.5 py-0.5 rounded bg-indigo-50 text-indigo-700 text-[10px] font-mono">{c.kind}</span>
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
                                showToast(`连接器「${c.name}」测通：${JSON.stringify(r).slice(0, 120)}`);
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
                                showToast(`连接器「${c.name}」执行完成：${JSON.stringify(r).slice(0, 120)}`);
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
        </div>
      )}
    </div>
  );
};
