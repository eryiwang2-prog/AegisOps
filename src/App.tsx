import React, { Suspense, lazy, useEffect, useRef, useState } from 'react';
import {
  Activity,
  Bell,
  Bot,
  ChevronDown,
  ChevronRight,
  Clock,
  Cpu,
  Database,
  Flame,
  Globe,
  HardDrive,
  LayoutDashboard,
  Lock,
  LogIn,
  LogOut,
  MemoryStick,
  Radar,
  RefreshCw,
  Search,
  Server,
  ShieldCheck,
  Siren,
  Terminal,
  TrendingUp,
  UserCheck,
  Users,
  X,
} from 'lucide-react';
import {
  createSoarIncident,
  fetchCurrentUser,
  fetchDashboard,
  fetchSuggestions,
  fetchSystemMetrics,
  logoutAccount,
  setStoredToken,
  type SystemMetrics,
} from './api';
import { AuthModal } from './components/AuthModal';
import { ExecutiveDashboardView } from './components/ExecutiveDashboardView';
import { KevBadge, SeverityBadge } from './components/SeverityBadge';
import { VulnDetailDrawer } from './components/VulnDetailDrawer';

const AgenticSocView = lazy(() => import('./components/AgenticSocView').then((m) => ({ default: m.AgenticSocView })));
const AiStudioView = lazy(() => import('./components/AiStudioView').then((m) => ({ default: m.AiStudioView })));
const AlertsView = lazy(() => import('./components/AlertsView').then((m) => ({ default: m.AlertsView })));
const AssetCenterView = lazy(() => import('./components/AssetCenterView').then((m) => ({ default: m.AssetCenterView })));
const DashboardView = lazy(() => import('./components/DashboardView').then((m) => ({ default: m.DashboardView })));
const DataSecurityView = lazy(() => import('./components/DataSecurityView').then((m) => ({ default: m.DataSecurityView })));
const EdrGovernanceView = lazy(() => import('./components/EdrGovernanceView').then((m) => ({ default: m.EdrGovernanceView })));
const HotIntelView = lazy(() => import('./components/HotIntelView').then((m) => ({ default: m.HotIntelView })));
const SecurityAuditView = lazy(() => import('./components/SecurityAuditView').then((m) => ({ default: m.SecurityAuditView })));
const SoarCenterView = lazy(() => import('./components/SoarCenterView').then((m) => ({ default: m.SoarCenterView })));
const SyncCenterView = lazy(() => import('./components/SyncCenterView').then((m) => ({ default: m.SyncCenterView })));
const VendorsView = lazy(() => import('./components/VendorsView').then((m) => ({ default: m.VendorsView })));
const VulnLibraryView = lazy(() => import('./components/VulnLibraryView').then((m) => ({ default: m.VulnLibraryView })));
import type { AgenticSocSection, AgenticSocSubTab } from './components/AgenticSocView';
import type { DataSecuritySection } from './components/DataSecurityView';
import { useI18n } from './i18n/I18nContext';
import type { AuthUser, DashboardData, NavTab, Severity, TimeRange, VulnFilterState } from './types';

const AGENTIC_SOC_SUBMENUS: Array<{ key: AgenticSocSection; label: string; sub: string }> = [
  { key: 'command', label: '值守台', sub: '全局 SOC 态势、待处置队列与 SLA/MTTD/MTTR' },
  { key: 'incidents', label: '事件调查与审计', sub: '安全事件六岗调查 · 统一风险审计 · 四层日志降噪' },
  { key: 'asset-threat', label: '资产威胁与图谱', sub: '单资产威胁溯源与止血 · 越权图谱 · 暴露与有毒组合' },
  { key: 'detection-rules', label: '检测规则与智能体', sub: '风险检测模型(DaC) · 灰度发布 · 六岗智能体编排' },
  { key: 'settings', label: '接入与引擎设置', sub: 'OCSF数据源 · 模型配置 · MCP护栏 · 告警工单 · Token成本' },
];

const AGENTIC_SOC_LABELS: Record<AgenticSocSection, string> = {
  command: '值守台',
  incidents: '事件调查与审计',
  'asset-threat': '资产威胁与图谱',
  'detection-rules': '检测规则与智能体',
  settings: '接入与引擎设置',
};

const TIME_RANGES: Array<{ key: TimeRange; label: string }> = [
  { key: 'day', label: '日' },
  { key: 'week', label: '周' },
  { key: 'month', label: '月' },
  { key: 'quarter', label: '季度' },
  { key: 'year', label: '年度' },
];

const NAV_GROUPS: Array<{
  title: string;
  items: Array<{ id: NavTab; label: string; sub: string; icon: React.ReactNode }>;
}> = [
  {
    title: '全局总览',
    items: [
      { id: 'dashboard', label: '态势大盘', sub: '全局运营与应急总览', icon: <LayoutDashboard className="w-4 h-4" /> },
    ],
  },
  {
    title: '01 · 情报监测与预警',
    items: [
      { id: 'hot_intel', label: '热点情报研判', sub: '全网热度·企业组件降噪', icon: <Flame className="w-4 h-4" /> },
      { id: 'trends', label: '漏洞趋势', sub: '趋势大盘·情报库·厂商生态', icon: <TrendingUp className="w-4 h-4" /> },
      { id: 'alerts', label: '高危预警订阅', sub: '钉钉/飞书/企微/短信/邮件', icon: <Bell className="w-4 h-4" /> },
    ],
  },
  {
    title: '02 · 应急响应处置',
    items: [
      { id: 'soar', label: '应急响应指挥台', sub: '漏洞与SOC应急·工单·编排·值班', icon: <Siren className="w-4 h-4" /> },
    ],
  },
  {
    title: '03 · 资产治理',
    items: [
      { id: 'assets', label: '资产中心', sub: '主机·数据库·容器·网站·采集对接', icon: <Server className="w-4 h-4" /> },
    ],
  },
  {
    title: '04 · 安全检测与监控',
    items: [
      { id: 'edr', label: '暴露面检测', sub: '内外网暴露·多资产漏洞检测', icon: <Radar className="w-4 h-4" /> },
      { id: 'agentic_soc', label: 'AgenticSOC 安全检测', sub: '值守·调查审计·资产图谱·规则·设置', icon: <Activity className="w-4 h-4" /> },
    ],
  },
  {
    title: '05 · 规则与防护能力',
    items: [
      { id: 'ai', label: 'AI检测和防护规则工坊', sub: '检测/防护/监控规则生成', icon: <Bot className="w-4 h-4" /> },
    ],
  },
  {
    title: '06 · 数据安全治理',
    items: [
      { id: 'data_security', label: '数据安全中心', sub: '资产·血缘·目录·分类分级·脱敏', icon: <Lock className="w-4 h-4" /> },
    ],
  },
  {
    title: '07 · 平台与系统管理',
    items: [
      { id: 'sync', label: '数据源配置中心', sub: '7源自动同步与维护', icon: <Database className="w-4 h-4" /> },
      { id: 'audit', label: '账号与安全审计', sub: '注册登录 · 访问审计', icon: <ShieldCheck className="w-4 h-4" /> },
    ],
  },
];

export default function App() {
  const { lang, toggleLang } = useI18n();
  const [activeTab, setActiveTab] = useState<NavTab>('dashboard');
  const [vulnMenuOpen, setVulnMenuOpen] = useState(false);
  const [socMenuOpen, setSocMenuOpen] = useState(false);
  const [soarSection, setSoarSection] = useState<'command' | 'work_orders' | 'playbooks' | 'responders'>('command');
  const [exposureSection, setExposureSection] = useState<'exposures' | 'vulns'>('exposures');
  const [dataSecSection, setDataSecSection] = useState<DataSecuritySection>('assets');
  const [agenticSocSection, setAgenticSocSection] = useState<AgenticSocSection>('command');
  const [agenticSocSubTab, setAgenticSocSubTab] = useState<AgenticSocSubTab | undefined>(undefined);
  const [syncInitialTab, setSyncInitialTab] = useState<'cve' | 'media'>('cve');
  const [timeRange, setTimeRange] = useState<TimeRange>('month');
  const [dashboardData, setDashboardData] = useState<DashboardData | null>(null);
  const [dashboardLoading, setDashboardLoading] = useState(true);

  const [vulnFilters, setVulnFilters] = useState<VulnFilterState>({
    page: 1,
    pageSize: 15,
    sort: 'published_desc',
  });

  const [selectedCveId, setSelectedCveId] = useState<string | null>(null);
  const [activeSoarIncidentId, setActiveSoarIncidentId] = useState<string | null>(null);
  const [aiContext, setAiContext] = useState<{ cveId: string; poc: string }>({ cveId: '', poc: '' });
  const [currentUser, setCurrentUser] = useState<AuthUser | null>(null);
  const [authModalOpen, setAuthModalOpen] = useState(false);
  const [sysMetrics, setSysMetrics] = useState<SystemMetrics | null>(null);

  // Poll real-time system metrics (CPU, Memory, PG Storage Size, Online Users) every 10s
  useEffect(() => {
    const load = () => {
      fetchSystemMetrics().then(setSysMetrics).catch(() => {});
    };
    load();
    const timer = setInterval(load, 10000);
    return () => clearInterval(timer);
  }, []);

  // Restore logged-in session on page load
  useEffect(() => {
    fetchCurrentUser()
      .then((res) => {
        if (res.authenticated && res.user) setCurrentUser(res.user);
      })
      .catch(() => {});
  }, []);

  const handleLogout = async () => {
    try {
      await logoutAccount();
    } catch {
      // ignore
    }
    setStoredToken(null);
    setCurrentUser(null);
  };

  // Live natural clock display (updates every second)
  const [nowClock, setNowClock] = useState<Date>(() => new Date());
  useEffect(() => {
    const timer = setInterval(() => setNowClock(new Date()), 1000);
    return () => clearInterval(timer);
  }, []);

  const formatNaturalTime = (d: Date) => {
    const pad = (n: number) => String(n).padStart(2, '0');
    const weeks = ['周日', '周一', '周二', '周三', '周四', '周五', '周六'];
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())} ${weeks[d.getDay()]}`;
  };

  // Global Instant Search state
  const [globalQuery, setGlobalQuery] = useState('');
  const [searchFocused, setSearchFocused] = useState(false);
  const [suggestions, setSuggestions] = useState<{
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
  }>({ cves: [], vendors: [] });

  const searchInputRef = useRef<HTMLInputElement>(null);
  const searchBoxRef = useRef<HTMLDivElement>(null);

  // Cmd/Ctrl + K shortcut
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        searchInputRef.current?.focus();
      } else if (e.key === 'Escape') {
        setSearchFocused(false);
        setSelectedCveId(null);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  // Close autocomplete on outside click
  useEffect(() => {
    const onClick = (e: MouseEvent) => {
      if (searchBoxRef.current && !searchBoxRef.current.contains(e.target as Node)) {
        setSearchFocused(false);
      }
    };
    document.addEventListener('mousedown', onClick);
    return () => document.removeEventListener('mousedown', onClick);
  }, []);

  // Load dashboard whenever timeRange changes
  useEffect(() => {
    let active = true;
    setDashboardLoading(true);
    fetchDashboard(timeRange)
      .then((res) => {
        if (active) setDashboardData(res);
      })
      .finally(() => {
        if (active) setDashboardLoading(false);
      });
    return () => {
      active = false;
    };
  }, [timeRange]);

  // Debounced live search suggestions
  useEffect(() => {
    const q = globalQuery.trim();
    if (!q) {
      setSuggestions({ cves: [], vendors: [] });
      return;
    }
    const timer = setTimeout(() => {
      fetchSuggestions(q).then(setSuggestions).catch(() => {});
    }, 160);
    return () => clearTimeout(timer);
  }, [globalQuery]);

  const handleGlobalSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const q = globalQuery.trim();
    setSearchFocused(false);
    setVulnFilters({ q, page: 1, pageSize: 15, sort: 'published_desc' });
    setActiveTab('vulnerabilities');
  };

  const handleDrillDown = (nextFilters: VulnFilterState) => {
    setVulnFilters({ page: 1, pageSize: 15, sort: 'published_desc', ...nextFilters });
    setActiveTab('vulnerabilities');
  };

  const handleSelectVendor = (vendor: string) => {
    setVulnFilters({ vendor, page: 1, pageSize: 15, sort: 'published_desc' });
    setActiveTab('vulnerabilities');
  };

  return (
    <div className="min-h-screen flex bg-[#F4F6FA] text-slate-900">
      {/* Left Sidebar (Flashpoint Ignite + Aliyun AVD hybrid) */}
      <aside className="hidden lg:flex flex-col w-56 shrink-0 bg-white border-r border-slate-200/80 sticky top-0 h-screen">
        {/* Brand */}
        <div className="h-14 px-4 flex items-center gap-2.5 border-b border-slate-100">
          <div className="w-7 h-7 rounded-lg bg-gradient-to-br from-indigo-600 to-blue-600 flex items-center justify-center text-white shadow-xs">
            <ShieldCheck className="w-4 h-4" />
          </div>
          <div className="min-w-0">
            <div className="text-sm font-extrabold tracking-tight text-slate-900 leading-none">
              Aegis<span className="text-indigo-600">Ops</span>
            </div>
            <div className="text-[10px] text-slate-400 font-medium mt-0.5 truncate">神盾安全运营平台</div>
          </div>
        </div>

        {/* Grouped Workflow Navigation Links */}
        <nav className="flex-1 overflow-y-auto px-3 py-2.5 space-y-3.5">
          {NAV_GROUPS.map((group) => (
            <div key={group.title} className="space-y-1">
              <div className="px-2.5 text-[10px] font-bold tracking-wider text-slate-400 uppercase">
                {group.title}
              </div>
              {group.items.map((item) => {
                const active = activeTab === item.id;
                if (item.id === 'trends') {
                  const vulnGroupActive =
                    activeTab === 'trends' || activeTab === 'vulnerabilities' || activeTab === 'vendors';
                  const vulnSubItems: Array<{
                    key: 'trends' | 'vulnerabilities' | 'vendors';
                    label: string;
                    sub: string;
                  }> = [
                    { key: 'trends', label: '趋势大盘', sub: 'CVE全量趋势与多维分析' },
                    { key: 'vulnerabilities', label: '漏洞情报库', sub: '全量CVE·PoC与KEV检索' },
                    { key: 'vendors', label: '厂商与生态', sub: '厂商热力图 & OSV生态' },
                  ];
                  return (
                    <div key={item.id} className="space-y-0.5">
                      <button
                        onClick={() => {
                          if (vulnGroupActive) {
                            setVulnMenuOpen((v) => !v);
                          } else {
                            setActiveTab('trends');
                            setVulnMenuOpen(true);
                          }
                        }}
                        className={`w-full flex items-center justify-between gap-2 px-3 py-2 rounded-lg text-left transition-all cursor-pointer ${
                          vulnGroupActive
                            ? 'bg-indigo-50 text-indigo-700 font-semibold shadow-2xs'
                            : 'text-slate-600 hover:bg-slate-50 hover:text-slate-900'
                        }`}
                      >
                        <div className="flex items-center gap-2.5 min-w-0">
                          <span className={vulnGroupActive ? 'text-indigo-600' : 'text-slate-400'}>{item.icon}</span>
                          <span className="text-xs leading-tight truncate">{item.label}</span>
                        </div>
                        {vulnMenuOpen ? (
                          <ChevronDown className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                        ) : (
                          <ChevronRight className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                        )}
                      </button>
                      {vulnMenuOpen && (
                        <div className="ml-5 pl-2.5 border-l border-slate-200 space-y-0.5 pt-0.5">
                          {vulnSubItems.map((sub) => {
                            const subActive = activeTab === sub.key;
                            return (
                              <button
                                key={sub.key}
                                onClick={() => {
                                  setActiveTab(sub.key);
                                  setVulnMenuOpen(true);
                                }}
                                title={sub.sub}
                                className={`w-full text-left px-2.5 py-1.5 rounded-md transition-colors cursor-pointer text-[11px] leading-tight ${
                                  subActive
                                    ? 'bg-indigo-600 text-white font-semibold'
                                    : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
                                }`}
                              >
                                {sub.label}
                              </button>
                            );
                          })}
                        </div>
                      )}
                    </div>
                  );
                }
                if (item.id === 'agentic_soc') {
                  const socActive = activeTab === 'agentic_soc';
                  return (
                    <div key={item.id} className="space-y-0.5">
                      <button
                        onClick={() => {
                          if (socActive) {
                            setSocMenuOpen((v) => !v);
                          } else {
                            setActiveTab('agentic_soc');
                            setSocMenuOpen(true);
                          }
                        }}
                        title={item.sub}
                        className={`w-full flex items-center justify-between gap-2 px-3 py-2 rounded-lg text-left transition-all cursor-pointer ${
                          socActive
                            ? 'bg-indigo-50 text-indigo-700 font-semibold shadow-2xs'
                            : 'text-slate-600 hover:bg-slate-50 hover:text-slate-900'
                        }`}
                      >
                        <div className="flex items-center gap-2.5 min-w-0">
                          <span className={socActive ? 'text-indigo-600' : 'text-slate-400'}>{item.icon}</span>
                          <span className="text-xs leading-tight truncate">{item.label}</span>
                        </div>
                        {socMenuOpen ? (
                          <ChevronDown className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                        ) : (
                          <ChevronRight className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                        )}
                      </button>
                      {socMenuOpen && (
                        <div className="ml-5 pl-2.5 border-l border-slate-200 space-y-0.5 pt-0.5">
                          {AGENTIC_SOC_SUBMENUS.map((sub) => {
                            const subActive = socActive && agenticSocSection === sub.key;
                            return (
                              <button
                                key={sub.key}
                                onClick={() => {
                                  setAgenticSocSection(sub.key);
                                  setAgenticSocSubTab(undefined);
                                  setActiveTab('agentic_soc');
                                  setSocMenuOpen(true);
                                }}
                                title={sub.sub}
                                className={`w-full text-left px-2.5 py-1.5 rounded-md transition-colors cursor-pointer text-[11px] leading-tight ${
                                  subActive
                                    ? 'bg-indigo-600 text-white font-semibold'
                                    : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
                                }`}
                              >
                                {sub.label}
                              </button>
                            );
                          })}
                        </div>
                      )}
                    </div>
                  );
                }
                return (
                  <button
                    key={item.id}
                    onClick={() => setActiveTab(item.id)}
                    title={item.sub}
                    className={`w-full flex items-center gap-2.5 px-3 py-2 rounded-lg text-left transition-all cursor-pointer ${
                      active
                        ? 'bg-indigo-50 text-indigo-700 font-semibold shadow-2xs'
                        : 'text-slate-600 hover:bg-slate-50 hover:text-slate-900'
                    }`}
                  >
                    <span className={active ? 'text-indigo-600' : 'text-slate-400'}>{item.icon}</span>
                    <span className="text-xs leading-tight truncate">{item.label}</span>
                  </button>
                );
              })}
            </div>
          ))}
        </nav>

        {/* Bottom Real-Time System Metrics Widget (CPU / Memory / DB Storage / Online Users) */}
        <div className="p-3 m-3 rounded-xl bg-slate-50 border border-slate-200/80 space-y-2.5">
          <div className="grid grid-cols-2 gap-2">
            <div className="space-y-1">
              <div className="flex items-center justify-between text-[10px] text-slate-500">
                <span className="inline-flex items-center gap-1">
                  <Cpu className="w-3 h-3 text-indigo-500" /> CPU
                </span>
                <span className="font-mono font-bold text-slate-800">
                  {sysMetrics ? `${sysMetrics.cpuPct}%` : '—'}
                </span>
              </div>
              <div className="h-1 bg-slate-200 rounded-full overflow-hidden">
                <div
                  className="h-full bg-indigo-500 rounded-full transition-all"
                  style={{ width: `${sysMetrics?.cpuPct ?? 0}%` }}
                />
              </div>
            </div>

            <div className="space-y-1">
              <div className="flex items-center justify-between text-[10px] text-slate-500">
                <span className="inline-flex items-center gap-1">
                  <MemoryStick className="w-3 h-3 text-sky-500" /> 内存
                </span>
                <span className="font-mono font-bold text-slate-800">
                  {sysMetrics ? `${sysMetrics.memPct}%` : '—'}
                </span>
              </div>
              <div className="h-1 bg-slate-200 rounded-full overflow-hidden">
                <div
                  className="h-full bg-sky-500 rounded-full transition-all"
                  style={{ width: `${sysMetrics?.memPct ?? 0}%` }}
                />
              </div>
            </div>
          </div>

          <div className="pt-2 border-t border-slate-200/70 flex items-center justify-between text-[11px]">
            <span className="inline-flex items-center gap-1 text-slate-500" title="数据库实时存储占用">
              <HardDrive className="w-3 h-3 text-slate-400" />
              <span className="font-mono font-semibold text-slate-700">
                {sysMetrics?.dbSize ?? '—'}
              </span>
            </span>
            <span className="inline-flex items-center gap-1 text-slate-500" title="当前在线人数">
              <Users className="w-3 h-3 text-emerald-500" />
              <span className="font-mono font-semibold text-emerald-700">
                {sysMetrics ? `${sysMetrics.onlineUsers} 在线` : '—'}
              </span>
            </span>
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Global Header Bar */}
        <header className="sticky top-0 z-30 h-14 bg-white/95 backdrop-blur-xs border-b border-slate-200/80 px-4 flex items-center justify-between gap-4">
          {/* Mobile brand */}
          <div className="lg:hidden flex items-center gap-2 shrink-0">
            <div className="w-7 h-7 rounded-lg bg-indigo-600 flex items-center justify-center text-white">
              <ShieldCheck className="w-4 h-4" />
            </div>
            <span className="font-bold text-sm">AegisOps</span>
          </div>

          {/* Global Instant Search Box + Full Data Span Badge */}
          <div className="flex items-center gap-2.5 flex-1 min-w-0 max-w-2xl">
            <div ref={searchBoxRef} className="relative flex-1 min-w-[200px]">
              <form onSubmit={handleGlobalSearchSubmit} className="relative">
                <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  ref={searchInputRef}
                  type="text"
                  value={globalQuery}
                  onFocus={() => setSearchFocused(true)}
                  onChange={(e) => setGlobalQuery(e.target.value)}
                  placeholder="全局搜索CVE-ID/厂商/组件/CWE..."
                  className="w-full pl-9 pr-14 py-1.5 text-xs bg-slate-100/90 border border-slate-200/80 rounded-lg focus:outline-none focus:bg-white focus:border-indigo-500 focus:ring-2 focus:ring-indigo-100 transition-all"
                />
                {globalQuery ? (
                  <button
                    type="button"
                    onClick={() => setGlobalQuery('')}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 cursor-pointer"
                  >
                    <X className="w-3.5 h-3.5" />
                  </button>
                ) : (
                  <kbd className="hidden sm:inline-flex items-center px-1.5 py-0.5 text-[10px] font-mono text-slate-400 bg-white border border-slate-200 rounded absolute right-2 top-1/2 -translate-y-1/2">
                    ⌘K
                  </kbd>
                )}
              </form>

              {/* Live Autocomplete Dropdown */}
              {searchFocused && globalQuery.trim().length > 0 && (
                <div className="absolute left-0 right-0 mt-1.5 bg-white rounded-xl border border-slate-200 shadow-xl overflow-hidden z-50">
                  {suggestions.cves.length === 0 && suggestions.vendors.length === 0 ? (
                    <div className="p-4 text-xs text-slate-400 text-center">
                      按回车键在全库中深度检索 “{globalQuery}”
                    </div>
                  ) : (
                    <div className="divide-y divide-slate-100">
                      {suggestions.cves.length > 0 && (
                        <div className="p-2">
                          <div className="px-2 py-1 text-[10px] font-semibold text-slate-400 uppercase">
                            匹配漏洞 (CVE)
                          </div>
                          {suggestions.cves.map((c) => (
                            <button
                              key={c.cve_id}
                              onClick={() => {
                                setSearchFocused(false);
                                setSelectedCveId(c.cve_id);
                              }}
                              className="w-full px-2.5 py-2 rounded-lg hover:bg-indigo-50/70 flex items-center justify-between gap-2 text-left cursor-pointer"
                            >
                              <div className="min-w-0">
                                <div className="flex items-center gap-1.5">
                                  <span className="font-mono text-xs font-bold text-indigo-600">
                                    {c.cve_id}
                                  </span>
                                  {c.is_kev === 1 && <KevBadge />}
                                </div>
                                <div className="text-xs text-slate-700 truncate mt-0.5">{c.title}</div>
                              </div>
                              <SeverityBadge severity={c.severity as Severity} compact />
                            </button>
                          ))}
                        </div>
                      )}
                      {suggestions.vendors.length > 0 && (
                        <div className="p-2 bg-slate-50/60">
                          <div className="px-2 py-1 text-[10px] font-semibold text-slate-400 uppercase">
                            匹配厂商
                          </div>
                          <div className="flex flex-wrap gap-1.5 px-2 pb-1">
                            {suggestions.vendors.map((v) => (
                              <button
                                key={v.vendor}
                                onClick={() => {
                                  setSearchFocused(false);
                                  handleSelectVendor(v.vendor);
                                }}
                                className="px-2.5 py-1 rounded-md bg-white border border-slate-200 hover:border-indigo-400 text-xs font-medium text-slate-700 cursor-pointer"
                              >
                                {v.vendor} <span className="text-slate-400">({v.count})</span>
                              </button>
                            ))}
                          </div>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>

          {/* Right: Language Switcher + Live Natural Clock + User Auth Pill */}
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={toggleLang}
              data-no-i18n="true"
              title={lang === 'zh' ? 'Switch to English' : '切换为简体中文'}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-white hover:bg-slate-50 border border-slate-200 text-slate-700 text-[11px] font-bold shadow-2xs transition-colors cursor-pointer"
            >
              <Globe className="w-3.5 h-3.5 text-indigo-600" />
              <span>{lang === 'zh' ? 'EN' : '中文'}</span>
            </button>

            <div
              className="hidden md:inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-50 border border-slate-200/80 text-slate-700 text-[11px] font-mono font-medium tabular-nums shadow-2xs"
              title="当前系统自然时间"
            >
              <Clock className="w-3.5 h-3.5 text-indigo-500" />
              <span>{formatNaturalTime(nowClock)}</span>
            </div>

            {currentUser ? (
              <div className="inline-flex items-center gap-1.5 pl-2.5 pr-1.5 py-1 rounded-lg bg-indigo-50 border border-indigo-200/80 text-xs">
                <button
                  onClick={() => setActiveTab('audit')}
                  className="inline-flex items-center gap-1.5 text-indigo-800 font-semibold hover:underline cursor-pointer"
                  title="点击进入账号安全与登录审计中心"
                >
                  <UserCheck className="w-3.5 h-3.5 text-indigo-600" />
                  <span>{currentUser.username}</span>
                  {currentUser.mfa_sms_enabled && (
                    <span className="px-1 py-0.5 rounded bg-emerald-100 text-emerald-700 text-[9px] font-bold">
                      MFA
                    </span>
                  )}
                </button>
                <button
                  onClick={handleLogout}
                  title="退出登录"
                  className="p-1 rounded hover:bg-indigo-100 text-slate-500 hover:text-rose-600 cursor-pointer"
                >
                  <LogOut className="w-3.5 h-3.5" />
                </button>
              </div>
            ) : (
              <button
                onClick={() => setAuthModalOpen(true)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-semibold shadow-2xs transition-colors cursor-pointer"
              >
                <LogIn className="w-3.5 h-3.5" />
                <span>登录/注册</span>
              </button>
            )}
          </div>
        </header>

        {/* Main Workspace Container — Full-Width Edge-to-Edge */}
        <main className="flex-1 px-4 py-3.5 w-full space-y-3.5">
          {/* Page Title Bar */}
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h1 className="text-lg font-bold text-slate-900 tracking-tight">
                {activeTab === 'dashboard' && '安全运营与应急态势大盘'}
                {activeTab === 'agentic_soc' && `AgenticSOC 安全检测 · ${AGENTIC_SOC_LABELS[agenticSocSection]}`}
                {activeTab === 'trends' && '漏洞趋势大盘'}
                {activeTab === 'hot_intel' && '热点情报研判'}
                {activeTab === 'vulnerabilities' && '漏洞情报库'}
                {activeTab === 'exploits' && 'PoC与实战利用'}
                {activeTab === 'vendors' && '厂商与技术生态风险'}
                {activeTab === 'soar' && soarSection === 'command' && '应急响应指挥台 · 事件作战室'}
                {activeTab === 'soar' && soarSection === 'work_orders' && '应急响应指挥台 · 工单与历史归档'}
                {activeTab === 'soar' && soarSection === 'playbooks' && '应急响应指挥台 · 应急流程编排与工单集成'}
                {activeTab === 'soar' && soarSection === 'responders' && '应急响应指挥台 · 人员与值班'}
                {activeTab === 'assets' && '资产中心（主机 · 数据库 · 容器 · 网站全栈指纹）'}
                {activeTab === 'edr' && exposureSection === 'exposures' && '暴露面检测 · 内外网暴露与弱口令'}
                {activeTab === 'edr' && exposureSection === 'vulns' && '暴露面检测 · 多资产漏洞检测与修复'}
                {activeTab === 'data_security' && dataSecSection === 'assets' && '数据安全 · 数据资产台账'}
                {activeTab === 'data_security' && dataSecSection === 'lineage' && '数据安全 · 敏感数据血缘图谱'}
                {activeTab === 'data_security' && dataSecSection === 'catalog' && '数据安全 · 敏感数据目录'}
                {activeTab === 'data_security' && dataSecSection === 'classification' && '数据安全 · 智能分类分级'}
                {activeTab === 'data_security' && dataSecSection === 'masking' && '数据安全 · 静态加密与动态脱敏'}
                {activeTab === 'data_security' && dataSecSection === 'baselines' && '数据安全 · 数据安全基线合规'}
                {activeTab === 'alerts' && '高危预警订阅'}
                {activeTab === 'ai' && 'AI检测和防护规则工坊'}
                {activeTab === 'sync' && '数据源配置中心'}
                {activeTab === 'audit' && '账号与安全审计'}
              </h1>
              {activeTab === 'trends' && dashboardData && (
                <p className="text-xs text-slate-500 mt-0.5">
                  统计周期：<b className="text-indigo-600 font-mono">{dashboardData.meta.calendarYear}（{dashboardData.meta.startDate} ~ {dashboardData.meta.endDate}）</b> · {dashboardData.meta.label}
                </p>
              )}
            </div>

            {(activeTab === 'vulnerabilities' || activeTab === 'exploits') && dashboardData && (
              <div
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-indigo-50/90 border border-indigo-200/70 text-[11px] text-indigo-700 font-medium shrink-0"
                title="当前全库漏洞披露时间跨度"
              >
                <Database className="w-3.5 h-3.5 text-indigo-500" />
                <span>漏洞范围:</span>
                <b className="font-mono">
                  {dashboardData.meta.dataMinDate} ~ {dashboardData.meta.dataMaxDate}
                </b>
              </div>
            )}

            {activeTab === 'trends' && (
              <div className="flex items-center gap-2">
                <button
                  onClick={() => setActiveTab('sync')}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-white border border-slate-200 hover:border-indigo-300 text-xs font-medium text-slate-700 shadow-2xs transition-colors cursor-pointer"
                >
                  <RefreshCw className="w-3.5 h-3.5 text-indigo-600" />
                  数据源同步状态
                </button>
              </div>
            )}
          </div>

          {/* Active View */}
          <Suspense
            fallback={
              <div className="bg-white rounded-xl border border-slate-200/80 p-10 text-center text-xs text-slate-400">
                正在加载模块...
              </div>
            }
          >
          {activeTab === 'dashboard' && (
            <ExecutiveDashboardView
              dashboardData={dashboardData}
              onNavigate={(tab) => {
                if (tab === 'soar') {
                  setSoarSection('command');
                }
                setActiveTab(tab);
              }}
              onOpenDataSecurity={(sec) => {
                setDataSecSection(sec);
                setActiveTab('data_security');
              }}
              onOpenAgenticSoc={(tab) => {
                if (tab === 'audit') {
                  setAgenticSocSection('incidents');
                  setAgenticSocSubTab('audit');
                } else {
                  setAgenticSocSection('command');
                  setAgenticSocSubTab(undefined);
                }
                setSocMenuOpen(true);
                setActiveTab('agentic_soc');
              }}
              onOpenMediaConfig={() => {
                setSyncInitialTab('media');
                setActiveTab('sync');
              }}
              onOpenCveDetail={setSelectedCveId}
              onOpenSoarIncident={(incId) => {
                setActiveSoarIncidentId(incId);
                setSoarSection('command');
                setActiveTab('soar');
              }}
              onStartSoarIncident={async (cveId) => {
                const res = await createSoarIncident({
                  cve_id: cveId,
                  commander: currentUser?.username || 'admin',
                  trigger_source: 'executive_dashboard',
                });
                setActiveSoarIncidentId(res.incident.id);
                setSoarSection('command');
                setActiveTab('soar');
              }}
              onStartCustomSoarIncident={async (title, severity) => {
                const res = await createSoarIncident({
                  title,
                  severity: severity || 'high',
                  commander: currentUser?.username || 'admin',
                  trigger_source: 'executive_dashboard',
                });
                setActiveSoarIncidentId(res.incident.id);
                setSoarSection('command');
                setActiveTab('soar');
              }}
            />
          )}

          {activeTab === 'trends' && (
            <DashboardView
              data={dashboardData}
              loading={dashboardLoading}
              timeRange={timeRange}
              onChangeTimeRange={setTimeRange}
              onOpenDetail={setSelectedCveId}
              onDrillDown={handleDrillDown}
            />
          )}

          {activeTab === 'hot_intel' && (
            <HotIntelView
              onOpenCveDetail={setSelectedCveId}
              onStartSoarIncident={async (cveId) => {
                const res = await createSoarIncident({
                  cve_id: cveId,
                  commander: currentUser?.username || 'admin',
                  trigger_source: 'hot_intel_radar',
                });
                setActiveSoarIncidentId(res.incident.id);
                setActiveTab('soar');
              }}
            />
          )}

          {activeTab === 'vulnerabilities' && (
            <VulnLibraryView
              filters={vulnFilters}
              onChangeFilters={setVulnFilters}
              onOpenDetail={setSelectedCveId}
              mode="all"
            />
          )}

          {activeTab === 'exploits' && (
            <VulnLibraryView
              filters={vulnFilters}
              onChangeFilters={setVulnFilters}
              onOpenDetail={setSelectedCveId}
              mode="exploits"
            />
          )}

          {activeTab === 'vendors' && <VendorsView onSelectVendor={handleSelectVendor} />}

          {activeTab === 'soar' && (
            <SoarCenterView
              currentUser={currentUser}
              activeSection={soarSection}
              onChangeSection={setSoarSection}
              initialIncidentId={activeSoarIncidentId}
              onOpenCveDetail={setSelectedCveId}
              onJumpToAiStudio={(cveId) => {
                setAiContext({ cveId, poc: '' });
                setActiveTab('ai');
              }}
              onJumpToEdr={() => {
                setActiveTab('assets');
              }}
              onJumpToAgenticSoc={() => {
                setAgenticSocSection('incidents');
                setAgenticSocSubTab('cases');
                setSocMenuOpen(true);
                setActiveTab('agentic_soc');
              }}
            />
          )}

          {activeTab === 'agentic_soc' && (
            <AgenticSocView
              activeSection={agenticSocSection}
              preferredSubTab={agenticSocSubTab}
              onChangeSection={(sec) => {
                setAgenticSocSection(sec);
                setAgenticSocSubTab(undefined);
              }}
              onJumpToAssets={() => setActiveTab('assets')}
              onJumpToExposure={() => {
                setExposureSection('exposures');
                setActiveTab('edr');
              }}
              onLaunchSoar={async (cveId, title, severity) => {
                const res = await createSoarIncident({
                  cve_id: cveId || undefined,
                  title: title || undefined,
                  severity: severity || 'high',
                  commander: currentUser?.username || 'admin',
                  trigger_source: 'agentic_soc',
                });
                setActiveSoarIncidentId(res.incident.id);
                setSoarSection('command');
                setActiveTab('soar');
              }}
            />
          )}

          {activeTab === 'assets' && (
            <AssetCenterView
              onJumpToExposure={() => {
                setExposureSection('vulns');
                setActiveTab('edr');
              }}
              onLaunchSoar={async (cveId, title, severity) => {
                const res = await createSoarIncident({
                  cve_id: cveId || undefined,
                  title: title || undefined,
                  severity: severity || 'high',
                  commander: currentUser?.username || 'admin',
                  trigger_source: 'asset_center',
                });
                setActiveSoarIncidentId(res.incident.id);
                setSoarSection('command');
                setActiveTab('soar');
              }}
            />
          )}

          {activeTab === 'edr' && (
            <EdrGovernanceView
              activeSection={exposureSection}
              onChangeSection={setExposureSection}
              onOpenAssetCenter={() => setActiveTab('assets')}
              onLaunchSoar={async (cveId, title, severity) => {
                const res = await createSoarIncident({
                  cve_id: cveId || undefined,
                  title: title || undefined,
                  severity: severity || 'high',
                  commander: currentUser?.username || 'admin',
                  trigger_source: 'edr_governance',
                });
                setActiveSoarIncidentId(res.incident.id);
                setSoarSection('command');
                setActiveTab('soar');
              }}
            />
          )}

          {activeTab === 'data_security' && (
            <DataSecurityView
              activeSection={dataSecSection}
              onChangeSection={setDataSecSection}
              onOpenAgenticSocAudit={() => {
                setAgenticSocSection('incidents');
                setAgenticSocSubTab('audit');
                setSocMenuOpen(true);
                setActiveTab('agentic_soc');
              }}
              onLaunchSoar={async (cveId, title, severity) => {
                const res = await createSoarIncident({
                  cve_id: cveId || undefined,
                  title: title || undefined,
                  severity: severity || 'high',
                  commander: currentUser?.username || 'admin',
                  trigger_source: 'data_security',
                });
                setActiveSoarIncidentId(res.incident.id);
                setSoarSection('command');
                setActiveTab('soar');
              }}
            />
          )}

          {activeTab === 'alerts' && <AlertsView />}

          {activeTab === 'ai' && (
            <AiStudioView initialCveId={aiContext.cveId} initialPoc={aiContext.poc} />
          )}

          {activeTab === 'sync' && <SyncCenterView initialTab={syncInitialTab} />}

          {activeTab === 'audit' && (
            <SecurityAuditView
              currentUser={currentUser}
              onUserUpdated={setCurrentUser}
              onOpenLogin={() => setAuthModalOpen(true)}
            />
          )}
          </Suspense>
        </main>
      </div>

      {/* Rich Slide-Over CVE Detail Drawer */}
      <VulnDetailDrawer
        cveId={selectedCveId}
        onClose={() => setSelectedCveId(null)}
        onStartSoarIncident={async (cveId) => {
          const res = await createSoarIncident({
            cve_id: cveId,
            commander: currentUser?.username || 'admin',
            trigger_source: 'tip_vuln_drawer',
          });
          setSelectedCveId(null);
          setActiveSoarIncidentId(res.incident.id);
          setSoarSection('command');
          setActiveTab('soar');
        }}
        onGenerateAiRule={(cveId, poc) => {
          setSelectedCveId(null);
          setAiContext({ cveId, poc });
          setActiveTab('ai');
        }}
      />

      {/* User Login / Register / WeChat / SMS MFA Modal */}
      <AuthModal
        open={authModalOpen}
        onClose={() => setAuthModalOpen(false)}
        onAuthenticated={(user) => setCurrentUser(user)}
      />
    </div>
  );
}
