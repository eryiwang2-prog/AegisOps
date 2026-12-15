import React, { useEffect, useRef, useState } from 'react';
import {
  Bell,
  Bot,
  Building2,
  ChevronDown,
  ChevronRight,
  Clock,
  Cpu,
  Database,
  Flame,
  Globe,
  HardDrive,
  LayoutDashboard,
  LogIn,
  LogOut,
  MemoryStick,
  Radar,
  RefreshCw,
  Search,
  Shield,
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
import { AiStudioView } from './components/AiStudioView';
import { AlertsView } from './components/AlertsView';
import { AuthModal } from './components/AuthModal';
import { DashboardView } from './components/DashboardView';
import { EdrGovernanceView } from './components/EdrGovernanceView';
import { ExecutiveDashboardView } from './components/ExecutiveDashboardView';
import { HotIntelView } from './components/HotIntelView';
import { SecurityAuditView } from './components/SecurityAuditView';
import { KevBadge, SeverityBadge } from './components/SeverityBadge';
import { SoarCenterView } from './components/SoarCenterView';
import { SyncCenterView } from './components/SyncCenterView';
import { VendorsView } from './components/VendorsView';
import { VulnDetailDrawer } from './components/VulnDetailDrawer';
import { VulnLibraryView } from './components/VulnLibraryView';
import { useI18n } from './i18n/I18nContext';
import type { AuthUser, DashboardData, NavTab, Severity, TimeRange, VulnFilterState } from './types';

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
      { id: 'trends', label: '漏洞趋势大盘', sub: 'CVE全量趋势与多维分析', icon: <TrendingUp className="w-4 h-4" /> },
      { id: 'vulnerabilities', label: '漏洞情报库', sub: '全量CVE多维检索', icon: <Shield className="w-4 h-4" /> },
      { id: 'exploits', label: 'PoC与实战利用', sub: 'Exploits & KEV', icon: <Terminal className="w-4 h-4" /> },
      { id: 'vendors', label: '厂商与生态', sub: 'Finviz热力图 & OSV', icon: <Building2 className="w-4 h-4" /> },
      { id: 'alerts', label: '高危预警订阅', sub: '钉钉/飞书/企微/短信/邮件', icon: <Bell className="w-4 h-4" /> },
    ],
  },
  {
    title: '02 · 应急响应处置',
    items: [
      { id: 'soar', label: '应急响应指挥台', sub: '事件立案·工单·多IM战报', icon: <Siren className="w-4 h-4" /> },
    ],
  },
  {
    title: '03 · 检测·防护·遥感监控',
    items: [
      { id: 'edr', label: '暴露面治理', sub: '暴露面·资产指纹·漏洞修复', icon: <Radar className="w-4 h-4" /> },
      { id: 'ai', label: 'AI规则工坊', sub: '检测/防护/监控规则生成', icon: <Bot className="w-4 h-4" /> },
      { id: 'sync', label: '数据源配置中心', sub: '多源自动同步维护', icon: <Database className="w-4 h-4" /> },
      { id: 'audit', label: '账号与安全审计', sub: '注册登录 · 访问审计', icon: <ShieldCheck className="w-4 h-4" /> },
    ],
  },
];

const NAV_ITEMS = NAV_GROUPS.flatMap((g) => g.items);
const HEADER_QUICK_TABS: NavTab[] = ['dashboard', 'hot_intel', 'soar', 'ai'];

export default function App() {
  const { lang, toggleLang } = useI18n();
  const [activeTab, setActiveTab] = useState<NavTab>('dashboard');
  const [exposureMenuOpen, setExposureMenuOpen] = useState(true);
  const [exposureSection, setExposureSection] = useState<'assets' | 'exposures' | 'vulns'>('assets');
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
        <div className="h-16 px-5 flex items-center gap-2.5 border-b border-slate-100">
          <div className="w-8 h-8 rounded-lg bg-gradient-to-br from-indigo-600 to-blue-600 flex items-center justify-center text-white shadow-xs">
            <Flame className="w-4 h-4" />
          </div>
          <div>
            <div className="text-sm font-extrabold tracking-tight text-slate-900 leading-none">
              VulnLens <span className="text-indigo-600">TIP</span>
            </div>
            <div className="text-[10px] text-slate-400 font-medium mt-0.5">
              漏洞情报与威胁态势中心
            </div>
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
                if (item.id === 'edr') {
                  const subItems: Array<{
                    key: 'assets' | 'exposures' | 'vulns';
                    label: string;
                    sub: string;
                  }> = [
                    { key: 'assets', label: '资产中心', sub: '205指纹采集·主机/进程/端口' },
                    { key: 'exposures', label: '内外网暴露与弱口令', sub: '外部/内部·高危端口·弱口令' },
                    { key: 'vulns', label: '漏洞管理', sub: '5类漏洞检测·一键修复回滚' },
                  ];
                  return (
                    <div key={item.id} className="space-y-0.5">
                      <button
                        onClick={() => {
                          if (active) {
                            setExposureMenuOpen((v) => !v);
                          } else {
                            setActiveTab('edr');
                            setExposureMenuOpen(true);
                          }
                        }}
                        className={`w-full flex items-center justify-between gap-2 px-3 py-2 rounded-lg text-left transition-all cursor-pointer ${
                          active
                            ? 'bg-indigo-50 text-indigo-700 font-semibold shadow-2xs'
                            : 'text-slate-600 hover:bg-slate-50 hover:text-slate-900'
                        }`}
                      >
                        <div className="flex items-center gap-2.5 min-w-0">
                          <span className={active ? 'text-indigo-600' : 'text-slate-400'}>{item.icon}</span>
                          <div className="min-w-0">
                            <div className="text-xs leading-tight">{item.label}</div>
                            <div className="text-[10px] text-slate-400 font-normal truncate">{item.sub}</div>
                          </div>
                        </div>
                        {exposureMenuOpen ? (
                          <ChevronDown className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                        ) : (
                          <ChevronRight className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                        )}
                      </button>
                      {exposureMenuOpen && (
                        <div className="ml-5 pl-2.5 border-l border-slate-200 space-y-0.5 pt-0.5">
                          {subItems.map((sub) => {
                            const subActive = active && exposureSection === sub.key;
                            return (
                              <button
                                key={sub.key}
                                onClick={() => {
                                  setActiveTab('edr');
                                  setExposureSection(sub.key);
                                }}
                                className={`w-full text-left px-2.5 py-1.5 rounded-md transition-colors cursor-pointer ${
                                  subActive
                                    ? 'bg-indigo-600 text-white font-semibold'
                                    : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
                                }`}
                              >
                                <div className="text-[11px] leading-tight">{sub.label}</div>
                                <div
                                  className={`text-[9px] truncate ${
                                    subActive ? 'text-indigo-100' : 'text-slate-400'
                                  }`}
                                >
                                  {sub.sub}
                                </div>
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
                    className={`w-full flex items-center gap-2.5 px-3 py-2 rounded-lg text-left transition-all cursor-pointer ${
                      active
                        ? 'bg-indigo-50 text-indigo-700 font-semibold shadow-2xs'
                        : 'text-slate-600 hover:bg-slate-50 hover:text-slate-900'
                    }`}
                  >
                    <span className={active ? 'text-indigo-600' : 'text-slate-400'}>{item.icon}</span>
                    <div className="min-w-0">
                      <div className="text-xs leading-tight">{item.label}</div>
                      <div className="text-[10px] text-slate-400 font-normal truncate">{item.sub}</div>
                    </div>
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
          {/* Mobile brand + Tabs */}
          <div className="flex items-center gap-3 min-w-0">
            <div className="lg:hidden flex items-center gap-2">
              <div className="w-7 h-7 rounded-lg bg-indigo-600 flex items-center justify-center text-white">
                <Flame className="w-4 h-4" />
              </div>
              <span className="font-bold text-sm">VulnLens</span>
            </div>

            <div className="hidden md:flex items-center gap-1 text-xs">
              {HEADER_QUICK_TABS.map((tabId) => {
                const item = NAV_ITEMS.find((n) => n.id === tabId)!;
                return (
                  <button
                    key={item.id}
                    onClick={() => setActiveTab(item.id)}
                    className={`px-3 py-1.5 rounded-md font-medium transition-colors cursor-pointer ${
                      activeTab === item.id
                        ? 'text-indigo-700 bg-indigo-50/80 font-semibold'
                        : 'text-slate-500 hover:text-slate-800 hover:bg-slate-100/70'
                    }`}
                  >
                    {item.label}
                  </button>
                );
              })}
            </div>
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
              <h1 className="text-xl font-bold text-slate-900 tracking-tight">
                {activeTab === 'dashboard' && '安全运营与应急态势大盘 (Executive Posture & Ops Command)'}
                {activeTab === 'trends' && '漏洞趋势大盘 (Vulnerability Trends & Analytics)'}
                {activeTab === 'hot_intel' && '全网热点情报与企业组件应急研判 (Hot Intel Radar)'}
                {activeTab === 'vulnerabilities' && '全量漏洞情报库 (Vulnerability Library)'}
                {activeTab === 'exploits' && 'PoC证据链与实战高危库 (Exploits & CISA KEV)'}
                {activeTab === 'vendors' && '厂商与技术生态风险 (Vendors & OSV)'}
                {activeTab === 'soar' && '应急响应与自动化处置指挥台 (SOAR War Room)'}
                {activeTab === 'edr' && exposureSection === 'assets' && '暴露面治理 · 资产中心 (Asset Fingerprint & Collection)'}
                {activeTab === 'edr' && exposureSection === 'exposures' && '暴露面治理 · 内外网暴露、高危端口与弱口令管理 (External/Internal Ports & Weak Credentials)'}
                {activeTab === 'edr' && exposureSection === 'vulns' && '暴露面治理 · 漏洞管理 (Host Detection & One-Click Fix)'}
                {activeTab === 'alerts' && '高危漏洞预警订阅中心 (Alert Subscriptions & Channels)'}
                {activeTab === 'ai' && 'AI通道与自动化安全规则工坊 (AI Defense Studio)'}
                {activeTab === 'sync' && '数据源配置与同步维护中心 (Data Source Management)'}
                {activeTab === 'audit' && '账号安全与登录审计中心 (Auth & Audit Logs)'}
              </h1>
              {activeTab === 'trends' && dashboardData && (
                <p className="text-xs text-slate-500 mt-0.5">
                  卡片与分布统计周期：<b className="text-indigo-600 font-mono">{dashboardData.meta.calendarYear} 自然年（{dashboardData.meta.startDate} ~ {dashboardData.meta.endDate}）</b> · 趋势曲线：{dashboardData.meta.label}
                </p>
              )}
              {activeTab === 'dashboard' && (
                <p className="text-xs text-slate-500 mt-0.5">
                  全链路态势总览：全网热点情报 → 企业通用组件降噪 → SOAR应急处置闭环 → AI防线覆盖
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
          {activeTab === 'dashboard' && (
            <ExecutiveDashboardView
              dashboardData={dashboardData}
              onNavigate={setActiveTab}
              onOpenCveDetail={setSelectedCveId}
              onOpenSoarIncident={(incId) => {
                setActiveSoarIncidentId(incId);
                setActiveTab('soar');
              }}
              onStartSoarIncident={async (cveId) => {
                const res = await createSoarIncident({
                  cve_id: cveId,
                  commander: currentUser?.username || 'admin',
                  trigger_source: 'executive_dashboard',
                });
                setActiveSoarIncidentId(res.incident.id);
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
              initialIncidentId={activeSoarIncidentId}
              onOpenCveDetail={setSelectedCveId}
              onJumpToAiStudio={(cveId) => {
                setAiContext({ cveId, poc: '' });
                setActiveTab('ai');
              }}
              onJumpToEdr={() => {
                setExposureMenuOpen(true);
                setExposureSection('assets');
                setActiveTab('edr');
              }}
            />
          )}

          {activeTab === 'edr' && (
            <EdrGovernanceView
              activeSection={exposureSection}
              onChangeSection={setExposureSection}
              onLaunchSoar={async (cveId, title, severity) => {
                const res = await createSoarIncident({
                  cve_id: cveId || undefined,
                  title: title || undefined,
                  severity: severity || 'high',
                  commander: currentUser?.username || 'admin',
                  trigger_source: 'edr_governance',
                });
                setActiveSoarIncidentId(res.incident.id);
                setActiveTab('soar');
              }}
            />
          )}

          {activeTab === 'alerts' && <AlertsView />}

          {activeTab === 'ai' && (
            <AiStudioView initialCveId={aiContext.cveId} initialPoc={aiContext.poc} />
          )}

          {activeTab === 'sync' && <SyncCenterView />}

          {activeTab === 'audit' && (
            <SecurityAuditView
              currentUser={currentUser}
              onUserUpdated={setCurrentUser}
              onOpenLogin={() => setAuthModalOpen(true)}
            />
          )}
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
