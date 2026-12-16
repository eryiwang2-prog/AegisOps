import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Database,
  EyeOff,
  FileSearch,
  FolderTree,
  GitFork,
  Globe,
  KeyRound,
  Lock,
  Play,
  Plus,
  RefreshCw,
  Search,
  ShieldCheck,
  Siren,
  Tag,
  Users,
} from 'lucide-react';
import {
  createClassificationRule,
  createMaskingPolicy,
  fetchClassificationRules,
  fetchDataAssets,
  fetchDataBaselines,
  fetchDataCatalog,
  fetchDataLineage,
  fetchDataSecurityOverview,
  fetchMaskingPolicies,
  toggleClassificationRule,
  toggleMaskingPolicy,
  transformApiMasking,
  triggerBaselineScan,
  triggerDataSecurityDiscover,
  type ApiMaskTransformResult,
  type DataBaselineCheck,
  type DataClassificationRule,
  type DataLineageEdge,
  type DataMaskingPolicy,
  type DataSecurityAsset,
  type DataSecurityOverview,
} from '../api';

export type DataSecuritySection =
  | 'assets'
  | 'lineage'
  | 'catalog'
  | 'classification'
  | 'masking'
  | 'baselines';

interface DataSecurityViewProps {
  activeSection: DataSecuritySection;
  onChangeSection: (section: DataSecuritySection) => void;
  onOpenAgenticSocAudit?: () => void;
  onLaunchSoar: (cveId: string, title: string, severity?: 'critical' | 'high') => Promise<void> | void;
}

const LEVEL_BADGE: Record<string, string> = {
  L4: 'bg-rose-100 text-rose-700 border-rose-200',
  L3: 'bg-orange-100 text-orange-700 border-orange-200',
  L2: 'bg-sky-100 text-sky-700 border-sky-200',
  L1: 'bg-slate-100 text-slate-600 border-slate-200',
};

const LEVEL_LABEL: Record<string, string> = {
  L4: 'L4 绝密/极高敏',
  L3: 'L3 核心/高敏',
  L2: 'L2 内部/受控',
  L1: 'L1 公开/常规',
};

const ASSET_TYPE_LABEL: Record<string, string> = {
  db_table: '数据库表',
  api_endpoint: 'API 接口',
  account_data: '账号与身份数据',
};

export const DataSecurityView: React.FC<DataSecurityViewProps> = ({
  activeSection,
  onChangeSection,
  onOpenAgenticSocAudit,
}) => {
  const [overview, setOverview] = useState<DataSecurityOverview | null>(null);
  const [assets, setAssets] = useState<DataSecurityAsset[]>([]);
  const [lineage, setLineage] = useState<{ nodes: DataSecurityAsset[]; edges: DataLineageEdge[] }>({ nodes: [], edges: [] });
  const [catalog, setCatalog] = useState<Array<{ category: string; count: number; maxSensitivity: string; items: DataSecurityAsset[] }>>([]);
  const [rules, setRules] = useState<DataClassificationRule[]>([]);
  const [masking, setMasking] = useState<DataMaskingPolicy[]>([]);
  const [baselines, setBaselines] = useState<DataBaselineCheck[]>([]);

  const [assetTypeFilter, setAssetTypeFilter] = useState<'all' | 'db_table' | 'api_endpoint' | 'account_data'>('all');
  const [sensitivityFilter, setSensitivityFilter] = useState('all');
  const [query, setQuery] = useState('');
  const [maskSubTab, setMaskSubTab] = useState<'column_encryption' | 'data_encryption' | 'api_dynamic'>('column_encryption');
  const [newMaskForm, setNewMaskForm] = useState({
    name: '',
    algorithm: 'AES-256-GCM',
    target_table: '',
    target_column: '',
    kms_key_alias: 'alias/aegisops-cmk-v1',
    api_endpoint: '',
  });
  const [apiMaskMode, setApiMaskMode] = useState<'auto_mask' | 'field_encrypt' | 'field_decrypt' | 'field_hash'>('auto_mask');
  const [apiMaskFields, setApiMaskFields] = useState('phone,email,api_key');
  const [apiMaskPayload, setApiMaskPayload] = useState(
    JSON.stringify(
      {
        user: 'zhangwei',
        phone: '13800001001',
        email: 'zhangwei@corp.local',
        api_key: 'sk-live-91f8c2a4d09b3e7712aa88ff',
      },
      null,
      2
    )
  );
  const [apiMaskResult, setApiMaskResult] = useState<ApiMaskTransformResult | null>(null);
  const [baselineRiskFilter, setBaselineRiskFilter] = useState<'all' | 'high' | 'medium' | 'low'>('all');
  const [baselineStatusFilter, setBaselineStatusFilter] = useState<'all' | 'fail' | 'warn' | 'pass'>('all');
  const [catalogExpandedTypes, setCatalogExpandedTypes] = useState<Record<string, boolean>>({
    db_table: true,
    api_endpoint: true,
    account_data: true,
  });
  const [selectedCatalogNode, setSelectedCatalogNode] = useState<{
    type: 'all' | 'db_table' | 'api_endpoint' | 'account_data';
    category?: string;
  }>({ type: 'all' });
  const [selectedCatalogAssetId, setSelectedCatalogAssetId] = useState<string | null>(null);
  const [newRule, setNewRule] = useState({ name: '', pattern: '', target_category: '个人隐私信息 (PII)', sensitivity_level: 'L3' as 'L1' | 'L2' | 'L3' | 'L4' });
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [ov, as, lin, cat, rl, mk, bs] = await Promise.all([
        fetchDataSecurityOverview(),
        fetchDataAssets({ asset_type: assetTypeFilter, sensitivity: sensitivityFilter, q: query }),
        fetchDataLineage(),
        fetchDataCatalog(query),
        fetchClassificationRules(),
        fetchMaskingPolicies(),
        fetchDataBaselines(),
      ]);
      setOverview(ov);
      setAssets(as.items || []);
      setLineage(lin);
      setCatalog(cat.groups || []);
      setRules(rl.items || []);
      setMasking(mk.items || []);
      setBaselines(bs.items || []);
    } catch (e: any) {
      setNotice(`加载数据安全中心失败：${e?.message}`);
    } finally {
      setLoading(false);
    }
  }, [assetTypeFilter, sensitivityFilter, query]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const handleDiscover = async () => {
    setBusy(true);
    try {
      await triggerDataSecurityDiscover();
      await loadAll();
      setNotice('已完成 PostgreSQL 表结构、API 接口与账号数据的自动化盘点与分类分级巡检');
    } catch (e: any) {
      setNotice(`盘点扫描失败：${e?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleRunApiTransform = async () => {
    setBusy(true);
    try {
      let parsed: any = apiMaskPayload;
      try {
        parsed = JSON.parse(apiMaskPayload);
      } catch {
        // treat as raw string if not JSON
      }
      const res = await transformApiMasking({
        mode: apiMaskMode,
        fields: apiMaskFields
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        payload: parsed,
      });
      setApiMaskResult(res);
      if (apiMaskMode === 'field_encrypt') {
        setApiMaskPayload(JSON.stringify(res.transformed, null, 2));
      }
    } catch (e: any) {
      setNotice(`API 动态脱敏/加密调用失败：${e?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const filteredMasking = useMemo(
    () => masking.filter((m) => (m.policy_mode || 'api_dynamic') === maskSubTab),
    [masking, maskSubTab]
  );

  const filteredBaselines = useMemo(
    () =>
      baselines.filter((b) => {
        if (baselineRiskFilter !== 'all' && (b.risk_level || 'medium') !== baselineRiskFilter) return false;
        if (baselineStatusFilter !== 'all' && b.status !== baselineStatusFilter) return false;
        return true;
      }),
    [baselines, baselineRiskFilter, baselineStatusFilter]
  );

  const catalogFlatItems = useMemo(() => catalog.flatMap((g) => g.items || []), [catalog]);

  const catalogTypeTree = useMemo(() => {
    const sensRank: Record<string, number> = { L1: 1, L2: 2, L3: 3, L4: 4 };
    const typeDefs: Array<{ type: 'db_table' | 'api_endpoint' | 'account_data'; label: string }> = [
      { type: 'db_table', label: '库表资产' },
      { type: 'api_endpoint', label: 'API 接口' },
      { type: 'account_data', label: '账号与身份数据' },
    ];
    return typeDefs.map((def) => {
      const items = catalogFlatItems.filter((item) => item.asset_type === def.type);
      const catMap = new Map<string, DataSecurityAsset[]>();
      for (const item of items) {
        const cat = item.category || '未分类数据';
        if (!catMap.has(cat)) catMap.set(cat, []);
        catMap.get(cat)!.push(item);
      }
      const categories = Array.from(catMap.entries()).map(([category, catItems]) => ({
        category,
        count: catItems.length,
        maxSensitivity: catItems.reduce(
          (m, x) => ((sensRank[x.sensitivity_level] || 1) > (sensRank[m] || 1) ? x.sensitivity_level : m),
          'L1'
        ),
        items: catItems,
      }));
      return {
        ...def,
        count: items.length,
        highSensCount: items.filter((i) => i.sensitivity_level === 'L3' || i.sensitivity_level === 'L4').length,
        totalRecords: items.reduce((s, i) => s + Number(i.record_count || 0), 0),
        totalFields: items.reduce((s, i) => s + (Array.isArray(i.columns_json) ? i.columns_json.length : 0), 0),
        categories,
      };
    });
  }, [catalogFlatItems]);

  const selectedCatalogItems = useMemo(() => {
    return catalogFlatItems.filter((item) => {
      if (selectedCatalogNode.type !== 'all' && item.asset_type !== selectedCatalogNode.type) return false;
      if (selectedCatalogNode.category && (item.category || '未分类数据') !== selectedCatalogNode.category) return false;
      return true;
    });
  }, [catalogFlatItems, selectedCatalogNode]);

  const selectedCatalogSummary = useMemo(() => {
    const levels = { L4: 0, L3: 0, L2: 0, L1: 0 };
    let records = 0;
    let fields = 0;
    let protectedCount = 0;
    for (const item of selectedCatalogItems) {
      if (levels[item.sensitivity_level] !== undefined) levels[item.sensitivity_level] += 1;
      records += Number(item.record_count || 0);
      fields += Array.isArray(item.columns_json) ? item.columns_json.length : 0;
      if (item.encryption_status === 'encrypted' || item.encryption_status === 'masked') protectedCount += 1;
    }
    return {
      count: selectedCatalogItems.length,
      records,
      fields,
      protectedCount,
      levels,
    };
  }, [selectedCatalogItems]);

  const selectedCatalogAsset = useMemo(() => {
    if (!selectedCatalogItems.length) return null;
    if (selectedCatalogAssetId) {
      const found = selectedCatalogItems.find((i) => i.id === selectedCatalogAssetId);
      if (found) return found;
    }
    return selectedCatalogItems[0];
  }, [selectedCatalogItems, selectedCatalogAssetId]);

  return (
    <div className="space-y-4">
      {notice && (
        <div className="px-4 py-2.5 rounded-xl bg-indigo-50 border border-indigo-200 text-xs text-indigo-900 flex items-center justify-between">
          <span>{notice}</span>
          <button onClick={() => setNotice(null)} className="text-indigo-500 font-bold cursor-pointer">✕</button>
        </div>
      )}

      {/* Top 6 Data Security Governance KPI Cards */}
      <div className="grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-6 gap-3">
        <button
          type="button"
          onClick={() => onChangeSection('assets')}
          className="text-left bg-white rounded-xl border border-slate-200/80 hover:border-indigo-300 px-3.5 py-2.5 shadow-2xs cursor-pointer"
        >
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
            <span>全量数据资产</span>
            <Database className="w-3.5 h-3.5 text-indigo-600" />
          </div>
          <div className="mt-1 text-xl font-extrabold font-mono text-slate-900">{overview?.totalAssets ?? 0}</div>
          <div className="text-[10px] text-slate-400">
            库表 {overview?.byType.db_table ?? 0} · API {overview?.byType.api_endpoint ?? 0} · 账号 {overview?.byType.account_data ?? 0}
          </div>
        </button>

        <button
          type="button"
          onClick={() => onChangeSection('classification')}
          className="text-left bg-white rounded-xl border border-slate-200/80 hover:border-rose-300 px-3.5 py-2.5 shadow-2xs cursor-pointer"
        >
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
            <span>高敏数据资产 (L3/L4)</span>
            <Tag className="w-3.5 h-3.5 text-rose-600" />
          </div>
          <div className="mt-1 text-xl font-extrabold font-mono text-rose-600">
            {(overview?.byLevel.L3 ?? 0) + (overview?.byLevel.L4 ?? 0)}
          </div>
          <div className="text-[10px] text-slate-400">
            L4 {overview?.byLevel.L4 ?? 0} · L3 {overview?.byLevel.L3 ?? 0} · 规则 {overview?.rulesActive ?? 0}/{overview?.rulesTotal ?? 0}
          </div>
        </button>

        <button
          type="button"
          onClick={() => onChangeSection('lineage')}
          className="text-left bg-white rounded-xl border border-slate-200/80 hover:border-sky-300 px-3.5 py-2.5 shadow-2xs cursor-pointer"
        >
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
            <span>数据血缘链路</span>
            <GitFork className="w-3.5 h-3.5 text-sky-600" />
          </div>
          <div className="mt-1 text-xl font-extrabold font-mono text-sky-700">{overview?.lineageEdges ?? 0}</div>
          <div className="text-[10px] text-slate-400">跨库 → API → 工单流向</div>
        </button>

        <button
          type="button"
          onClick={() => onChangeSection('masking')}
          className="text-left bg-white rounded-xl border border-slate-200/80 hover:border-purple-300 px-3.5 py-2.5 shadow-2xs cursor-pointer"
        >
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
            <span>加密与脱敏覆盖</span>
            <Lock className="w-3.5 h-3.5 text-purple-600" />
          </div>
          <div className="mt-1 text-xl font-extrabold font-mono text-purple-700">
            {overview?.maskingActive ?? 0}/{overview?.maskingTotal ?? 0}
          </div>
          <div className="text-[10px] text-slate-400">受保护资产 {overview?.protectedAssets ?? 0} 项</div>
        </button>

        <button
          type="button"
          onClick={() => onChangeSection('baselines')}
          className="text-left bg-white rounded-xl border border-slate-200/80 hover:border-emerald-300 px-3.5 py-2.5 shadow-2xs cursor-pointer"
        >
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
            <span>数据安全基线得分</span>
            <ShieldCheck className="w-3.5 h-3.5 text-emerald-600" />
          </div>
          <div className="mt-1 text-xl font-extrabold font-mono text-emerald-600">{overview?.baselineScore ?? 100}%</div>
          <div className="text-[10px] text-slate-400">
            合规通过 {overview?.baselinePass ?? 0}/{overview?.baselineTotal ?? 0}
          </div>
        </button>

        <button
          type="button"
          onClick={() => onOpenAgenticSocAudit?.()}
          className="text-left bg-white rounded-xl border border-slate-200/80 hover:border-amber-300 px-3.5 py-2.5 shadow-2xs cursor-pointer"
        >
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
            <span>统一风险审计 (AgenticSOC)</span>
            <AlertTriangle className="w-3.5 h-3.5 text-amber-600" />
          </div>
          <div className="mt-1 text-xl font-extrabold font-mono text-amber-600">{overview?.openRiskEvents ?? 0}</div>
          <div className="text-[10px] text-slate-400 flex items-center gap-1">
            <span>待处置 / 共 {overview?.totalRiskEvents ?? 0}</span>
            <ArrowRight className="w-3 h-3 text-amber-500" />
          </div>
        </button>
      </div>

      {/* In-Page Navigation Tabs */}
      <div className="bg-white rounded-xl border border-slate-200/80 px-3 py-2 shadow-2xs flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex flex-wrap items-center gap-1.5">
          {(
            [
              ['assets', '数据资产'],
              ['lineage', '数据血缘'],
              ['catalog', '数据目录'],
              ['classification', '分类分级'],
              ['masking', '静态加密与动态脱敏'],
              ['baselines', '数据安全基线'],
            ] as Array<[DataSecuritySection, string]>
          ).map(([key, label]) => (
            <button
              key={key}
              type="button"
              onClick={() => onChangeSection(key)}
              className={`px-3 py-1.5 rounded-lg font-semibold cursor-pointer transition-colors ${
                activeSection === key
                  ? 'bg-indigo-600 text-white shadow-2xs'
                  : 'bg-slate-100 text-slate-600 hover:bg-slate-200 hover:text-slate-900'
              }`}
            >
              {label}
            </button>
          ))}
        </div>
        {onOpenAgenticSocAudit && (
          <button
            type="button"
            onClick={onOpenAgenticSocAudit}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-rose-50 hover:bg-rose-100 text-rose-700 border border-rose-200 font-semibold cursor-pointer"
          >
            <Activity className="w-3.5 h-3.5" />
            前往 AgenticSOC 统一风险审计 →
          </button>
        )}
      </div>

      {/* Action & Filter Strip */}
      <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-2.5 shadow-2xs flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex flex-wrap items-center gap-2">
          {(activeSection === 'assets' || activeSection === 'catalog') && (
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="检索表名 / API / 字段 / 分类 / 责任人..."
                className="pl-8 pr-3 py-1.5 border border-slate-200 rounded-lg w-64 focus:outline-none focus:border-indigo-500"
              />
            </div>
          )}
          {activeSection === 'assets' && (
            <>
              <div className="inline-flex rounded-lg border border-slate-200 bg-slate-50 p-0.5">
                {(
                  [
                    ['all', '全部'],
                    ['db_table', '数据库表'],
                    ['api_endpoint', 'API接口'],
                    ['account_data', '账号数据'],
                  ] as const
                ).map(([k, label]) => (
                  <button
                    key={k}
                    type="button"
                    onClick={() => setAssetTypeFilter(k)}
                    className={`px-2.5 py-1 rounded-md text-[11px] font-semibold cursor-pointer ${
                      assetTypeFilter === k ? 'bg-indigo-600 text-white' : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>
              <select
                value={sensitivityFilter}
                onChange={(e) => setSensitivityFilter(e.target.value)}
                className="px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white"
              >
                <option value="all">全部密级</option>
                <option value="L4">L4 极高敏</option>
                <option value="L3">L3 核心高敏</option>
                <option value="L2">L2 内部受控</option>
                <option value="L1">L1 常规公开</option>
              </select>
            </>
          )}
        </div>

        <button
          type="button"
          disabled={busy}
          onClick={handleDiscover}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer disabled:opacity-50"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${busy || loading ? 'animate-spin' : ''}`} />
          重算资产盘点与分类分级
        </button>
      </div>

      {/* 1. 数据资产 (DB Tables / APIs / Accounts) */}
      {activeSection === 'assets' && (
        <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden text-xs">
          <div className="overflow-x-auto">
            <table className="w-full text-left">
              <thead className="bg-slate-50 text-slate-500 border-b border-slate-100">
                <tr>
                  <th className="py-2.5 px-4">数据资产名称</th>
                  <th className="py-2.5 px-3">资产类型</th>
                  <th className="py-2.5 px-3">所属系统</th>
                  <th className="py-2.5 px-3">数据分级 / 分类</th>
                  <th className="py-2.5 px-3">记录估算</th>
                  <th className="py-2.5 px-3">加密与脱敏策略</th>
                  <th className="py-2.5 px-4">敏感字段样本</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {assets.map((a) => (
                  <tr key={a.id} className="hover:bg-slate-50/70">
                    <td className="py-2.5 px-4 font-mono font-bold text-slate-900">{a.name}</td>
                    <td className="py-2.5 px-3">
                      <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-700 text-[10px] font-semibold">
                        {ASSET_TYPE_LABEL[a.asset_type] || a.asset_type}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 text-slate-600">{a.source_system}</td>
                    <td className="py-2.5 px-3">
                      <div className="flex items-center gap-1.5">
                        <span className={`px-1.5 py-0.5 rounded border text-[10px] font-bold ${LEVEL_BADGE[a.sensitivity_level] || LEVEL_BADGE.L1}`}>
                          {a.sensitivity_level}
                        </span>
                        <span className="text-slate-700">{a.category}</span>
                      </div>
                    </td>
                    <td className="py-2.5 px-3 font-mono text-indigo-700 font-semibold">
                      {Number(a.record_count || 0).toLocaleString()}
                    </td>
                    <td className="py-2.5 px-3 text-[11px] text-slate-600">{a.masking_policy || 'TLS 传输保护'}</td>
                    <td className="py-2.5 px-4 max-w-[260px]">
                      <div className="flex flex-wrap gap-1">
                        {(a.columns_json || []).slice(0, 5).map((col, idx) => (
                          <span key={idx} className="px-1.5 py-0.5 rounded bg-slate-50 border border-slate-200/80 font-mono text-[10px] text-slate-600">
                            {col.name}
                          </span>
                        ))}
                        {(a.columns_json || []).length > 5 && (
                          <span className="text-[10px] text-slate-400">+{a.columns_json.length - 5}</span>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* 2. 数据血缘 (Lineage Flow) */}
      {activeSection === 'lineage' && (
        <div className="space-y-4 text-xs">
          <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-sm font-bold text-slate-900 flex items-center gap-2">
                <GitFork className="w-4 h-4 text-indigo-600" /> 全平台敏感数据流向与血缘图谱
              </span>
              <span className="text-[11px] text-slate-400">追踪敏感字段从数据源头 → API 网关 → 应急工单/审计表传播路径</span>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              {lineage.edges.map((e) => (
                <div key={e.id} className="p-3 rounded-xl border border-slate-200/80 bg-slate-50/60 space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-indigo-700">{e.pipeline_name}</span>
                    <span className={`px-1.5 py-0.5 rounded border text-[10px] font-bold ${LEVEL_BADGE[e.sensitivity_propagated] || LEVEL_BADGE.L2}`}>
                      传递密级 {e.sensitivity_propagated}
                    </span>
                  </div>
                  <div className="flex items-center gap-2">
                    <div className="flex-1 min-w-0 p-2 rounded-lg bg-white border border-slate-200">
                      <div className="text-[10px] text-slate-400">{ASSET_TYPE_LABEL[e.source.asset_type] || '上游源'}</div>
                      <div className="font-mono font-bold text-slate-900 truncate">{e.source.name}</div>
                    </div>
                    <div className="text-center px-1 shrink-0 text-[10px] font-semibold text-indigo-600">
                      <div>→</div>
                      <div className="max-w-[90px] truncate">{e.transform_type}</div>
                    </div>
                    <div className="flex-1 min-w-0 p-2 rounded-lg bg-white border border-slate-200">
                      <div className="text-[10px] text-slate-400">{ASSET_TYPE_LABEL[e.target.asset_type] || '下游目标'}</div>
                      <div className="font-mono font-bold text-slate-900 truncate">{e.target.name}</div>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* 3. 数据目录 (Left Type/Domain Tree + Right Detail & Field Inspector) */}
      {activeSection === 'catalog' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 text-xs">
          {/* Left: Asset Type -> Category Tree */}
          <div className="xl:col-span-4 bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden flex flex-col">
            <div className="px-4 py-3 border-b border-slate-100 flex items-center justify-between">
              <span className="font-bold text-slate-900 flex items-center gap-1.5">
                <FolderTree className="w-4 h-4 text-indigo-600" /> 数据目录类型树
              </span>
              <span className="font-mono text-[11px] text-slate-400">{catalogFlatItems.length} 项</span>
            </div>

            <div className="p-3 space-y-1.5 max-h-[680px] overflow-y-auto">
              {/* Root: All Catalog */}
              <button
                type="button"
                onClick={() => {
                  setSelectedCatalogNode({ type: 'all' });
                  setSelectedCatalogAssetId(null);
                }}
                className={`w-full flex items-center justify-between px-3 py-2 rounded-lg font-semibold cursor-pointer transition-colors ${
                  selectedCatalogNode.type === 'all'
                    ? 'bg-indigo-600 text-white shadow-2xs'
                    : 'bg-slate-50 text-slate-700 hover:bg-slate-100'
                }`}
              >
                <span>全部数据资产目录</span>
                <span className="font-mono text-[11px]">{catalogFlatItems.length}</span>
              </button>

              {/* 3 Asset Type Branches (库表 / API / 账号) */}
              {catalogTypeTree.map((branch) => {
                const expanded = catalogExpandedTypes[branch.type] ?? true;
                const branchSelected = selectedCatalogNode.type === branch.type && !selectedCatalogNode.category;
                const BranchIcon =
                  branch.type === 'db_table' ? Database : branch.type === 'api_endpoint' ? Globe : Users;
                return (
                  <div key={branch.type} className="space-y-1 pt-1">
                    <div
                      className={`flex items-center justify-between rounded-lg px-2 py-1.5 transition-colors ${
                        branchSelected
                          ? 'bg-indigo-50 text-indigo-800 border border-indigo-200 font-bold'
                          : 'hover:bg-slate-50 text-slate-800 font-semibold'
                      }`}
                    >
                      <div className="flex items-center gap-1.5 min-w-0 flex-1">
                        <button
                          type="button"
                          onClick={() =>
                            setCatalogExpandedTypes((prev) => ({ ...prev, [branch.type]: !expanded }))
                          }
                          className="p-0.5 text-slate-400 hover:text-slate-700 cursor-pointer"
                          title={expanded ? '折叠子类目' : '展开子类目'}
                        >
                          {expanded ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            setSelectedCatalogNode({ type: branch.type });
                            setCatalogExpandedTypes((prev) => ({ ...prev, [branch.type]: true }));
                            setSelectedCatalogAssetId(null);
                          }}
                          className="flex items-center gap-1.5 min-w-0 flex-1 text-left cursor-pointer"
                        >
                          <BranchIcon className="w-3.5 h-3.5 text-indigo-600 shrink-0" />
                          <span className="truncate">{branch.label}</span>
                        </button>
                      </div>
                      <div className="flex items-center gap-1.5 shrink-0 font-mono text-[10px]">
                        {branch.highSensCount > 0 && (
                          <span className="px-1.5 py-0.5 rounded bg-rose-50 text-rose-600 font-bold">
                            高敏 {branch.highSensCount}
                          </span>
                        )}
                        <span className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-700 font-bold">
                          {branch.count}
                        </span>
                      </div>
                    </div>

                    {expanded && branch.categories.length > 0 && (
                      <div className="ml-5 pl-2.5 border-l border-slate-200 space-y-0.5">
                        {branch.categories.map((cat) => {
                          const catSelected =
                            selectedCatalogNode.type === branch.type && selectedCatalogNode.category === cat.category;
                          return (
                            <button
                              key={`${branch.type}-${cat.category}`}
                              type="button"
                              onClick={() => {
                                setSelectedCatalogNode({ type: branch.type, category: cat.category });
                                setSelectedCatalogAssetId(null);
                              }}
                              className={`w-full flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-md text-left cursor-pointer transition-colors ${
                                catSelected
                                  ? 'bg-indigo-600 text-white font-semibold'
                                  : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
                              }`}
                            >
                              <span className="truncate">{cat.category}</span>
                              <div className="flex items-center gap-1 shrink-0">
                                <span
                                  className={`px-1 rounded text-[9px] font-bold ${
                                    catSelected ? 'bg-indigo-500 text-white' : LEVEL_BADGE[cat.maxSensitivity] || LEVEL_BADGE.L1
                                  }`}
                                >
                                  {cat.maxSensitivity}
                                </span>
                                <span className={`font-mono text-[10px] ${catSelected ? 'text-indigo-100' : 'text-slate-400'}`}>
                                  {cat.count}
                                </span>
                              </div>
                            </button>
                          );
                        })}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>

          {/* Right: Node Statistics + Asset Details Table + Field Inspector */}
          <div className="xl:col-span-8 space-y-4">
            {/* Summary Strip */}
            <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs flex flex-wrap items-center justify-between gap-3">
              <div>
                <div className="text-[11px] text-slate-400">当前目录节点</div>
                <div className="text-sm font-bold text-slate-900 mt-0.5">
                  {selectedCatalogNode.type === 'all'
                    ? '全部数据资产（库表 · API · 账号）'
                    : `${ASSET_TYPE_LABEL[selectedCatalogNode.type]}${selectedCatalogNode.category ? ` / ${selectedCatalogNode.category}` : ''}`}
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-3 text-[11px]">
                <div className="px-2.5 py-1 rounded-lg bg-slate-50 border border-slate-200/70">
                  资产数 <b className="font-mono text-slate-900">{selectedCatalogSummary.count}</b>
                </div>
                <div className="px-2.5 py-1 rounded-lg bg-slate-50 border border-slate-200/70">
                  字段数 <b className="font-mono text-indigo-700">{selectedCatalogSummary.fields}</b>
                </div>
                <div className="px-2.5 py-1 rounded-lg bg-slate-50 border border-slate-200/70">
                  总记录量 <b className="font-mono text-slate-900">{selectedCatalogSummary.records.toLocaleString()}</b>
                </div>
                <div className="px-2.5 py-1 rounded-lg bg-slate-50 border border-slate-200/70">
                  加密/脱敏覆盖 <b className="font-mono text-emerald-700">{selectedCatalogSummary.protectedCount}/{selectedCatalogSummary.count}</b>
                </div>
                <div className="flex items-center gap-1 font-mono text-[10px]">
                  <span className="px-1.5 py-0.5 rounded bg-rose-100 text-rose-700 font-bold">L4:{selectedCatalogSummary.levels.L4}</span>
                  <span className="px-1.5 py-0.5 rounded bg-orange-100 text-orange-700 font-bold">L3:{selectedCatalogSummary.levels.L3}</span>
                  <span className="px-1.5 py-0.5 rounded bg-sky-100 text-sky-700 font-bold">L2:{selectedCatalogSummary.levels.L2}</span>
                  <span className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-600 font-bold">L1:{selectedCatalogSummary.levels.L1}</span>
                </div>
              </div>
            </div>

            {/* Catalog Detail Table */}
            <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
              <div className="overflow-x-auto max-h-[340px] overflow-y-auto">
                <table className="w-full text-left">
                  <thead className="bg-slate-50 text-slate-500 border-b border-slate-100 sticky top-0">
                    <tr>
                      <th className="py-2.5 px-4">资产名称 / 来源</th>
                      <th className="py-2.5 px-3">类型</th>
                      <th className="py-2.5 px-3">数据分类</th>
                      <th className="py-2.5 px-3">密级</th>
                      <th className="py-2.5 px-3">记录数 / 字段数</th>
                      <th className="py-2.5 px-3">加密与脱敏策略</th>
                      <th className="py-2.5 px-4">负责人</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {selectedCatalogItems.length === 0 ? (
                      <tr>
                        <td colSpan={7} className="py-8 text-center text-slate-400">
                          当前节点下暂无匹配的数据目录资产
                        </td>
                      </tr>
                    ) : (
                      selectedCatalogItems.map((item) => {
                        const isSelected = selectedCatalogAsset?.id === item.id;
                        return (
                          <tr
                            key={item.id}
                            onClick={() => setSelectedCatalogAssetId(item.id)}
                            className={`cursor-pointer transition-colors ${
                              isSelected ? 'bg-indigo-50/70' : 'hover:bg-slate-50/80'
                            }`}
                          >
                            <td className="py-2.5 px-4">
                              <div className="font-mono font-bold text-slate-900">{item.name}</div>
                              <div className="text-[10px] text-slate-400">
                                {item.source_system} · {item.schema_name}
                              </div>
                            </td>
                            <td className="py-2.5 px-3">
                              <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-700 font-medium">
                                {ASSET_TYPE_LABEL[item.asset_type] || item.asset_type}
                              </span>
                            </td>
                            <td className="py-2.5 px-3 text-slate-700">{item.category}</td>
                            <td className="py-2.5 px-3">
                              <span className={`px-2 py-0.5 rounded border text-[10px] font-bold ${LEVEL_BADGE[item.sensitivity_level] || LEVEL_BADGE.L1}`}>
                                {item.sensitivity_level}
                              </span>
                            </td>
                            <td className="py-2.5 px-3 font-mono text-slate-700">
                              {Number(item.record_count || 0).toLocaleString()} 行 · {item.columns_json?.length || 0} 字段
                            </td>
                            <td className="py-2.5 px-3">
                              <span
                                className={`px-2 py-0.5 rounded text-[10px] font-semibold ${
                                  item.encryption_status === 'encrypted'
                                    ? 'bg-emerald-50 text-emerald-700'
                                    : item.encryption_status === 'masked'
                                    ? 'bg-purple-50 text-purple-700'
                                    : 'bg-sky-50 text-sky-700'
                                }`}
                              >
                                {item.masking_policy || item.encryption_status}
                              </span>
                            </td>
                            <td className="py-2.5 px-4 text-slate-600">{item.owner}</td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            {/* Selected Asset Field & Metadata Inspector */}
            {selectedCatalogAsset && (
              <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="font-mono font-bold text-indigo-700 text-sm">{selectedCatalogAsset.name}</span>
                    <span className={`px-2 py-0.5 rounded border text-[10px] font-bold ${LEVEL_BADGE[selectedCatalogAsset.sensitivity_level] || LEVEL_BADGE.L1}`}>
                      {LEVEL_LABEL[selectedCatalogAsset.sensitivity_level] || selectedCatalogAsset.sensitivity_level}
                    </span>
                  </div>
                  <span className="text-[11px] text-slate-400 font-mono">
                    最近扫描：{new Date(selectedCatalogAsset.last_scanned_at).toLocaleString()}
                  </span>
                </div>
                <div className="text-[11px] text-slate-600 flex flex-wrap gap-x-4 gap-y-1">
                  <span>数据源：{selectedCatalogAsset.source_system}</span>
                  <span>Schema/域：{selectedCatalogAsset.schema_name}</span>
                  <span>保护策略：{selectedCatalogAsset.masking_policy || selectedCatalogAsset.encryption_status}</span>
                  <span>数据责任人：{selectedCatalogAsset.owner}</span>
                </div>
                <div className="pt-1">
                  <div className="text-[11px] font-semibold text-slate-500 mb-1.5">
                    包含字段 / 属性结构 ({selectedCatalogAsset.columns_json?.length || 0})
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {(selectedCatalogAsset.columns_json || []).map((col) => (
                      <span
                        key={col.name}
                        className="px-2 py-0.5 rounded-md bg-slate-50 border border-slate-200 font-mono text-[10px] text-slate-700"
                      >
                        {col.name} <span className="text-slate-400">: {col.type}</span>
                      </span>
                    ))}
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* 4. 分类分级 (Sensitivity Distribution + Dynamic Rules) */}
      {activeSection === 'classification' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 text-xs">
          <div className="xl:col-span-4 space-y-3">
            <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-2.5">
              <h3 className="text-sm font-bold text-slate-900">敏感分级统计分布</h3>
              {(['L4', 'L3', 'L2', 'L1'] as const).map((lvl) => {
                const cnt = overview?.byLevel[lvl] ?? 0;
                const pct = overview?.totalAssets ? Math.round((cnt / overview.totalAssets) * 100) : 0;
                return (
                  <div key={lvl} className="space-y-1">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-slate-700">{LEVEL_LABEL[lvl]}</span>
                      <span className="font-mono font-bold text-slate-900">{cnt} ({pct}%)</span>
                    </div>
                    <div className="h-2 rounded-full bg-slate-100 overflow-hidden">
                      <div
                        className={`h-full rounded-full ${lvl === 'L4' ? 'bg-rose-500' : lvl === 'L3' ? 'bg-orange-500' : lvl === 'L2' ? 'bg-sky-500' : 'bg-slate-400'}`}
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>

            <form
              onSubmit={async (e) => {
                e.preventDefault();
                if (!newRule.name.trim() || !newRule.pattern.trim()) return;
                setBusy(true);
                try {
                  await createClassificationRule(newRule);
                  setNewRule({ name: '', pattern: '', target_category: '个人隐私信息 (PII)', sensitivity_level: 'L3' });
                  await loadAll();
                  setNotice('已新增敏感识别规则并重算全库分类分级');
                } finally {
                  setBusy(false);
                }
              }}
              className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-2.5"
            >
              <h3 className="text-sm font-bold text-slate-900 flex items-center gap-1.5">
                <Plus className="w-4 h-4 text-indigo-600" /> 新增分类分级识别规则
              </h3>
              <input
                required
                value={newRule.name}
                onChange={(e) => setNewRule((p) => ({ ...p, name: e.target.value }))}
                placeholder="规则名称（如 银行卡/身份证识别）*"
                className="w-full px-3 py-1.5 border border-slate-200 rounded-lg"
              />
              <input
                required
                value={newRule.pattern}
                onChange={(e) => setNewRule((p) => ({ ...p, pattern: e.target.value }))}
                placeholder="字段正则（如 bank_card|ssn|passport）*"
                className="w-full px-3 py-1.5 border border-slate-200 rounded-lg font-mono"
              />
              <div className="grid grid-cols-2 gap-2">
                <input
                  value={newRule.target_category}
                  onChange={(e) => setNewRule((p) => ({ ...p, target_category: e.target.value }))}
                  placeholder="目标数据分类"
                  className="px-3 py-1.5 border border-slate-200 rounded-lg"
                />
                <select
                  value={newRule.sensitivity_level}
                  onChange={(e) => setNewRule((p) => ({ ...p, sensitivity_level: e.target.value as any }))}
                  className="px-3 py-1.5 border border-slate-200 rounded-lg bg-white"
                >
                  <option value="L4">L4 极高敏</option>
                  <option value="L3">L3 核心高敏</option>
                  <option value="L2">L2 内部受控</option>
                  <option value="L1">L1 常规公开</option>
                </select>
              </div>
              <button
                disabled={busy}
                type="submit"
                className="w-full py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold cursor-pointer"
              >
                保存并重算匹配
              </button>
            </form>
          </div>

          <div className="xl:col-span-8 bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-100 font-bold text-slate-900">
              敏感数据自动识别与分级策略 ({rules.length})
            </div>
            <div className="divide-y divide-slate-100">
              {rules.map((r) => (
                <div key={r.id} className="p-3.5 flex items-center justify-between gap-3">
                  <div className="space-y-1 min-w-0">
                    <div className="flex items-center gap-2">
                      <span className={`px-1.5 py-0.5 rounded border text-[10px] font-bold ${LEVEL_BADGE[r.sensitivity_level] || LEVEL_BADGE.L2}`}>
                        {r.sensitivity_level}
                      </span>
                      <span className="font-bold text-slate-900">{r.name}</span>
                      <span className="text-[11px] text-slate-500">→ {r.target_category}</span>
                    </div>
                    <div className="font-mono text-[11px] text-slate-500">
                      Pattern: <span className="text-indigo-700">{r.pattern}</span> · 实测命中字段 <b className="text-slate-900">{r.hit_count}</b> 处
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={async () => {
                      await toggleClassificationRule(r.id, !r.enabled);
                      await loadAll();
                    }}
                    className={`px-2.5 py-1 rounded-lg font-semibold cursor-pointer ${
                      r.enabled ? 'bg-emerald-50 text-emerald-700' : 'bg-slate-100 text-slate-500'
                    }`}
                  >
                    {r.enabled ? '已启用' : '已停用'}
                  </button>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* 5. 静态加密与动态脱敏 (列加密 + 数据加密 + 动态脱敏 API) */}
      {activeSection === 'masking' && (
        <div className="space-y-4 text-xs">
          {/* 3-Mode Selector */}
          <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-2.5 shadow-2xs flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-1.5">
              {(
                [
                  ['column_encryption', `静态加密 · 列加密 (${masking.filter((m) => m.policy_mode === 'column_encryption').length})`],
                  ['data_encryption', `静态加密 · 数据加密 (${masking.filter((m) => m.policy_mode === 'data_encryption').length})`],
                  ['api_dynamic', `动态脱敏 · API 实时加解密能力 (${masking.filter((m) => m.policy_mode === 'api_dynamic').length})`],
                ] as const
              ).map(([mode, label]) => (
                <button
                  key={mode}
                  type="button"
                  onClick={() => setMaskSubTab(mode)}
                  className={`px-3 py-1.5 rounded-lg font-semibold cursor-pointer transition-colors ${
                    maskSubTab === mode
                      ? 'bg-indigo-600 text-white shadow-2xs'
                      : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
            <span className="text-[11px] text-slate-500">
              静态存储分层加密 (列加密 / 卷与备份加密) + 对外动态脱敏加密 API 网关
            </span>
          </div>

          <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
            {/* Left: Filtered Policies */}
            <div className="xl:col-span-7 bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
              <div className="px-4 py-3 border-b border-slate-100 font-bold text-slate-900 flex items-center justify-between">
                <span className="flex items-center gap-1.5">
                  <KeyRound className="w-4 h-4 text-indigo-600" />
                  {maskSubTab === 'column_encryption'
                    ? '敏感字段列加密策略'
                    : maskSubTab === 'data_encryption'
                    ? '数据卷、备份与传输加密策略'
                    : 'API 动态脱敏与字段加密策略'}
                  （{filteredMasking.length}）
                </span>
                <span className="text-[11px] font-normal text-slate-400">支持 KMS 密钥别名绑定与启停审计</span>
              </div>
              <div className="divide-y divide-slate-100">
                {filteredMasking.map((m) => (
                  <div key={m.id} className="p-3.5 space-y-1.5">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2 min-w-0">
                        <span className="font-bold text-slate-900 truncate">{m.name}</span>
                        {m.kms_key_alias && (
                          <span className="px-2 py-0.5 rounded bg-indigo-50 text-indigo-700 font-mono text-[10px]">
                            {m.kms_key_alias}
                          </span>
                        )}
                      </div>
                      <button
                        type="button"
                        onClick={async () => {
                          await toggleMaskingPolicy(m.id, !m.enabled);
                          await loadAll();
                        }}
                        className={`shrink-0 px-2.5 py-1 rounded-lg font-semibold cursor-pointer ${
                          m.enabled ? 'bg-emerald-50 text-emerald-700' : 'bg-slate-100 text-slate-500'
                        }`}
                      >
                        {m.enabled ? '生效中' : '已关闭'}
                      </button>
                    </div>
                    <div className="text-[11px] text-slate-500 flex flex-wrap gap-x-3 gap-y-0.5">
                      <span>算法：{m.algorithm}</span>
                      {(m.target_table || m.target_column) && (
                        <span>
                          目标对象：<code className="font-mono text-indigo-700">{m.target_table}.{m.target_column}</code>
                        </span>
                      )}
                      {m.api_endpoint && (
                        <span>
                          接口：<code className="font-mono text-slate-700">{m.api_endpoint}</code>
                        </span>
                      )}
                    </div>
                    {(m.sample_before || m.sample_after) && (
                      <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] bg-slate-50 px-2.5 py-1.5 rounded-lg border border-slate-200/70">
                        <span className="text-slate-400">原值: {m.sample_before}</span>
                        <span className="text-indigo-500">→</span>
                        <span className="text-emerald-700 font-bold">密文/脱敏: {m.sample_after}</span>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>

            {/* Right: Create Policy (for Column/Data Encryption) OR Live API Encryption & Masking Console */}
            <div className="xl:col-span-5 space-y-4">
              {maskSubTab === 'api_dynamic' ? (
                <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-3">
                  <div className="flex items-center justify-between">
                    <h3 className="text-sm font-bold text-slate-900 flex items-center gap-1.5">
                      <EyeOff className="w-4 h-4 text-purple-600" /> 动态脱敏与字段加密 API 网关联调台
                    </h3>
                    <span className="font-mono text-[10px] px-2 py-0.5 rounded bg-purple-50 text-purple-700">
                      POST /api/data-security/api-masking/transform
                    </span>
                  </div>

                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-1.5">
                    {(
                      [
                        ['auto_mask', '动态掩码脱敏'],
                        ['field_encrypt', 'API字段加密'],
                        ['field_decrypt', 'API字段解密'],
                        ['field_hash', 'SHA256假名化'],
                      ] as const
                    ).map(([m, label]) => (
                      <button
                        key={m}
                        type="button"
                        onClick={() => setApiMaskMode(m)}
                        className={`px-2 py-1.5 rounded-lg font-semibold cursor-pointer ${
                          apiMaskMode === m ? 'bg-purple-600 text-white' : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
                        }`}
                      >
                        {label}
                      </button>
                    ))}
                  </div>

                  <label className="block space-y-1">
                    <span className="font-semibold text-slate-600">目标敏感字段（逗号分隔，留空自动识别全字段）</span>
                    <input
                      value={apiMaskFields}
                      onChange={(e) => setApiMaskFields(e.target.value)}
                      placeholder="phone,email,api_key"
                      className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
                    />
                  </label>

                  <label className="block space-y-1">
                    <span className="font-semibold text-slate-600">输入业务 API JSON 报文</span>
                    <textarea
                      rows={5}
                      value={apiMaskPayload}
                      onChange={(e) => setApiMaskPayload(e.target.value)}
                      className="w-full p-2.5 border border-slate-200 rounded-lg font-mono text-[11px]"
                    />
                  </label>

                  <button
                    type="button"
                    disabled={busy}
                    onClick={handleRunApiTransform}
                    className="w-full py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold flex items-center justify-center gap-1.5 cursor-pointer disabled:opacity-50"
                  >
                    <Play className="w-3.5 h-3.5" />
                    调用实时 API 执行{apiMaskMode === 'field_encrypt' ? 'AES-256-GCM 加密' : apiMaskMode === 'field_decrypt' ? '字段解密' : apiMaskMode === 'field_hash' ? '哈希假名化' : '动态脱敏'}
                  </button>

                  {apiMaskResult && (
                    <div className="space-y-1.5">
                      <div className="flex items-center justify-between text-[11px] text-slate-500">
                        <span>
                          算法：<b className="text-slate-800">{apiMaskResult.algorithm}</b>
                        </span>
                        <span className="font-mono text-emerald-700 font-bold">
                          命中 {apiMaskResult.hitCount} 字段 · {apiMaskResult.elapsedMs}ms
                        </span>
                      </div>
                      <pre className="p-3 rounded-lg bg-slate-900 text-emerald-300 font-mono text-[11px] overflow-x-auto max-h-48">
                        {JSON.stringify(apiMaskResult.transformed, null, 2)}
                      </pre>
                    </div>
                  )}
                </div>
              ) : (
                <form
                  onSubmit={async (e) => {
                    e.preventDefault();
                    if (!newMaskForm.name.trim()) return;
                    setBusy(true);
                    try {
                      await createMaskingPolicy({
                        policy_mode: maskSubTab,
                        ...newMaskForm,
                      });
                      setNewMaskForm({
                        name: '',
                        algorithm: 'AES-256-GCM',
                        target_table: '',
                        target_column: '',
                        kms_key_alias: 'alias/aegisops-cmk-v1',
                        api_endpoint: '',
                      });
                      await loadAll();
                      setNotice('已新增静态加密防护策略');
                    } catch (err: any) {
                      setNotice(`新增策略失败：${err?.message}`);
                    } finally {
                      setBusy(false);
                    }
                  }}
                  className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-3"
                >
                  <h3 className="text-sm font-bold text-slate-900 flex items-center gap-1.5">
                    <Plus className="w-4 h-4 text-indigo-600" />
                    新增{maskSubTab === 'column_encryption' ? '列加密策略' : '数据加密策略'}
                  </h3>
                  <input
                    required
                    value={newMaskForm.name}
                    onChange={(e) => setNewMaskForm((p) => ({ ...p, name: e.target.value }))}
                    placeholder={maskSubTab === 'column_encryption' ? '例如：审计日志源IP列加密' : '例如：对象存储归档加密'}
                    className="w-full px-3 py-1.5 border border-slate-200 rounded-lg"
                  />
                  <div className="grid grid-cols-2 gap-2">
                    <input
                      value={newMaskForm.target_table}
                      onChange={(e) => setNewMaskForm((p) => ({ ...p, target_table: e.target.value }))}
                      placeholder="目标表/数据域 (如 public.users)"
                      className="px-3 py-1.5 border border-slate-200 rounded-lg font-mono"
                    />
                    <input
                      value={newMaskForm.target_column}
                      onChange={(e) => setNewMaskForm((p) => ({ ...p, target_column: e.target.value }))}
                      placeholder="加密列名/范围 (如 phone)"
                      className="px-3 py-1.5 border border-slate-200 rounded-lg font-mono"
                    />
                  </div>
                  <div className="grid grid-cols-2 gap-2">
                    <input
                      value={newMaskForm.algorithm}
                      onChange={(e) => setNewMaskForm((p) => ({ ...p, algorithm: e.target.value }))}
                      placeholder="加密算法 (AES-256-GCM)"
                      className="px-3 py-1.5 border border-slate-200 rounded-lg font-mono"
                    />
                    <input
                      value={newMaskForm.kms_key_alias}
                      onChange={(e) => setNewMaskForm((p) => ({ ...p, kms_key_alias: e.target.value }))}
                      placeholder="KMS 密钥别名"
                      className="px-3 py-1.5 border border-slate-200 rounded-lg font-mono"
                    />
                  </div>
                  <button
                    disabled={busy}
                    type="submit"
                    className="w-full py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold cursor-pointer"
                  >
                    保存并启用策略
                  </button>
                </form>
              )}
            </div>
          </div>
        </div>
      )}

      {/* 6. 数据安全基线 */}
      {activeSection === 'baselines' && (
        <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden text-xs">
          <div className="px-4 py-3 border-b border-slate-100 flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-bold text-slate-900 flex items-center gap-1.5">
                <FileSearch className="w-4 h-4 text-emerald-600" /> 数据安全合规基线检查 ({filteredBaselines.length}/{baselines.length})
              </span>
              <span className="font-mono font-bold text-emerald-700 bg-emerald-50 px-2 py-0.5 rounded-full">
                合规率 {overview?.baselineScore ?? 100}%
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <select
                value={baselineRiskFilter}
                onChange={(e) => setBaselineRiskFilter(e.target.value as any)}
                className="px-2.5 py-1 border border-slate-200 rounded-lg bg-slate-50"
              >
                <option value="all">全部风险等级</option>
                <option value="high">高危 High</option>
                <option value="medium">中危 Medium</option>
                <option value="low">低危 Low</option>
              </select>
              <select
                value={baselineStatusFilter}
                onChange={(e) => setBaselineStatusFilter(e.target.value as any)}
                className="px-2.5 py-1 border border-slate-200 rounded-lg bg-slate-50"
              >
                <option value="all">全部状态</option>
                <option value="fail">不合规 FAIL</option>
                <option value="warn">告警 WARN</option>
                <option value="pass">通过 PASS</option>
              </select>
              <button
                type="button"
                disabled={busy}
                onClick={async () => {
                  setBusy(true);
                  try {
                    const res = await triggerBaselineScan();
                    setBaselines(res.items || []);
                    setOverview(res.overview);
                    setNotice('已完成数据安全多域基线重扫描');
                  } finally {
                    setBusy(false);
                  }
                }}
                className="inline-flex items-center gap-1 px-3 py-1 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${busy ? 'animate-spin' : ''}`} />
                立即执行基线扫描
              </button>
            </div>
          </div>

          <div className="divide-y divide-slate-100">
            {filteredBaselines.map((b) => (
              <div key={b.id} className="p-4 flex flex-wrap items-start justify-between gap-3">
                <div className="space-y-1.5 flex-1 min-w-[280px]">
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={`px-2 py-0.5 rounded font-bold text-[10px] uppercase ${
                        b.status === 'pass'
                          ? 'bg-emerald-50 text-emerald-700'
                          : b.status === 'warn'
                          ? 'bg-amber-50 text-amber-700'
                          : 'bg-rose-50 text-rose-700'
                      }`}
                    >
                      {b.status === 'pass' ? '通过 PASS' : b.status === 'warn' ? '告警 WARN' : '不合规 FAIL'}
                    </span>
                    <span
                      className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                        b.risk_level === 'high'
                          ? 'bg-rose-100 text-rose-700'
                          : b.risk_level === 'medium'
                          ? 'bg-orange-100 text-orange-700'
                          : 'bg-sky-100 text-sky-700'
                      }`}
                    >
                      {b.risk_level === 'high' ? '高危' : b.risk_level === 'medium' ? '中危' : '低危'}
                    </span>
                    <span className="font-bold text-slate-900">{b.title}</span>
                    <span className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-600 text-[10px]">{b.standard}</span>
                  </div>
                  <div className="text-slate-600">{b.detail}</div>
                  {b.affected_asset && (
                    <div className="text-[11px] text-slate-500">
                      检查范围：<code className="font-mono text-indigo-700">{b.affected_asset}</code>
                    </div>
                  )}
                  {b.status !== 'pass' && (
                    <div className="text-[11px] text-amber-700 bg-amber-50/70 px-2.5 py-1 rounded border border-amber-200/70">
                      整改建议：{b.remediation}
                    </div>
                  )}
                </div>
                <div className="text-right space-y-1 shrink-0">
                  <div className="px-2 py-0.5 rounded bg-indigo-50 text-indigo-700 font-semibold text-[10px]">
                    {b.check_domain || b.category}
                  </div>
                  <div className="font-mono text-[10px] text-slate-400">
                    {new Date(b.checked_at).toLocaleString()}
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
