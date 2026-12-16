import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  Archive,
  Check,
  CheckCircle2,
  ClipboardList,
  Copy,
  Download,
  ExternalLink,
  RefreshCw,
  Search,
  Send,
  Webhook,
} from 'lucide-react';
import {
  dispatchSoarWorkOrderExternal,
  fetchSoarTicketConnectors,
  fetchSoarWorkOrders,
  updateSoarWorkOrder,
  type SoarTicketConnector,
  type SoarWorkOrderLedgerItem,
  type SoarWorkOrdersLedgerResponse,
} from '../api';
import { safeExternalUrl } from '../utils/safeUrl';

interface SoarWorkOrdersViewProps {
  actorName: string;
  onOpenIncident: (incidentId: string) => void;
  onOpenCveDetail: (cveId: string) => void;
  onOpenItsmConfig: () => void;
  onNotify: (msg: string) => void;
}

const SYNC_STATUS_BADGES: Record<string, { label: string; cls: string }> = {
  unsynced: { label: '未下发外部', cls: 'bg-slate-100 text-slate-500' },
  synced: { label: '已同步外部', cls: 'bg-indigo-50 text-indigo-700 border border-indigo-200/70' },
  closed_remote: { label: '外部已闭环', cls: 'bg-emerald-50 text-emerald-700 border border-emerald-200/70' },
  failed: { label: '下发失败', cls: 'bg-rose-50 text-rose-700 border border-rose-200/70' },
};

const WO_STATUS_CLS: Record<string, string> = {
  unclaimed: 'bg-amber-50 text-amber-700',
  claimed: 'bg-sky-50 text-sky-700',
  waf_patched: 'bg-indigo-50 text-indigo-700',
  upgraded: 'bg-purple-50 text-purple-700',
  verified: 'bg-emerald-50 text-emerald-700',
  exempted: 'bg-slate-100 text-slate-600',
};

export const SoarWorkOrdersView: React.FC<SoarWorkOrdersViewProps> = ({
  actorName,
  onOpenIncident,
  onOpenCveDetail,
  onOpenItsmConfig,
  onNotify,
}) => {
  const [ledger, setLedger] = useState<SoarWorkOrdersLedgerResponse | null>(null);
  const [connectors, setConnectors] = useState<SoarTicketConnector[]>([]);
  const [selectedConnectorId, setSelectedConnectorId] = useState<string>('');
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState<string | null>(null);

  const [query, setQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<'all' | 'open' | 'closed' | 'overdue'>('all');
  const [extSyncFilter, setExtSyncFilter] = useState('all');
  const [buFilter, setBuFilter] = useState('');
  const [showWebhookHint, setShowWebhookHint] = useState(false);
  const [copiedWebhook, setCopiedWebhook] = useState(false);

  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const [woRes, connRes] = await Promise.all([
        fetchSoarWorkOrders({
          q: query.trim() || undefined,
          status: statusFilter === 'overdue' ? 'all' : statusFilter,
          overdue: statusFilter === 'overdue',
          external_sync: extSyncFilter,
          business_unit: buFilter || undefined,
        }),
        fetchSoarTicketConnectors().catch(() => ({ items: [] as SoarTicketConnector[] })),
      ]);
      setLedger(woRes);
      const enabledConns = (connRes.items || []).filter((c) => c.enabled);
      setConnectors(enabledConns);
      if (!selectedConnectorId && enabledConns.length > 0) {
        const def = enabledConns.find((c) => c.is_default) || enabledConns[0];
        setSelectedConnectorId(def.id);
      }
    } catch (e: any) {
      onNotify(`加载工单台账失败：${e?.message || '请求错误'}`);
    } finally {
      setLoading(false);
    }
  }, [query, statusFilter, extSyncFilter, buFilter, selectedConnectorId, onNotify]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleStatusAction = async (
    wo: SoarWorkOrderLedgerItem,
    nextStatus: 'claimed' | 'waf_patched' | 'verified'
  ) => {
    setBusyId(wo.id);
    try {
      await updateSoarWorkOrder(wo.id, { status: nextStatus, actor_name: actorName });
      await loadData();
      onNotify(`工单 ${wo.work_order_no} 状态已更新`);
    } catch (e: any) {
      onNotify(`更新工单失败：${e?.message}`);
    } finally {
      setBusyId(null);
    }
  };

  const handleDispatchExternal = async (wo: SoarWorkOrderLedgerItem) => {
    if (connectors.length === 0) {
      onNotify('请先在「应急流程编排 → 工单系统集成」中配置至少 1 个启用的外部工单连接器');
      onOpenItsmConfig();
      return;
    }
    setBusyId(wo.id);
    try {
      const res = await dispatchSoarWorkOrderExternal(wo.id, {
        connector_id: selectedConnectorId || connectors[0].id,
        actor_name: actorName,
      });
      await loadData();
      onNotify(`工单 ${wo.work_order_no} 已成功下发至外部系统：${res.dispatch?.external_ticket_id || 'OK'}`);
    } catch (e: any) {
      onNotify(`外部工单下发失败：${e?.message}`);
    } finally {
      setBusyId(null);
    }
  };

  const handleExportCsv = () => {
    const rows = ledger?.items || [];
    if (rows.length === 0) {
      onNotify('当前筛选条件下无可导出工单');
      return;
    }
    const esc = (v: unknown) => `"${String(v ?? '').replace(/"/g, '""')}"`;
    const header = [
      '工单号',
      '关联事件号',
      'CVE编号',
      '资产主机',
      'IP地址',
      '业务线',
      '责任人',
      '组件',
      '状态',
      'SLA超时',
      '外部工单系统',
      '外部单号',
      '外部同步状态',
      '创建时间',
    ];
    const lines = [
      header.map(esc).join(','),
      ...rows.map((r) =>
        [
          r.work_order_no,
          r.incident_no,
          r.cve_id || '-',
          r.hostname,
          r.ip_address,
          r.business_unit,
          r.owner,
          r.component,
          r.status_label,
          r.overdue ? '是' : '否',
          r.external_ticket_system || '-',
          r.external_ticket_id || '-',
          r.external_sync_status || 'unsynced',
          r.created_at || '',
        ]
          .map(esc)
          .join(',')
      ),
    ];
    const blob = new Blob(['\uFEFF' + lines.join('\n')], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegisops-work-orders-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const origin = typeof window !== 'undefined' ? window.location.origin : 'http://localhost:8080';
  const webhookPayloadSample = JSON.stringify(
    {
      work_order_no: 'WO-20261216-0101',
      external_ticket_id: 'SEC-1042',
      status: 'verified',
      note: 'Jira 工单已完成上线验证并关闭',
      actor_name: 'Jira Webhook',
    },
    null,
    2
  );

  const stats = ledger?.stats;
  const items = ledger?.items || [];

  return (
    <div className="space-y-4">
      {/* Top 5 Summary Metrics */}
      <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
        <button
          type="button"
          onClick={() => setStatusFilter('all')}
          className="text-left bg-white rounded-xl border border-slate-200/80 hover:border-indigo-300 px-3.5 py-2.5 shadow-2xs cursor-pointer"
        >
          <div className="text-[11px] font-semibold text-slate-500 flex items-center justify-between">
            <span>全量历史工单</span>
            <Archive className="w-3.5 h-3.5 text-indigo-500" />
          </div>
          <div className="mt-1 text-xl font-extrabold font-mono text-slate-900">{stats?.total ?? 0}</div>
        </button>

        <button
          type="button"
          onClick={() => setStatusFilter('open')}
          className="text-left bg-white rounded-xl border border-slate-200/80 hover:border-amber-300 px-3.5 py-2.5 shadow-2xs cursor-pointer"
        >
          <div className="text-[11px] font-semibold text-slate-500 flex items-center justify-between">
            <span>待办 / 处置中</span>
            <ClipboardList className="w-3.5 h-3.5 text-amber-500" />
          </div>
          <div className="mt-1 text-xl font-extrabold font-mono text-amber-600">{stats?.open ?? 0}</div>
        </button>

        <button
          type="button"
          onClick={() => setStatusFilter('closed')}
          className="text-left bg-white rounded-xl border border-slate-200/80 hover:border-emerald-300 px-3.5 py-2.5 shadow-2xs cursor-pointer"
        >
          <div className="text-[11px] font-semibold text-slate-500 flex items-center justify-between">
            <span>已验证闭环</span>
            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500" />
          </div>
          <div className="mt-1 text-xl font-extrabold font-mono text-emerald-600">{stats?.verified ?? 0}</div>
        </button>

        <button
          type="button"
          onClick={() => setStatusFilter('overdue')}
          className="text-left bg-white rounded-xl border border-slate-200/80 hover:border-rose-300 px-3.5 py-2.5 shadow-2xs cursor-pointer"
        >
          <div className="text-[11px] font-semibold text-slate-500 flex items-center justify-between">
            <span>SLA 超期工单</span>
            <AlertTriangle className="w-3.5 h-3.5 text-rose-500" />
          </div>
          <div className="mt-1 text-xl font-extrabold font-mono text-rose-600">{stats?.overdue ?? 0}</div>
        </button>

        <button
          type="button"
          onClick={() => setExtSyncFilter((v) => (v === 'synced' ? 'all' : 'synced'))}
          className="text-left bg-white rounded-xl border border-slate-200/80 hover:border-purple-300 px-3.5 py-2.5 shadow-2xs cursor-pointer"
        >
          <div className="text-[11px] font-semibold text-slate-500 flex items-center justify-between">
            <span>已同步外部工单</span>
            <Send className="w-3.5 h-3.5 text-purple-500" />
          </div>
          <div className="mt-1 text-xl font-extrabold font-mono text-purple-700">{stats?.synced_external ?? 0}</div>
        </button>
      </div>

      {/* Filter & ITSM Action Bar */}
      <div className="bg-white rounded-xl border border-slate-200/80 p-3.5 shadow-2xs space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2.5 text-xs">
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="搜工单号 / 事件 / CVE / 主机 / 责任人 / 外部单号..."
                className="pl-8 pr-3 py-1.5 border border-slate-200 rounded-lg w-72 focus:outline-none focus:border-indigo-500"
              />
            </div>

            <div className="inline-flex rounded-lg border border-slate-200 bg-slate-50 p-0.5">
              {(
                [
                  { id: 'all', label: '全部' },
                  { id: 'open', label: '进行中' },
                  { id: 'closed', label: '已闭环' },
                  { id: 'overdue', label: 'SLA超期' },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setStatusFilter(tab.id)}
                  className={`px-2.5 py-1 rounded-md text-[11px] font-semibold cursor-pointer ${
                    statusFilter === tab.id ? 'bg-indigo-600 text-white' : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            <select
              value={buFilter}
              onChange={(e) => setBuFilter(e.target.value)}
              className="px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white text-slate-700"
            >
              <option value="">全部业务线</option>
              {(ledger?.business_units || []).map((bu) => (
                <option key={bu} value={bu}>
                  {bu}
                </option>
              ))}
            </select>

            <select
              value={extSyncFilter}
              onChange={(e) => setExtSyncFilter(e.target.value)}
              className="px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white text-slate-700"
            >
              <option value="all">全部外部同步状态</option>
              <option value="unsynced">未下发外部</option>
              <option value="synced">已同步外部</option>
              <option value="closed_remote">外部已闭环</option>
              <option value="failed">下发失败</option>
            </select>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {connectors.length > 0 ? (
              <select
                value={selectedConnectorId}
                onChange={(e) => setSelectedConnectorId(e.target.value)}
                title="选择默认下发的外部工单平台"
                className="px-2.5 py-1.5 border border-indigo-200 rounded-lg bg-indigo-50/60 text-indigo-800 font-semibold"
              >
                {connectors.map((c) => (
                  <option key={c.id} value={c.id}>
                    目标工单平台：{c.name} ({c.platform})
                  </option>
                ))}
              </select>
            ) : (
              <button
                type="button"
                onClick={onOpenItsmConfig}
                className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-amber-200 bg-amber-50 text-amber-800 font-semibold cursor-pointer hover:bg-amber-100"
              >
                配置外部工单平台 →
              </button>
            )}

            <button
              type="button"
              onClick={() => setShowWebhookHint((v) => !v)}
              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-700 font-semibold cursor-pointer"
            >
              <Webhook className="w-3.5 h-3.5 text-indigo-500" />
              双向回调文档
            </button>

            <button
              type="button"
              onClick={handleExportCsv}
              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-700 font-semibold cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              导出 CSV
            </button>

            <button
              type="button"
              onClick={loadData}
              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-white font-semibold cursor-pointer"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              刷新
            </button>
          </div>
        </div>

        {showWebhookHint && (
          <div className="p-3 rounded-xl bg-slate-900 text-slate-100 text-xs space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="font-semibold text-indigo-300">
                外部工单平台双向回传 Webhook（Jira / ServiceNow / 飞书审批 / 钉钉OA 状态同步回 SOAR）
              </div>
              <button
                type="button"
                onClick={() => {
                  navigator.clipboard?.writeText(webhookPayloadSample);
                  setCopiedWebhook(true);
                  setTimeout(() => setCopiedWebhook(false), 2000);
                }}
                className="inline-flex items-center gap-1 px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-[11px] cursor-pointer"
              >
                {copiedWebhook ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                {copiedWebhook ? '已复制示例' : '复制 JSON'}
              </button>
            </div>
            <div className="font-mono text-[11px] text-emerald-300">
              POST {origin}/soar/api/v1/work-orders/external-callback
            </div>
            <pre className="text-[11px] font-mono text-slate-300 overflow-x-auto bg-slate-950/60 p-2 rounded-lg">
              {webhookPayloadSample}
            </pre>
          </div>
        )}
      </div>

      {/* Cross-Incident Work Order Ledger Table */}
      <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-100 flex items-center justify-between text-xs">
          <span className="font-bold text-slate-900">
            跨事件全量与历史工单归档台账（当前匹配 {items.length} 条）
          </span>
          <span className="text-[11px] text-slate-400">支持按事件溯源、状态核验与一键下发外部 ITSM 工单平台</span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead className="bg-slate-50 text-slate-500">
              <tr>
                <th className="text-left px-4 py-2.5 font-semibold">工单号 / 时间</th>
                <th className="text-left px-3 py-2.5 font-semibold">所属应急事件 / CVE</th>
                <th className="text-left px-3 py-2.5 font-semibold">资产主机 / 业务线</th>
                <th className="text-left px-3 py-2.5 font-semibold">责任人</th>
                <th className="text-left px-3 py-2.5 font-semibold">当前状态 / SLA</th>
                <th className="text-left px-3 py-2.5 font-semibold">外部工单联动</th>
                <th className="text-right px-4 py-2.5 font-semibold">快捷处置</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {items.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-10 text-center text-slate-400">
                    {loading ? '正在检索全库工单台账...' : '暂无符合筛选条件的工单记录'}
                  </td>
                </tr>
              ) : (
                items.map((wo) => {
                  const extBadge = SYNC_STATUS_BADGES[wo.external_sync_status || 'unsynced'] || SYNC_STATUS_BADGES.unsynced;
                  const extUrl = safeExternalUrl(wo.external_ticket_url || '');
                  const isClosed = wo.status === 'verified' || wo.status === 'exempted';
                  return (
                    <tr key={wo.id} className="hover:bg-slate-50/70">
                      <td className="px-4 py-2.5 align-top">
                        <div className="font-mono font-bold text-indigo-700">{wo.work_order_no}</div>
                        <div className="text-[10px] font-mono text-slate-400">
                          {wo.created_at ? new Date(wo.created_at).toLocaleString() : '—'}
                        </div>
                      </td>
                      <td className="px-3 py-2.5 align-top max-w-[260px]">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => onOpenIncident(wo.incident_id)}
                            className="font-mono font-bold text-slate-800 hover:text-indigo-600 hover:underline cursor-pointer"
                          >
                            {wo.incident_no}
                          </button>
                          <span
                            className="px-1.5 py-0.5 rounded text-[9px] font-bold text-white"
                            style={{ backgroundColor: wo.incident_severity_color }}
                          >
                            {wo.incident_severity_label}
                          </span>
                          {wo.cve_id && (
                            <button
                              type="button"
                              onClick={() => onOpenCveDetail(wo.cve_id!)}
                              className="px-1.5 py-0.5 rounded bg-rose-50 text-rose-700 font-mono text-[10px] font-semibold cursor-pointer hover:underline"
                            >
                              {wo.cve_id}
                            </button>
                          )}
                        </div>
                        <div className="text-[11px] text-slate-500 truncate mt-0.5" title={wo.incident_title}>
                          {wo.incident_title}
                        </div>
                      </td>
                      <td className="px-3 py-2.5 align-top">
                        <div className="font-semibold text-slate-800">{wo.hostname}</div>
                        <div className="text-[11px] text-slate-400 font-mono">
                          {wo.ip_address} · <span className="font-sans">{wo.business_unit}</span>
                        </div>
                      </td>
                      <td className="px-3 py-2.5 align-top">
                        <span className="font-semibold text-slate-700">{wo.owner}</span>
                      </td>
                      <td className="px-3 py-2.5 align-top">
                        <div className="flex flex-wrap items-center gap-1">
                          <span className={`px-2 py-0.5 rounded text-[10px] font-semibold ${WO_STATUS_CLS[wo.status] || 'bg-slate-100 text-slate-600'}`}>
                            {wo.status_label}
                          </span>
                          {wo.overdue && (
                            <span className="px-1.5 py-0.5 rounded bg-rose-600 text-white text-[10px] font-bold">
                              SLA超期
                            </span>
                          )}
                        </div>
                        {wo.verified_at ? (
                          <div className="text-[10px] font-mono text-emerald-600 mt-0.5">
                            闭环：{new Date(wo.verified_at).toLocaleDateString()}
                          </div>
                        ) : wo.due_at ? (
                          <div className="text-[10px] font-mono text-slate-400 mt-0.5">
                            截止：{new Date(wo.due_at).toLocaleDateString()}
                          </div>
                        ) : null}
                      </td>
                      <td className="px-3 py-2.5 align-top">
                        <div className="space-y-1">
                          <span className={`inline-block px-1.5 py-0.5 rounded text-[10px] font-semibold ${extBadge.cls}`}>
                            {extBadge.label}
                          </span>
                          {wo.external_ticket_id && (
                            <div className="flex items-center gap-1 text-[11px] font-mono">
                              <span className="text-slate-600">{wo.external_ticket_system}:</span>
                              {extUrl ? (
                                <a
                                  href={extUrl}
                                  target="_blank"
                                  rel="noopener noreferrer"
                                  className="text-indigo-600 font-bold hover:underline inline-flex items-center gap-0.5"
                                >
                                  {wo.external_ticket_id}
                                  <ExternalLink className="w-3 h-3" />
                                </a>
                              ) : (
                                <span className="text-indigo-700 font-bold">{wo.external_ticket_id}</span>
                              )}
                            </div>
                          )}
                        </div>
                      </td>
                      <td className="px-4 py-2.5 align-top text-right whitespace-nowrap">
                        <div className="inline-flex flex-wrap justify-end gap-1">
                          {wo.external_sync_status !== 'synced' && wo.external_sync_status !== 'closed_remote' && (
                            <button
                              type="button"
                              disabled={busyId === wo.id}
                              onClick={() => handleDispatchExternal(wo)}
                              className="inline-flex items-center gap-1 px-2 py-1 rounded bg-indigo-50 text-indigo-700 hover:bg-indigo-100 font-semibold text-[11px] cursor-pointer disabled:opacity-50"
                            >
                              <Send className="w-3 h-3" /> 下发工单
                            </button>
                          )}
                          {wo.status === 'unclaimed' && (
                            <button
                              type="button"
                              disabled={busyId === wo.id}
                              onClick={() => handleStatusAction(wo, 'claimed')}
                              className="px-2 py-1 rounded bg-sky-50 text-sky-700 hover:bg-sky-100 font-semibold text-[11px] cursor-pointer"
                            >
                              认领
                            </button>
                          )}
                          {!isClosed && (
                            <button
                              type="button"
                              disabled={busyId === wo.id}
                              onClick={() => handleStatusAction(wo, 'verified')}
                              className="px-2 py-1 rounded bg-emerald-600 text-white hover:bg-emerald-700 font-semibold text-[11px] cursor-pointer"
                            >
                              验证闭环
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
