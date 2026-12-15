import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Bot,
  Check,
  CheckCircle2,
  Clock,
  Copy,
  Eye,
  ExternalLink,
  GitBranch,
  Play,
  Plus,
  Radar,
  Radio,
  RefreshCw,
  Search,
  Send,
  Server,
  Shield,
  ShieldCheck,
  Siren,
  Trash2,
  User,
  Users,
  X,
} from 'lucide-react';
import {
  appendSoarTimelineNote,
  createIncidentChatGroup,
  createSoarAsset,
  createSoarIncident,
  deleteSoarAsset,
  dispatchSoarBattleReport,
  fetchIncidentEdrImpact,
  fetchSoarAssets,
  fetchSoarImApps,
  fetchSoarIncidentDetail,
  fetchSoarIncidents,
  fetchSoarOverview,
  fetchSoarPlaybooks,
  fetchSoarResponders,
  inviteIncidentChatGroup,
  linkSoarAiRule,
  runIncidentEdrAction,
  runIncidentPlaybook,
  saveSoarImApp,
  syncIncidentEdrWorkOrders,
  triggerSoarSlaCheck,
  updateSoarIncidentStatus,
  updateSoarWorkOrder,
  type SoarAsset,
  type SoarEdrImpact,
  type SoarImApp,
  type SoarIncidentDetail,
  type SoarIncidentSummary,
  type SoarLinkedRule,
  type SoarOverview,
  type SoarPlaybook,
  type SoarResponder,
  type SoarTimelineEvent,
  type SoarWorkOrder,
} from '../api';
import type { AuthUser } from '../types';
import { SoarPlaybookManager, SoarResponderManager } from './SoarPlaybookManager';

interface SoarCenterViewProps {
  currentUser: AuthUser | null;
  initialIncidentId?: string | null;
  onOpenCveDetail: (cveId: string) => void;
  onJumpToAiStudio: (cveId: string) => void;
  onJumpToEdr?: () => void;
}

type RuleCategory = 'detection' | 'protection' | 'monitoring';

interface RuleMetaInfo {
  category: RuleCategory;
  categoryLabel: string;
  products: string;
  badgeCls: string;
}

const RULE_TYPE_META: Record<string, RuleMetaInfo> = {
  nuclei: {
    category: 'detection',
    categoryLabel: '检测规则',
    products: 'Nuclei 漏洞扫描器',
    badgeCls: 'bg-sky-50 text-sky-700 border-sky-200',
  },
  python_audit: {
    category: 'detection',
    categoryLabel: '检测规则',
    products: 'Python 自动化合规巡检',
    badgeCls: 'bg-sky-50 text-sky-700 border-sky-200',
  },
  waf_modsec: {
    category: 'protection',
    categoryLabel: '防护规则',
    products: 'ModSecurity / Nginx WAF / 云WAF',
    badgeCls: 'bg-emerald-50 text-emerald-700 border-emerald-200',
  },
  suricata: {
    category: 'monitoring',
    categoryLabel: '监控规则',
    products: 'Suricata / Snort IDS / NDR流量探针',
    badgeCls: 'bg-purple-50 text-purple-700 border-purple-200',
  },
  sigma: {
    category: 'monitoring',
    categoryLabel: '监控规则',
    products: 'Sigma / Splunk / Elastic SIEM',
    badgeCls: 'bg-purple-50 text-purple-700 border-purple-200',
  },
};

function getRuleMeta(ruleType: string): RuleMetaInfo {
  return (
    RULE_TYPE_META[ruleType] || {
      category: 'detection',
      categoryLabel: '检测规则',
      products: ruleType,
      badgeCls: 'bg-slate-100 text-slate-700 border-slate-200',
    }
  );
}

const TIMELINE_CATEGORY_META: Record<string, { label: string; dot: string; badge: string }> = {
  incident: { label: '事件流转', dot: 'bg-rose-500 ring-rose-100', badge: 'bg-rose-50 text-rose-700' },
  asset: { label: '资产碰撞', dot: 'bg-indigo-500 ring-indigo-100', badge: 'bg-indigo-50 text-indigo-700' },
  defense: { label: '防护发布', dot: 'bg-emerald-500 ring-emerald-100', badge: 'bg-emerald-50 text-emerald-700' },
  remediation: { label: '工单处置', dot: 'bg-sky-500 ring-sky-100', badge: 'bg-sky-50 text-sky-700' },
  notification: { label: '战报协同', dot: 'bg-purple-500 ring-purple-100', badge: 'bg-purple-50 text-purple-700' },
  sla: { label: 'SLA催办', dot: 'bg-amber-500 ring-amber-100', badge: 'bg-amber-50 text-amber-700' },
  command: { label: '指挥反馈', dot: 'bg-slate-700 ring-slate-200', badge: 'bg-slate-100 text-slate-700' },
};

const WO_NEXT_ACTIONS: Record<SoarWorkOrder['status'], Array<{ status: SoarWorkOrder['status']; label: string; cls: string }>> = {
  unclaimed: [
    { status: 'claimed', label: '认领排查', cls: 'bg-indigo-600 text-white hover:bg-indigo-700' },
    { status: 'waf_patched', label: 'WAF防护', cls: 'bg-sky-600 text-white hover:bg-sky-700' },
  ],
  claimed: [
    { status: 'waf_patched', label: 'WAF防护', cls: 'bg-sky-600 text-white hover:bg-sky-700' },
    { status: 'upgraded', label: '已升级修复', cls: 'bg-amber-600 text-white hover:bg-amber-700' },
  ],
  waf_patched: [
    { status: 'upgraded', label: '已升级修复', cls: 'bg-amber-600 text-white hover:bg-amber-700' },
    { status: 'verified', label: '复测通过', cls: 'bg-emerald-600 text-white hover:bg-emerald-700' },
  ],
  upgraded: [
    { status: 'verified', label: '复测验证闭环', cls: 'bg-emerald-600 text-white hover:bg-emerald-700' },
  ],
  verified: [],
  exempted: [],
};

function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

export const SoarCenterView: React.FC<SoarCenterViewProps> = ({
  currentUser,
  initialIncidentId,
  onOpenCveDetail,
  onJumpToAiStudio,
  onJumpToEdr,
}) => {
  const [subTab, setSubTab] = useState<'command' | 'playbooks' | 'responders' | 'assets'>('command');
  const [edrImpact, setEdrImpact] = useState<SoarEdrImpact | null>(null);
  const [edrBusy, setEdrBusy] = useState(false);
  const [imApps, setImApps] = useState<SoarImApp[]>([]);
  const [groupMembers, setGroupMembers] = useState<string[]>([]);
  const [groupAppCfgOpen, setGroupAppCfgOpen] = useState(false);
  const [groupAppForm, setGroupAppForm] = useState({ app_id: '', app_secret: '' });
  const [groupBusy, setGroupBusy] = useState(false);
  const [overview, setOverview] = useState<SoarOverview | null>(null);
  const [incidents, setIncidents] = useState<SoarIncidentSummary[]>([]);
  const [playbooks, setPlaybooks] = useState<SoarPlaybook[]>([]);
  const [responders, setResponders] = useState<SoarResponder[]>([]);
  const [runPlaybookId, setRunPlaybookId] = useState<string>('');
  const [launchModalOpen, setLaunchModalOpen] = useState(false);
  const [launchForm, setLaunchForm] = useState({
    cve_id: '',
    title: '',
    severity: 'critical' as 'critical' | 'high' | 'medium' | 'low',
    commander: currentUser?.username || 'admin',
    sla_hours: 4,
    playbook_id: '',
  });
  const [selectedId, setSelectedId] = useState<string | null>(initialIncidentId || null);
  const [detail, setDetail] = useState<SoarIncidentDetail | null>(null);
  const [timelines, setTimelines] = useState<SoarTimelineEvent[]>([]);
  const [sseConnected, setSseConnected] = useState(false);

  const [quickCve, setQuickCve] = useState('');
  const [creating, setCreating] = useState(false);
  const [noteInput, setNoteInput] = useState('');
  const [imPreviewTab, setImPreviewTab] = useState<'feishu' | 'dingtalk' | 'wecom'>('feishu');
  const [previewRule, setPreviewRule] = useState<SoarLinkedRule | null>(null);
  const [copiedRuleId, setCopiedRuleId] = useState<string | null>(null);
  const [selectedWo, setSelectedWo] = useState<SoarWorkOrder | null>(null);
  const [woNoteDraft, setWoNoteDraft] = useState('');
  const [toast, setToast] = useState<string | null>(null);
  const [busyMsg, setBusyMsg] = useState<string | null>(null);

  // Enterprise Assets State
  const [assets, setAssets] = useState<SoarAsset[]>([]);
  const [assetForm, setAssetForm] = useState({
    hostname: '',
    ip_address: '',
    business_unit: '核心业务线',
    owner: '运维值班',
    vendor: '',
    product: '',
    version: '',
    ecosystem: 'General / CNA',
    edr_status: 'online' as 'online' | 'offline',
    waf_protected: false,
  });

  const actorName = currentUser?.username || 'admin';

  const loadListAndOverview = async (keepSelected?: string | null) => {
    try {
      const [ov, incRes] = await Promise.all([fetchSoarOverview(), fetchSoarIncidents()]);
      setOverview(ov);
      setIncidents(incRes.items);
      const target = keepSelected ?? selectedId ?? initialIncidentId ?? incRes.items[0]?.id ?? null;
      if (target && incRes.items.some((i) => i.id === target)) {
        setSelectedId(target);
      } else if (incRes.items[0]) {
        setSelectedId(incRes.items[0].id);
      }
    } catch {
      // ignore
    }
  };

  const loadDetail = async (id: string) => {
    try {
      const d = await fetchSoarIncidentDetail(id);
      setDetail(d);
      setTimelines(d.timelines);
      if (selectedWo) {
        const refreshed = d.work_orders.find((w) => w.id === selectedWo.id) || null;
        setSelectedWo(refreshed);
      }
    } catch {
      // ignore
    }
  };

  const loadPlaybooksAndResponders = async () => {
    try {
      const [pbRes, respRes] = await Promise.all([fetchSoarPlaybooks(), fetchSoarResponders()]);
      setPlaybooks(pbRes.items);
      setResponders(respRes.items);
      const defPb = pbRes.items.find((p) => p.is_default) || pbRes.items[0];
      if (defPb && !runPlaybookId) setRunPlaybookId(defPb.id);
      if (defPb) {
        setLaunchForm((prev) => ({
          ...prev,
          playbook_id: prev.playbook_id || defPb.id,
          commander: prev.commander === 'admin' && defPb.commander_name ? defPb.commander_name : prev.commander,
          sla_hours: defPb.sla_hours || prev.sla_hours,
        }));
      }
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    loadListAndOverview(initialIncidentId || undefined);
    loadPlaybooksAndResponders();
    fetchSoarImApps()
      .then((r) => setImApps(r.items || []))
      .catch(() => {});
  }, [initialIncidentId]);

  useEffect(() => {
    if (responders.length > 0 && groupMembers.length === 0) {
      setGroupMembers(responders.filter((r) => r.on_call).map((r) => r.name));
    }
  }, [responders]);

  useEffect(() => {
    const cfg = imApps.find((a) => a.platform === imPreviewTab);
    setGroupAppForm({ app_id: cfg?.app_id || '', app_secret: '' });
  }, [imPreviewTab, imApps]);

  useEffect(() => {
    if (subTab === 'assets') {
      fetchSoarAssets().then((r) => setAssets(r.items)).catch(() => {});
    }
  }, [subTab]);

  useEffect(() => {
    if (!selectedId) {
      setDetail(null);
      setTimelines([]);
      setEdrImpact(null);
      return;
    }
    loadDetail(selectedId);
    fetchIncidentEdrImpact(selectedId)
      .then(setEdrImpact)
      .catch(() => setEdrImpact(null));

    const es = new EventSource(`/soar/api/v1/incidents/${encodeURIComponent(selectedId)}/timeline/stream`);
    es.onopen = () => setSseConnected(true);
    es.onerror = () => setSseConnected(false);
    es.addEventListener('timeline', (ev) => {
      try {
        const parsed: SoarTimelineEvent = JSON.parse((ev as MessageEvent).data);
        setTimelines((prev) => {
          if (prev.some((x) => x.sequence_no === parsed.sequence_no)) return prev;
          return [...prev, parsed];
        });
      } catch {
        // ignore
      }
    });
    return () => {
      es.close();
      setSseConnected(false);
    };
  }, [selectedId]);

  // Group AI rules into 3 ordered stages: Detection -> Protection -> Monitoring
  const ruleStages = useMemo(() => {
    const all = detail?.linked_rules || [];
    const byCat: Record<RuleCategory, SoarLinkedRule[]> = {
      detection: [],
      protection: [],
      monitoring: [],
    };
    for (const r of all) {
      byCat[getRuleMeta(r.rule_type).category].push(r);
    }
    return {
      total: all.length,
      stages: [
        {
          key: 'detection' as RuleCategory,
          step: '01',
          title: '检测阶段',
          subtitle: '协议/流量/脚本 (Nuclei·Python) + 暴露面 (漏洞·端口·弱口令)',
          icon: <Search className="w-4 h-4 text-sky-600" />,
          headerBg: 'bg-sky-50/80 border-sky-200/80',
          titleCls: 'text-sky-900',
          countCls: 'bg-sky-100 text-sky-700',
          btnLabel: '关联至事件',
          items: byCat.detection,
        },
        {
          key: 'protection' as RuleCategory,
          step: '02',
          title: '防护阶段',
          subtitle: 'ModSecurity / Nginx WAF / 云WAF',
          icon: <Shield className="w-4 h-4 text-emerald-600" />,
          headerBg: 'bg-emerald-50/80 border-emerald-200/80',
          titleCls: 'text-emerald-900',
          countCls: 'bg-emerald-100 text-emerald-700',
          btnLabel: '下发WAF防护',
          items: byCat.protection,
        },
        {
          key: 'monitoring' as RuleCategory,
          step: '03',
          title: '监控安全事件',
          subtitle: 'Suricata IDS / Sigma SIEM 日志',
          icon: <Radar className="w-4 h-4 text-purple-600" />,
          headerBg: 'bg-purple-50/80 border-purple-200/80',
          titleCls: 'text-purple-900',
          countCls: 'bg-purple-100 text-purple-700',
          btnLabel: '关联至事件',
          items: byCat.monitoring,
        },
      ],
    };
  }, [detail?.linked_rules]);

  const handleQuickCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    const cve = quickCve.trim().toUpperCase();
    // If input is empty, open the full Launch Incident modal instead of doing nothing!
    if (!cve) {
      setLaunchModalOpen(true);
      return;
    }
    setCreating(true);
    setToast(null);
    try {
      const res = await createSoarIncident({
        cve_id: cve,
        commander: actorName,
        trigger_source: 'soar_manual',
        playbook_id: runPlaybookId || undefined,
      });
      setQuickCve('');
      const pbNote = res.playbook_run ? ` · 已执行剧本「${res.playbook_run.playbook_name}」(${res.playbook_run.status})` : '';
      setToast(
        res.reused
          ? `该漏洞已存在活跃应急事件 ${res.incident.incident_no}，已为您切换定位`
          : `已成功立案 ${res.incident.incident_no}，并自动完成企业资产碰撞与派单${pbNote}`
      );
      await loadListAndOverview(res.incident.id);
      await loadDetail(res.incident.id);
    } catch (err: any) {
      setToast(`立案失败：${err?.message}`);
    } finally {
      setCreating(false);
    }
  };

  const handleLaunchModalSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!launchForm.cve_id.trim() && !launchForm.title.trim()) {
      setToast('请至少填写 CVE 编号或应急事件标题');
      return;
    }
    setCreating(true);
    setToast(null);
    try {
      const res = await createSoarIncident({
        cve_id: launchForm.cve_id.trim() ? launchForm.cve_id.trim().toUpperCase() : undefined,
        title: launchForm.title.trim() || undefined,
        severity: launchForm.severity,
        commander: launchForm.commander || actorName,
        sla_hours: Number(launchForm.sla_hours) || 4,
        playbook_id: launchForm.playbook_id || undefined,
        trigger_source: 'soar_modal',
      });
      setLaunchModalOpen(false);
      setLaunchForm((prev) => ({ ...prev, cve_id: '', title: '' }));
      const pbNote = res.playbook_run ? ` · 编排执行结果：${res.playbook_run.status}` : '';
      setToast(
        res.reused
          ? `该CVE已存在活跃事件 ${res.incident.incident_no}，已切换至该事件`
          : `已立案 ${res.incident.incident_no}${pbNote}`
      );
      setSubTab('command');
      await loadListAndOverview(res.incident.id);
      await loadDetail(res.incident.id);
    } catch (err: any) {
      setToast(`立案失败：${err?.message}`);
    } finally {
      setCreating(false);
    }
  };

  const handleRunPlaybookNow = async () => {
    if (!selectedId || !runPlaybookId) {
      setToast('请先选择一个应急编排剧本');
      return;
    }
    setBusyMsg('run-pb');
    try {
      const res = await runIncidentPlaybook(selectedId, {
        playbook_id: runPlaybookId,
        actor_name: actorName,
      });
      await Promise.all([loadListAndOverview(selectedId), loadDetail(selectedId)]);
      setToast(`编排剧本「${res.run.playbook_name}」执行完成：${res.run.status}`);
    } catch (err: any) {
      setToast(`执行编排失败：${err?.message}`);
    } finally {
      setBusyMsg(null);
    }
  };

  const handleWorkOrderTransition = async (wo: SoarWorkOrder, nextStatus: SoarWorkOrder['status'], customNote?: string) => {
    setBusyMsg(wo.id);
    try {
      await updateSoarWorkOrder(wo.id, {
        status: nextStatus,
        note: customNote !== undefined ? customNote : wo.note,
        actor_name: actorName,
      });
      if (selectedId) {
        await Promise.all([loadListAndOverview(selectedId), loadDetail(selectedId)]);
      }
    } catch (err: any) {
      setToast(`更新工单失败：${err?.message}`);
    } finally {
      setBusyMsg(null);
    }
  };

  const handleIncidentStatus = async (status: 'triage' | 'remediating' | 'verifying' | 'closed') => {
    if (!selectedId) return;
    setBusyMsg('inc-status');
    try {
      await updateSoarIncidentStatus(selectedId, { status, actor_name: actorName });
      await Promise.all([loadListAndOverview(selectedId), loadDetail(selectedId)]);
      setToast(
        status === 'remediating'
          ? '事件已重新激活，原已验证工单已退回「已认领排查」待重新复测'
          : `事件状态已更新为「${status === 'closed' ? '已闭环' : status}」`
      );
    } finally {
      setBusyMsg(null);
    }
  };

  const handleLinkRule = async (rule: SoarLinkedRule) => {
    if (!selectedId) return;
    setBusyMsg(rule.id);
    try {
      const res = await linkSoarAiRule(selectedId, {
        rule_id: rule.id,
        rule_title: rule.title,
        rule_type: rule.rule_type,
        apply_waf_patch: rule.rule_type === 'waf_modsec',
        actor_name: actorName,
      });
      await Promise.all([loadListAndOverview(selectedId), loadDetail(selectedId)]);
      setToast(
        `已关联${getRuleMeta(rule.rule_type).categoryLabel}「${rule.title}」` +
          (res.patched_count ? `，并同步标记 ${res.patched_count} 项工单为WAF虚拟补丁已防护` : '')
      );
    } finally {
      setBusyMsg(null);
    }
  };

  const handleDispatchBattleReport = async () => {
    if (!selectedId) return;
    setBusyMsg('dispatch');
    try {
      const res = await dispatchSoarBattleReport(selectedId, {
        platforms: ['feishu', 'dingtalk', 'wecom'],
        actor_name: actorName,
      });
      await loadDetail(selectedId);
      setToast(`已下发多IM实时战报 (Rev.${res.revision})：${res.results.map((r) => r.message).join('；')}`);
    } catch (err: any) {
      setToast(`战报下发失败：${err?.message}`);
    } finally {
      setBusyMsg(null);
    }
  };

  const handleAppendNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedId || !noteInput.trim()) return;
    try {
      await appendSoarTimelineNote(selectedId, {
        title: noteInput.trim(),
        summary: `由 ${actorName} 反馈应急处置进展`,
        actor_name: actorName,
      });
      setNoteInput('');
    } catch {
      // ignore
    }
  };

  const handleSlaCheck = async () => {
    try {
      const res = await triggerSoarSlaCheck();
      setToast(`SLA巡检完成：发现 ${res.overdue_work_orders} 项超期工单，已向 ${res.incidents_reminded} 个事件写入催办时间线`);
      if (selectedId) await loadDetail(selectedId);
    } catch {
      // ignore
    }
  };

  const handleAddAsset = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await createSoarAsset(assetForm);
      setAssetForm({
        hostname: '',
        ip_address: '',
        business_unit: '核心业务线',
        owner: '运维值班',
        vendor: '',
        product: '',
        version: '',
        ecosystem: 'General / CNA',
        edr_status: 'online',
        waf_protected: false,
      });
      const r = await fetchSoarAssets();
      setAssets(r.items);
      loadListAndOverview(selectedId);
      setToast('企业资产已入库，后续漏洞立案将自动参与组件版本碰撞');
    } catch (err: any) {
      setToast(`新增资产失败：${err?.message}`);
    }
  };

  return (
    <div className="space-y-4">
      {/* Top 5 SOAR KPI Cards */}
      <div className="grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-5 gap-3">
        <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs">
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
            <span>活跃应急事件</span>
            <Siren className="w-4 h-4 text-rose-600" />
          </div>
          <div className="mt-1.5 text-2xl font-extrabold text-slate-900 font-mono">
            {overview?.active_incidents ?? 0}
            <span className="text-xs font-normal text-slate-400 ml-1.5">/ 共 {overview?.total_incidents ?? 0}</span>
          </div>
        </div>

        <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs">
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
            <span>工单闭环进度</span>
            <CheckCircle2 className="w-4 h-4 text-emerald-600" />
          </div>
          <div className="mt-1.5 text-2xl font-extrabold text-emerald-600 font-mono">
            {overview?.overall_progress ?? 0}%
            <span className="text-xs font-normal text-slate-400 ml-1.5">
              ({overview?.verified_work_orders ?? 0}/{overview?.total_work_orders ?? 0})
            </span>
          </div>
        </div>

        <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs">
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
            <span>纳管企业资产</span>
            <Server className="w-4 h-4 text-indigo-600" />
          </div>
          <div className="mt-1.5 text-2xl font-extrabold text-slate-900 font-mono">
            {overview?.total_assets ?? 0}
            <span className="text-xs font-normal text-slate-400 ml-1.5">台/组件</span>
          </div>
        </div>

        <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs">
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
            <span>SLA达标率</span>
            <AlertTriangle className="w-4 h-4 text-amber-500" />
          </div>
          <div className="mt-1.5 text-2xl font-extrabold text-slate-900 font-mono">
            {overview?.sla_rate ?? 100}%
            <span className="text-xs font-normal text-rose-500 ml-1.5">超期 {overview?.overdue_work_orders ?? 0}</span>
          </div>
        </div>

        <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs">
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
            <span>平均修复MTTR</span>
            <Clock className="w-4 h-4 text-sky-600" />
          </div>
          <div className="mt-1.5 text-2xl font-extrabold text-slate-900 font-mono">
            {overview?.avg_mttr_hours ?? 0}
            <span className="text-xs font-normal text-slate-400 ml-1">小时</span>
          </div>
        </div>
      </div>

      {/* Sub-navigation & Quick Actions */}
      <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-3 shadow-2xs flex flex-wrap items-center justify-between gap-3 text-xs">
        <div className="flex flex-wrap items-center gap-1.5">
          <button
            onClick={() => setSubTab('command')}
            className={`px-3 py-1.5 rounded-lg font-semibold cursor-pointer ${
              subTab === 'command' ? 'bg-indigo-600 text-white' : 'bg-slate-100 text-slate-600 hover:text-slate-900'
            }`}
          >
            应急作战指挥台 ({incidents.length})
          </button>
          <button
            onClick={() => setSubTab('playbooks')}
            className={`inline-flex items-center gap-1 px-3 py-1.5 rounded-lg font-semibold cursor-pointer ${
              subTab === 'playbooks' ? 'bg-indigo-600 text-white' : 'bg-slate-100 text-slate-600 hover:text-slate-900'
            }`}
          >
            <GitBranch className="w-3.5 h-3.5" /> 应急流程编排 ({playbooks.length})
          </button>
          <button
            onClick={() => setSubTab('responders')}
            className={`inline-flex items-center gap-1 px-3 py-1.5 rounded-lg font-semibold cursor-pointer ${
              subTab === 'responders' ? 'bg-indigo-600 text-white' : 'bg-slate-100 text-slate-600 hover:text-slate-900'
            }`}
          >
            <Users className="w-3.5 h-3.5" /> 人员与值班 ({responders.length})
          </button>
          <button
            onClick={() => setSubTab('assets')}
            className={`px-3 py-1.5 rounded-lg font-semibold cursor-pointer ${
              subTab === 'assets' ? 'bg-indigo-600 text-white' : 'bg-slate-100 text-slate-600 hover:text-slate-900'
            }`}
          >
            企业资产台账/CMDB ({overview?.total_assets ?? 0})
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <form onSubmit={handleQuickCreate} className="flex items-center gap-1.5">
            <input
              value={quickCve}
              onChange={(e) => setQuickCve(e.target.value)}
              placeholder="输入CVE编号快速立案，如 CVE-2025-24813"
              className="px-3 py-1.5 border border-slate-200 rounded-lg font-mono text-xs w-64 focus:outline-none focus:border-indigo-500"
            />
            <button
              disabled={creating}
              type="submit"
              className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-700 text-white font-semibold cursor-pointer disabled:opacity-50"
            >
              <Plus className="w-3.5 h-3.5" /> {creating ? '立案中...' : '启动应急响应'}
            </button>
          </form>
          <button
            type="button"
            onClick={handleSlaCheck}
            className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-700 font-semibold cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" /> SLA巡检
          </button>
        </div>
      </div>

      {toast && (
        <div className="px-4 py-2.5 rounded-xl bg-indigo-50 border border-indigo-200 text-indigo-900 text-xs font-medium flex items-center justify-between gap-2">
          <span>{toast}</span>
          <button onClick={() => setToast(null)} className="text-indigo-500 hover:text-indigo-800 cursor-pointer">×</button>
        </div>
      )}

      {subTab === 'command' ? (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
          {/* Left: Incident List */}
          <div className="xl:col-span-4 bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden flex flex-col">
            <div className="px-4 py-3 border-b border-slate-100 flex items-center justify-between">
              <span className="text-xs font-bold text-slate-800">应急响应事件列表 ({incidents.length})</span>
              <span className="text-[11px] text-slate-400">TIP情报自动联动</span>
            </div>
            <div className="divide-y divide-slate-100 max-h-[820px] overflow-y-auto">
              {incidents.length === 0 ? (
                <div className="p-8 text-center text-xs text-slate-400 space-y-2">
                  <Siren className="w-8 h-8 text-slate-300 mx-auto" />
                  <div>暂无应急响应事件</div>
                  <div>可在上方输入CVE编号，或在「漏洞情报库」详情抽屉点击「启动应急响应」一键立案</div>
                </div>
              ) : (
                incidents.map((inc) => {
                  const active = inc.id === selectedId;
                  return (
                    <button
                      key={inc.id}
                      type="button"
                      onClick={() => setSelectedId(inc.id)}
                      className={`w-full text-left p-3.5 transition-colors cursor-pointer ${
                        active ? 'bg-indigo-50/70 border-l-4 border-l-indigo-600' : 'hover:bg-slate-50'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2 text-[11px]">
                        <span className="font-mono font-bold text-indigo-700">{inc.incident_no}</span>
                        <span
                          className="px-1.5 py-0.5 rounded text-[10px] font-bold text-white"
                          style={{ backgroundColor: inc.severity_color }}
                        >
                          {inc.severity_label}
                        </span>
                      </div>
                      <div className="mt-1 text-xs font-semibold text-slate-800 line-clamp-2">{inc.title}</div>
                      <div className="mt-2 flex items-center justify-between text-[11px] text-slate-500">
                        <span className="font-mono">{inc.cve_id || '自定义事件'}</span>
                        <span
                          className={`px-1.5 py-0.5 rounded font-semibold ${
                            inc.status === 'closed'
                              ? 'bg-emerald-50 text-emerald-700'
                              : 'bg-amber-50 text-amber-700'
                          }`}
                        >
                          {inc.status_label} · {inc.progress_pct}%
                        </span>
                      </div>
                      <div className="mt-1.5 h-1.5 bg-slate-100 rounded-full overflow-hidden">
                        <div
                          className={`h-full rounded-full ${inc.status === 'closed' ? 'bg-emerald-500' : 'bg-indigo-600'}`}
                          style={{ width: `${inc.progress_pct}%` }}
                        />
                      </div>
                    </button>
                  );
                })
              )}
            </div>
          </div>

          {/* Right: Active Incident War Room */}
          <div className="xl:col-span-8 space-y-4">
            {!detail ? (
              <div className="bg-white rounded-xl border border-slate-200/80 p-12 text-center text-xs text-slate-400">
                请在左侧选择一条应急响应事件，或输入CVE编号发起新立案。
              </div>
            ) : (
              <>
                {/* War Room Header */}
                <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-3">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div>
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-xs font-bold text-indigo-700">{detail.incident.incident_no}</span>
                        <span
                          className="px-2 py-0.5 rounded text-[10px] font-bold text-white"
                          style={{ backgroundColor: detail.incident.severity_color }}
                        >
                          {detail.incident.severity_label}
                        </span>
                        <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-700 text-[11px] font-semibold">
                          {detail.incident.status_label}
                        </span>
                        {detail.incident.cve_id && (
                          <button
                            onClick={() => onOpenCveDetail(detail.incident.cve_id!)}
                            className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-indigo-50 text-indigo-700 hover:bg-indigo-100 text-[11px] font-mono font-bold cursor-pointer"
                          >
                            {detail.incident.cve_id} <ExternalLink className="w-3 h-3" />
                          </button>
                        )}
                      </div>
                      <h3 className="mt-1.5 text-sm font-bold text-slate-900">{detail.incident.title}</h3>
                      <div className="mt-1 text-[11px] text-slate-500">
                        负责人：<b>{detail.incident.commander}</b> · 来源：{detail.incident.trigger_source} · SLA截止：
                        <span className="font-mono ml-1">{formatDateTime(detail.incident.sla_deadline_at)}</span>
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5 text-xs">
                      {playbooks.length > 0 && (
                        <div className="inline-flex items-center gap-1">
                          <select
                            value={runPlaybookId}
                            onChange={(e) => setRunPlaybookId(e.target.value)}
                            className="px-2 py-1.5 border border-slate-200 rounded-lg bg-slate-50 text-[11px] font-semibold text-slate-700 max-w-[160px]"
                          >
                            {playbooks.map((pb) => (
                              <option key={pb.id} value={pb.id}>
                                {pb.name}
                              </option>
                            ))}
                          </select>
                          <button
                            disabled={busyMsg === 'run-pb'}
                            onClick={handleRunPlaybookNow}
                            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-white font-semibold cursor-pointer disabled:opacity-50"
                          >
                            <Play className="w-3 h-3" /> {busyMsg === 'run-pb' ? '执行中...' : '执行编排'}
                          </button>
                        </div>
                      )}
                      {detail.incident.cve_id && (
                        <button
                          onClick={() => onJumpToAiStudio(detail.incident.cve_id!)}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-indigo-50 hover:bg-indigo-100 text-indigo-700 font-semibold cursor-pointer"
                        >
                          <Bot className="w-3.5 h-3.5" /> AI生成规则
                        </button>
                      )}
                      {detail.incident.status !== 'closed' ? (
                        <button
                          disabled={busyMsg === 'inc-status'}
                          onClick={() => handleIncidentStatus('closed')}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white font-semibold cursor-pointer"
                        >
                          <ShieldCheck className="w-3.5 h-3.5" /> 结案闭环
                        </button>
                      ) : (
                        <button
                          disabled={busyMsg === 'inc-status'}
                          onClick={() => handleIncidentStatus('remediating')}
                          className="px-2.5 py-1.5 rounded-lg border border-amber-300 bg-amber-50 text-amber-800 hover:bg-amber-100 font-semibold cursor-pointer"
                        >
                          重新激活排查
                        </button>
                      )}
                    </div>
                  </div>
                  {/* Real Playbook Execution Logs */}
                  {detail.playbook_runs && detail.playbook_runs.length > 0 && (
                    <div className="pt-2.5 border-t border-slate-100 space-y-1.5 text-[11px]">
                      <div className="flex items-center justify-between text-slate-500">
                        <span className="font-bold text-slate-700">
                          最近编排执行实录：{detail.playbook_runs[0].playbook_name}
                        </span>
                        <span
                          className={`px-2 py-0.5 rounded font-bold text-[10px] ${
                            detail.playbook_runs[0].status === 'SUCCESS'
                              ? 'bg-emerald-100 text-emerald-700'
                              : detail.playbook_runs[0].status === 'PARTIAL'
                              ? 'bg-amber-100 text-amber-800'
                              : 'bg-rose-100 text-rose-700'
                          }`}
                        >
                          {detail.playbook_runs[0].status} · {formatDateTime(detail.playbook_runs[0].executed_at)}
                        </span>
                      </div>
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-1.5">
                        {detail.playbook_runs[0].step_results.map((sr) => (
                          <div
                            key={sr.id}
                            className={`px-2.5 py-1.5 rounded-lg border flex items-start justify-between gap-2 ${
                              sr.status === 'OK'
                                ? 'bg-emerald-50/50 border-emerald-200/70'
                                : sr.status === 'FAILED'
                                ? 'bg-rose-50/60 border-rose-200/80'
                                : 'bg-slate-50 border-slate-200/70'
                            }`}
                          >
                            <div className="min-w-0">
                              <div className="font-semibold text-slate-800 flex flex-wrap items-center gap-1.5">
                                <span>{sr.name}</span>
                                {sr.target_role && (
                                  <span className="px-1.5 py-0.5 rounded bg-indigo-100 text-indigo-700 text-[10px] font-semibold">
                                    {sr.target_role}
                                  </span>
                                )}
                                {sr.resolved_assignees && sr.resolved_assignees.length > 0 && (
                                  <span className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-700 text-[10px]">
                                    {sr.resolved_assignees.join('、')}
                                  </span>
                                )}
                              </div>
                              <div className="text-[10px] text-slate-600 break-words">{sr.detail}</div>
                            </div>
                            <span
                              className={`px-1.5 py-0.5 rounded font-mono text-[10px] font-bold shrink-0 ${
                                sr.status === 'OK'
                                  ? 'bg-emerald-600 text-white'
                                  : sr.status === 'FAILED'
                                  ? 'bg-rose-600 text-white'
                                  : 'bg-slate-200 text-slate-600'
                              }`}
                            >
                              {sr.status} {sr.duration_ms ? `${sr.duration_ms}ms` : ''}
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>

                {/* Affected Assets & Work Orders */}
                <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
                  <div className="px-4 py-3 border-b border-slate-100 flex items-center justify-between text-xs">
                    <span className="font-bold text-slate-800">
                      受影响资产与处置工单 ({detail.work_orders.length})
                    </span>
                    <span className="text-slate-400">点击工单或「详情」查看完整处置记录与备注；全部验证后自动结案</span>
                  </div>
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead className="bg-slate-50 text-slate-500 border-b border-slate-100">
                        <tr>
                          <th className="py-2 px-4">工单号/主机</th>
                          <th className="py-2 px-3">业务线/责任人</th>
                          <th className="py-2 px-3">命中组件</th>
                          <th className="py-2 px-3">处置状态</th>
                          <th className="py-2 px-4 text-right">操作与流转</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100">
                        {detail.work_orders.map((wo) => (
                          <tr key={wo.id} className="hover:bg-slate-50/70">
                            <td className="py-2.5 px-4">
                              <button
                                type="button"
                                onClick={() => {
                                  setSelectedWo(wo);
                                  setWoNoteDraft(wo.note || '');
                                }}
                                className="text-left group cursor-pointer"
                              >
                                <div className="font-mono font-bold text-indigo-700 group-hover:underline">
                                  {wo.work_order_no}
                                </div>
                                <div className="text-[11px] text-slate-500 font-mono">
                                  {wo.hostname} ({wo.ip_address})
                                </div>
                              </button>
                            </td>
                            <td className="py-2.5 px-3">
                              <div className="font-medium text-slate-800">{wo.business_unit}</div>
                              <div className="text-[11px] text-slate-400">{wo.owner}</div>
                            </td>
                            <td className="py-2.5 px-3 text-slate-600">{wo.component}</td>
                            <td className="py-2.5 px-3">
                              <span
                                className={`px-2 py-0.5 rounded-full text-[10px] font-bold ${
                                  wo.status === 'verified' || wo.status === 'exempted'
                                    ? 'bg-emerald-50 text-emerald-700'
                                    : wo.status === 'waf_patched' || wo.status === 'upgraded'
                                    ? 'bg-sky-50 text-sky-700'
                                    : wo.overdue
                                    ? 'bg-rose-50 text-rose-700'
                                    : 'bg-amber-50 text-amber-700'
                                }`}
                              >
                                {wo.status_label}
                                {wo.overdue ? ' (超期)' : ''}
                              </span>
                            </td>
                            <td className="py-2.5 px-4 text-right whitespace-nowrap space-x-1">
                              <button
                                type="button"
                                onClick={() => {
                                  setSelectedWo(wo);
                                  setWoNoteDraft(wo.note || '');
                                }}
                                className="inline-flex items-center gap-0.5 px-2 py-1 rounded text-[11px] font-semibold border border-slate-200 text-slate-700 hover:bg-slate-100 cursor-pointer"
                              >
                                <Eye className="w-3 h-3" /> 详情
                              </button>
                              {WO_NEXT_ACTIONS[wo.status].map((act) => (
                                <button
                                  key={act.status}
                                  disabled={busyMsg === wo.id}
                                  onClick={() => handleWorkOrderTransition(wo, act.status)}
                                  className={`px-2 py-1 rounded text-[11px] font-semibold cursor-pointer disabled:opacity-50 ${act.cls}`}
                                >
                                  {act.label}
                                </button>
                              ))}
                              {wo.status !== 'verified' && wo.status !== 'exempted' && (
                                <button
                                  disabled={busyMsg === wo.id}
                                  onClick={() => handleWorkOrderTransition(wo, 'exempted')}
                                  className="px-2 py-1 rounded text-[11px] font-semibold border border-slate-200 text-slate-500 hover:bg-slate-50 cursor-pointer"
                                >
                                  豁免
                                </button>
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>

                {/* EDR Real-Time Endpoint Discovery & Governance Panel */}
                <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-2.5 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <Radar className="w-4 h-4 text-indigo-600" />
                      <span className="font-bold text-slate-800">
                        暴露面实时发现与一键治理
                      </span>
                      {edrImpact?.connected ? (
                        <span className="px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 text-[10px] font-semibold">
                          已联通 · 纳管 {edrImpact.total_edr_hosts ?? 0} 台主机 · 命中 {edrImpact.matched_hosts.length} 台
                        </span>
                      ) : (
                        <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-500 text-[10px]">
                          暴露面同步中
                        </span>
                      )}
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <button
                        disabled={edrBusy}
                        onClick={async () => {
                          if (!selectedId) return;
                          setEdrBusy(true);
                          try {
                            await runIncidentEdrAction(selectedId, { action: 'scan', actor_name: actorName });
                            const imp = await fetchIncidentEdrImpact(selectedId);
                            setEdrImpact(imp);
                            await loadDetail(selectedId);
                            showToast(`EDR 全网主机复扫完成：共命中 ${imp.matched_hosts.length} 台受影响主机`);
                          } catch (e: any) {
                            showToast(`EDR 复扫失败：${e?.message}`);
                          } finally {
                            setEdrBusy(false);
                          }
                        }}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md border border-slate-200 hover:bg-slate-50 text-slate-700 font-semibold cursor-pointer disabled:opacity-50"
                      >
                        <RefreshCw className={`w-3 h-3 ${edrBusy ? 'animate-spin' : ''}`} /> 暴露面实时复扫
                      </button>
                      <button
                        disabled={edrBusy || !edrImpact?.matched_hosts?.length}
                        onClick={async () => {
                          if (!selectedId) return;
                          setEdrBusy(true);
                          try {
                            const r = await syncIncidentEdrWorkOrders(selectedId, actorName);
                            await loadDetail(selectedId);
                            showToast(`已从 EDR 导入 ${r.created} 台受影响主机为处置工单`);
                          } catch (e: any) {
                            showToast(`导入工单失败：${e?.message}`);
                          } finally {
                            setEdrBusy(false);
                          }
                        }}
                        className="px-2.5 py-1 rounded-md bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer disabled:opacity-40"
                      >
                        导入为处置工单
                      </button>
                      <button
                        disabled={
                          edrBusy ||
                          !(edrImpact?.matched_vulns || []).some((v) => v.fixable)
                        }
                        onClick={async () => {
                          if (!selectedId || !edrImpact) return;
                          const ruleIds = edrImpact.matched_vulns
                            .filter((v) => v.fixable && (v.rule_id || v.id))
                            .map((v) => String(v.rule_id || v.id));
                          setEdrBusy(true);
                          try {
                            await runIncidentEdrAction(selectedId, {
                              action: 'fix',
                              rule_ids: ruleIds,
                              actor_name: actorName,
                            });
                            await loadDetail(selectedId);
                            showToast(`已触发 EDR Ansible 一键修复（${ruleIds.length} 条可修复规则）`);
                          } catch (e: any) {
                            showToast(`EDR 一键修复失败：${e?.message}`);
                          } finally {
                            setEdrBusy(false);
                          }
                        }}
                        className="px-2.5 py-1 rounded-md bg-emerald-600 hover:bg-emerald-700 text-white font-semibold cursor-pointer disabled:opacity-40"
                      >
                        Ansible 一键修复
                      </button>
                      {onJumpToEdr && (
                        <button
                          onClick={onJumpToEdr}
                          className="px-2 py-1 rounded-md text-indigo-600 hover:bg-indigo-50 font-semibold cursor-pointer"
                        >
                          暴露面治理 →
                        </button>
                      )}
                    </div>
                  </div>
                  {edrImpact?.matched_hosts && edrImpact.matched_hosts.length > 0 ? (
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                      {edrImpact.matched_hosts.slice(0, 6).map((h, i) => (
                        <div
                          key={`${h.hostname}-${i}`}
                          className="p-2.5 rounded-lg border border-slate-200/80 bg-slate-50/70 flex items-center justify-between gap-2"
                        >
                          <div className="min-w-0">
                            <div className="font-bold text-slate-900 flex items-center gap-1.5">
                              <span>{h.hostname}</span>
                              <span className="font-mono text-[10px] text-slate-500">{h.ip}</span>
                              {h.public_exposed && (
                                <span className="px-1.5 py-0.5 rounded bg-rose-100 text-rose-700 text-[9px] font-bold">
                                  公网暴露
                                </span>
                              )}
                            </div>
                            <div className="text-[10px] text-slate-600 truncate">
                              {h.component} {h.version} · {h.pid ? `PID ${h.pid}` : '已安装/未运行'}
                              {h.ports ? ` · :${h.ports}` : ''}
                            </div>
                          </div>
                          <span
                            className={`px-1.5 py-0.5 rounded text-[10px] font-semibold shrink-0 ${
                              h.fixable ? 'bg-emerald-100 text-emerald-700' : 'bg-slate-200 text-slate-600'
                            }`}
                          >
                            {h.fixable ? '可一键修复' : '人工处置'}
                          </span>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <div className="text-[11px] text-slate-400 py-1">
                      暂未在已上报主机指纹快照中命中该漏洞（可前往「暴露面治理 → 资产中心」上传主机采集快照或执行 Ansible SSH 实时采集）
                    </div>
                  )}
                </div>

                {/* 3-Stage AI Rules Cards: Detection -> Protection -> Monitoring */}
                <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <span className="font-bold text-slate-800 flex items-center gap-1.5">
                      <Bot className="w-4 h-4 text-indigo-600" />
                      检测 → 防护 → 监控安全事件闭环（AI规则 {ruleStages.total} · 暴露面检测 {(edrImpact?.exposures?.length || 0) + (edrImpact?.matched_vulns?.length || 0)}）
                    </span>
                    {detail.incident.cve_id && (
                      <button
                        type="button"
                        onClick={() => onJumpToAiStudio(detail.incident.cve_id!)}
                        className="text-indigo-600 hover:underline font-semibold cursor-pointer"
                      >
                        前往AI工坊批量生成 →
                      </button>
                    )}
                  </div>

                  <div className="grid grid-cols-1 lg:grid-cols-3 gap-3">
                    {ruleStages.stages.map((st) => (
                      <div
                        key={st.key}
                        className="rounded-xl border border-slate-200/90 overflow-hidden flex flex-col bg-slate-50/40"
                      >
                        <div className={`px-3.5 py-2.5 border-b ${st.headerBg}`}>
                          <div className="flex items-center justify-between gap-2">
                            <div className="flex items-center gap-1.5">
                              <span className="font-mono text-[10px] font-extrabold text-slate-400">{st.step}</span>
                              {st.icon}
                              <span className={`text-xs font-bold ${st.titleCls}`}>{st.title}</span>
                            </div>
                            <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold font-mono ${st.countCls}`}>
                              {st.key === 'detection'
                                ? `${st.items.length + (edrImpact?.exposures?.length || 0) + (edrImpact?.matched_vulns?.length || 0)} 项`
                                : `${st.items.length} 条`}
                            </span>
                          </div>
                          <div className="text-[10px] text-slate-500 mt-1">{st.subtitle}</div>
                        </div>

                        <div className="p-2.5 space-y-2 flex-1">
                          {/* Exposure Surface Detection (Vulns / High-Risk Ports / Weak Passwords) inside Stage 01 */}
                          {st.key === 'detection' && (() => {
                            const exps = edrImpact?.exposures || [];
                            const portCount = exps.filter((e) => String(e.kind || '').toLowerCase().includes('port')).length;
                            const weakCount = exps.filter((e) =>
                              /weak|pass|auth|弱口令|未授权|5432|6379|3306|22|3389/i.test(
                                `${e.kind || ''} ${e.id || ''} ${e.title || ''} ${e.detail || ''}`
                              )
                            ).length;
                            const vulnCount = edrImpact?.matched_vulns?.length || 0;
                            return (
                              <div className="p-2.5 rounded-lg border border-sky-200/80 bg-sky-50/40 space-y-2">
                                <div className="flex items-center justify-between gap-1">
                                  <span className="text-[11px] font-bold text-sky-900">
                                    暴露面实测检测（漏洞 · 端口 · 弱口令）
                                  </span>
                                  {onJumpToEdr && (
                                    <button
                                      type="button"
                                      onClick={onJumpToEdr}
                                      className="text-[10px] text-indigo-600 hover:underline font-semibold cursor-pointer"
                                    >
                                      详情 →
                                    </button>
                                  )}
                                </div>
                                <div className="flex flex-wrap gap-1 text-[10px]">
                                  <span className="px-1.5 py-0.5 rounded bg-white border border-sky-200 text-slate-700 font-semibold">
                                    主机漏洞 {vulnCount}
                                  </span>
                                  <span className="px-1.5 py-0.5 rounded bg-white border border-rose-200 text-rose-700 font-semibold">
                                    高危端口 {portCount}
                                  </span>
                                  <span className="px-1.5 py-0.5 rounded bg-white border border-amber-200 text-amber-800 font-semibold">
                                    弱口令/认证暴露 {weakCount}
                                  </span>
                                </div>
                                {exps.length > 0 ? (
                                  <div className="space-y-1">
                                    {exps.slice(0, 3).map((ex, idx) => (
                                      <div
                                        key={idx}
                                        className="px-2 py-1 rounded bg-white border border-slate-200/70 flex items-center justify-between gap-1.5 text-[10px]"
                                      >
                                        <span className="font-mono text-slate-800 truncate">
                                          {ex.hostname || ex.ip} · {ex.id || ex.port || ex.kind}
                                        </span>
                                        <span className="px-1.5 py-0.5 rounded bg-rose-100 text-rose-700 font-bold uppercase shrink-0">
                                          {ex.severity || 'high'}
                                        </span>
                                      </div>
                                    ))}
                                  </div>
                                ) : (
                                  <div className="text-[10px] text-slate-400">
                                    暂未检出端口/弱口令暴露（点击上方「暴露面实时复扫」刷新）
                                  </div>
                                )}
                              </div>
                            );
                          })()}

                          {st.items.length === 0 ? (
                            <div className="py-6 px-3 text-center text-[11px] text-slate-400 border border-dashed border-slate-200 rounded-lg bg-white/60">
                              暂无{st.title}规则
                              {detail.incident.cve_id && (
                                <button
                                  type="button"
                                  onClick={() => onJumpToAiStudio(detail.incident.cve_id!)}
                                  className="block mx-auto mt-1.5 text-indigo-600 hover:underline font-semibold cursor-pointer"
                                >
                                  去AI工坊生成 →
                                </button>
                              )}
                            </div>
                          ) : (
                            st.items.map((r) => {
                              const meta = getRuleMeta(r.rule_type);
                              return (
                                <div
                                  key={r.id}
                                  className="p-2.5 rounded-lg border border-slate-200/80 bg-white space-y-2 shadow-2xs"
                                >
                                  <div className="flex flex-wrap items-center justify-between gap-1">
                                    <span className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-700 text-[10px] font-semibold">
                                      {meta.products}
                                    </span>
                                    <span className="font-mono text-[10px] text-slate-400">{r.rule_type}</span>
                                  </div>
                                  <div className="text-xs font-semibold text-slate-800 leading-snug whitespace-normal break-words">
                                    {r.title}
                                  </div>
                                  <div className="flex items-center justify-between gap-1.5 pt-1 border-t border-slate-100">
                                    <button
                                      type="button"
                                      onClick={() => setPreviewRule(r)}
                                      className="inline-flex items-center gap-1 px-2 py-1 rounded border border-slate-200 hover:bg-slate-50 text-slate-700 text-[11px] font-semibold cursor-pointer"
                                    >
                                      <Eye className="w-3 h-3" /> 查看规则
                                    </button>
                                    {r.linked ? (
                                      <span className="px-2 py-1 rounded bg-emerald-100 text-emerald-700 text-[10px] font-bold">
                                        已关联发布
                                      </span>
                                    ) : (
                                      <button
                                        disabled={busyMsg === r.id}
                                        onClick={() => handleLinkRule(r)}
                                        className="px-2 py-1 rounded bg-indigo-600 hover:bg-indigo-700 text-white text-[11px] font-semibold cursor-pointer disabled:opacity-50"
                                      >
                                        {st.btnLabel}
                                      </button>
                                    )}
                                  </div>
                                </div>
                              );
                            })
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>

                {/* Live SSE Visual Timeline + Multi-IM Battle Report */}
                <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
                  {/* Visual Timeline (7 cols) */}
                  <div className="lg:col-span-7 bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs flex flex-col">
                    <div className="flex items-center justify-between pb-3 border-b border-slate-100 text-xs">
                      <span className="font-bold text-slate-800 flex items-center gap-1.5">
                        <Activity className="w-4 h-4 text-indigo-600" />
                        实时作战时间线 (SSE)
                      </span>
                      <span
                        className={`inline-flex items-center gap-1 text-[10px] font-semibold px-2 py-0.5 rounded-full ${
                          sseConnected ? 'bg-emerald-50 text-emerald-700' : 'bg-slate-100 text-slate-500'
                        }`}
                      >
                        <Radio className="w-3 h-3" /> {sseConnected ? '实时流已连接' : '连接中'}
                      </span>
                    </div>

                    <div className="flex-1 max-h-[380px] overflow-y-auto py-4 px-1">
                      <ol className="relative border-l-2 border-slate-200 ml-2.5 space-y-4">
                        {timelines.map((ev) => {
                          const cat = TIMELINE_CATEGORY_META[ev.category] || TIMELINE_CATEGORY_META.command;
                          return (
                            <li key={ev.sequence_no} className="ml-5 relative">
                              <span
                                className={`absolute -left-[27px] top-1.5 w-3 h-3 rounded-full ring-4 ${cat.dot}`}
                              />
                              <div className="rounded-xl border border-slate-200/80 bg-slate-50/50 p-3 space-y-1.5">
                                {/* Top Meta: Exact Timestamp + Owner + Category */}
                                <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                                  <div className="flex flex-wrap items-center gap-1.5">
                                    <span className="inline-flex items-center gap-1 font-mono font-bold text-slate-700 bg-white border border-slate-200 px-2 py-0.5 rounded-md">
                                      <Clock className="w-3 h-3 text-indigo-500" />
                                      {formatDateTime(ev.occurred_at)}
                                    </span>
                                    <span className="inline-flex items-center gap-1 font-semibold text-indigo-700 bg-indigo-50 px-2 py-0.5 rounded-md">
                                      <User className="w-3 h-3" />
                                      {ev.actor?.name || 'System'}
                                    </span>
                                  </div>
                                  <div className="flex items-center gap-1.5">
                                    <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${cat.badge}`}>
                                      {cat.label}
                                    </span>
                                    <span className="font-mono text-[10px] text-slate-400">#{ev.sequence_no}</span>
                                  </div>
                                </div>
                                {/* Main Progress Feedback */}
                                <div className="text-xs font-bold text-slate-900 leading-snug">{ev.title}</div>
                                {ev.summary && (
                                  <div className="text-[11px] text-slate-600 leading-relaxed bg-white/80 rounded-lg px-2.5 py-1.5 border border-slate-100">
                                    {ev.summary}
                                  </div>
                                )}
                              </div>
                            </li>
                          );
                        })}
                      </ol>
                    </div>

                    <form onSubmit={handleAppendNote} className="pt-3 border-t border-slate-100 flex gap-2">
                      <input
                        value={noteInput}
                        onChange={(e) => setNoteInput(e.target.value)}
                        placeholder={`以「${actorName}」身份反馈应急进展并实时广播...`}
                        className="flex-1 px-3 py-1.5 border border-slate-200 rounded-lg text-xs focus:outline-none focus:border-indigo-500"
                      />
                      <button
                        type="submit"
                        className="px-3.5 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-semibold cursor-pointer"
                      >
                        提交进展
                      </button>
                    </form>
                  </div>

                  {/* Real IM Incident Chat Group Creation & Member Invite (5 cols) */}
                  <div className="lg:col-span-5 bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs flex flex-col gap-3 text-xs">
                    <div className="flex items-center justify-between pb-2.5 border-b border-slate-100">
                      <span className="font-bold text-slate-800 flex items-center gap-1.5">
                        <Users className="w-4 h-4 text-indigo-600" />
                        应急作战群（一键拉群 / 加人进群）
                      </span>
                      <button
                        type="button"
                        onClick={() => setGroupAppCfgOpen((v) => !v)}
                        className="text-[11px] text-indigo-600 hover:underline font-semibold cursor-pointer"
                      >
                        {groupAppCfgOpen ? '收起凭证' : '配置应用凭证'}
                      </button>
                    </div>

                    {/* Platform Selector */}
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-1 text-[11px]">
                        {(['feishu', 'dingtalk', 'wecom'] as const).map((p) => {
                          const appItem = imApps.find((a) => a.platform === p);
                          return (
                            <button
                              key={p}
                              type="button"
                              onClick={() => setImPreviewTab(p)}
                              className={`px-2.5 py-1 rounded-md font-semibold cursor-pointer flex items-center gap-1 ${
                                imPreviewTab === p
                                  ? 'bg-indigo-600 text-white'
                                  : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
                              }`}
                            >
                              <span>{p === 'feishu' ? '飞书' : p === 'dingtalk' ? '钉钉' : '企业微信'}</span>
                              {appItem?.has_secret && (
                                <span
                                  className={`w-1.5 h-1.5 rounded-full ${
                                    imPreviewTab === p ? 'bg-emerald-300' : 'bg-emerald-500'
                                  }`}
                                />
                              )}
                            </button>
                          );
                        })}
                      </div>
                      <span className="text-[10px] text-slate-400">
                        {imApps.find((a) => a.platform === imPreviewTab)?.has_secret
                          ? '已配置应用凭证'
                          : '未配置 AppID/Secret'}
                      </span>
                    </div>

                    {/* Inline Real IM App Credentials Config */}
                    {groupAppCfgOpen && (
                      <div className="p-2.5 rounded-lg bg-slate-50 border border-slate-200 space-y-2">
                        <div className="text-[10px] text-slate-500">
                          配置企业自建应用凭证（{imPreviewTab === 'feishu' ? '飞书 AppID / AppSecret' : imPreviewTab === 'dingtalk' ? '钉钉 AppKey / AppSecret' : '企微 CorpID / CorpSecret'}），用于调用官方 OpenAPI 真实建群与拉人：
                        </div>
                        <input
                          value={groupAppForm.app_id}
                          onChange={(e) => setGroupAppForm((f) => ({ ...f, app_id: e.target.value }))}
                          placeholder={imPreviewTab === 'feishu' ? 'App ID (cli_xxx)' : imPreviewTab === 'dingtalk' ? 'AppKey' : 'CorpID'}
                          className="w-full px-2.5 py-1.5 border border-slate-200 rounded-md bg-white font-mono text-[11px]"
                        />
                        <input
                          type="password"
                          value={groupAppForm.app_secret}
                          onChange={(e) => setGroupAppForm((f) => ({ ...f, app_secret: e.target.value }))}
                          placeholder={
                            imApps.find((a) => a.platform === imPreviewTab)?.has_secret
                              ? `已保存 (${imApps.find((a) => a.platform === imPreviewTab)?.secret_masked})，留空不变`
                              : 'AppSecret / CorpSecret'
                          }
                          className="w-full px-2.5 py-1.5 border border-slate-200 rounded-md bg-white font-mono text-[11px]"
                        />
                        <button
                          type="button"
                          disabled={groupBusy}
                          onClick={async () => {
                            setGroupBusy(true);
                            try {
                              await saveSoarImApp(imPreviewTab, groupAppForm);
                              const refreshed = await fetchSoarImApps();
                              setImApps(refreshed.items || []);
                              setGroupAppCfgOpen(false);
                              showToast(`已保存 ${imPreviewTab} 建群应用凭证`);
                            } catch (e: any) {
                              showToast(`保存凭证失败：${e?.message}`);
                            } finally {
                              setGroupBusy(false);
                            }
                          }}
                          className="w-full py-1.5 rounded-md bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer disabled:opacity-50"
                        >
                          保存应用凭证
                        </button>
                      </div>
                    )}

                    {/* Select War Room Members by Role */}
                    <div className="space-y-1.5">
                      <div className="text-[11px] font-semibold text-slate-700">
                        勾选拉入应急群的人员（按角色 · 共选 {groupMembers.length} 人）：
                      </div>
                      <div className="flex flex-wrap gap-1.5">
                        {responders.map((r) => {
                          const picked = groupMembers.includes(r.name);
                          return (
                            <button
                              key={r.id}
                              type="button"
                              onClick={() =>
                                setGroupMembers((prev) =>
                                  prev.includes(r.name) ? prev.filter((n) => n !== r.name) : [...prev, r.name]
                                )
                              }
                              className={`px-2 py-1 rounded-lg border text-[11px] font-medium transition-colors cursor-pointer ${
                                picked
                                  ? 'bg-indigo-50 border-indigo-400 text-indigo-800 font-semibold'
                                  : 'bg-white border-slate-200 text-slate-600 hover:border-slate-300'
                              }`}
                            >
                              {r.name}
                              <span className="ml-1 text-[10px] text-slate-400">{r.role}</span>
                            </button>
                          );
                        })}
                      </div>
                    </div>

                    {/* Existing Created Groups for This Incident */}
                    {(detail.chat_groups || []).length > 0 && (
                      <div className="space-y-1.5 pt-1 border-t border-slate-100">
                        <div className="text-[11px] font-semibold text-emerald-700">已建立的应急作战群：</div>
                        {(detail.chat_groups || []).map((g) => (
                          <div
                            key={g.id}
                            className="p-2.5 rounded-lg bg-emerald-50/70 border border-emerald-200/80 space-y-1.5"
                          >
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-bold text-slate-900 truncate">{g.chat_name}</span>
                              <span className="px-1.5 py-0.5 rounded bg-emerald-100 text-emerald-800 text-[10px] font-mono shrink-0">
                                {g.platform}
                              </span>
                            </div>
                            <div className="text-[10px] text-slate-600 font-mono truncate">
                              群ID: {g.chat_id} · 群成员 {g.members.length} 人（{g.members.map((m) => m.name).join('、')}）
                            </div>
                            <button
                              type="button"
                              disabled={groupBusy || groupMembers.length === 0}
                              onClick={async () => {
                                if (!selectedId) return;
                                setGroupBusy(true);
                                try {
                                  await inviteIncidentChatGroup(selectedId, {
                                    group_id: g.id,
                                    member_names: groupMembers,
                                    actor_name: actorName,
                                  });
                                  await loadDetail(selectedId);
                                  showToast(`已邀请选定人员加入应急群「${g.chat_name}」`);
                                } catch (e: any) {
                                  showToast(`拉人进群失败：${e?.message}`);
                                } finally {
                                  setGroupBusy(false);
                                }
                              }}
                              className="w-full py-1 rounded-md bg-emerald-600 hover:bg-emerald-700 text-white text-[11px] font-semibold cursor-pointer disabled:opacity-50"
                            >
                              拉选定人员进群
                            </button>
                          </div>
                        ))}
                      </div>
                    )}

                    {/* Action Button: Create New Group */}
                    <button
                      type="button"
                      disabled={groupBusy || groupMembers.length === 0}
                      onClick={async () => {
                        if (!selectedId) return;
                        setGroupBusy(true);
                        try {
                          const r = await createIncidentChatGroup(selectedId, {
                            platform: imPreviewTab,
                            member_names: groupMembers,
                            actor_name: actorName,
                          });
                          await loadDetail(selectedId);
                          showToast(`已创建 ${r.group.platform} 应急作战群（群ID: ${r.group.chat_id}）`);
                        } catch (e: any) {
                          showToast(`一键拉群失败：${e?.message}`);
                        } finally {
                          setGroupBusy(false);
                        }
                      }}
                      className="mt-auto w-full py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold flex items-center justify-center gap-1.5 cursor-pointer disabled:opacity-50"
                    >
                      <Send className="w-3.5 h-3.5" />
                      {groupBusy ? '正在调用 IM 接口...' : `一键拉 ${imPreviewTab === 'feishu' ? '飞书' : imPreviewTab === 'dingtalk' ? '钉钉' : '企业微信'} 应急群`}
                    </button>
                  </div>
                </div>
              </>
            )}
          </div>
        </div>
      ) : subTab === 'playbooks' ? (
        <SoarPlaybookManager
          playbooks={playbooks}
          responders={responders}
          onReload={loadPlaybooksAndResponders}
          onNotify={setToast}
        />
      ) : subTab === 'responders' ? (
        <SoarResponderManager
          responders={responders}
          onReload={loadPlaybooksAndResponders}
          onNotify={setToast}
        />
      ) : (
        /* Enterprise Asset Inventory / CMDB Management */
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
          <form
            onSubmit={handleAddAsset}
            className="xl:col-span-4 bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-3 text-xs"
          >
            <h3 className="font-bold text-slate-900 text-sm">新增企业资产/组件指纹</h3>
            <p className="text-[11px] text-slate-400">
              入库后，TIP漏洞触发应急立案时将自动按厂商与组件名进行精准碰撞与派单。
            </p>
            <div className="grid grid-cols-2 gap-2">
              <input
                required
                value={assetForm.hostname}
                onChange={(e) => setAssetForm({ ...assetForm, hostname: e.target.value })}
                placeholder="主机名 *"
                className="px-2.5 py-1.5 border border-slate-200 rounded-lg"
              />
              <input
                required
                value={assetForm.ip_address}
                onChange={(e) => setAssetForm({ ...assetForm, ip_address: e.target.value })}
                placeholder="IP地址 *"
                className="px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
              />
              <input
                required
                value={assetForm.business_unit}
                onChange={(e) => setAssetForm({ ...assetForm, business_unit: e.target.value })}
                placeholder="所属业务线 *"
                className="px-2.5 py-1.5 border border-slate-200 rounded-lg"
              />
              <input
                required
                value={assetForm.owner}
                onChange={(e) => setAssetForm({ ...assetForm, owner: e.target.value })}
                placeholder="资产责任人 *"
                className="px-2.5 py-1.5 border border-slate-200 rounded-lg"
              />
              <input
                required
                value={assetForm.vendor}
                onChange={(e) => setAssetForm({ ...assetForm, vendor: e.target.value })}
                placeholder="厂商（如Microsoft/Linux）*"
                className="px-2.5 py-1.5 border border-slate-200 rounded-lg"
              />
              <input
                required
                value={assetForm.product}
                onChange={(e) => setAssetForm({ ...assetForm, product: e.target.value })}
                placeholder="组件（如Tomcat/Nginx）*"
                className="px-2.5 py-1.5 border border-slate-200 rounded-lg"
              />
              <input
                value={assetForm.version}
                onChange={(e) => setAssetForm({ ...assetForm, version: e.target.value })}
                placeholder="版本号（如10.1.34）"
                className="px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
              />
              <label className="flex items-center gap-1.5 px-2 text-slate-600 cursor-pointer">
                <input
                  type="checkbox"
                  checked={assetForm.waf_protected}
                  onChange={(e) => setAssetForm({ ...assetForm, waf_protected: e.target.checked })}
                />
                已接入WAF防护
              </label>
            </div>
            <button
              type="submit"
              className="w-full py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold cursor-pointer"
            >
              添加至企业资产台账
            </button>
          </form>

          <div className="xl:col-span-8 bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-100 text-xs font-bold text-slate-800">
              企业资产与组件指纹台账 ({assets.length})
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-50 text-slate-500 border-b border-slate-100">
                  <tr>
                    <th className="py-2 px-4">主机/IP</th>
                    <th className="py-2 px-3">业务线/责任人</th>
                    <th className="py-2 px-3">厂商与组件版本</th>
                    <th className="py-2 px-3">防护状态</th>
                    <th className="py-2 px-4 text-right">操作</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {assets.map((a) => (
                    <tr key={a.id} className="hover:bg-slate-50/70">
                      <td className="py-2.5 px-4 font-mono">
                        <div className="font-bold text-slate-800">{a.hostname}</div>
                        <div className="text-[11px] text-slate-400">{a.ip_address}</div>
                      </td>
                      <td className="py-2.5 px-3">
                        <div className="font-medium text-slate-800">{a.business_unit}</div>
                        <div className="text-[11px] text-slate-400">{a.owner}</div>
                      </td>
                      <td className="py-2.5 px-3">
                        <span className="font-semibold text-slate-800">{a.vendor}</span> · {a.product}{' '}
                        <span className="font-mono text-indigo-600">{a.version}</span>
                      </td>
                      <td className="py-2.5 px-3">
                        <span
                          className={`px-2 py-0.5 rounded-full text-[10px] font-bold ${
                            a.waf_protected ? 'bg-emerald-50 text-emerald-700' : 'bg-slate-100 text-slate-500'
                          }`}
                        >
                          {a.waf_protected ? 'WAF已覆盖' : '直连/无WAF'}
                        </span>
                      </td>
                      <td className="py-2.5 px-4 text-right">
                        <button
                          onClick={async () => {
                            await deleteSoarAsset(a.id);
                            setAssets((prev) => prev.filter((x) => x.id !== a.id));
                          }}
                          className="text-slate-400 hover:text-rose-600 cursor-pointer"
                          title="删除资产"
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
        </div>
      )}

      {/* Launch Emergency Incident Modal (with Playbook & Commander Selection) */}
      {launchModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/50 backdrop-blur-xs">
          <div className="bg-white rounded-2xl border border-slate-200 shadow-2xl w-full max-w-lg overflow-hidden text-xs">
            <div className="px-5 py-3.5 bg-gradient-to-r from-rose-600 to-slate-900 text-white flex items-center justify-between">
              <div>
                <h3 className="text-sm font-bold flex items-center gap-1.5">
                  <Siren className="w-4 h-4" /> 发起应急响应立案
                </h3>
                <p className="text-[11px] text-rose-100/80">
                  自动关联TIP漏洞情报、碰撞企业资产台账并立即执行选定应急编排剧本
                </p>
              </div>
              <button onClick={() => setLaunchModalOpen(false)} className="text-white/70 hover:text-white cursor-pointer">
                <X className="w-5 h-5" />
              </button>
            </div>
            <form onSubmit={handleLaunchModalSubmit} className="p-5 space-y-3.5">
              <div>
                <label className="block font-semibold text-slate-700 mb-1">关联CVE编号（推荐，自动拉取CVSS/OSV/AI规则）</label>
                <input
                  value={launchForm.cve_id}
                  onChange={(e) => setLaunchForm({ ...launchForm, cve_id: e.target.value })}
                  placeholder="例如 CVE-2025-24813 或 CVE-2026-142748"
                  className="w-full px-3 py-2 border border-slate-200 rounded-lg font-mono focus:outline-none focus:border-indigo-500"
                />
              </div>
              <div>
                <label className="block font-semibold text-slate-700 mb-1">应急事件标题（填了CVE时可留空自动生成）</label>
                <input
                  value={launchForm.title}
                  onChange={(e) => setLaunchForm({ ...launchForm, title: e.target.value })}
                  placeholder="如：核心网关Tomcat紧急漏洞应急排查"
                  className="w-full px-3 py-2 border border-slate-200 rounded-lg focus:outline-none focus:border-indigo-500"
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">事件严重等级</label>
                  <select
                    value={launchForm.severity}
                    onChange={(e) => setLaunchForm({ ...launchForm, severity: e.target.value as any })}
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg bg-white"
                  >
                    <option value="critical">P0 超危 (Critical)</option>
                    <option value="high">P1 高危 (High)</option>
                    <option value="medium">P2 中危 (Medium)</option>
                    <option value="low">P3 低危 (Low)</option>
                  </select>
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">SLA处置时限（小时）</label>
                  <input
                    type="number"
                    min={1}
                    max={720}
                    value={launchForm.sla_hours}
                    onChange={(e) => setLaunchForm({ ...launchForm, sla_hours: Number(e.target.value) })}
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg font-mono"
                  />
                </div>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">应急负责人</label>
                  <select
                    value={launchForm.commander}
                    onChange={(e) => setLaunchForm({ ...launchForm, commander: e.target.value })}
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg bg-white"
                  >
                    <option value={actorName}>{actorName} (当前用户)</option>
                    {responders.map((r) => (
                      <option key={r.id} value={r.name}>
                        {r.name} · {r.role}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">自动执行编排剧本</label>
                  <select
                    value={launchForm.playbook_id}
                    onChange={(e) => setLaunchForm({ ...launchForm, playbook_id: e.target.value })}
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg bg-white"
                  >
                    <option value="">不自动执行剧本</option>
                    {playbooks
                      .filter((p) => p.enabled)
                      .map((p) => (
                        <option key={p.id} value={p.id}>
                          {p.name}
                        </option>
                      ))}
                  </select>
                </div>
              </div>
              <div className="flex justify-end gap-2 pt-2 border-t border-slate-100">
                <button
                  type="button"
                  onClick={() => setLaunchModalOpen(false)}
                  className="px-4 py-2 rounded-lg border border-slate-200 text-slate-600 hover:bg-slate-50 cursor-pointer"
                >
                  取消
                </button>
                <button
                  disabled={creating}
                  type="submit"
                  className="px-5 py-2 rounded-lg bg-rose-600 hover:bg-rose-700 text-white font-bold cursor-pointer disabled:opacity-50"
                >
                  {creating ? '正在立案并执行编排...' : '确认启动应急响应'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Work Order Detail Modal */}
      {selectedWo && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/50 backdrop-blur-xs">
          <div className="bg-white rounded-2xl border border-slate-200 shadow-2xl w-full max-w-xl overflow-hidden text-xs">
            <div className="px-5 py-3.5 bg-slate-900 text-white flex items-center justify-between">
              <div>
                <div className="font-mono font-bold text-sm">{selectedWo.work_order_no} · 工单处置详情</div>
                <div className="text-[11px] text-slate-300 mt-0.5">
                  {selectedWo.hostname} ({selectedWo.ip_address}) · {selectedWo.business_unit}
                </div>
              </div>
              <button onClick={() => setSelectedWo(null)} className="text-slate-300 hover:text-white cursor-pointer">
                <X className="w-5 h-5" />
              </button>
            </div>
            <div className="p-5 space-y-4">
              <div className="grid grid-cols-2 gap-3 bg-slate-50 p-3.5 rounded-xl border border-slate-200/80">
                <div>
                  <span className="text-slate-400">当前状态：</span>
                  <b className="text-indigo-700">{selectedWo.status_label}</b>
                </div>
                <div>
                  <span className="text-slate-400">资产责任人：</span>
                  <b className="text-slate-800">{selectedWo.owner}</b>
                </div>
                <div className="col-span-2">
                  <span className="text-slate-400">命中组件版本：</span>
                  <b className="text-slate-800 font-mono">{selectedWo.component}</b>
                </div>
                <div>
                  <span className="text-slate-400">派单时间：</span>
                  <span className="font-mono text-slate-700">{formatDateTime(selectedWo.created_at)}</span>
                </div>
                <div>
                  <span className="text-slate-400">SLA截止：</span>
                  <span className="font-mono text-rose-600 font-semibold">{formatDateTime(selectedWo.due_at)}</span>
                </div>
                <div>
                  <span className="text-slate-400">认领时间：</span>
                  <span className="font-mono text-slate-700">{formatDateTime(selectedWo.claimed_at)}</span>
                </div>
                <div>
                  <span className="text-slate-400">修复/防护时间：</span>
                  <span className="font-mono text-slate-700">{formatDateTime(selectedWo.fixed_at)}</span>
                </div>
                <div className="col-span-2">
                  <span className="text-slate-400">复测验证时间：</span>
                  <span className="font-mono text-emerald-700 font-semibold">{formatDateTime(selectedWo.verified_at)}</span>
                </div>
              </div>

              <div>
                <label className="block font-semibold text-slate-700 mb-1">处置进展与复测备注</label>
                <textarea
                  rows={3}
                  value={woNoteDraft}
                  onChange={(e) => setWoNoteDraft(e.target.value)}
                  placeholder="填写排查结果、补丁版本、WAF规则ID或复测结论..."
                  className="w-full px-3 py-2 border border-slate-200 rounded-lg focus:outline-none focus:border-indigo-500"
                />
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-100">
                <div className="flex flex-wrap gap-1.5">
                  {(['claimed', 'waf_patched', 'upgraded', 'verified', 'exempted'] as const).map((st) => (
                    <button
                      key={st}
                      type="button"
                      disabled={busyMsg === selectedWo.id}
                      onClick={() => handleWorkOrderTransition(selectedWo, st, woNoteDraft)}
                      className={`px-2.5 py-1.5 rounded-lg font-semibold cursor-pointer ${
                        selectedWo.status === st
                          ? 'bg-indigo-600 text-white'
                          : 'bg-slate-100 text-slate-700 hover:bg-indigo-50 hover:text-indigo-700'
                      }`}
                    >
                      {st === 'claimed'
                        ? '已认领排查'
                        : st === 'waf_patched'
                        ? 'WAF已防护'
                        : st === 'upgraded'
                        ? '已升级修复'
                        : st === 'verified'
                        ? '复测验证'
                        : '审批豁免'}
                    </button>
                  ))}
                </div>
                <button
                  type="button"
                  onClick={() => setSelectedWo(null)}
                  className="px-3 py-1.5 rounded-lg border border-slate-200 text-slate-600 hover:bg-slate-50 cursor-pointer"
                >
                  关闭
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* AI Rule Full Code Preview Modal */}
      {previewRule && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/50 backdrop-blur-xs">
          <div className="bg-white rounded-2xl border border-slate-200 shadow-2xl w-full max-w-2xl overflow-hidden text-xs">
            <div className="px-5 py-3.5 bg-slate-900 text-white flex items-start justify-between gap-3">
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className={`px-2 py-0.5 rounded border text-[10px] font-bold ${getRuleMeta(previewRule.rule_type).badgeCls}`}>
                    {getRuleMeta(previewRule.rule_type).categoryLabel}
                  </span>
                  <span className="px-2 py-0.5 rounded bg-white/15 text-slate-100 text-[10px]">
                    适用产品：{getRuleMeta(previewRule.rule_type).products}
                  </span>
                </div>
                <div className="font-bold text-sm leading-snug">{previewRule.title}</div>
              </div>
              <button onClick={() => setPreviewRule(null)} className="text-slate-300 hover:text-white cursor-pointer">
                <X className="w-5 h-5" />
              </button>
            </div>
            <div className="p-5 space-y-3">
              {previewRule.explanation && (
                <div className="p-3 rounded-xl bg-emerald-50 border border-emerald-200 text-emerald-900 leading-relaxed">
                  {previewRule.explanation}
                </div>
              )}
              <div className="relative">
                <button
                  type="button"
                  onClick={() => {
                    navigator.clipboard?.writeText(previewRule.content || '');
                    setCopiedRuleId(previewRule.id);
                    setTimeout(() => setCopiedRuleId(null), 1500);
                  }}
                  className="absolute right-3 top-3 inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-slate-800 hover:bg-slate-700 text-slate-100 text-[11px] font-semibold cursor-pointer"
                >
                  {copiedRuleId === previewRule.id ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                  {copiedRuleId === previewRule.id ? '已复制' : '复制规则'}
                </button>
                <pre className="p-4 rounded-xl bg-slate-950 text-slate-100 font-mono text-[11px] max-h-[380px] overflow-auto leading-relaxed whitespace-pre-wrap break-all">
                  {previewRule.content || '# 规则内容为空'}
                </pre>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
