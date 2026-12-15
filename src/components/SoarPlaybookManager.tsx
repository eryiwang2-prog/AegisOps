import React, { useMemo, useState } from 'react';
import {
  ArrowDown,
  ArrowUp,
  CheckCircle2,
  GitBranch,
  Plus,
  Save,
  Trash2,
  UserCheck,
  UserPlus,
  Users,
} from 'lucide-react';
import {
  createSoarPlaybook,
  createSoarResponder,
  deleteSoarPlaybook,
  deleteSoarResponder,
  updateSoarPlaybook,
  type SoarPlaybook,
  type SoarPlaybookStep,
  type SoarResponder,
} from '../api';

export const STANDARD_ROLES = [
  '一线值班',
  '二线安全',
  '产研',
  '业务运维',
  '业务开发',
  '安全负责人',
];

interface PlaybookManagerProps {
  playbooks: SoarPlaybook[];
  responders: SoarResponder[];
  onReload: () => Promise<void>;
  onNotify: (msg: string) => void;
}

const STEP_TYPE_OPTIONS: Array<{ type: SoarPlaybookStep['type']; label: string }> = [
  { type: 'role_assign', label: '按角色派单/人工处置' },
  { type: 'asset_match', label: '企业资产碰撞与值班派单' },
  { type: 'edr_scan_fix', label: '暴露面发现与一键治理' },
  { type: 'ai_rule_bind', label: '自动关联AI检测/防护/监控规则' },
  { type: 'im_webhook', label: '推送群Webhook (飞书/钉钉/企微)' },
  { type: 'http_callback', label: '外部HTTP/REST API接口回调' },
];

const STEP_TYPE_LABELS: Record<SoarPlaybookStep['type'], string> = {
  role_assign: '角色派单',
  asset_match: '资产碰撞',
  edr_scan_fix: '暴露面治理',
  ai_rule_bind: 'AI规则关联',
  im_webhook: 'IM群Webhook',
  http_callback: '外部API回调',
};

export const SoarPlaybookManager: React.FC<PlaybookManagerProps> = ({
  playbooks,
  responders,
  onReload,
  onNotify,
}) => {
  const [editingId, setEditingId] = useState<string | null>(playbooks[0]?.id || null);
  const activePb = playbooks.find((p) => p.id === editingId) || null;

  const [name, setName] = useState(activePb?.name || '');
  const [description, setDescription] = useState(activePb?.description || '');
  const [commanderName, setCommanderName] = useState(activePb?.commander_name || responders[0]?.name || 'admin');
  const [slaHours, setSlaHours] = useState(activePb?.sla_hours || 4);
  const [enabled, setEnabled] = useState(activePb?.enabled ?? true);
  const [isDefault, setIsDefault] = useState(activePb?.is_default ?? false);
  const [steps, setSteps] = useState<SoarPlaybookStep[]>(activePb?.steps_json || []);
  const [saving, setSaving] = useState(false);

  const allRoleOptions = useMemo(() => {
    const set = new Set<string>(STANDARD_ROLES);
    responders.forEach((r) => {
      if (r.role?.trim()) set.add(r.role.trim());
    });
    return Array.from(set);
  }, [responders]);

  const loadIntoForm = (pb: SoarPlaybook | null) => {
    if (!pb) {
      setEditingId(null);
      setName('自定义应急响应编排剧本');
      setDescription('支持按一线/二线/产研/业务运维/业务开发分角色按顺序派单、群Webhook @提醒与外部接口回调');
      setCommanderName(responders[0]?.name || 'admin');
      setSlaHours(4);
      setEnabled(true);
      setIsDefault(false);
      setSteps([
        {
          id: `st_${Date.now()}_1`,
          name: '一线值班初判与升级',
          type: 'role_assign',
          target_role: '一线值班',
          assignees: [],
          enabled: true,
          config: { task_note: '请一线值班在15分钟内确认告警真实性并升级二线' },
        },
        {
          id: `st_${Date.now()}_2`,
          name: '推送应急通知至群Webhook',
          type: 'im_webhook',
          target_role: '二线安全',
          assignees: [],
          enabled: true,
          config: { platform: 'feishu', webhook_url: '', secret: '', mention_all: false },
        },
      ]);
      return;
    }
    setEditingId(pb.id);
    setName(pb.name);
    setDescription(pb.description || '');
    setCommanderName(pb.commander_name || 'admin');
    setSlaHours(pb.sla_hours || 4);
    setEnabled(pb.enabled);
    setIsDefault(pb.is_default);
    setSteps(JSON.parse(JSON.stringify(pb.steps_json || [])));
  };

  const addStep = (type: SoarPlaybookStep['type']) => {
    const id = `st_${Date.now()}_${Math.floor(Math.random() * 1000)}`;
    const defaults: Record<SoarPlaybookStep['type'], SoarPlaybookStep> = {
      role_assign: {
        id,
        name: '按角色派发人工处置任务',
        type: 'role_assign',
        target_role: '一线值班',
        assignees: [],
        enabled: true,
        config: { task_note: '请按职责完成排查、加固或补丁升级并回填工单' },
      },
      asset_match: {
        id,
        name: '企业资产自动碰撞与值班派单',
        type: 'asset_match',
        target_role: '业务运维',
        assignees: [],
        enabled: true,
        config: { auto_assign_on_call: true },
      },
      edr_scan_fix: {
        id,
        name: '暴露面资产发现与自动修复',
        type: 'edr_scan_fix',
        target_role: '业务运维',
        assignees: [],
        enabled: true,
        config: { auto_fix: false },
      },
      ai_rule_bind: {
        id,
        name: '关联AI检测/防护/监控规则',
        type: 'ai_rule_bind',
        target_role: '二线安全',
        assignees: [],
        enabled: true,
        config: { apply_waf_patch: true },
      },
      im_webhook: {
        id,
        name: '推送群Webhook通知',
        type: 'im_webhook',
        target_role: '安全负责人',
        assignees: [],
        enabled: true,
        config: { platform: 'feishu', webhook_url: '', secret: '', mention_all: false },
      },
      http_callback: {
        id,
        name: '调用外部API接口 (工单/WAF/ITSM)',
        type: 'http_callback',
        target_role: '',
        assignees: [],
        enabled: true,
        config: {
          method: 'POST',
          url: '',
          headers: { 'Content-Type': 'application/json' },
          body_template:
            '{"incident_no":"{{incident_no}}","cve_id":"{{cve_id}}","severity":"{{severity}}","title":"{{title}}","commander":"{{commander}}","target_role":"{{target_role}}","assignees":"{{assignees}}"}',
        },
      },
    };
    setSteps((prev) => [...prev, defaults[type]]);
  };

  const updateStep = (idx: number, patch: Partial<SoarPlaybookStep>) => {
    setSteps((prev) => prev.map((s, i) => (i === idx ? { ...s, ...patch } : s)));
  };

  const updateStepConfig = (idx: number, key: string, value: any) => {
    setSteps((prev) =>
      prev.map((s, i) => (i === idx ? { ...s, config: { ...(s.config || {}), [key]: value } } : s))
    );
  };

  const moveStep = (idx: number, dir: -1 | 1) => {
    const nextIdx = idx + dir;
    if (nextIdx < 0 || nextIdx >= steps.length) return;
    setSteps((prev) => {
      const copy = [...prev];
      const [item] = copy.splice(idx, 1);
      copy.splice(nextIdx, 0, item);
      return copy;
    });
  };

  const toggleStepAssignee = (idx: number, personName: string) => {
    setSteps((prev) =>
      prev.map((s, i) => {
        if (i !== idx) return s;
        const curr = Array.isArray(s.assignees) ? s.assignees : [];
        const exists = curr.includes(personName);
        return {
          ...s,
          assignees: exists ? curr.filter((n) => n !== personName) : [...curr, personName],
        };
      })
    );
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim()) return;
    setSaving(true);
    try {
      const payload = {
        name: name.trim(),
        description: description.trim(),
        enabled,
        is_default: isDefault,
        trigger_severities: ['critical', 'high'],
        commander_name: commanderName,
        sla_hours: Number(slaHours) || 4,
        steps_json: steps,
      };
      if (editingId) {
        await updateSoarPlaybook(editingId, payload);
        onNotify(`已保存应急编排剧本「${payload.name}」（共 ${steps.length} 个编排步骤）`);
      } else {
        const res = await createSoarPlaybook(payload);
        setEditingId(res.playbook.id);
        onNotify(`已新建应急编排剧本「${payload.name}」`);
      }
      await onReload();
    } catch (err: any) {
      onNotify(`保存剧本失败：${err?.message}`);
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 text-xs">
      {/* Left Playbook List */}
      <div className="xl:col-span-4 bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-100 flex items-center justify-between">
          <span className="font-bold text-slate-800 flex items-center gap-1.5">
            <GitBranch className="w-4 h-4 text-indigo-600" /> 应急流程编排剧本 ({playbooks.length})
          </span>
          <button
            type="button"
            onClick={() => loadIntoForm(null)}
            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer"
          >
            <Plus className="w-3 h-3" /> 新建剧本
          </button>
        </div>
        <div className="divide-y divide-slate-100">
          {playbooks.map((pb) => (
            <div
              key={pb.id}
              onClick={() => loadIntoForm(pb)}
              className={`p-3.5 cursor-pointer transition-colors ${
                editingId === pb.id ? 'bg-indigo-50/70 border-l-4 border-l-indigo-600' : 'hover:bg-slate-50'
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-bold text-slate-900">{pb.name}</span>
                <div className="flex items-center gap-1">
                  {pb.is_default && (
                    <span className="px-1.5 py-0.5 rounded bg-indigo-100 text-indigo-700 text-[10px] font-bold">默认</span>
                  )}
                  <span
                    className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                      pb.enabled ? 'bg-emerald-50 text-emerald-700' : 'bg-slate-100 text-slate-400'
                    }`}
                  >
                    {pb.enabled ? '启用' : '停用'}
                  </span>
                </div>
              </div>
              <p className="text-[11px] text-slate-500 mt-1 line-clamp-2">{pb.description}</p>
              <div className="mt-2 flex items-center justify-between text-[10px] text-slate-400">
                <span>负责人：{pb.commander_name} · SLA {pb.sla_hours}h · {pb.steps_json.length} 个节点</span>
                {!pb.is_default && (
                  <button
                    type="button"
                    onClick={async (e) => {
                      e.stopPropagation();
                      await deleteSoarPlaybook(pb.id);
                      await onReload();
                      onNotify(`已删除剧本「${pb.name}」`);
                    }}
                    className="text-slate-400 hover:text-rose-600 cursor-pointer"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Right Visual Step Editor */}
      <form
        onSubmit={handleSave}
        className="xl:col-span-8 bg-white rounded-xl border border-slate-200/80 p-5 shadow-2xs space-y-4"
      >
        <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-100">
          <div>
            <h3 className="text-sm font-bold text-slate-900">
              {editingId ? '编辑应急编排流程' : '新建应急编排流程'}
            </h3>
            <p className="text-[11px] text-slate-400">
              每个节点均支持按角色（一线/二线/产研/业务运维/业务开发）或指定具体人员执行，支持真实派单、群Webhook @提醒与外部接口回调
            </p>
          </div>
          <button
            disabled={saving}
            type="submit"
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold cursor-pointer disabled:opacity-50"
          >
            <Save className="w-3.5 h-3.5" /> {saving ? '保存中...' : '保存编排配置'}
          </button>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div>
            <label className="block font-semibold text-slate-700 mb-1">剧本名称 *</label>
            <input
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="w-full px-3 py-1.5 border border-slate-200 rounded-lg"
            />
          </div>
          <div>
            <label className="block font-semibold text-slate-700 mb-1">默认应急负责人（来自人员配置）</label>
            <select
              value={commanderName}
              onChange={(e) => setCommanderName(e.target.value)}
              className="w-full px-3 py-1.5 border border-slate-200 rounded-lg bg-white"
            >
              <option value="admin">admin</option>
              {responders.map((r) => (
                <option key={r.id} value={r.name}>
                  {r.name} ({r.role} · {r.business_unit})
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="block font-semibold text-slate-700 mb-1">默认SLA处置时限（小时）</label>
            <input
              type="number"
              min={1}
              max={720}
              value={slaHours}
              onChange={(e) => setSlaHours(Number(e.target.value))}
              className="w-full px-3 py-1.5 border border-slate-200 rounded-lg font-mono"
            />
          </div>
          <div className="flex items-end gap-4 pb-1.5">
            <label className="inline-flex items-center gap-1.5 cursor-pointer font-medium text-slate-700">
              <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
              启用该剧本
            </label>
            <label className="inline-flex items-center gap-1.5 cursor-pointer font-medium text-slate-700">
              <input type="checkbox" checked={isDefault} onChange={(e) => setIsDefault(e.target.checked)} />
              设为立案默认剧本
            </label>
          </div>
          <div className="sm:col-span-2">
            <label className="block font-semibold text-slate-700 mb-1">流程说明</label>
            <input
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              className="w-full px-3 py-1.5 border border-slate-200 rounded-lg"
            />
          </div>
        </div>

        {/* Orchestration Steps */}
        <div className="space-y-2.5 pt-2 border-t border-slate-100">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-bold text-slate-800">编排执行节点（按顺序真实执行）</span>
            <div className="flex flex-wrap gap-1.5">
              {STEP_TYPE_OPTIONS.map((opt) => (
                <button
                  key={opt.type}
                  type="button"
                  onClick={() => addStep(opt.type)}
                  className="inline-flex items-center gap-1 px-2 py-1 rounded-md border border-slate-200 bg-slate-50 hover:bg-indigo-50 hover:border-indigo-300 text-[11px] font-semibold text-slate-700 cursor-pointer"
                >
                  <Plus className="w-3 h-3" /> {opt.label}
                </button>
              ))}
            </div>
          </div>

          <div className="space-y-3">
            {steps.map((st, idx) => {
              const stepRole = st.target_role || '';
              const selectedAssignees = Array.isArray(st.assignees) ? st.assignees : [];
              const roleMatchedResponders = stepRole
                ? responders.filter((r) => r.role === stepRole)
                : responders;
              const candidateResponders =
                roleMatchedResponders.length > 0 ? roleMatchedResponders : responders;

              return (
                <div
                  key={st.id}
                  className={`p-3.5 rounded-xl border space-y-2.5 ${
                    st.enabled
                      ? 'border-slate-200 bg-slate-50/50'
                      : 'border-dashed border-slate-200 bg-slate-50/20 opacity-65'
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2 flex-1 min-w-[200px]">
                      <span className="w-5 h-5 rounded-full bg-indigo-600 text-white font-mono text-[10px] font-bold flex items-center justify-center shrink-0">
                        {idx + 1}
                      </span>
                      <input
                        value={st.name}
                        onChange={(e) => updateStep(idx, { name: e.target.value })}
                        className="flex-1 px-2.5 py-1 border border-slate-200 rounded-md bg-white font-semibold text-slate-800"
                      />
                      <span className="px-2 py-0.5 rounded bg-slate-200/70 text-slate-700 text-[10px] font-semibold shrink-0">
                        {STEP_TYPE_LABELS[st.type] || st.type}
                      </span>
                    </div>
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        disabled={idx === 0}
                        onClick={() => moveStep(idx, -1)}
                        title="上移节点"
                        className="p-1 rounded border border-slate-200 bg-white text-slate-500 hover:text-indigo-600 disabled:opacity-30 cursor-pointer"
                      >
                        <ArrowUp className="w-3 h-3" />
                      </button>
                      <button
                        type="button"
                        disabled={idx === steps.length - 1}
                        onClick={() => moveStep(idx, 1)}
                        title="下移节点"
                        className="p-1 rounded border border-slate-200 bg-white text-slate-500 hover:text-indigo-600 disabled:opacity-30 cursor-pointer"
                      >
                        <ArrowDown className="w-3 h-3" />
                      </button>
                      <label className="inline-flex items-center gap-1 cursor-pointer text-[11px] text-slate-600 ml-1">
                        <input
                          type="checkbox"
                          checked={st.enabled}
                          onChange={(e) => updateStep(idx, { enabled: e.target.checked })}
                        />
                        启用
                      </label>
                      <button
                        type="button"
                        onClick={() => setSteps((prev) => prev.filter((_, i) => i !== idx))}
                        className="text-slate-400 hover:text-rose-600 cursor-pointer ml-1"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>

                  {/* Role & Specific Assignee Selector (Available on EVERY step) */}
                  <div className="p-2.5 rounded-lg bg-white border border-slate-200/80 space-y-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="inline-flex items-center gap-1 text-[11px] font-semibold text-slate-700 shrink-0">
                        <UserCheck className="w-3.5 h-3.5 text-indigo-600" /> 执行角色：
                      </span>
                      <select
                        value={stepRole}
                        onChange={(e) =>
                          updateStep(idx, { target_role: e.target.value, assignees: [] })
                        }
                        className="px-2.5 py-1 border border-slate-200 rounded-md bg-slate-50 text-[11px] font-semibold text-slate-800"
                      >
                        <option value="">不限角色（按业务线自动匹配）</option>
                        {allRoleOptions.map((role) => (
                          <option key={role} value={role}>
                            {role}
                          </option>
                        ))}
                      </select>
                      <span className="text-[10px] text-slate-400">
                        {selectedAssignees.length > 0
                          ? `已指定 ${selectedAssignees.length} 人：${selectedAssignees.join('、')}`
                          : stepRole
                          ? `留空则自动派给「${stepRole}」当前值班人（${
                              roleMatchedResponders.filter((r) => r.on_call).map((r) => r.name).join('、') ||
                              roleMatchedResponders.map((r) => r.name).join('、') ||
                              '待在人员库添加'
                            }）`
                          : '留空则按命中资产的业务线值班表自动分配'}
                      </span>
                    </div>

                    {candidateResponders.length > 0 && (
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="text-[10px] text-slate-400">指定具体人（可选）：</span>
                        {candidateResponders.map((r) => {
                          const checked = selectedAssignees.includes(r.name);
                          return (
                            <button
                              key={r.id}
                              type="button"
                              onClick={() => toggleStepAssignee(idx, r.name)}
                              className={`px-2 py-0.5 rounded-full text-[10px] font-medium border transition-colors cursor-pointer ${
                                checked
                                  ? 'bg-indigo-600 text-white border-indigo-600'
                                  : 'bg-slate-50 text-slate-700 border-slate-200 hover:border-indigo-300'
                              }`}
                            >
                              {r.name}
                              <span className={`ml-1 ${checked ? 'text-indigo-100' : 'text-slate-400'}`}>
                                {r.role}
                              </span>
                            </button>
                          );
                        })}
                        {selectedAssignees.length > 0 && (
                          <button
                            type="button"
                            onClick={() => updateStep(idx, { assignees: [] })}
                            className="text-[10px] text-slate-400 hover:text-rose-600 underline cursor-pointer ml-1"
                          >
                            清空指定
                          </button>
                        )}
                      </div>
                    )}
                  </div>

                  {st.type === 'role_assign' && (
                    <div className="pt-0.5">
                      <input
                        value={st.config?.task_note || ''}
                        onChange={(e) => updateStepConfig(idx, 'task_note', e.target.value)}
                        placeholder="派单任务说明（例如：请一线值班15分钟内确认日志 / 请业务开发评估补丁升级）"
                        className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white text-[11px]"
                      />
                    </div>
                  )}

                  {st.type === 'im_webhook' && (
                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 pt-0.5">
                      <select
                        value={st.config?.platform || 'feishu'}
                        onChange={(e) => updateStepConfig(idx, 'platform', e.target.value)}
                        className="px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white"
                      >
                        <option value="feishu">飞书群机器人 (Card 2.0)</option>
                        <option value="dingtalk">钉钉群机器人 (ActionCard)</option>
                        <option value="wecom">企业微信群机器人</option>
                      </select>
                      <input
                        value={st.config?.webhook_url || ''}
                        onChange={(e) => updateStepConfig(idx, 'webhook_url', e.target.value)}
                        placeholder="真实群Webhook URL (https://...)"
                        className="sm:col-span-2 px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white font-mono"
                      />
                      <input
                        value={st.config?.secret || ''}
                        onChange={(e) => updateStepConfig(idx, 'secret', e.target.value)}
                        placeholder="加签密钥 Secret（可选，支持钉钉/飞书HMAC加签）"
                        className="sm:col-span-2 px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white font-mono"
                      />
                      <label className="inline-flex items-center gap-1.5 text-[11px] text-slate-600 cursor-pointer px-1">
                        <input
                          type="checkbox"
                          checked={Boolean(st.config?.mention_all ?? false)}
                          onChange={(e) => updateStepConfig(idx, 'mention_all', e.target.checked)}
                        />
                        同时 @所有人
                      </label>
                    </div>
                  )}

                  {st.type === 'http_callback' && (
                    <div className="space-y-2 pt-0.5">
                      <div className="grid grid-cols-1 sm:grid-cols-4 gap-2">
                        <select
                          value={st.config?.method || 'POST'}
                          onChange={(e) => updateStepConfig(idx, 'method', e.target.value)}
                          className="px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white font-mono font-bold"
                        >
                          <option value="POST">POST</option>
                          <option value="PUT">PUT</option>
                          <option value="PATCH">PATCH</option>
                          <option value="GET">GET</option>
                        </select>
                        <input
                          value={st.config?.url || ''}
                          onChange={(e) => updateStepConfig(idx, 'url', e.target.value)}
                          placeholder="外部接口URL（如 Jira / ITSM / WAF API）"
                          className="sm:col-span-3 px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white font-mono"
                        />
                      </div>
                      <textarea
                        rows={2}
                        value={st.config?.body_template || ''}
                        onChange={(e) => updateStepConfig(idx, 'body_template', e.target.value)}
                        placeholder='支持 {{incident_no}} {{cve_id}} {{severity}} {{title}} {{commander}} {{target_role}} {{assignees}} {{assignee_phones}} {{assignee_emails}}'
                        className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white font-mono text-[11px]"
                      />
                    </div>
                  )}

                  {st.type === 'asset_match' && (
                    <label className="inline-flex items-center gap-1.5 text-[11px] text-slate-600 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={Boolean(st.config?.auto_assign_on_call ?? true)}
                        onChange={(e) => updateStepConfig(idx, 'auto_assign_on_call', e.target.checked)}
                      />
                      优先按上方选定角色/人员与业务线值班表自动指派命中工单
                    </label>
                  )}

                  {st.type === 'edr_scan_fix' && (
                    <label className="inline-flex items-center gap-1.5 text-[11px] text-slate-600 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={Boolean(st.config?.auto_fix ?? false)}
                        onChange={(e) => updateStepConfig(idx, 'auto_fix', e.target.checked)}
                      />
                      扫描命中可修复软件包漏洞时，自动调用已启用的 Ansible SSH 连接器执行 yum/dnf/apt 一键修复
                    </label>
                  )}

                  {st.type === 'ai_rule_bind' && (
                    <label className="inline-flex items-center gap-1.5 text-[11px] text-slate-600 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={Boolean(st.config?.apply_waf_patch ?? true)}
                        onChange={(e) => updateStepConfig(idx, 'apply_waf_patch', e.target.checked)}
                      />
                      若已存在WAF虚拟补丁规则，自动将待处理工单流转为「WAF虚拟补丁已防护」
                    </label>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      </form>
    </div>
  );
};

interface ResponderManagerProps {
  responders: SoarResponder[];
  onReload: () => Promise<void>;
  onNotify: (msg: string) => void;
}

export const SoarResponderManager: React.FC<ResponderManagerProps> = ({
  responders,
  onReload,
  onNotify,
}) => {
  const [form, setForm] = useState({
    name: '',
    role: '一线值班',
    business_unit: '互联网接入区',
    phone: '',
    email: '',
    im_user_id: '',
    on_call: true,
  });

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await createSoarResponder(form);
      setForm({
        name: '',
        role: '一线值班',
        business_unit: '互联网接入区',
        phone: '',
        email: '',
        im_user_id: '',
        on_call: true,
      });
      await onReload();
      onNotify(`已新增应急值班人员「${form.name}」(${form.role})`);
    } catch (err: any) {
      onNotify(`新增人员失败：${err?.message}`);
    }
  };

  return (
    <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 text-xs">
      <form
        onSubmit={handleSubmit}
        className="xl:col-span-4 bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-3"
      >
        <h3 className="font-bold text-slate-900 text-sm flex items-center gap-1.5">
          <UserPlus className="w-4 h-4 text-indigo-600" /> 新增应急响应人员
        </h3>
        <p className="text-[11px] text-slate-400">
          按实际团队角色维护一线值班、二线安全、产研、业务运维、业务开发等成员，编排节点可按角色自动匹配或在群消息中精确 @提醒。
        </p>

        {/* Quick Role Preset Pills */}
        <div className="flex flex-wrap gap-1">
          {STANDARD_ROLES.map((r) => (
            <button
              key={r}
              type="button"
              onClick={() => setForm((prev) => ({ ...prev, role: r }))}
              className={`px-2 py-0.5 rounded-full text-[10px] font-semibold border cursor-pointer ${
                form.role === r
                  ? 'bg-indigo-600 text-white border-indigo-600'
                  : 'bg-slate-50 text-slate-600 border-slate-200 hover:border-indigo-300'
              }`}
            >
              {r}
            </button>
          ))}
        </div>

        <div className="grid grid-cols-2 gap-2">
          <input
            required
            value={form.name}
            onChange={(e) => setForm({ ...form, name: e.target.value })}
            placeholder="姓名 *"
            className="px-2.5 py-1.5 border border-slate-200 rounded-lg"
          />
          <input
            required
            value={form.role}
            onChange={(e) => setForm({ ...form, role: e.target.value })}
            placeholder="岗位/角色（可自定义）*"
            className="px-2.5 py-1.5 border border-slate-200 rounded-lg"
          />
          <input
            required
            value={form.business_unit}
            onChange={(e) => setForm({ ...form, business_unit: e.target.value })}
            placeholder="负责业务线 *"
            className="px-2.5 py-1.5 border border-slate-200 rounded-lg"
          />
          <input
            value={form.phone}
            onChange={(e) => setForm({ ...form, phone: e.target.value })}
            placeholder="联系电话（钉钉@用）"
            className="px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
          />
          <input
            value={form.email}
            onChange={(e) => setForm({ ...form, email: e.target.value })}
            placeholder="企业邮箱"
            className="px-2.5 py-1.5 border border-slate-200 rounded-lg"
          />
          <input
            value={form.im_user_id}
            onChange={(e) => setForm({ ...form, im_user_id: e.target.value })}
            placeholder="飞书/钉钉/企微 UserID"
            className="px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
          />
        </div>
        <label className="flex items-center gap-2 text-slate-700 cursor-pointer">
          <input
            type="checkbox"
            checked={form.on_call}
            onChange={(e) => setForm({ ...form, on_call: e.target.checked })}
          />
          当前处于应急值班状态（自动接收该角色/业务线派单）
        </label>
        <button
          type="submit"
          className="w-full py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold cursor-pointer"
        >
          保存至应急人员通讯录
        </button>
      </form>

      <div className="xl:col-span-8 bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-100 font-bold text-slate-800 flex items-center gap-1.5">
          <Users className="w-4 h-4 text-indigo-600" /> 应急响应与值班人员清单 ({responders.length})
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left">
            <thead className="bg-slate-50 text-slate-500 border-b border-slate-100">
              <tr>
                <th className="py-2.5 px-3">姓名 / 角色</th>
                <th className="py-2.5 px-3">负责业务线</th>
                <th className="py-2.5 px-3">联系方式 / IM ID</th>
                <th className="py-2.5 px-3">值班状态</th>
                <th className="py-2.5 px-3 text-right">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {responders.map((r) => (
                <tr key={r.id} className="hover:bg-slate-50/70">
                  <td className="py-2.5 px-3">
                    <div className="font-bold text-slate-900">{r.name}</div>
                    <span className="inline-block mt-0.5 px-1.5 py-0.5 rounded bg-indigo-50 text-indigo-700 text-[10px] font-semibold">
                      {r.role}
                    </span>
                  </td>
                  <td className="py-2.5 px-3 text-slate-700">{r.business_unit}</td>
                  <td className="py-2.5 px-3 font-mono text-[11px] text-slate-600">
                    <div>{r.phone || '-'} · {r.email || '-'}</div>
                    {r.im_user_id && <div className="text-[10px] text-indigo-600">IM: {r.im_user_id}</div>}
                  </td>
                  <td className="py-2.5 px-3">
                    {r.on_call ? (
                      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 font-bold text-[10px]">
                        <CheckCircle2 className="w-3 h-3" /> 值班中
                      </span>
                    ) : (
                      <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-400 text-[10px]">非值班</span>
                    )}
                  </td>
                  <td className="py-2.5 px-3 text-right">
                    <button
                      type="button"
                      onClick={async () => {
                        await deleteSoarResponder(r.id);
                        await onReload();
                        onNotify(`已移除人员「${r.name}」`);
                      }}
                      className="text-slate-400 hover:text-rose-600 cursor-pointer"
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
  );
};
