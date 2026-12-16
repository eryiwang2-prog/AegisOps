import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Search } from "lucide-react";
import { CATALOG_RULE_IDS } from "../catalogRules";
import { catalogMcp } from "../catalog";
import { DAC_PROMPT_TEMPLATES, DETECTIONS, MODEL_CATALOG, USAGE_RULE_IDS } from "../data";
import { HOST_RULE_IDS } from "../hostRules";
import {
  RISK_ASSET_TYPES,
  RISK_EVENT_TYPES,
  RISK_LEVELS,
  RISK_SUBJECTS,
  hydrateRisk,
  patchDraft,
  type RiskDraft,
} from "../riskRuleMeta";
import { detectionStage, windowLabel, WINDOW_OPTIONS } from "../detectionEngine";
import { PIPELINE_RULE_IDS } from "../staticRules";
import DetectionModels from "./DetectionModels";
import { schemaBySource } from "../sourceCatalog";
import { detectionOn, useApp } from "../state";
import type { RiskLevel, RiskSubject } from "../types";
import { Btn, Chip, PageHeader } from "../ui";

type Filter = "全部" | "已启用" | "已停用" | "降噪在用" | "用量" | "主机" | "场景";
type Pane = "intake" | "rule";
type Dimension = "static" | "model";

const fieldClass = "w-full border border-line bg-panel px-2.5 py-1.5 text-[13px] text-ink";
const areaClass = `${fieldClass} resize-y leading-5`;

/**
 * Rewrites the `detect()` docstring from the intake form. This is the one part of
 * the published rule the form genuinely owns; the matching logic stays hand-written.
 */
function syncDocstring(code: string, draft: RiskDraft) {
  const lines = code.split("\n");
  const defIdx = lines.findIndex((l) => /^def detect\(/.test(l));
  if (defIdx < 0) return code;
  let end = defIdx + 1;
  const opener = lines[end]?.trim() ?? "";
  if (opener.startsWith('"""')) {
    if (opener.length > 3 && opener.endsWith('"""')) {
      end += 1;
    } else {
      let close = end + 1;
      while (close < lines.length && !lines[close].includes('"""')) close += 1;
      end = close + 1;
    }
  }
  const level = RISK_LEVELS.find((lv) => lv.id === draft.riskLevel)?.label ?? draft.riskLevel;
  const subject = RISK_SUBJECTS.find((s) => s.id === draft.subject)?.label ?? draft.subject;
  const doc = [
    '    """',
    `    ${draft.name}`,
    `    等级 ${level} · 规则分 ${draft.score} · 主体 ${subject} · 最大 ${draft.maxRows} 行`,
    `    从哪里查：${draft.sourceQuery}`,
    `    怎么判断：${draft.judge}`,
    `    输出什么证据：${draft.evidence}`,
    '    """',
  ];
  return [...lines.slice(0, defIdx + 1), ...doc, ...lines.slice(end)].join("\n");
}

function compileNote(tests: string, status: "prod" | "canary" | "rollback") {
  const passed = tests.match(/(\d+)\s+passed/);
  const skip = tests.includes("skip");
  const n = passed?.[1];
  const testBit = skip ? tests : n ? `${n}/${n}` : tests;
  const ready =
    status === "rollback" ? "回滚后待复测" : status === "prod" ? "可保持生产" : "可进金丝雀";
  return `已编译 detect(event, graph, tenant) · 单测 ${testBit} · ${ready}`;
}

function statusLabel(status: "prod" | "canary" | "rollback") {
  return status === "rollback" ? "已回滚" : status === "canary" ? "金丝雀" : "生产";
}

function Field({
  label,
  required,
  children,
  className = "",
  action,
}: {
  label: string;
  required?: boolean;
  children: ReactNode;
  className?: string;
  action?: ReactNode;
}) {
  return (
    <div className={`block min-w-0 ${className}`}>
      <div className="mb-1 flex items-center justify-between gap-2">
        <span className="inline-flex items-center gap-0.5 text-[12px] text-mute">
          {required ? <span className="text-crit">*</span> : null}
          {label}
        </span>
        {action}
      </div>
      {children}
    </div>
  );
}

function TagSelect({
  value,
  options,
  onChange,
  collapseAfter = 2,
}: {
  value: string[];
  options: string[];
  onChange: (next: string[]) => void;
  collapseAfter?: number;
}) {
  const [open, setOpen] = useState(false);
  const shown = open ? value : value.slice(0, collapseAfter);
  const hidden = open ? 0 : Math.max(0, value.length - collapseAfter);
  const available = options.filter((opt) => !value.includes(opt));

  return (
    <div className="flex min-h-[38px] flex-wrap items-center gap-1 border border-line bg-panel px-1.5 py-1">
      {shown.map((tag) => (
        <span key={tag} className="inline-flex items-center gap-1 rounded bg-selected px-1.5 py-0.5 text-[12px] text-primary">
          {tag}
          <button
            type="button"
            className="text-mute hover:text-ink"
            aria-label={`移除 ${tag}`}
            onClick={() => onChange(value.filter((item) => item !== tag))}
          >
            ×
          </button>
        </span>
      ))}
      {hidden > 0 ? (
        <button type="button" className="rounded bg-panel-2 px-1.5 py-0.5 text-[12px] text-mute hover:text-ink" onClick={() => setOpen(true)}>
          +{hidden}
        </button>
      ) : null}
      {available.length > 0 ? (
        <select
          className="min-w-[4.5rem] border-0 bg-transparent py-0.5 text-[12px] text-mute"
          value=""
          onChange={(e) => {
            const next = e.target.value;
            if (!next) return;
            onChange([...value, next]);
            e.target.value = "";
          }}
        >
          <option value="">添加</option>
          {available.map((opt) => (
            <option key={opt} value={opt}>
              {opt}
            </option>
          ))}
        </select>
      ) : open && value.length > collapseAfter ? (
        <button type="button" className="text-[11px] text-mute hover:text-ink" onClick={() => setOpen(false)}>
          收起
        </button>
      ) : null}
    </div>
  );
}

function EnableSwitch({ on, onChange }: { on: boolean; onChange: (next: boolean) => void }) {
  return (
    <div className="flex items-center gap-2 text-[12px]">
      <span className="text-mute">状态</span>
      <span className={on ? "text-dim" : "text-ink"}>停用</span>
      <button
        type="button"
        role="switch"
        aria-checked={on}
        aria-label="启用规则"
        onClick={() => onChange(!on)}
        className={`relative h-5 w-9 rounded-full transition-colors ${on ? "bg-primary" : "bg-[#dadce0]"}`}
      >
        <span
          className={`absolute top-0.5 h-4 w-4 rounded-full bg-white shadow transition-[left] ${on ? "left-[18px]" : "left-0.5"}`}
        />
      </button>
      <span className={on ? "text-ink" : "text-dim"}>启用</span>
    </div>
  );
}

function logicKeys(fields: string, code: string, judge: string) {
  const keys = new Set<string>();
  for (const part of fields.split(/[,，]/)) {
    const token = part.trim();
    if (token) keys.add(token);
  }
  const blob = `${code}\n${judge}`;
  for (const match of blob.matchAll(
    /\b(?:event|dns|graph|tenant|ueba|iam|itsm|hr|acl|meter|base|seq|cal|geo|dlp|token|edr|allow|cmdb|win|sess)\.([A-Za-z_][\w]*)/g,
  )) {
    keys.add(match[1]);
  }
  return [...keys];
}

function keyHits(field: string, keys: string[]) {
  const compact = field.toLowerCase().replace(/[_\s.]/g, "");
  if (!compact) return false;
  return keys.some((key) => {
    const other = key.toLowerCase().replace(/[_\s.]/g, "");
    if (!other) return false;
    if (compact === other) return true;
    const [short, long] = compact.length <= other.length ? [compact, other] : [other, compact];
    if (short.length < 4) return false;
    return long.includes(short);
  });
}

function prettySample(raw: string) {
  const start = raw.indexOf("{");
  const end = raw.lastIndexOf("}");
  if (start < 0 || end <= start) return raw;
  try {
    const pretty = JSON.stringify(JSON.parse(raw.slice(start, end + 1)), null, 2);
    if (start === 0 && end === raw.trim().length - 1) return pretty;
    return `${raw.slice(0, start).trim()}\n${pretty}`;
  } catch {
    return raw;
  }
}

function SourceSamplePanel({
  sourceIds,
  fields,
  code,
  judge,
  servers,
}: {
  sourceIds: string[];
  fields: string;
  code: string;
  judge: string;
  servers: { id: string; name: string; scope: string }[];
}) {
  const keys = logicKeys(fields, code, judge);
  if (sourceIds.length === 0) {
    return <p className="mt-1.5 border border-line px-2.5 py-2 text-[12px] text-dim">先选择数据源，再对照样例。</p>;
  }
  return (
    <div className="mt-1.5 space-y-2">
      {keys.length > 0 ? (
        <p className="text-[11px] leading-5 text-dim">
          规则用到的字段：
          {keys.slice(0, 16).map((key) => (
            <span key={key} className="ml-1 rounded bg-selected px-1 py-px font-mono text-[11px] text-primary">
              {key}
            </span>
          ))}
          {keys.length > 16 ? <span className="ml-1 text-mute">+{keys.length - 16}</span> : null}
        </p>
      ) : null}
      {sourceIds.map((sid) => {
        const schema = schemaBySource(sid);
        const listed = servers.find((s) => s.id === sid);
        const name = listed?.name ?? sid;
        const format = schema?.format ?? "MCP";
        const sample = schema?.sample;
        const schemaFields = schema?.fields ?? [];
        const matched = schemaFields.filter((field) => keyHits(field, keys));
        return (
          <div key={sid} className="border border-line">
            <div className="flex flex-wrap items-baseline justify-between gap-2 border-b border-line bg-panel-2/50 px-2.5 py-1.5">
              <span className="text-[12px] text-ink">{name}</span>
              <span className="font-mono text-[11px] text-dim">
                {sid} · {format}
              </span>
            </div>
            {schemaFields.length > 0 ? (
              <div className="flex flex-wrap gap-1 px-2.5 py-1.5">
                {schemaFields.map((field) => {
                  const on = keyHits(field, keys);
                  return (
                    <span
                      key={field}
                      className={`rounded px-1.5 py-px text-[11px] ${
                        on ? "bg-selected font-mono text-primary" : "bg-panel-2 font-mono text-mute"
                      }`}
                      title={on ? "出现在必取字段或 detect() 中" : "源字段契约"}
                    >
                      {field}
                    </span>
                  );
                })}
              </div>
            ) : (
              <p className="px-2.5 py-1.5 text-[12px] text-dim">
                {listed?.scope ?? "该源按 MCP 工具返回最小化字段。"}
              </p>
            )}
            {matched.length > 0 ? (
              <p className="px-2.5 pb-1 text-[11px] text-ok">与规则对应：{matched.join("、")}</p>
            ) : schemaFields.length > 0 ? (
              <p className="px-2.5 pb-1 text-[11px] text-dim">样例字段未直接出现在 detect() 名里，对照必取字段与原始键名。</p>
            ) : null}
            <pre className="max-h-[220px] overflow-auto border-t border-line bg-code p-2.5 font-mono text-[11px] leading-5">
              {sample ? prettySample(sample) : "该源无原始样例，按上方字段契约取元数据。"}
            </pre>
            {schema?.minimize?.length ? (
              <p className="border-t border-line px-2.5 py-1 text-[11px] text-dim">最小化：{schema.minimize.join(" · ")}</p>
            ) : null}
          </div>
        );
      })}
    </div>
  );
}

export default function DetectionCode() {
  const { state, dispatch } = useApp();
  const mcpServers = catalogMcp(state);
  const sourceOptions = mcpServers.map((s) => ({ id: s.id, name: s.name }));
  const sourceNames = sourceOptions.map((s) => s.name);
  const [id, setId] = useState(state.selectedRuleId);
  const seenRule = useRef(state.selectedRuleId);
  useEffect(() => {
    if (state.selectedRuleId === seenRule.current) return;
    seenRule.current = state.selectedRuleId;
    setId(state.selectedRuleId);
    setDimension("static");
    setPane("intake");
  }, [state.selectedRuleId]);
  const [pane, setPane] = useState<Pane>("intake");
  const [filter, setFilter] = useState<Filter>("全部");
  const [dimension, setDimension] = useState<Dimension>("static");
  const [q, setQ] = useState("");
  const [picked, setPicked] = useState<Set<string>>(() => new Set());
  /** Unsaved keystrokes only; anything saved lives in app state. */
  const [edits, setEdits] = useState<Record<string, RiskDraft>>({});
  const [codeEdits, setCodeEdits] = useState<Record<string, string>>({});
  const [notes, setNotes] = useState<Record<string, string>>({});
  const [sampleOpen, setSampleOpen] = useState(false);

  const rule = DETECTIONS.find((d) => d.id === id) ?? DETECTIONS[0];
  const drafts = useMemo(() => {
    const out: Record<string, RiskDraft> = {};
    for (const d of DETECTIONS) out[d.id] = state.riskDrafts[d.id] ?? hydrateRisk(d);
    return out;
  }, [state.riskDrafts]);
  const draft = edits[id] ?? drafts[id];
  const dirty = Boolean(edits[id]);
  const savedDraft = state.riskDrafts[id];
  const code = codeEdits[id] ?? state.ruleCode[id] ?? rule.code;
  const stage = detectionStage({ ...draft, code });
  const history = state.ruleHistory[id] ?? [];
  const liveVer = history[0]?.ver ?? rule.version;
  const enabled = detectionOn(state, rule.id);
  const onCount = DETECTIONS.filter((d) => detectionOn(state, d.id)).length;
  const offCount = DETECTIONS.length - onCount;
  const intakeReady = Boolean(
    draft.sourceQuery.trim() && draft.judge.trim() && draft.evidence.trim() && draft.sourceIds.length > 0,
  );

  const rows = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return DETECTIONS.filter((d) => {
      const on = detectionOn(state, d.id);
      if (filter === "已启用" && !on) return false;
      if (filter === "已停用" && on) return false;
      if (filter === "降噪在用" && !PIPELINE_RULE_IDS.includes(d.id)) return false;
      if (filter === "用量" && !USAGE_RULE_IDS.includes(d.id)) return false;
      if (filter === "主机" && !HOST_RULE_IDS.includes(d.id)) return false;
      if (filter === "场景" && !CATALOG_RULE_IDS.includes(d.id)) return false;
      if (!needle) return true;
      const meta = drafts[d.id];
      const hay = `${d.id} ${meta.name} ${meta.description}`.toLowerCase();
      return hay.includes(needle);
    });
  }, [filter, q, state.detectionOff, drafts]);

  const visibleIds = rows.map((d) => d.id);
  const selectedVisible = visibleIds.filter((rid) => picked.has(rid));
  const allVisiblePicked = visibleIds.length > 0 && selectedVisible.length === visibleIds.length;

  const selectRule = (next: string) => {
    setId(next);
    dispatch({ type: "open-rule", ruleId: next });
    setPane("intake");
  };

  const update = (patch: Partial<RiskDraft>) => {
    setEdits((prev) => ({ ...prev, [id]: patchDraft(prev[id] ?? draft, patch) }));
  };

  const togglePick = (ruleId: string) => {
    setPicked((prev) => {
      const next = new Set(prev);
      if (next.has(ruleId)) next.delete(ruleId);
      else next.add(ruleId);
      return next;
    });
  };

  const toggleAllVisible = () => {
    setPicked((prev) => {
      if (allVisiblePicked) {
        const next = new Set(prev);
        for (const rid of visibleIds) next.delete(rid);
        return next;
      }
      const next = new Set(prev);
      for (const rid of visibleIds) next.add(rid);
      return next;
    });
  };

  const batch = (turnOn: boolean) => {
    const ids = rows.filter((d) => picked.has(d.id) && detectionOn(state, d.id) !== turnOn).map((d) => d.id);
    if (ids.length === 0) return;
    dispatch({ type: "set-detections", ids, enabled: turnOn });
  };

  const applyTemplate = (ruleId: string, prompt: string) => {
    setId(ruleId);
    setEdits((prev) => {
      const cur = prev[ruleId] ?? drafts[ruleId];
      if (!cur) return prev;
      // Templates describe the judgement, not the one-line summary.
      return { ...prev, [ruleId]: patchDraft(cur, { judge: prompt }) };
    });
    setPane("intake");
  };

  const discard = () =>
    setEdits((prev) => {
      const rest = { ...prev };
      delete rest[id];
      return rest;
    });

  const saveIntake = () => {
    if (!intakeReady) return;
    dispatch({ type: "save-risk-draft", id, draft });
    setEdits((prev) => {
      const next = { ...prev };
      delete next[id];
      return next;
    });
  };

  const publish = () => {
    if (!intakeReady) return;
    const next = syncDocstring(code, draft);
    dispatch({ type: "save-risk-draft", id, draft, code: next });
    setEdits((prev) => {
      const rest = { ...prev };
      delete rest[id];
      return rest;
    });
    setCodeEdits((prev) => {
      const rest = { ...prev };
      delete rest[id];
      return rest;
    });
    setNotes((prev) => ({
      ...prev,
      [id]: `${compileNote(rule.tests, rule.status)} · detect() 说明已按当前口径重写`,
    }));
    setPane("rule");
  };

  return (
    <div>
      <PageHeader
        kicker="分析"
        title="风险检测模型"
      />
      <div className="mb-3 flex flex-wrap gap-2">
        {(
          [
            ["static", `静态规则 ${DETECTIONS.length}`],
            ["model", `AI 模型 ${MODEL_CATALOG.length + 1}`],
          ] as const
        ).map(([key, label]) => (
          <button
            key={key}
            type="button"
            onClick={() => setDimension(key)}
            className={`rounded-lg border px-3 py-2 text-left text-[13px] ${
              dimension === key ? "border-primary bg-selected text-primary" : "border-line bg-panel"
            }`}
          >
            <div className="font-medium">{label}</div>
            <div className="mt-0.5 text-[12px] font-normal text-mute">
              {key === "static" ? "单条日志按字段出告警。次数在「从哪里查」里按源 count，判断只读 cnt。" : "只处理已经归并的意图。未配置推理地址时不调用模型。"}
            </div>
          </button>
        ))}
      </div>
      {dimension === "model" ? <DetectionModels /> : null}
      {dimension === "static" ? (
      <>
      <div className="mb-3 flex flex-wrap items-center gap-1.5">
        {(["全部", "已启用", "已停用", "降噪在用", "用量", "主机", "场景"] as const).map((k) => {
          const n =
            k === "全部"
              ? DETECTIONS.length
              : k === "已启用"
                ? onCount
                : k === "已停用"
                  ? offCount
                  : k === "降噪在用"
                    ? PIPELINE_RULE_IDS.length
                    : k === "用量"
                    ? USAGE_RULE_IDS.length
                    : k === "主机"
                      ? HOST_RULE_IDS.length
                      : CATALOG_RULE_IDS.length;
          return (
            <button
              key={k}
              type="button"
              onClick={() => setFilter(k)}
              className={`rounded-full border px-2.5 py-0.5 text-[12px] ${
                filter === k ? "border-primary bg-selected text-primary" : "border-line bg-panel text-ink hover:bg-hover"
              }`}
            >
              {k} {n}
            </button>
          );
        })}
      </div>
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-[280px_minmax(0,1fr)]">
        <div>
          <div className="mb-1.5 flex items-center justify-between text-[12px]">
            <span className="text-mute">规则总数</span>
            <span className="tabular-nums text-ink">{DETECTIONS.length}</span>
          </div>
          <div className="relative mb-1.5">
            <Search size={13} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-dim" />
            <input
              className="w-full border border-line bg-panel py-1.5 pl-7 pr-2 text-[12px]"
              placeholder="筛选规则名称 / 描述"
              value={q}
              onChange={(e) => setQ(e.target.value)}
            />
          </div>
          {q ? (
            <button type="button" className="mb-1.5 text-[12px] text-link hover:underline" onClick={() => setQ("")}>
              重置筛选
            </button>
          ) : null}
          <div className="mb-1.5 flex flex-wrap items-center gap-1.5">
            <label className="flex items-center gap-1.5 text-[12px]">
              <input type="checkbox" checked={allVisiblePicked} disabled={rows.length === 0} onChange={toggleAllVisible} />
              <span>{allVisiblePicked ? "取消全选" : "全选可见"}</span>
            </label>
            <span className="text-[11px] text-dim">已选 {selectedVisible.length}</span>
            <Btn disabled={selectedVisible.length === 0} onClick={() => batch(true)}>
              批量启用
            </Btn>
            <Btn tone="danger" disabled={selectedVisible.length === 0} onClick={() => batch(false)}>
              批量停用
            </Btn>
          </div>
          <div className="card max-h-[min(640px,70vh)] overflow-auto">
            {rows.length === 0 ? (
              <div className="px-3 py-8 text-center text-[12px] text-dim">没有符合条件的策略</div>
            ) : null}
            {rows.map((d) => {
              const on = detectionOn(state, d.id);
              const checked = picked.has(d.id);
              const row = drafts[d.id];
              const stage = detectionStage({
                code: d.code,
                judge: row.judge,
                sourceQuery: row.sourceQuery,
                subject: row.subject,
                windowSec: row.windowSec,
              });
              return (
                <div
                  key={d.id}
                  className={`flex items-start gap-2 border-b border-l-2 border-b-line px-2 py-2 last:border-b-0 ${
                    d.id === id ? "border-l-primary bg-selected" : "border-l-transparent hover:bg-hover"
                  } ${on ? "" : "opacity-60"}`}
                >
                  <input
                    className="mt-1"
                    type="checkbox"
                    checked={checked}
                    onChange={() => togglePick(d.id)}
                    onClick={(e) => e.stopPropagation()}
                    aria-label={`选择 ${row.name}`}
                  />
                  <button type="button" onClick={() => selectRule(d.id)} className="min-w-0 flex-1 text-left">
                    <div className="text-[13px]">
                      {row.name}
                      {USAGE_RULE_IDS.includes(d.id) ? (
                        <span className="ml-1.5 rounded-full bg-chip-warn-bg px-1.5 py-px text-[10px] text-chip-warn">用量</span>
                      ) : CATALOG_RULE_IDS.includes(d.id) ? (
                        <span className="ml-1.5 rounded-full bg-chip-info-bg px-1.5 py-px text-[10px] text-chip-info">场景</span>
                      ) : null}
                    </div>
                    <div className="mt-0.5 line-clamp-2 text-[11px] text-dim">{row.description}</div>
                    <div className="mt-0.5 text-[11px] text-dim">
                      <span className="text-ink">{stage.match}</span>
                      {PIPELINE_RULE_IDS.includes(d.id) ? " · 降噪在用" : ""} · {stage.aggregate} ·{" "}
                      {RISK_LEVELS.find((lv) => lv.id === row.riskLevel)?.label ?? row.riskLevel}
                      {d.maturity ? ` · ${d.maturity}` : ""} · {RISK_SUBJECTS.find((s) => s.id === row.subject)?.label ?? ""} ·{" "}
                      {state.ruleHistory[d.id]?.[0]?.ver ?? d.version} · {on ? statusLabel(d.status) : "已停用"}
                    </div>
                  </button>
                </div>
              );
            })}
          </div>
        </div>
        <div className="card px-4 py-3">
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div>
              <div className="text-[16px] font-semibold tracking-tight">编辑风险规则</div>
              <p className="mt-1 text-[12px] leading-5 text-mute">
                {rule.id} · {liveVer} · {statusLabel(rule.status)} · {rule.tests}
              </p>
              <p className="mt-1 text-[12px] text-mute">
                {stage.alert}，再{stage.aggregate}。
              </p>
              {dirty ? (
                <p className="mt-1 text-[12px] text-warn">有未保存的修改。</p>
              ) : savedDraft ? (
                <p className="mt-1 text-[12px] text-ok">已保存到规则库，审计中可查。</p>
              ) : null}
            </div>
            <div className="flex flex-col items-end gap-1.5">
            <EnableSwitch
              on={enabled}
              onChange={(next) => dispatch({ type: "set-detection", id: rule.id, enabled: next })}
            />
            {HOST_RULE_IDS.includes(rule.id) ? (
              <Btn onClick={() => dispatch({ type: "goto", page: "asset-risk" })}>查看分析</Btn>
            ) : null}
            </div>
          </div>

          <div className="mt-3 flex flex-wrap items-end justify-between gap-2 border-b border-line">
            <div className="flex gap-x-3 text-[12px]">
              {(
                [
                  ["intake", "排查口径"],
                  ["rule", "规则"],
                ] as const
              ).map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  className={`-mb-px border-b-2 pb-1.5 ${
                    pane === key ? "border-primary text-primary" : "border-transparent text-mute hover:text-ink"
                  }`}
                  onClick={() => setPane(key)}
                >
                  {label}
                </button>
              ))}
            </div>
            <div className="flex flex-wrap items-center gap-1.5 pb-1.5 text-[11px]">
              <span className="text-dim">模板</span>
              {DAC_PROMPT_TEMPLATES.map((t) => (
                <button
                  key={t.id}
                  type="button"
                  title="填入判断口径，不生成 Python"
                  className={`border px-1.5 py-0.5 ${
                    t.ruleId === id && draft.judge === t.prompt
                      ? "border-primary bg-selected text-primary"
                      : "border-line bg-panel text-mute hover:bg-hover hover:text-ink"
                  }`}
                  onClick={() => applyTemplate(t.ruleId, t.prompt)}
                >
                  {t.label}
                </button>
              ))}
            </div>
          </div>

          {pane === "intake" ? (
            <div className="mt-3 space-y-3">
              <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
                <Field label="规则名称" className="md:col-span-3">
                  <input className={fieldClass} value={draft.name} onChange={(e) => update({ name: e.target.value })} />
                </Field>
                <Field label="等级">
                  <select
                    className={fieldClass}
                    value={draft.riskLevel}
                    onChange={(e) => update({ riskLevel: e.target.value as RiskLevel })}
                  >
                    {RISK_LEVELS.map((lv) => (
                      <option key={lv.id} value={lv.id}>
                        {lv.label}
                      </option>
                    ))}
                  </select>
                </Field>
                <Field label="规则分（命中后为主体加权 0–100）">
                  <input
                    className={fieldClass}
                    type="number"
                    min={0}
                    max={100}
                    value={draft.score}
                    onChange={(e) =>
                      update({ score: Math.min(100, Math.max(0, Number(e.target.value) || 0)) })
                    }
                  />
                </Field>
                <Field label="风险主体">
                  <select
                    className={fieldClass}
                    value={draft.subject}
                    onChange={(e) => update({ subject: e.target.value as RiskSubject })}
                  >
                    {RISK_SUBJECTS.map((s) => (
                      <option key={s.id} value={s.id}>
                        {s.label}
                      </option>
                    ))}
                  </select>
                </Field>
                <Field label="资产类型" className="md:col-span-1">
                  <TagSelect
                    value={draft.assetTypes}
                    options={RISK_ASSET_TYPES}
                    onChange={(assetTypes) => update({ assetTypes })}
                    collapseAfter={2}
                  />
                </Field>
                <Field label="事件类型" className="md:col-span-2">
                  <TagSelect
                    value={draft.eventTypes}
                    options={RISK_EVENT_TYPES}
                    onChange={(eventTypes) => update({ eventTypes })}
                    collapseAfter={1}
                  />
                </Field>
                <Field label="时间窗口">
                  <select
                    className={fieldClass}
                    value={draft.windowSec || stage.windowSec}
                    onChange={(e) => update({ windowSec: Number(e.target.value) })}
                  >
                    {(WINDOW_OPTIONS.some((item) => item.sec === draft.windowSec)
                      ? WINDOW_OPTIONS
                      : [...WINDOW_OPTIONS, { sec: draft.windowSec || stage.windowSec, label: windowLabel(draft.windowSec || stage.windowSec) }]
                    ).map((item) => (
                      <option key={item.sec} value={item.sec}>
                        {item.label}
                      </option>
                    ))}
                  </select>
                </Field>
                <Field label="最大行数">
                  <input
                    className={fieldClass}
                    type="number"
                    min={1}
                    max={5000}
                    value={draft.maxRows}
                    onChange={(e) => update({ maxRows: Math.max(1, Number(e.target.value) || 1) })}
                  />
                </Field>
              </div>
              <Field label="规则描述">
                <textarea
                  className={`${areaClass} min-h-[72px]`}
                  value={draft.description}
                  onChange={(e) => update({ description: e.target.value })}
                />
              </Field>
              <Field
                label="数据源（限已接入的 MCP）"
                required
                action={
                  <button
                    type="button"
                    disabled={draft.sourceIds.length === 0}
                    title={draft.sourceIds.length === 0 ? "先选择数据源" : "用源字段契约和样例对照 detect()"}
                    onClick={() => setSampleOpen((open) => !open)}
                    className={`border px-1.5 py-0.5 text-[12px] ${
                      sampleOpen
                        ? "border-primary bg-selected text-primary"
                        : "border-line bg-panel text-mute hover:bg-hover hover:text-ink disabled:opacity-40"
                    }`}
                  >
                    {sampleOpen ? "收起数据样例" : "展示数据样例"}
                  </button>
                }
              >
                <TagSelect
                  value={draft.sourceIds.map(
                    (sid) => sourceOptions.find((s) => s.id === sid)?.name ?? sid,
                  )}
                  options={sourceNames}
                  onChange={(names) =>
                    update({
                      sourceIds: names.map((n) => sourceOptions.find((s) => s.name === n)?.id ?? n),
                    })
                  }
                  collapseAfter={3}
                />
                {sampleOpen ? (
                  <SourceSamplePanel
                    sourceIds={draft.sourceIds}
                    fields={draft.fields}
                    code={code}
                    judge={draft.judge}
                    servers={mcpServers}
                  />
                ) : null}
              </Field>
              <Field label="必取字段">
                <input
                  className={fieldClass}
                  value={draft.fields}
                  onChange={(e) => update({ fields: e.target.value })}
                />
              </Field>
              <Field label="从哪里查" required>
                <textarea
                  className={`${areaClass} min-h-[140px] font-mono text-[12px]`}
                  value={draft.sourceQuery}
                  onChange={(e) => update({ sourceQuery: e.target.value })}
                />
                <span className="mt-1 block text-[11px] text-dim">
                  {draft.sourceEdited
                    ? "已手工改写。计数留在查询里，判断只读 cnt。"
                    : "按每个数据源的查询语言自动生成 count。SLS 用 SPL，ES 用 SQL，ClickHouse 用 SQL，API 和 MCP 用聚合参数。日志没有进同一个湖。"}
                </span>
              </Field>
              <Field label="静态判断" required>
                <textarea
                  className={`${areaClass} min-h-[88px]`}
                  value={draft.judge}
                  onChange={(e) => update({ judge: e.target.value })}
                />
                <span className="mt-1 block text-[11px] text-dim">只写对 cnt 的判断。不要在这里让模型逐条加总。</span>
              </Field>
              <Field label="输出什么证据" required>
                <textarea
                  className={`${areaClass} min-h-[72px]`}
                  value={draft.evidence}
                  onChange={(e) => update({ evidence: e.target.value })}
                />
              </Field>
              <div className="flex flex-wrap items-center justify-end gap-2 pt-1">
                {!intakeReady ? (
                  <span className="mr-auto text-[12px] text-warn">
                    需选择至少一个数据源，并补全从哪里查 / 怎么判断 / 输出什么证据。
                  </span>
                ) : null}
                {dirty ? (
                  <Btn onClick={discard} title="丢弃未保存的修改">
                    放弃修改
                  </Btn>
                ) : null}
                <Btn onClick={saveIntake} disabled={!intakeReady || !dirty}>
                  保存口径
                </Btn>
                <Btn
                  tone="primary"
                  onClick={publish}
                  disabled={!intakeReady}
                  title="把当前口径写进 detect() 的文档串，匹配逻辑仍由代码页维护"
                >
                  保存并同步 detect() 说明
                </Btn>
              </div>
            </div>
          ) : (
            <div className="mt-3">
              <div className="mb-1.5 flex items-center justify-between gap-2">
                <span className="text-[11px] text-dim">detect() 与数据源样例对照</span>
                <button
                  type="button"
                  disabled={draft.sourceIds.length === 0}
                  title={draft.sourceIds.length === 0 ? "先在排查口径里选择数据源" : "对照字段与样例分析匹配逻辑"}
                  onClick={() => setSampleOpen((open) => !open)}
                  className={`border px-1.5 py-0.5 text-[12px] ${
                    sampleOpen
                      ? "border-primary bg-selected text-primary"
                      : "border-line bg-panel text-mute hover:bg-hover hover:text-ink disabled:opacity-40"
                  }`}
                >
                  {sampleOpen ? "收起数据样例" : "展示数据样例"}
                </button>
              </div>
              <textarea
                className="min-h-[280px] w-full border border-line bg-code p-2.5 font-mono text-[12px] leading-5 text-ink"
                value={code}
                onChange={(e) => setCodeEdits((prev) => ({ ...prev, [id]: e.target.value }))}
                spellCheck={false}
              />
              {sampleOpen ? (
                <SourceSamplePanel
                  sourceIds={draft.sourceIds}
                  fields={draft.fields}
                  code={code}
                  judge={draft.judge}
                  servers={mcpServers}
                />
              ) : null}
              {notes[id] ? (
                <p className="mt-1.5 text-[12px] text-ok">{notes[id]}</p>
              ) : (
                <p className="mt-1.5 text-[11px] text-dim">
                  发布形态为 detect()。等级取自代码里的 severity；排查口径页的「同步 detect() 说明」只重写文档串。
                </p>
              )}
              {codeEdits[id] ? (
                <div className="mt-2 flex justify-end">
                  <Btn
                    tone="primary"
                    onClick={() => {
                      dispatch({ type: "save-risk-draft", id, draft, code });
                      setCodeEdits((prev) => {
                        const rest = { ...prev };
                        delete rest[id];
                        return rest;
                      });
                    }}
                  >
                    保存代码
                  </Btn>
                </div>
              ) : null}
            </div>
          )}

          <div className="mt-3">
            <div className="mb-1 text-[11px] text-dim">规则版本历史</div>
            {history.length === 0 ? (
              <p className="border border-line px-2.5 py-2 text-[12px] text-dim">尚无版本记录。</p>
            ) : (
              <ul className="border border-line text-[12px]">
                {history.map((h, i) => {
                  const canRestore = Boolean(h.code || h.draft);
                  return (
                    <li
                      key={`${h.ver}-${h.when}-${i}`}
                      className="border-b border-line px-2.5 py-1.5 last:border-0"
                    >
                      <div className="flex items-start justify-between gap-3">
                        <span>
                          <span className="font-mono text-mute">{h.ver}</span>
                          {i === 0 ? <span className="ml-1.5 text-[10px] text-ok">当前</span> : null}
                          <span className="ml-2">{h.what}</span>
                        </span>
                        <span className="shrink-0 text-right text-dim">
                          <span>
                            {h.when} · {h.tests}
                          </span>
                          {canRestore && i !== 0 ? (
                            <button
                              type="button"
                              className="ml-2 text-link hover:underline"
                              onClick={() => {
                                if (h.draft) {
                                  setEdits((prev) => ({ ...prev, [id]: { ...hydrateRisk(rule), ...h.draft } }));
                                }
                                if (h.code) {
                                  setCodeEdits((prev) => ({ ...prev, [id]: h.code as string }));
                                }
                                setNotes((prev) => ({
                                  ...prev,
                                  [id]: `已载入 ${h.ver}。保存后写入新版本。`,
                                }));
                              }}
                            >
                              载入
                            </button>
                          ) : null}
                        </span>
                      </div>
                      {h.replay ? (
                        <div className="mt-1.5 rounded-lg bg-panel-2 px-2 py-1.5 text-[11px]">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <Chip tone={h.replay.findings.length ? "crit" : "ok"}>
                              {h.replay.findings.length ? `命中 ${h.replay.findings.length}` : "空窗"}
                            </Chip>
                            <span>{h.replay.sourceId}</span>
                            <span className="font-mono text-dim">{h.replay.executor}</span>
                            <span className="text-dim">
                              扫描 {h.replay.scanned} 行 · {h.replay.elapsedMs}ms
                            </span>
                          </div>
                          <p className="mt-1 break-all font-mono text-dim">{h.replay.query}</p>
                          {h.replay.evidence[0] ? (
                            <p className="mt-1">
                              证据：{h.replay.evidence[0].src_ip} → {h.replay.evidence[0].host} · 1m 尝试{" "}
                              {h.replay.evidence[0].attempts_1m ?? h.replay.evidence[0].failures_15m} 次 /{" "}
                              {h.replay.evidence[0].distinct_accounts ?? 1} 账号 ·
                              {h.replay.evidence[0].success_after ? "随后成功" : "未成功"}
                            </p>
                          ) : null}
                          {h.baseline ? (
                            <p className="mt-1 text-chip-warn">
                              {h.baseline.source === "edr" ? "EDR SSH 实时基线" : "内置 EDR 基线样例（非生产读取）"}：
                              MaxAuthTries={h.baseline.maxAuthTries} · PermitRootLogin=
                              {h.baseline.permitRootLogin ? "yes" : "no"} · Fail2ban=
                              {h.baseline.fail2banEnabled ? "enabled" : "disabled"} · {h.baseline.actionId}
                            </p>
                          ) : null}
                        </div>
                      ) : null}
                    </li>
                  );
                })}
              </ul>
            )}
          </div>
        </div>
      </div>
      </>
      ) : null}
    </div>
  );
}
