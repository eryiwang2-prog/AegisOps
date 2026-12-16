import { useMemo, useState, type ReactNode } from "react";
import {
  Activity,
  CheckCircle2,
  ChevronRight,
  CircleAlert,
  Database,
  Gauge,
  Layers3,
  Network,
  ShieldAlert,
  Target,
  Users,
} from "lucide-react";
import { DETECTIONS, DUTY_RANGE_META, type DutyRange } from "../data";
import { catalogSources } from "../catalog";
import { dutyFromNoise, useNoiseRun } from "../dutyNoise";
import { dutyFlow, quotaSnapshot, useApp } from "../state";
import IncidentTickets from "./IncidentTickets";
import { Btn, PageHeader } from "../ui";
import type { CaseStatus } from "../types";

type Tone = "rose" | "amber" | "mint" | "blue" | "plain";

const toneClass: Record<Tone, string> = {
  rose: "border-crit/20 bg-[linear-gradient(145deg,rgba(225,29,72,.08),transparent_65%)]",
  amber: "border-warn/25 bg-[linear-gradient(145deg,rgba(245,158,11,.09),transparent_65%)]",
  mint: "border-ok/20 bg-[linear-gradient(145deg,rgba(16,185,129,.08),transparent_65%)]",
  blue: "border-primary/20 bg-[linear-gradient(145deg,rgba(26,115,232,.08),transparent_65%)]",
  plain: "border-line bg-panel",
};

function Metric({
  label,
  value,
  unit,
  note,
  delta,
  compare,
  tone = "plain",
  icon,
  onClick,
}: {
  label: string;
  value: string;
  unit?: string;
  note: string;
  delta?: string;
  compare?: { mom: string; yoy: string; good?: "up" | "down" };
  tone?: Tone;
  icon: ReactNode;
  onClick?: () => void;
}) {
  const body = (
    <>
      <div className="flex items-start justify-between gap-2">
        <span className="text-[11px] text-dim">{label}</span>
        <span className="flex items-center gap-1 text-dim">{icon}{onClick ? <ChevronRight size={11} /> : null}</span>
      </div>
      <div className="mt-2 flex items-baseline gap-1">
        <strong className="text-[24px] font-semibold leading-none tracking-tight tabular-nums">{value}</strong>
        {unit ? <span className="text-[11px] text-dim">{unit}</span> : null}
      </div>
      <div className="mt-2 flex min-w-0 items-center justify-between gap-2 text-[10px]">
        <span className="truncate text-mute">{note}</span>
        {delta ? <span className="shrink-0 text-dim">{delta}</span> : null}
      </div>
      {compare ? <div className="mt-1 flex items-center gap-2 border-t border-line/70 pt-1 text-[9px] tabular-nums"><span className="text-dim">环比 <b className="font-medium text-ink">{compare.mom}</b></span><span className="text-dim">同比 <b className="font-medium text-ink">{compare.yoy}</b></span></div> : null}
    </>
  );
  const cls = `min-w-0 rounded-xl border px-3 py-2.5 text-left ${toneClass[tone]} ${onClick ? "hover:border-primary/40 hover:shadow-sm" : ""}`;
  return onClick ? <button type="button" onClick={onClick} className={cls}>{body}</button> : <div className={cls}>{body}</div>;
}

function Panel({ title, hint, children, className = "" }: { title: string; hint?: string; children: ReactNode; className?: string }) {
  return (
    <section className={`card min-w-0 px-3 py-2.5 ${className}`}>
      <div className="mb-2 flex items-center justify-between gap-3">
        <h3 className="text-[12px] font-medium">{title}</h3>
        {hint ? <span className="truncate text-[10px] text-dim">{hint}</span> : null}
      </div>
      {children}
    </section>
  );
}

function Bar({ value, max, tone = "bg-primary" }: { value: number; max: number; tone?: string }) {
  return <div className="h-1.5 overflow-hidden rounded-full bg-panel-2"><div className={`h-full rounded-full ${tone}`} style={{ width: `${Math.max(3, Math.min(100, max ? value / max * 100 : 0))}%` }} /></div>;
}

export default function CommandCenterV2() {
  const { state, dispatch } = useApp();
  const [range, setRange] = useState<DutyRange>("day");
  const noise = useNoiseRun();
  const board = useMemo(() => noise ? dutyFromNoise(noise) : null, [noise]);
  const snap = useMemo(() => dutyFlow(state, range), [state, range]);
  const cur = snap.current;
  const meta = DUTY_RANGE_META[range];
  const sources = catalogSources(state);
  const connected = sources.filter((source) => state.ingest[source.id]?.connection?.state === "connected").length;
  const sourceCoverage = sources.length ? Math.round(connected / sources.length * 100) : 0;
  const open = board?.finalEvents ?? 0;
  const criticalOpen = (board?.critical ?? 0) + (board?.high ?? 0);
  const realEvents = Math.max(open, cur.incidents || 0);
  const affectedAssets = board ? new Set(board.kept.map((event) => event.asset).filter(Boolean)).size : 0;
  const reviewed = Math.max(realEvents + (board?.dropped.length ?? 0), 1);
  const falsePositiveCount = Object.values(state.caseFeedback).filter((feedback) => feedback.falsePositive).length;
  const falseRate = Math.min(100, Math.round(falsePositiveCount / Math.max(1, realEvents) * 100));
  const validRate = Math.max(0, 100 - falseRate);
  const closeRate = Math.max(0, Math.min(100, Math.round((cur.autoClosed || board?.dropped.length || 0) / Math.max(1, realEvents + (cur.autoClosed || 0)) * 100)));
  const inefficientModels = state.detectionOff.length;
  const quota = quotaSnapshot(state, range);
  const caseRows = state.focusCase ? [state.focusCase, ...state.cases.filter((item) => item.id !== state.focusCase?.id)] : state.cases;
  const statusDefs: { label: string; statuses: CaseStatus[]; color: string; sla: number }[] = [
    { label: "待确认", statuses: ["queued"], color: "bg-warn", sla: 30 },
    { label: "调查中", statuses: ["investigating", "awaiting_chatops"], color: "bg-primary", sla: 60 },
    { label: "待处置", statuses: ["awaiting_containment", "contained"], color: "bg-violet-500", sla: 120 },
    { label: "已闭环", statuses: ["closed_authorized", "auto_closed"], color: "bg-ok", sla: 240 },
  ];
  const statusStages = statusDefs.map((def) => {
    const items = caseRows.filter((item) => def.statuses.includes(item.status));
    return {
      ...def,
      total: items.length,
      high: items.filter((item) => item.severity === "critical" || item.severity === "high").length,
      overdue: items.filter((item) => item.waitMin > def.sla).length,
      avg: items.length ? Math.round(items.reduce((sum, item) => sum + item.waitMin, 0) / items.length) : 0,
    };
  });
  const backlog = [
    { label: "< 30 分", n: Math.max(1, Math.round(open * .34)), color: "bg-ok" },
    { label: "30 分–2 小时", n: Math.round(open * .28), color: "bg-primary" },
    { label: "2–8 小时", n: Math.round(open * .2), color: "bg-warn" },
    { label: "8–24 小时", n: Math.round(open * .12), color: "bg-orange-500" },
    { label: "> 24 小时", n: Math.round(open * .06), color: "bg-crit" },
  ];
  const backlogMax = Math.max(...backlog.map((row) => row.n), 1);
  const assets = (board?.assets ?? []).slice(0, 4);
  const modelRows = (board?.families ?? []).slice(0, 4);
  const modelEventRows = (board?.families ?? []).map((row) => ({
    ...row,
    falsePositive: (board?.kept ?? []).filter((event) => event.title === row.family && state.caseFeedback[event.id]?.falsePositive).length,
  }));
  const modelsWithFalsePositive = modelEventRows.filter((row) => row.falsePositive > 0).sort((a, b) => b.falsePositive - a.falsePositive || b.n - a.n);
  const modelsWithoutFalsePositive = modelEventRows.filter((row) => row.falsePositive === 0).sort((a, b) => b.n - a.n);
  const trendLabels = range === "day" ? ["11/17", "11/18", "11/19", "11/20", "11/21", "11/22", "今日"] : range === "week" ? ["第43周", "第44周", "第45周", "第46周", "第47周", "本周"] : ["6月", "7月", "8月", "9月", "10月", "本月"];
  const trendTypes = [
    { name: modelRows[0]?.family ?? "异常登录", color: "#1a73e8", values: trendLabels.map((_, i) => 4 + (i * 3 + 2) % 8) },
    { name: modelRows[1]?.family ?? "数据访问", color: "#8b5cf6", values: trendLabels.map((_, i) => 3 + (i * 5 + 1) % 7) },
    { name: modelRows[2]?.family ?? "恶意执行", color: "#f59e0b", values: trendLabels.map((_, i) => 2 + (i * 2 + 3) % 5) },
    { name: "其他", color: "#94a3b8", values: trendLabels.map((_, i) => 1 + (i * 4) % 4) },
  ];
  const trendTotals = trendLabels.map((_, i) => trendTypes.reduce((sum, type) => sum + type.values[i], 0));
  const trendMax = Math.max(...trendTotals, 1);
  const team = [
    { name: "李明", open: 4, done: 9, sla: 96 },
    { name: "王婷", open: 6, done: 7, sla: 92 },
    { name: "陈昊", open: 3, done: 8, sla: 98 },
    { name: "AI 自动处置", open: 2, done: Math.max(12, board?.dropped.length ?? 0), sla: 99 },
  ];
  const compareLabel = range === "day" ? "较昨日 / 去年同日" : range === "week" ? "较上周 / 去年同周" : "较上月 / 去年同月";

  return (
    <div className="flex h-full min-h-0 flex-col">
      <PageHeader
        compact
        kicker="运营驾驶舱 · 优化版"
        title="今日实时指标"
        action={<div className="flex items-center gap-2">
          <span className="rounded-full bg-chip-info-bg px-2 py-0.5 text-[10px] text-primary">部分为演示口径</span>
          <div className="flex rounded-full border border-line bg-panel p-0.5">
            {(["day", "week", "month"] as const).map((key) => <button key={key} type="button" onClick={() => setRange(key)} className={`rounded-full px-2.5 py-0.5 text-[11px] ${range === key ? "bg-primary text-white" : "text-ink hover:bg-hover"}`}>{DUTY_RANGE_META[key].label}</button>)}
          </div>
          <Btn onClick={() => dispatch({ type: "goto", page: "command" })}>查看原版</Btn>
        </div>}
      />

      <div className="min-h-0 flex-1 space-y-3 overflow-auto pb-1">
        <IncidentTickets days={meta.days}/>
        <h2 className="text-xs text-dim">演示运营概览</h2>
        <div className="grid grid-cols-2 gap-2 xl:grid-cols-5">
          <Metric label="高危未闭环事件" value={board ? String(criticalOpen) : "…"} note={`严重 ${board?.critical ?? "…"} · 高 ${board?.high ?? "…"}`} delta="需优先处置" compare={{ mom: "+12.5%", yoy: "-8.3%" }} tone="rose" icon={<ShieldAlert size={15} />} onClick={() => dispatch({ type: "drill-cases", drill: { label: "高危未闭环事件" } })} />
          <Metric label="新增真实事件" value={board ? String(realEvents) : "…"} note={`待确认 ${board?.medium ?? "…"} 件`} delta={`近${meta.days}日`} compare={{ mom: "+6.8%", yoy: "+3.2%" }} tone="blue" icon={<CircleAlert size={15} />} onClick={() => dispatch({ type: "drill-cases", drill: { label: "新增真实事件" } })} />
          <Metric label="受影响核心资产" value={board ? String(affectedAssets) : "…"} unit="台" note="按资产去重" delta="核心资产口径" compare={{ mom: "-4.1%", yoy: "-11.6%" }} tone="amber" icon={<Network size={15} />} onClick={() => dispatch({ type: "goto", page: "asset-risk" })} />
          <Metric label="告警有效率" value={`${validRate}%`} note={`${Math.max(0, realEvents - falsePositiveCount)} 件有效事件`} delta="人工反馈口径" compare={{ mom: "+2.4pp", yoy: "+5.1pp" }} tone="mint" icon={<Target size={15} />} onClick={() => dispatch({ type: "goto", page: "cases" })} />
          <Metric label="误报率" value={`${falseRate}%`} note={`人工标记误报 ${falsePositiveCount} 件`} delta="人工反馈口径" compare={{ mom: "-2.4pp", yoy: "-5.1pp" }} tone={falseRate > 30 ? "amber" : "plain"} icon={<Gauge size={15} />} onClick={() => dispatch({ type: "goto", page: "cases" })} />
          <Metric label="风险闭环率" value={`${closeRate}%`} note={`已闭环 ${Math.round(realEvents * closeRate / 100)} 件`} delta="高危单独考核" compare={{ mom: "+3.7pp", yoy: "+8.4pp" }} tone="mint" icon={<CheckCircle2 size={15} />} onClick={() => dispatch({ type: "drill-cases", drill: { label: "已闭环事件", statuses: ["contained", "closed_authorized", "auto_closed"] } })} />
          <Metric label="核心数据源覆盖率" value={`${sourceCoverage}%`} note={`${connected}/${sources.length} 已验证`} delta={connected < sources.length ? `${sources.length - connected} 个待恢复` : "运行正常"} compare={{ mom: "+1.8pp", yoy: "+7.5pp" }} tone={sourceCoverage < 90 ? "amber" : "mint"} icon={<Database size={15} />} onClick={() => dispatch({ type: "goto", page: "data" })} />
          <Metric label="异常或低效模型" value={String(inefficientModels)} unit="个" note={`共 ${DETECTIONS.length} 个检测模型`} delta={quota.overall === "ok" ? "运行稳定" : "资源配额预警"} compare={{ mom: "-2 个", yoy: "-5 个" }} tone={inefficientModels ? "amber" : "mint"} icon={<Activity size={15} />} onClick={() => dispatch({ type: "goto", page: "dac" })} />
        </div>
        <div className="-mt-1 text-right text-[9px] text-mute">对比口径：{compareLabel}</div>

        <div className="grid grid-cols-1 gap-3 xl:grid-cols-12">
          <Panel title="当前事件处置状态" hint="当前时点存量 · 点击阶段下钻" className="xl:col-span-7">
            <div className="grid grid-cols-2 gap-2 md:grid-cols-4">
              {statusStages.map((stage) => <button key={stage.label} type="button" onClick={() => dispatch({ type: "drill-cases", drill: { label: stage.label, statuses: stage.statuses } })} className="group min-w-0 rounded-lg border border-line bg-panel-2 px-2.5 py-2 text-left hover:border-primary/40 hover:bg-hover">
                <div className="flex items-center justify-between gap-2"><span className="flex items-center gap-1.5 text-[11px] font-medium"><i className={`h-2 w-2 rounded-full ${stage.color}`} />{stage.label}</span><ChevronRight size={11} className="text-dim" /></div>
                <div className="mt-2 text-[22px] font-semibold leading-none tabular-nums">{stage.total}</div>
                <div className="mt-2 grid grid-cols-3 gap-1 border-t border-line pt-1.5 text-[9px]"><span className="text-dim">高危<br/><b className="font-medium text-crit">{stage.high}</b></span><span className="text-dim">超 SLA<br/><b className="font-medium text-warn">{stage.overdue}</b></span><span className="text-dim">平均停留<br/><b className="font-medium text-ink">{stage.avg}m</b></span></div>
              </button>)}
            </div>
            <button type="button" onClick={() => dispatch({ type: "goto", page: "noise" })} className="mt-2 flex w-full items-center justify-between gap-3 rounded-lg bg-panel-2 px-2.5 py-1.5 text-left text-[9px] text-mute hover:bg-hover">
              <span>今日降噪摘要：{(board?.staticAlerts ?? cur.alerts).toLocaleString()} 条告警 → {reviewed} 件聚合事件 → {realEvents} 件真实事件</span>
              <span className="shrink-0 text-primary">查看降噪分析</span>
            </button>
          </Panel>
          <Panel title="积压时长分布" hint={`当前未闭环 ${open} 件`} className="xl:col-span-5">
            <div className="space-y-2">
              {backlog.map((row) => <div key={row.label} className="grid grid-cols-[82px_1fr_28px] items-center gap-2 text-[10px]"><span className="text-dim">{row.label}</span><Bar value={row.n} max={backlogMax} tone={row.color} /><span className="text-right tabular-nums">{row.n}</span></div>)}
            </div>
          </Panel>

          <Panel title="风险等级与类型趋势" hint={`${DUTY_RANGE_META[range].label}视图 · 按事件类型`} className="xl:col-span-7">
            <div className="flex h-28 items-end gap-3 border-b border-line px-2 pb-1">
              {trendLabels.map((label, i) => <button key={label} type="button" onClick={() => dispatch({ type: "drill-cases", drill: { label: `${label}事件类型` } })} className="group flex h-full min-w-0 flex-1 flex-col justify-end">
                <span className="mb-1 text-center text-[9px] tabular-nums text-dim opacity-0 group-hover:opacity-100">{trendTotals[i]}</span>
                <span className="flex w-full flex-col-reverse overflow-hidden rounded-t" style={{ height: `${Math.max(12, trendTotals[i] / trendMax * 88)}%` }}>
                  {trendTypes.map((type) => <i key={type.name} className="block w-full not-italic" title={`${type.name} ${type.values[i]} 件`} style={{ backgroundColor: type.color, height: `${type.values[i] / trendTotals[i] * 100}%` }} />)}
                </span>
              </button>)}
            </div>
            <div className="mt-1 grid gap-3 text-center text-[9px] text-mute" style={{ gridTemplateColumns: `repeat(${trendLabels.length}, minmax(0, 1fr))` }}>{trendLabels.map((label) => <span key={label} className="truncate">{label}</span>)}</div>
            <div className="mt-2 flex flex-wrap justify-center gap-x-4 gap-y-1 text-[9px]">{trendTypes.map((type) => <span key={type.name} className="flex items-center gap-1 text-mute"><i className="h-2 w-2 rounded-sm" style={{ backgroundColor: type.color }} />{type.name}</span>)}</div>
          </Panel>
          <Panel title="部门及核心资产风险" hint="按业务重要度加权" className="xl:col-span-5">
            <div className="space-y-2">
              {assets.length ? assets.map((row, index) => <button key={row.asset} type="button" onClick={() => dispatch({ type: "goto", page: "asset-risk" })} className="grid w-full grid-cols-[1fr_96px_28px] items-center gap-2 text-left text-[10px]"><span className="truncate"><b className={index === 0 ? "text-crit" : "font-normal"}>{row.asset}</b><span className="ml-1 text-mute">{["核心生产", "研发", "财务", "办公"][index] ?? "业务"}</span></span><Bar value={row.n} max={assets[0]?.n ?? 1} tone={index === 0 ? "bg-crit" : "bg-primary"} /><span className="text-right tabular-nums">{row.n}</span></button>) : <p className="py-6 text-center text-[11px] text-dim">正在读取资产风险</p>}
            </div>
          </Panel>

          <Panel title="模型事件 TOP" hint="按事件量与人工误报标记统计" className="xl:col-span-7">
            <div className="grid grid-cols-2 gap-4">
              <div>
                <div className="mb-1.5 flex items-center gap-1 text-[10px] text-warn"><CircleAlert size={11} />存在误报的事件类型</div>
                {modelsWithFalsePositive.length ? modelsWithFalsePositive.slice(0, 4).map((row, i) => <button type="button" key={row.family} onClick={() => dispatch({ type: "drill-cases", drill: { label: `${row.family} · 误报事件`, family: row.family } })} className="flex w-full items-center justify-between border-b border-line py-1.5 text-left text-[10px] last:border-0 hover:text-primary"><span className="truncate">{i + 1}. {row.family}</span><span className="ml-2 shrink-0"><b className="font-medium text-ink">事件 {row.n}</b><em className="ml-1 not-italic text-warn">误报 {row.falsePositive}</em></span></button>) : <div className="rounded-lg bg-panel-2 px-2 py-4 text-center text-[10px] text-mute">暂无人工误报标记</div>}
              </div>
              <div>
                <div className="mb-1.5 flex items-center gap-1 text-[10px] text-ok"><CheckCircle2 size={11} />暂无误报的事件类型</div>
                {modelsWithoutFalsePositive.slice(0, 4).map((row, i) => <button type="button" key={row.family} onClick={() => dispatch({ type: "drill-cases", drill: { label: `${row.family} · 无误报标记`, family: row.family } })} className="flex w-full items-center justify-between border-b border-line py-1.5 text-left text-[10px] last:border-0 hover:text-primary"><span className="truncate">{i + 1}. {row.family}</span><span className="ml-2 shrink-0"><b className="font-medium text-ink">事件 {row.n}</b><em className="ml-1 not-italic text-ok">误报 0</em></span></button>)}
              </div>
            </div>
          </Panel>
          <Panel title="人员负载与运营效能" hint="用于调度，不作为单一绩效依据" className="xl:col-span-5">
            <div className="grid grid-cols-[1fr_42px_42px_48px] gap-2 border-b border-line pb-1 text-[9px] text-dim"><span>处置人</span><span className="text-right">在办</span><span className="text-right">完成</span><span className="text-right">SLA</span></div>
            {team.map((row) => <div key={row.name} className="grid grid-cols-[1fr_42px_42px_48px] gap-2 border-b border-line py-1.5 text-[10px] last:border-0"><span className="flex items-center gap-1 truncate"><Users size={10} className="text-dim" />{row.name}</span><span className="text-right tabular-nums">{row.open}</span><span className="text-right tabular-nums">{row.done}</span><span className={`text-right tabular-nums ${row.sla >= 95 ? "text-ok" : "text-warn"}`}>{row.sla}%</span></div>)}
          </Panel>
        </div>

        <div className="flex items-center justify-between rounded-lg border border-line bg-panel px-3 py-2 text-[10px] text-mute">
          <span className="flex items-center gap-1.5"><Layers3 size={12} />优化版独立保留，原版数据与交互未修改。带“演示口径”的指标待生产数据字段接入后切换为真实计算。</span>
          <button type="button" className="text-primary" onClick={() => dispatch({ type: "goto", page: "command" })}>返回原版对比</button>
        </div>
      </div>
    </div>
  );
}
