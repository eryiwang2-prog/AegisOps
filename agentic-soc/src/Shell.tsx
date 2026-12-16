import { useEffect, useState } from "react";
import {
  Bell,
  Bot,
  Coins,
  ChevronDown,
  ChevronUp,
  Database,
  FileCode,
  Filter,
  HardDrive,
  LayoutDashboard,
  List,
  Plug,
  Share2,
} from "lucide-react";
import GuidePet from "./GuidePet";
import { ORG } from "./data";
import Cases from "./views/Cases";
import CommandCenter from "./views/CommandCenter";
import { quotaSnapshot, useApp } from "./state";
import type { Page } from "./types";
import GuidePanel from "./views/Home";
import AgentMesh from "./views/AgentMesh";
import KnowledgeGraph from "./views/KnowledgeGraph";
import AssetRisk from "./views/AssetRisk";
import DataPlane from "./views/DataPlane";
import DetectionCode from "./views/DetectionCode";
import DetectionModels from "./views/DetectionModels";
import Notify from "./views/Notify";
import NoiseReduction from "./views/NoiseReduction";
import Tenancy from "./views/Tenancy";
import McpConfig from "./views/McpConfig";

const GROUPS: { title: string; items: { id: Page; label: string; icon: typeof List; title: string }[] }[] = [
  {
    title: "运营",
    items: [
      { id: "command", label: "值守台", icon: LayoutDashboard, title: "事件处置与运营指标" },
      { id: "cases", label: "事件和调查", icon: List, title: "事件和调查" },
    ],
  },
  {
    title: "分析",
    items: [
      { id: "graph", label: "资产关系", icon: Share2, title: "组织与资产" },
      { id: "asset-risk", label: "资产分析", icon: HardDrive, title: "暴露面、路径与止血" },
      { id: "agents", label: "智能体管理", icon: Bot, title: "岗位与模型" },
      { id: "dac", label: "风险检测模型", icon: FileCode, title: "规则与版本" },
      { id: "noise", label: "日志降噪", icon: Filter, title: "模拟日志与四层降噪" },
    ],
  },
  {
    title: "配置",
    items: [
      { id: "models", label: "模型配置", icon: Plug, title: "推理服务地址与模型 ID" },
      { id: "notify", label: "告警与工单", icon: Bell, title: "告警与工单" },
      { id: "tenancy", label: "Token用量与成本", icon: Coins, title: "Token 与成本" },
      { id: "data", label: "数据源管理", icon: Database, title: "数据源" },
      { id: "mcp", label: "MCP配置管理", icon: Plug, title: "MCP 配置" },
    ],
  },
];

function headerStamp(clock: string) {
  const now = new Date();
  const y = now.getFullYear();
  const m = String(now.getMonth() + 1).padStart(2, "0");
  const d = String(now.getDate()).padStart(2, "0");
  return `${y}-${m}-${d} ${clock}`;
}

export default function Shell() {
  const { state, dispatch } = useApp();
  const quota = quotaSnapshot(state);
  const guideOpen = state.guide.open;
  const guideDone = state.guide.skipped || (state.guide.dataOk && state.guide.modelOk);

  useEffect(() => {
    const t = setInterval(() => {
      dispatch({
        type: "tick-clock",
        clock: new Date().toLocaleTimeString("zh-CN", {
          hour12: false,
          hour: "2-digit",
          minute: "2-digit",
          second: "2-digit",
        }),
      });
    }, 1000);
    return () => clearInterval(t);
  }, [dispatch]);

  const [dutyOpen, setDutyOpen] = useState<number | null>(null);
  useEffect(() => {
    const controller = new AbortController();
    const load = () => fetch("/api/v1/incident-tickets?days=366", { signal: controller.signal }).then(r => { if (!r.ok) throw new Error("load failed"); return r.json(); }).then(data => setDutyOpen(data.total - data.resolved)).catch(() => { if (!controller.signal.aborted) setDutyOpen(null); });
    void load(); const timer = window.setInterval(load, 15000);
    return () => { controller.abort(); window.clearInterval(timer); };
  }, []);

  return (
    <div className="app-shell relative flex h-full min-h-0 flex-col">
      <header className="flex h-12 items-center justify-between gap-4 border-b border-line bg-panel/90 px-3 backdrop-blur">
        <div className="flex min-w-0 items-center gap-2.5">
          <div
            className="flex h-8 w-8 shrink-0 items-center justify-center rounded-xl text-[13px] font-semibold text-white"
            style={{ background: "linear-gradient(135deg, #1a73e8 0%, #5f6bce 100%)" }}
          >
            O
          </div>
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <h1 className="text-[14px] font-semibold">{ORG.product}</h1>
              <span className="hidden rounded-full bg-chip-info-bg px-2 py-px text-[11px] text-chip-info md:inline" title={ORG.meaning}>
                {ORG.tagline}
              </span>
            </div>
          </div>
        </div>
        <div className="flex items-center gap-2 text-[12px]">
          <span className="mono whitespace-nowrap rounded-full border border-line bg-panel px-2 py-0.5 tabular-nums">
            {headerStamp(state.clock)}
          </span>
          <span className="inline-flex items-center gap-1.5 rounded-full border border-line bg-panel px-2 py-0.5" title="当前值班">
            <span className="h-1.5 w-1.5 rounded-full bg-ok" />
            {ORG.analyst}
          </span>
          <button
            type="button"
            title={guideOpen ? "收起使用引导" : "展开使用引导"}
            onClick={() => dispatch({ type: "guide-toggle" })}
            className={`inline-flex h-8 items-center gap-1.5 rounded-full border pl-1 pr-2.5 text-[12px] font-medium shadow-sm ${
              guideOpen
                ? "border-primary bg-selected text-primary"
                : guideDone
                  ? "border-line bg-panel text-ink hover:bg-hover"
                  : "border-primary/40 bg-chip-info-bg text-primary hover:bg-selected"
            }`}
          >
            <span className="relative inline-flex h-6 w-6 items-center justify-center rounded-full bg-white shadow-sm">
              <GuidePet size={20} live={!guideOpen} />
              {!guideDone && !guideOpen ? (
                <span className="absolute -right-0.5 -top-0.5 h-2 w-2 rounded-full bg-crit" />
              ) : null}
            </span>
            引导
            {guideOpen ? <ChevronUp size={12} strokeWidth={2} /> : <ChevronDown size={12} strokeWidth={2} />}
          </button>
        </div>
      </header>

      <GuidePanel />

      <div className="flex min-h-0 flex-1">
        <aside className="flex w-[196px] shrink-0 flex-col overflow-auto border-r border-line bg-panel/80 py-3 backdrop-blur">
          {GROUPS.map((group) => (
            <div key={group.title} className="mb-3">
              <div className="px-4 pb-1 text-[10px] font-medium tracking-wide text-dim">{group.title}</div>
              {group.items.map((item) => {
                const Icon = item.icon;
                const on = state.page === item.id || (item.id === "cases" && state.page === "investigation");
                const showCount = item.id === "command" || item.id === "command-v2" || item.id === "cases";
                const count = dutyOpen;
                const countTitle = showCount ? "降噪后未关闭" : item.title;
                return (
                  <button
                    key={item.id}
                    title={countTitle}
                    onClick={() => dispatch({ type: "goto", page: item.id })}
                    className={`mx-2 flex w-[calc(100%-16px)] items-center gap-2 rounded-lg px-2.5 py-1.5 text-left text-[12px] ${
                      on ? "bg-selected font-medium text-primary" : "text-ink hover:bg-hover"
                    }`}
                  >
                    <Icon size={15} strokeWidth={1.75} className={`shrink-0 ${on ? "text-primary" : "text-dim"}`} />
                    <span className="min-w-0 flex-1 leading-tight">{item.label}</span>
                    {item.id === "tenancy" && quota.overall !== "ok" ? (
                      <span
                        className={`h-1.5 w-1.5 shrink-0 rounded-full ${
                          quota.overall === "halt" ? "bg-crit" : "bg-warn"
                        }`}
                        title={quota.overall === "halt" ? "配额已满" : "配额预警"}
                      />
                    ) : null}
                    {showCount ? (
                      <span
                        className={`rounded-full px-1.5 text-[10px] tabular-nums ${
                          on ? "bg-primary text-white" : "bg-panel-2 text-dim"
                        }`}
                      >
                        {count == null ? "…" : count}
                      </span>
                    ) : null}
                  </button>
                );
              })}
            </div>
          ))}
        </aside>

        <main
          className={
            state.page === "command" || state.page === "command-v2" || state.page === "cases" || state.page === "investigation" || state.page === "noise"
              ? "flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden p-4"
              : "min-w-0 flex-1 overflow-auto p-4"
          }
        >
          {(state.page === "command" || state.page === "command-v2") && <CommandCenter />}
          {(state.page === "cases" || state.page === "investigation") && <Cases />}
          {state.page === "graph" && <KnowledgeGraph />}
          {state.page === "asset-risk" && <AssetRisk />}
          {state.page === "agents" && <AgentMesh />}
          {state.page === "models" && <section><h1 className="mb-3 text-lg font-semibold">模型配置</h1><DetectionModels connectionsOnly /></section>}
          {state.page === "dac" && <DetectionCode />}
          {state.page === "noise" && <NoiseReduction />}
          {state.page === "notify" && <Notify />}
          {state.page === "tenancy" && <Tenancy />}
          {state.page === "data" && <DataPlane />}
          {state.page === "mcp" && <McpConfig />}
        </main>
      </div>
    </div>
  );
}
