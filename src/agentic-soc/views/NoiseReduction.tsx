import { useEffect, useMemo, useState } from "react";
import { DETECTIONS } from "../data";
import { consumeNoiseFocus, publishNoiseRun, type NoiseFocus } from "../dutyNoise";
import type { AlertRow, IntentEvent, LogRow, NoiseRun, Priority } from "../noiseReduction";
import { windowLabel } from "../detectionEngine";
import { useApp } from "../state";
import { Btn, Chip, PageHeader } from "../ui";

const TONE: Record<Priority, "crit" | "warn" | "info" | "mute"> = {
  严重: "crit",
  高: "warn",
  中: "info",
  低: "mute",
};

type Tab = "alerts" | "logs" | "intents";

function ruleName(id: string) {
  return DETECTIONS.find((rule) => rule.id === id)?.name ?? id;
}

function RuleLink({ id, className = "" }: { id: string; className?: string }) {
  const { dispatch } = useApp();
  return (
    <button
      type="button"
      className={`text-link hover:underline ${className}`}
      onClick={() => dispatch({ type: "open-rule", ruleId: id })}
    >
      {ruleName(id)}
    </button>
  );
}

export default function NoiseReduction() {
  const [run, setRun] = useState<NoiseRun | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [tab, setTab] = useState<Tab>("alerts");
  const [query, setQuery] = useState("");
  const [alertLayer, setAlertLayer] = useState("全部");
  const [logVerdict, setLogVerdict] = useState("全部");
  const [intentKeep, setIntentKeep] = useState("保留");
  const [intentId, setIntentId] = useState("");
  const [step, setStep] = useState("");

  const load = async (focus?: NoiseFocus | null, refresh = false) => {
    setLoading(true);
    setError("");
    try {
      const response = await fetch(
        refresh ? "/agentic-soc/api/private-cloud/noise-sim" : "/agentic-soc/api/private-cloud/noise-sim?seed=1",
        refresh
          ? { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ seed: 1 }) }
          : undefined,
      );
      const payload = (await response.json()) as NoiseRun & { error?: string };
      if (!response.ok) throw new Error(payload.error || `降噪失败（HTTP ${response.status}）`);
      publishNoiseRun(payload);
      setRun(payload);
      setQuery("");
      setLogVerdict("全部");
      setStep("");
      if (focus?.intentId) {
        setTab("alerts");
        setAlertLayer("留下");
        setIntentKeep("保留");
        setIntentId(focus.intentId);
      } else if (focus) {
        setTab(focus.tab);
        setAlertLayer("全部");
        setIntentKeep(focus.keep);
        setIntentId("");
      } else {
        setTab("alerts");
        setAlertLayer("全部");
        setIntentKeep("保留");
        setIntentId("");
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "降噪失败");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load(consumeNoiseFocus());
  }, []);

  const needle = query.trim().toLowerCase();
  const alerts = useMemo(() => {
    if (!run) return [];
    return run.alertsDetail.filter((row) => {
      if (intentId && row.intentId !== intentId) return false;
      if (alertLayer !== "全部" && row.layer1 !== alertLayer) return false;
      if (!needle) return true;
      return `${row.id} ${row.line} ${row.ruleId} ${row.family} ${row.src} ${row.note}`.toLowerCase().includes(needle);
    });
  }, [run, intentId, alertLayer, needle]);
  const logs = useMemo(() => {
    if (!run) return [];
    return run.logsDetail.filter((row) => {
      if (logVerdict !== "全部" && row.verdict !== logVerdict) return false;
      if (!needle) return true;
      return `${row.id} ${row.line} ${row.family} ${row.src}`.toLowerCase().includes(needle);
    });
  }, [run, logVerdict, needle]);
  const intents = useMemo(() => {
    if (!run) return [];
    return run.events.filter((row) => {
      if (intentKeep === "保留" && !row.keep) return false;
      if (intentKeep === "压掉" && row.keep) return false;
      if (!needle) return true;
      return `${row.id} ${row.title} ${row.why} ${row.src} ${row.account}`.toLowerCase().includes(needle);
    });
  }, [run, intentKeep, needle]);

  const openIntent = (id: string) => {
    setTab("alerts");
    setAlertLayer("留下");
    setIntentId(id);
    setQuery("");
  };

  const openStep = (id: string) => {
    setStep(id);
    setQuery("");
    setIntentId("");
    if (id === "static") {
      setTab("logs");
      setLogVerdict("全部");
    } else if (id === "l1") {
      setTab("alerts");
      setAlertLayer("全部");
    } else if (id === "l2" || id === "l3") {
      setTab("intents");
      setIntentKeep("全部");
    } else {
      setTab("intents");
      setIntentKeep("保留");
    }
  };

  return (
    <div className="flex h-full min-h-0 flex-col">
      <PageHeader
        compact
        kicker="分析"
        title="日志降噪"
        action={
          <Btn tone="primary" disabled={loading} onClick={() => void load(null, true)}>
            {loading ? "计算中…" : "重新生成"}
          </Btn>
        }
      />
      {error ? <p className="mb-2 text-[12px] text-crit">{error}</p> : null}
      {run ? (
        <div className="grid min-h-0 flex-1 grid-cols-1 gap-3 xl:grid-cols-[260px_minmax(0,1fr)]">
          <div className="min-h-0 space-y-3 overflow-auto">
            <section className="card px-3 py-2">
              <div className="text-[13px] font-medium">{run.day}</div>
              <p className="mt-1 text-[12px] leading-5 text-mute">{run.semanticNote}</p>
              <ol className="mt-2 space-y-1.5">
                {run.funnel.map((item) => (
                  <li key={item.id}>
                    <button
                      type="button"
                      onClick={() => openStep(item.id)}
                      className={`w-full rounded-lg border px-2 py-1.5 text-left ${
                        step === item.id ? "border-primary bg-selected" : "border-transparent bg-panel-2 hover:bg-hover"
                      }`}
                    >
                      <div className="flex items-baseline justify-between gap-2 text-[12px]">
                        <span className="font-medium">{item.name}</span>
                        <span className="tabular-nums">
                          {item.input} → {item.output}
                        </span>
                      </div>
                      <p className="text-[11px] leading-4 text-dim">{item.detail}</p>
                    </button>
                  </li>
                ))}
              </ol>
            </section>
            <section className="card px-3 py-2">
              <div className="mb-1 text-[12px] font-medium">通知</div>
              <ul className="space-y-1 text-[12px]">
                {run.routes.map((route) => (
                  <li key={route.channel} className="flex justify-between gap-2">
                    <span>{route.channel}</span>
                    <span className="tabular-nums text-dim">{route.count}</span>
                  </li>
                ))}
              </ul>
            </section>
          </div>
          <section className="card flex min-h-0 flex-col">
            {step ? <StepNote run={run} step={step} /> : null}
            <div className="flex flex-wrap items-center gap-2 border-b border-line px-3 py-2">
              {(
                [
                  ["alerts", `告警 ${run.alertsDetail.length}`],
                  ["logs", `日志 ${run.logsDetail.length}`],
                  ["intents", `意图 ${run.events.length}`],
                ] as const
              ).map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  onClick={() => {
                    setTab(id);
                    setIntentId("");
                  }}
                  className={`rounded-full border px-2.5 py-0.5 text-[12px] ${
                    tab === id ? "border-primary bg-selected text-primary" : "border-line"
                  }`}
                >
                  {label}
                </button>
              ))}
              <input
                className="ml-auto w-[220px] border border-line bg-panel px-2 py-1 text-[12px]"
                placeholder="搜索原文、来源、规则"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
              />
            </div>
            {tab === "alerts" ? (
              <AlertPane
                rows={alerts}
                layer={alertLayer}
                intentId={intentId}
                onLayer={(next) => {
                  setAlertLayer(next);
                  setIntentId("");
                }}
                onClearIntent={() => setIntentId("")}
              />
            ) : null}
            {tab === "logs" ? <LogPane rows={logs} verdict={logVerdict} onVerdict={setLogVerdict} /> : null}
            {tab === "intents" ? (
              <IntentPane rows={intents} keep={intentKeep} onKeep={setIntentKeep} onOpen={openIntent} />
            ) : null}
          </section>
        </div>
      ) : loading ? (
        <p className="text-[12px] text-dim">正在生成日志并降噪…</p>
      ) : null}
    </div>
  );
}

function StepNote({ run, step }: { run: NoiseRun; step: string }) {
  const item = run.funnel.find((row) => row.id === step);
  const text =
    step === "static"
      ? `只看单条日志。一条命中就出一条告警，不在这里按时间合并。本轮告警 ${run.staticAlerts} 条。`
      : step === "l1"
        ? `先去掉已知无效（WAF 已拦截、探活白名单），再去掉状态抖动，最后按相同指纹去掉后出现的重复。失败扫描、注入探测和 DICOM 探活会留下，后面收成事件。只有「留下」进入后面的序列分析。${item?.detail ?? ""}`
        : step === "l2"
          ? `上下文语义从这里开始看时间。窗口长度固定。先在窗口里汇聚；多于一条时，从最后一条再向后滑一个窗口，把连续的攻防行为收成一条序列。间隔超过窗口的另起一条。${item?.input ?? 0} 条告警收成 ${item?.output ?? 0} 条序列。${item?.detail ?? ""}。`
          : step === "l3"
            ? `语义层把源、目标、行为相同的序列收成一条事件，时间拉长也不拆开。然后再决定去留。${item?.detail ?? ""} ${run.semanticNote}`
            : `只给保留下来的意图选通道。严重随时钉钉并开工单；高危在 8 点到 20 点发钉钉，其余时间发邮件；中危只开工单。${item?.output ?? 0} 条都有去向，条数不再减少。`;
  return <p className="border-b border-line px-3 py-2 text-[12px] leading-5 text-mute">{text}</p>;
}

function AlertPane({
  rows,
  layer,
  intentId,
  onLayer,
  onClearIntent,
}: {
  rows: AlertRow[];
  layer: string;
  intentId: string;
  onLayer: (next: string) => void;
  onClearIntent: () => void;
}) {
  return (
    <>
      <div className="flex flex-wrap items-center gap-1.5 border-b border-line px-3 py-1.5 text-[12px]">
        {["全部", "留下", "重复", "抖动", "已知无效"].map((item) => (
          <button
            key={item}
            type="button"
            onClick={() => onLayer(item)}
            className={`rounded-full border px-2 py-px ${layer === item && !intentId ? "border-primary text-primary" : "border-line text-mute"}`}
          >
            {item}
          </button>
        ))}
        {intentId ? (
          <button type="button" className="text-link" onClick={onClearIntent}>
            只看 {intentId} · 清除
          </button>
        ) : null}
        <span className="ml-auto text-dim">{rows.length} 条</span>
      </div>
      <ul className="min-h-0 flex-1 overflow-auto">
        {rows.map((row) => (
          <li key={row.id} className="border-b border-line px-3 py-2 last:border-0">
            <div className="flex flex-wrap items-center gap-1.5 text-[12px]">
              <span className="font-mono text-[11px]">{row.id}</span>
              <RuleLink id={row.ruleId} />
              <span className="font-mono text-[11px] text-dim">{row.ruleId}</span>
              <Chip tone={row.layer1 === "留下" ? "ok" : "mute"}>{row.layer1}</Chip>
              <Chip tone={row.semantic === "保留" ? "info" : row.semantic === "压掉" ? "warn" : "mute"}>{row.semantic}</Chip>
              {row.intentTitle ? <span className="text-dim">{row.intentId} · {row.intentTitle}</span> : null}
            </div>
            <pre className="mt-1 whitespace-pre-wrap font-mono text-[11px] leading-4">{row.line}</pre>
            <p className="mt-1 text-[12px] text-mute">
              {row.src} → {row.asset}
              {row.account ? ` · ${row.account}` : ""} · {row.note}
            </p>
          </li>
        ))}
      </ul>
    </>
  );
}

function LogPane({
  rows,
  verdict,
  onVerdict,
}: {
  rows: LogRow[];
  verdict: string;
  onVerdict: (next: string) => void;
}) {
  return (
    <>
      <div className="flex flex-wrap items-center gap-1.5 border-b border-line px-3 py-1.5 text-[12px]">
        {["全部", "已告警", "未告警"].map((item) => (
          <button
            key={item}
            type="button"
            onClick={() => onVerdict(item)}
            className={`rounded-full border px-2 py-px ${verdict === item ? "border-primary text-primary" : "border-line text-mute"}`}
          >
            {item}
          </button>
        ))}
        <span className="ml-auto text-dim">{rows.length} 条</span>
      </div>
      <ul className="min-h-0 flex-1 overflow-auto">
        {rows.map((row) => (
          <li key={row.id} className="border-b border-line px-3 py-2 last:border-0">
            <div className="flex flex-wrap items-center gap-1.5 text-[12px]">
              <span className="font-mono text-[11px]">{row.id}</span>
              {row.ruleId ? <RuleLink id={row.ruleId} /> : <span>{row.family}</span>}
              <Chip tone={row.verdict === "已告警" ? "warn" : "ok"}>{row.verdict}</Chip>
              {row.alertId ? <span className="font-mono text-[11px] text-dim">{row.alertId}</span> : null}
              {row.ruleId ? <span className="font-mono text-[11px] text-dim">{row.ruleId}</span> : <span className="text-dim">无规则</span>}
            </div>
            <pre className="mt-1 whitespace-pre-wrap font-mono text-[11px] leading-4">{row.line}</pre>
          </li>
        ))}
      </ul>
    </>
  );
}

function IntentPane({
  rows,
  keep,
  onKeep,
  onOpen,
}: {
  rows: IntentEvent[];
  keep: string;
  onKeep: (next: string) => void;
  onOpen: (id: string) => void;
}) {
  return (
    <>
      <div className="flex flex-wrap items-center gap-1.5 border-b border-line px-3 py-1.5 text-[12px]">
        {["保留", "压掉", "全部"].map((item) => (
          <button
            key={item}
            type="button"
            onClick={() => onKeep(item)}
            className={`rounded-full border px-2 py-px ${keep === item ? "border-primary text-primary" : "border-line text-mute"}`}
          >
            {item}
          </button>
        ))}
        <span className="ml-auto text-dim">{rows.length} 条</span>
      </div>
      <ul className="min-h-0 flex-1 overflow-auto">
        {rows.map((event) => (
          <li key={event.id} className="border-b border-line px-3 py-2 last:border-0">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="font-mono text-[11px] text-dim">{event.id}</span>
              {event.ruleId ? (
                <RuleLink id={event.ruleId} className="text-[13px] font-medium" />
              ) : (
                <span className="text-[13px] font-medium">{event.title}</span>
              )}
              <Chip tone={TONE[event.priority]}>{event.priority}</Chip>
              <Chip tone={event.keep ? "ok" : "mute"}>{event.keep ? "保留" : "压掉"}</Chip>
              <button type="button" className="text-[12px] text-link" onClick={() => onOpen(event.id)}>
                {event.alerts} 条告警{event.hits > event.alerts ? ` · ${event.hits} 条日志` : ""}
              </button>
              <span className="text-[11px] text-dim">{event.route}</span>
            </div>
            <p className="mt-1 font-mono text-[11px] leading-4 text-dim">
              窗口 {windowLabel(event.windowSec)}
              {event.segments > 1
                ? ` · ${event.segments} 段收成一条 · 跨度 ${event.spanSec} 秒`
                : event.extended
                  ? ` · 滑动扩展到 ${event.spanSec} 秒`
                  : ` · 序列 ${event.spanSec} 秒`}
              · 归并：{event.groupBy} · {event.groupKey}
            </p>
            <p className="mt-1 text-[12px] leading-5 text-mute">{event.why}</p>
            <p className="text-[12px] leading-5">{event.suggestion}</p>
          </li>
        ))}
      </ul>
    </>
  );
}
