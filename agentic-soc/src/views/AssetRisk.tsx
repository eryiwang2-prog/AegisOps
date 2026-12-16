import type { MouseEvent, ReactNode, RefObject } from "react";
import { useEffect, useMemo, useRef, useState } from "react";
import { Search } from "lucide-react";
import { executeContainment } from "../controlPlane";
import { clockOf, useNoiseRun } from "../dutyNoise";
import {
  HOST_ASSETS,
  assetPlaybookCase,
  defaultWindow,
  assetInNoise,
  denoiseLabel,
  hostById,
  notifiedOnAsset,
  rankAssets,
  riskWord,
  runAssetAnalysis,
  type AssetRun,
  type HostAsset,
} from "../assetRisk";
import type { AlertRow, IntentEvent, LogRow, NoiseRun } from "../noiseReduction";
import { useApp } from "../state";
import type { RiskLevel } from "../types";
import { Btn, Chip, PageHeader } from "../ui";

const RISK_TONE: Record<RiskLevel, "crit" | "warn" | "info" | "ok"> = {
  critical: "crit",
  high: "warn",
  medium: "warn",
  low: "ok",
};

const OUTCOME_LAB: Record<string, string> = {
  success: "成功",
  failed: "失败",
  blocked: "拦截",
  benign: "正常",
  flap: "抖动",
  normal: "正常",
};

export default function AssetRisk() {
  const { state, dispatch } = useApp();
  const noise = useNoiseRun();
  const win = defaultWindow();
  const [q, setQ] = useState("");
  const [from, setFrom] = useState(win.from);
  const [to, setTo] = useState(win.to);
  const [stopError, setStopError] = useState("");
  const [stopping, setStopping] = useState(false);

  const asset = hostById(state.selectedAssetId);
  const counts = useMemo(() => {
    const map = new Map<string, number>();
    if (!noise) return map;
    for (const host of HOST_ASSETS) map.set(host.id, notifiedOnAsset(noise, host, from, to).length);
    return map;
  }, [noise, from, to]);
  const notifiedTotal = [...counts.values()].reduce((sum, n) => sum + n, 0);
  const run = state.assetRun && state.assetRun.assetId === asset.id && state.assetRun.from === from && state.assetRun.to === to
    ? state.assetRun
    : null;

  const ranked = useMemo(() => {
    const needle = q.trim().toLowerCase();
    const present = noise ? HOST_ASSETS.filter((host) => assetInNoise(noise, host)) : HOST_ASSETS;
    return rankAssets(present, counts).filter((h) => {
      if (!needle) return true;
      return `${h.ip} ${h.name} ${h.biz} ${h.account}`.toLowerCase().includes(needle);
    });
  }, [q, counts, noise]);

  const analyze = (target: HostAsset = asset) => {
    if (!noise) return;
    dispatch({ type: "run-asset-analysis", run: runAssetAnalysis(target, [], from, to, noise) });
    setStopError("");
  };

  useEffect(() => {
    if (!noise) return;
    if (state.assetRun?.assetId === asset.id && state.assetRun.from === from && state.assetRun.to === to) return;
    dispatch({ type: "run-asset-analysis", run: runAssetAnalysis(asset, [], from, to, noise) });
  }, [asset.id, from, to, noise, dispatch, state.assetRun, asset]);

  const stopBleed = async () => {
    if (!run || stopping) return;
    setStopping(true);
    setStopError("");
    try {
      const rec = assetPlaybookCase(asset, run.hemostasis);
      const execution = await executeContainment(rec, run.hemostasis, "Analyst");
      dispatch({ type: "asset-hemostasis", execution });
      if (!execution.ok) setStopError(execution.results.find((r) => r.status === "failed")?.message ?? "止血未全部落地。");
    } catch (error) {
      setStopError(error instanceof Error ? error.message : "止血调用失败");
    } finally {
      setStopping(false);
    }
  };

  return (
    <div className="flex min-h-0 flex-col">
      <PageHeader
        compact
        kicker="分析"
        title="资产风险分析"
        action={
          <div className="flex flex-wrap items-center gap-1.5">
            <input
              className="w-[210px] border border-line bg-panel px-2 py-1 font-mono text-[11px]"
              value={from}
              onChange={(e) => setFrom(e.target.value)}
              title="开始"
            />
            <input
              className="w-[210px] border border-line bg-panel px-2 py-1 font-mono text-[11px]"
              value={to}
              onChange={(e) => setTo(e.target.value)}
              title="结束"
            />
            <Btn onClick={() => analyze()}>重新分析</Btn>
          </div>
        }
      />

      <div className="grid grid-cols-1 gap-3 lg:grid-cols-[240px_minmax(0,1fr)]">
        <aside className="card max-h-[min(720px,74vh)] overflow-auto">
          <div className="relative border-b border-line px-2 py-2">
            <Search size={12} className="pointer-events-none absolute left-3.5 top-1/2 -translate-y-1/2 text-dim" />
            <input
              className="w-full border border-line bg-panel py-1 pl-6 pr-2 text-[12px]"
              placeholder="资产 / 业务"
              value={q}
              onChange={(e) => setQ(e.target.value)}
            />
          </div>
          <div className="border-b border-line px-3 py-1.5 text-[11px] text-dim">
            通知事件 {noise ? notifiedTotal : "…"}
          </div>
          {ranked.map((h) => {
            const on = h.id === asset.id;
            const score = counts.get(h.id) ?? 0;
            const label = noise ? denoiseLabel(noise, h) : h.name;
            return (
              <button
                key={h.id}
                type="button"
                onClick={() => dispatch({ type: "select-asset", assetId: h.id })}
                className={`flex w-full items-start justify-between gap-2 border-b border-line px-3 py-2 text-left last:border-0 ${
                  on ? "bg-selected text-primary" : "hover:bg-hover"
                }`}
              >
                <span className="min-w-0">
                  <span className="block truncate text-[12px]">{label}</span>
                  <span className="mt-0.5 block truncate text-[11px] text-dim">{h.biz}</span>
                </span>
                <span className={`shrink-0 tabular-nums text-[12px] ${score > 0 ? "text-ink" : "text-dim"}`}>
                  {noise ? score : "…"}
                </span>
              </button>
            );
          })}
        </aside>

        <div className="min-w-0">
          {run ? (
            <Report
              run={run}
              asset={asset}
              noise={noise}
              from={from}
              to={to}
              stopping={stopping}
              stopError={stopError}
              onStop={stopBleed}
            />
          ) : (
            <div className="card px-3 py-8 text-center text-[12px] text-dim">正在分析…</div>
          )}
        </div>
      </div>
    </div>
  );
}

function assetLabels(asset: HostAsset) {
  return new Set([asset.name, asset.ip]);
}

function inWindow(at: string, from: string, to: string) {
  const t = Date.parse(at);
  const start = Date.parse(from);
  const end = Date.parse(to);
  if (!Number.isFinite(t)) return false;
  if (Number.isFinite(start) && t < start) return false;
  if (Number.isFinite(end) && t > end) return false;
  return true;
}

function outcomeLab(outcome: string) {
  return OUTCOME_LAB[outcome] ?? outcome;
}

function signatureOf(fingerprint: string) {
  const parts = fingerprint.split("|");
  return parts.length >= 4 ? parts.slice(3).join("|") : fingerprint;
}

function featureOf(fingerprint: string) {
  const signature = signatureOf(fingerprint).replace(/-\d+$/, "");
  if (!signature || /^pid-/.test(signature)) return "";
  return signature;
}

type Drill =
  | { id: "logs"; verdict?: "已告警" | "未告警"; family?: string; alertIds?: string[] }
  | { id: "alerts"; src?: string; account?: string; outcome?: string; mark?: string; family?: string; ids?: string[] }
  | { id: "seq" }
  | { id: "dispose" };

type SeqStep = {
  at: string;
  outcome: string;
  family: string;
  account: string;
  n: number;
  ids: string[];
};

function storySteps(alerts: AlertRow[]): SeqStep[] {
  const steps: SeqStep[] = [];
  for (const alert of alerts) {
    const last = steps[steps.length - 1];
    if (last && last.outcome === alert.outcome && last.family === alert.family && last.account === alert.account) {
      last.n += 1;
      last.ids.push(alert.id);
    } else {
      steps.push({
        at: alert.at,
        outcome: alert.outcome,
        family: alert.family,
        account: alert.account,
        n: 1,
        ids: [alert.id],
      });
    }
  }
  return steps;
}

function stepSentence(step: SeqStep, index: number) {
  const login = /远程登录|暴力破解|账号/.test(step.family);
  const who = step.account ? `账号 ${step.account} ` : "";
  const times = step.n > 1 ? `连续 ${step.n} 次` : "";
  if (login && step.outcome === "success") return index === 0 ? `${who}${times}远程登录成功`.trim() : "随后登录成功";
  if (login && step.outcome === "failed") {
    if (index > 0 && step.n === 1) return "随后又有一次远程登录失败";
    return `${who}${times}远程登录失败`.trim();
  }
  if (step.outcome === "success") return index === 0 ? `${step.family}${times}出现成功` : `随后${step.family}出现成功`;
  if (step.outcome === "blocked") return `${step.family}${times}被拦截`;
  if (step.outcome === "failed") return `${step.family}${times}未成功`;
  return `${step.family}${times}${outcomeLab(step.outcome)}`;
}

function Report({
  run,
  asset,
  noise,
  from,
  to,
  stopping,
  stopError,
  onStop,
}: {
  run: AssetRun;
  asset: HostAsset;
  noise: NoiseRun | null;
  from: string;
  to: string;
  stopping: boolean;
  stopError: string;
  onStop: () => void;
}) {
  const done = run.hemostasisRun;
  const applied = done?.ok && done.kind !== "rollback";
  const [drill, setDrill] = useState<Drill | null>(null);
  const [spot, setSpot] = useState<Drill["id"] | null>(null);
  const [showFacts, setShowFacts] = useState(false);
  const [seqBy, setSeqBy] = useState<"time" | "level">("time");
  const logsRef = useRef<HTMLElement>(null);
  const alertsRef = useRef<HTMLElement>(null);
  const seqRef = useRef<HTMLElement>(null);
  const disposeRef = useRef<HTMLElement>(null);
  useEffect(() => {
    setDrill(null);
    setSpot(null);
    setShowFacts(false);
    setSeqBy("time");
  }, [asset.id]);
  const labels = assetLabels(asset);
  const logs = (noise?.logsDetail ?? [])
    .filter((row) => labels.has(row.asset) && inWindow(row.at, from, to))
    .sort((a, b) => a.at.localeCompare(b.at) || a.id.localeCompare(b.id));
  const alerts = (noise?.alertsDetail ?? [])
    .filter((row) => labels.has(row.asset) && row.layer1 === "留下" && inWindow(row.at, from, to))
    .sort((a, b) => a.at.localeCompare(b.at) || a.id.localeCompare(b.id));
  const droppedAlerts = (noise?.alertsDetail ?? [])
    .filter((row) => labels.has(row.asset) && row.layer1 !== "留下" && inWindow(row.at, from, to))
    .sort((a, b) => a.at.localeCompare(b.at) || a.id.localeCompare(b.id));
  const alerted = logs.filter((row) => row.verdict === "已告警").length;
  const high = run.level === "critical" || run.level === "high";
  const succeeded = alerts.some((row) => row.outcome === "success");
  const name = run.fusion.find((slice) => slice.family === "资产")?.items[0] ?? asset.name;
  const events = (noise?.events ?? [])
    .filter((event) => event.keep && labels.has(event.asset) && inWindow(event.first, from, to))
    .sort((a, b) => a.first.localeCompare(b.first) || a.id.localeCompare(b.id));
  const sequence = [...events].sort((a, b) => {
    if (seqBy === "level") {
      const rank = LEVEL_RANK[a.priority] - LEVEL_RANK[b.priority];
      if (rank !== 0) return rank;
    }
    return a.first.localeCompare(b.first) || a.id.localeCompare(b.id);
  });
  const eventAlerts = (event: IntentEvent) => {
    const ids = new Set(event.alertIds);
    return alerts.filter((row) => ids.has(row.id));
  };
  const riskLine = alerts.length
    ? `风险${high ? "高" : "不高"}。${riskWord(run.level)}。${run.rank.why}${succeeded ? "。序列里出现成功。" : "。序列里没有成功。"}`
    : "这场降噪没有打到这台资产。";
  const matchedAlerts = alerts.filter((row) => {
    if (!drill || drill.id === "logs" || drill.id === "seq" || drill.id === "dispose") return true;
    if (drill.ids && !drill.ids.includes(row.id)) return false;
    if (drill.src && row.src !== drill.src) return false;
    if (drill.account && row.account !== drill.account) return false;
    if (drill.outcome && row.outcome !== drill.outcome) return false;
    if (drill.family && row.family !== drill.family) return false;
    if (drill.mark && featureOf(row.fingerprint) !== drill.mark) return false;
    return true;
  });
  const matchedIds = drill && drill.id !== "logs" && drill.id !== "seq" && drill.id !== "dispose"
    ? new Set(matchedAlerts.map((row) => row.id))
    : null;
  const shownLogs = logs.filter((row) => {
    if (drill?.id === "logs" && drill.verdict && row.verdict !== drill.verdict) return false;
    if (drill?.id === "logs" && drill.family && row.family !== drill.family) return false;
    if (drill?.id === "logs" && drill.alertIds && (!row.alertId || !drill.alertIds.includes(row.alertId))) return false;
    if (drill?.id === "alerts" && drill.family && row.family !== drill.family) return false;
    if (matchedIds && (!row.alertId || !matchedIds.has(row.alertId))) return false;
    return true;
  });
  const shownAlerts = drill?.id === "logs" && drill.alertIds
    ? droppedAlerts.filter((row) => drill.alertIds?.includes(row.id) && (!drill.family || row.family === drill.family))
    : drill && drill.id !== "logs" && drill.id !== "seq" && drill.id !== "dispose" ? matchedAlerts : alerts;
  const locate = (next: Drill, _ref: RefObject<HTMLElement | null>) => {
    setDrill((cur) => (sameDrill(cur, next) ? null : next));
    setSpot(next.id);
    window.setTimeout(() => setSpot(null), 1400);
  };
  useEffect(() => {
    if (!drill) return;
    const ref = drill.id === "logs" ? logsRef : drill.id === "alerts" ? alertsRef : drill.id === "seq" ? seqRef : disposeRef;
    const timer = window.setTimeout(() => ref.current?.scrollIntoView({ block: "nearest", behavior: "smooth" }), 40);
    return () => window.clearTimeout(timer);
  }, [drill]);

  return (
    <div className="card px-3 py-2.5">
      <div className="flex flex-wrap items-center gap-1.5">
        <span className="text-[15px] font-semibold">{name}</span>
        <Chip tone={RISK_TONE[run.level]}>{riskWord(run.level)}</Chip>
        {asset.phi ? <Chip tone="crit">PHI</Chip> : null}
        <span className="text-[11px] text-dim">{asset.biz}</span>
      </div>
      <p className="mt-1 text-[12px] leading-5">{riskLine}</p>
      <div className="mt-1.5 flex flex-wrap items-center gap-1 text-[11px]">
        <Metric on={drill?.id === "logs" && !drill.verdict} onClick={() => locate({ id: "logs" }, logsRef)}>日志 {logs.length}</Metric>
        <Metric on={drill?.id === "logs" && drill.verdict === "已告警"} onClick={() => locate({ id: "logs", verdict: "已告警" }, logsRef)}>已告警 {alerted}</Metric>
        <Metric on={drill?.id === "logs" && drill.verdict === "未告警"} onClick={() => locate({ id: "logs", verdict: "未告警" }, logsRef)}>未告警 {logs.length - alerted}</Metric>
        <Metric on={drill?.id === "seq"} onClick={() => locate({ id: "seq" }, seqRef)}>通知 {run.notified}</Metric>
        <button type="button" className={`rounded-md px-1.5 py-0.5 ${drill?.id === "dispose" ? "bg-selected text-primary" : "text-dim hover:bg-hover"}`} onClick={() => locate({ id: "dispose" }, disposeRef)}>处置 {run.hemostasis.length}</button>
        {drill ? <button type="button" className="text-primary" onClick={() => setDrill(null)}>全部</button> : null}
      </div>

      <Flow
        logs={logs}
        kept={alerts}
        dropped={droppedAlerts}
        events={events}
        onLog={(family) => locate({ id: "logs", family }, logsRef)}
        onRule={(family) => locate({ id: "alerts", family }, alertsRef)}
        onKept={(family, outcome) => locate({ id: "alerts", family, outcome }, alertsRef)}
        onDrop={(family, alertIds) => locate({ id: "logs", family, alertIds }, logsRef)}
        onQuiet={(family) => locate({ id: "logs", family, verdict: "未告警" }, logsRef)}
      />

      {drill?.id === "logs" || drill?.id === "alerts" ? (
        <div className="grid grid-cols-1 gap-2 xl:grid-cols-2">
        <Block title={`日志 ${shownLogs.length === logs.length ? logs.length : `${shownLogs.length}/${logs.length}`}`} active={spot === "logs"} innerRef={logsRef}>
          {shownLogs.length === 0 ? <Empty>没有对上的日志</Empty> : null}
          <ul className="max-h-36 space-y-0.5 overflow-auto text-[11px] leading-4">
            {shownLogs.map((row) => (
              <li key={row.id} className="flex gap-2">
                <span className="w-12 shrink-0 font-mono text-dim">{clockOf(row.at)}</span>
                <span className={`w-10 shrink-0 ${row.verdict === "已告警" ? "text-crit" : "text-dim"}`}>{row.verdict}</span>
                <span className="min-w-0 truncate text-mute" title={row.line}>{shortLine(row)}</span>
              </li>
            ))}
          </ul>
        </Block>
        <Block title={`告警 ${shownAlerts.length === alerts.length ? alerts.length : `${shownAlerts.length}/${alerts.length}`}`} active={spot === "alerts"} innerRef={alertsRef}>
          {shownAlerts.length === 0 ? <Empty>没有对上的告警</Empty> : null}
          <ul className="max-h-36 space-y-0.5 overflow-auto text-[11px] leading-4">
            {shownAlerts.map((row) => (
              <li key={row.id} className="flex gap-2">
                <span className="w-12 shrink-0 font-mono text-dim">{clockOf(row.at)}</span>
                <span className="w-14 shrink-0 truncate" title={row.family}>{row.family}</span>
                <span className={row.outcome === "success" ? "w-8 shrink-0 text-crit" : "w-8 shrink-0 text-mute"}>{outcomeLab(row.outcome)}</span>
                <span className="min-w-0 truncate font-mono text-mute">{row.src}{row.account ? ` · ${row.account}` : ""}</span>
              </li>
            ))}
          </ul>
          {run.ruleDrops.length > 0 ? (
            <p className="mt-1 text-[11px] text-dim">规则层挡下 {run.ruleDrops.map((row) => `${row.reason} ${row.count}`).join(" · ")}</p>
          ) : null}
        </Block>
        </div>
      ) : null}

      <Block title="违规特征">
        {events.length === 0 ? <Empty>没有通知事件</Empty> : null}
        <div className="space-y-2">
          {visibleFacts(events, eventAlerts, showFacts).map((group) => (
            <div key={group.event.id}>
              <div className="text-[12px]">{group.event.id} {group.event.title}</div>
              {group.facts.length === 0 ? <Empty>这条事件没有可提取的特征</Empty> : null}
              <div className="mt-1 flex flex-wrap gap-1">
                {group.facts.map((fact) => (
                  <Pick
                    key={`${group.event.id}-${fact.kind}-${fact.value}`}
                    on={drill?.id === "alerts" && sameDrill(drill, fact.drill(group.event.alertIds))}
                    onClick={() => locate(fact.drill(group.event.alertIds), alertsRef)}
                  >
                    <Chip tone={fact.tone}>{fact.label}</Chip>
                  </Pick>
                ))}
              </div>
            </div>
          ))}
        </div>
        {factCount(events, eventAlerts) > 10 ? (
          <button type="button" className="mt-1 text-[11px] text-primary" onClick={() => setShowFacts((open) => !open)}>
            {showFacts ? "收起" : `其余 ${factCount(events, eventAlerts) - 10} 条`}
          </button>
        ) : null}
      </Block>

      <Block
        title="行为序列"
        active={spot === "seq"}
        innerRef={seqRef}
        extra={
          <span className="flex gap-1 text-[11px] font-normal">
            <Metric on={seqBy === "time"} onClick={() => setSeqBy("time")}>按时间</Metric>
            <Metric on={seqBy === "level"} onClick={() => setSeqBy("level")}>按等级</Metric>
          </span>
        }
      >
        {sequence.length === 0 ? <Empty>没有通知事件</Empty> : null}
        <div className="space-y-1">
          {sequence.map((event) => {
            const steps = storySteps(eventAlerts(event));
            const on = drill?.id === "alerts" && JSON.stringify(drill.ids) === JSON.stringify(event.alertIds);
            return (
              <button
                key={event.id}
                type="button"
                className={`flex w-full items-start gap-1.5 text-left text-[12px] leading-5 hover:bg-hover ${on ? "bg-selected" : ""}`}
                onClick={() => locate({ id: "alerts", ids: event.alertIds }, alertsRef)}
              >
                <Chip tone={PRIORITY_TONE[event.priority]} className="mt-0.5">{event.priority}</Chip>
                <span className="min-w-0"><span className="text-dim">{event.id}</span> {event.title}。{storyLine(event, steps, `${name}（${asset.biz}）`, asset.phi)}</span>
              </button>
            );
          })}
        </div>
      </Block>

      <Block title="处置" active={spot === "dispose"} innerRef={disposeRef}>
        {run.hemostasis.length === 0 ? <Empty>没有可执行的动作</Empty> : null}
        <ol className="space-y-0.5 text-[12px] leading-5">
          {run.hemostasis.map((call, index) => (
            <li key={`${call.tool}-${index}`}>{index + 1}. {call.label}</li>
          ))}
        </ol>
        {done ? (
          <ul className="mt-1 space-y-0.5 text-[11px]">
            {done.results.map((result) => (
              <li key={`${result.tool}-${result.actionId}`} className={result.status === "failed" ? "text-crit" : result.status === "applied" ? "text-ok" : "text-mute"}>
                {result.message}
              </li>
            ))}
          </ul>
        ) : null}
        {stopError ? <p className="mt-1 text-[11px] text-crit">{stopError}</p> : null}
        <div className="mt-1.5">
          <Btn tone="danger" disabled={stopping || Boolean(applied) || run.hemostasis.length === 0} onClick={onStop}>
            {stopping ? "执行中…" : applied ? "止血已执行" : "一键止血"}
          </Btn>
        </div>
      </Block>
    </div>
  );
}

const LEVEL_RANK: Record<IntentEvent["priority"], number> = { 严重: 0, 高: 1, 中: 2, 低: 3 };

const PRIORITY_TONE: Record<IntentEvent["priority"], "crit" | "warn" | "info" | "mute"> = {
  严重: "crit",
  高: "warn",
  中: "info",
  低: "mute",
};

function factCount(events: IntentEvent[], alertsOf: (event: IntentEvent) => AlertRow[]) {
  return events.reduce((sum, event) => sum + featureFacts(alertsOf(event)).length, 0);
}

function visibleFacts(events: IntentEvent[], alertsOf: (event: IntentEvent) => AlertRow[], open: boolean) {
  const rows = events.flatMap((event) => featureFacts(alertsOf(event)).map((fact) => ({ event, fact })));
  const shown = open ? rows : rows.slice(0, 10);
  const groups: { event: IntentEvent; facts: ReturnType<typeof featureFacts> }[] = [];
  for (const row of shown) {
    const last = groups[groups.length - 1];
    if (last && last.event.id === row.event.id) last.facts.push(row.fact);
    else groups.push({ event: row.event, facts: [row.fact] });
  }
  return groups;
}

function storyLine(event: IntentEvent, steps: SeqStep[], place: string, phi: boolean) {
  let what = steps.map((step, index) => stepSentence(step, index)).join("，");
  if (event.account) what = what.replaceAll(`账号 ${event.account} `, "");
  const risk = becauseOf(event, steps, phi);
  const landed = /进了/.test(risk) ? risk.replace(/(严重|高|中|低)。$/, "") : "";
  return landed ? `${whenOf(event)}，${whoOf(event)} 在 ${place}${what}。${landed}` : `${whenOf(event)}，${whoOf(event)} 在 ${place}${what}。`;
}

function whenOf(event: IntentEvent) {
  const start = clockOf(event.first);
  const end = clockOf(event.last);
  return start === end ? start : `${start}–${end}`;
}

function whoOf(event: IntentEvent) {
  const who = [event.src ? `源 ${event.src}` : "", event.account ? `账号 ${event.account}` : ""].filter(Boolean);
  return who.join(" · ") || "没有源和账号";
}

function becauseOf(event: IntentEvent, steps: SeqStep[], phi: boolean) {
  const login = /远程登录|暴力破解|账号/.test(event.family);
  const success = steps.some((step) => step.outcome === "success");
  const host = phi ? "这台 PHI 主机" : "这台主机";
  if (login && success) return `外部源登录成功，进了${host}。${event.priority}。`;
  if (login) return `多次登录没有成功，还没有进${host}。${event.priority}。`;
  if (success) return `${event.title}出现成功。${event.priority}。`;
  return `${event.title}没有成功。${event.priority}。`;
}

function featureFacts(rows: AlertRow[]) {
  const facts: {
    kind: string;
    value: string;
    label: string;
    tone: "crit" | "warn" | "info";
    drill: (ids: string[]) => Drill;
  }[] = [];
  for (const src of unique(rows.map((row) => row.src).filter(Boolean))) {
    facts.push({ kind: "src", value: src, label: `源 ${src}`, tone: "crit", drill: (ids) => ({ id: "alerts", src, ids }) });
  }
  for (const account of unique(rows.map((row) => row.account).filter(Boolean))) {
    facts.push({ kind: "account", value: account, label: `账号 ${account}`, tone: "warn", drill: (ids) => ({ id: "alerts", account, ids }) });
  }
  for (const outcome of unique(rows.filter((row) => row.outcome === "failed" || row.outcome === "success" || row.outcome === "blocked").map((row) => row.outcome))) {
    facts.push({
      kind: "outcome",
      value: outcome,
      label: `结果 ${outcomeLab(outcome)}`,
      tone: outcome === "success" ? "crit" : "info",
      drill: (ids) => ({ id: "alerts", outcome, ids }),
    });
  }
  for (const mark of unique(rows.map((row) => featureOf(row.fingerprint)).filter(Boolean)).slice(0, 6)) {
    facts.push({ kind: "mark", value: mark, label: mark, tone: "info", drill: (ids) => ({ id: "alerts", mark, ids }) });
  }
  return facts;
}

function unique(values: string[]) {
  return [...new Set(values)];
}

function shortLine(row: LogRow) {
  return row.line
    .replace(/^\d{4}-\d{2}-\d{2}T\S+ /, "")
    .replace(/\basset=\S+\s*/, "")
    .replace(/\s+/g, " ")
    .trim();
}

function srcTip(srcs: string[], count: number) {
  const who = srcs.length ? `源 ${srcs.join("、")}` : "没有源";
  return `${who} · ${count} 次`;
}

function Flow({
  logs,
  kept,
  dropped,
  events,
  onLog,
  onRule,
  onKept,
  onDrop,
  onQuiet,
}: {
  logs: LogRow[];
  kept: AlertRow[];
  dropped: AlertRow[];
  events: IntentEvent[];
  onLog: (family: string) => void;
  onRule: (family: string) => void;
  onKept: (family: string, outcome: string) => void;
  onDrop: (family: string, alertIds: string[]) => void;
  onQuiet: (family: string) => void;
}) {
  const model = useMemo(() => layoutFlow(logs, kept, dropped, events), [logs, kept, dropped, events]);
  const boxRef = useRef<HTMLDivElement>(null);
  const [hover, setHover] = useState<{ x: number; y: number; text: string } | null>(null);
  if (logs.length === 0) return <p className="mt-2 text-[12px] text-dim">没有日志</p>;
  const placeTip = (event: MouseEvent, text: string) => {
    const box = boxRef.current?.getBoundingClientRect();
    if (!text || !box) {
      setHover(null);
      return;
    }
    setHover({ x: event.clientX - box.left + 10, y: event.clientY - box.top + 14, text });
  };
  return (
    <div ref={boxRef} className="relative mt-2">
      {hover ? (
        <div className="pointer-events-none absolute z-10 rounded-md bg-ink px-1.5 py-0.5 text-[11px] text-white" style={{ left: hover.x, top: hover.y, color: "#fff" }}>
          {hover.text}
        </div>
      ) : null}
      <svg viewBox={`0 0 ${FLOW_W} ${model.height}`} className="h-auto w-full" role="img" aria-label="日志经规则到告警">
        {["日志事件", "规则", "告警"].map((label, index) => (
          <text key={label} x={FLOW_X[index]} y={12} fill="var(--color-dim)" fontSize="11">
            {label}
          </text>
        ))}
        {model.links.map((link) => (
          <path
            key={link.key}
            d={link.d}
            fill={link.color}
            opacity={0.62}
            className="cursor-pointer hover:opacity-100"
            onClick={link.onClick(onLog, onRule, onKept, onDrop, onQuiet)}
            onMouseMove={(event) => placeTip(event, link.tip)}
            onMouseLeave={() => setHover(null)}
          >
            <title>{link.title}</title>
          </path>
        ))}
        {model.nodes.map((node) => (
          <g key={node.id} className="cursor-pointer" onClick={node.onClick(onLog, onRule, onKept, onDrop, onQuiet)}>
            <rect x={node.x} y={node.y} width={FLOW_NODE_W} height={node.h} rx={6} fill={node.color} stroke={node.stroke} strokeWidth={1} />
            {node.h >= 16 ? (
              <text x={node.x + 6} y={node.y + node.h / 2 + 4} fill={node.ink} fontSize="11">
                {node.text}
              </text>
            ) : null}
            <title>{node.title}</title>
          </g>
        ))}
      </svg>
    </div>
  );
}

const FLOW_W = 640;
const FLOW_NODE_W = 128;
const FLOW_X = [0, 256, 512];
const FLOW_GAP = 2;
const FLOW_MAX_H = 156;

type FlowClick = (
  onLog: (family: string) => void,
  onRule: (family: string) => void,
  onKept: (family: string, outcome: string) => void,
  onDrop: (family: string, alertIds: string[]) => void,
  onQuiet: (family: string) => void,
) => () => void;

const FLOW_FILL = {
  ok: "#c5e6d6",
  warn: "#f3e2b8",
  crit: "#f4d0cb",
};
const FLOW_BAND = {
  ok: "#2f8662",
  warn: "#c48a28",
  crit: "#c4544c",
};
const FLOW_STROKE = {
  ok: "#8fc4aa",
  warn: "#e0c07a",
  crit: "#e4aaa4",
};
const FLOW_INK = {
  ok: "#1b7a4b",
  warn: "#8a5a10",
  crit: "#b42318",
};

function toneByFamily(families: string[], events: IntentEvent[], quiet: Map<string, number>) {
  const tone = new Map<string, "ok" | "warn" | "crit">();
  for (const event of events) {
    const next = event.priority === "严重" || event.priority === "高" ? "crit" : "warn";
    if (tone.get(event.family) !== "crit") tone.set(event.family, next);
  }
  for (const family of families) {
    if (family === "正常访问") tone.set(family, "ok");
    else if (!tone.has(family)) tone.set(family, "warn");
  }
  const quietFamilies = [...quiet.keys()];
  const quietTone = quietFamilies.length > 0 && quietFamilies.every((family) => tone.get(family) === "ok") ? "ok" : quietFamilies.some((family) => tone.get(family) === "crit") ? "crit" : "warn";
  tone.set("未命中", quietTone);
  tone.set("未告警", quietTone);
  return tone;
}

function worstTone(tones: ("ok" | "warn" | "crit")[]) {
  if (tones.includes("crit")) return "crit";
  if (tones.includes("warn")) return "warn";
  return "ok";
}

function layoutFlow(logs: LogRow[], kept: AlertRow[], dropped: AlertRow[], events: IntentEvent[]) {
  const families = unique(logs.map((row) => row.family)).sort((a, b) => {
    const count = (name: string) => logs.filter((row) => row.family === name).length;
    return count(b) - count(a) || a.localeCompare(b, "zh");
  });
  const quiet = new Map<string, number>();
  for (const row of logs) {
    if (row.verdict === "未告警") quiet.set(row.family, (quiet.get(row.family) ?? 0) + 1);
  }
  const familyTone = toneByFamily(families, events, quiet);
  const feeders = new Map<string, ("ok" | "warn" | "crit")[]>();
  const keptBands = new Map<string, number>();
  const bandSrc = new Map<string, string[]>();
  const rememberSrc = (key: string, src: string) => {
    if (!src) return;
    const list = bandSrc.get(key) ?? [];
    if (!list.includes(src)) list.push(src);
    bandSrc.set(key, list);
  };
  for (const row of kept) {
    const key = `${row.family}\n${row.outcome}`;
    keptBands.set(key, (keptBands.get(key) ?? 0) + 1);
    rememberSrc(key, row.src);
  }
  const dropBands = new Map<string, { count: number; ids: string[] }>();
  for (const row of dropped) {
    const key = `${row.family}\n${row.layer1}`;
    const cur = dropBands.get(key) ?? { count: 0, ids: [] };
    cur.count += 1;
    cur.ids.push(row.id);
    dropBands.set(key, cur);
    rememberSrc(key, row.src);
  }
  const rightOrder = ["success", "failed", "blocked", "重复", "抖动", "已知无效", "未告警"];
  const rank = (key: string) => {
    const index = rightOrder.indexOf(key);
    return index === -1 ? rightOrder.length : index;
  };
  const rightKeys = unique([
    ...[...keptBands.keys()].map((key) => key.split("\n")[1]),
    ...[...dropBands.keys()].map((key) => key.split("\n")[1]),
    ...(quiet.size ? ["未告警"] : []),
  ]).sort((a, b) => rank(a) - rank(b) || a.localeCompare(b, "zh"));
  const midKeys = [
    ...families.filter((family) => logs.some((row) => row.family === family && row.verdict === "已告警")),
    ...(quiet.size ? ["未命中"] : []),
  ];
  const leftValue = new Map(families.map((family) => [family, logs.filter((row) => row.family === family).length]));
  const midValue = new Map<string, number>();
  for (const family of families) {
    const hit = (leftValue.get(family) ?? 0) - (quiet.get(family) ?? 0);
    if (hit > 0) midValue.set(family, hit);
  }
  if (quiet.size) midValue.set("未命中", [...quiet.values()].reduce((sum, n) => sum + n, 0));
  const rightValue = new Map<string, number>();
  for (const [key, count] of keptBands) rightValue.set(key.split("\n")[1], (rightValue.get(key.split("\n")[1]) ?? 0) + count);
  for (const [key, band] of dropBands) rightValue.set(key.split("\n")[1], (rightValue.get(key.split("\n")[1]) ?? 0) + band.count);
  if (quiet.size) rightValue.set("未告警", [...quiet.values()].reduce((sum, n) => sum + n, 0));
  const unit = FLOW_MAX_H / Math.max(logs.length, 1);
  const piece = (count: number) => (count > 0 ? Math.max(22, count * unit) : 0);
  const outH = new Map<string, number>();
  for (const family of midKeys) {
    if (family === "未命中") continue;
    let sum = 0;
    for (const outcome of rightKeys) {
      const keptCount = keptBands.get(`${family}\n${outcome}`) ?? 0;
      const dropCount = dropBands.get(`${family}\n${outcome}`)?.count ?? 0;
      sum += piece(keptCount || dropCount);
    }
    if (sum > 0) outH.set(family, sum);
  }
  const quietH = new Map<string, number>();
  for (const [family, count] of quiet) quietH.set(family, piece(count));
  const quietTotal = [...quietH.values()].reduce((sum, n) => sum + n, 0);
  const leftH = new Map(families.map((family) => [family, (outH.get(family) ?? 0) + (quietH.get(family) ?? 0)]));
  const midH = new Map(outH);
  if (quietTotal > 0) midH.set("未命中", quietTotal);
  const rightH = new Map<string, number>();
  for (const outcome of rightKeys) {
    if (outcome === "未告警") {
      rightH.set(outcome, quietTotal);
      continue;
    }
    let sum = 0;
    for (const family of midKeys) {
      const keptCount = keptBands.get(`${family}\n${outcome}`) ?? 0;
      const dropCount = dropBands.get(`${family}\n${outcome}`)?.count ?? 0;
      sum += piece(keptCount || dropCount);
    }
    rightH.set(outcome, sum);
  }
  const place = (keys: string[], heights: Map<string, number>) => {
    let y = 20;
    const nodes = keys.filter((key) => (heights.get(key) ?? 0) > 0).map((key) => {
      const h = heights.get(key) ?? 0;
      const node = { key, y, h };
      y += h + FLOW_GAP;
      return node;
    });
    return { nodes, bottom: y };
  };
  const left = place(families, leftH);
  const mid = place(midKeys, midH);
  const right = place(rightKeys, rightH);
  const leftCursor = new Map(left.nodes.map((node) => [node.key, node.y]));
  const midIn = new Map(mid.nodes.map((node) => [node.key, node.y]));
  const midOut = new Map(mid.nodes.map((node) => [node.key, node.y]));
  const rightCursor = new Map(right.nodes.map((node) => [node.key, node.y]));
  const takeH = (cursor: Map<string, number>, key: string, thickness: number) => {
    const y = cursor.get(key) ?? 0;
    cursor.set(key, y + thickness);
    return { y, h: thickness };
  };
  const links: {
    key: string;
    d: string;
    color: string;
    title: string;
    tip: string;
    onClick: FlowClick;
  }[] = [];
  for (const family of families) {
    const hitH = outH.get(family) ?? 0;
    const quietN = quiet.get(family) ?? 0;
    if (hitH > 0) {
      const a = takeH(leftCursor, family, hitH);
      const b = takeH(midIn, family, hitH);
      links.push({
        key: `l-${family}`,
        d: band(FLOW_X[0] + FLOW_NODE_W, a.y, a.h, FLOW_X[1], b.y, b.h),
        color: FLOW_BAND[familyTone.get(family) ?? "warn"],
        title: `${family} ${(leftValue.get(family) ?? 0) - quietN} 条日志进入规则`,
        tip: "",
        onClick: (onLog) => () => onLog(family),
      });
    }
    if (quietN > 0) {
      const h = quietH.get(family) ?? 0;
      const a = takeH(leftCursor, family, h);
      const b = takeH(midIn, "未命中", h);
      links.push({
        key: `q-${family}`,
        d: band(FLOW_X[0] + FLOW_NODE_W, a.y, a.h, FLOW_X[1], b.y, b.h),
        color: FLOW_BAND[familyTone.get(family) ?? "ok"],
        title: `${family} ${quietN} 条未告警`,
        tip: "",
        onClick: (_onLog, _onRule, _onKept, _onDrop, onQuiet) => () => onQuiet(family),
      });
    }
  }
  for (const outcome of rightKeys) {
    for (const family of midKeys) {
      const keptCount = keptBands.get(`${family}\n${outcome}`) ?? 0;
      const drop = dropBands.get(`${family}\n${outcome}`);
      const count = keptCount || drop?.count || 0;
      const h = piece(count);
      if (!h || !midH.has(family)) continue;
      const a = takeH(midOut, family, h);
      const b = takeH(rightCursor, outcome, h);
      const ids = drop ? [...drop.ids].sort() : [];
      const lab = outcomeLab(outcome);
      const tone = familyTone.get(family) ?? "warn";
      const tones = feeders.get(outcome) ?? [];
      tones.push(tone);
      feeders.set(outcome, tones);
      links.push({
        key: `${keptCount ? "k" : "d"}-${family}-${outcome}`,
        d: band(FLOW_X[1] + FLOW_NODE_W, a.y, a.h, FLOW_X[2], b.y, b.h),
        color: FLOW_BAND[tone],
        title: `${family} → ${lab} ${count}`,
        tip: h <= 28 ? srcTip(bandSrc.get(`${family}\n${outcome}`) ?? [], count) : "",
        onClick: keptCount
          ? (_onLog, _onRule, onKept) => () => onKept(family, outcome)
          : (_onLog, _onRule, _onKept, onDrop) => () => onDrop(family, ids),
      });
    }
  }
  if (quietTotal > 0) {
    const a = takeH(midOut, "未命中", quietTotal);
    const b = takeH(rightCursor, "未告警", quietTotal);
    links.push({
      key: "quiet-out",
      d: band(FLOW_X[1] + FLOW_NODE_W, a.y, a.h, FLOW_X[2], b.y, b.h),
      color: FLOW_BAND[familyTone.get("未告警") ?? "ok"],
      title: `未告警 ${midValue.get("未命中") ?? 0}`,
      tip: "",
      onClick: (_onLog, _onRule, _onKept, _onDrop, onQuiet) => () => onQuiet(""),
    });
  }
  const shadeOf = (key: string, col: number) => {
    if (col === 2 && feeders.has(key)) return worstTone(feeders.get(key) ?? []);
    return familyTone.get(key) ?? "warn";
  };
  const colorOf = (key: string, col: number) => FLOW_FILL[shadeOf(key, col)];
  const inkOf = (key: string, col: number) => FLOW_INK[shadeOf(key, col)];
  const strokeOf = (key: string, col: number) => FLOW_STROKE[shadeOf(key, col)];
  const labelOf = (key: string) => (OUTCOME_LAB[key] ? outcomeLab(key) : key);
  const nodes = [
    ...left.nodes.map((node) => nodeBox(node, 0, leftValue, colorOf, inkOf, strokeOf, labelOf, (onLog) => () => onLog(node.key))),
    ...mid.nodes.map((node) => nodeBox(node, 1, midValue, colorOf, inkOf, strokeOf, labelOf, (_onLog, onRule, _onKept, _onDrop, onQuiet) => () => (node.key === "未命中" ? onQuiet("") : onRule(node.key)))),
    ...right.nodes.map((node) => nodeBox(node, 2, rightValue, colorOf, inkOf, strokeOf, labelOf, rightClick(node.key, dropBands))),
  ];
  return { height: Math.max(left.bottom, mid.bottom, right.bottom, 48), links, nodes };
}

function rightClick(key: string, dropBands: Map<string, { count: number; ids: string[] }>): FlowClick {
  return (_onLog, _onRule, onKept, onDrop, onQuiet) => () => {
    if (key === "未告警") {
      onQuiet("");
      return;
    }
    const dropIds = [...dropBands.entries()].filter(([band]) => band.endsWith(`\n${key}`)).flatMap(([, row]) => row.ids).sort();
    if (dropIds.length) {
      onDrop("", dropIds);
      return;
    }
    onKept("", key);
  };
}

function nodeBox(
  node: { key: string; y: number; h: number },
  col: number,
  values: Map<string, number>,
  colorOf: (key: string, col: number) => string,
  inkOf: (key: string, col: number) => string,
  strokeOf: (key: string, col: number) => string,
  labelOf: (key: string) => string,
  onClick: FlowClick,
) {
  const value = values.get(node.key) ?? 0;
  const label = labelOf(node.key);
  const text = `${label.length > 7 ? `${label.slice(0, 7)}…` : label} ${value}`;
  return {
    id: `${col}-${node.key}`,
    x: FLOW_X[col],
    y: node.y,
    h: node.h,
    color: colorOf(node.key, col),
    ink: inkOf(node.key, col),
    stroke: strokeOf(node.key, col),
    text,
    title: `${label} ${value}`,
    onClick,
  };
}

function band(x1: number, y1: number, h1: number, x2: number, y2: number, h2: number) {
  const c = (x2 - x1) / 2;
  return `M ${x1} ${y1} C ${x1 + c} ${y1}, ${x2 - c} ${y2}, ${x2} ${y2} L ${x2} ${y2 + h2} C ${x2 - c} ${y2 + h2}, ${x1 + c} ${y1 + h1}, ${x1} ${y1 + h1} Z`;
}

function Block({
  title,
  active,
  innerRef,
  extra,
  children,
}: {
  title: string;
  active?: boolean;
  innerRef?: RefObject<HTMLElement | null>;
  extra?: ReactNode;
  children: ReactNode;
}) {
  return (
    <section ref={innerRef} className={`mt-2 border-t border-line pt-1.5 ${active ? "rounded-md ring-2 ring-primary/40" : ""}`}>
      <div className="mb-1 flex items-center gap-2 text-[12px] font-medium">
        <span>{title}</span>
        {extra}
      </div>
      {children}
    </section>
  );
}

function Metric({ on, onClick, children }: { on: boolean; onClick: () => void; children: ReactNode }) {
  return (
    <button type="button" className={`rounded-md px-1.5 py-0.5 ${on ? "bg-selected text-primary" : "text-dim hover:bg-hover"}`} onClick={onClick}>
      {children}
    </button>
  );
}

function Pick({ on, onClick, children }: { on: boolean; onClick: () => void; children: ReactNode }) {
  return (
    <button type="button" className={`rounded-full ${on ? "ring-2 ring-primary/50" : ""}`} onClick={onClick}>
      {children}
    </button>
  );
}

function sameDrill(a: Drill | null, b: Drill) {
  return JSON.stringify(a) === JSON.stringify(b);
}

function Empty({ children }: { children: ReactNode }) {
  return <p className="text-[12px] text-dim">{children}</p>;
}
