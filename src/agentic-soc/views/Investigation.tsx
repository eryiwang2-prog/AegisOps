import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import {
  Database,
  Globe,
  HardDrive,
  Key,
  Scale,
  Search,
  Send,
  Server,
  ShieldCheck,
  Tags,
  User,
} from "lucide-react";
import { catalogMcp } from "../catalog";
import { AGENTS, EVIDENCE, PIPELINE, tenantById, workspaceOf } from "../data";
import { evidenceOf, hitPipeline, workspaceFromHit } from "../runtime";
import { aggregateIocs, collectIocMentions, extractIocs, formatIocCopy, IOC_KIND_LABEL, IOC_KIND_ORDER, splitIocs, type IocAgg } from "../ioc";
import {
  KIND_LABEL,
  agentDef,
  agentDuration,
  formatElapsed,
  groupTimeline,
  pendingGated,
  riskTag,
  workLabel,
  type InvestigationState,
  type TimelineEntry,
} from "../engine";
import { quotaSnapshot, useApp, useSelectedCase } from "../state";
import {
  buildDispositionReview,
  containmentPlanForCase,
  evaluateDisposition,
  executeContainment,
  executeRollback,
  type DispositionCheckState,
} from "../controlPlane";
import type { AgentId, CaseIssue, CaseRecord, CaseWorkspace, EntityKind, RouteEntity, Severity, ToolRisk } from "../types";
import { Btn, Chip, IocAtom, Mono, Panel, Sev, StatusChip, VerdictChip } from "../ui";

const AGENT_ICON = {
  A: Tags,
  B: Database,
  C: Search,
  D: ShieldCheck,
  E: Scale,
  F: Send,
} as const;

const ENTITY_ICON: Record<EntityKind, typeof User> = {
  actor: User,
  host: Server,
  asset: HardDrive,
  session: Key,
  dest: Globe,
};

export default function Investigation({
  record,
  workspace,
}: {
  record?: CaseRecord;
  workspace?: CaseWorkspace;
} = {}) {
  const { state, dispatch } = useApp();
  const quota = quotaSnapshot(state);
  const blocked = quota.blocked;
  const selected = useSelectedCase();
  const rec = (record && state.focusCase?.id === record.id ? state.focusCase : record) ?? selected;
  const feedback = state.caseFeedback[rec.id] ?? { falsePositive: false, updatedAt: "" };
  const synced = !record || state.selectedId === record.id || state.focusCase?.id === record.id;
  const inv = state.investigation;
  const seq = useMemo(
    () => PIPELINE[rec.id] ?? (rec.ruleId ? hitPipeline(rec, state.ingest) : []),
    [rec.id, rec.ruleId, rec.sourceId, rec.sourceQuery, rec.severity, rec.family, rec.snippet, rec.alertCount, rec.mitre, rec.mitreAfter, state.ingest],
  );
  const logRef = useRef<HTMLDivElement>(null);
  const [mode, setMode] = useState<"journal" | "table">("journal");
  const [graphTab, setGraphTab] = useState<"graph" | "evidence">("graph");
  const [ioc, setIoc] = useState<string | null>(null);
  const [copied, setCopied] = useState<string | null>(null);
  const [containRunning, setContainRunning] = useState(false);
  const [containError, setContainError] = useState("");
  const [, setNow] = useState(0);
  const from = tenantById(rec.tenantFrom);
  const to = tenantById(rec.tenantTo);
  const ws = workspace ?? (rec.ruleId ? workspaceFromHit(rec) : workspaceOf(rec.id));
  const catalog = rec.ruleId ? evidenceOf(rec) : (EVIDENCE[rec.id] ?? []);
  const evidence = catalog.filter((e) => inv.evidenceIds.includes(e.id));
  const groups = useMemo(() => groupTimeline(inv.log), [inv.log]);
  const sortedIssues = useMemo(
    () => [...ws.issues].sort((a, b) => a.at.localeCompare(b.at)),
    [ws.issues],
  );
  const knownIocs = useMemo(() => {
    const inv = ws.inventory;
    return [
      ...ws.issues.flatMap((x) => x.entities),
      ...ws.entities.map((e) => e.label),
      ...inv.users,
      ...inv.hosts,
      ...inv.artifacts,
      ...inv.ips,
    ];
  }, [ws]);
  const iocAgg = useMemo(() => {
    const mentions = [
      ...ws.issues.flatMap((iss) => collectIocMentions(`${iss.title} ${iss.detail}`, iss.entities)),
      ...inv.log.flatMap((line) => collectIocMentions(line.text)),
    ];
    return aggregateIocs(mentions);
  }, [ws.issues, inv.log]);
  const pickIoc = (value: string) => setIoc((cur) => (cur === value ? null : value));
  const copyIoc = (value: string) => {
    const text = value === "__all__" ? formatIocCopy(iocAgg) : value;
    void navigator.clipboard.writeText(text).then(() => {
      setCopied(value);
      window.setTimeout(() => setCopied((cur) => (cur === value ? null : cur)), 1600);
    });
  };
  const spanStart = sortedIssues[0]?.at ?? inv.log[0]?.at ?? "—";
  const spanEnd =
    inv.log.length > 0
      ? `+${formatElapsed(inv.log[inv.log.length - 1].elapsedMs)}`
      : (sortedIssues[sortedIssues.length - 1]?.at ?? "—");
  const gated = pendingGated(inv.log);
  const elapsedMs =
    inv.startedAt == null
      ? null
      : inv.running
        ? Date.now() - inv.startedAt
        : (inv.log[inv.log.length - 1]?.elapsedMs ?? 0);
  const elapsed = elapsedMs != null ? formatElapsed(elapsedMs) : null;

  useEffect(() => {
    if (!synced || !inv.running) return;
    if (inv.cursor >= seq.length) {
      dispatch({ type: "pipeline-finish" });
      return;
    }
    const ev = seq[inv.cursor];
    const t = setTimeout(() => dispatch({ type: "pipeline-tick" }), ev.delay);
    return () => clearTimeout(t);
  }, [synced, inv.running, inv.cursor, rec.id, seq, dispatch]);

  useEffect(() => {
    if (!inv.running) return;
    const t = setInterval(() => setNow(Date.now()), 250);
    return () => clearInterval(t);
  }, [inv.running]);

  useEffect(() => {
    setIoc(null);
    setCopied(null);
    setContainError("");
  }, [rec.id]);

  useEffect(() => {
    logRef.current?.scrollTo({ top: logRef.current.scrollHeight, behavior: "smooth" });
  }, [inv.log.length, mode]);

  // Three-stage flow: 分析 (done on open) → 调查 (tokens) → 处置 (批准遏制 / ChatOps).
  const analysisDone = Boolean(rec.why || ws.summaryPending?.length || ws.issues.length);
  const investigateRunning = inv.running || rec.status === "investigating";
  const investigateDone =
    inv.finished ||
    ["awaiting_chatops", "awaiting_containment", "contained", "closed_authorized", "auto_closed"].includes(
      rec.status,
    );
  const canStart = rec.status === "queued" && !investigateRunning && !investigateDone && !blocked;
  const canRestart = !investigateRunning && !blocked && investigateDone;
  const showChat = rec.status === "awaiting_chatops" || state.chatops.open;
  const chatopsConnected = state.mcp["chatops-dingtalk"]?.connection?.state === "connected";
  const chatBody =
    ws.chatops?.body ?? `系统检测到账号 ${rec.actor} 的异常行为：${rec.title}。是否为您本人授权？`;
  const chatTo = ws.chatops?.to ?? rec.actor;
  const containItems = ws.contain ?? ["吊销相关会话", "限制源访问", "工单进入处置中"];
  const controlPlan = containmentPlanForCase(rec, containItems);
  const controlRun = state.controlRuns[rec.id];
  const executed = state.containDone[rec.id] ?? [];
  const containDone = rec.status === "contained" || executed.length > 0;
  const withdrawn = controlRun?.kind === "withdraw";
  const evaluation = evaluateDisposition(rec, controlPlan);
  const review = controlRun ? buildDispositionReview(rec, controlRun, controlRun.review?.businessAck ?? null) : undefined;
  const landed = controlRun?.results.some((result) => result.status === "applied") ?? false;
  const canDispose =
    synced &&
    analysisDone &&
    controlPlan.length > 0 &&
    !withdrawn &&
    !containDone &&
    !containRunning &&
    rec.status !== "closed_authorized";
  const businessOpen = landed && (review?.checks.some((check) => check.id === "business" && check.state === "open") ?? false);
  const disposePending = canDispose || businessOpen;
  const doneAgents = AGENTS.filter((agent) => inv.agents[agent.id].status === "done").length;
  const verdictLab = inv.verdict === "malicious" ? "恶意" : inv.verdict === "suspicious" ? "可疑" : inv.verdict === "benign" ? "良性" : "待裁决";
  const investigateAdvice = [...inv.log].reverse().find((line) => line.agent === "E" && line.kind === "done")?.text ?? "";
  const analysisConclusion = rec.why || ws.summaryPending[0] || "还没有降噪结论。";
  const analysisNext = rec.status === "closed_authorized"
    ? "授权关闭，不必再处置。"
    : containDone
      ? "回看处置回执，确认业务和效果。"
      : withdrawn
        ? "遏制已撤回。要继续就恢复遏制。"
        : controlRun?.kind === "apply" && !controlRun.ok
          ? "控制面未落地，再批准遏制。"
          : showChat && !state.chatops.reply
            ? `先确认 ${chatTo} 是否本人授权，否认后再批准遏制。`
            : controlPlan.length
              ? "批准遏制。调查可以并行，不挡住这一步。"
              : blocked
                ? "日配额已满，六岗不能启动。这条事件也没有可执行的控制动作。"
                : "启动调查，补齐裁决后再决定。";
  const investigateConclusion = investigateRunning
    ? `六岗进行中，${doneAgents} / 6 已完成。`
    : investigateDone
      ? `裁决${verdictLab}，置信 ${inv.confidence.toFixed(2)}。${investigateAdvice}`.trim()
      : blocked
        ? "六岗未启动。降噪结论还没有被裁决复核。"
        : "六岗未启动。当前只有降噪结论，还没有裁决。";
  const investigateNext = investigateRunning
    ? "等裁决写完，再决定是否批准遏制。"
    : investigateDone && inv.verdict === "benign"
      ? "不必封禁。"
      : investigateDone && showChat && !state.chatops.reply
        ? `录入 ${chatTo} 是否本人授权。`
        : investigateDone && containDone
          ? "核对业务是否受影响，并确认效果。"
          : investigateDone && controlPlan.length
            ? "批准遏制。"
            : blocked
              ? controlPlan.length
                ? "处理日配额后再启动调查。处置不依赖六岗，可先批准遏制。"
                : "处理日配额后再启动调查。"
              : "启动调查。";
  const investigateHint = investigateRunning
    ? "六岗进行中"
    : investigateDone
      ? `裁决${verdictLab}`
      : blocked
        ? "日配额已满，调查未启动"
        : "还没有裁决";
  const disposeHint = containRunning
    ? "正在回写 MCP 回执"
    : containDone
    ? "遏制已批准。回看结果、风险、业务和效果"
    : withdrawn
      ? "已撤回，未调用 MCP"
      : controlRun && !controlRun.ok
        ? "控制面未落地，可再批准"
        : controlPlan.length
          ? "可直接评估并批准"
          : "这条事件没有可执行的控制动作";
  const containWhy = containDone
    ? "回滚会撤销已落地的 MCP 动作，并重新核风险、业务和效果"
    : withdrawn
      ? "已撤回，未调用 MCP"
      : evaluation;
  const stageCounts = {
    pending:
      (canStart ? 1 : 0) +
      (disposePending ? 1 : 0) +
      (showChat && !state.chatops.reply && !state.chatops.sent ? 1 : 0),
    running: (investigateRunning ? 1 : 0) + (containRunning ? 1 : 0) + (showChat && state.chatops.sent && !state.chatops.reply ? 1 : 0),
    done:
      (analysisDone ? 1 : 0) +
      (investigateDone && !investigateRunning ? 1 : 0) +
      (containDone || rec.status === "closed_authorized" ? 1 : 0),
  };

  const approveContainment = async () => {
    if (!analysisDone || controlPlan.length === 0 || containRunning || withdrawn || containDone) return;
    setContainRunning(true);
    setContainError("");
    try {
      const execution = await executeContainment(rec, controlPlan, "Analyst", (partial) => {
        dispatch({ type: "contain-progress", execution: partial });
      });
      dispatch({ type: "contain-complete", execution });
      if (!execution.ok) setContainError("控制面未全部落地。结果、风险、业务和效果已按回执写上。");
    } catch (error) {
      setContainError(error instanceof Error ? error.message : "遏制调用失败");
    } finally {
      setContainRunning(false);
    }
  };

  const cancelContainment = async () => {
    if (containRunning) return;
    if (!containDone) {
      setContainError("");
      dispatch({ type: "disposition-withdraw" });
      return;
    }
    setContainRunning(true);
    setContainError("");
    try {
      const previous = controlRun ?? {
        caseId: rec.id,
        approvedBy: "Analyst",
        startedAt: new Date().toISOString(),
        finishedAt: new Date().toISOString(),
        ok: true,
        kind: "apply" as const,
        results: [],
      };
      const execution = await executeRollback(rec, previous, "Analyst");
      dispatch({ type: "contain-cancel", execution });
      if (!execution.ok) setContainError("回滚失败，已执行步骤未改动。");
    } catch (error) {
      setContainError(error instanceof Error ? error.message : "遏制回滚失败");
    } finally {
      setContainRunning(false);
    }
  };

  const bullets =
    inv.startedAt == null
      ? ws.summaryPending
      : ws.summaryDone.slice(0, Math.max(2, Math.min(ws.summaryDone.length, doneAgents + (inv.running ? 1 : 0))));
  const mitre = rec.mitre?.length ? rec.mitre : [];

  return (
    <div className="flex h-full min-h-0 flex-col gap-3">
      <div className="grid min-h-0 flex-1 grid-cols-1 gap-3 xl:grid-cols-[minmax(0,1fr)_272px]">
        <div className="flex min-w-0 flex-col gap-3">
          <div className="card px-3 py-3">
            <div className="flex flex-wrap items-start justify-between gap-2">
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-1.5">
                <Sev value={rec.severity} />
                <StatusChip status={rec.status} />
                {inv.verdict !== "pending" && <VerdictChip value={inv.verdict} />}
                <Mono>{rec.id}</Mono>
                {rec.id.startsWith("INC-SSH-") ? (
                  <Chip tone="ok">已验证回放</Chip>
                ) : null}
                {feedback.falsePositive ? <Chip tone="crit">已标记误报</Chip> : null}
                <span className="rounded-full bg-chip-info-bg px-2 py-px text-[11px] text-chip-info">{rec.family}</span>
              </div>
              <h2 className="mt-2 text-[18px] font-semibold tracking-tight">{rec.title}</h2>
              <div className="mt-2 max-w-3xl">
                <div className="flex items-center gap-1.5 text-[11px] text-chip-info">
                  <span className="h-1.5 w-1.5 rounded-full bg-primary" />
                  AI 摘要
                </div>
                <ul className="mt-1 space-y-0.5 text-[12px] leading-5">
                  {bullets.map((b) => (
                    <li key={b} className="flex gap-2">
                      <span className="mt-[7px] h-1 w-1 shrink-0 rounded-full bg-dim" />
                      <span>{b}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </div>
            <div className="flex flex-wrap gap-1.5">
              <Btn
                tone={feedback.falsePositive ? "danger" : "ghost"}
                title={feedback.falsePositive ? "取消误报标记" : "将此事件标记为误报"}
                onClick={() => dispatch({ type: "toggle-case-false-positive", caseId: rec.id })}
              >
                {feedback.falsePositive ? "取消误报" : "标记误报"}
              </Btn>
              <Btn
                disabled={!synced || investigateRunning || (!canStart && !canRestart)}
                tone="primary"
                title={
                  blocked && !investigateDone
                    ? "日配额已满，调查未启动"
                    : canRestart
                      ? "重跑六岗；已批准的遏制不自动撤销"
                      : canStart
                        ? "启动六岗调查（消耗 Token）"
                        : undefined
                }
                onClick={() => dispatch({ type: "pipeline-start" })}
              >
                {investigateRunning
                  ? "调查中"
                  : canStart
                    ? "启动调查"
                    : canRestart
                      ? "重新调查"
                      : investigateDone
                        ? "调查完成"
                        : "启动调查"}
              </Btn>
              {blocked && !investigateDone && !investigateRunning ? (
                <span className="inline-flex h-8 max-w-[220px] items-center text-[11px] leading-4 text-warn" title={quota.bars.find((b) => b.level === "halt")?.text}>
                  日配额已满，调查未启动
                </span>
              ) : null}
              {showChat && !state.chatops.sent && (
                <Btn onClick={() => dispatch({ type: "chatops-send" })}>
                  {chatopsConnected ? "发送 ChatOps" : "生成待发送消息"}
                </Btn>
              )}
              {rec.status !== "closed_authorized" && controlPlan.length > 0 ? (
                containDone ? (
                  <>
                    <span className="inline-flex h-8 items-center rounded-lg bg-chip-ok-bg px-2.5 text-[12px] text-ok" title={executed.join("；")}>
                      已处置 · {executed.length || containItems.length} 步
                    </span>
                    <Btn disabled={!synced || containRunning} title={containWhy} onClick={cancelContainment}>
                      {containRunning ? "回滚中…" : "回滚遏制"}
                    </Btn>
                  </>
                ) : withdrawn ? (
                  <Btn disabled={!synced} onClick={() => dispatch({ type: "disposition-restore" })}>
                    恢复遏制
                  </Btn>
                ) : (
                  <>
                    <Btn tone="danger" disabled={!canDispose} title={containWhy} onClick={approveContainment}>
                      {containRunning ? "批准中…" : "批准遏制"}
                    </Btn>
                    <Btn disabled={!synced || containRunning} title="撤回待批准的遏制，不调用 MCP" onClick={cancelContainment}>
                      撤回遏制
                    </Btn>
                  </>
                )
              ) : null}
            </div>
          </div>
          </div>

          <Panel padded={false}>
            <div className="flex items-center justify-between gap-2 border-b border-line px-3">
              <div className="flex gap-x-3 text-[12px]">
                {(
                  [
                    ["graph", "聚类图谱"],
                    ["evidence", "证据"],
                  ] as const
                ).map(([key, label]) => (
                  <button
                    key={key}
                    type="button"
                    className={`-mb-px border-b-2 py-1.5 ${
                      graphTab === key ? "border-primary text-primary" : "border-transparent text-mute hover:text-ink"
                    }`}
                    onClick={() => setGraphTab(key)}
                  >
                    {label}
                    {key === "evidence" ? (
                      <span className="ml-1 tabular-nums text-[11px] text-dim">
                        {evidence.length || catalog.length}
                      </span>
                    ) : null}
                  </button>
                ))}
              </div>
              <span className="text-[11px] text-dim">
                {inv.running ? "六岗推进中" : inv.finished ? "因果链已闭合" : "因果链已聚类 · 岗位待命"}
              </span>
            </div>

            {graphTab === "graph" ? (
              <div className="pb-2">
                <Causality
                  entities={ws.entities}
                  issues={ws.issues}
                  live={inv.running || inv.finished}
                  selected={ioc}
                  onPick={pickIoc}
                />
                <Storyline
                  kind="agents"
                  log={inv.log}
                  agents={inv.agents}
                  running={inv.running}
                  lastAgent={inv.lastAgent}
                />
              </div>
            ) : (
              <div className="max-h-[280px] overflow-auto px-3 py-2">
                {(catalog.length === 0 ? [] : catalog).length === 0 ? (
                  <p className="text-[12px] text-mute">本案暂无证据句柄。</p>
                ) : (
                  <ul className="space-y-2">
                    {catalog.map((e) => {
                      const got = inv.evidenceIds.includes(e.id);
                      return (
                        <li key={e.id} className="border-t border-line pt-2 first:border-t-0 first:pt-0">
                          <div className="flex justify-between gap-2 text-[11px]">
                            <span className="mono text-mute">{catalogMcp(state).find((s) => s.id === e.source)?.name ?? e.source}</span>
                            <Chip tone={got ? "ok" : "mute"}>{got ? `${e.hits} 条` : "待采集"}</Chip>
                          </div>
                          <p className="mt-0.5 text-[12px] leading-5">{got ? e.snippet : "调查后取回证据。"}</p>
                          {got ? <p className="mt-0.5 text-[11px] text-dim">{e.minimized.join(" · ")}</p> : null}
                          {got && e.query ? (
                            <pre className="mt-1 overflow-auto bg-code p-2 font-mono text-[11px] leading-4 text-mute">
                              {e.queryLang}
                              {"\n"}
                              {e.query}
                            </pre>
                          ) : null}
                        </li>
                      );
                    })}
                  </ul>
                )}
              </div>
            )}
          </Panel>

          <Panel padded={false} className="flex min-h-[420px] flex-col">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line bg-panel-2 px-3 py-2">
              <div>
                <div className="text-[12px] font-medium text-ink">时间线</div>
                <div className="mt-0.5 flex flex-wrap items-baseline gap-x-2 font-mono text-[12px] tabular-nums">
                  <span className="text-ink">{spanStart}</span>
                  <span className="text-path">——</span>
                  <span className="text-ink">{spanEnd}</span>
                  {elapsed ? <span className="text-primary">调查 {elapsed}</span> : <span className="text-dim">告警聚类</span>}
                </div>
                {iocAgg.length > 0 ? (
                  <IocBank
                    items={iocAgg}
                    selected={ioc}
                    copied={copied}
                    onPick={pickIoc}
                    onCopy={copyIoc}
                  />
                ) : null}
              </div>
              <div className="flex items-center gap-2 text-[11px]">
                <span className="text-dim">{sortedIssues.length + inv.log.length} 条</span>
                <button
                  type="button"
                  className={`px-1.5 ${mode === "journal" ? "text-primary" : "text-dim hover:text-ink"}`}
                  onClick={() => setMode("journal")}
                >
                  日志
                </button>
                <span className="text-dim">/</span>
                <button
                  type="button"
                  className={`px-1.5 ${mode === "table" ? "text-primary" : "text-dim hover:text-ink"}`}
                  onClick={() => setMode("table")}
                >
                  表格
                </button>
              </div>
            </div>

            <div ref={logRef} className="min-h-0 flex-1 overflow-auto">
              {mode === "journal" ? (
                <ol className="relative py-2">
                  <span className="absolute top-3 bottom-3 left-[calc(4.75rem+8px)] w-px bg-path-line" />
                  {sortedIssues.map((iss) => (
                    <li key={iss.id} className="grid grid-cols-[4.75rem_16px_minmax(0,1fr)] gap-x-0 px-3 py-2">
                      <TimeRail clock={iss.at} sub="告警" />
                      <span className="relative z-[1] mt-1.5 flex justify-center">
                        <SevDot value={iss.severity} />
                      </span>
                      <div className="min-w-0 pl-2">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="text-[13px]">{iss.title}</span>
                          <Sev value={iss.severity} />
                        </div>
                        <p className="mt-0.5 text-[12px] leading-5">
                          <IocText text={iss.detail} known={knownIocs} selected={ioc} onPick={pickIoc} onCopy={copyIoc} copied={copied} />
                        </p>
                      </div>
                    </li>
                  ))}
                  {inv.startedAt != null ? (
                    <li className="grid grid-cols-[4.75rem_16px_minmax(0,1fr)] px-3 py-1.5">
                      <TimeRail clock={inv.log[0]?.at ?? stampNow()} sub="启动" />
                      <span className="relative z-[1] mt-1.5 flex justify-center">
                        <span className="h-2 w-2 rounded-full bg-primary" />
                      </span>
                      <div className="pl-2 text-[11px] text-primary">调查开始 · A→F 写入</div>
                    </li>
                  ) : (
                    <li className="grid grid-cols-[4.75rem_16px_minmax(0,1fr)] px-3 py-1.5">
                      <div />
                      <span className="relative z-[1] mt-1.5 flex justify-center">
                        <span className="h-2 w-2 rounded-full bg-line" />
                      </span>
                      <p className="pl-2 text-[12px] text-mute">启动调查后写入时间线。</p>
                    </li>
                  )}
                  {groups.map((group, gi) => {
                    const head = group[0];
                    const tail = group[group.length - 1];
                    const def = agentDef(head.agent);
                    const span = Math.max(0, tail.elapsedMs - head.elapsedMs);
                    const live = inv.running && inv.lastAgent === head.agent;
                    return (
                      <li key={gi} className="grid grid-cols-[4.75rem_16px_minmax(0,1fr)] px-3 py-2">
                        <TimeRail clock={`+${formatElapsed(head.elapsedMs)}`} sub={head.at} />
                        <span className="relative z-[1] mt-1.5 flex justify-center">
                          <span
                            className={`h-2.5 w-2.5 rounded-full ${
                              live ? "bg-primary node-live" : tail.kind === "done" ? "bg-ok" : "bg-path"
                            }`}
                          />
                        </span>
                        <div className="min-w-0 pl-2">
                          <div className="flex flex-wrap items-baseline gap-x-2 text-[12px]">
                            <span className="font-medium">
                              {head.agent} · {def.role}
                            </span>
                            <span className="mono text-[11px] text-mute">历时 {formatElapsed(span)}</span>
                          </div>
                          <ul className="mt-1 space-y-1.5">
                            {group.map((line, i) => (
                              <li key={`${line.at}-${line.kind}-${i}`}>
                                <div className="flex gap-2 text-[12px] leading-5">
                                  <span className="w-14 shrink-0 pt-px font-mono text-[11px] text-primary">
                                    {KIND_LABEL[line.kind]}
                                  </span>
                                  <span className={line.kind === "done" ? "text-ok" : "text-ink"}>
                                    <IocText text={line.text} known={knownIocs} selected={ioc} onPick={pickIoc} onCopy={copyIoc} copied={copied} />
                                    {live && i === group.length - 1 ? <span className="caret" /> : null}
                                  </span>
                                  {line.kind === "tool" ? <RiskChip risk={line.risk} gated={line.gated} /> : null}
                                </div>
                                {line.query && (
                                  <pre className="mt-1 overflow-auto bg-code p-2 font-mono text-[11px] leading-4 text-mute">
                                    {line.queryLang}
                                    {"\n"}
                                    {line.query}
                                  </pre>
                                )}
                              </li>
                            ))}
                          </ul>
                        </div>
                      </li>
                    );
                  })}
                </ol>
              ) : (
                <table className="w-full text-left text-[12px]">
                  <thead className="sticky top-0 bg-panel-2 text-[11px] text-dim">
                    <tr>
                      <th className="sticky left-0 bg-panel-2 px-3 py-1.5 font-normal">时间</th>
                      <th className="px-3 py-1.5 font-normal">+t</th>
                      <th className="px-3 py-1.5 font-normal">主体</th>
                      <th className="px-3 py-1.5 font-normal">类型</th>
                      <th className="px-3 py-1.5 font-normal">门闩</th>
                      <th className="px-3 py-1.5 font-normal">威胁指标</th>
                      <th className="px-3 py-1.5 font-normal">记录</th>
                    </tr>
                  </thead>
                  <tbody>
                    {sortedIssues.map((iss) => (
                      <tr key={iss.id} className="border-t border-line align-top">
                        <td className="sticky left-0 bg-panel px-3 py-1.5 font-mono text-[12px] font-medium whitespace-nowrap">
                          {iss.at}
                        </td>
                        <td className="px-3 py-1.5 font-mono text-[11px] text-dim">告警</td>
                        <td className="px-3 py-1.5 whitespace-nowrap">聚类</td>
                        <td className="px-3 py-1.5 text-dim">告警</td>
                        <td className="px-3 py-1.5">
                          <Sev value={iss.severity} />
                        </td>
                        <td className="px-3 py-1.5">
                          <div className="flex flex-wrap gap-1">
                            {iss.entities.map((ent) => (
                              <IocAtom
                                key={ent}
                                value={ent}
                                active={ioc === ent}
                                copied={copied === ent}
                                onClick={pickIoc}
                                onCopy={copyIoc}
                              />
                            ))}
                          </div>
                        </td>
                        <td className="px-3 py-1.5">{iss.title}</td>
                      </tr>
                    ))}
                    {inv.log.map((line, i) => {
                      const def = agentDef(line.agent);
                      return (
                        <tr key={`${line.at}-${i}`} className="border-t border-line align-top">
                          <td className="sticky left-0 bg-panel px-3 py-1.5 font-mono text-[12px] font-medium whitespace-nowrap">
                            {line.at}
                          </td>
                          <td className="px-3 py-1.5 font-mono text-[12px] text-primary whitespace-nowrap">
                            +{formatElapsed(line.elapsedMs)}
                          </td>
                          <td className="px-3 py-1.5 whitespace-nowrap">
                            {line.agent} {def.role}
                          </td>
                          <td className="px-3 py-1.5 text-dim">{KIND_LABEL[line.kind]}</td>
                          <td className="px-3 py-1.5">
                            {line.kind === "tool" ? <RiskChip risk={line.risk} gated={line.gated} /> : <span className="text-dim">—</span>}
                          </td>
                          <td className="px-3 py-1.5">
                            <div className="flex flex-wrap gap-1">
                              {extractIocs(line.text, knownIocs).map((hit) => (
                                <IocAtom
                                  key={hit.value}
                                  value={hit.value}
                                  kind={hit.kind}
                                  active={ioc === hit.value}
                                  copied={copied === hit.value}
                                  onClick={pickIoc}
                                  onCopy={copyIoc}
                                />
                              ))}
                            </div>
                          </td>
                          <td className="px-3 py-1.5">
                            <IocText text={line.text} known={knownIocs} selected={ioc} onPick={pickIoc} onCopy={copyIoc} copied={copied} />
                            {line.query ? (
                              <pre className="mt-1 overflow-auto bg-code p-2 font-mono text-[11px] text-mute">{line.query}</pre>
                            ) : null}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              )}
            </div>
          </Panel>
        </div>

        <aside className="card flex flex-col">
          <div className="border-b border-line px-3 py-2">
            <div className="text-[13px] font-medium">决议中心</div>
            <div className="mt-1.5 flex gap-3 text-[11px]">
              <RailCount n={stageCounts.pending} label="待处理" tone="warn" />
              <RailCount n={stageCounts.running} label="进行中" tone="info" />
              <RailCount n={stageCounts.done} label="已完成" tone="ok" />
            </div>
          </div>

          <ul className="flex-1 space-y-0 border-b border-line">
            <RailItem
              title="分析"
              state={analysisDone ? "done" : "ready"}
              label={analysisDone ? "已完成" : "待分析"}
              hint={analysisDone ? "降噪已经收成这一件" : "还没有降噪结论"}
            >
              <StageNote conclusion={analysisConclusion} next={analysisNext} />
            </RailItem>
            <RailItem
              title="调查"
              state={
                investigateRunning
                  ? "progress"
                  : investigateDone
                    ? "done"
                    : blocked
                      ? "blocked"
                      : "ready"
              }
              label={
                investigateRunning
                  ? "调查中"
                  : investigateDone
                    ? "已完成"
                    : blocked
                      ? "配额已满"
                      : "待启动"
              }
              hint={investigateHint}
            >
              <StageNote conclusion={investigateConclusion} next={investigateNext} />
              {canStart ? (
                <div className="mt-1.5">
                  <Btn disabled={!synced} onClick={() => dispatch({ type: "pipeline-start" })}>
                    启动调查
                  </Btn>
                </div>
              ) : null}
              {blocked && !investigateDone && !investigateRunning ? (
                <p className="mt-1 text-[12px] text-warn">日配额已满，六岗不能启动。处置仍可按分析结论执行。</p>
              ) : null}
            </RailItem>
            {showChat ? (
              <RailItem
                title="ChatOps 确认"
                state={state.chatops.reply ? "done" : state.chatops.sent ? "progress" : "ready"}
                hint={chatTo}
              >
                <p className="mt-1 text-[12px] leading-5">{chatBody}</p>
                {!chatopsConnected ? (
                  <p className="mt-1 text-[11px] text-warn">钉钉未连接，仅本地录入。</p>
                ) : null}
                {!state.chatops.sent && (
                  <div className="mt-1.5">
                    <Btn onClick={() => dispatch({ type: "chatops-send" })}>
                      {chatopsConnected ? "发送 ChatOps" : "生成待发送消息"}
                    </Btn>
                  </div>
                )}
                {state.chatops.sent && !state.chatops.reply && (
                  <div className="mt-1.5 flex gap-1.5">
                    <Btn onClick={() => dispatch({ type: "chatops-reply", reply: "yes" })}>录入：本人授权</Btn>
                    <Btn tone="danger" onClick={() => dispatch({ type: "chatops-reply", reply: "no" })}>
                      录入：否认本人
                    </Btn>
                  </div>
                )}
                {state.chatops.reply === "yes" && <p className="mt-1 text-[12px] text-ok">已关闭为授权调阅。未封禁。</p>}
                {state.chatops.reply === "no" && rec.status !== "contained" && (
                  <p className="mt-1 text-[12px] text-crit">对方否认。遏制需值班员批准。</p>
                )}
              </RailItem>
            ) : null}
            <RailItem
              title="处置"
              state={
                containDone || rec.status === "closed_authorized"
                  ? "done"
                  : containRunning
                    ? "progress"
                    : withdrawn
                      ? "locked"
                      : controlPlan.length
                        ? "ready"
                        : "locked"
              }
              label={
                containDone || rec.status === "closed_authorized"
                  ? "已处置"
                  : containRunning
                    ? "处置中"
                    : withdrawn
                      ? "已撤回"
                      : controlRun && !controlRun.ok
                        ? "未落地"
                        : controlPlan.length
                          ? "待处置"
                          : "无可执行"
              }
              hint={disposeHint}
            >
              {rec.status === "closed_authorized" ? (
                <p className="mt-1 text-[12px] text-ok">授权关闭，无需遏制。</p>
              ) : (
                <>
                  <ol className="mt-1 space-y-1.5 text-[12px] leading-5">
                    <li>
                      <div className="text-ink">1. 评估</div>
                      <p className="text-mute">{evaluation}</p>
                    </li>
                    {(review?.checks ?? [
                      { id: "result" as const, label: "结果", state: "open" as const, detail: "批准后按 MCP 回执写入。" },
                      { id: "risk" as const, label: "风险", state: "open" as const, detail: "看这次动作会不会碰到业务主机或内网地址。" },
                      { id: "business" as const, label: "业务", state: "open" as const, detail: "落地后由值班确认目标是否仍可访问。" },
                      { id: "effect" as const, label: "效果", state: "open" as const, detail: "以控制面回执为准，不把未回读的日志说成攻击已停。" },
                    ]).map((check, index) => (
                      <li key={check.id}>
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="text-ink">{index + 2}. {check.label}</span>
                          <DispositionMark state={check.state} />
                        </div>
                        <p className="text-mute">{check.detail}</p>
                      </li>
                    ))}
                  </ol>
                  {businessOpen ? (
                    <div className="mt-1.5 flex flex-wrap gap-1.5">
                      <Btn disabled={!synced} onClick={() => dispatch({ type: "disposition-ack", ack: "ok" })}>业务正常</Btn>
                      <Btn tone="danger" disabled={!synced} onClick={() => dispatch({ type: "disposition-ack", ack: "hurt" })}>业务受影响</Btn>
                    </div>
                  ) : null}
                  {containError ? <p className="mt-1 text-[11px] text-crit">{containError}</p> : null}
                  {containDone ? (
                    <div className="mt-1.5">
                      <Btn disabled={!synced || containRunning} onClick={cancelContainment}>
                        {containRunning ? "回滚中…" : "回滚遏制"}
                      </Btn>
                    </div>
                  ) : withdrawn ? (
                    <div className="mt-1.5">
                      <Btn disabled={!synced} onClick={() => dispatch({ type: "disposition-restore" })}>恢复遏制</Btn>
                    </div>
                  ) : (
                    <div className="mt-1.5 flex flex-wrap gap-1.5">
                      <Btn tone="danger" disabled={!canDispose} title={containWhy} onClick={approveContainment}>
                        {containRunning ? "批准中…" : "批准遏制"}
                      </Btn>
                      <Btn disabled={!synced || containRunning || controlPlan.length === 0} onClick={cancelContainment}>
                        撤回遏制
                      </Btn>
                    </div>
                  )}
                </>
              )}
            </RailItem>
          </ul>

          <div className="border-b border-line">
            <div className="px-3 py-1.5 text-[11px] text-dim">威胁指标</div>
            <div className="px-3 pb-2">
              {iocAgg.length === 0 ? (
                <span className="text-[12px] text-mute">待采集</span>
              ) : (
                <IocBank
                  items={iocAgg}
                  selected={ioc}
                  copied={copied}
                  onPick={pickIoc}
                  onCopy={copyIoc}
                />
              )}
            </div>
            <div className="border-t border-line px-3 py-1.5 text-[11px] text-dim">资产</div>
            <dl className="grid grid-cols-2 gap-px bg-line text-[12px]">
              <CountTile k="账号" n={ws.inventory.users.length} items={ws.inventory.users} />
              <CountTile k="主机" n={ws.inventory.hosts.length} items={ws.inventory.hosts} />
              <CountTile k="产物" n={ws.inventory.artifacts.length} items={ws.inventory.artifacts} />
              <CountTile k="IP" n={ws.inventory.ips.length} items={ws.inventory.ips} />
            </dl>
            <div className="border-t border-line px-3 py-1.5 text-[11px] text-dim">MITRE ATT&CK</div>
            {mitre.length > 0 ? (
              <ul className="px-3 pb-2">
                {mitre.map((m) => (
                  <li key={m.id} className="flex items-baseline justify-between gap-2 border-t border-line py-1.5 first:border-t-0">
                    <span className="text-[12px]">{m.technique}</span>
                    <span className="mono text-[11px] text-chip-info">{m.id}</span>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="px-3 pb-2 text-[12px] text-mute">
                {ws.issues.length} 条告警待分类映射。
              </p>
            )}
            {rec.ocsf ? (
              <p className="border-t border-line px-3 py-1.5 text-[11px] text-dim">{rec.ocsf}</p>
            ) : null}
          </div>

          <div className="px-3 py-2">
            <div className="mb-1 text-[11px] text-dim">组织上下文</div>
            <dl className="space-y-1 text-[12px]">
              <Row k="源租户" v={from?.name ?? ""} />
              <Row k="源区域" v={from ? `${from.region} · ${from.cloud}` : ""} />
              <Row k="目标" v={to?.name ?? ""} />
              <Row k="资产权重" v={to ? `${to.weight} / 10` : ""} />
              <Row k="主体" v={rec.actor} />
            </dl>
            <p className="mt-2 text-[11px] leading-4 text-dim">
              MCP 检索写审计。字段最小化。PHI 不落盘。Token {inv.tokens || "—"}
            </p>
            {gated.length > 0 ? (
              <p className="mt-1 text-[12px] text-warn">高危未执行 {gated.map((g) => g.tool).join(" · ")}</p>
            ) : null}
          </div>
        </aside>
      </div>
    </div>
  );
}

function Storyline({
  log,
  agents,
  running,
  lastAgent,
}: {
  kind: "agents";
  log: TimelineEntry[];
  agents: InvestigationState["agents"];
  running: boolean;
  lastAgent: AgentId | null;
}) {
  const done = AGENTS.filter((a) => agents[a.id].status === "done").length;
  const live = AGENTS.filter((a) => agents[a.id].status === "running").length;
  const progress = done === AGENTS.length ? 1 : (done + live * 0.45) / Math.max(1, AGENTS.length - 1);

  return (
    <div className="relative overflow-x-auto px-3 pt-2 pb-1">
      <div className="absolute top-[30px] right-10 left-10 h-0.5 bg-path-line" />
      <div
        className="absolute top-[30px] left-10 h-0.5 bg-path transition-[width] duration-500"
        style={{ width: `calc(${Math.min(1, progress)} * (100% - 5rem))` }}
      />
      <div className="relative flex min-w-[36rem] justify-between">
        {AGENTS.map((a) => {
          const st = agents[a.id].status;
          const dur = agentDuration(log, a.id);
          const Icon = AGENT_ICON[a.id];
          const liveNode = running && lastAgent === a.id && st === "running";
          return (
            <div key={a.id} className="flex w-[4.6rem] shrink-0 flex-col items-center">
              <span
                className={`relative z-[1] flex h-7 w-7 items-center justify-center rounded-full border ${
                  liveNode
                    ? "node-live border-primary bg-selected text-primary"
                    : st === "done"
                      ? "border-ok bg-chip-ok-bg text-ok"
                      : st === "running"
                        ? "border-primary bg-selected text-primary"
                        : "border-line bg-panel text-dim"
                }`}
                title={`${a.role} · ${st}`}
              >
                <Icon size={13} strokeWidth={1.75} />
              </span>
              <span className={`mt-1.5 mono text-[10px] ${st === "idle" ? "text-dim" : "text-ink"}`}>{a.id}</span>
              <span className="max-w-full truncate text-center text-[10px] text-mute" title={workLabel(agents[a.id])}>
                {a.role}
              </span>
              <span className="mono text-[10px] text-dim">
                {st === "running" && agents[a.id].tool
                  ? agents[a.id].gated
                    ? "未执行"
                    : "执行中"
                  : dur != null
                    ? formatElapsed(dur)
                    : "待命"}
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}

const KIND_FLOW: EntityKind[] = ["dest", "actor", "host", "session", "asset"];
const KIND_ZH: Record<EntityKind, string> = {
  dest: "源 / 出口",
  actor: "身份",
  host: "主机",
  session: "会话",
  asset: "资产",
};
const KIND_TINT: Record<EntityKind, string> = {
  dest: "#f3f6fb",
  actor: "#f7f5f6",
  host: "#f4f7f5",
  session: "#f6f5f8",
  asset: "#f7f6f3",
};

function sevDot(sev?: Severity) {
  if (sev === "critical") return "#d93025";
  if (sev === "high") return "#e37400";
  if (sev === "medium") return "#5f6bce";
  return "#9aa0a6";
}

function clip(s: string, n: number) {
  return s.length > n ? `${s.slice(0, n - 1)}…` : s;
}

function Causality({
  entities,
  issues,
  live,
  selected,
  onPick,
}: {
  entities: RouteEntity[];
  issues: CaseIssue[];
  live: boolean;
  selected: string | null;
  onPick: (value: string) => void;
}) {
  if (entities.length === 0) {
    return <p className="px-3 py-8 text-center text-[12px] text-dim">本案尚未聚出实体节点。</p>;
  }

  const cols = KIND_FLOW.map((kind) => ({ kind, nodes: entities.filter((e) => e.kind === kind) })).filter(
    (c) => c.nodes.length > 0,
  );
  const W = 840;
  const padX = 16;
  const colW = (W - padX * 2) / Math.max(1, cols.length);
  const nodeW = Math.min(158, colW - 18);
  const nodeH = 58;
  const gapY = 18;
  const top = 40;
  const maxN = Math.max(1, ...cols.map((c) => c.nodes.length));
  const H = Math.max(248, top + maxN * (nodeH + gapY) + 28);
  const pos = new Map<string, { x: number; y: number; e: RouteEntity }>();
  cols.forEach((col, i) => {
    const cx = padX + colW * i + colW / 2;
    const stackH = col.nodes.length * nodeH + (col.nodes.length - 1) * gapY;
    const y0 = top + Math.max(0, (H - top - 20 - stackH) / 2);
    col.nodes.forEach((e, j) => {
      pos.set(e.id, { x: cx, y: y0 + j * (nodeH + gapY) + nodeH / 2, e });
    });
  });

  const byLabel = new Map(entities.map((e) => [e.label, e]));
  const seen = new Set<string>();
  const links: { a: string; b: string; hot: boolean }[] = [];
  const addLink = (aId: string, bId: string, hot: boolean) => {
    if (aId === bId || !pos.has(aId) || !pos.has(bId)) return;
    const key = aId < bId ? `${aId}|${bId}` : `${bId}|${aId}`;
    if (seen.has(key)) return;
    seen.add(key);
    links.push({ a: aId, b: bId, hot });
  };
  for (const iss of issues) {
    const ids = iss.entities.map((lab) => byLabel.get(lab)?.id).filter((x): x is string => Boolean(x));
    const hot = iss.severity === "critical" || iss.severity === "high";
    for (let i = 0; i < ids.length - 1; i++) addLink(ids[i], ids[i + 1], hot);
  }
  for (let i = 0; i < cols.length - 1; i++) {
    const bridged = links.some((l) => cols[i].nodes.some((n) => n.id === l.a || n.id === l.b) && cols[i + 1].nodes.some((n) => n.id === l.a || n.id === l.b));
    if (bridged) continue;
    const a = [...cols[i].nodes].sort((x, y) => Number(y.severity === "critical") - Number(x.severity === "critical"))[0];
    const b = [...cols[i + 1].nodes].sort((x, y) => Number(y.severity === "critical") - Number(x.severity === "critical"))[0];
    if (a && b) addLink(a.id, b.id, Boolean(a.severity === "critical" || b.severity === "critical"));
  }

  const hitsOf = (label: string) => issues.filter((iss) => iss.entities.includes(label)).length;

  return (
    <div className="overflow-x-auto border-b border-line bg-[linear-gradient(180deg,#f7f9fd_0%,#ffffff_42%)]">
      <div className="flex flex-wrap items-center justify-between gap-2 px-3 pt-2 pb-1 text-[11px]">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <span className="font-medium text-ink">
            {entities.length} 个节点 · {links.length} 条边 · {issues.length} 条告警已聚
          </span>
          <span className="flex items-center gap-1 text-dim">
            <span className="inline-block h-1.5 w-1.5 rounded-full bg-crit" />
            严重
            <span className="ml-1 inline-block h-1.5 w-1.5 rounded-full bg-warn-soft" />
            高
          </span>
        </div>
        <span className="text-dim">{live ? "因果链已点亮" : "点击节点可在时间线高亮"}</span>
      </div>
      <svg viewBox={`0 0 ${W} ${H}`} className="block h-[270px] min-w-[760px] w-full">
        <defs>
          <marker id="g-arrow" markerWidth="5" markerHeight="5" refX="4.2" refY="2.5" orient="auto" markerUnits="userSpaceOnUse">
            <path d="M0.4,0.4 L4.8,2.5 L0.4,4.6" fill="none" stroke="#8a94a6" strokeWidth="1" strokeLinejoin="round" />
          </marker>
          <marker id="g-arrow-hot" markerWidth="5" markerHeight="5" refX="4.2" refY="2.5" orient="auto" markerUnits="userSpaceOnUse">
            <path d="M0.4,0.4 L4.8,2.5 L0.4,4.6" fill="none" stroke="#c5221f" strokeWidth="1" strokeLinejoin="round" />
          </marker>
        </defs>
        {cols.map((col, i) => (
          <g key={col.kind}>
            <rect
              x={padX + colW * i + 8}
              y={10}
              width={colW - 16}
              height={H - 20}
              rx={12}
              fill={KIND_TINT[col.kind]}
            />
            <text
              x={padX + colW * i + colW / 2}
              y={26}
              textAnchor="middle"
              fill="#5f6368"
              fontSize={11}
            >
              {KIND_ZH[col.kind]} · {col.nodes.length}
            </text>
          </g>
        ))}
        {links.map((l) => {
          const p = pos.get(l.a);
          const q = pos.get(l.b);
          if (!p || !q) return null;
          const sameCol = Math.abs(p.x - q.x) < 8;
          const x1 = sameCol ? p.x + nodeW / 2 : p.x < q.x ? p.x + nodeW / 2 : p.x - nodeW / 2;
          const x2 = sameCol ? q.x + nodeW / 2 : p.x < q.x ? q.x - nodeW / 2 : q.x + nodeW / 2;
          const mx = sameCol ? x1 + 36 : (x1 + x2) / 2;
          const d = `M ${x1} ${p.y} C ${mx} ${p.y}, ${mx} ${q.y}, ${x2} ${q.y}`;
          const hot = l.hot;
          return (
            <path
              key={`${l.a}-${l.b}`}
              d={d}
              fill="none"
              stroke={hot ? "#c5221f" : "#8a94a6"}
              strokeWidth={1.15}
              markerEnd={hot ? "url(#g-arrow-hot)" : "url(#g-arrow)"}
              className={live && hot ? "graph-flow" : undefined}
              opacity={0.85}
            />
          );
        })}
        {entities.map((e) => {
          const p = pos.get(e.id);
          if (!p) return null;
          const Icon = ENTITY_ICON[e.kind];
          const on = selected === e.label;
          const hits = hitsOf(e.label);
          const x = p.x - nodeW / 2;
          const y = p.y - nodeH / 2;
          return (
            <g key={e.id} onClick={() => onPick(e.label)} style={{ cursor: "pointer" }}>
              <title>{`${e.label} · ${e.sub}`}</title>
              <rect
                x={x}
                y={y}
                width={nodeW}
                height={nodeH}
                rx={10}
                fill={on ? "#f3f8fe" : "#ffffff"}
                stroke={on ? "#1a73e8" : "#e3e8ef"}
                strokeWidth={on ? 1.4 : 1}
              />
              <circle cx={x + 10} cy={y + 10} r={2.5} fill={sevDot(e.severity)} />
              <foreignObject x={x + 12} y={y + 21} width={16} height={16}>
                <div className="flex h-4 w-4 items-center justify-center">
                  <Icon size={14} color="#5f6368" strokeWidth={1.75} />
                </div>
              </foreignObject>
              <text x={x + 32} y={y + 24} fill={on ? "#1a73e8" : "#1a1c1e"} fontSize={12} fontFamily="ui-monospace, monospace">
                {clip(e.label, 13)}
              </text>
              <text x={x + 32} y={y + 42} fill="#5f6368" fontSize={10}>
                {clip(e.sub, 14)}
              </text>
              {hits > 0 ? (
                <text x={x + nodeW - 10} y={y + 16} textAnchor="end" fill="#9aa0a6" fontSize={10}>
                  {hits}
                </text>
              ) : null}
            </g>
          );
        })}
      </svg>
    </div>
  );
}

function IocBank({
  items,
  selected,
  copied,
  onPick,
  onCopy,
}: {
  items: IocAgg[];
  selected: string | null;
  copied: string | null;
  onPick: (value: string) => void;
  onCopy: (value: string) => void;
}) {
  const groups = IOC_KIND_ORDER.map((kind) => ({
    kind,
    rows: items.filter((x) => x.kind === kind),
  })).filter((g) => g.rows.length > 0);
  return (
    <div className="group/bank space-y-1">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-[10px] text-dim">威胁指标 {items.length}</span>
        <button
          type="button"
          className={`text-[11px] text-primary hover:underline ${
            copied === "__all__" ? "inline" : "hidden group-hover/bank:inline"
          }`}
          onClick={() => onCopy("__all__")}
        >
          {copied === "__all__" ? "已复制全部" : "复制全部"}
        </button>
      </div>
      {groups.map((g) => (
        <div key={g.kind} className="flex flex-wrap items-center gap-1">
          <span className="w-8 shrink-0 text-[10px] text-dim">{IOC_KIND_LABEL[g.kind]}</span>
          {g.rows.map((hit) => (
            <IocAtom
              key={hit.value}
              value={hit.value}
              kind={hit.kind}
              count={hit.count}
              active={selected === hit.value}
              copied={copied === hit.value}
              onClick={onPick}
              onCopy={onCopy}
            />
          ))}
        </div>
      ))}
    </div>
  );
}

function IocText({
  text,
  known,
  selected,
  copied,
  onPick,
  onCopy,
}: {
  text: string;
  known: string[];
  selected: string | null;
  copied?: string | null;
  onPick: (value: string) => void;
  onCopy?: (value: string) => void;
}) {
  const parts = splitIocs(text, known);
  if (parts.every((p) => !p.ioc)) return <>{text}</>;
  return (
    <>
      {parts.map((p, i) =>
        p.ioc ? (
          <IocAtom
            key={`${p.ioc.value}-${i}`}
            value={p.ioc.value}
            kind={p.ioc.kind}
            active={selected === p.ioc.value}
            copied={copied === p.ioc.value}
            onClick={onPick}
            onCopy={onCopy}
          />
        ) : (
          <span key={i}>{p.text}</span>
        ),
      )}
    </>
  );
}

function stampNow() {
  return new Date().toLocaleTimeString("zh-CN", {
    hour12: false,
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function TimeRail({ clock, sub }: { clock: string; sub: string }) {
  return (
    <div className="pr-1 text-right">
      <div className="mono text-[12px] font-medium leading-5 tabular-nums text-ink">{clock}</div>
      <div className="mono text-[10px] leading-4 text-dim">{sub}</div>
    </div>
  );
}

function SevDot({ value }: { value: Severity }) {
  const c =
    value === "critical" ? "bg-crit" : value === "high" ? "bg-warn-soft" : value === "medium" ? "bg-primary" : "bg-ok";
  return <span className={`mt-1.5 h-2 w-2 shrink-0 rounded-full ${c}`} title={value} />;
}

function RiskChip({ risk, gated }: { risk?: ToolRisk; gated?: boolean }) {
  const tag = riskTag(risk, gated);
  if (!tag) return null;
  const tone = gated || risk === "high" ? "warn" : risk === "write" ? "info" : "mute";
  return <Chip tone={tone} className="shrink-0">{tag}</Chip>;
}

function CountTile({ k, n, items }: { k: string; n: number; items: string[] }) {
  return (
    <div className="bg-panel px-3 py-2" title={items.join(" · ") || undefined}>
      <div className="text-[11px] text-dim">{k}</div>
      <div className="mt-0.5 text-[16px] font-medium tabular-nums text-ink">{n}</div>
      {items[0] ? <div className="mt-0.5 truncate font-mono text-[10px] text-mute">{items[0]}</div> : null}
    </div>
  );
}

function StageNote({ conclusion, next }: { conclusion: string; next: string }) {
  return (
    <div className="mt-1 space-y-1 text-[12px] leading-5">
      <p><span className="text-dim">结论 </span>{conclusion}</p>
      <p><span className="text-primary">下一步 </span>{next}</p>
    </div>
  );
}

function DispositionMark({ state }: { state: DispositionCheckState }) {
  const label = state === "pass" ? "通过" : state === "warn" ? "待核" : state === "fail" ? "未达成" : "待确认";
  const tone = state === "pass" ? "ok" : state === "fail" ? "crit" : state === "warn" ? "warn" : "mute";
  return <Chip tone={tone}>{label}</Chip>;
}

function RailCount({ n, label, tone }: { n: number; label: string; tone: "warn" | "info" | "ok" }) {
  const c = tone === "warn" ? "text-chip-warn" : tone === "info" ? "text-chip-info" : "text-chip-ok";
  return (
    <span>
      <span className={`tabular-nums ${c}`}>{n}</span>
      <span className="ml-1 text-dim">{label}</span>
    </span>
  );
}

function RailItem({
  title,
  state,
  label,
  hint,
  children,
}: {
  title: string;
  state: "pending" | "progress" | "done" | "ready" | "locked" | "blocked";
  label?: string;
  hint?: string;
  children?: ReactNode;
}) {
  const chip =
    state === "done"
      ? (["已完成", "ok"] as const)
      : state === "progress"
        ? (["进行中", "info"] as const)
        : state === "blocked"
          ? (["配额已满", "crit"] as const)
          : state === "locked"
            ? (["未到处置", "mute"] as const)
            : state === "ready"
              ? (["待处理", "warn"] as const)
              : (["待处理", "mute"] as const);
  return (
    <li className="border-b border-line px-3 py-2 last:border-b-0">
      <div className="flex items-start justify-between gap-2">
        <div>
          <div className="text-[12px]">{title}</div>
          {hint ? <div className="mt-0.5 text-[11px] text-dim">{hint}</div> : null}
        </div>
        <Chip tone={chip[1]}>{label ?? chip[0]}</Chip>
      </div>
      {children}
    </li>
  );
}

function Row({ k, v }: { k: string; v: string }) {
  return (
    <div className="flex justify-between gap-3">
      <dt className="text-dim">{k}</dt>
      <dd className="truncate text-right">{v}</dd>
    </div>
  );
}
