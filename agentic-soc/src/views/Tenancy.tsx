import { useMemo, useState } from "react";
import { Activity, Coins, Cpu, Wallet } from "lucide-react";
import { DUTY_RANGE_META, TOKEN_DETECTIONS, type DutyRange } from "../data";
import {
  auditYuan,
  billedTokens,
  blendedYuanPerK,
  detectionOn,
  dutyFlow,
  formatYuan,
  modelCostRows,
  momPct,
  momTone,
  quotaSnapshot,
  taskUsageRows,
  tokensToYuan,
  useApp,
} from "../state";
import type { QuotaLevel } from "../types";
import { Kpi, KpiBand, PageHeader, StatusChip } from "../ui";

const icon = { size: 14, strokeWidth: 1.8 } as const;

function levelClass(level: QuotaLevel) {
  return level === "halt" ? "bg-crit" : level === "warn" ? "bg-warn" : "bg-primary";
}

function levelText(level: QuotaLevel) {
  return level === "halt" ? "text-crit" : level === "warn" ? "text-warn" : "text-dim";
}

export default function Tenancy() {
  const { state, dispatch } = useApp();
  const [range, setRange] = useState<DutyRange>("day");
  const extra = state.investigation.running ? state.investigation.tokens : 0;
  const liveTokens = billedTokens(state);
  const flow = useMemo(() => dutyFlow(state, range), [state, range]);
  const tokens = range === "day" ? liveTokens : flow.current.tokens;
  const prevTokens = flow.prev.tokens;
  const models = state.models;
  const yuan = tokensToYuan(tokens, models);
  const prevYuan = tokensToYuan(prevTokens, models);
  const rate = blendedYuanPerK(models);
  const liveMcpCalls = Object.values(state.controlRuns).reduce((total, run) => total + run.results.length, 0);
  const mcp = { current: range === "day" ? liveMcpCalls : 0, prev: 0 };
  const meta = DUTY_RANGE_META[range];
  const modelRows = modelCostRows(tokens, models);
  const q = state.quota;
  const snap = quotaSnapshot(state, range);
  const rows = useMemo(() => {
    const list = taskUsageRows(state).map((c) => ({ ...c, yuan: tokensToYuan(c.tokens, models) }));
    return list.sort((a, b) => b.tokens - a.tokens || a.id.localeCompare(b.id));
  }, [state, models]);
  const billedTasks = rows.filter((c) => c.tokens > 0).length;
  const tokMom = momPct(tokens, prevTokens);
  const yuanMom = momPct(yuan, prevYuan);
  const mcpMom = momPct(mcp.current, mcp.prev);
  const hottest = rows.find((c) => c.id === snap.hottestId);

  return (
    <div>
      <PageHeader
        kicker="配置"
        title="Token用量与成本"
        desc="记本平台任务消耗，不是模型厂商账单。"
        action={
          <div className="flex rounded-lg border border-line bg-panel p-0.5 text-[12px]">
            {(["day", "week", "month"] as const).map((id) => (
              <button
                key={id}
                type="button"
                className={`rounded-md px-2.5 py-0.5 ${
                  range === id ? "bg-selected font-medium text-primary" : "text-mute hover:text-ink"
                }`}
                onClick={() => setRange(id)}
              >
                {DUTY_RANGE_META[id].label}
              </button>
            ))}
          </div>
        }
      />

      {snap.overall !== "ok" ? (
        <div
          className={`mb-3 flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3 py-2 text-[12px] ${
            snap.overall === "halt"
              ? "border-crit/30 bg-chip-crit-bg text-chip-crit"
              : "border-warn/30 bg-chip-warn-bg text-chip-warn"
          }`}
        >
          <span>
            {snap.blocked
              ? "配额已满，新调查已硬停止。降预算前先把用量压下来，或调高日限额。"
              : "已达预警线。告警走「告警与工单」通道，并写入风险检测模型命中。"}
          </span>
          <span className="font-mono tabular-nums">
            {snap.bars
              .filter((b) => b.level !== "ok")
              .map((b) => `${b.label} ${Math.round(b.pct)}%`)
              .join(" · ")}
          </span>
        </div>
      ) : null}

      <div className="mb-3">
        <KpiBand columns={4}>
          <Kpi
            icon={<Coins {...icon} />}
            label={meta.tokenLabel}
            value={tokens.toLocaleString()}
            hint={extra && range === "day" ? `本轮进行中 ${extra.toLocaleString()}` : "调查与解析消耗"}
            tone={snap.bars.find((b) => b.kind === "token")?.level === "ok" ? undefined : "amber"}
            compare={tokMom.text}
            compareTone={momTone(tokMom.pct, true)}
          />
          <Kpi
            icon={<Wallet {...icon} />}
            label={range === "day" ? "今日成本" : range === "week" ? "本周成本" : "本月成本"}
            value={formatYuan(yuan)}
            hint={`均价 ${formatYuan(rate)} / 千 Token`}
            tone="amber"
            compare={yuanMom.text}
            compareTone={momTone(yuanMom.pct, true)}
          />
          <Kpi
            icon={<Cpu {...icon} />}
            label="绑定模型"
            value={String(new Set(models.map((m) => m.modelId)).size)}
            hint={modelRows.map((m) => m.name).join(" · ")}
          />
          <Kpi
            icon={<Activity {...icon} />}
            label="MCP 调用"
            value={mcp.current.toLocaleString()}
            hint="控制面次数，不计入模型成本"
            compare={mcpMom.text}
            compareTone={momTone(mcpMom.pct, true)}
          />
        </KpiBand>
      </div>

      <div className="mb-3 grid grid-cols-1 gap-3 lg:grid-cols-[minmax(0,1fr)_300px]">
        <div className="card px-3 py-2.5">
          <div className="mb-2 flex items-baseline justify-between gap-2">
            <span className="text-[12px] font-medium">配额消耗</span>
            <span className="text-[11px] text-dim">
              预警 {q.warnPct}%{q.hardStop ? " · 满额硬停止" : ""} · 周/月按日限额 ×{range === "week" ? 7 : range === "month" ? 30 : 1}
            </span>
          </div>
          <div className="space-y-2.5">
            {snap.bars.map((b) => (
              <div key={b.kind}>
                <div className="mb-0.5 flex items-baseline justify-between gap-2 text-[12px]">
                  <span>{b.label}</span>
                  <span className={`font-mono tabular-nums ${levelText(b.level)}`}>{b.text}</span>
                </div>
                <div className="h-1.5 overflow-hidden rounded-full bg-panel-2">
                  <div
                    className={`h-full rounded-full ${levelClass(b.level)}`}
                    style={{ width: `${Math.min(100, Math.max(2, b.pct))}%` }}
                  />
                </div>
              </div>
            ))}
          </div>
          {hottest && hottest.tokens > 0 ? (
            <p className="mt-2 text-[11px] text-dim">
              当前最热任务 {hottest.id.replace("INC-2026-", "")} · {hottest.title} · {hottest.tokens.toLocaleString()} tok
            </p>
          ) : null}
        </div>

        <div className="card px-3 py-2.5">
          <div className="text-[12px] font-medium">限额设置</div>
          <div className="mt-2 grid grid-cols-2 gap-2 text-[12px]">
            <label>
              <span className="mb-0.5 block text-[11px] text-dim">日 Token</span>
              <input
                type="number"
                min={1000}
                step={1000}
                className="w-full rounded-lg border border-line bg-panel px-2 py-1 font-mono"
                value={q.tokenDay}
                onChange={(e) => dispatch({ type: "set-quota", patch: { tokenDay: Number(e.target.value) || 0 } })}
              />
            </label>
            <label>
              <span className="mb-0.5 block text-[11px] text-dim">日成本（元）</span>
              <input
                type="number"
                min={0.5}
                step={0.5}
                className="w-full rounded-lg border border-line bg-panel px-2 py-1 font-mono"
                value={q.yuanDay}
                onChange={(e) => dispatch({ type: "set-quota", patch: { yuanDay: Number(e.target.value) || 0 } })}
              />
            </label>
            <label>
              <span className="mb-0.5 block text-[11px] text-dim">单任务 Token</span>
              <input
                type="number"
                min={1000}
                step={1000}
                className="w-full rounded-lg border border-line bg-panel px-2 py-1 font-mono"
                value={q.tokenTask}
                onChange={(e) => dispatch({ type: "set-quota", patch: { tokenTask: Number(e.target.value) || 0 } })}
              />
            </label>
            <label>
              <span className="mb-0.5 block text-[11px] text-dim">日 MCP 次</span>
              <input
                type="number"
                min={100}
                step={100}
                className="w-full rounded-lg border border-line bg-panel px-2 py-1 font-mono"
                value={q.mcpDay}
                onChange={(e) => dispatch({ type: "set-quota", patch: { mcpDay: Number(e.target.value) || 0 } })}
              />
            </label>
            <label className="col-span-2">
              <span className="mb-0.5 block text-[11px] text-dim">预警比例 {q.warnPct}%</span>
              <input
                type="range"
                min={50}
                max={95}
                step={5}
                className="w-full"
                value={q.warnPct}
                onChange={(e) => dispatch({ type: "set-quota", patch: { warnPct: Number(e.target.value) } })}
              />
            </label>
          </div>
          <label className="mt-2 flex items-center gap-2 text-[12px]">
            <input
              type="checkbox"
              checked={q.hardStop}
              onChange={() => dispatch({ type: "set-quota", patch: { hardStop: !q.hardStop } })}
            />
            <span>满额硬停止新调查</span>
          </label>
          <label className="mt-1.5 flex items-center gap-2 text-[12px]">
            <input
              type="checkbox"
              checked={q.alert}
              onChange={() => dispatch({ type: "set-quota", patch: { alert: !q.alert } })}
            />
            <span>命中规则后推送到告警通道</span>
          </label>
        </div>
      </div>

      <div className="mb-3 card overflow-hidden">
        <div className="flex flex-wrap items-baseline justify-between gap-2 border-b border-line bg-panel-2 px-3 py-1.5">
          <span className="text-[12px] font-medium">规则联动 · 风险检测模型</span>
          <button
            type="button"
            className="text-[11px] text-primary hover:underline"
            onClick={() => dispatch({ type: "goto", page: "dac" })}
          >
            打开规则列表
          </button>
        </div>
        <ul>
          {TOKEN_DETECTIONS.map((d) => {
            const on = detectionOn(state, d.id);
            const hit = snap.hits[d.id];
            return (
              <li key={d.id} className="flex flex-wrap items-center gap-2 border-b border-line px-3 py-2 last:border-0">
                <div className="min-w-0 flex-1">
                  <div className="text-[12px]">{d.name}</div>
                  <div className="font-mono text-[11px] text-dim">
                    {d.id} · {d.coverage}
                  </div>
                </div>
                <span className={`text-[11px] ${hit && on ? "text-warn" : "text-dim"}`}>
                  {!on ? "已停用" : hit ? "已命中" : "未命中"}
                </span>
                <button
                  type="button"
                  className="rounded-lg border border-line bg-panel px-2 py-0.5 text-[11px] hover:bg-hover"
                  onClick={() => dispatch({ type: "set-detection", id: d.id, enabled: !on })}
                >
                  {on ? "停用" : "启用"}
                </button>
              </li>
            );
          })}
        </ul>
      </div>

      <div className="mb-3 grid grid-cols-1 gap-3 lg:grid-cols-[minmax(0,1fr)_280px]">
        <div className="card overflow-x-auto">
          <div className="flex items-baseline justify-between gap-2 border-b border-line bg-panel-2 px-3 py-1.5">
            <span className="text-[12px] font-medium">按任务</span>
            <span className="text-[11px] text-dim">
              {billedTasks}/{rows.length} 件已入账
              {range !== "day" ? " · 明细为当日任务" : ""}
            </span>
          </div>
          <table className="w-full text-left text-[12px]">
            <thead className="text-[11px] text-dim">
              <tr>
                <th className="px-3 py-1.5 font-normal">任务</th>
                <th className="px-3 py-1.5 font-normal">状态</th>
                <th className="px-3 py-1.5 text-right font-normal">Token</th>
                <th className="px-3 py-1.5 text-right font-normal">成本</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((c) => (
                <tr
                  key={c.id}
                  className={`cursor-pointer border-t border-line ${
                    c.id === state.selectedId ? "bg-selected" : "hover:bg-hover"
                  }`}
                  onClick={() => dispatch({ type: "select", caseId: c.id })}
                >
                  <td className="px-3 py-2">
                    <div>{c.title}</div>
                    <div className="font-mono text-[11px] text-dim">{c.id}</div>
                  </td>
                  <td className="px-3 py-2">
                    <StatusChip status={c.status} />
                  </td>
                  <td className="px-3 py-2 text-right font-mono tabular-nums">{c.tokens.toLocaleString()}</td>
                  <td className="px-3 py-2 text-right font-mono tabular-nums text-mute">
                    {c.tokens > 0 ? formatYuan(c.yuan) : "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="card overflow-hidden">
          <div className="border-b border-line bg-panel-2 px-3 py-1.5 text-[12px] font-medium">按模型</div>
          <table className="w-full text-left text-[12px]">
            <thead className="text-[11px] text-dim">
              <tr>
                <th className="px-3 py-1.5 font-normal">模型</th>
                <th className="px-3 py-1.5 text-right font-normal">单价</th>
                <th className="px-3 py-1.5 text-right font-normal">Token</th>
                <th className="px-3 py-1.5 text-right font-normal">成本</th>
              </tr>
            </thead>
            <tbody>
              {modelRows.map((m) => (
                <tr key={m.id} className="border-t border-line">
                  <td className="px-3 py-2">
                    <div>{m.name}</div>
                    <div className="text-[11px] text-dim">{Math.round(m.share * 100)}% 岗位份额</div>
                  </td>
                  <td className="px-3 py-2 text-right font-mono tabular-nums text-mute">
                    {formatYuan(m.yuanPerKTok)}
                  </td>
                  <td className="px-3 py-2 text-right font-mono tabular-nums">{Math.round(m.tokens).toLocaleString()}</td>
                  <td className="px-3 py-2 text-right font-mono tabular-nums">{formatYuan(m.yuan)}</td>
                </tr>
              ))}
            </tbody>
            <tfoot>
              <tr className="border-t border-line bg-panel-2">
                <td className="px-3 py-1.5 text-[11px] text-dim" colSpan={2}>
                  合计
                </td>
                <td className="px-3 py-1.5 text-right font-mono text-[12px] tabular-nums">{tokens.toLocaleString()}</td>
                <td className="px-3 py-1.5 text-right font-mono text-[12px] tabular-nums">{formatYuan(yuan)}</td>
              </tr>
            </tfoot>
          </table>
          <p className="border-t border-line px-3 py-2 text-[11px] leading-4 text-dim">
            单价为本地 vLLM 折算，单位元 / 千 Token。改智能体管理里的绑定后，成本会按新模型重算。
          </p>
        </div>
      </div>

      <div>
        <div className="mb-1 text-[11px] text-dim">审计</div>
        <ul className="card">
          {state.audit.map((a, i) => (
            <li
              key={`${a.ts}-${i}`}
              className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5 border-b border-line px-3 py-1.5 text-[12px] last:border-0"
            >
              <span className="font-mono text-dim">{a.ts}</span>
              <span>{a.actor}</span>
              <span className="font-mono text-mute">{a.action}</span>
              <span className="text-mute">{a.detail}</span>
              {a.tokens > 0 ? (
                <span className="ml-auto font-mono tabular-nums text-dim">
                  {a.tokens.toLocaleString()} tok · {formatYuan(auditYuan(a.tokens, a.actor, models))}
                </span>
              ) : null}
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}
