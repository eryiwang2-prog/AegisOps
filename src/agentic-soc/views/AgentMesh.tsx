import { useState } from "react";
import { AGENTS, MODEL_CATALOG } from "../data";
import { catalogMcp, catalogSources } from "../catalog";
import { GATE_LABEL, RISK_LABEL, workLabel } from "../engine";
import { formatYuan, useApp } from "../state";
import type { AgentId, GateMode } from "../types";
import { PageHeader, TextLink } from "../ui";

type Tab = "runtime" | "models" | "guardrails" | "prompts";

export default function AgentMesh() {
  const { state, dispatch } = useApp();
  const [tab, setTab] = useState<Tab>("runtime");
  const [promptId, setPromptId] = useState<AgentId>("E");
  const prompt = state.prompts.find((p) => p.agentId === promptId) ?? state.prompts[0];
  const [draft, setDraft] = useState(prompt.body);

  const switchPrompt = (id: AgentId) => {
    setPromptId(id);
    setDraft(state.prompts.find((p) => p.agentId === id)?.body ?? "");
  };

  return (
    <div>
      <PageHeader
        kicker="分析"
        title="智能体管理"
        desc="岗位、模型、安全控制与提示词。"
      />
      <div className="mb-3 flex flex-wrap gap-x-3 border-b border-line text-[12px]">
        {(
          [
            ["runtime", "运行时"],
            ["models", "模型"],
            ["guardrails", "安全控制"],
            ["prompts", "提示词"],
          ] as const
        ).map(([id, label]) => (
          <button
            key={id}
            type="button"
            className={`-mb-px border-b-2 pb-1.5 ${
              tab === id ? "border-primary text-primary" : "border-transparent text-mute hover:text-ink"
            }`}
            onClick={() => setTab(id)}
          >
            {label}
          </button>
        ))}
      </div>

      {tab === "runtime" && (
        <div className="card overflow-auto">
          <table className="w-full text-left text-[12px]">
            <thead className="bg-panel-2 text-[11px] text-dim">
              <tr>
                <th className="px-3 py-1.5 font-normal">岗位</th>
                <th className="px-3 py-1.5 font-normal">模型</th>
                <th className="px-3 py-1.5 font-normal">职责</th>
                <th className="px-3 py-1.5 font-normal">Skills</th>
                <th className="px-3 py-1.5 font-normal">工作</th>
              </tr>
            </thead>
            <tbody>
              {AGENTS.map((a) => {
                const rt = state.investigation.agents[a.id];
                const bind = state.models.find((m) => m.agentId === a.id);
                const model = MODEL_CATALOG.find((m) => m.id === bind?.modelId);
                return (
                  <tr key={a.id} className="border-t border-line hover:bg-hover">
                    <td className="px-3 py-2 align-top">
                      <span>{a.role}</span>
                      <div className="text-[11px] text-dim">{a.title}</div>
                    </td>
                    <td className="px-3 py-2 align-top">
                      <div>{model?.name ?? bind?.modelId}</div>
                      <div className="text-[11px] text-dim">{model?.kind === "adjudication" ? "裁决" : "通用"}</div>
                    </td>
                    <td className="px-3 py-2 align-top text-mute">{a.mandate}</td>
                    <td className="px-3 py-2 align-top font-mono text-[11px] text-mute">{a.tools.join(" ")}</td>
                    <td className="px-3 py-2 align-top">
                      <span
                        className={
                          rt.status === "running" ? "text-link" : rt.status === "done" ? "text-ok" : "text-dim"
                        }
                      >
                        {workLabel(rt)}
                      </span>
                      {rt.gated ? <div className="text-[11px] text-warn">安全控制拦截</div> : null}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {tab === "models" && (
        <div className="card overflow-auto">
          <table className="w-full text-left text-[12px]">
            <thead className="bg-panel-2 text-[11px] text-dim">
              <tr>
                <th className="px-3 py-1.5 font-normal">岗位</th>
                <th className="px-3 py-1.5 font-normal">模型</th>
                <th className="px-3 py-1.5 font-normal">单价</th>
                <th className="px-3 py-1.5 font-normal">temperature</th>
                <th className="px-3 py-1.5 font-normal">max tokens</th>
                <th className="px-3 py-1.5 font-normal">说明</th>
              </tr>
            </thead>
            <tbody>
              {state.models.map((bind) => {
                const a = AGENTS.find((x) => x.id === bind.agentId);
                const model = MODEL_CATALOG.find((m) => m.id === bind.modelId);
                return (
                  <tr key={bind.agentId} className="border-t border-line hover:bg-hover">
                    <td className="px-3 py-2">
                      <span className="mono text-dim">{bind.agentId}</span>
                      <span className="ml-1.5">{a?.role}</span>
                    </td>
                    <td className="px-3 py-2">
                      <select
                        className="border border-line bg-panel px-1.5 py-0.5 text-[12px]"
                        value={bind.modelId}
                        onChange={(e) =>
                          dispatch({ type: "bind-model", agentId: bind.agentId, modelId: e.target.value })
                        }
                      >
                        {MODEL_CATALOG.map((m) => (
                          <option key={m.id} value={m.id}>
                            {m.name}
                            {m.kind === "adjudication" ? " · 裁决" : ""}
                          </option>
                        ))}
                      </select>
                    </td>
                    <td className="px-3 py-2 font-mono tabular-nums text-mute">
                      {formatYuan(model?.yuanPerKTok ?? 0)}
                      <div className="text-[11px] text-dim">/ 千 Token</div>
                    </td>
                    <td className="px-3 py-2">
                      <input
                        type="number"
                        step="0.05"
                        min="0"
                        max="1"
                        className="w-16 border border-line bg-panel px-1.5 py-0.5 font-mono text-[12px]"
                        value={bind.temperature}
                        onChange={(e) =>
                          dispatch({
                            type: "set-model-param",
                            agentId: bind.agentId,
                            temperature: Number(e.target.value),
                          })
                        }
                      />
                    </td>
                    <td className="px-3 py-2">
                      <input
                        type="number"
                        step="256"
                        min="256"
                        className="w-20 border border-line bg-panel px-1.5 py-0.5 font-mono text-[12px]"
                        value={bind.maxTokens}
                        onChange={(e) =>
                          dispatch({
                            type: "set-model-param",
                            agentId: bind.agentId,
                            maxTokens: Number(e.target.value),
                          })
                        }
                      />
                    </td>
                    <td className="px-3 py-2 text-dim">{model?.note}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {tab === "guardrails" && (
        <div className="card overflow-auto">
          <table className="w-full text-left text-[12px]">
            <thead className="bg-panel-2 text-[11px] text-dim">
              <tr>
                <th className="px-3 py-1.5 font-normal">工具</th>
                <th className="px-3 py-1.5 font-normal">风险</th>
                <th className="px-3 py-1.5 font-normal">门闩</th>
                <th className="px-3 py-1.5 font-normal">说明</th>
              </tr>
            </thead>
            <tbody>
              {state.guardrails.map((g) => (
                <tr key={g.id} className="border-t border-line hover:bg-hover">
                  <td className="px-3 py-2 font-mono text-[11px]">{g.tool}</td>
                  <td className="px-3 py-2">
                    <span className={g.risk === "high" ? "text-crit" : g.risk === "write" ? "text-warn" : "text-dim"}>
                      {RISK_LABEL[g.risk]}
                    </span>
                  </td>
                  <td className="px-3 py-2">
                    <div className="flex gap-1">
                      {(["auto", "approve", "deny"] as GateMode[]).map((mode) => (
                        <button
                          key={mode}
                          type="button"
                          className={`px-1.5 py-0.5 text-[11px] ${
                            g.mode === mode
                              ? "border border-primary bg-selected text-primary"
                              : "text-mute hover:text-ink"
                          }`}
                          onClick={() => dispatch({ type: "set-guardrail", id: g.id, mode })}
                        >
                          {GATE_LABEL[mode]}
                        </button>
                      ))}
                    </div>
                  </td>
                  <td className="px-3 py-2 text-dim">{g.note}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {tab === "prompts" && (
        <div className="grid grid-cols-1 gap-3 lg:grid-cols-[200px_minmax(0,1fr)]">
          <ul className="card text-[12px]">
            {state.prompts.map((p) => {
              const a = AGENTS.find((x) => x.id === p.agentId);
              return (
                <li key={p.agentId}>
                  <button
                    type="button"
                    onClick={() => switchPrompt(p.agentId)}
                    className={`flex w-full items-center justify-between border-b border-line px-3 py-1.5 text-left last:border-0 ${
                      promptId === p.agentId ? "bg-selected text-primary" : "text-mute hover:bg-hover hover:text-ink"
                    }`}
                  >
                    <span>
                      <span className="mono text-dim">{p.agentId}</span>
                      <span className="ml-1.5">{a?.role}</span>
                    </span>
                  </button>
                </li>
              );
            })}
          </ul>
          <div>
            <div className="mb-1 text-[11px] text-dim">{prompt.title}</div>
            <textarea
              className="h-56 w-full border border-line bg-code p-2 font-mono text-[12px] leading-5 text-ink"
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
            />
            <div className="mt-2">
              <button
                type="button"
                className="border border-line bg-panel px-2.5 py-1 text-[12px] text-ink hover:bg-hover"
                onClick={() => dispatch({ type: "set-prompt", agentId: promptId, body: draft })}
              >
                保存提示词
              </button>
            </div>
          </div>
        </div>
      )}

      <div className="mt-3">
        <div className="mb-1 text-[11px] text-dim">
          数据源 {catalogSources(state).length} · 控制面 {catalogMcp(state).filter((s) => s.kind === "control").length}
        </div>
        <p className="text-[12px]">采集岗只使用已接入并授权的数据源。</p>
        <div className="mt-2">
          <TextLink onClick={() => dispatch({ type: "goto", page: "data" })}>打开数据源管理</TextLink>
          <span className="mx-2 text-dim">/</span>
          <TextLink onClick={() => dispatch({ type: "goto", page: "mcp" })}>打开 MCP 配置</TextLink>
          <span className="mx-2 text-dim">/</span>
          <TextLink onClick={() => dispatch({ type: "select", caseId: state.selectedId })}>打开当前事件</TextLink>
        </div>
      </div>
    </div>
  );
}
