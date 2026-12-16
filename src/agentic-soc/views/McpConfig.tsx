import { useMemo, useState } from "react";
import { catalogMcp, catalogSources, isBuiltinMcp, makeCatalogServer, SOURCE_ID_PATTERN, suggestCatalogId } from "../catalog";
import { AGENTS, mcpSeed } from "../data";
import { probeMcp } from "../connectionApi";
import { useApp } from "../state";
import type { ConnectionCheck, McpBind, McpKind } from "../types";
import { Btn, PageHeader, TextLink } from "../ui";

type Filter = "全部" | "数据面" | "控制面" | "已停用";

const DRAFT_ID = "__new_mcp__";
const fieldClass = "w-full rounded-lg border border-line bg-panel px-2 py-1 text-[12px] text-ink";

function cloneBind(b: McpBind): McpBind {
  return { ...b, tools: [...b.tools], forbid: [...b.forbid], agents: [...b.agents] };
}

export default function McpConfig() {
  const { state, dispatch } = useApp();
  const servers = catalogMcp(state);
  const sources = catalogSources(state);
  const [filter, setFilter] = useState<Filter>("全部");
  const [query, setQuery] = useState("");
  const [selectedId, setSelectedId] = useState(sources[0]?.id ?? servers[0].id);
  const [draft, setDraft] = useState<McpBind>(() => cloneBind(state.mcp[selectedId] ?? mcpSeed(servers[0])));
  const [probe, setProbe] = useState<ConnectionCheck | null>(null);
  const [probing, setProbing] = useState(false);
  const [savedAt, setSavedAt] = useState<string | null>(null);
  const [forbidText, setForbidText] = useState(() => (state.mcp[selectedId]?.forbid ?? []).join(", "));
  const [toolText, setToolText] = useState("");
  const [creating, setCreating] = useState(false);
  const [createMeta, setCreateMeta] = useState({
    id: "",
    name: "",
    vendor: "私有云",
    scope: "",
    kind: "source" as McpKind,
  });
  const [idTouched, setIdTouched] = useState(false);

  const counts = useMemo(() => {
    const binds = Object.values(state.mcp);
    return {
      全部: servers.length,
      数据面: sources.length,
      控制面: servers.filter((s) => s.kind === "control").length,
      已停用: binds.filter((b) => !b.enabled).length,
    };
  }, [servers, sources, state.mcp]);

  const rows = servers.filter((s) => {
    const bind = state.mcp[s.id];
    if (filter === "数据面" && s.kind !== "source") return false;
    if (filter === "控制面" && s.kind !== "control") return false;
    if (filter === "已停用" && bind?.enabled !== false) return false;
    if (!query.trim()) return true;
    const q = query.trim().toLowerCase();
    return `${s.name} ${s.id} ${s.vendor} ${s.scope}`.toLowerCase().includes(q);
  });

  const shownId = creating ? DRAFT_ID : rows.some((s) => s.id === selectedId) ? selectedId : (rows[0]?.id ?? selectedId);
  const server = creating
    ? makeCatalogServer({
        id: createMeta.id || DRAFT_ID,
        name: createMeta.name || "新 MCP",
        vendor: createMeta.vendor,
        scope: createMeta.scope,
        kind: createMeta.kind,
      })
    : (servers.find((s) => s.id === shownId) ?? servers[0]);
  const live = creating ? undefined : state.mcp[server.id];
  const form = creating || draft.id === shownId ? draft : live;
  const forbidValue = creating || draft.id === shownId ? forbidText : (live?.forbid ?? []).join(", ");

  if (!creating && draft.id !== shownId && live) {
    setDraft(cloneBind(live));
    setForbidText(live.forbid.join(", "));
    setProbe(null);
    setSavedAt(null);
  }
  if (!creating && selectedId !== shownId) setSelectedId(shownId);

  const connected = servers.filter((s) => state.mcp[s.id]?.enabled !== false && state.mcp[s.id]?.connection?.state === "connected").length;
  const calls = servers.reduce(
    (n, s) => n + (state.mcp[s.id]?.connection?.state === "connected" ? s.callsToday : 0),
    0,
  );
  const forbidNow = forbidValue
    .split(/[,，\s]+/)
    .map((x) => x.trim())
    .filter(Boolean);
  const taken = creating && createMeta.id ? servers.some((s) => s.id === createMeta.id) : false;
  const createProblem =
    creating && !createMeta.name.trim()
      ? "名称为空"
      : creating && !createMeta.id
        ? "标识为空"
        : creating && !SOURCE_ID_PATTERN.test(createMeta.id)
          ? "标识需小写字母开头，仅含 a-z、0-9、连字符，最长 40"
          : taken
            ? "标识已存在"
            : "";
  const dirty =
    creating ||
    Boolean(
      live &&
        form &&
        (live.enabled !== form.enabled ||
          live.endpoint !== form.endpoint ||
          live.transport !== form.transport ||
          live.auth !== form.auth ||
          live.credentialRef !== form.credentialRef ||
          live.timeoutMs !== form.timeoutMs ||
          live.qps !== form.qps ||
          live.connection?.state !== form.connection?.state ||
          live.connection?.checkedAt !== form.connection?.checkedAt ||
          live.tools.join() !== form.tools.join() ||
          live.forbid.join() !== forbidNow.join() ||
          live.agents.join() !== form.agents.join()),
    );
  const tested = form?.connection?.state === "connected" || form?.connection?.state === "reserved";
  const custom = !creating && !isBuiltinMcp(server.id);

  function patch(partial: Partial<McpBind>) {
    setDraft((cur) => {
      const base = creating || (cur.id === shownId && (live || creating)) ? cur : live ? cloneBind(live) : cur;
      return {
        ...base,
        ...partial,
        id: creating ? DRAFT_ID : shownId,
        connection: partial.connection ?? { state: "untested", message: "配置已修改，需重新测试连接" },
      };
    });
    setProbe(null);
    setSavedAt(null);
  }

  function startCreate() {
    const next = makeCatalogServer({ id: "new-mcp", name: "新 MCP", kind: "source" });
    setCreating(true);
    setIdTouched(false);
    setCreateMeta({ id: "", name: "", vendor: "私有云", scope: next.scope, kind: "source" });
    setDraft({ ...mcpSeed(next), id: DRAFT_ID, enabled: true });
    setForbidText(mcpSeed(next).forbid.join(", "));
    setToolText("");
    setProbe(null);
    setSavedAt(null);
  }

  function cancelCreate() {
    setCreating(false);
    const current = state.mcp[selectedId] ?? state.mcp[servers[0].id];
    if (current) {
      setDraft(cloneBind(current));
      setForbidText(current.forbid.join(", "));
    }
    setProbe(null);
  }

  function save() {
    if (!form) return;
    if (creating && createProblem) return;
    const forbid = forbidValue
      .split(/[,，\s]+/)
      .map((x) => x.trim())
      .filter(Boolean);
    if (creating) {
      const nextServer = makeCatalogServer({
        id: createMeta.id,
        name: createMeta.name,
        vendor: createMeta.vendor,
        scope: createMeta.scope,
        kind: createMeta.kind,
      });
      dispatch({
        type: "add-mcp",
        server: nextServer,
        bind: { ...form, forbid, id: nextServer.id },
      });
      setCreating(false);
      setSelectedId(nextServer.id);
      setDraft({ ...form, forbid, id: nextServer.id });
      setForbidText(forbid.join(", "));
      setSavedAt(state.clock);
      return;
    }
    dispatch({
      type: "set-mcp",
      id: server.id,
      patch: { ...form, forbid, id: server.id },
    });
    setDraft({ ...form, forbid, id: server.id });
    setForbidText(forbid.join(", "));
    setSavedAt(state.clock);
  }

  async function probeConn() {
    if (!form) return;
    if (creating && createProblem) {
      setProbe({ state: "failed", message: createProblem });
      return;
    }
    if (!form.enabled) {
      setProbe({ state: "failed", message: "未启用 · 网关拒绝测试" });
      return;
    }
    if (!form.endpoint.trim() || !form.credentialRef?.trim()) {
      setProbe({ state: "failed", message: "网关端点或凭据引用为空" });
      return;
    }
    setProbing(true);
    const result = await probeMcp(creating ? createMeta.id : server.id, form);
    setProbe(result);
    setDraft((cur) => ({ ...(creating || cur.id === shownId ? cur : form), connection: result }));
    setProbing(false);
  }

  function addTool() {
    const t = toolText.trim();
    if (!form || !t || form.tools.includes(t)) return;
    patch({ tools: [...form.tools, t] });
    setToolText("");
  }

  function removeSelected() {
    if (!custom) return;
    const next = servers.find((s) => s.id !== server.id)?.id ?? servers[0]?.id;
    dispatch({ type: "remove-mcp", id: server.id });
    setSelectedId(next ?? servers[0].id);
    setProbe(null);
  }

  return (
    <div>
      <PageHeader
        kicker="配置"
        title="MCP配置管理"
        desc="网关、工具白名单与岗位授权。"
        action={
          <div className="flex items-center gap-2">
            <Btn tone="primary" onClick={startCreate}>
              新增 MCP
            </Btn>
            <TextLink onClick={() => dispatch({ type: "goto", page: "data" })}>数据源管理</TextLink>
          </div>
        }
      />

      <div className="mb-3 flex flex-wrap gap-x-5 gap-y-1 border-b border-line pb-2 text-[12px]">
        <span>
          <span className="text-dim">已验证连接 </span>
          <span className="tabular-nums">
            {connected}/{servers.length}
          </span>
        </span>
        <span>
          <span className="text-dim">今日调用 </span>
          <span className="tabular-nums">{calls.toLocaleString()}</span>
        </span>
        <span>
          <span className="text-dim">数据面 </span>
          {sources.length}
        </span>
        <span>
          <span className="text-dim">控制面 </span>
          {servers.filter((s) => s.kind === "control").length}
        </span>
      </div>

      <div className="mb-3 flex flex-wrap items-center gap-1.5">
        {(["全部", "数据面", "控制面", "已停用"] as const).map((k) => (
          <button
            key={k}
            type="button"
            onClick={() => setFilter(k)}
            className={`rounded-full border px-2.5 py-0.5 text-[12px] ${
              filter === k ? "border-primary bg-selected text-primary" : "border-line bg-panel text-ink hover:bg-hover"
            }`}
          >
            {k} {counts[k]}
          </button>
        ))}
        <input
          className={`${fieldClass} ml-auto max-w-[240px]`}
          placeholder="名称、标识、厂商"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
      </div>

      <div className="grid grid-cols-1 gap-3 lg:grid-cols-[280px_minmax(0,1fr)]">
        <div className="card max-h-[min(640px,70vh)] overflow-auto">
          {rows.length === 0 ? (
            <div className="px-3 py-8 text-center text-[12px] text-dim">没有符合条件的 MCP</div>
          ) : null}
          {rows.map((s) => {
            const bind = state.mcp[s.id];
            const on = !creating && s.id === shownId;
            const off = bind?.enabled === false;
            const conn = bind?.connection?.state;
            return (
              <button
                key={s.id}
                type="button"
                onClick={() => {
                  const next = state.mcp[s.id];
                  setCreating(false);
                  setSelectedId(s.id);
                  if (next) {
                    setDraft(cloneBind(next));
                    setForbidText(next.forbid.join(", "));
                    setProbe(null);
                    setSavedAt(null);
                  }
                }}
                className={`w-full border-b border-l-2 border-b-line px-2.5 py-2 text-left last:border-b-0 ${
                  on ? "border-l-primary bg-selected" : "border-l-transparent hover:bg-hover"
                } ${off ? "opacity-60" : ""}`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[13px]">{s.name}</span>
                  <span className={`text-[10px] ${conn === "connected" ? "text-ok" : "text-warn"}`}>
                    {off ? "停用" : conn === "connected" ? "已连接" : conn === "failed" ? "失败" : conn === "reserved" ? "待对接" : "未测试"}
                  </span>
                </div>
                <div className="mt-0.5 font-mono text-[11px] text-mute">{s.id}</div>
                <div className="mt-0.5 text-[11px] text-dim">
                  {s.kind === "control" ? "控制面" : "数据面"} · {s.vendor}
                  {isBuiltinMcp(s.id) ? "" : " · 自定义"}
                </div>
              </button>
            );
          })}
        </div>

        <div>
          {!form ? (
            <div className="px-3 py-8 text-[12px] text-dim">未找到该 MCP 的网关配置</div>
          ) : (
            <>
          <div className="mb-2 flex flex-wrap items-start justify-between gap-2">
            <div>
              <div className="text-[13px]">{creating ? "新增 MCP" : server.name}</div>
              <div className="mt-0.5 font-mono text-[11px] text-mute">
                {creating ? "填写标识后保存，同时写入网关绑定" : `${server.id} · ${server.vendor} · ${server.kind === "control" ? "控制面" : "数据面"}`}
              </div>
              {creating ? null : <p className="mt-1 max-w-[560px] text-[12px] leading-5 text-mute">{server.scope}</p>}
            </div>
            <Btn
              tone={form.enabled ? "primary" : "ghost"}
              title={form.enabled ? "当前已启用，点击禁用" : "当前已禁用，点击启用"}
              onClick={() => {
                const next = !form.enabled;
                patch({ enabled: next });
                if (!creating) dispatch({ type: "set-mcp", id: server.id, patch: { enabled: next } });
              }}
            >
              {form.enabled ? "启用" : "禁用"}
            </Btn>
          </div>

          {creating ? (
            <div className="mb-3 grid grid-cols-1 gap-2 sm:grid-cols-2">
              <label>
                <span className="mb-1 block text-[11px] text-dim">名称</span>
                <input
                  className={fieldClass}
                  value={createMeta.name}
                  onChange={(e) => {
                    const name = e.target.value;
                    setCreateMeta((cur) => ({
                      ...cur,
                      name,
                      id: idTouched ? cur.id : suggestCatalogId(name, ""),
                    }));
                  }}
                  placeholder="例如 办公网防火墙"
                />
              </label>
              <label>
                <span className="mb-1 block text-[11px] text-dim">标识</span>
                <input
                  className={`${fieldClass} font-mono`}
                  value={createMeta.id}
                  onChange={(e) => {
                    setIdTouched(true);
                    setCreateMeta((cur) => ({ ...cur, id: e.target.value.trim().toLowerCase() }));
                  }}
                  placeholder="office-fw"
                />
              </label>
              <label>
                <span className="mb-1 block text-[11px] text-dim">类型</span>
                <select
                  className={fieldClass}
                  value={createMeta.kind}
                  onChange={(e) => {
                    const kind = e.target.value as McpKind;
                    setCreateMeta((cur) => ({
                      ...cur,
                      kind,
                      scope:
                        cur.scope && cur.scope !== makeCatalogServer({ id: "x", name: "x", kind: cur.kind }).scope
                          ? cur.scope
                          : makeCatalogServer({ id: "x", name: "x", kind }).scope,
                    }));
                    patch({
                      transport: kind === "control" ? "HTTP" : "SSE",
                      tools: kind === "control" ? ["isolate.host", "block.ip"] : ["mcp.search", "mcp.schema", "mcp.count"],
                      timeoutMs: kind === "control" ? 4000 : 8000,
                    });
                  }}
                >
                  <option value="source">数据面</option>
                  <option value="control">控制面</option>
                </select>
              </label>
              <label>
                <span className="mb-1 block text-[11px] text-dim">厂商 / 系统</span>
                <input
                  className={fieldClass}
                  value={createMeta.vendor}
                  onChange={(e) => setCreateMeta((cur) => ({ ...cur, vendor: e.target.value }))}
                />
              </label>
              <label className="sm:col-span-2">
                <span className="mb-1 block text-[11px] text-dim">范围说明</span>
                <input
                  className={fieldClass}
                  value={createMeta.scope}
                  onChange={(e) => setCreateMeta((cur) => ({ ...cur, scope: e.target.value }))}
                />
              </label>
            </div>
          ) : null}

          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <label>
              <span className="mb-1 block text-[11px] text-dim">网关端点</span>
              <input className={fieldClass} value={form.endpoint} onChange={(e) => patch({ endpoint: e.target.value })} />
            </label>
            <label>
              <span className="mb-1 block text-[11px] text-dim">传输</span>
              <select
                className={fieldClass}
                value={form.transport}
                onChange={(e) => patch({ transport: e.target.value as McpBind["transport"] })}
              >
                <option value="SSE">SSE</option>
                <option value="HTTP">HTTP</option>
              </select>
            </label>
            <label>
              <span className="mb-1 block text-[11px] text-dim">鉴权</span>
              <input className={fieldClass} value={form.auth} onChange={(e) => patch({ auth: e.target.value })} />
            </label>
            <label>
              <span className="mb-1 block text-[11px] text-dim">Token 密钥引用</span>
              <input
                className={`${fieldClass} font-mono`}
                value={form.credentialRef ?? ""}
                onChange={(e) => patch({ credentialRef: e.target.value })}
                placeholder="vault://soc/mcp/server/token"
              />
            </label>
            <label>
              <span className="mb-1 block text-[11px] text-dim">超时（ms）</span>
              <input
                className={fieldClass}
                type="number"
                min={500}
                step={500}
                value={form.timeoutMs}
                onChange={(e) => patch({ timeoutMs: Number(e.target.value) || 0 })}
              />
            </label>
            <label>
              <span className="mb-1 block text-[11px] text-dim">QPS 上限</span>
              <input
                className={fieldClass}
                type="number"
                min={1}
                value={form.qps}
                onChange={(e) => patch({ qps: Number(e.target.value) || 0 })}
              />
            </label>
          </div>

          <div className="mt-3">
            <div className="mb-1 text-[11px] text-dim">工具白名单</div>
            <div className="flex flex-wrap gap-1.5">
              {form.tools.map((t) => (
                <button
                  key={t}
                  type="button"
                  className="rounded-full border border-primary bg-selected px-2 py-0.5 font-mono text-[11px] text-primary"
                  onClick={() => patch({ tools: form.tools.filter((x) => x !== t) })}
                  title="点掉以移出白名单"
                >
                  {t}
                </button>
              ))}
            </div>
            <div className="mt-2 flex flex-wrap items-center gap-2">
              <input
                className={`${fieldClass} max-w-[220px] font-mono`}
                value={toolText}
                onChange={(e) => setToolText(e.target.value)}
                placeholder="mcp.search"
                onKeyDown={(e) => {
                  if (e.key === "Enter") addTool();
                }}
              />
              <Btn onClick={addTool} disabled={!toolText.trim()}>
                添加工具
              </Btn>
            </div>
            <p className="mt-1 text-[11px] text-dim">点工具名可移出。未在白名单的工具网关直接拒绝。</p>
          </div>

          <label className="mt-3 block">
            <span className="mb-1 block text-[11px] text-dim">禁止字段 / 禁止项</span>
            <input
              className={fieldClass}
              value={forbidValue}
              onChange={(e) => {
                if (!creating && draft.id !== shownId && live) setDraft(cloneBind(live));
                setForbidText(e.target.value);
                setSavedAt(null);
              }}
              placeholder="_raw, PHI, pixel"
            />
          </label>

          <div className="mt-3">
            <div className="mb-1 text-[11px] text-dim">授权岗位</div>
            <div className="flex flex-wrap gap-2">
              {AGENTS.map((a) => {
                const on = form.agents.includes(a.id);
                return (
                  <label key={a.id} className="flex items-center gap-1.5 text-[12px]">
                    <input
                      type="checkbox"
                      checked={on}
                      onChange={() =>
                        patch({
                          agents: on ? form.agents.filter((id) => id !== a.id) : [...form.agents, a.id],
                        })
                      }
                    />
                    <span>{a.role}</span>
                  </label>
                );
              })}
            </div>
            {form.agents.length === 0 ? (
              <p className="mt-1 text-[11px] text-warn">未授权任何岗位，调查时该源不会被选中。</p>
            ) : null}
          </div>

          <div className="mt-3 flex flex-wrap items-center gap-2">
            <Btn tone="primary" onClick={save} disabled={!dirty || !tested || Boolean(createProblem)}>
              {creating ? "保存新增" : "保存配置"}
            </Btn>
            <Btn onClick={probeConn} disabled={probing}>{probing ? "测试中…" : "测试连接"}</Btn>
            {creating ? (
              <Btn onClick={cancelCreate}>取消新增</Btn>
            ) : server.kind === "source" ? (
              <TextLink onClick={() => dispatch({ type: "goto", page: "data" })}>打开数据源管理</TextLink>
            ) : (
              <TextLink onClick={() => dispatch({ type: "goto", page: "agents" })}>打开智能体管理</TextLink>
            )}
            {custom ? (
              <Btn tone="danger" onClick={removeSelected}>
                删除此 MCP
              </Btn>
            ) : null}
            {savedAt ? <span className="text-[11px] text-ok">已保存 {savedAt}</span> : dirty ? <span className="text-[11px] text-dim">有未保存修改</span> : null}
          </div>
          {createProblem ? <p className="mt-2 text-[12px] text-warn">{createProblem}</p> : null}
          {probe ? (
            <p className={`mt-2 text-[12px] ${probe.state === "connected" ? "text-ok" : "text-warn"}`}>
              {probe.state === "connected" ? "已连接" : probe.state === "reserved" ? "待对接" : "失败"} · {probe.message}
              {probe.latencyMs != null ? ` · ${probe.latencyMs}ms` : ""}
            </p>
          ) : null}

          <div className="mt-3 rounded-lg border border-line bg-panel-2 px-3 py-2 text-[11px] leading-4 text-dim">
            {form.connection?.state === "connected" ? `今日调用 ${server.callsToday.toLocaleString()} 次。` : "调用量待真实连接后统计。"}
            采集员编译查询后只打这里列出的工具；高危写入仍受智能体管理里的安全控制门闩约束。
          </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
