import { useMemo, useState, type ReactNode } from "react";
import { catalogSources, isBuiltinSource, makeCatalogServer, SOURCE_ID_PATTERN, suggestCatalogId } from "../catalog";
import { OCSF_MAP, RAW_UNKNOWN_LOG } from "../data";
import { PARSE_DEMOS, ingestBySource, schemaBySource } from "../sourceCatalog";
import { probeDataSource } from "../connectionApi";
import { useApp } from "../state";
import type { ConnectionCheck, IngestKind, SourceIngest } from "../types";
import { Btn, PageHeader, TextLink } from "../ui";

const FILTERS: Array<IngestKind | "全部"> = ["全部", "MCP", "SLS", "ES", "ClickHouse", "API"];

const DATASET_LABEL: Record<IngestKind, string> = {
  MCP: "工具名",
  SLS: "Project / Logstore",
  ES: "索引",
  ClickHouse: "库.表",
  API: "资源路径",
};

const KIND_HINT: Record<IngestKind, string> = {
  MCP: "经 MCP 工具按需查询，不落原始全文。",
  SLS: "直连日志服务 SLS，用 SPL 取证。",
  ES: "直连 Elasticsearch，用 DSL 取证。",
  ClickHouse: "直连 ClickHouse，用 SQL 取证。",
  API: "经 HTTPS API 取结构化元数据。",
};

const QUERY_LANG: Record<IngestKind, SourceIngest["queryLang"]> = {
  MCP: "MCP",
  SLS: "SPL",
  ES: "ES-DSL",
  ClickHouse: "SQL",
  API: "API",
};

const AUTH_OPTS: Record<IngestKind, string[]> = {
  MCP: ["MCP token", "mTLS"],
  SLS: ["RAM 角色", "AK/SK", "mTLS"],
  ES: ["API Key", "用户名密码", "mTLS"],
  ClickHouse: ["服务账号", "用户名密码", "mTLS"],
  API: ["服务账号", "PAT", "OAuth", "mTLS"],
};

/** Switching the access method has to move the endpoint and dataset with it. */
const KIND_TEMPLATE: Record<IngestKind, (id: string) => { endpoint: string; dataset: string; region: string }> = {
  MCP: (id) => ({ endpoint: `mcp://${id}.internal`, dataset: `${id.replace(/-/g, ".")}.query`, region: "集团内网" }),
  SLS: (id) => ({ endpoint: "cn-east-2.log.aliyuncs.com", dataset: `soc-${id}`, region: "cn-east-2" }),
  ES: (id) => ({ endpoint: "https://es-soc.internal:9200", dataset: `${id}-*`, region: "安全域" }),
  ClickHouse: (id) => ({
    endpoint: "ch-soc.internal:8443",
    dataset: `${id.replace(/-/g, "_")}.events`,
    region: "华东-安全域",
  }),
  API: (id) => ({ endpoint: "https://gateway.internal/v1", dataset: `${id}.records`, region: "集团内网" }),
};

/** Endpoint shape each access method needs; a probe that never fails proves nothing. */
function ingestProblems(bind: SourceIngest) {
  const out: string[] = [];
  if (!bind.endpoint.trim()) out.push("端点为空");
  if (!bind.dataset.trim()) out.push(`${DATASET_LABEL[bind.kind]}为空`);
  if (!bind.region.trim()) out.push("区域为空");
  if (bind.kind === "MCP" && !bind.endpoint.startsWith("mcp://")) out.push("MCP 端点需以 mcp:// 开头");
  if ((bind.kind === "ES" || bind.kind === "API") && !bind.endpoint.startsWith("https://"))
    out.push(`${bind.kind} 端点需以 https:// 开头`);
  if (bind.kind === "ClickHouse" && !/:\d+$/.test(bind.endpoint)) out.push("ClickHouse 端点需带端口");
  if (bind.kind === "SLS" && !bind.endpoint.includes(".")) out.push("SLS 端点需为服务域名");
  const auth = bind.authConfig ?? {};
  if (bind.auth === "RAM 角色" && !auth.roleArn?.trim()) out.push("RAM 角色 ARN 为空");
  if (bind.auth === "AK/SK" && (!auth.accessKeyId?.trim() || !auth.credentialRef?.trim()))
    out.push("AK/SK 需要 AccessKey ID 与密钥引用");
  if (bind.auth === "API Key" && (!auth.headerName?.trim() || !auth.credentialRef?.trim()))
    out.push("API Key 需要请求头与密钥引用");
  if ((bind.auth === "用户名密码" || bind.auth === "服务账号") && (!auth.username?.trim() || !auth.credentialRef?.trim()))
    out.push(`${bind.auth}需要用户名与密码密钥引用`);
  if ((bind.auth === "MCP token" || bind.auth === "PAT") && !auth.credentialRef?.trim())
    out.push(`${bind.auth}需要密钥引用`);
  if (bind.auth === "OAuth" && (!auth.tokenUrl?.trim() || !auth.clientId?.trim() || !auth.credentialRef?.trim()))
    out.push("OAuth 需要 Token URL、Client ID 与 Client Secret 引用");
  if (bind.auth === "mTLS" && (!auth.credentialRef?.trim() || !auth.tlsServerName?.trim()))
    out.push("mTLS 需要证书密钥引用与 Server Name");
  return out;
}

const DRAFT_KEY = "__new_source__";

const fieldClass = "w-full border border-line bg-panel px-2 py-1 text-[12px] text-ink";

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <label className="block">
      <span className="mb-1 block text-[11px] text-dim">{label}</span>
      {children}
    </label>
  );
}

function epsSeries(seed: number, connected: boolean, count = 24) {
  if (!connected) return Array.from({ length: count }, () => 0);
  const base = Math.max(8, Math.round(seed / 18));
  return Array.from({ length: count }, (_, i) => {
    const progress = count <= 1 ? 0 : i / (count - 1) * 23;
    const wave = Math.sin((progress - 4) / 3.1) * .2 + Math.sin(progress / 1.7) * .08;
    const peak = progress >= 13 && progress <= 17 ? .26 : 0;
    return Math.max(1, Math.round(base * (1 + wave + peak)));
  });
}

function EpsCurve({ rows, selectedId }: { rows: { id: string; name: string; callsToday: number; connected: boolean }[]; selectedId: string }) {
  const [range, setRange] = useState<"day" | "week" | "month">("day");
  const rangeMeta = {
    day: { count: 24, caption: "近 24 小时", labels: ["00:00", "06:00", "12:00", "18:00", "实时"] },
    week: { count: 7, caption: "近 7 日", labels: ["7日前", "5日前", "3日前", "昨日", "今日"] },
    month: { count: 30, caption: "近 30 日", labels: ["30日前", "21日前", "14日前", "7日前", "今日"] },
  }[range];
  const selected = rows.find((row) => row.id === selectedId) ?? rows[0];
  const selectedValues = epsSeries(selected?.callsToday ?? 0, selected?.connected ?? false, rangeMeta.count);
  const totalValues = Array.from({ length: rangeMeta.count }, (_, i) => rows.reduce((sum, row) => sum + epsSeries(row.callsToday, row.connected, rangeMeta.count)[i], 0));
  const max = Math.max(...totalValues, 1);
  const current = totalValues.at(-1) ?? 0;
  const avg = Math.round(totalValues.reduce((sum, value) => sum + value, 0) / totalValues.length);
  const peak = Math.max(...totalValues);
  const sorted = totalValues.slice().sort((a, b) => a - b);
  const p95 = sorted[Math.min(sorted.length - 1, Math.ceil(sorted.length * .95) - 1)] ?? 0;
  const active = rows.filter((row) => row.connected && epsSeries(row.callsToday, true, rangeMeta.count).some((value) => value > 0)).length;
  const disconnected = rows.filter((row) => !row.connected).length;
  const zeroFlow = rows.filter((row) => row.connected && row.callsToday <= 0).length;
  const variance = totalValues.reduce((sum, value) => sum + Math.pow(value - avg, 2), 0) / totalValues.length;
  const volatility = avg ? Math.round(Math.sqrt(variance) / avg * 100) : 0;
  const completeness = rows.length ? Math.round(active / rows.length * 100) : 0;
  const healthScore = Math.max(0, Math.round(completeness * .7 + Math.max(0, 100 - volatility) * .3));
  const previous = totalValues.at(-2) ?? current;
  const change = previous ? (current - previous) / previous * 100 : 0;
  const points = (values: number[]) => values.map((value, i) => `${i * (600 / Math.max(1, values.length - 1))},${112 - value / max * 98}`).join(" ");
  const area = `0,112 ${points(totalValues)} 600,112`;
  return (
    <div className="mb-3 rounded-xl border border-line bg-panel px-3 py-2.5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="text-[12px] font-medium">实时 EPS 曲线</div>
          <div className="mt-0.5 text-[10px] text-dim">{rangeMeta.caption} · 总接入量与当前数据源对比</div>
        </div>
        <div className="flex flex-wrap items-center justify-end gap-3 text-right">
          <div className="flex rounded-full border border-line bg-panel-2 p-0.5">
            {(["day", "week", "month"] as const).map((key) => <button key={key} type="button" onClick={() => setRange(key)} className={`rounded-full px-2 py-0.5 text-[10px] ${range === key ? "bg-primary text-white" : "text-dim hover:text-ink"}`}>{key === "day" ? "日" : key === "week" ? "周" : "月"}</button>)}
          </div>
          <div><div className="text-[9px] text-dim">当前</div><div className="text-[16px] font-semibold tabular-nums">{current.toLocaleString()} <small className="text-[9px] font-normal text-dim">EPS</small></div></div>
          <div><div className="text-[9px] text-dim">平均</div><div className="text-[13px] font-medium tabular-nums">{avg.toLocaleString()}</div></div>
          <div><div className="text-[9px] text-dim">峰值</div><div className="text-[13px] font-medium tabular-nums text-primary">{peak.toLocaleString()}</div></div>
        </div>
      </div>
      <div className="mt-2 min-w-0">
          <svg viewBox="0 0 600 120" preserveAspectRatio="none" className="h-[150px] w-full" role="img" aria-label="EPS 变化曲线">
            <defs>
              <linearGradient id="eps-fill" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stopColor="#1a73e8" stopOpacity=".22"/><stop offset="1" stopColor="#1a73e8" stopOpacity="0"/></linearGradient>
            </defs>
            {[14, 47, 79, 112].map((y) => <line key={y} x1="0" y1={y} x2="600" y2={y} stroke="currentColor" className="text-line" strokeWidth="1" strokeDasharray="3 4" vectorEffect="non-scaling-stroke" />)}
            <polygon points={area} fill="url(#eps-fill)" />
            <polyline points={points(totalValues)} fill="none" stroke="#1a73e8" strokeWidth="2.2" strokeLinejoin="round" strokeLinecap="round" vectorEffect="non-scaling-stroke" />
            {selected?.connected ? <polyline points={points(selectedValues)} fill="none" stroke="#10b981" strokeWidth="1.8" strokeLinejoin="round" strokeLinecap="round" strokeDasharray="4 3" vectorEffect="non-scaling-stroke" /> : null}
            <circle cx="600" cy={112 - current / max * 98} r="3" fill="#1a73e8" vectorEffect="non-scaling-stroke" />
          </svg>
          <div className="flex justify-between text-[9px] text-mute">{rangeMeta.labels.map((label) => <span key={label}>{label}</span>)}</div>
        <div className="mt-2 border-t border-line pt-2">
          <div className="mb-1.5 flex items-center gap-3 text-[9px]"><span className="text-primary">━ 总 EPS</span><span className="text-ok">┄ 选中源</span><span className="text-mute">主要数据源当前 EPS</span></div>
          <div className="grid grid-cols-2 gap-1 md:grid-cols-3 xl:grid-cols-6">
          {rows.slice().sort((a, b) => b.callsToday - a.callsToday).slice(0, 6).map((row) => {
            const value = epsSeries(row.callsToday, row.connected, rangeMeta.count).at(-1) ?? 0;
            return <div key={row.id} className={`flex items-center justify-between gap-2 rounded px-1.5 py-1 text-[10px] ${row.id === selectedId ? "bg-selected text-primary" : ""}`}><span className="truncate">{row.name}</span><span className="shrink-0 font-mono tabular-nums">{value}</span></div>;
          })}
          </div>
        </div>
      </div>
      <div className="mt-2 grid grid-cols-3 gap-1.5 border-t border-line pt-2 md:grid-cols-6">
        {[
          ["采集完整率", `${completeness}%`, `${active}/${rows.length} 活跃`],
          ["健康评分", String(healthScore), healthScore >= 85 ? "健康" : "需关注"],
          ["P95 EPS", p95.toLocaleString(), "容量基线"],
          ["波动率", `${volatility}%`, volatility <= 20 ? "稳定" : "波动偏高"],
          ["未连接源", String(disconnected), disconnected ? "需恢复" : "全部在线"],
          ["零流量源", String(zeroFlow), zeroFlow ? "已连接无数据" : "无异常"],
        ].map(([label, value, note]) => <div key={label} className="rounded-lg bg-panel-2 px-2 py-1.5"><div className="text-[9px] text-dim">{label}</div><div className="mt-0.5 text-[13px] font-medium tabular-nums">{value}</div><div className="text-[9px] text-mute">{note}</div></div>)}
      </div>
      <div className="mt-1 flex items-center justify-between gap-3 border-t border-line pt-1.5 text-[9px] text-mute">
        <span>选中：{selected?.name ?? "—"} · {selected?.connected ? "采集中" : "未连接（不绘制选中源曲线）"}</span>
        <span className={change >= 0 ? "text-primary" : "text-warn"}>较上一采样点 {change >= 0 ? "+" : ""}{change.toFixed(1)}%</span>
        <span>当前为接入调用量估算；接入采集端 EPS 指标后自动替换为实测值</span>
      </div>
    </div>
  );
}

export default function DataPlane() {
  const { state, dispatch } = useApp();
  const sources = catalogSources(state);
  const [parsedUnknown, setParsedUnknown] = useState(false);
  const [selectedId, setSelectedId] = useState(sources[0]?.id ?? "nginx");
  const [parsedSource, setParsedSource] = useState(false);
  const [filter, setFilter] = useState<IngestKind | "全部">("全部");
  /** Unsaved keystrokes; saved bindings live in app state. */
  const [edits, setEdits] = useState<Record<string, SourceIngest>>({});
  const [probe, setProbe] = useState<ConnectionCheck | null>(null);
  const [probing, setProbing] = useState(false);
  const [creating, setCreating] = useState(false);
  const [createMeta, setCreateMeta] = useState({ id: "", name: "", vendor: "私有云", scope: "" });
  const [idTouched, setIdTouched] = useState(false);

  const selected = creating
    ? makeCatalogServer({
        id: createMeta.id || DRAFT_KEY,
        name: createMeta.name || "新数据源",
        vendor: createMeta.vendor,
        scope: createMeta.scope,
        kind: "source",
      })
    : (sources.find((s) => s.id === selectedId) ?? sources[0]);
  const schema = schemaBySource(selected.id);
  const parseDemo = PARSE_DEMOS.find((d) => d.id === selected.id);
  const editKey = creating ? DRAFT_KEY : selected.id;
  const effective = (id: string): SourceIngest => {
    const fallback = ingestBySource(id);
    const saved = state.ingest[id];
    return saved
      ? { ...fallback, ...saved, authConfig: { ...fallback.authConfig, ...saved.authConfig } }
      : fallback;
  };
  const bind = edits[editKey] ?? (creating ? ingestBySource(createMeta.id || "custom-source") : effective(selected.id));
  const dirty = Boolean(edits[editKey]);
  const taken = creating && createMeta.id ? catalogSources(state).some((s) => s.id === createMeta.id) : false;
  const idProblem =
    creating && createMeta.id && !SOURCE_ID_PATTERN.test(createMeta.id)
      ? "标识需小写字母开头，仅含 a-z、0-9、连字符，最长 40"
      : taken
        ? "标识已存在"
        : creating && !createMeta.id
          ? "标识为空"
          : creating && !createMeta.name.trim()
            ? "名称为空"
            : "";
  const problems = [...(idProblem ? [idProblem] : []), ...ingestProblems(bind)];
  const tested = bind.connection?.state === "connected" || bind.connection?.state === "reserved";
  const custom = !creating && isBuiltinSource(selected.id) === false;

  const counts = useMemo(() => {
    const next: Record<string, number> = { 全部: sources.length };
    for (const s of sources) {
      const k = (edits[s.id] ?? state.ingest[s.id] ?? ingestBySource(s.id)).kind;
      next[k] = (next[k] ?? 0) + 1;
    }
    return next;
  }, [edits, sources, state.ingest]);

  const rows = sources.filter((s) => {
    if (filter === "全部") return true;
    return (edits[s.id] ?? state.ingest[s.id] ?? ingestBySource(s.id)).kind === filter;
  });
  const epsRows = sources.map((source) => ({
    id: source.id,
    name: source.name,
    callsToday: source.callsToday,
    connected: effective(source.id).connection?.state === "connected",
  }));

  const unknownPreview = useMemo(() => {
    if (!parsedUnknown) return RAW_UNKNOWN_LOG;
    return RAW_UNKNOWN_LOG.replace("33010219900812****", "3301***********2183");
  }, [parsedUnknown]);

  function patch(partial: Partial<SourceIngest>) {
    const nextKind = partial.kind ?? bind.kind;
    const template = partial.kind ? KIND_TEMPLATE[partial.kind](creating ? createMeta.id || "custom-source" : selected.id) : null;
    const next: SourceIngest = {
      ...bind,
      ...(template ?? {}),
      ...partial,
      authConfig: partial.auth && partial.auth !== bind.auth ? {} : (partial.authConfig ?? bind.authConfig),
      connection: { state: "untested", message: "配置已修改，需重新测试连接" },
      queryLang: QUERY_LANG[nextKind],
      auth: AUTH_OPTS[nextKind].includes(partial.auth ?? bind.auth)
        ? (partial.auth ?? bind.auth)
        : AUTH_OPTS[nextKind][0],
    };
    setEdits((cur) => ({ ...cur, [editKey]: next }));
    setProbe(null);
  }

  function patchAuth(partial: NonNullable<SourceIngest["authConfig"]>) {
    patch({ authConfig: { ...(bind.authConfig ?? {}), ...partial } });
  }

  async function probeConn() {
    if (problems.length > 0) {
      setProbe({ state: "failed", message: `配置无法测试：${problems.join("；")}` });
      return;
    }
    setProbing(true);
    const result = await probeDataSource(creating ? createMeta.id : selected.id, bind);
    setProbe(result);
    setEdits((cur) => ({
      ...cur,
      [editKey]: { ...(cur[editKey] ?? bind), connection: result },
    }));
    setProbing(false);
  }

  function startCreate() {
    setCreating(true);
    setIdTouched(false);
    setCreateMeta({ id: "", name: "", vendor: "私有云", scope: "自定义数据源，经 MCP 网关只读查询。" });
    setEdits((cur) => ({ ...cur, [DRAFT_KEY]: ingestBySource("custom-source") }));
    setProbe(null);
    setParsedSource(false);
  }

  function cancelCreate() {
    setCreating(false);
    setEdits((cur) => {
      const rest = { ...cur };
      delete rest[DRAFT_KEY];
      return rest;
    });
    setProbe(null);
  }

  function save() {
    if (problems.length > 0) return;
    if (creating) {
      const server = makeCatalogServer({
        id: createMeta.id,
        name: createMeta.name,
        vendor: createMeta.vendor,
        scope: createMeta.scope,
        kind: "source",
      });
      dispatch({ type: "add-source", server, bind });
      setEdits((cur) => {
        const rest = { ...cur };
        delete rest[DRAFT_KEY];
        return rest;
      });
      setCreating(false);
      setSelectedId(server.id);
      return;
    }
    dispatch({ type: "save-ingest", id: selected.id, name: selected.name, bind });
    setEdits((cur) => {
      const rest = { ...cur };
      delete rest[selected.id];
      return rest;
    });
  }

  function removeSelected() {
    if (!custom) return;
    const next = sources.find((s) => s.id !== selected.id)?.id ?? sources[0]?.id;
    dispatch({ type: "remove-source", id: selected.id });
    setSelectedId(next ?? "nginx");
    setEdits((cur) => {
      const rest = { ...cur };
      delete rest[selected.id];
      return rest;
    });
    setProbe(null);
  }

  return (
    <div>
      <PageHeader
        kicker="配置"
        title="数据源管理"
        desc="按源配置连接与鉴权。智能体经 MCP 调用，不直连存储。"
        action={
          <div className="flex items-center gap-2">
            <Btn tone="primary" onClick={startCreate}>
              新增数据源
            </Btn>
            <TextLink onClick={() => dispatch({ type: "goto", page: "mcp" })}>MCP配置管理</TextLink>
          </div>
        }
      />

      <div className="mb-3 flex flex-wrap items-center gap-1">
        {FILTERS.map((k) => (
          <button
            key={k}
            type="button"
            onClick={() => setFilter(k)}
            className={`rounded-full border px-2.5 py-0.5 text-[12px] ${
              filter === k ? "border-primary bg-selected text-primary" : "border-line bg-panel text-ink hover:bg-hover"
            }`}
          >
            {k} {counts[k] ?? 0}
          </button>
        ))}
      </div>

      <EpsCurve rows={epsRows} selectedId={selected.id} />

      <div className="mb-3 grid grid-cols-1 gap-3 lg:grid-cols-[300px_minmax(0,1fr)]">
        <div className="card px-3 py-2.5">
          <div className="mb-2 text-[12px] font-medium">{creating ? "新增数据源" : `接入配置 · ${selected.name}`}</div>
          <p className="mb-3 text-[12px] leading-5">{KIND_HINT[bind.kind]}</p>
          <div className="space-y-2.5">
            {creating ? (
              <>
                <Field label="名称">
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
                    placeholder="例如 办公网 DNS 日志"
                  />
                </Field>
                <Field label="标识">
                  <input
                    className={`${fieldClass} font-mono`}
                    value={createMeta.id}
                    onChange={(e) => {
                      setIdTouched(true);
                      setCreateMeta((cur) => ({ ...cur, id: e.target.value.trim().toLowerCase() }));
                    }}
                    placeholder="office-dns"
                  />
                </Field>
                <Field label="厂商 / 系统">
                  <input
                    className={fieldClass}
                    value={createMeta.vendor}
                    onChange={(e) => setCreateMeta((cur) => ({ ...cur, vendor: e.target.value }))}
                  />
                </Field>
                <Field label="范围说明">
                  <input
                    className={fieldClass}
                    value={createMeta.scope}
                    onChange={(e) => setCreateMeta((cur) => ({ ...cur, scope: e.target.value }))}
                    placeholder="返回哪些字段、禁止哪些原文"
                  />
                </Field>
              </>
            ) : null}
            <Field label="接入方式">
              <select
                className={fieldClass}
                value={bind.kind}
                onChange={(e) => patch({ kind: e.target.value as IngestKind })}
              >
                {FILTERS.filter((k) => k !== "全部").map((k) => (
                  <option key={k} value={k}>
                    {k}
                  </option>
                ))}
              </select>
            </Field>
            <Field label="区域">
              <input className={fieldClass} value={bind.region} onChange={(e) => patch({ region: e.target.value })} />
            </Field>
            <Field label="端点">
              <input className={`${fieldClass} font-mono`} value={bind.endpoint} onChange={(e) => patch({ endpoint: e.target.value })} />
            </Field>
            <Field label={DATASET_LABEL[bind.kind]}>
              <input className={`${fieldClass} font-mono`} value={bind.dataset} onChange={(e) => patch({ dataset: e.target.value })} />
            </Field>
            <Field label="鉴权">
              <select className={fieldClass} value={bind.auth} onChange={(e) => patch({ auth: e.target.value })}>
                {AUTH_OPTS[bind.kind].map((a) => (
                  <option key={a} value={a}>
                    {a}
                  </option>
                ))}
              </select>
            </Field>
            {bind.auth === "RAM 角色" ? (
              <Field label="RAM 角色 ARN">
                <input className={`${fieldClass} font-mono`} value={bind.authConfig?.roleArn ?? ""} onChange={(e) => patchAuth({ roleArn: e.target.value })} placeholder="acs:ram::123456:role/soc-reader" />
              </Field>
            ) : null}
            {bind.auth === "AK/SK" ? (
              <>
                <Field label="AccessKey ID">
                  <input className={`${fieldClass} font-mono`} value={bind.authConfig?.accessKeyId ?? ""} onChange={(e) => patchAuth({ accessKeyId: e.target.value })} />
                </Field>
                <Field label="SecretKey 密钥引用">
                  <input className={`${fieldClass} font-mono`} value={bind.authConfig?.credentialRef ?? ""} onChange={(e) => patchAuth({ credentialRef: e.target.value })} placeholder="vault://soc/sls/secret-key" />
                </Field>
              </>
            ) : null}
            {bind.auth === "API Key" ? (
              <>
                <Field label="API Key 请求头">
                  <input className={`${fieldClass} font-mono`} value={bind.authConfig?.headerName ?? ""} onChange={(e) => patchAuth({ headerName: e.target.value })} placeholder="Authorization" />
                </Field>
                <Field label="API Key 密钥引用">
                  <input className={`${fieldClass} font-mono`} value={bind.authConfig?.credentialRef ?? ""} onChange={(e) => patchAuth({ credentialRef: e.target.value })} placeholder="vault://soc/es/api-key" />
                </Field>
              </>
            ) : null}
            {bind.auth === "用户名密码" || bind.auth === "服务账号" ? (
              <>
                <Field label="用户名">
                  <input className={`${fieldClass} font-mono`} value={bind.authConfig?.username ?? ""} onChange={(e) => patchAuth({ username: e.target.value })} />
                </Field>
                <Field label="密码密钥引用">
                  <input className={`${fieldClass} font-mono`} value={bind.authConfig?.credentialRef ?? ""} onChange={(e) => patchAuth({ credentialRef: e.target.value })} placeholder="vault://soc/source/password" />
                </Field>
              </>
            ) : null}
            {bind.auth === "MCP token" || bind.auth === "PAT" ? (
              <Field label={`${bind.auth} 密钥引用`}>
                <input className={`${fieldClass} font-mono`} value={bind.authConfig?.credentialRef ?? ""} onChange={(e) => patchAuth({ credentialRef: e.target.value })} placeholder="vault://soc/source/token" />
              </Field>
            ) : null}
            {bind.auth === "OAuth" ? (
              <>
                <Field label="Token URL">
                  <input className={`${fieldClass} font-mono`} value={bind.authConfig?.tokenUrl ?? ""} onChange={(e) => patchAuth({ tokenUrl: e.target.value })} placeholder="https://iam.internal/oauth/token" />
                </Field>
                <Field label="Client ID">
                  <input className={`${fieldClass} font-mono`} value={bind.authConfig?.clientId ?? ""} onChange={(e) => patchAuth({ clientId: e.target.value })} />
                </Field>
                <Field label="Client Secret 引用">
                  <input className={`${fieldClass} font-mono`} value={bind.authConfig?.credentialRef ?? ""} onChange={(e) => patchAuth({ credentialRef: e.target.value })} placeholder="vault://soc/oauth/client-secret" />
                </Field>
                <Field label="Scope">
                  <input className={`${fieldClass} font-mono`} value={bind.authConfig?.scope ?? ""} onChange={(e) => patchAuth({ scope: e.target.value })} />
                </Field>
              </>
            ) : null}
            {bind.auth === "mTLS" ? (
              <>
                <Field label="客户端证书/私钥引用">
                  <input className={`${fieldClass} font-mono`} value={bind.authConfig?.credentialRef ?? ""} onChange={(e) => patchAuth({ credentialRef: e.target.value })} placeholder="vault://soc/mtls/client-bundle" />
                </Field>
                <Field label="TLS Server Name">
                  <input className={`${fieldClass} font-mono`} value={bind.authConfig?.tlsServerName ?? ""} onChange={(e) => patchAuth({ tlsServerName: e.target.value })} />
                </Field>
              </>
            ) : null}
            <p className="text-[11px] leading-4 text-dim">页面只保存 Vault/KMS 密钥引用，不保存明文密码、Token 或私钥。</p>
            <Field label="查询语言">
              <input className={fieldClass} value={bind.queryLang} readOnly />
            </Field>
            <p className="text-[12px] leading-5">
              字段最小化：{(schema?.minimize ?? ["字段最小化强制"]).join(" · ")}
            </p>
            <div className="flex flex-wrap items-center gap-2 pt-1">
              <Btn onClick={probeConn} disabled={probing}>{probing ? "测试中…" : "测试连接"}</Btn>
              <Btn tone="primary" onClick={save} disabled={(!creating && !dirty) || problems.length > 0 || !tested}>
                {creating ? "保存新增" : "保存"}
              </Btn>
              {creating ? (
                <Btn onClick={cancelCreate}>取消新增</Btn>
              ) : dirty ? (
                <Btn
                  onClick={() =>
                    setEdits((cur) => {
                      const rest = { ...cur };
                      delete rest[selected.id];
                      return rest;
                    })
                  }
                >
                  放弃修改
                </Btn>
              ) : null}
              {custom ? (
                <Btn tone="danger" onClick={removeSelected}>
                  删除此源
                </Btn>
              ) : null}
            </div>
            {problems.length > 0 ? (
              <p className="text-[12px] text-chip-warn">{problems.join("；")}</p>
            ) : null}
            {probe ? (
              <p className={`text-[12px] ${probe.state === "connected" ? "text-chip-ok" : "text-chip-warn"}`}>
                {probe.state === "connected" ? "已连接" : probe.state === "reserved" ? "待对接" : "失败"} · {probe.message}
                {probe.latencyMs != null ? ` · ${probe.latencyMs}ms` : ""}
              </p>
            ) : null}
            {!dirty && !creating && state.ingest[selected.id] ? (
              <p className="text-[12px] text-chip-ok">已保存到接入配置，审计中可查。</p>
            ) : null}
          </div>
        </div>

        <div className="card max-h-[min(560px,62vh)] overflow-auto">
          <table className="w-full text-left text-[12px]">
            <thead className="bg-panel-2 text-[11px] text-dim">
              <tr>
                <th className="px-3 py-1.5 font-normal">数据源</th>
                <th className="px-3 py-1.5 font-normal">接入方式</th>
                <th className="px-3 py-1.5 font-normal">端点</th>
                <th className="px-3 py-1.5 font-normal">数据集</th>
                <th className="px-3 py-1.5 font-normal">状态</th>
                <th className="px-3 py-1.5 font-normal">今日</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((s) => {
                const ing = edits[s.id] ?? effective(s.id);
                const connection = ing.connection;
                const on = s.id === selected.id;
                return (
                  <tr
                    key={s.id}
                    className={`cursor-pointer border-t border-line ${on ? "bg-selected" : "hover:bg-hover"}`}
                    onClick={() => {
                      setCreating(false);
                      setSelectedId(s.id);
                      setParsedSource(false);
                      setProbe(null);
                    }}
                  >
                    <td className="px-3 py-1.5">
                      {s.name}
                      {isBuiltinSource(s.id) ? null : <span className="ml-1 text-[10px] text-primary">自定义</span>}
                    </td>
                    <td className="px-3 py-1.5 font-mono">{ing.kind}</td>
                    <td className="max-w-[180px] truncate px-3 py-1.5 font-mono text-[11px]" title={ing.endpoint}>
                      {ing.endpoint}
                    </td>
                    <td className="px-3 py-1.5 font-mono text-[11px]">{ing.dataset}</td>
                    <td className={`px-3 py-1.5 ${connection?.state === "connected" ? "text-chip-ok" : "text-chip-warn"}`}>
                      {connection?.state === "connected"
                        ? "已验证"
                        : connection?.state === "failed"
                          ? "失败"
                          : connection?.state === "reserved"
                            ? "待对接"
                            : "未测试"}
                    </td>
                    <td className="px-3 py-1.5 font-mono">{connection?.state === "connected" ? s.callsToday : "—"}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-3 xl:grid-cols-2">
        <div>
          <div className="mb-1.5 flex items-center justify-between gap-2">
            <span className="text-[11px] text-dim">
              样例 · {selected.name}
              {schema?.sample ? "" : " · 无原始样例"}
            </span>
            {parseDemo ? (
              <Btn onClick={() => setParsedSource(true)}>{parsedSource ? "已映射 OCSF" : "解析"}</Btn>
            ) : null}
          </div>
          <pre className="max-h-[240px] overflow-auto border border-line bg-code p-2.5 font-mono text-[11px] leading-5">
            {schema?.sample ?? "该源仅有字段契约，调查时按需取元数据。"}
          </pre>
          {parsedSource && parseDemo ? (
            <>
              <pre className="mt-2 overflow-auto border border-line bg-code p-2.5 font-mono text-[11px] leading-5">
                {parseDemo.mapped}
              </pre>
              <table className="mt-2 w-full text-left text-[12px]">
                <thead className="text-[11px] text-dim">
                  <tr>
                    <th className="py-1 font-normal">原始</th>
                    <th className="py-1 font-normal">OCSF</th>
                    <th className="py-1 font-normal">判定</th>
                  </tr>
                </thead>
                <tbody>
                  {parseDemo.rows.map((r) => (
                    <tr key={r.raw} className="border-t border-line">
                      <td className="py-1 font-mono">{r.raw}</td>
                      <td className="py-1 font-mono">{r.ocsf}</td>
                      <td className="py-1">{r.note}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </>
          ) : null}
        </div>
        <div>
          <div className="mb-1.5 text-[11px] text-dim">字段契约 · {schema?.fields.length ?? 0}</div>
          <div className="card max-h-[240px] overflow-auto">
            <table className="w-full text-left text-[12px]">
              <thead className="sticky top-0 bg-panel-2 text-[11px] text-dim">
                <tr>
                  <th className="px-3 py-1.5 font-normal">#</th>
                  <th className="px-3 py-1.5 font-normal">字段</th>
                </tr>
              </thead>
              <tbody>
                {(schema?.fields ?? []).map((f, i) => (
                  <tr key={f} className="border-t border-line">
                    <td className="px-3 py-1 font-mono text-[11px] text-dim">{i + 1}</td>
                    <td className="px-3 py-1 font-mono text-[11px]">{f}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="mt-3 mb-1.5 text-[11px] text-dim">
            {bind.kind === "MCP" ? "MCP 调用契约" : `${bind.kind} 取证契约`}
          </div>
          <pre className="overflow-auto border border-line bg-code p-2.5 font-mono text-[11px] leading-5">{
            bind.kind === "MCP"
              ? `tools/call ${bind.dataset}
{
  "source": "${selected.name}",
  "endpoint": "${bind.endpoint}",
  "region": "${bind.region}",
  "purpose": "INC-2026-0918",
  "fields": ${JSON.stringify((schema?.fields ?? []).slice(0, 6))},
  "forbid": ["_raw","pixel_blob","resultset","request_body"],
  "retention": "evidence-handle-7d, no copy"
}`
              : bind.kind === "SLS"
                ? `sls.get_logs
project / logstore: ${bind.dataset}
endpoint: ${bind.endpoint}
region: ${bind.region}
query: ${bind.queryLang} | select src, dst, action limit 200
forbid: _raw, request_body`
                : bind.kind === "ES"
                  ? `POST ${bind.endpoint}/${bind.dataset}/_search
X-Region: ${bind.region}
{
  "_source": ${JSON.stringify((schema?.fields ?? []).slice(0, 5))},
  "query": { "bool": { "filter": [{ "term": { "case": "INC-2026-0918" }}] } }
}`
                  : bind.kind === "ClickHouse"
                    ? `-- ${bind.endpoint} · ${bind.region}
SELECT ${((schema?.fields ?? ["src", "dst", "action"]).slice(0, 5)).join(", ")}
FROM ${bind.dataset}
WHERE case_id = 'INC-2026-0918'
LIMIT 200`
                    : `GET ${bind.endpoint}/${bind.dataset}
Authorization: ${bind.auth}
X-Region: ${bind.region}
fields=${((schema?.fields ?? []).slice(0, 5)).join(",")}`
          }</pre>
        </div>
      </div>

      <div className="mt-3 grid grid-cols-1 gap-3 xl:grid-cols-2">
        <div>
          <div className="mb-1.5 flex items-center justify-between">
            <span className="text-[11px] text-dim">调查用例 · 未知 HIS-CORE 行</span>
            <Btn onClick={() => setParsedUnknown(true)}>{parsedUnknown ? "已映射 OCSF" : "解析"}</Btn>
          </div>
          <pre className="overflow-auto border border-line bg-code p-2.5 font-mono text-[11px] leading-5">
            {unknownPreview}
          </pre>
          {parsedUnknown && (
            <table className="mt-2 w-full text-left text-[12px]">
              <thead className="text-[11px] text-dim">
                <tr>
                  <th className="py-1 font-normal">原始</th>
                  <th className="py-1 font-normal">OCSF</th>
                  <th className="py-1 font-normal">判定</th>
                </tr>
              </thead>
              <tbody>
                {OCSF_MAP.map((r) => (
                  <tr key={r.raw} className="border-t border-line">
                    <td className="py-1 font-mono">{r.raw}</td>
                    <td className="py-1 font-mono">{r.ocsf}</td>
                    <td className="py-1">{r.note}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
        <div>
          <div className="mb-1.5 text-[11px] text-dim">MCP 网关</div>
          <div className="card px-3 py-2.5 text-[12px] leading-5">
            <p className="text-mute">
              智能体经网关调用工具，不直连本页的 SLS / ES / ClickHouse 端点。工具白名单、鉴权、QPS 和岗位授权在 MCP配置管理。
            </p>
            <div className="mt-2">
              <TextLink onClick={() => dispatch({ type: "goto", page: "mcp" })}>打开 MCP配置管理</TextLink>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
