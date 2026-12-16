import { useEffect, useMemo, useState } from "react";
import { AGENTS, AGENT_MODELS, DETECTIONS, MODEL_CATALOG } from "../data";
import { hydrateRisk, RISK_LEVELS } from "../riskRuleMeta";
import { windowLabel } from "../detectionEngine";
import { useApp } from "../state";
import { Chip } from "../ui";

type ModelRow = {
  id: string;
  name: string;
  stage: string;
  status: string;
  tone: "ok" | "mute" | "info";
  summary: string;
};

const DENOISE = [
  { when: "远程登录只有少量失败，没有成功", mark: "压掉", note: "未形成爆破意图，不通知。" },
  { when: "Web 只打到不存在的路径", mark: "压掉", note: "没有成功访问，不通知。" },
  { when: "账号登录落在变更窗", mark: "压掉", note: "按已知运维处理，不通知。" },
  { when: "远程登录多次失败后出现成功", mark: "保留 · 严重", note: "临时禁用该账号远程登录，并核对是否本人。钉钉立即，并开工单。" },
  { when: "Web 多次访问后出现成功响应", mark: "保留 · 严重", note: "确认站点是否被写入。钉钉立即，并开工单。" },
  { when: "同源多次远程登录失败", mark: "保留 · 高", note: "核对是否随后成功。白天钉钉，夜间改邮件。" },
  { when: "特权账号在非工作时间登录，且没有变更单", mark: "保留 · 高", note: "核对接班。未授权则吊销会话。" },
  { when: "账号偏离日常来源", mark: "保留 · 中", note: "只开工单，不即时外呼。" },
];

function contextLines(judge: string, prompt: string) {
  const left = judge.trim();
  const right = prompt.trim();
  if (!left) return right ? [right] : [];
  if (!right || left === right || left.includes(right)) return [left];
  if (right.includes(left)) return [right];
  return [left, right];
}

const CONTEXT = DETECTIONS.map((rule) => {
  const draft = hydrateRisk(rule);
  const level = RISK_LEVELS.find((item) => item.id === draft.riskLevel)?.label ?? draft.riskLevel;
  return {
    id: rule.id,
    name: draft.name,
    level,
    events: draft.eventTypes.length ? draft.eventTypes : ["未分类"],
    lines: contextLines(draft.judge, rule.prompt),
    evidence: draft.evidence.trim(),
    window: windowLabel(draft.windowSec),
  };
});

const ROWS: ModelRow[] = [
  {
    id: "local-policy",
    name: "语义降噪策略",
    stage: "意图归并之后",
    status: "当前生效",
    tone: "ok",
    summary: `本地规则，上下文保留 ${CONTEXT.length} 条风险策略。没有调用大模型。`,
  },
  ...MODEL_CATALOG.map((model) => ({
    id: model.id,
    name: model.name,
    stage: model.kind === "adjudication" ? "调查裁决" : "调查岗位",
    status: "推理地址未配置",
    tone: "mute" as const,
    summary: model.note,
  })),
];

type Connection = {id:string; endpoint:string; model:string; checked_at:string|null; ok:boolean|null; has_key:boolean};
async function api(path:string, init?:RequestInit) {
  const response=await fetch("/agentic-soc/api/v1/models"+path,init);
  const data=await response.json();
  if(!response.ok) throw new Error(data.error || "读取配置失败");
  return data;
}
function ModelForm({id,config,refresh}:{id:string;config?:Connection;refresh:()=>Promise<void>}) {
  const [endpoint,setEndpoint]=useState(config?.endpoint??"");
  const [message,setMessage]=useState("");
  const [busy,setBusy]=useState(false);
  async function submit(test:boolean) {
    setBusy(true);
    try {
      await api("/"+id,{method:"PUT",headers:{"content-type":"application/json"},body:JSON.stringify({endpoint:endpoint.trim(),model:config?.model??id})});
      const result=test?await api("/"+id+"/test",{method:"POST"}):null;
      await refresh();
      setMessage(result?(result.ok?"测试成功":result.error):"配置已保存");
    } catch(e){setMessage(e instanceof Error?e.message:"操作失败");}
    finally{setBusy(false);}
  }
  return <fieldset disabled={busy} className="grid gap-2"><legend>OpenAI 兼容推理服务</legend>
    <label>HTTP API 接口 <input type="url" value={endpoint} placeholder="https://模型服务/v1/chat/completions" onChange={e=>setEndpoint(e.target.value)}/></label>
    <div className="flex gap-4"><button onClick={()=>void submit(false)}>保存配置</button><button onClick={()=>void submit(true)}>保存并测试连接</button></div>
    <output>{busy?"请求中…":message}</output>{config?.checked_at && <small>最近测试 {new Date(config.checked_at).toLocaleString()}</small>}
  </fieldset>;
}
export default function DetectionModels({connectionsOnly=false}:{connectionsOnly?:boolean}) {
  const [connections,setConnections]=useState<Connection[]>([]);
  const [loadError,setLoadError]=useState("");
  const [loaded,setLoaded]=useState(false);
  async function refresh(){setConnections(await api(""));setLoaded(true);setLoadError("");}
  useEffect(()=>{void refresh().catch(e=>setLoadError(e.message));},[]);
  function status(item:ModelRow) {
    if(item.id==="local-policy") return item.status;
    if(loadError)return "配置读取失败";
    if(!loaded)return "读取中";
    const c=connections.find(x=>x.id===item.id);
    return !c?"未配置":c.ok===null?"待测试":c.ok?"测试通过":"测试失败";
  }
  const { state, dispatch } = useApp();
  const [id, setId] = useState(connectionsOnly ? MODEL_CATALOG[0].id : "local-policy");
  const [eventType, setEventType] = useState("全部");
  const [query, setQuery] = useState("");
  const eventTypes = useMemo(() => {
    const names = new Set<string>();
    for (const item of CONTEXT) for (const event of item.events) names.add(event);
    return [...names];
  }, []);
  const shown = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return CONTEXT.filter((item) => {
      if (eventType !== "全部" && !item.events.includes(eventType)) return false;
      if (!needle) return true;
      return `${item.id} ${item.name} ${item.lines.join(" ")} ${item.evidence}`.toLowerCase().includes(needle);
    });
  }, [eventType, query]);
  const row = ROWS.find((item) => item.id === id) ?? ROWS[0];
  const catalog = MODEL_CATALOG.find((item) => item.id === id);
  const binds = (state.models.length ? state.models : AGENT_MODELS).filter((item) => item.modelId === id);

  return (
    <div className="grid grid-cols-1 gap-3 lg:grid-cols-[280px_minmax(0,1fr)]">
      <div className="card max-h-[min(640px,70vh)] overflow-auto">
        {ROWS.filter(item => !connectionsOnly || item.id !== "local-policy").map((item) => (
          <button
            key={item.id}
            type="button"
            onClick={() => setId(item.id)}
            className={`block w-full border-b border-l-2 border-b-line px-3 py-2 text-left last:border-b-0 ${
              item.id === id ? "border-l-primary bg-selected" : "border-l-transparent hover:bg-hover"
            }`}
          >
            <div className="text-[13px]">{item.name}</div>
            <div className="mt-0.5 text-[11px] text-dim">
              {item.stage} · {status(item)}
            </div>
          </button>
        ))}
      </div>
      {row ? (
        <div className="card px-4 py-3">
          <div className="flex flex-wrap items-center gap-2">
            <div className="text-[16px] font-semibold tracking-tight">{row.name}</div>
            <Chip tone={row.tone}>{status(row)}</Chip>
          </div>
          <p className="mt-1 text-[12px] leading-5 text-mute">{row.summary}</p>
          <p className="mt-1 text-[12px] text-dim">作用位置：{row.stage}。不读原始日志，也不替代静态规则。</p>
          {row.id === "local-policy" ? (
            <>
              <p className="mt-3 text-[12px] leading-5 text-mute">
                本地降噪策略按源、目标和行为聚合告警。调查模型在案件裁决阶段单独调用。
              </p>
              <div className="mt-3 text-[12px] font-medium">本轮降噪会执行</div>
              <ul className="mt-1 border border-line text-[12px]">
                {DENOISE.map((item) => (
                  <li key={item.when} className="border-b border-line px-2.5 py-1.5 last:border-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span>{item.when}</span>
                      <Chip tone={item.mark.startsWith("压掉") ? "mute" : "info"}>{item.mark}</Chip>
                    </div>
                    <p className="mt-0.5 text-mute">{item.note}</p>
                  </li>
                ))}
              </ul>
              <div className="mt-3 flex flex-wrap items-center gap-2">
                <span className="text-[12px] font-medium">风险策略上下文 {shown.length}</span>
                <select
                  className="border border-line bg-panel px-1.5 py-0.5 text-[12px]"
                  value={eventType}
                  onChange={(e) => setEventType(e.target.value)}
                >
                  <option value="全部">全部类型</option>
                  {eventTypes.map((name) => (
                    <option key={name} value={name}>
                      {name}
                    </option>
                  ))}
                </select>
                <input
                  className="min-w-[180px] flex-1 border border-line bg-panel px-2 py-0.5 text-[12px]"
                  placeholder="搜索策略、规则编号"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                />
              </div>
              <ul className="mt-1 max-h-[min(560px,60vh)] overflow-auto border border-line text-[12px]">
                {shown.map((item) => (
                  <li key={item.id} className="border-b border-line px-2.5 py-1.5 last:border-0">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <button
                        type="button"
                        className="font-mono text-[11px] text-link hover:underline"
                        onClick={() => dispatch({ type: "open-rule", ruleId: item.id })}
                      >
                        {item.id}
                      </button>
                      <button
                        type="button"
                        className="font-medium text-link hover:underline"
                        onClick={() => dispatch({ type: "open-rule", ruleId: item.id })}
                      >
                        {item.name}
                      </button>
                      <Chip tone={item.level === "严重" ? "crit" : item.level === "高" ? "warn" : "info"}>{item.level}</Chip>
                      <span className="text-dim">{item.window}</span>
                      <span className="text-dim">{item.events.join(" · ")}</span>
                    </div>
                    {item.lines.map((line) => (
                      <p key={line} className="mt-0.5 whitespace-pre-wrap leading-5">
                        {line}
                      </p>
                    ))}
                    {item.evidence ? <p className="mt-0.5 text-mute">证据：{item.evidence}</p> : null}
                  </li>
                ))}
              </ul>
              <button
                type="button"
                className="mt-2 text-[12px] text-link"
                onClick={() => dispatch({ type: "goto", page: "noise" })}
              >
                去日志降噪看每条告警的处置
              </button>
            </>
          ) : catalog ? (
            <div className="mt-3 space-y-2 text-[12px]">
              <p>
                运行时登记为 {catalog.runtime}。单价 {catalog.yuanPerKTok} 元 / 千 Token，只用于成本估算。
              </p>
              {loadError?<p role="alert">{loadError} <button onClick={()=>void refresh().catch(e=>setLoadError(e.message))}>重新读取</button></p>:loaded && <ModelForm key={id} id={id} config={connections.find(c=>c.id===id)} refresh={refresh}/>}
              <div className="text-[11px] text-dim">绑定岗位</div>
              {binds.length === 0 ? (
                <p className="text-dim">还没有岗位绑定这个模型。</p>
              ) : (
                <ul className="border border-line">
                  {binds.map((bind) => {
                    const agent = AGENTS.find((item) => item.id === bind.agentId);
                    return (
                      <li key={bind.agentId} className="border-b border-line px-2.5 py-1.5 last:border-0">
                        {agent?.role ?? bind.agentId}
                        <span className="ml-2 text-dim">
                          temperature {bind.temperature} · max {bind.maxTokens}
                        </span>
                      </li>
                    );
                  })}
                </ul>
              )}
              <button
                type="button"
                className="text-[12px] text-link"
                onClick={() => dispatch({ type: "goto", page: "agents" })}
              >
                去智能体管理改绑定
              </button>
            </div>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
