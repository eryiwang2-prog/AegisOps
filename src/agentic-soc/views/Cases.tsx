import { useEffect, useMemo, useState } from "react";
import { useApp } from "../state";
import type { CaseRecord, CaseWorkspace, RouteEntity, Severity } from "../types";
import { PageHeader, SEV_BAR, Sev } from "../ui";
import Investigation from "./Investigation";

type Ticket = { id:string; title:string; severity:Severity; status:string; first_seen_at:string; assignee:string|null; resolved_at:string|null };
type Evidence = { event_id:string; event_time:string; source_id:string; payload:Record<string,any> };
type Detail = Ticket & { evidence:Evidence[]; alerts:{title:string;hit_count:number}[]; missingEvidenceCount:number; judgment:string|null; response_action:string|null; resolution:string|null };

function describe(e:Evidence) {
  const p=e.payload;
  return [p.message, p.src_endpoint?.ip && `来源 ${p.src_endpoint.ip}`, (p.dst_endpoint?.hostname || p.dst_endpoint?.ip) && `目标 ${p.dst_endpoint.hostname ?? p.dst_endpoint.ip}`, p.user?.name && `账号 ${p.user.name}`, p.status && `结果 ${p.status}`, p.http_request?.http_method && `${p.http_request.http_method} ${p.http_request.url?.path ?? ""}`, p.http_response?.code && `HTTP ${p.http_response.code}`, p.process?.cmd_line && `命令 ${p.process.cmd_line}`, p.traffic?.bytes && `流量 ${p.traffic.bytes} 字节`].filter(Boolean).join(" · ") || "日志无描述";
}

function adapt(d:Detail): {caseRecord:CaseRecord; workspace:CaseWorkspace} {
  const first=d.evidence[0]?.payload ?? {};
  const src=first.src_endpoint?.ip ?? first.src_endpoint?.hostname ?? "未记录";
  const asset=first.dst_endpoint?.hostname ?? first.dst_endpoint?.ip ?? "未记录";
  const account=first.user?.name ?? first.actor?.user?.name ?? "";
  const lines=d.evidence.map(describe);
  const entities:RouteEntity[]=[{id:"src",kind:"dest",label:src,sub:"来源",severity:d.severity},{id:"asset",kind:"host",label:asset,sub:"目标",severity:d.severity}];
  if(account) entities.push({id:"account",kind:"actor",label:account,sub:"账号",severity:d.severity});
  const record:CaseRecord={id:d.id,title:d.title,why:d.judgment || "等待调查判断",family:d.title,severity:d.severity,status:d.resolved_at?"auto_closed":d.assignee?"investigating":"queued",nextStatus:"awaiting_containment",tenantFrom:"hq",tenantTo:"hq",actor:account || src,asset,receivedAt:new Date(d.first_seen_at).toLocaleString(),waitMin:0,alertCount:d.alerts.reduce((sum,a)=>sum+a.hit_count,0),confidence:0,mitre:[],ocsf:"模拟器事件",wait:d.resolved_at?"已完成":d.assignee?"处理中":"待领取",snippet:lines.join("\n") || "未找到关联日志",sourceId:d.evidence[0]?.source_id,sourceQuery:`事件 ${d.id} 的关联日志`,containItems:[],controlPlan:[]};
  return {caseRecord:record,workspace:{summaryPending:[d.judgment || "等待调查判断",d.response_action || "尚无响应动作"],summaryDone:[d.resolution || "尚无最终结论"],entities,issues:d.evidence.map(e=>({id:e.event_id,title:e.payload.attack_stage || "关联日志",detail:describe(e),at:new Date(e.event_time).toLocaleString(),severity:d.severity,entities:entities.map(item=>item.label)})),inventory:{users:account?[account]:[],hosts:asset==="未记录"?[]:[asset],artifacts:[],ips:entities.map(e=>e.label).filter(v=>/^\d+\.\d+\.\d+\.\d+$/.test(v))},contain:[]}};
}

export default function Cases() {
  const {state,dispatch}=useApp();
  const [tickets,setTickets]=useState<Ticket[]|null>(null);
  const [detail,setDetail]=useState<Detail|null>(null);
  const [error,setError]=useState("");
  const [query,setQuery]=useState("");
  const [severity,setSeverity]=useState("all");
  const [picked,setPicked]=useState(state.selectedId.startsWith("EVT-")?state.selectedId:"");
  useEffect(()=>{
    const c=new AbortController();
    const load=()=>fetch("/agentic-soc/api/v1/incident-tickets?days=366",{signal:c.signal}).then(async r=>{const data=await r.json();if(!r.ok) throw new Error(data.error);return data;}).then(data=>{setTickets(data.tickets);setError("");}).catch(e=>{if(!c.signal.aborted)setError(String(e));});
    void load();const timer=window.setInterval(load,15000);return ()=>{c.abort();clearInterval(timer);};
  },[]);
  const rows=useMemo(()=>tickets?.filter(t=>(severity==="all"||t.severity===severity) && `${t.id} ${t.title} ${t.assignee??""}`.toLowerCase().includes(query.trim().toLowerCase()))??[],[tickets,query,severity]);
  const selected=rows.find(t=>t.id===picked) ?? rows[0] ?? null;
  useEffect(()=>{
    if(!selected){setDetail(null);return;}
    const c=new AbortController();setDetail(null);
    fetch(`/agentic-soc/api/v1/incident-tickets/${encodeURIComponent(selected.id)}`,{signal:c.signal}).then(async r=>{const data=await r.json();if(!r.ok)throw new Error(data.error);return data;}).then(setDetail).catch(e=>{if(!c.signal.aborted)setError(String(e));});
    return ()=>c.abort();
  },[selected?.id]);
  const adapted=useMemo(()=>detail ? adapt(detail) : null,[detail]);
  useEffect(()=>{if(adapted && (state.selectedId!==adapted.caseRecord.id || state.focusCase?.id!==adapted.caseRecord.id)) dispatch({type:"focus-noise-case",case:adapted.caseRecord});},[adapted,dispatch,state.selectedId,state.focusCase?.id]);
  return <div className="flex h-full min-h-0 flex-col"><PageHeader compact kicker="运营" title="事件和调查"/><p className="mb-2 text-xs text-dim">事件和日志来自值守台“事件处置”；调查岗位流程为演示，不代表真实执行。</p>
    <div className="mb-2 flex flex-wrap gap-2"><input value={query} onChange={e=>setQuery(e.target.value)} placeholder="搜索事件名称、编号或负责人" className="min-w-[220px] flex-1 rounded-lg border border-line bg-panel px-2 py-1 text-[12px]"/><select value={severity} onChange={e=>setSeverity(e.target.value)} className="rounded-lg border border-line bg-panel px-2 py-1 text-[12px]"><option value="all">全部等级</option><option value="critical">严重</option><option value="high">高</option><option value="medium">中</option><option value="low">低</option></select><span className="text-dim">{tickets?`${rows.length}/${tickets.length}`:"…"}</span></div>
    {error && <p role="alert" className="text-red-500">{error}</p>}
    <div className="grid min-h-0 flex-1 grid-cols-1 gap-3 overflow-hidden xl:grid-cols-[minmax(240px,340px)_minmax(0,1fr)]"><div className="card min-h-0 overflow-auto">{rows.length===0 && <div className="p-4 text-dim">{tickets?"没有符合条件的事件":"正在加载事件"}</div>}{rows.map(t=><button key={t.id} type="button" onClick={()=>setPicked(t.id)} className={`flex w-full gap-2 border-b border-line p-3 text-left ${selected?.id===t.id?"bg-selected":"hover:bg-hover"}`}><span className={`h-8 w-1 shrink-0 rounded-full ${SEV_BAR[t.severity]}`}/><span className="min-w-0"><span className="block text-[13px] font-medium">{t.title}</span><span className="block text-[11px] text-dim">{new Date(t.first_seen_at).toLocaleString()} · {t.assignee??"待领取"}</span><Sev value={t.severity}/></span></button>)}</div><div className="min-h-0 overflow-auto">{adapted && detail?.id===selected?.id ? <><div className="mb-2 text-xs text-dim">{detail.missingEvidenceCount>0?`${detail.missingEvidenceCount} 条关联日志不可用`:`已加载 ${detail.evidence.length} 条关联日志`}</div><Investigation record={adapted.caseRecord} workspace={adapted.workspace}/></> : <div className="card p-4 text-dim">{selected?"正在加载事件及日志":"没有选中的事件"}</div>}</div></div>
  </div>;
}
