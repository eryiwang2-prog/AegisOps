import { useEffect, useState } from "react";

type Ticket={id:string;title:string;assignee:string|null;resolved_at:string|null;severity:string;first_seen_at:string};
type Evidence={event_id:string;event_time:string;source_id:string;payload:Record<string,any>};
type Detail=Ticket & {status:string;severity:string;group_key:string;first_seen_at:string;last_seen_at:string;created_at:string;acknowledged_at:string|null;resolution:string|null;judgment:string|null;response_action:string|null;evidence:Evidence[];missingEvidenceCount:number;history:{actor:string;action:string;created_at:string;details:{judgment?:string;responseAction?:string;resolution?:string}}[];alerts:{id:string;title:string;severity:string;hit_count:number;evidence_refs:string[]}[]};
type Report={total:number;resolved:number;acknowledged:number;mttd:number|null;mtta:number|null;mttr:number|null;p90:number|null;tickets:Ticket[]};
const duration=(n:number|null)=>n===null?"—":Math.round(n)+" 秒";
const stages:Record<string,string>={reconnaissance:"侦察扫描","initial-access":"初始入侵",execution:"命令执行","credential-access":"凭据攻击","privilege-escalation":"权限提升",exfiltration:"数据外传"};
function evidenceDescription(e:Evidence) {
  const p=e.payload, src=p.src_endpoint?.ip??p.src_endpoint?.hostname, dst=p.dst_endpoint?.hostname??p.dst_endpoint?.ip;
  return [src && dst ? `${src} → ${dst}${p.dst_endpoint?.port?`:${p.dst_endpoint.port}`:""}` : "",p.user?.name?`账号 ${p.user.name}`:"",p.status?`结果 ${p.status==="Success"?"成功":p.status==="Failure"?"失败":p.status}`:"",p.http_request?.http_method?`${p.http_request.http_method} ${p.http_request.url?.path??""}`:"",p.http_response?.code?`HTTP ${p.http_response.code}`:"",p.process?.cmd_line?`命令 ${p.process.cmd_line}`:"",p.traffic?.bytes?`流量 ${p.traffic.bytes.toLocaleString()} 字节`:"",p.message??""].filter(Boolean).join(" · ") || "日志没有可展示的描述";
}

export default function IncidentTickets({days=30,initialId,onOpen}:{days?:number;initialId?:string;onOpen?:(id:string)=>void}) {
  const [report,setReport]=useState<Report|null>(null);
  const [error,setError]=useState("");
  const [version,refresh]=useState(0);
  const [selected,setSelected]=useState<string|null>(initialId?.startsWith("EVT-") ? initialId : null);
  const [detail,setDetail]=useState<Detail|null>(null);
  const [detailError,setDetailError]=useState("");
  const [expanded,setExpanded]=useState(false);
  const [filter,setFilter]=useState<"all"|"pending"|"active"|"resolved"|"acknowledged">("pending");
  const [query,setQuery]=useState("");
  const [judgment,setJudgment]=useState("");
  const [responseAction,setResponseAction]=useState("");
  const [resolution,setResolution]=useState("");
  const [saving,setSaving]=useState(false);
  const open = (id:string) => onOpen ? onOpen(id) : setSelected(id);
  useEffect(()=>{
    if (!selected) { setDetail(null); return; }
    const controller=new AbortController();
    setDetail(null);setDetailError("");
    fetch("/agentic-soc/api/v1/incident-tickets/"+encodeURIComponent(selected),{signal:controller.signal})
      .then(async r=>{const data=await r.json();if(!r.ok)throw new Error(data.error);return data;})
      .then((data:Detail)=>{setDetail(data);setJudgment(data.judgment??"");setResponseAction(data.response_action??"");setResolution(data.resolution??"");}).catch(e=>{if(!controller.signal.aborted)setDetailError(String(e));});
    return ()=>controller.abort();
  },[selected,version]);
  useEffect(()=>{
    const controller=new AbortController();
    async function load(){
      try {
        const response=await fetch("/agentic-soc/api/v1/incident-tickets?days="+days,{signal:controller.signal});
        const data=await response.json();
        if(!response.ok) throw new Error(data.error);
        setReport(data);setError("");
      } catch(e){if(!controller.signal.aborted)setError(String(e));}
    }
    void load();const timer=setInterval(load,15000);
    return ()=>{controller.abort();clearInterval(timer);};
  },[days,version]);
  async function act(t:Ticket, action:"claim"|"update"|"resolve"){
    if(action!=="claim" && (!judgment.trim() || !responseAction.trim() || (action==="resolve" && !resolution.trim()))) { setDetailError("请填写调查判断、响应动作；完成处理时还需填写最终结论。"); return; }
    setSaving(true);setDetailError("");
    try{
      const r=await fetch("/agentic-soc/api/v1/incident-tickets/"+encodeURIComponent(t.id),{method:"PATCH",headers:{"content-type":"application/json"},body:JSON.stringify({action,judgment,responseAction,resolution})});
      if(!r.ok)throw new Error((await r.json()).error);
      open(t.id);
      refresh(v=>v+1);
    }catch(e){setDetailError(String(e));setError(String(e));}finally{setSaving(false);}
  }
  const visible=report?.tickets.filter(t=>(filter==="all" || (filter==="pending" && !t.resolved_at) || (filter==="active" && Boolean(t.assignee) && !t.resolved_at) || (filter==="resolved" && Boolean(t.resolved_at)) || (filter==="acknowledged" && Boolean(t.assignee))) && `${t.title} ${t.id} ${t.assignee??""}`.toLowerCase().includes(query.toLowerCase())) ?? [];
  function drill(next:typeof filter){setFilter(next);setExpanded(true);}
  return <section className="card px-2.5 py-2 text-xs h-full flex flex-col justify-between"><div><div className="flex items-center justify-between gap-2"><h2 className="text-xs font-semibold">事件处置 · 近 {days} 天发现</h2><span className="text-[11px] text-dim">点击指标筛选详情</span></div>
    {error && <p role="alert">{error}</p>}
    {report && <><dl className="my-1.5 grid grid-cols-3 gap-1.5 sm:grid-cols-6">
      {[
        ["事件总数", report.total, "all"],
        ["处理中", report.acknowledged - report.resolved, "active"],
        ["已完成", report.resolved, "resolved"],
        ["平均响应", duration(report.mtta), "acknowledged"],
        ["平均解决", duration(report.mttr), "resolved"],
        ["P90时长", duration(report.p90), "resolved"],
      ].map(([label, value, target]) => (
        <button type="button" key={label} onClick={()=>drill(target as typeof filter)} className="rounded-lg border border-line bg-panel-2 px-2 py-1 text-left hover:border-primary cursor-pointer">
          <dt className="truncate text-[10px] text-dim">{label}</dt>
          <dd className="text-[15px] font-semibold leading-tight tabular-nums">{value}</dd>
        </button>
      ))}
    </dl>
      <details open={expanded} onToggle={e=>setExpanded(e.currentTarget.open)}><summary className="text-[11px] text-dim cursor-pointer hover:text-ink">查看和处理事件（{visible.length}）</summary><div className="flex flex-wrap gap-2 py-1.5"><select value={filter} onChange={e=>setFilter(e.target.value as typeof filter)} className="rounded border border-line bg-panel p-1 text-xs"><option value="pending">待处理（含处理中）</option><option value="all">全部事件</option><option value="active">处理中</option><option value="resolved">已完成</option><option value="acknowledged">已响应</option></select><input value={query} onChange={e=>setQuery(e.target.value)} placeholder="搜索事件名称、编号或负责人" className="min-w-48 flex-1 rounded border border-line bg-panel p-1 text-xs" /></div>{visible.length===0 && <p className="p-2 text-dim">没有符合条件的事件</p>}{visible.map(t=><div key={t.id} className={`flex justify-between gap-2 border-b p-1.5 ${selected===t.id?"bg-selected":""}`}><span><button className="text-blue-500 underline text-left" onClick={()=>open(t.id)}>{t.title}</button><span className="block text-[11px] text-dim">{new Date(t.first_seen_at).toLocaleString()} · {t.severity} · {t.assignee??"待领取"}</span></span><span>{t.resolved_at?"已完成":t.assignee?<button onClick={()=>open(t.id)}>处理中 · 查看任务</button>:<button disabled={saving} onClick={()=>void act(t,"claim")}>领取</button>}</span></div>)}</details></>}</div>
    {selected && <div role="dialog" aria-modal="true" aria-label="工单详情" className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4"><div className="card max-h-[85vh] w-full max-w-2xl overflow-auto p-5"><div className="flex justify-between gap-4"><h3 className="text-lg font-semibold">{detail?.title ?? "工单详情"}</h3><button onClick={()=>setSelected(null)} aria-label="关闭工单详情">关闭</button></div>
      {detailError && <p role="alert" className="text-red-500">{detailError}</p>}{!detail ? <p>正在加载…</p> : <><dl className="my-4 grid grid-cols-1 gap-2 sm:grid-cols-2">{[["事件 ID",detail.id],["状态",detail.resolved_at?"已完成":detail.assignee?"处理中":"待领取"],["严重级别",detail.severity],["负责人",detail.assignee??"待领取"],["首次发现",new Date(detail.first_seen_at).toLocaleString()],["最后发现",new Date(detail.last_seen_at).toLocaleString()],["领取时间",detail.acknowledged_at?new Date(detail.acknowledged_at).toLocaleString():"—"],["完成时间",detail.resolved_at?new Date(detail.resolved_at).toLocaleString():"—"],["关联标识",detail.group_key]].map(([label,value])=><div key={label} className="rounded border border-line p-2 break-all"><dt className="text-dim">{label}</dt><dd>{value}</dd></div>)}</dl><h4 className="font-semibold">关联告警</h4>{detail.alerts.length===0?<p>暂无关联告警</p>:detail.alerts.map(a=><div key={a.id} className="my-2 rounded border border-line p-2"><p>{a.title} · {a.severity} · 命中 {a.hit_count} 次</p></div>)}<h4 className="mt-4 font-semibold">事件经过与日志证据</h4>{detail.evidence.length===0?<p>未找到关联日志内容</p>:detail.evidence.map(e=><div key={e.event_id} className="my-2 rounded border border-line p-2 break-all"><p className="font-medium">{new Date(e.event_time).toLocaleString()} · {stages[e.payload.attack_stage]??"日志事件"}</p><p>{evidenceDescription(e)}</p><p className="text-dim">数据源：{e.source_id}</p><details><summary>查看原始日志</summary><pre className="whitespace-pre-wrap">{JSON.stringify(e.payload,null,2)}</pre></details></div>)}{detail.missingEvidenceCount>0 && <p className="text-dim">另有 {detail.missingEvidenceCount} 条关联日志未找到。</p>}
      {detail.assignee ? <div className="mt-4 space-y-3"><h4 className="font-semibold">任务处理</h4>{[["调查判断",judgment,setJudgment],["响应动作（记录已采取或计划的动作）",responseAction,setResponseAction],["最终结论",resolution,setResolution]].map(([label,value,setter])=><label key={label as string} className="block">{label as string}<textarea className="mt-1 w-full rounded border border-line bg-panel-2 p-2" rows={3} value={value as string} disabled={Boolean(detail.resolved_at)} onChange={e=>(setter as (v:string)=>void)(e.target.value)}/></label>)}{!detail.resolved_at && <div className="flex gap-4"><button disabled={saving} onClick={()=>void act(detail,"update")}>保存处理进展</button><button disabled={saving} onClick={()=>void act(detail,"resolve")}>完成处理</button></div>}</div> : <button disabled={saving} className="mt-3" onClick={()=>void act(detail,"claim")}>领取并开始处理</button>}
      <h4 className="mt-4 font-semibold">处理记录</h4>{detail.history.length===0?<p>暂无处理记录</p>:detail.history.map((h,i)=><div key={i} className="border-b py-2 break-all"><p>{new Date(h.created_at).toLocaleString()} · {h.actor} · {h.action==="claim"?"领取":h.action==="update"?"保存进展":"完成处理"}</p>{h.details.judgment && <p>判断：{h.details.judgment}</p>}{h.details.responseAction && <p>动作：{h.details.responseAction}</p>}{h.details.resolution && <p>结论：{h.details.resolution}</p>}</div>)}</>}
    </div></div>}
  </section>;
}
