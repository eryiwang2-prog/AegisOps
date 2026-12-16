import { useState } from "react";
import IncidentTickets from "./IncidentTickets";
import { PageHeader } from "../ui";
import { useApp } from "../state";
import Cases from "./Cases";

export default function SocWorkspace() {
  const [days,setDays]=useState(30);
  const { state } = useApp();
  const [demo,setDemo]=useState(!state.selectedId.startsWith("EVT-"));
  if (demo) return <Cases />;
  return <div className="h-full overflow-auto">
    <PageHeader compact kicker="运营" title="事件与调查" action={<select aria-label="统计时间范围" value={days} onChange={e=>setDays(Number(e.target.value))} className="rounded border border-line bg-panel p-1"><option value={1}>近 1 天</option><option value={7}>近 7 天</option><option value={30}>近 30 天</option><option value={90}>近 90 天</option></select>} />
    <p className="mb-3 text-xs text-dim">事件、告警、证据及处理状态来自同一后端事件数据；模拟器产生的数据也在此展示。</p>
    <button className="mb-3 text-link" onClick={()=>setDemo(true)}>查看降噪演示调查</button>
    <IncidentTickets days={days} initialId={state.selectedId} />
  </div>;
}
