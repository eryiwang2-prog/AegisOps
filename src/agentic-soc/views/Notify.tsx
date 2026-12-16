import { CHANNEL_LABEL } from "../data";
import { useApp } from "../state";
import type { AlertMin, NotifyChannel } from "../types";
import { Btn, PageHeader } from "../ui";

const CHANNELS: NotifyChannel[] = ["dingtalk", "email", "sms", "webhook"];
const MINS: { id: AlertMin; label: string }[] = [
  { id: "critical", label: "仅严重" },
  { id: "high", label: "高危及以上" },
  { id: "medium", label: "中危及以上" },
];

export default function Notify() {
  const { state, dispatch } = useApp();
  const n = state.notify;
  const alertOn = CHANNELS.filter((c) => n.alert[c]).map((c) => CHANNEL_LABEL[c]);

  return (
    <div>
      <PageHeader
        kicker="配置"
        title="告警与工单"
        desc="未接通时只生成待发送记录。"
      />

      <div className="grid grid-cols-1 gap-3 xl:grid-cols-2">
        <div className="card px-3 py-2.5">
          <div className="text-[13px] font-medium">告警推送</div>
          <p className="mt-1 text-[12px] leading-5">
            当前：{alertOn.length ? alertOn.join("、") : "未开启"} · 阈值 {MINS.find((m) => m.id === n.alertMin)?.label}
          </p>
          <div className="mt-3 space-y-2">
            {CHANNELS.map((c) => (
              <label key={c} className="flex items-center gap-2 text-[12px]">
                <input
                  type="checkbox"
                  checked={n.alert[c]}
                  onChange={() => dispatch({ type: "notify-toggle", channel: c })}
                />
                <span>{CHANNEL_LABEL[c]}</span>
              </label>
            ))}
          </div>
          <div className="mt-3">
            <div className="mb-1 text-[11px] text-dim">推送阈值</div>
            <div className="flex border border-line">
              {MINS.map((m) => (
                <button
                  key={m.id}
                  type="button"
                  className={`flex-1 px-2 py-1 text-[12px] ${
                    n.alertMin === m.id ? "bg-selected text-primary" : "hover:bg-hover"
                  }`}
                  onClick={() => dispatch({ type: "notify-min", min: m.id })}
                >
                  {m.label}
                </button>
              ))}
            </div>
          </div>
          <div className="mt-3">
            <Btn onClick={() => dispatch({ type: "notify-test", kind: "alert" })}>本地预览告警</Btn>
          </div>
        </div>

        <div className="card px-3 py-2.5">
          <div className="text-[13px] font-medium">工单推送</div>
          <p className="mt-1 text-[12px] leading-5">
            目标项目 {n.ticketProject}。连接 Jira MCP 后才会真实开单；当前未连接时保留待发送记录。
          </p>
          <label className="mt-3 block text-[12px]">
            <span className="mb-1 block text-[11px] text-dim">ITSM 项目</span>
            <input
              className="w-full border border-line bg-panel px-2 py-1"
              value={n.ticketProject}
              onChange={(e) => dispatch({ type: "notify-project", project: e.target.value })}
            />
          </label>
          <label className="mt-2 flex items-center gap-2 text-[12px]">
            <input
              type="checkbox"
              checked={n.ticketAuto}
              onChange={() => dispatch({ type: "notify-ticket", field: "ticketAuto" })}
            />
            <span>调查结束后自动开单</span>
          </label>
          <label className="mt-2 flex items-center gap-2 text-[12px]">
            <input
              type="checkbox"
              checked={n.ticketOnContain}
              onChange={() => dispatch({ type: "notify-ticket", field: "ticketOnContain" })}
            />
            <span>待批准遏制时开单</span>
          </label>
          <div className="mt-3">
            <Btn onClick={() => dispatch({ type: "notify-test", kind: "ticket" })}>本地预览工单</Btn>
          </div>
        </div>
      </div>

      <div className="mt-3">
        <div className="mb-1 text-[11px] text-dim">推送记录</div>
        <div className="card overflow-auto">
          <table className="w-full text-left text-[12px]">
            <thead className="bg-panel-2 text-[11px] text-dim">
              <tr>
                <th className="px-3 py-1.5 font-normal">时间</th>
                <th className="px-3 py-1.5 font-normal">类型</th>
                <th className="px-3 py-1.5 font-normal">通道</th>
                <th className="px-3 py-1.5 font-normal">内容</th>
                <th className="px-3 py-1.5 font-normal">结果</th>
              </tr>
            </thead>
            <tbody>
              {n.log.map((row, i) => (
                <tr key={`${row.ts}-${i}`} className="border-t border-line">
                  <td className="px-3 py-1.5 font-mono text-[11px]">{row.ts}</td>
                  <td className="px-3 py-1.5">{row.kind === "alert" ? "告警" : "工单"}</td>
                  <td className="px-3 py-1.5">{row.channel}</td>
                  <td className="px-3 py-1.5">{row.title}</td>
                  <td className={row.mode === "live" && row.ok ? "px-3 py-1.5 text-chip-ok" : "px-3 py-1.5 text-chip-warn"}>
                    {row.mode === "live"
                      ? row.ok ? "已送达" : "失败"
                      : row.mode === "reserved"
                        ? "待连接后发送"
                        : "本地预览"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
