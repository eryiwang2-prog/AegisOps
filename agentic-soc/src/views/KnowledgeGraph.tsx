import { useState } from "react";
import { ASSETS, TENANTS } from "../data";
import { useApp } from "../state";
import { Btn, PageHeader, TextLink } from "../ui";

const POS: Record<string, { x: number; y: number }> = {
  hq: { x: 420, y: 72 },
  "lab-a": { x: 160, y: 210 },
  "lab-b": { x: 680, y: 210 },
  xinghe: { x: 240, y: 360 },
  yunmai: { x: 600, y: 360 },
};

const EDGES: { from: string; to: string; label: string; hot?: boolean }[] = [
  { from: "hq", to: "lab-a", label: "管理" },
  { from: "hq", to: "lab-b", label: "管理" },
  { from: "hq", to: "xinghe", label: "合同边界" },
  { from: "hq", to: "yunmai", label: "合同边界" },
  { from: "xinghe", to: "lab-a", label: "越权读取", hot: true },
];

const KIND: Record<string, string> = { hq: "集团", lab: "实验室", vendor: "开发方" };

type Tab = "topo" | "assets" | "path";

export default function KnowledgeGraph() {
  const { state, dispatch } = useApp();
  const [tab, setTab] = useState<Tab>("topo");
  const [picked, setPicked] = useState("lab-a");
  const live = state.investigation.finished || state.investigation.running;
  const tenant = TENANTS.find((t) => t.id === picked) ?? TENANTS[0];
  const assets = ASSETS.filter((a) => a.tenantId === picked);

  return (
    <div>
      <PageHeader
        kicker="分析"
        title="资产关系"
        desc="组织和资产怎么连、谁权重大。"
        action={<TextLink onClick={() => dispatch({ type: "goto", page: "asset-risk" })}>资产风险</TextLink>}
      />

      <p className="mb-3 text-[12px] leading-5">
        Sentinel / Defender 把调查图画在事件里，资产另开一页；XSIAM 是因果链对调查、资产清单对暴露面。
        本页对应后者：租户边界、资产权重、越权路径。
      </p>

      <div className="mb-3 flex flex-wrap gap-x-3 border-b border-line text-[12px]">
        {(
          [
            ["topo", "组织拓扑"],
            ["assets", "资产清单"],
            ["path", "越权路径"],
          ] as const
        ).map(([id, label]) => (
          <button
            key={id}
            type="button"
            className={`-mb-px border-b-2 pb-1.5 ${
              tab === id ? "border-primary text-primary" : "border-transparent text-ink hover:text-primary"
            }`}
            onClick={() => setTab(id)}
          >
            {label}
          </button>
        ))}
      </div>

      {tab === "topo" ? (
        <div className="grid grid-cols-1 gap-3 xl:grid-cols-[minmax(0,1fr)_260px]">
          <div className="card">
            <svg viewBox="0 0 840 440" className="h-auto w-full">
              <rect width="840" height="440" fill="#ffffff" />
              {EDGES.map((e) => {
                const p = POS[e.from];
                const q = POS[e.to];
                const hot = Boolean(e.hot && live);
                return (
                  <g key={`${e.from}-${e.to}`}>
                    <line
                      x1={p.x}
                      y1={p.y}
                      x2={q.x}
                      y2={q.y}
                      stroke={hot ? "#d93025" : "#dadce0"}
                      strokeWidth={hot ? 1.5 : 1}
                      strokeDasharray={e.hot ? "4 3" : undefined}
                    />
                    <text
                      x={(p.x + q.x) / 2}
                      y={(p.y + q.y) / 2 - 6}
                      textAnchor="middle"
                      fill={hot ? "#d93025" : "#5f6368"}
                      fontSize="10"
                      fontFamily="Inter, Roboto, PingFang SC, sans-serif"
                    >
                      {e.label}
                    </text>
                  </g>
                );
              })}
              {TENANTS.map((t) => {
                const p = POS[t.id];
                const on = t.id === picked;
                const hot = live && (t.id === "xinghe" || t.id === "lab-a");
                return (
                  <g
                    key={t.id}
                    transform={`translate(${p.x}, ${p.y})`}
                    className="cursor-pointer"
                    onClick={() => setPicked(t.id)}
                  >
                    <circle
                      r="18"
                      fill={on ? "#d2e3fc" : "#f8f9fa"}
                      stroke={hot ? "#d93025" : on ? "#1a73e8" : "#dadce0"}
                      strokeWidth="1.5"
                    />
                    <text textAnchor="middle" y="4" fill="#202124" fontSize="9" fontFamily="Inter, Roboto, sans-serif">
                      {KIND[t.kind] ?? t.kind}
                    </text>
                    <text textAnchor="middle" y="36" fill="#202124" fontSize="11" fontFamily="Inter, Roboto, PingFang SC, sans-serif">
                      {t.name.split("·")[0]}
                    </text>
                    <text textAnchor="middle" y="50" fill="#5f6368" fontSize="10" fontFamily="Roboto Mono, monospace">
                      权重 {t.weight}
                    </text>
                  </g>
                );
              })}
            </svg>
            <div className="flex flex-wrap gap-x-4 border-t border-line px-3 py-2 text-[11px] text-dim">
              <span>实线 = 允许的管理/合同边</span>
              <span>虚线 = 越权或待审路径</span>
              <span>点选节点看右侧资产</span>
            </div>
          </div>
          <div>
            <div className="mb-1 text-[11px] text-dim">{tenant.name}</div>
            <div className="card px-3 py-2.5 text-[12px] leading-5">
              <div>{tenant.region} · {tenant.cloud}</div>
              <div className="mt-1">{tenant.isolation}</div>
              <div className="mt-1 text-dim">{tenant.compliance.join(" · ")}</div>
            </div>
            <div className="mt-3 mb-1 text-[11px] text-dim">本域资产 {assets.length}</div>
            <ul className="card text-[12px]">
              {(assets.length ? assets : ASSETS.filter((a) => a.tenantId === tenant.id)).map((a) => (
                <li key={a.id} className="flex items-center justify-between border-b border-line px-2.5 py-1.5 last:border-0">
                  <span>
                    {a.name}
                    {a.phi ? <span className="ml-1.5 text-[11px] text-crit">PHI</span> : null}
                  </span>
                  <span className="font-mono text-[11px]">{a.weight.toFixed(1)}</span>
                </li>
              ))}
            </ul>
          </div>
        </div>
      ) : null}

      {tab === "assets" ? (
        <div className="card overflow-auto">
          <table className="w-full text-left text-[12px]">
            <thead className="bg-panel-2 text-[11px] text-dim">
              <tr>
                <th className="px-3 py-1.5 font-normal">资产</th>
                <th className="px-3 py-1.5 font-normal">类型</th>
                <th className="px-3 py-1.5 font-normal">所属</th>
                <th className="px-3 py-1.5 font-normal">PHI</th>
                <th className="px-3 py-1.5 font-normal">权重</th>
              </tr>
            </thead>
            <tbody>
              {[...ASSETS].sort((a, b) => b.weight - a.weight).map((a) => {
                const t = TENANTS.find((x) => x.id === a.tenantId);
                return (
                  <tr key={a.id} className="border-t border-line">
                    <td className="px-3 py-1.5">{a.name}</td>
                    <td className="px-3 py-1.5">{a.type}</td>
                    <td className="px-3 py-1.5">{t?.name.split("·")[0] ?? a.tenantId}</td>
                    <td className="px-3 py-1.5">{a.phi ? "是" : "否"}</td>
                    <td className="px-3 py-1.5 font-mono">{a.weight.toFixed(1)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      ) : null}

      {tab === "path" ? (
        <div className="card px-3 py-2.5">
          <div className="text-[13px] font-medium">星河 → 实验 A · PACS</div>
          <p className="mt-2 text-[12px] leading-5">
            开发方账号从华东 HIS 签发短时 STS，到华北 PACS 连续读取 study 审计。合同附录 D 不允许无工单降域。
            资产权重 9.6，边在拓扑里画成虚线。
          </p>
          <div className="mt-3 flex flex-wrap gap-2 text-[12px]">
            <span className="border border-line bg-panel-2 px-2 py-0.5">源 星河 HIS-CORE</span>
            <span className="border border-line bg-panel-2 px-2 py-0.5">凭证 sts-8f22a</span>
            <span className="border border-line bg-panel-2 px-2 py-0.5">目标 PACS Archive cn-north</span>
            <span className="border border-crit bg-chip-crit-bg px-2 py-0.5 text-chip-crit">无 CHG</span>
          </div>
          <div className="mt-3">
            <TextLink onClick={() => dispatch({ type: "select", caseId: "INC-2026-0918" })}>
              打开调查 INC-2026-0918
            </TextLink>
          </div>
          <div className="mt-3">
            <Btn onClick={() => setTab("topo")}>回到组织拓扑</Btn>
          </div>
        </div>
      ) : null}
    </div>
  );
}
