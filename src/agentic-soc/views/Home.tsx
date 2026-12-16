import { catalogSources } from "../catalog";
import { MODEL_CATALOG, ORG } from "../data";
import { useApp } from "../state";
import GuidePet from "../GuidePet";
import { Btn } from "../ui";

export default function GuidePanel() {
  const { state, dispatch } = useApp();
  const g = state.guide;
  if (!g.open) return null;

  const sources = catalogSources(state);
  const connected = sources.filter((s) => state.ingest[s.id]?.connection?.state === "connected").length;
  const reserved = sources.filter((s) => state.ingest[s.id]?.connection?.state === "reserved").length;
  const done = g.dataOk && g.modelOk;
  const step = g.skipped || done ? 3 : g.modelOk ? 3 : g.dataOk ? 2 : 1;
  const adjudication = MODEL_CATALOG.find((m) => m.kind === "adjudication");
  const general = MODEL_CATALOG.find((m) => m.kind === "general");

  return (
    <div className="absolute right-3 top-14 z-20 w-[min(560px,calc(100vw-220px))] overflow-hidden rounded-2xl border border-line bg-panel shadow-lg">
      <div className="flex items-start justify-between gap-3 border-b border-line px-3 py-2">
        <div className="flex min-w-0 items-start gap-2">
          <span className="mt-0.5 inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-chip-info-bg">
            <GuidePet size={24} live />
          </span>
          <div>
            <div className="text-[13px] font-medium">{ORG.product} 使用引导</div>
            <p className="mt-0.5 text-[12px] leading-5">先接数据，再用默认模型看事件。</p>
          </div>
        </div>
        <button
          type="button"
          className="text-[12px] text-ink hover:bg-hover px-1.5 py-0.5"
          onClick={() => dispatch({ type: "guide-close" })}
        >
          收起
        </button>
      </div>

      <div className="flex items-center gap-2 px-3 py-2 text-[12px]">
        {["接入数据", "默认模型", "分析事件"].map((label, i) => {
          const n = i + 1;
          const on = n === step && !g.skipped && !done;
          const ok = n < step || (n === 1 && g.dataOk) || (n === 2 && g.modelOk) || g.skipped || done;
          return (
            <span key={label} className="flex items-center gap-2">
              <span
                className={`inline-flex h-5 min-w-5 items-center justify-center rounded-full px-1.5 text-[11px] ${
                  on ? "bg-primary text-white" : ok ? "bg-chip-ok-bg text-chip-ok" : "bg-panel-2 text-dim"
                }`}
              >
                {ok && !on ? "✓" : n}
              </span>
              <span className={on ? "text-primary" : ""}>{label}</span>
              {i < 2 ? <span className="text-dim">→</span> : null}
            </span>
          );
        })}
      </div>

      <div className="space-y-2 px-3 pb-3">
        <div className={`rounded-xl border border-line px-3 py-2 ${step === 1 && !g.skipped ? "border-primary bg-selected/40" : "bg-panel-2/60"}`}>
          <div className="text-[12px] font-medium">1. 接入数据</div>
          <p className="mt-1 text-[12px] leading-5">
            已验证连接 {connected}/{sources.length} 个源{reserved > 0 ? `，待对接 ${reserved} 个` : ""}。
          </p>
          <div className="mt-2 flex flex-wrap gap-2">
            <Btn onClick={() => dispatch({ type: "goto", page: "data" })}>去核对接入</Btn>
            <Btn tone="primary" disabled={g.dataOk || connected === 0} onClick={() => dispatch({ type: "guide-data" })}>
              {g.dataOk ? "已确认" : "确认接入完成"}
            </Btn>
          </div>
        </div>
        <div className={`rounded-xl border border-line px-3 py-2 ${step === 2 && !g.skipped ? "border-primary bg-selected/40" : "bg-panel-2/60"}`}>
          <div className="text-[12px] font-medium">2. 启用默认模型</div>
          <p className="mt-1 text-[12px] leading-5">
            分类到分发 {general?.name ?? "通用模型"}，裁决 {adjudication?.name ?? "Jev"}。
          </p>
          <div className="mt-2 flex flex-wrap gap-2">
            <Btn onClick={() => dispatch({ type: "goto", page: "agents" })}>打开智能体管理</Btn>
            <Btn tone="primary" disabled={g.modelOk} onClick={() => dispatch({ type: "guide-models" })}>
              {g.modelOk ? "已启用" : "使用默认模型"}
            </Btn>
          </div>
        </div>
        <div className={`rounded-xl border border-line px-3 py-2 ${step === 3 && !g.skipped ? "border-primary bg-selected/40" : "bg-panel-2/60"}`}>
          <div className="text-[12px] font-medium">3. 分析事件</div>
          <p className="mt-1 text-[12px] leading-5">值守台已聚并告警。人只确认 ChatOps 与遏制批准。</p>
          <div className="mt-2 flex flex-wrap gap-2">
            <Btn
              tone="primary"
              onClick={() => {
                dispatch({ type: "guide-close" });
                if (done || g.skipped) dispatch({ type: "goto", page: "command" });
              }}
            >
              {done || g.skipped ? "回到值守台" : "我知道了"}
            </Btn>
            {!done && !g.skipped ? (
              <Btn onClick={() => dispatch({ type: "guide-skip" })}>跳过引导</Btn>
            ) : null}
          </div>
        </div>
      </div>
    </div>
  );
}
