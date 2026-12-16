import type { ReactNode } from "react";
import { ChevronDown, ChevronUp, Search } from "lucide-react";
import { IOC_KIND_LABEL, classifyIoc, type IocKind } from "./ioc";
import { DUTY_TODAY } from "./data";
import type { CaseRecord, CaseStatus, Severity, Verdict } from "./types";

export type SevSortDir = "high-first" | "low-first";

export function SevSortToggle({
  dir,
  onToggle,
  className = "",
}: {
  dir: SevSortDir;
  onToggle: () => void;
  className?: string;
}) {
  const high = dir === "high-first";
  return (
    <button
      type="button"
      title={high ? "严重在前，点击改为低在前" : "低在前，点击改为严重在前"}
      onClick={onToggle}
      className={`inline-flex items-center gap-0.5 hover:text-primary ${className}`}
    >
      等级
      {high ? <ChevronDown size={12} strokeWidth={2} /> : <ChevronUp size={12} strokeWidth={2} />}
    </button>
  );
}

export function Panel({
  children,
  className = "",
  padded = true,
}: {
  children: ReactNode;
  className?: string;
  padded?: boolean;
}) {
  return (
    <section className={`card ${padded ? "px-3 py-2.5" : ""} ${className}`}>
      {children}
    </section>
  );
}

export function Label({ children }: { children: ReactNode }) {
  return <div className="text-[11px] font-medium tracking-wide text-dim">{children}</div>;
}

export function PageHeader({
  title,
  desc,
  action,
  kicker,
  compact,
}: {
  title: string;
  desc?: string;
  action?: ReactNode;
  kicker?: string;
  compact?: boolean;
}) {
  return (
    <div className={`flex items-start justify-between gap-3 ${compact ? "mb-2" : "mb-4"}`}>
      <div className="min-w-0">
        {kicker ? <div className="mb-0.5 text-[11px] font-medium tracking-wide text-primary">{kicker}</div> : null}
        <h2 className={`font-semibold tracking-tight ${compact ? "text-[16px]" : "text-[20px]"}`}>{title}</h2>
        {desc && !compact ? <p className="mt-1 max-w-[720px] text-[13px] leading-5 text-mute">{desc}</p> : null}
      </div>
      {action ? <div className="shrink-0">{action}</div> : null}
    </div>
  );
}

export function Btn({
  children,
  onClick,
  tone = "ghost",
  disabled,
  block,
  title,
}: {
  children: ReactNode;
  onClick?: () => void;
  tone?: "primary" | "danger" | "ghost";
  disabled?: boolean;
  block?: boolean;
  title?: string;
}) {
  const tones = {
    primary: "border-transparent bg-primary text-white shadow-sm hover:bg-primary-hover",
    danger: "border-crit/20 bg-chip-crit-bg text-chip-crit hover:bg-crit/15",
    ghost: "border-line bg-panel text-ink hover:bg-hover",
  };
  return (
    <button
      type="button"
      title={title}
      disabled={disabled}
      onClick={onClick}
      className={`${block ? "w-full" : ""} rounded-lg border px-2.5 py-1 text-[12px] disabled:opacity-40 ${tones[tone]}`}
    >
      {children}
    </button>
  );
}

export function Chip({
  tone,
  children,
  className = "",
}: {
  tone: "crit" | "warn" | "ok" | "info" | "mute";
  children: ReactNode;
  className?: string;
}) {
  const map = {
    crit: "bg-chip-crit-bg text-chip-crit",
    warn: "bg-chip-warn-bg text-chip-warn",
    ok: "bg-chip-ok-bg text-chip-ok",
    info: "bg-chip-info-bg text-chip-info",
    mute: "bg-panel-2 text-mute",
  };
  return (
    <span className={`inline-flex items-center whitespace-nowrap rounded-full px-2 py-0.5 text-[11px] leading-4 ${map[tone]} ${className}`}>
      {children}
    </span>
  );
}

export function Pill({ children, title }: { children: ReactNode; title?: string }) {
  return (
    <span
      title={title}
      className="inline-flex items-center rounded-full border border-line bg-panel-2 px-2 py-px font-mono text-[11px] leading-4 text-mute"
    >
      {children}
    </span>
  );
}

export const SEV_LAB: Record<Severity, string> = {
  critical: "严重",
  high: "高",
  medium: "中",
  low: "低",
};

export function Sev({ value }: { value: Severity }) {
  const map: Record<Severity, "crit" | "warn" | "info" | "ok"> = {
    critical: "crit",
    high: "warn",
    medium: "info",
    low: "ok",
  };
  return <Chip tone={map[value]}>{SEV_LAB[value]}</Chip>;
}

export function VerdictChip({ value }: { value: Verdict }) {
  const map: Record<Verdict, "crit" | "warn" | "ok" | "mute"> = {
    malicious: "crit",
    suspicious: "warn",
    benign: "ok",
    pending: "mute",
  };
  const lab: Record<Verdict, string> = {
    malicious: "恶意",
    suspicious: "可疑",
    benign: "良性",
    pending: "待裁决",
  };
  return <Chip tone={map[value]}>{lab[value]}</Chip>;
}

export const STATUS_LAB: Record<string, [string, "mute" | "info" | "warn" | "crit" | "ok"]> = {
  queued: ["待调查", "mute"],
  investigating: ["调查中", "info"],
  awaiting_chatops: ["待 ChatOps", "warn"],
  awaiting_containment: ["待处置", "crit"],
  contained: ["已处置", "ok"],
  closed_authorized: ["已关闭 · 授权", "ok"],
  auto_closed: ["自动关闭", "mute"],
};

export function StatusChip({ status }: { status: string }) {
  const [t, tone] = STATUS_LAB[status] ?? [status, "mute"];
  return <Chip tone={tone}>{t}</Chip>;
}

export function caseAction(status: string): { label: string; tone: "primary" | "danger" | "ghost" } {
  if (status === "queued") return { label: "启动调查", tone: "primary" };
  if (status === "investigating") return { label: "继续调查", tone: "primary" };
  if (status === "awaiting_chatops") return { label: "去 ChatOps", tone: "primary" };
  if (status === "awaiting_containment") return { label: "批准遏制", tone: "danger" };
  if (status === "contained") return { label: "重新调查", tone: "primary" };
  return { label: "打开调查", tone: "ghost" };
}

export function workspaceHay(ws?: {
  entities: { label: string; sub?: string }[];
  inventory: { users: string[]; hosts: string[]; artifacts: string[]; ips: string[] };
  issues: { title: string; entities?: string[] }[];
}) {
  if (!ws) return "";
  return [
    ...ws.entities.map((e) => `${e.label} ${e.sub ?? ""}`),
    ...ws.inventory.users,
    ...ws.inventory.hosts,
    ...ws.inventory.artifacts,
    ...ws.inventory.ips,
    ...ws.issues.flatMap((i) => [i.title, ...(i.entities ?? [])]),
  ].join(" ");
}

export function caseReceivedDay(at: string) {
  const iso = at.match(/^(\d{4}-\d{2}-\d{2})/);
  return iso ? iso[1] : DUTY_TODAY;
}

export function caseMatches(
  c: CaseRecord,
  opts: {
    query: string;
    severity: "all" | Severity;
    status: "all" | CaseStatus;
    family?: string;
    extra?: string;
    statuses?: CaseStatus[];
    hourFrom?: number;
    hourTo?: number;
    asset?: string;
    dateFrom?: string;
    dateTo?: string;
  },
) {
  if (opts.family && opts.family !== "全部" && c.family !== opts.family) return false;
  if (opts.asset && c.asset !== opts.asset) return false;
  if (opts.severity !== "all" && c.severity !== opts.severity) return false;
  if (opts.statuses && opts.statuses.length > 0 && !opts.statuses.includes(c.status)) return false;
  else if (opts.status !== "all" && c.status !== opts.status) return false;
  if (opts.dateFrom || opts.dateTo) {
    const day = caseReceivedDay(c.receivedAt);
    if (opts.dateFrom && day < opts.dateFrom) return false;
    if (opts.dateTo && day > opts.dateTo) return false;
  }
  if (opts.hourFrom != null && opts.hourTo != null) {
    const h = Number((c.receivedAt.match(/^(\d{1,2})/) ?? [])[1]);
    const hour = Number.isFinite(h) ? h : 0;
    if (hour < opts.hourFrom || hour >= opts.hourTo) return false;
  }
  const q = opts.query.trim().toLowerCase();
  if (!q) return true;
  const hay = [c.id, c.id.replace(/^INC-2026-/, ""), c.title, c.why, c.family, c.actor, c.asset, c.ocsf, opts.extra ?? ""]
    .join(" ")
    .toLowerCase();
  return hay.includes(q);
}

const SELECT_CLS = "rounded-lg border border-line bg-panel px-2 py-1 text-[12px]";

export function CaseQueryBar({
  query,
  onQuery,
  severity,
  onSeverity,
  status,
  onStatus,
  statuses,
  sevDir,
  onSevDir,
}: {
  query: string;
  onQuery: (value: string) => void;
  severity: "all" | Severity;
  onSeverity: (value: "all" | Severity) => void;
  status: "all" | CaseStatus;
  onStatus: (value: "all" | CaseStatus) => void;
  statuses: CaseStatus[];
  sevDir?: SevSortDir;
  onSevDir?: () => void;
}) {
  return (
    <div className="flex min-w-0 flex-wrap items-center gap-1.5">
      <label className="relative min-w-[200px] flex-1">
        <Search size={13} strokeWidth={1.8} className="pointer-events-none absolute left-2 top-1/2 -translate-y-1/2 text-dim" />
        <input
          value={query}
          onChange={(e) => onQuery(e.target.value)}
          placeholder="编号、标题、账号、资产"
          className="w-full rounded-lg border border-line bg-panel py-1 pl-7 pr-2 text-[12px]"
        />
      </label>
      <select
        className={SELECT_CLS}
        value={severity}
        onChange={(e) => onSeverity(e.target.value as "all" | Severity)}
        title="严重等级"
      >
        <option value="all">全部等级</option>
        {(["critical", "high", "medium", "low"] as const).map((s) => (
          <option key={s} value={s}>
            {SEV_LAB[s]}
          </option>
        ))}
      </select>
      {sevDir && onSevDir ? (
        <SevSortToggle dir={sevDir} onToggle={onSevDir} className="rounded-lg border border-line bg-panel px-2 py-1 text-[12px] text-ink" />
      ) : null}
      <select
        className={SELECT_CLS}
        value={status}
        onChange={(e) => onStatus(e.target.value as "all" | CaseStatus)}
        title="处理状态"
      >
        <option value="all">全部状态</option>
        {statuses.map((s) => (
          <option key={s} value={s}>
            {STATUS_LAB[s]?.[0] ?? s}
          </option>
        ))}
      </select>
    </div>
  );
}

export function Kpi({
  label,
  value,
  hint,
  tone,
  compare,
  compareTone,
  icon,
  nested,
  onClick,
}: {
  label: string;
  value: string;
  hint?: string;
  tone?: "rose" | "mint" | "amber" | "plain";
  compare?: string;
  compareTone?: "good" | "bad" | "flat";
  icon?: ReactNode;
  nested?: boolean;
  onClick?: () => void;
}) {
  const iconWrap =
    tone === "rose"
      ? "bg-chip-crit-bg text-chip-crit"
      : tone === "mint"
        ? "bg-chip-ok-bg text-chip-ok"
        : tone === "amber"
          ? "bg-chip-warn-bg text-chip-warn"
          : "bg-chip-info-bg text-chip-info";
  const valueColor =
    tone === "rose"
      ? "text-chip-crit"
      : tone === "mint"
        ? "text-chip-ok"
        : tone === "amber"
          ? "text-chip-warn"
          : "text-ink";
  const compareWrap =
    compareTone === "good"
      ? "bg-chip-ok-bg text-ok"
      : compareTone === "bad"
        ? "bg-chip-crit-bg text-crit"
        : "bg-panel text-dim";
  const box = nested
    ? "min-w-0 rounded-lg bg-panel-2 px-2 py-1"
    : "card min-w-0 px-2 py-1";
  const clickable = onClick
    ? "w-full cursor-pointer text-left transition hover:ring-1 hover:ring-primary/30"
    : "";
  const body = (
    <div className="flex items-center gap-1.5">
      <span className={`inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-md ${iconWrap}`}>
        {icon}
      </span>
      <div className="min-w-0 flex-1">
        <div className="flex items-center justify-between gap-1">
          <span className="truncate text-[11px] leading-4 text-dim">{label}</span>
          {compare ? (
            <span className={`shrink-0 rounded-full px-1.5 py-px text-[10px] tabular-nums ${compareWrap}`}>{compare}</span>
          ) : null}
        </div>
        <div className={`text-[14px] font-semibold leading-tight tracking-tight tabular-nums ${valueColor}`}>
          {value}
        </div>
        {hint ? <div className="mt-0.5 truncate text-[10px] leading-3 text-mute">{hint}</div> : null}
      </div>
    </div>
  );
  const title = [onClick ? `点击查看${label}` : null, compare, hint].filter(Boolean).join(" · ");
  if (onClick) {
    return (
      <button type="button" className={`${box} ${clickable}`} title={title} onClick={onClick}>
        {body}
      </button>
    );
  }
  return (
    <div className={box} title={title}>
      {body}
    </div>
  );
}

export function KpiGroup({
  title,
  hint,
  accent = "blue",
  children,
}: {
  title: string;
  hint?: string;
  accent?: "rose" | "blue" | "mint";
  children: ReactNode;
}) {
  const dot = accent === "rose" ? "bg-crit" : accent === "mint" ? "bg-ok" : "bg-primary";
  return (
    <section className="rounded-xl border border-line bg-panel">
      <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5 px-2 pt-1 pb-0.5">
        <span className={`relative top-[1px] h-1.5 w-1.5 shrink-0 rounded-full ${dot}`} />
        <h3 className="text-[11px] font-medium">{title}</h3>
        {hint ? <span className="text-[10px] text-dim">{hint}</span> : null}
      </div>
      <div className="px-1.5 pb-1.5">{children}</div>
    </section>
  );
}

export function KpiBand({
  children,
  columns,
}: {
  children: ReactNode;
  columns: 4 | 5;
}) {
  return (
    <div
      className={
        columns === 4
          ? "grid grid-cols-2 sm:grid-cols-4 gap-1"
          : "grid grid-cols-2 sm:grid-cols-5 gap-1"
      }
    >
      {children}
    </div>
  );
}

function openCurve(pts: { x: number; y: number }[]) {
  if (pts.length < 2) return "";
  if (pts.length === 2) return `M ${pts[0].x} ${pts[0].y} L ${pts[1].x} ${pts[1].y}`;
  const d = [`M ${pts[0].x} ${pts[0].y}`];
  for (let i = 0; i < pts.length - 1; i++) {
    const p0 = pts[Math.max(0, i - 1)];
    const p1 = pts[i];
    const p2 = pts[i + 1];
    const p3 = pts[Math.min(pts.length - 1, i + 2)];
    d.push(
      `C ${p1.x + (p2.x - p0.x) / 6} ${p1.y + (p2.y - p0.y) / 6} ${p2.x - (p3.x - p1.x) / 6} ${p2.y - (p3.y - p1.y) / 6} ${p2.x} ${p2.y}`,
    );
  }
  return d.join(" ");
}

const SLICE_FILL = ["#1a73e8", "#174ea6", "#8ab4f8", "#5f6bce", "#137333", "#b06000", "#5f6368", "#1967d2", "#c5221f", "#3c4043"];

export function VolumeCurve({
  buckets,
  onPick,
}: {
  buckets: {
    label: string;
    tickDate: string;
    tickTime?: string;
    n: number;
    alerts: number;
    hourFrom?: number;
    hourTo?: number;
    dateFrom: string;
    dateTo: string;
    drillable: boolean;
  }[];
  onPick: (bucket: {
    drillable: boolean;
    label: string;
    n: number;
    hourFrom?: number;
    hourTo?: number;
    dateFrom: string;
    dateTo: string;
  }) => void;
}) {
  const W = 560;
  const H = 78;
  const L = 18;
  const R = 6;
  const T = 12;
  const B = 16;
  const max = Math.max(1, ...buckets.map((b) => b.n));
  const last = Math.max(1, buckets.length - 1);
  const innerW = W - L - R;
  const innerH = H - T - B;
  const pts = buckets.map((b, i) => ({
    x: L + (innerW * i) / last,
    y: T + innerH * (1 - b.n / max),
  }));
  const curve = openCurve(pts);
  const area = `${curve} L ${pts[pts.length - 1].x} ${T + innerH} L ${pts[0].x} ${T + innerH} Z`;
  const peakN = Math.max(...buckets.map((b) => b.n));
  const yTicks = [0, max];
  const timed = buckets.some((b) => b.tickTime);
  const showTick = (b: (typeof buckets)[number], i: number) => {
    if (timed) return Boolean(b.tickDate) || (b.hourFrom ?? 0) % 6 === 0;
    if (buckets.length <= 14) return true;
    return i === 0 || i === last || i % 3 === 0;
  };
  return (
    <svg viewBox={`0 0 ${W} ${H}`} className="h-[3.25rem] w-full" role="img" aria-label="到达日历件数趋势">
      {yTicks.map((t) => {
        const y = T + innerH * (1 - t / max);
        return (
          <g key={t}>
            <line x1={L} y1={y} x2={W - R} y2={y} stroke="var(--color-line)" strokeWidth="0.6" />
            <text x={L - 3} y={y} textAnchor="end" dominantBaseline="middle" fill="var(--color-dim)" fontSize="8">
              {t}
            </text>
          </g>
        );
      })}
      <path d={area} fill="var(--color-primary)" fillOpacity="0.12" />
      <path d={curve} fill="none" stroke="var(--color-primary)" strokeWidth="1.5" strokeLinejoin="round" strokeLinecap="round" />
      {buckets.map((b, i) => {
        const p = pts[i];
        const peak = b.n === peakN && b.n > 0;
        const dateLabel = b.tickDate || (timed && (b.hourFrom ?? 0) === 0 ? b.dateFrom.slice(5) : "");
        return (
          <g key={`${b.dateFrom}-${b.tickTime ?? i}`}>
            {showTick(b, i) ? (
              dateLabel ? (
                <text x={p.x} y={H - 4} textAnchor="middle" fill="var(--color-dim)" fontSize="7">
                  {dateLabel}
                </text>
              ) : (
                <text x={p.x} y={H - 4} textAnchor="middle" fill="var(--color-dim)" fontSize="7">
                  {b.tickTime ?? b.tickDate}
                </text>
              )
            ) : null}
            {peak ? (
              <text
                x={p.x}
                y={p.y - 5}
                textAnchor="middle"
                fill="var(--color-primary)"
                fontSize="7"
                fontWeight={600}
              >
                {b.n}
              </text>
            ) : null}
            <circle
              cx={p.x}
              cy={p.y}
              r={timed ? 5 : 8}
              fill="transparent"
              className={b.drillable ? "cursor-pointer" : "cursor-default"}
              onClick={() => onPick(b)}
            >
              <title>
                {`${b.label} · ${b.n} 件 · 告警 ${b.alerts}${b.drillable ? "" : " · 历史按日汇总，不可下钻"}`}
              </title>
            </circle>
            <circle
              cx={p.x}
              cy={p.y}
              r={peak ? 2.4 : 1.8}
              fill={peak ? "var(--color-primary)" : "var(--color-panel)"}
              stroke="var(--color-primary)"
              strokeWidth="1.1"
              className="pointer-events-none"
            />
          </g>
        );
      })}
    </svg>
  );
}

const SEV_FILL: Record<Severity, string> = {
  critical: "var(--color-chip-crit)",
  high: "var(--color-chip-warn)",
  medium: "var(--color-chip-info)",
  low: "var(--color-chip-ok)",
};

export function SevShare({
  rows,
  onPick,
}: {
  rows: { severity: Severity; n: number }[];
  onPick: (severity: Severity) => void;
}) {
  const max = Math.max(1, ...rows.map((r) => r.n));
  return (
    <ol className="space-y-0.5">
      {rows.map((r) => (
        <li key={r.severity}>
          <button
            type="button"
            disabled={r.n === 0}
            onClick={() => onPick(r.severity)}
            className="flex w-full items-center gap-1.5 text-left disabled:cursor-default"
            title={`${SEV_LAB[r.severity]} ${r.n} 件`}
          >
            <span className="w-8 shrink-0 whitespace-nowrap text-[10px] leading-4 text-ink">{SEV_LAB[r.severity]}</span>
            <span className="h-1.5 min-w-0 flex-1 overflow-hidden rounded-full bg-line">
              <span
                className="block h-full rounded-full"
                style={{ width: `${Math.max(r.n ? 8 : 0, (r.n / max) * 100)}%`, background: SEV_FILL[r.severity] }}
              />
            </span>
            <span className="w-5 shrink-0 text-right text-[10px] tabular-nums text-dim">{r.n}</span>
          </button>
        </li>
      ))}
    </ol>
  );
}

export function AssetTop({
  rows,
  onPick,
}: {
  rows: { asset: string; n: number }[];
  onPick: (asset: string) => void;
}) {
  const top = rows.slice(0, 4);
  const max = Math.max(1, ...top.map((r) => r.n));
  return (
    <ol className="space-y-0.5">
      {top.map((r, i) => (
        <li key={r.asset}>
          <button
            type="button"
            onClick={() => onPick(r.asset)}
            className="flex w-full items-center gap-1.5 text-left"
            title={`第 ${i + 1} · ${r.asset} ${r.n} 件`}
          >
            <span className="w-3 shrink-0 text-right text-[10px] tabular-nums text-mute">{i + 1}</span>
            <span className="min-w-0 flex-1 truncate text-[10px] leading-4 text-ink">{r.asset}</span>
            <span className="h-1.5 w-[4.5rem] shrink-0 overflow-hidden rounded-full bg-line">
              <span className="block h-full rounded-full bg-primary" style={{ width: `${Math.max(8, (r.n / max) * 100)}%` }} />
            </span>
            <span className="w-4 shrink-0 text-right text-[10px] tabular-nums text-dim">{r.n}</span>
          </button>
        </li>
      ))}
    </ol>
  );
}

export function FamilyDonut({
  rows,
  total,
  onPick,
}: {
  rows: { family: string; n: number }[];
  total: number;
  onPick: (family: string) => void;
}) {
  const ranked = [...rows].sort((a, b) => b.n - a.n || a.family.localeCompare(b.family));
  const cx = 40;
  const cy = 40;
  const outer = 36;
  const inner = 22;
  let acc = 0;
  const slices = ranked.map((r, i) => {
    const a0 = -Math.PI / 2 + (acc / Math.max(1, total)) * Math.PI * 2;
    acc += r.n;
    const a1 = -Math.PI / 2 + (acc / Math.max(1, total)) * Math.PI * 2;
    const large = a1 - a0 > Math.PI ? 1 : 0;
    const x0 = cx + outer * Math.cos(a0);
    const y0 = cy + outer * Math.sin(a0);
    const x1 = cx + outer * Math.cos(a1);
    const y1 = cy + outer * Math.sin(a1);
    const ix0 = cx + inner * Math.cos(a1);
    const iy0 = cy + inner * Math.sin(a1);
    const ix1 = cx + inner * Math.cos(a0);
    const iy1 = cy + inner * Math.sin(a0);
    const d = `M ${x0} ${y0} A ${outer} ${outer} 0 ${large} 1 ${x1} ${y1} L ${ix0} ${iy0} A ${inner} ${inner} 0 ${large} 0 ${ix1} ${iy1} Z`;
    return { ...r, d, fill: SLICE_FILL[i % SLICE_FILL.length] };
  });
  const shown = ranked.slice(0, 3);
  const rest = ranked.slice(3).reduce((n, r) => n + r.n, 0);
  return (
    <div className="flex min-w-0 items-center gap-2">
      <svg viewBox="0 0 80 80" className="h-[4.25rem] w-[4.25rem] shrink-0" role="img" aria-label="威胁族分布">
        {slices.map((s) => (
          <path
            key={s.family}
            d={s.d}
            fill={s.fill}
            className="cursor-pointer"
            onClick={() => onPick(s.family)}
          >
            <title>{`${s.family} ${s.n} 件`}</title>
          </path>
        ))}
        <text x={cx} y={cy - 3} textAnchor="middle" fill="var(--color-ink)" fontSize="11" fontWeight="600">
          {total}
        </text>
        <text x={cx} y={cy + 9} textAnchor="middle" fill="var(--color-dim)" fontSize="7">
          件
        </text>
      </svg>
      <ol className="min-w-0 flex-1 space-y-0.5">
        {shown.slice(0, 3).map((r, i) => (
          <li key={r.family}>
            <button
              type="button"
              onClick={() => onPick(r.family)}
              className="flex w-full items-center gap-1.5 text-left"
              title={`第 ${i + 1} · ${r.family} ${r.n} 件`}
            >
              <span className="h-1.5 w-1.5 shrink-0 rounded-full" style={{ background: SLICE_FILL[i] }} />
              <span className="min-w-0 flex-1 truncate text-[10px] leading-4 text-ink">{r.family}</span>
              <span className="shrink-0 text-[10px] tabular-nums text-dim">{r.n}</span>
            </button>
          </li>
        ))}
        {rest > 0 ? (
          <li className="flex items-center gap-1.5 text-[10px] leading-4 text-mute">
            <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-line" />
            <span className="flex-1">其余</span>
            <span className="tabular-nums">{rest}</span>
          </li>
        ) : null}
      </ol>
    </div>
  );
}

export function IocAtom({
  value,
  kind,
  active,
  count,
  copied,
  showCopy,
  onClick,
  onCopy,
}: {
  value: string;
  kind?: IocKind;
  active?: boolean;
  count?: number;
  copied?: boolean;
  showCopy?: boolean;
  onClick?: (value: string) => void;
  onCopy?: (value: string) => void;
}) {
  const k = kind ?? classifyIoc(value);
  return (
    <span
      className={`group/ioc inline-flex max-w-full items-center gap-1 rounded-md border align-middle font-mono text-[11px] leading-4 ${
        active ? "border-primary bg-selected text-primary" : "border-line bg-panel text-ink"
      }`}
    >
      <button
        type="button"
        title={`${IOC_KIND_LABEL[k]} · 单击高亮，悬停复制`}
        onClick={() => onClick?.(value)}
        onDoubleClick={() => onCopy?.(value)}
        className="inline-flex min-w-0 items-center gap-1 rounded-md px-1 py-px hover:bg-hover"
      >
        <span className="shrink-0 rounded bg-panel-2 px-1 text-[9px] tracking-wide text-dim">{IOC_KIND_LABEL[k]}</span>
        <span className="truncate">{value}</span>
        {count && count > 1 ? <span className="tabular-nums text-dim">×{count}</span> : null}
      </button>
      {onCopy && showCopy !== false ? (
        <button
          type="button"
          title={copied ? "已复制" : "复制"}
          onClick={() => onCopy(value)}
          className={`border-l border-line px-1 py-px text-[10px] hover:bg-hover ${
            copied ? "inline-flex text-ink" : "hidden text-ink group-hover/ioc:inline-flex"
          }`}
        >
          {copied ? "已复制" : "复制"}
        </button>
      ) : null}
    </span>
  );
}

export function Mono({ children, className = "" }: { children: ReactNode; className?: string }) {
  return <span className={`mono text-[11px] text-mute ${className}`}>{children}</span>;
}

export function TextLink({
  children,
  onClick,
  title,
}: {
  children: ReactNode;
  onClick?: () => void;
  title?: string;
}) {
  return (
    <button
      type="button"
      title={title}
      onClick={onClick}
      className="text-[12px] text-primary hover:underline"
    >
      {children}
    </button>
  );
}

export const SEV_BAR: Record<Severity, string> = {
  critical: "bg-crit",
  high: "bg-warn-soft",
  medium: "bg-primary",
  low: "bg-ok",
};
