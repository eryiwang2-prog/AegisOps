import { useEffect, useState } from "react";
import { DAILY_HISTORY, DUTY_RANGE_META, DUTY_TODAY, type DutyRange } from "./data";
import type { IntentEvent, NoiseRun, Priority } from "./noiseReduction";
import type { Severity } from "./types";

const SEED = 1;

const SEV_OF: Record<Priority, Severity> = {
  严重: "critical",
  高: "high",
  中: "medium",
  低: "low",
};

const PRIORITY_OF: Record<Severity, Priority> = {
  critical: "严重",
  high: "高",
  medium: "中",
  low: "低",
};

export function priorityOf(severity: Severity): Priority {
  return PRIORITY_OF[severity];
}

export function severityOf(priority: Priority): Severity {
  return SEV_OF[priority];
}

let cached: NoiseRun | null = null;
const listeners = new Set<(run: NoiseRun) => void>();

export function publishNoiseRun(run: NoiseRun) {
  cached = run;
  for (const listener of listeners) listener(run);
}

export function useNoiseRun() {
  const [run, setRun] = useState<NoiseRun | null>(cached);
  useEffect(() => {
    listeners.add(setRun);
    if (!cached) {
      void fetch(`/agentic-soc/api/private-cloud/noise-sim?seed=${SEED}`)
        .then(async (response) => {
          const payload = (await response.json()) as NoiseRun & { error?: string };
          if (!response.ok) throw new Error(payload.error || "读取降噪结果失败");
          publishNoiseRun(payload);
        })
        .catch(() => undefined);
    }
    return () => {
      listeners.delete(setRun);
    };
  }, []);
  return run;
}

export type NoiseFocus = {
  tab: "alerts" | "intents" | "logs";
  intentId: string;
  keep: "保留" | "压掉" | "全部";
};

let stagedFocus: NoiseFocus | null = null;

export function stageNoiseFocus(focus: NoiseFocus) {
  stagedFocus = focus;
}

export function consumeNoiseFocus() {
  const focus = stagedFocus;
  stagedFocus = null;
  return focus;
}

export type DutyBoard = {
  day: string;
  kept: IntentEvent[];
  dropped: IntentEvent[];
  critical: number;
  high: number;
  medium: number;
  low: number;
  immediate: number;
  ding: number;
  mail: number;
  ticket: number;
  sevRows: { severity: Severity; n: number }[];
  families: { family: string; n: number }[];
  assets: { asset: string; n: number }[];
  staticAlerts: number;
  finalEvents: number;
  compression: number;
  ruleDrops: { reason: string; count: number }[];
  ruleBlocked: number;
  earliest: IntentEvent | null;
};

function tally<T extends string>(rows: T[]) {
  const map = new Map<string, number>();
  for (const row of rows) map.set(row, (map.get(row) ?? 0) + 1);
  return [...map.entries()]
    .map(([key, n]) => ({ key, n }))
    .sort((a, b) => b.n - a.n || a.key.localeCompare(b.key));
}

function routeCount(events: IntentEvent[], channel: string) {
  return events.filter((event) => event.route === channel).length;
}

/** One population: events the denoise pipeline kept and notified. */
export function dutyFromNoise(run: NoiseRun): DutyBoard {
  const rank: Record<Priority, number> = { 严重: 0, 高: 1, 中: 2, 低: 3 };
  const kept = run.events
    .filter((event) => event.keep)
    .slice()
    .sort(
      (a, b) => rank[a.priority] - rank[b.priority] || b.alerts - a.alerts || a.first.localeCompare(b.first) || a.id.localeCompare(b.id),
    );
  const dropped = run.events.filter((event) => !event.keep);
  const count = (priority: Priority) => kept.filter((event) => event.priority === priority).length;
  const critical = count("严重");
  const high = count("高");
  const medium = count("中");
  const low = count("低");
  const families = tally(kept.map((event) => event.title)).map((row) => ({ family: row.key, n: row.n }));
  const assets = tally(kept.map((event) => event.asset || "未标注")).map((row) => ({ asset: row.key, n: row.n }));
  const earliest = kept.slice().sort((a, b) => a.first.localeCompare(b.first) || a.id.localeCompare(b.id))[0] ?? null;
  return {
    day: run.day,
    kept,
    dropped,
    critical,
    high,
    medium,
    low,
    immediate: routeCount(kept, "钉钉立即 · 工单"),
    ding: routeCount(kept, "钉钉"),
    mail: routeCount(kept, "邮件 · 非即时"),
    ticket: routeCount(kept, "工单"),
    sevRows: [
      { severity: "critical", n: critical },
      { severity: "high", n: high },
      { severity: "medium", n: medium },
      { severity: "low", n: low },
    ],
    families,
    assets,
    staticAlerts: run.staticAlerts,
    finalEvents: kept.length,
    compression: kept.length > 0 ? run.staticAlerts / kept.length : 0,
    ruleDrops: run.ruleDrops,
    ruleBlocked: run.ruleDrops.reduce((sum, row) => sum + row.count, 0),
    earliest,
  };
}

export type VolumeBucket = {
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
};

function pad2(n: number) {
  return String(n).padStart(2, "0");
}

function md(iso: string) {
  return iso.slice(5);
}

function shiftIso(iso: string, days: number) {
  const [y, m, d] = iso.split("-").map(Number);
  const dt = new Date(y, m - 1, d + days);
  return `${dt.getFullYear()}-${pad2(dt.getMonth() + 1)}-${pad2(dt.getDate())}`;
}

export function noiseVolume(run: NoiseRun, range: DutyRange) {
  const kept = run.events.filter((event) => event.keep);
  if (range === "day") {
    const buckets: VolumeBucket[] = Array.from({ length: 24 }, (_, start) => ({
      label: `${run.day} ${pad2(start)}:00–${start === 23 ? "24:00" : `${pad2(start + 1)}:00`}`,
      tickDate: start === 0 ? md(run.day) : "",
      tickTime: `${pad2(start)}:00`,
      n: 0,
      alerts: 0,
      hourFrom: start,
      hourTo: start + 1,
      dateFrom: run.day,
      dateTo: run.day,
      drillable: true,
    }));
    for (const event of kept) {
      const slot = buckets[event.hour];
      if (!slot) continue;
      slot.n += 1;
      slot.alerts += event.alerts;
    }
    const peak = buckets.reduce((a, b) => (b.n > a.n ? b : a), buckets[0]);
    return { buckets, peak, total: kept.length, caption: "按最终通知事件的发生小时" };
  }
  const count = DUTY_RANGE_META[range].days;
  const days = Array.from({ length: count }, (_, i) => shiftIso(DUTY_TODAY, -(count - 1 - i)));
  const byDate = new Map(DAILY_HISTORY.map((row) => [row.date, row]));
  const buckets: VolumeBucket[] = days.map((date) => {
    const row = byDate.get(date);
    return {
      label: date === DUTY_TODAY ? `${date}（台账）` : date,
      tickDate: md(date),
      n: row?.incidents ?? 0,
      alerts: row?.alerts ?? 0,
      dateFrom: date,
      dateTo: date,
      drillable: false,
    };
  });
  const peak = buckets.reduce((a, b) => (b.n > a.n ? b : a), buckets[0]);
  return { buckets, peak, total: buckets.reduce((n, b) => n + b.n, 0), caption: "历史台账，不是这场降噪" };
}

export function clockOf(at: string) {
  const hit = at.match(/T(\d{2}:\d{2})/);
  return hit?.[1] ?? at;
}

/** Show the date as well as the time for events spanning multiple days. */
export function eventTimeOf(at: string) {
  const hit = at.match(/^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})/);
  return hit ? `${hit[1]} ${hit[2]}` : at || "时间未知";
}
