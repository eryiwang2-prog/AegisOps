import type { RiskSubject } from "./types";

const SUBJECT_LAB: Record<RiskSubject, string> = {
  ip: "源 IP",
  account: "账号",
  asset: "资产",
  host: "主机",
  session: "会话",
};

/** Windowed rules still run as static counts. The model never sees the raw stream. */
const WINDOW = /window|seq\.group|failures\(|distinct\(|count\s*[><=]|分钟|秒|心跳/;

export const WINDOW_OPTIONS = [
  { sec: 30, label: "30秒" },
  { sec: 60, label: "1分钟" },
  { sec: 300, label: "5分钟" },
  { sec: 900, label: "15分钟" },
  { sec: 1800, label: "30分钟" },
] as const;

export function windowLabel(sec: number) {
  const known = WINDOW_OPTIONS.find((item) => item.sec === sec);
  if (known) return known.label;
  if (sec > 0 && sec % 60 === 0) return `${sec / 60}分钟`;
  return `${sec}秒`;
}

/** Shortest duration written on the rule. Rules that never state one use 1 minute. */
export function inferWindowSec(text: string) {
  const hits: number[] = [];
  for (const match of text.matchAll(/(\d+)\s*秒/g)) hits.push(Number(match[1]));
  for (const match of text.matchAll(/(\d+)\s*分钟/g)) hits.push(Number(match[1]) * 60);
  for (const match of text.matchAll(/"(\d+)(m|s)"/g)) {
    hits.push(match[2] === "m" ? Number(match[1]) * 60 : Number(match[1]));
  }
  const usable = hits.filter((sec) => sec >= 30);
  if (usable.length === 0) return 60;
  return Math.min(...usable);
}

export function detectionStage(rule: {
  code: string;
  judge?: string;
  sourceQuery?: string;
  subject?: RiskSubject;
  windowSec?: number;
}) {
  const blob = `${rule.code}\n${rule.judge ?? ""}\n${rule.sourceQuery ?? ""}`;
  const windowed = WINDOW.test(blob);
  const subject = rule.subject ?? "ip";
  const sec = rule.windowSec && rule.windowSec > 0 ? rule.windowSec : inferWindowSec(blob);
  const label = windowLabel(sec);
  return {
    windowed,
    windowSec: sec,
    match: windowed ? `静态窗口 · ${label}` : `静态单条 · ${label}`,
    alert: windowed ? `${label}内逐条计数，达标后出一条告警` : `${label}内单条命中即告警`,
    aggregate: `按${SUBJECT_LAB[subject]}归并，只合并该窗口内的告警`,
  };
}
