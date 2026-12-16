import { NOISE_DAY, type NoiseRun, type Priority } from "./noiseReduction";
import type { ControlToolCall, ContainmentExecution } from "./controlPlane";
import type { CaseRecord, ConnectionCheck, RiskLevel, Severity } from "./types";

export type HostOs = "Linux" | "Windows" | "VPN" | "SLS";
export type FusionFamily = "资产" | "日志" | "身份" | "云配置" | "威胁情报";
export type PathKind = "identity" | "host" | "cloud" | "intel" | "exec";
export type CheckStatus = "verified" | "sample" | "reserved";

export const FUSION_FAMILIES: { id: FusionFamily; sourceIds: string[] }[] = [
  { id: "资产", sourceIds: ["cmdb-topo", "ip-attr"] },
  { id: "日志", sourceIds: ["linux-audit", "edr", "nginx", "bastion", "vpn", "ndr"] },
  { id: "身份", sourceIds: ["idp-directory", "hr-lifecycle", "auth-gw", "zt-access"] },
  { id: "云配置", sourceIds: ["cspm-config", "change-itsm"] },
  { id: "威胁情报", sourceIds: ["tip-intel"] },
];

export type HostAsset = {
  id: string;
  ip: string;
  name: string;
  os: HostOs;
  account: string;
  tenantId: string;
  enabled: number;
  related: string[];
  biz: string;
  importance: number;
  exploitability: number;
  phi: boolean;
  exposure: { side: "internal" | "external"; face: string }[];
  identities: string[];
  cloud: string[];
  intel: string[];
};

export type AssetTrack = {
  at: string;
  actor: string;
  host: string;
  action: string;
  detail: string;
  severity: Severity;
};

export type AssetEvidence = {
  source: string;
  snippet: string;
  ruleId: string;
};

export type ScoreNode = {
  at: string;
  kind: "复核" | "衰减" | "处置";
  from: number;
  to: number;
  events: number;
  note: string;
};

export type AssetHit = {
  ruleId: string;
  name: string;
  at: string;
  events: number;
  delta: number;
  summary: string;
  severity: RiskLevel;
};

export type FusionSlice = {
  family: FusionFamily;
  sourceIds: string[];
  items: string[];
};

export type PathNode = { id: string; label: string; kind: PathKind; note?: string };
export type PathEdge = { from: string; to: string; label: string };

export type ContextCheck = {
  claim: string;
  status: CheckStatus;
  source: string;
};

export type ExpertStep = {
  title: string;
  detail: string;
};

export type AssetRun = {
  assetId: string;
  from: string;
  to: string;
  ruleIds: string[];
  score: number;
  level: RiskLevel;
  stable: boolean;
  confidence: number;
  tracks: AssetTrack[];
  hits: AssetHit[];
  evidence: AssetEvidence[];
  related: string[];
  timeline: ScoreNode[];
  cases: string[];
  fusion: FusionSlice[];
  exposure: HostAsset["exposure"];
  rank: { importance: number; exploitability: number; exposure: number; why: string };
  path: { nodes: PathNode[]; edges: PathEdge[] };
  checks: ContextCheck[];
  hardening: ExpertStep[];
  hemostasis: ControlToolCall[];
  hemostasisRun?: ContainmentExecution;
  /** 与值守台同一批降噪后通知事件。 */
  notified: number;
  alertTotal: number;
  semanticDropped: number;
  ruleDrops: { reason: string; count: number }[];
  notices: {
    id: string;
    title: string;
    ruleId: string;
    src: string;
    account: string;
    at: string;
    alerts: number;
    priority: Priority;
  }[];
};

export const HOST_ASSETS: HostAsset[] = [
  {
    id: "h-10-0-5-94",
    ip: "10.0.5.94",
    name: "xinghe-app-94",
    os: "Linux",
    account: "root",
    tenantId: "xinghe",
    enabled: 69,
    related: ["10.0.5.104_ssh", "10.0.5.96", "10.0.6.201"],
    biz: "HIS 应用",
    importance: 7.1,
    exploitability: 6.4,
    phi: true,
    exposure: [
      { side: "internal", face: "应用 443" },
      { side: "internal", face: "SSH 22" },
    ],
    identities: ["root", "wx_dev_08"],
    cloud: ["VPC xinghe", "SG app-web"],
    intel: [],
  },
  {
    id: "h-vpn",
    ip: "零信任VPN",
    name: "零信任出口",
    os: "VPN",
    account: "zt-gw",
    tenantId: "hq",
    enabled: 12,
    related: ["10.20.8.14"],
    biz: "集团接入",
    importance: 8.2,
    exploitability: 4.1,
    phi: false,
    exposure: [{ side: "external", face: "零信任入口" }],
    identities: ["zt-gw"],
    cloud: ["边缘接入"],
    intel: [],
  },
  {
    id: "h-10-0-5-104-web",
    ip: "10.0.5.104_web",
    name: "门诊门户",
    os: "Linux",
    account: "nginx",
    tenantId: "xinghe",
    enabled: 24,
    related: ["10.0.5.94"],
    biz: "互联网诊疗",
    importance: 7.4,
    exploitability: 5.6,
    phi: true,
    exposure: [{ side: "external", face: "HTTPS 门户" }],
    identities: ["nginx"],
    cloud: ["VPC xinghe", "公网 SLB", "443 对 0.0.0.0/0"],
    intel: [],
  },
  {
    id: "h-10-0-5-104-ssh",
    ip: "10.0.5.104_ssh",
    name: "堡垒跳板",
    os: "Linux",
    account: "ops",
    tenantId: "xinghe",
    enabled: 31,
    related: ["10.0.5.94", "10.0.6.201"],
    biz: "运维通道",
    importance: 8.0,
    exploitability: 7.2,
    phi: false,
    exposure: [{ side: "internal", face: "SSH 22 · 经 VPN" }],
    identities: ["ops", "root"],
    cloud: ["VPC xinghe", "未强制 MFA"],
    intel: [],
  },
  {
    id: "h-172-16-25-3",
    ip: "172.16.25.3",
    name: "PACS 前置",
    os: "Linux",
    account: "dicom",
    tenantId: "lab-a",
    enabled: 18,
    related: ["10.12.8.44"],
    biz: "影像归档",
    importance: 9.6,
    exploitability: 5.2,
    phi: true,
    exposure: [{ side: "internal", face: "DICOM 11112" }],
    identities: ["dicom", "sts 短时凭证"],
    cloud: ["华北专有桶", "桶策略非公网", "跨区路由"],
    intel: [],
  },
  {
    id: "h-10-0-5-96",
    ip: "10.0.5.96",
    name: "病历文件机",
    os: "Linux",
    account: "root",
    tenantId: "xinghe",
    enabled: 22,
    related: ["10.0.5.94", "10.0.6.201"],
    biz: "病历文件",
    importance: 8.4,
    exploitability: 6.1,
    phi: true,
    exposure: [{ side: "internal", face: "SMB 445" }],
    identities: ["root", "ops"],
    cloud: ["VPC xinghe"],
    intel: [],
  },
  {
    id: "h-10-0-5-104-exec",
    ip: "10.0.5.104_exec",
    name: "任务执行节点",
    os: "Linux",
    account: "batch",
    tenantId: "xinghe",
    enabled: 16,
    related: ["10.0.5.104_ssh"],
    biz: "批处理",
    importance: 5.4,
    exploitability: 4.0,
    phi: false,
    exposure: [{ side: "internal", face: "任务端口" }],
    identities: ["batch"],
    cloud: ["VPC xinghe"],
    intel: [],
  },
  {
    id: "h-10-0-0-80-sls",
    ip: "10.0.0.80_sls",
    name: "SLS 采集",
    os: "SLS",
    account: "sls-agent",
    tenantId: "hq",
    enabled: 28,
    related: ["ES201"],
    biz: "日志采集",
    importance: 6.1,
    exploitability: 3.2,
    phi: false,
    exposure: [{ side: "internal", face: "采集通道" }],
    identities: ["sls-agent"],
    cloud: ["集团观测"],
    intel: [],
  },
  {
    id: "h-es201",
    ip: "ES201",
    name: "检索集群",
    os: "Linux",
    account: "elastic",
    tenantId: "hq",
    enabled: 14,
    related: ["10.0.0.80_sls"],
    biz: "检索",
    importance: 7.0,
    exploitability: 3.4,
    phi: false,
    exposure: [{ side: "internal", face: "9200" }],
    identities: ["elastic"],
    cloud: ["集团观测"],
    intel: [],
  },
  {
    id: "h-10-0-6-201",
    ip: "10.0.6.201",
    name: "xinghe-jump-201",
    os: "Linux",
    account: "root",
    tenantId: "xinghe",
    enabled: 41,
    related: ["10.0.5.94", "10.0.5.104_ssh", "10.0.5.96"],
    biz: "运维跳板",
    importance: 7.6,
    exploitability: 9.2,
    phi: false,
    exposure: [
      { side: "internal", face: "SSH 跳板" },
      { side: "internal", face: "可达 HIS / 病历 / 堡垒" },
    ],
    identities: ["root", "ops"],
    cloud: ["VPC xinghe", "PasswordAuthentication yes"],
    intel: [],
  },
  {
    id: "h-his-core",
    ip: "HIS-CORE",
    name: "HIS-CORE",
    os: "Linux",
    account: "root",
    tenantId: "xinghe",
    enabled: 16,
    related: ["10.0.5.94"],
    biz: "HIS 核心",
    importance: 9.2,
    exploitability: 7.0,
    phi: true,
    exposure: [{ side: "internal", face: "库端口" }],
    identities: ["root"],
    cloud: ["VPC xinghe"],
    intel: [],
  },
  {
    id: "h-10-12-8-44",
    ip: "10.12.8.44",
    name: "星河 VPC 出口",
    os: "Linux",
    account: "wx_dev_08",
    tenantId: "xinghe",
    enabled: 20,
    related: ["10.0.5.94"],
    biz: "开发方出口",
    importance: 7.8,
    exploitability: 8.1,
    phi: true,
    exposure: [{ side: "external", face: "NAT 出口" }],
    identities: ["wx_dev_08", "sts-8f22a"],
    cloud: ["自费 VPC", "NAT 出网 any", "跨区路由"],
    intel: [],
  },
  {
    id: "h-10-108-2-187",
    ip: "10.108.2.187",
    name: "DNS 异常主机",
    os: "Linux",
    account: "nobody",
    tenantId: "hq",
    enabled: 19,
    related: [],
    biz: "内网解析",
    importance: 4.2,
    exploitability: 5.8,
    phi: false,
    exposure: [{ side: "internal", face: "DNS 53" }],
    identities: ["nobody"],
    cloud: ["集团内网"],
    intel: ["DGA 解析 8.8.8.8"],
  },
];

const PRIORITY_LEVEL: Record<Priority, RiskLevel> = {
  严重: "critical",
  高: "high",
  中: "medium",
  低: "low",
};

function hostLabels(asset: HostAsset) {
  return new Set([asset.name, asset.ip]);
}

function inWindow(at: string, from: string, to: string) {
  const t = Date.parse(at);
  const start = Date.parse(from);
  const end = Date.parse(to);
  if (!Number.isFinite(t)) return false;
  if (Number.isFinite(start) && t < start) return false;
  if (Number.isFinite(end) && t > end) return false;
  return true;
}

export function notifiedOnAsset(run: NoiseRun, asset: HostAsset, from: string, to: string) {
  const labels = hostLabels(asset);
  return run.events.filter((event) => event.keep && labels.has(event.asset) && inWindow(event.first, from, to));
}

export function denoiseLabel(run: NoiseRun, asset: HostAsset) {
  const labels = hostLabels(asset);
  return (
    run.events.find((event) => labels.has(event.asset))?.asset ??
    run.alertsDetail.find((alert) => labels.has(alert.asset))?.asset ??
    asset.name
  );
}

export function assetInNoise(run: NoiseRun, asset: HostAsset) {
  const labels = hostLabels(asset);
  return run.events.some((event) => labels.has(event.asset)) || run.alertsDetail.some((alert) => labels.has(alert.asset));
}

function asSev(lv: RiskLevel): Severity {
  return lv === "critical" ? "critical" : lv === "high" ? "high" : lv === "medium" ? "medium" : "low";
}

function clamp(n: number, lo: number, hi: number) {
  return Math.max(lo, Math.min(hi, n));
}

export function exposureScore(asset: HostAsset) {
  const ext = asset.exposure.filter((e) => e.side === "external").length;
  const inn = asset.exposure.filter((e) => e.side === "internal").length;
  return clamp(ext * 3.2 + inn * 1.1 + (asset.phi ? 1.4 : 0), 0, 10);
}

export function businessScore(asset: HostAsset) {
  return clamp(
    Math.round(asset.importance * 5.4 + asset.exploitability * 3.2 + exposureScore(asset) * 2.1 + (asset.phi ? 6 : 0)),
    0,
    99,
  );
}

export function rankAssets(assets: HostAsset[], counts: Map<string, number>) {
  return [...assets].sort(
    (a, b) => (counts.get(b.id) ?? 0) - (counts.get(a.id) ?? 0) || a.name.localeCompare(b.name, "zh"),
  );
}

export function hostById(id: string) {
  return HOST_ASSETS.find((h) => h.id === id) ?? HOST_ASSETS[0];
}

export function defaultWindow() {
  return { from: `${NOISE_DAY}T00:00:00+08:00`, to: `${NOISE_DAY}T23:59:59+08:00` };
}

export function connLabel(state?: ConnectionCheck["state"]) {
  if (state === "connected") return "已接入";
  if (state === "reserved") return "待对接";
  if (state === "failed") return "失败";
  return "未测";
}

export function familyConn(
  family: FusionFamily,
  lookup: (id: string) => ConnectionCheck["state"] | undefined,
): ConnectionCheck["state"] {
  const ids = FUSION_FAMILIES.find((f) => f.id === family)?.sourceIds ?? [];
  const states = ids.map((id) => lookup(id));
  if (states.includes("connected")) return "connected";
  if (states.includes("reserved")) return "reserved";
  if (states.includes("failed")) return "failed";
  return "untested";
}

function pathFromNotices(asset: HostAsset, notices: AssetRun["notices"]): { nodes: PathNode[]; edges: PathEdge[] } {
  const bySrc = new Map<string, { n: number; title: string }>();
  for (const notice of notices) {
    const cur = bySrc.get(notice.src) ?? { n: 0, title: notice.title };
    cur.n += 1;
    bySrc.set(notice.src, cur);
  }
  const top = [...bySrc.entries()].sort((a, b) => b[1].n - a[1].n || a[0].localeCompare(b[0])).slice(0, 5);
  const nodes: PathNode[] = [{ id: "asset", label: asset.name, kind: "host", note: asset.biz }];
  const edges: PathEdge[] = [];
  top.forEach(([src, info], index) => {
    const id = `src-${index}`;
    nodes.push({ id, label: src, kind: "host", note: "源" });
    edges.push({ from: id, to: "asset", label: `${info.title} ${info.n} 件` });
  });
  return { nodes, edges };
}

function hardeningFor(asset: HostAsset): ExpertStep[] {
  const steps: ExpertStep[] = [];
  if (asset.os === "Linux" && asset.cloud.some((c) => /PasswordAuthentication|未强制 MFA|SSH/.test(c) || asset.account === "root")) {
    steps.push({ title: "关闭密码远程登录", detail: "PermitRootLogin no · PasswordAuthentication no · MaxAuthTries 3" });
  }
  if (asset.exposure.some((e) => e.side === "external")) {
    steps.push({ title: "收敛外网面", detail: `仅保留必要入口，其余 ${asset.exposure.filter((e) => e.side === "external").map((e) => e.face).join("、")} 收口到零信任` });
  }
  if (asset.phi) {
    steps.push({ title: "敏感资产隔离", detail: `${asset.biz} 含 PHI，跨租户访问必须有时效工单` });
  }
  if (asset.identities.length > 1) {
    steps.push({ title: "账号收口", detail: `盘点 ${asset.identities.join("、")}，临时账号设 TTL` });
  }
  if (steps.length === 0) {
    steps.push({ title: "维持基线", detail: "当前暴露面以内部为主，保持补丁与登录审计。" });
  }
  return steps.slice(0, 4);
}

function hemostasisFor(asset: HostAsset, blockIp?: string, account?: string): ControlToolCall[] {
  const login = account || asset.account;
  const plan: ControlToolCall[] = [
    {
      serverId: "edr-control",
      tool: "edr.account.remote_login.disable_temp",
      label: `临时禁用 ${login} 远程登录`,
      risk: "high",
      arguments: { host: asset.ip, accounts: [login], ttlSeconds: 14_400, reason: `ASSET-${asset.id}` },
    },
  ];
  if (asset.os === "Linux") {
    plan.push({
      serverId: "edr-control",
      tool: "edr.ssh_hardening.apply",
      label: "下发 SSH 加固",
      risk: "high",
      arguments: {
        host: asset.ip,
        profile: "asset-emergency-v1",
        changes: { PermitRootLogin: "no", PasswordAuthentication: "no", MaxAuthTries: 3 },
        reason: `ASSET-${asset.id}`,
      },
    });
  }
  if (blockIp) {
    plan.push({
      serverId: "firewall-control",
      tool: "firewall.block_ip",
      label: `封禁 ${blockIp}`,
      risk: "high",
      arguments: { sourceIp: blockIp, scope: asset.ip, ttlSeconds: 14_400, reason: `ASSET-${asset.id}` },
    });
  }
  return plan;
}

function checksFor(label: string, notified: number, alerts: number): ContextCheck[] {
  return [
    {
      claim:
        notified > 0
          ? `${label} 降噪后通知 ${notified} 件、告警 ${alerts} 条，与值守台、事件页同一批`
          : `${label} 这场降噪没有通知事件`,
      status: "sample",
      source: "日志降噪",
    },
    {
      claim: "身份目录没有接入这场降噪",
      status: "reserved",
      source: "idp-directory",
    },
    {
      claim: "云配置没有接入这场降噪",
      status: "reserved",
      source: "cspm-config",
    },
    {
      claim: "这场降噪没有情报命中",
      status: "reserved",
      source: "tip-intel",
    },
  ];
}

function fusionFor(label: string, logLines: string[], accounts: string[]): FusionSlice[] {
  const shown = accounts.slice(0, 2);
  return [
    { family: "资产", sourceIds: ["cmdb-topo", "ip-attr"], items: [label] },
    { family: "日志", sourceIds: ["linux-audit", "edr", "bastion"], items: logLines.length ? logLines : ["没有通知事件"] },
    {
      family: "身份",
      sourceIds: ["idp-directory", "hr-lifecycle", "auth-gw", "zt-access"],
      items: accounts.length ? [`日志里 ${accounts.length} 个账号`, ...shown] : ["日志里没有账号"],
    },
    { family: "云配置", sourceIds: ["cspm-config", "change-itsm"], items: ["没有接入这场降噪"] },
    { family: "威胁情报", sourceIds: ["tip-intel"], items: ["这场降噪没有情报命中"] },
  ];
}

export function assetPlaybookCase(asset: HostAsset, plan: ControlToolCall[]): CaseRecord {
  return {
    id: `ASSET-${asset.id}`,
    title: `资产止血 · ${asset.name}`,
    why: "资产风险专家止血剧本",
    family: "资产风险",
    severity: asset.importance >= 8.5 || asset.exploitability >= 8.5 ? "critical" : "high",
    status: "awaiting_containment",
    nextStatus: "contained",
    tenantFrom: asset.tenantId,
    tenantTo: asset.tenantId,
    actor: asset.account,
    asset: asset.ip,
    receivedAt: "",
    waitMin: 0,
    alertCount: 0,
    confidence: 0.9,
    mitre: [],
    ocsf: "Security Finding",
    wait: "待执行止血",
    containItems: plan.map((call) => call.label),
    controlPlan: plan,
  };
}

function levelOfNotices(notices: AssetRun["notices"]): RiskLevel {
  if (notices.some((notice) => notice.priority === "严重")) return "critical";
  if (notices.some((notice) => notice.priority === "高")) return "high";
  if (notices.some((notice) => notice.priority === "中")) return "medium";
  return "low";
}

function busiestExternalSrc(notices: AssetRun["notices"]) {
  const counts = new Map<string, number>();
  for (const notice of notices) {
    if (!/^(203\.0\.113\.|198\.51\.100\.)/.test(notice.src)) continue;
    counts.set(notice.src, (counts.get(notice.src) ?? 0) + notice.alerts);
  }
  return [...counts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))[0]?.[0];
}

/**
 * Asset view of the same denoise run the duty board uses.
 * Counts are kept events whose asset name or IP matches this host.
 */
export function runAssetAnalysis(
  asset: HostAsset,
  ruleIds: string[],
  from: string,
  to: string,
  noise: NoiseRun,
): AssetRun {
  const labels = hostLabels(asset);
  const kept = noise.events.filter((event) => event.keep && labels.has(event.asset) && inWindow(event.first, from, to));
  const dropped = noise.events.filter((event) => !event.keep && labels.has(event.asset) && inWindow(event.first, from, to));
  const blocked = new Map<string, number>();
  for (const alert of noise.alertsDetail) {
    if (!labels.has(alert.asset) || alert.layer1 === "留下" || !inWindow(alert.at, from, to)) continue;
    blocked.set(alert.layer1, (blocked.get(alert.layer1) ?? 0) + 1);
  }
  const ruleDrops = [...blocked.entries()]
    .map(([reason, count]) => ({ reason, count }))
    .sort((a, b) => b.count - a.count || a.reason.localeCompare(b.reason, "zh"));
  const notices = kept
    .slice()
    .sort((a, b) => a.first.localeCompare(b.first) || a.id.localeCompare(b.id))
    .map((event) => ({
      id: event.id,
      title: event.title,
      ruleId: event.ruleId,
      src: event.src,
      account: event.account,
      at: event.first,
      alerts: event.alerts,
      priority: event.priority,
    }));
  const byRule = new Map<string, AssetHit>();
  for (const notice of notices) {
    const cur = byRule.get(notice.ruleId) ?? {
      ruleId: notice.ruleId,
      name: notice.title,
      at: notice.at,
      events: 0,
      delta: 0,
      summary: "",
      severity: PRIORITY_LEVEL[notice.priority],
    };
    cur.events += 1;
    cur.delta += notice.alerts;
    const rank: Record<RiskLevel, number> = { low: 0, medium: 1, high: 2, critical: 3 };
    const next = PRIORITY_LEVEL[notice.priority];
    if (rank[next] > rank[cur.severity]) cur.severity = next;
    if (notice.at < cur.at) cur.at = notice.at;
    cur.summary = `${cur.events} 件通知 · ${cur.delta} 条告警`;
    byRule.set(notice.ruleId, cur);
  }
  const hits = [...byRule.values()].sort((a, b) => b.events - a.events || a.name.localeCompare(b.name, "zh"));
  const alertTotal = notices.reduce((sum, notice) => sum + notice.alerts, 0);
  const label = denoiseLabel(noise, asset);
  const accounts = [...new Set(notices.map((notice) => notice.account).filter(Boolean))];
  const accountCounts = new Map<string, number>();
  for (const notice of notices) {
    if (!notice.account) continue;
    accountCounts.set(notice.account, (accountCounts.get(notice.account) ?? 0) + 1);
  }
  const topAccount = [...accountCounts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))[0]?.[0];
  const level = levelOfNotices(notices);
  const parts = [
    notices.filter((notice) => notice.priority === "严重").length,
    notices.filter((notice) => notice.priority === "高").length,
    notices.filter((notice) => notice.priority === "中").length,
  ];
  const tracks: AssetTrack[] = notices.map((notice) => ({
    at: notice.at,
    actor: notice.src,
    host: asset.name,
    action: notice.title,
    detail: `${notice.src} → ${label} · ${notice.alerts} 条告警 · ${notice.id}`,
    severity: asSev(PRIORITY_LEVEL[notice.priority]),
  }));
  return {
    assetId: asset.id,
    from,
    to,
    ruleIds,
    score: notices.length,
    level,
    stable: notices.length > 0,
    confidence: 1,
    tracks,
    hits,
    evidence: hits.map((hit) => ({
      source: "日志降噪",
      ruleId: hit.ruleId,
      snippet: `${asset.name} ${hit.name} ${hit.summary}`,
    })),
    related: [...new Set(notices.map((notice) => notice.src))],
    timeline: [
      {
        at: to,
        kind: "复核",
        from: 0,
        to: notices.length,
        events: notices.length,
        note: `通知 ${notices.length} 件，语义压掉 ${dropped.length} 件，规则层挡下 ${ruleDrops.reduce((sum, row) => sum + row.count, 0)} 条告警。`,
      },
    ],
    cases: notices.map((notice) => notice.id),
    fusion: fusionFor(
      label,
      hits.map((hit) => `${hit.name} ${hit.events} 件`),
      accounts,
    ),
    exposure: asset.exposure,
    rank: {
      importance: asset.importance,
      exploitability: asset.exploitability,
      exposure: exposureScore(asset),
      why:
        notices.length > 0
          ? `通知 ${notices.length} 件 · 告警 ${alertTotal} 条 · 严重 ${parts[0]} · 高 ${parts[1]} · 中 ${parts[2]}`
          : "这场降噪没有通知事件",
    },
    path: pathFromNotices(asset, notices),
    checks: checksFor(label, notices.length, alertTotal),
    hardening: hardeningFor(asset),
    hemostasis: hemostasisFor(asset, busiestExternalSrc(notices), topAccount),
    notified: notices.length,
    alertTotal,
    semanticDropped: dropped.length,
    ruleDrops,
    notices,
  };
}

export function riskWord(lv: RiskLevel) {
  return lv === "critical" ? "严重" : lv === "high" ? "高" : lv === "medium" ? "中" : "低";
}

export function maturityLabel(m: "L3" | "L4") {
  return m === "L4" ? "L4 真实验证" : "L3 可默认执行";
}
