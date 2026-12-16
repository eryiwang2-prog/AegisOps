import { inferWindowSec } from "./detectionEngine";
import { countQueries } from "./sourceQuery";
import { DETECTIONS, MCP_SERVERS } from "./data";
import type { SshBaseline } from "./controlPlane";
import type { SshReplayResult } from "./sshReplay";
import type { DetectionRule, RiskLevel, RiskSubject } from "./types";

/** Same wording as the incident pages, so one rule never reads "高风险" and "严重" at once. */
export const RISK_LEVELS: { id: RiskLevel; label: string }[] = [
  { id: "critical", label: "严重" },
  { id: "high", label: "高" },
  { id: "medium", label: "中" },
  { id: "low", label: "低" },
];

const LEVEL_ORDER: RiskLevel[] = ["critical", "high", "medium", "low"];

/**
 * The published `detect()` is the source of truth for severity. Reading it back
 * keeps the form, the code tab and the incident list from disagreeing.
 */
export function levelFromCode(code: string): RiskLevel | null {
  const hits = [...code.matchAll(/severity\s*=\s*"(critical|high|medium|low)"/g)].map(
    (mm) => mm[1] as RiskLevel,
  );
  return LEVEL_ORDER.find((lv) => hits.includes(lv)) ?? null;
}

export const RISK_SUBJECTS: { id: RiskSubject; label: string }[] = [
  { id: "ip", label: "IP" },
  { id: "account", label: "账号" },
  { id: "asset", label: "资产" },
  { id: "host", label: "主机" },
  { id: "session", label: "会话" },
];

export const RISK_ASSET_TYPES = [
  "WEB",
  "API",
  "DB",
  "VPN",
  "HOST",
  "DNS",
  "终端",
  "SaaS",
  "身份",
  "云配置",
  "情报",
  "堡垒",
  "主机行为审计",
  "SLS数据平台日志",
];

export const RISK_EVENT_TYPES = [
  "登录认证",
  "查询访问",
  "连接访问",
  "下载导出",
  "API请求",
  "变更操作",
  "身份账号",
  "云配置",
  "威胁情报",
  "越权访问",
  "横向与权限",
  "特权运维",
  "JIT权限",
  "撞库",
  "入侵事件",
  "数据渗漏",
  "隐蔽通道",
  "勒索破坏",
  "SaaS与AI",
  "终端开发",
  "用量配额",
];

export type RiskDraft = {
  name: string;
  riskLevel: RiskLevel;
  /** 0–100 weight added to the subject's risk score when the rule hits. */
  score: number;
  subject: RiskSubject;
  assetTypes: string[];
  eventTypes: string[];
  maxRows: number;
  /** Lookback used by both the static match and the later semantic pass. */
  windowSec: number;
  description: string;
  /** MCP source ids the rule is allowed to read. */
  sourceIds: string[];
  fields: string;
  sourceQuery: string;
  /** Set once the analyst hand-edits 从哪里查, after which we stop regenerating it. */
  sourceEdited: boolean;
  judge: string;
  evidence: string;
};

export type RuleRevision = {
  ver: string;
  when: string;
  what: string;
  tests: string;
  code?: string;
  draft?: RiskDraft;
  /** Evidence from a bounded replay against the private-cloud query adapter. */
  replay?: SshReplayResult;
  baseline?: SshBaseline;
};

type Seed = Partial<Omit<RiskDraft, "name" | "sourceIds">> & { sources: string[]; fields: string };

const SEED: Record<string, Seed> = {
  "DET-PACS-XREGION-001": {
    riskLevel: "high",
    score: 40,
    subject: "account",
    assetTypes: ["API", "HOST"],
    eventTypes: ["越权访问", "数据渗漏"],
    description: "厂商账号跨区读取实验 A 的 PACS 审计，无变更单则升级。",
    sources: ["dsg-collect", "cmdb-topo", "change-itsm"],
    fields: "timestamp, actor, asset, region_from, region_to, change_id",
    judge: "actor 属 vendor 租户且目标为 lab-a，region_from ≠ region_to，近 4 小时无 CHG 变更单则命中；输出跨区读取主体。",
    evidence: "跨租户跨区访问 PACS 审计，疑似合同附录 D 越权；需 ChatOps 后吊销 STS。",
  },
  "DET-FHIR-BULK-014": {
    riskLevel: "high",
    score: 35,
    subject: "account",
    assetTypes: ["API"],
    eventTypes: ["数据渗漏"],
    description: "基因组租户短时批量导出 FHIR Patient。",
    sources: ["upload-api", "auth-gw", "nginx"],
    fields: "timestamp, client_id, resource, count, irb_id",
    judge: "app=fhir 且 resource=Patient 且 count≥200；有 IRB 窗口降为中风险，否则高风险。",
    evidence: "批量 Patient 导出计数、课题号/IRB 窗口是否覆盖、调用账号。",
  },
  "DET-NOISE-SCAN": {
    riskLevel: "medium",
    score: 25,
    subject: "ip",
    assetTypes: ["WEB", "API"],
    eventTypes: ["登录认证"],
    description: "失败的扫描、注入探测和 DICOM 探活是试探性攻击，生成事件并告警。",
    sources: ["nginx", "ndr", "apt"],
    fields: "timestamp, client_ip, category, is_success, uri",
    judge: "category 属于 scan / injection_fail / dicom_echo 且失败时出告警，再按同一来源、同一目标收成事件。成功访问不命中。",
    evidence: "试探类别、源 IP、目标、次数。生成事件并告警。",
  },
  "DET-PREOFFBOARD-UEBA": {
    riskLevel: "high",
    score: 35,
    subject: "account",
    assetTypes: ["SaaS", "终端"],
    eventTypes: ["身份账号", "数据渗漏"],
    description: "HR 预离职后仍拉代码、下载名单或同步个人盘。",
    sources: ["hr-lifecycle", "code-audit", "zt-access"],
    fields: "timestamp, account, action, repo, change_id",
    judge: "人员状态为 pre_offboard/offboarded，且 git.clone / file.download / drive.sync，无交接工单则命中。",
    evidence: "预离职标签、操作序列、是否存在 CHG 交接单。",
  },
  "DET-IMPOSSIBLE-TRAVEL": {
    riskLevel: "medium",
    score: 20,
    subject: "account",
    assetTypes: ["VPN", "身份"],
    eventTypes: ["登录认证"],
    description: "短窗两地成功登录，或门禁与 VPN 地理位置互斥。",
    sources: ["zt-access", "vpn", "ip-attr"],
    fields: "timestamp, account, src_ip, geo, badge_site",
    judge: "认证成功且 impossible travel 或门禁 vs VPN 互斥；输出账号与两地会话。",
    evidence: "两地源 IP、时间差、门禁记录；待本人 ChatOps 确认。",
  },
  "DET-BRUTE-THEN-MOVE": {
    riskLevel: "high",
    score: 45,
    subject: "account",
    assetTypes: ["WEB", "HOST"],
    eventTypes: ["登录认证", "横向与权限"],
    description: "同一账号短时大量失败后成功，并在 5 分钟内提权或横移。",
    sources: ["auth-gw", "linux-audit", "ndr"],
    fields: "timestamp, account, src_ip, success, sudo, dest_port",
    judge: "15 分钟失败≥50 后成功，且 5 分钟内 sudo 或扫 445/22 则命中。",
    evidence: "失败/成功序列、随后横向端口、源主机。",
  },
  "DET-BASTION-BYPASS": {
    riskLevel: "high",
    score: 40,
    subject: "ip",
    assetTypes: ["DB", "堡垒"],
    eventTypes: ["特权运维"],
    description: "生产库登录源不在堡垒网段，或堡垒无对应会话。",
    sources: ["bastion", "das-sql", "gauss-cn"],
    fields: "timestamp, account, src_ip, dest_port, bastion_session",
    judge: "目标端口为 8000/5432/3306，源不在堡垒 CIDR 且无堡垒会话则命中。",
    evidence: "直连源 IP、库账号、堡垒会话缺失。",
  },
  "DET-DNS-C2": {
    riskLevel: "high",
    score: 40,
    subject: "host",
    assetTypes: ["DNS", "HOST"],
    eventTypes: ["隐蔽通道"],
    description: "TXT 分片、DGA 风暴或固定间隔 DNS 心跳。",
    sources: ["net-flow", "ndr"],
    fields: "timestamp, host, qname, qtype, nxdomain",
    judge: "TXT 熵>3.5，或 20 分钟 NXDOMAIN 比>0.8，或 60 秒心跳则命中。",
    evidence: "主机、查询域名样本、熵/心跳间隔。",
  },
  "DET-SLOW-EXFIL": {
    riskLevel: "medium",
    score: 25,
    subject: "asset",
    assetTypes: ["DB", "WEB"],
    eventTypes: ["数据渗漏"],
    description: "长连接小包出网，或连续多日低于批量阈值的敏感表 SELECT。",
    sources: ["nic-flow", "das-sql", "dsg-collect"],
    fields: "timestamp, account, table, rows, bytes_out, duration_h",
    judge: "时长≥8h 且出流量>5MB 且 pps<5，或机密表连续 7 日小批量 SELECT。",
    evidence: "账号/表名、行数、出网字节、持续天数。",
  },
  "DET-RANSOM-EARLY": {
    riskLevel: "high",
    score: 50,
    subject: "host",
    assetTypes: ["HOST", "终端"],
    eventTypes: ["勒索破坏"],
    description: "删卷影、批量改后缀，或 admin$ 向多主机投递。",
    sources: ["edr", "ndr", "linux-audit"],
    fields: "timestamp, host, cmdline, ext_rename, admin_share",
    judge: "vssadmin delete shadows 或后缀 .locked，或 15 分钟 admin$ 扇出≥5。",
    evidence: "命令行、加密后缀、横向共享目标清单。",
  },
  "DET-GENAI-LEAK": {
    riskLevel: "high",
    score: 40,
    subject: "account",
    assetTypes: ["SaaS", "WEB"],
    eventTypes: ["SaaS与AI", "数据渗漏"],
    description: "向公共 LLM 提交核心方案/PHI，或企业助手知识库注入后外连。",
    sources: ["nginx", "dsg-internal", "zt-access"],
    fields: "timestamp, account, dest, body_hits, webhook",
    judge: "目标为公共 LLM 且 DLP 命中，或 copilot 文档含注入指令。",
    evidence: "外发 URL、命中策略、账号与终端。",
  },
  "DET-DEFENSE-TAMPER": {
    riskLevel: "high",
    score: 35,
    subject: "account",
    assetTypes: ["HOST", "DB"],
    eventTypes: ["勒索破坏", "特权运维"],
    description: "关 EDR、批量 HardDelete、非窗口 DROP/TRUNCATE、异常 GRANT。",
    sources: ["edr", "das-sql", "linux-audit"],
    fields: "timestamp, account, action, object",
    judge: "action 属于 disable_realtime / hard_delete / truncate / grant_owner 则命中。",
    evidence: "操作账号、对象、是否在变更窗口。",
  },
  "DET-PEER-FILE": {
    riskLevel: "medium",
    score: 20,
    subject: "account",
    assetTypes: ["终端", "SaaS"],
    eventTypes: ["数据渗漏", "终端开发"],
    description: "敏感文件访问量超同组 8 倍并伴随外发。",
    sources: ["zt-access", "code-audit", "nic-flow"],
    fields: "timestamp, account, peer_z, outbound, filename",
    judge: "sensitive_file_read zscore>8 且存在 zip/IM/打印外发。",
    evidence: "同组基线、文件名、外发通道。",
  },
  "DET-TOKEN-DAY-QUOTA": {
    riskLevel: "high",
    score: 30,
    subject: "session",
    assetTypes: ["SaaS"],
    eventTypes: ["用量配额"],
    description: "日 Token 到预警比例提醒值班，满额建议停止新调查。",
    sources: ["usage-meter", "case-memory"],
    fields: "timestamp, meter.token_day, quota.token_day, warn_pct",
    judge: "token_day/quota ≥ warn_pct 为高风险；≥100% 为严重并建议硬停止。",
    evidence: "当日 Token、配额、预警比例、是否已硬停止。",
  },
  "DET-TOKEN-TASK-BURN": {
    riskLevel: "high",
    score: 30,
    subject: "session",
    assetTypes: ["SaaS"],
    eventTypes: ["用量配额"],
    description: "单任务超 Token 上限或相对同族 8 倍离群。",
    sources: ["usage-meter", "case-memory"],
    fields: "timestamp, task_id, tokens, token_task_cap, zscore",
    judge: "tokens ≥ 任务上限为严重；zscore>8 为高风险，防止一次调查烧光日预算。",
    evidence: "任务编号、Token、同族中位、是否触及硬停止。",
  },
  "DET-COST-SPIKE": {
    riskLevel: "high",
    score: 35,
    subject: "asset",
    assetTypes: ["SaaS", "API"],
    eventTypes: ["用量配额"],
    description: "日成本或 MCP 超预算预警/满额，与硬停止联动。",
    sources: ["usage-meter"],
    fields: "timestamp, yuan_day, mcp_day, quota.yuan_day, quota.mcp_day",
    judge: "成本或 MCP 次数 ≥ 预警比例 high；≥100% critical 并联动硬停止。",
    evidence: "当日成本、MCP 次数、预算上限、预警比例。",
  },
};

/** Options for the 数据源 picker: real MCP entries only, so a rule can't cite a source that isn't wired. */
export const RISK_SOURCE_OPTIONS = MCP_SERVERS.map((s) => ({ id: s.id, name: s.name }));

export function sourceIdByName(name: string) {
  return RISK_SOURCE_OPTIONS.find((s) => s.name === name)?.id;
}

export function sourceLine(draft: Pick<RiskDraft, "sourceIds" | "windowSec" | "subject">) {
  return countQueries(draft.sourceIds, draft.windowSec, draft.subject);
}

const FALLBACK_FIELDS = "timestamp, account, src_ip, asset";

export function hydrateRisk(d: DetectionRule): RiskDraft {
  const seed = SEED[d.id];
  const maxRows = d.maxRows ?? seed?.maxRows ?? 500;
  const windowSec =
    d.windowSec ??
    inferWindowSec(`${d.code}\n${d.judge ?? ""}\n${d.sourceQuery ?? ""}\n${seed?.judge ?? ""}`);
  const subject = d.subject ?? seed?.subject ?? "account";
  const parts = {
    name: d.name,
    sourceIds: d.sourceIds ?? seed?.sources ?? [],
    fields: d.fields ?? seed?.fields ?? FALLBACK_FIELDS,
    maxRows,
    windowSec,
    subject,
  };
  return {
    ...parts,
    // The published Python wins over the seed so the two can never drift.
    riskLevel: d.riskLevel ?? levelFromCode(d.code) ?? seed?.riskLevel ?? "medium",
    score: d.score ?? seed?.score ?? 20,
    assetTypes: d.assetTypes ?? seed?.assetTypes ?? ["WEB"],
    eventTypes: d.eventTypes ?? seed?.eventTypes ?? [],
    description: d.description ?? seed?.description ?? d.prompt.split("\n")[0] ?? d.name,
    sourceQuery: d.sourceQuery ?? sourceLine(parts),
    sourceEdited: Boolean(d.sourceQuery),
    judge: d.judge ?? seed?.judge ?? d.prompt,
    evidence:
      d.evidence ?? seed?.evidence ?? "输出命中主体、时间窗与关键字段，禁止回带明文 PHI。",
  };
}

/** Applies a form patch, regenerating 从哪里查 only while the analyst hasn't hand-edited it. */
export function patchDraft(cur: RiskDraft, patch: Partial<RiskDraft>): RiskDraft {
  const next = { ...cur, ...patch };
  if (patch.sourceQuery != null) {
    next.sourceEdited = patch.sourceQuery.trim() !== "";
    return next;
  }
  const touchesSource =
    patch.name != null ||
    patch.maxRows != null ||
    patch.sourceIds != null ||
    patch.fields != null ||
    patch.windowSec != null ||
    patch.subject != null;
  if (touchesSource && !next.sourceEdited) next.sourceQuery = sourceLine(next);
  return next;
}

export function seedRiskDrafts() {
  return Object.fromEntries(DETECTIONS.map((d) => [d.id, hydrateRisk(d)]));
}
