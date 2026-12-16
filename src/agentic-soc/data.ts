import type {
  AgentDef,
  AgentId,
  AgentModelBind,
  AgentPrompt,
  Asset,
  AuditEntry,
  CaseRecord,
  CaseWorkspace,
  DayRollup,
  DetectionRule,
  Evidence,
  Guardrail,
  McpServer,
  McpBind,
  ModelCatalogItem,
  NotifyChannel,
  PipelineEvent,
  PushItem,
  Tenant,
  UsageQuota,
} from "./types";
import {
  THREAT_CASES,
  THREAT_DETECTIONS,
  THREAT_EVIDENCE,
  THREAT_PIPELINES,
  THREAT_TEMPLATES,
  THREAT_TOKEN_SEED,
  THREAT_WORKSPACES,
} from "./threatCases";
import { CATALOG_DETECTIONS } from "./catalogRules";
import { HOST_DETECTIONS } from "./hostRules";
import { STATIC_PIPELINE_RULES } from "./staticRules";
import { sshBruteSeedCase } from "./controlPlane";

export const ORG = {
  name: "",
  nameEn: "",
  product: "OmniBrain AI SOC",
  tagline: "统合智脑",
  meaning: "Omni：全能、全局、多维纳管",
  deploy: "Private cloud",
  analyst: "Analyst",
  shift: "Day shift",
};

export const AGENTS: AgentDef[] = [
  {
    id: "A",
    role: "分类专员",
    title: "Classifier",
    mandate: "无论日志是否带元数据，强制映射到 MITRE ATT&CK 与 OCSF 语义。",
    tools: ["ocsf.map", "mitre.classify", "phi.ner"],
    mcp: ["dsg-collect", "nginx", "cmdb-topo"],
  },
  {
    id: "B",
    role: "索引专家",
    title: "Indexer",
    mandate: "在数百个子账号与索引中自主挑选最小相关日志库，构建调查知识地图。",
    tools: ["index.rank", "tenant.scope", "graph.expand"],
    mcp: ["cmdb-topo", "ip-attr", "idp-directory", "cspm-config", "tip-intel", "change-itsm", "dsg-collect", "auth-gw", "zt-access", "bastion", "vpn"],
  },
  {
    id: "C",
    role: "证据采集员",
    title: "Collector",
    mandate: "把高层调查意图编译为原生查询并经 MCP 执行。只打开 Indexer 选中的数据源。",
    tools: ["query.compile", "mcp.search", "field.minimize"],
    mcp: ["dsg-collect", "dsg-ops", "dsg-internal", "idp-directory", "cspm-config", "tip-intel", "auth-gw", "zt-access", "das-sql", "nginx", "bastion", "vpn", "net-flow"],
  },
  {
    id: "D",
    role: "合规验证员",
    title: "Validator",
    mandate: "交叉验证证据置信度，打上良性 / 可疑 / 恶意，并叠加合规权重。",
    tools: ["cross.check", "hipaa.score", "boundary.test"],
    mcp: ["cmdb-topo", "change-itsm", "hr-lifecycle", "idp-directory", "cspm-config", "tip-intel", "ip-attr", "policy-engine"],
  },
  {
    id: "E",
    role: "裁决者",
    title: "Adjudicator",
    mandate: "Jev 裁决模型串联证据，输出良性 / 可疑 / 恶意与校准置信度。禁止调用遏制工具。",
    tools: ["jev.adjudicate", "confidence.calibrate"],
    mcp: ["case-memory"],
  },
  {
    id: "F",
    role: "分发专员",
    title: "Dispatcher",
    mandate: "结构化分发工单与 ChatOps，按调查任务计量用量。高危工具须经安全控制。",
    tools: ["jira.create", "chatops.ping", "usage.meter", "firewall.block_ip", "firewall.isolate_network", "edr.host.isolate", "edr.file.quarantine", "edr.account.remote_login.disable_temp", "edr.ssh_hardening.apply"],
    mcp: ["chatops-dingtalk", "jira-itsm", "usage-meter", "firewall-control", "edr-control"],
  },
];

export const MODEL_CATALOG: ModelCatalogItem[] = [
  {
    id: "qwen3.5-35b-a3b",
    name: "Qwen3.5-35B-A3B",
    kind: "general",
    runtime: "local-vllm",
    note: "分类、选库、查询编译、合规校验默认模型",
    yuanPerKTok: 0.12,
  },
  {
    id: "qwen3.5-9b",
    name: "Qwen3.5-9B",
    kind: "general",
    runtime: "local-vllm",
    note: "分发与工单草稿，上下文较短",
    yuanPerKTok: 0.05,
  },
  {
    id: "jev",
    name: "Jev",
    kind: "adjudication",
    runtime: "local-vllm",
    note: "裁决专用。输出良性/可疑/恶意与校准置信度，禁止调用遏制工具",
    yuanPerKTok: 0.28,
  },
];

/** 一次六岗调查里各岗位大约吃掉的 Token 比例，用来把任务总量摊到绑定模型上算成本。 */
export const AGENT_TOKEN_SHARE: Record<AgentId, number> = {
  A: 0.12,
  B: 0.1,
  C: 0.38,
  D: 0.12,
  E: 0.2,
  F: 0.08,
};

export const USAGE_MCP: Record<"day" | "week" | "month", { current: number; prev: number }> = {
  day: { current: 3100, prev: 2880 },
  week: { current: 21400, prev: 22840 },
  month: { current: 91000, prev: 89200 },
};

export const AGENT_MODELS: AgentModelBind[] = [
  { agentId: "A", modelId: "qwen3.5-35b-a3b", temperature: 0.1, maxTokens: 4096 },
  { agentId: "B", modelId: "qwen3.5-35b-a3b", temperature: 0.0, maxTokens: 4096 },
  { agentId: "C", modelId: "qwen3.5-35b-a3b", temperature: 0.0, maxTokens: 8192 },
  { agentId: "D", modelId: "qwen3.5-35b-a3b", temperature: 0.1, maxTokens: 4096 },
  { agentId: "E", modelId: "jev", temperature: 0.15, maxTokens: 8192 },
  { agentId: "F", modelId: "qwen3.5-9b", temperature: 0.1, maxTokens: 2048 },
];

export const GUARDRAILS: Guardrail[] = [
  { id: "g-search", tool: "mcp.search", risk: "read", mode: "auto", note: "字段最小化强制；禁止 _raw / pixel" },
  { id: "g-index", tool: "index.rank", risk: "read", mode: "auto", note: "不得打开无关租户索引" },
  { id: "g-ticket", tool: "jira.create", risk: "write", mode: "auto", note: "工单不含 PHI" },
  { id: "g-chatops", tool: "chatops.ping", risk: "write", mode: "auto", note: "指定负责人；正文脱敏" },
  { id: "g-revoke", tool: "contain.revoke", risk: "high", mode: "approve", note: "吊销凭证，须人工批准后执行" },
  { id: "g-vpc", tool: "vpc.deny", risk: "high", mode: "approve", note: "边界阻断，须人工批准后执行" },
  { id: "g-isolate", tool: "host.isolate", risk: "high", mode: "deny", note: "隔离主机默认禁止，仅值班长可改" },
  { id: "g-fw-block", tool: "firewall.block_ip", risk: "high", mode: "approve", note: "封禁源 IP，须人工批准并设置 TTL" },
  { id: "g-fw-net", tool: "firewall.isolate_network", risk: "high", mode: "approve", note: "隔离网段，须人工批准并保留回滚标识" },
  { id: "g-edr-file", tool: "edr.file.quarantine", risk: "high", mode: "approve", note: "隔离恶意文件，须人工批准" },
  { id: "g-edr-account", tool: "edr.account.remote_login.disable_temp", risk: "high", mode: "approve", note: "临时禁用远程登录，须人工批准且必须有 TTL" },
  { id: "g-edr-hardening", tool: "edr.ssh_hardening.apply", risk: "high", mode: "approve", note: "SSH 加固策略变更，须人工批准并可回滚" },
  { id: "g-fw-rollback", tool: "firewall.rollback", risk: "high", mode: "approve", note: "撤回防火墙封禁/隔离，须人工批准" },
  { id: "g-edr-rollback", tool: "edr.rollback", risk: "high", mode: "approve", note: "撤回 EDR 遏制动作，须人工批准" },
];

export const AGENT_PROMPTS: AgentPrompt[] = [
  {
    agentId: "A",
    title: "Classifier system",
    body: "You map raw telemetry to OCSF and MITRE ATT&CK. Unknown format is not a reason to drop the event. Hash national IDs before they enter later agents. Do not call containment tools.",
  },
  {
    agentId: "B",
    title: "Indexer system",
    body: "Select the smallest set of tenant-scoped indexes. Never scan the full catalog. Record skipped index counts for audit.",
  },
  {
    agentId: "C",
    title: "Collector system",
    body: "Compile native ES-DSL / SPL / KQL. Every MCP call must include fields, forbid, tenant, and purpose=case id. Do not fetch pixel blobs or _raw.",
  },
  {
    agentId: "D",
    title: "Validator system",
    body: "Cross-check identity, change tickets, IRB windows, and asset weight. Label benign / suspicious / malicious. Do not execute response tools.",
  },
  {
    agentId: "E",
    title: "Jev adjudicator",
    body: "You are Jev, the adjudication model. Stitch evidence into a reasoning path. Output verdict and calibrated confidence. Do not speculate on motive. Do not invoke high-risk tools. Recommend ChatOps or human approval when containment is needed.",
  },
  {
    agentId: "F",
    title: "Dispatcher system",
    body: "Open tickets and ChatOps with redacted copy. Meter tokens to the investigation task, not to a tenant ledger. High-risk tools (contain.revoke, vpc.deny, host.isolate) must stop at the gateway unless a human has approved.",
  },
];

export const TENANTS: Tenant[] = [
  {
    id: "hq",
    name: "集团安全运营中心",
    kind: "hq",
    region: "华东-1",
    cloud: "Private cloud",
    compliance: ["等保 2.0 三级", "数据安全法"],
    weight: 8.4,
    indices: 126,
    tokenToday: 18240,
    isolation: "可跨租户只读调查，禁止落盘全量日志",
  },
  {
    id: "lab-a",
    name: "实验 A · 影像 PACS",
    kind: "lab",
    region: "华北-2",
    cloud: "Private cloud",
    compliance: ["HIPAA", "个保法", "影像不出域"],
    weight: 9.6,
    indices: 84,
    tokenToday: 4210,
    isolation: "PACS 对象存储与审计日志物理分区，禁止跨区复制",
  },
  {
    id: "lab-b",
    name: "实验 B · 基因组学",
    kind: "lab",
    region: "华东-1",
    cloud: "Private cloud",
    compliance: ["人类遗传资源", "个保法"],
    weight: 9.8,
    indices: 61,
    tokenToday: 1980,
    isolation: "基因组 FASTQ 不出专有桶，查询必须字段最小化",
  },
  {
    id: "xinghe",
    name: "开发方星河 · HIS/EMR",
    kind: "vendor",
    region: "华东-1",
    cloud: "自费上云 VPC",
    compliance: ["等保 2.0 二级", "合同附录 D 数据边界"],
    weight: 6.2,
    indices: 203,
    tokenToday: 14680,
    isolation: "仅本 VPC 应用日志；跨实验室访问必须有工单 + 时效 Token",
  },
  {
    id: "yunmai",
    name: "开发方云脉 · 互联网医院",
    kind: "vendor",
    region: "华东-1",
    cloud: "自费上云 VPC",
    compliance: ["互联网诊疗监管", "个保法"],
    weight: 5.8,
    indices: 147,
    tokenToday: 7340,
    isolation: "患者主索引哈希化后才允许出 VPC",
  },
];

export const ASSETS: Asset[] = [
  { id: "pacs-01", name: "PACS Archive cn-north", tenantId: "lab-a", type: "对象存储", phi: true, weight: 9.6 },
  { id: "pacs-gw", name: "DICOM Gateway", tenantId: "lab-a", type: "网关", phi: true, weight: 8.8 },
  { id: "his-core", name: "星河 HIS-CORE", tenantId: "xinghe", type: "应用", phi: true, weight: 7.1 },
  { id: "emr-api", name: "EMR FHIR API", tenantId: "xinghe", type: "API", phi: true, weight: 7.4 },
  { id: "jump-08", name: "xinghe-jump-08", tenantId: "xinghe", type: "堡垒机账号", phi: false, weight: 6.0 },
  { id: "genome-bkt", name: "Genome FASTQ Bucket", tenantId: "lab-b", type: "对象存储", phi: true, weight: 9.8 },
  { id: "id-graph", name: "集团身份图", tenantId: "hq", type: "IdP", phi: false, weight: 8.0 },
];

const DATA_SOURCE_CATALOG: McpServer[] = [
  { id: "hr-lifecycle", name: "HR组织架构及人员全生命周期流转状态库", vendor: "人事主数据", protocol: "MCP", status: "connected", scope: "在职/离职/借调 · 禁止证件号明文", callsToday: 86, kind: "source" },
  { id: "idp-directory", name: "身份目录", vendor: "IdP / IAM", protocol: "MCP", status: "connected", scope: "账号 / 组 / MFA / 在职状态 · 禁止证件号明文", callsToday: 0, kind: "source" },
  { id: "cmdb-topo", name: "CMDB核心网络拓扑与资产敏感级库", vendor: "配置管理", protocol: "MCP", status: "connected", scope: "拓扑 / 敏感级 / 权重 · 只读", callsToday: 188, kind: "source" },
  { id: "cspm-config", name: "云安全配置", vendor: "CSPM", protocol: "MCP", status: "connected", scope: "安全组 / 公网暴露 / 存储桶策略 · 只读", callsToday: 0, kind: "source" },
  { id: "change-itsm", name: "变更、安全发布与临时运维运维工单系统", vendor: "变更平台", protocol: "MCP", status: "connected", scope: "CHG / 发布窗 / 临时运维单", callsToday: 74, kind: "source" },
  { id: "ip-attr", name: "内网及物理地理位置 IP 属性地址段库 (VDI, NAT)", vendor: "IPAM", protocol: "MCP", status: "connected", scope: "VDI / NAT / 机房区位", callsToday: 203, kind: "source" },
  { id: "net-flow", name: "网络基础设施流量与防火墙出入向 Flow 数据", vendor: "流量采集", protocol: "MCP", status: "connected", scope: "FW 出入向 · 采样 Flow · 禁止 payload", callsToday: 641, kind: "source" },
  { id: "code-audit", name: "代码托管库 (GitLab, GitHub Enterprise) 操作审计日志", vendor: "GitLab", protocol: "MCP", status: "connected", scope: "push / token / member · 无源码正文", callsToday: 58, kind: "source" },
  { id: "apt", name: "APT", vendor: "云隙", protocol: "MCP", status: "connected", scope: "syslog ~ 分隔 · 禁止响应体", callsToday: 19, kind: "source" },
  { id: "tip-intel", name: "威胁情报", vendor: "情报平台", protocol: "MCP", status: "connected", scope: "IOC IP / 域名 / 文件哈希 · 无样本正文", callsToday: 0, kind: "source" },
  { id: "nginx", name: "Nginx日志", vendor: "接入层", protocol: "MCP", status: "connected", scope: "access / error · 字段最小化", callsToday: 904, kind: "source" },
  { id: "nic-flow", name: "主机网卡流量", vendor: "主机监控", protocol: "MCP", status: "connected", scope: "NIC 字节/会话 · 无镜像全文", callsToday: 512, kind: "source" },
  { id: "ndr", name: "NDR告警日志", vendor: "NDR", protocol: "MCP", status: "connected", scope: "横向移动 / 隧道告警", callsToday: 147, kind: "source" },
  { id: "edr", name: "EDR", vendor: "EDR", protocol: "MCP", status: "connected", scope: "进程 / 文件 / 登录 · 禁止内存 dump", callsToday: 276, kind: "source" },
  { id: "auth-gw", name: "安全认证网关", vendor: "认证网关", protocol: "MCP", status: "connected", scope: "STS / MFA / 会话签发", callsToday: 331, kind: "source" },
  { id: "dsg-ops", name: "数据安全网关-运维网关", vendor: "数据安全", protocol: "MCP", status: "connected", scope: "运维通道审计 · 无对象正文", callsToday: 129, kind: "source" },
  { id: "dsg-collect", name: "数据安全网关-采集流转", vendor: "数据安全", protocol: "MCP", status: "connected", scope: "采集审计元数据 · 禁止像素/_raw", callsToday: 412, kind: "source" },
  { id: "das-sql", name: "数据库审计平台 (DAS / DBAudit) 详细 SQL 行级日志", vendor: "数据库审计", protocol: "MCP", status: "connected", scope: "SQL 行级 · 结果集截断", callsToday: 388, kind: "source" },
  { id: "linux-audit", name: "Linux安全审计日志 (Security Log)", vendor: "主机审计", protocol: "MCP", status: "connected", scope: "auditd / sudo / sshd", callsToday: 255, kind: "source" },
  { id: "zt-access", name: "零信任接入", vendor: "准入网关", protocol: "MCP", status: "connected", scope: "设备可信 / 访问策略命中", callsToday: 214, kind: "source" },
  { id: "dsg-internal", name: "数据安全网关—内部流转", vendor: "数据安全", protocol: "MCP", status: "connected", scope: "内部流转审计 · 字段最小化", callsToday: 167, kind: "source" },
  { id: "gauss-cn", name: "高斯数据库审计CN日志", vendor: "高斯", protocol: "MCP", status: "connected", scope: "GaussDB CN 审计 · 无全量行", callsToday: 98, kind: "source" },
  { id: "upload-api", name: "数据上传API", vendor: "数据交换", protocol: "MCP", status: "connected", scope: "上传批次 / 课题号 / 计数", callsToday: 73, kind: "source" },
  { id: "vpn", name: "VPN日志", vendor: "VPN", protocol: "MCP", status: "connected", scope: "拨入 / 源 IP / 会话时长", callsToday: 184, kind: "source" },
  { id: "bastion", name: "堡垒机日志", vendor: "堡垒机", protocol: "MCP", status: "connected", scope: "跳板登录 / 命令摘要", callsToday: 121, kind: "source" },
];

export const DATA_SOURCES: McpServer[] = DATA_SOURCE_CATALOG.map((source) => ({
  ...source,
  status: source.id === "linux-audit" ? "dev" : "reserved",
  callsToday: source.id === "linux-audit" ? 5 : 0,
}));

const CONTROL_MCP_CATALOG: McpServer[] = [
  { id: "chatops-dingtalk", name: "钉钉 ChatOps", vendor: "DingTalk", protocol: "MCP", status: "connected", scope: "指定负责人确认，禁止群发 PHI", callsToday: 36, kind: "control" },
  { id: "jira-itsm", name: "Jira ITSM", vendor: "Atlassian", protocol: "MCP", status: "connected", scope: "HDG 项目结构化事件", callsToday: 22, kind: "control" },
  { id: "policy-engine", name: "Policy engine", vendor: "OmniBrain", protocol: "MCP", status: "connected", scope: "字段最小化 · 高危工具门闩", callsToday: 94, kind: "control" },
  { id: "usage-meter", name: "Usage meter", vendor: "OmniBrain", protocol: "MCP", status: "connected", scope: "按调查任务计量 Token / MCP 次数", callsToday: 1402, kind: "control" },
  { id: "case-memory", name: "Case memory", vendor: "OmniBrain", protocol: "MCP", status: "connected", scope: "调查句柄与 Reasoning Path", callsToday: 61, kind: "control" },
  { id: "firewall-control", name: "防火墙控制 MCP", vendor: "线下防火墙平台", protocol: "MCP", status: "connected", scope: "IP 封禁 / 网段隔离 · 高危动作须批准、带 TTL 与回滚", callsToday: 18, kind: "control" },
  { id: "edr-control", name: "EDR 控制 MCP", vendor: "线下 EDR 平台", protocol: "MCP", status: "connected", scope: "主机/文件隔离、SSH 基线、账号临时保护与策略加固", callsToday: 27, kind: "control" },
];

export const CONTROL_MCP: McpServer[] = CONTROL_MCP_CATALOG.map((server) => ({
  ...server,
  status: server.id === "firewall-control" || server.id === "edr-control" ? "dev" : "reserved",
  callsToday: 0,
}));

export const MCP_SERVERS: McpServer[] = [...DATA_SOURCES, ...CONTROL_MCP];

function controlTools(id: string): string[] {
  if (id === "chatops-dingtalk") return ["chatops.ping"];
  if (id === "jira-itsm") return ["jira.create", "ticket.get"];
  if (id === "policy-engine") return ["policy.eval", "field.minimize"];
  if (id === "usage-meter") return ["usage.meter"];
  if (id === "case-memory") return ["case.read", "memory.append"];
  if (id === "firewall-control") return ["firewall.block_ip", "firewall.isolate_network", "firewall.rollback", "action.status"];
  if (id === "edr-control") return ["edr.ssh_baseline.get", "edr.host.isolate", "edr.file.quarantine", "edr.account.remote_login.disable_temp", "edr.ssh_hardening.apply", "edr.rollback", "action.status"];
  return ["invoke"];
}

function forbidFromScope(scope: string): string[] {
  const extra = ["_raw"];
  if (/像素|PHI|证件|身份证/.test(scope)) extra.push("PHI", "pixel");
  if (scope.includes("payload")) extra.push("payload");
  if (scope.includes("内存")) extra.push("memory.dump");
  if (scope.includes("源码")) extra.push("blob");
  if (scope.includes("对象正文")) extra.push("object.body");
  return [...new Set(extra)];
}

export function mcpSeed(s: McpServer): McpBind {
  const agents = AGENTS.filter((a) => a.mcp.includes(s.id)).map((a) => a.id);
  return {
    id: s.id,
    enabled: s.status === "connected" || s.status === "dev",
    endpoint: `https://mcp-gw.internal/v1/${s.id}`,
    transport: s.kind === "control" ? "HTTP" : "SSE",
    auth: "MCP token",
    credentialRef: `vault://soc/mcp/${s.id}/token`,
    timeoutMs: s.kind === "control" ? 4000 : 8000,
    qps: Math.max(5, Math.round(s.callsToday / 40) * 5 || 10),
    // Same names the pipeline and guardrails use; a tool must be callable by its listed name.
    tools: s.kind === "control" ? controlTools(s.id) : ["mcp.search", "mcp.schema", "mcp.count"],
    forbid: forbidFromScope(s.scope),
    agents,
    connection:
      s.status === "dev"
        ? { state: "reserved", message: "嵌入式开发适配器可用，真实 MCP 网关待配置", adapter: "embedded-dev" }
        : s.id === "idp-directory" || s.id === "cspm-config" || s.id === "tip-intel"
          ? { state: "reserved", message: "已有查询契约与样例，生产源待对接", adapter: "schema-sample" }
          : { state: "untested", message: "尚未执行连接测试" },
  };
}

export const MCP_SEED: Record<string, McpBind> = Object.fromEntries(MCP_SERVERS.map((s) => [s.id, mcpSeed(s)]));

export const CHANNEL_LABEL: Record<NotifyChannel, string> = {
  dingtalk: "钉钉",
  email: "邮件",
  sms: "短信",
  webhook: "Webhook",
};

export const PUSH_SEED: PushItem[] = [
  { ts: "03:17:51", kind: "alert", channel: "钉钉", title: "严重 · INC-2026-0918 跨区读取 PACS", ok: true },
  { ts: "03:18:04", kind: "ticket", channel: "Jira HDG-8821", title: "HDG-8821 星河开发账号跨区调取", ok: true },
  { ts: "03:21:12", kind: "alert", channel: "邮件", title: "高危 · INC-2026-0914 FHIR 批量导出", ok: true },
  { ts: "08:12:09", kind: "alert", channel: "钉钉", title: "中 · INC-2026-0902 跳板登录确认", ok: true },
];

export const TASK_TOKEN_SEED: Record<string, number> = {
  "INC-2026-0918": 0,
  "INC-2026-0914": 0,
  "INC-2026-0907": 0,
  "INC-2026-0902": 1840,
  ...THREAT_TOKEN_SEED,
};

export function sourceById(id: string) {
  return MCP_SERVERS.find((s) => s.id === id);
}

const CORE_CASES: CaseRecord[] = [
  {
    id: "INC-2026-0918",
    title: "星河开发账号跨区调取实验 A 的 PACS 影像日志",
    why: "开发方账号 wx_dev_08 在 03:17 从华东 VPC 连续 GET 华北 PACS studies。系统已完成证据链，缺的是负责人确认：是工单授权，还是凭证被盗。",
    family: "越权访问",
    severity: "critical",
    status: "queued",
    nextStatus: "awaiting_chatops",
    tenantFrom: "xinghe",
    tenantTo: "lab-a",
    actor: "wx_dev_08 / 赵衡",
    asset: "PACS Archive cn-north",
    receivedAt: "03:17:44",
    waitMin: 11,
    alertCount: 37,
    confidence: 0,
    mitre: [],
    mitreAfter: [
      { tactic: "Collection", technique: "Data from Cloud Storage", id: "T1530" },
      { tactic: "Initial Access", technique: "Valid Accounts", id: "T1078" },
      { tactic: "Exfiltration", technique: "Automated Exfiltration", id: "T1020" },
    ],
    ocsf: "未知原始日志 · 待分类映射",
    ocsfAfter: "Data Security Finding · Read",
    wait: "已等 11 分钟",
  },
  {
    id: "INC-2026-0914",
    title: "实验 B 非工作时间批量导出 FHIR Patient",
    why: "22:40–23:08 以服务账号 genome-etl 拉取 1,204 条 Patient 资源。资产权重 9.8，但查询带有已审批的科研课题号。",
    family: "数据渗漏",
    severity: "high",
    status: "queued",
    nextStatus: "awaiting_chatops",
    tenantFrom: "lab-b",
    tenantTo: "lab-b",
    actor: "genome-etl",
    asset: "Genome FASTQ Bucket",
    receivedAt: "22:41:02",
    waitMin: 26,
    alertCount: 12,
    confidence: 0,
    mitre: [],
    ocsf: "Application Activity · 待验证",
    wait: "已等 26 分钟",
  },
  {
    id: "INC-2026-0907",
    title: "云脉互联网医院出现未登记的冷门应用日志",
    why: "新上线的问诊插件把患者身份证号写进明文 String。Ingest Agent 已动态生成临时 Schema，未丢日志。",
    family: "数据渗漏",
    severity: "medium",
    status: "queued",
    nextStatus: "awaiting_containment",
    tenantFrom: "yunmai",
    tenantTo: "yunmai",
    actor: "plugin-consult-v0.3",
    asset: "EMR FHIR API",
    receivedAt: "09:04:18",
    waitMin: 33,
    alertCount: 4,
    confidence: 0,
    mitre: [],
    ocsf: "待 OCSF 归一",
    wait: "解析完成 · 待叙事",
  },
  {
    id: "INC-2026-0902",
    title: "值班跳板机登录被标为异常地理位置",
    why: "值班账号从办公出口登录 xinghe-jump-08。UEBA 触发，ChatOps 已由本人确认。",
    family: "登录认证",
    severity: "low",
    status: "closed_authorized",
    nextStatus: "closed_authorized",
    tenantFrom: "hq",
    tenantTo: "xinghe",
    actor: "analyst / on-call",
    asset: "xinghe-jump-08",
    receivedAt: "08:12:01",
    waitMin: 0,
    alertCount: 1,
    confidence: 0.97,
    mitre: [{ tactic: "Initial Access", technique: "Valid Accounts", id: "T1078" }],
    ocsf: "Authentication · Success",
    wait: "ChatOps 确认 · 已关闭",
  },
];

export const CASES: CaseRecord[] = [sshBruteSeedCase(), ...CORE_CASES, ...THREAT_CASES];

export const AUTO_CLOSED = [
  { t: "外部扫描 HIS 登录页失败 × 2,418", d: "DET-NOISE-SCAN 自动关闭 · 未形成事件" },
  { t: "WAF 拦截 SQL 注入失败 × 611", d: "攻击未成功，禁止升事件" },
  { t: "重复 DICOM C-ECHO 探活 × 1,903", d: "PACS 健康检查白名单" },
  { t: "异常登录失败（无一次成功）", d: "INC-2026-1115 自动关闭" },
];

export const EVIDENCE: Record<string, Evidence[]> = {
  "INC-2026-0918": [
    {
      id: "ev-1",
      source: "dsg-collect",
      queryLang: "ES-DSL",
      query: `{
  "query": {
    "bool": {
      "filter": [
        { "term": { "event.dataset": "pacs.audit" } },
        { "term": { "source.user": "wx_dev_08" } },
        { "range": { "@timestamp": { "gte": "2026-09-20T03:10:00Z" } } }
      ]
    }
  },
  "_source": ["@timestamp","source.ip","http.method","url.path","network.region","user.id"]
}`,
      hits: 37,
      snippet: "03:17:44 GET /pacs/studies/1.2.840.113619.2.55.3…  src=10.12.8.44  east→north  user=wx_dev_08",
      minimized: ["patient_id 已哈希", "影像像素未取回", "仅审计元数据"],
    },
    {
      id: "ev-2",
      source: "auth-gw",
      queryLang: "SPL",
      query: `index=xinghe_app sourcetype=his:core user=wx_dev_08 earliest=-2h
| stats count values(uri) as uris dc(dest) as dests by src
| where dests>1`,
      hits: 9,
      snippet: "his-core 在 03:16 换发短时 STS Token，audience=pacs.laba.internal，无关联变更单 CHG-*",
      minimized: ["请求体丢弃", "会话 cookie 未持久化"],
    },
    {
      id: "ev-3",
      source: "zt-access",
      queryLang: "KQL",
      query: `SigninLogs
| where UserPrincipalName == "zhao.heng@xinghe.vendor"
| where TimeGenerated > ago(6h)
| project TimeGenerated, IPAddress, Location, AppDisplayName, ResultType`,
      hits: 3,
      snippet: "02:58 登录成功 · IP 10.12.8.44 · 无 MFA 步升 · 设备未登记为实验 A 工作站",
      minimized: ["条件访问细节截断为结果码"],
    },
  ],
  "INC-2026-0914": [
    {
      id: "ev-b1",
      source: "upload-api",
      queryLang: "ES-DSL",
      query: `{ "query": { "term": { "client.id": "genome-etl" } } }`,
      hits: 1204,
      snippet: "课题 IRB-2026-044 批件有效至 2026-12-31，导出窗口与批件一致",
      minimized: ["Patient 资源仅计数量，未取回 identifer"],
    },
  ],
  "INC-2026-0907": [
    {
      id: "ev-c1",
      source: "nginx",
      queryLang: "SPL",
      query: `index=yunmai_app sourcetype=plugin:consult`,
      hits: 4,
      snippet: "字段 pid 被 NER 识别为居民身份证号 · 已动态映射 ocsf.pii.national_id",
      minimized: ["演示环境已脱敏为 3301***********2183"],
    },
  ],
  ...THREAT_EVIDENCE,
};

export const RAW_UNKNOWN_LOG = `2026-09-20 03:17:44 [HIS-CORE] user=wx_dev_08 action=GET uri=/pacs/studies/1.2.840.113619.2.55.3.283117376.16.1464935153.185 pid=33010219900812**** src=10.12.8.44 dst=pacs.laba.internal region=cn-east->cn-north ua=python-requests/2.32 token=sts-8f22a`;

export const OCSF_MAP = [
  { raw: "user", ocsf: "actor.user.name", note: "开发方账号，非医务人员" },
  { raw: "pid", ocsf: "unmapped.pii.national_id", note: "身份证号 · NER 命中 · 立即哈希" },
  { raw: "src", ocsf: "src_endpoint.ip", note: "星河 VPC 网段 10.12.8.0/24" },
  { raw: "dst", ocsf: "dst_endpoint.hostname", note: "实验 A PACS 网关" },
  { raw: "region", ocsf: "unmapped.cross_region", note: "east→north 跨区，触发边界权重" },
  { raw: "uri", ocsf: "http_request.url.path", note: "DICOM Study Instance UID" },
  { raw: "token", ocsf: "actor.session.uid", note: "短时 STS，无变更单绑定" },
];

export const DETECTIONS: DetectionRule[] = [
  ...STATIC_PIPELINE_RULES,
  {
    id: "DET-PACS-XREGION-001",
    name: "跨租户跨区读取 PACS 审计",
    version: "v1.4.2",
    status: "prod",
    coverage: "T1530 / T1078 / T1020",
    tests: "12 passed · 0 flaky",
    owner: "detection-eng",
    prompt: `厂商账号跨区读取实验 A 的 PACS 审计。
条件：actor 属 vendor 租户，目标是 lab-a，region_from ≠ region_to，近 4 小时无 CHG 变更单。
动作：critical；ChatOps 确认后再吊销。
MITRE：T1530 / T1078 / T1020。`,
    code: `def detect(event, graph, tenant):
    """Vendor account reading PACS audit across region."""
    if event.dataset != "pacs.audit":
        return None
    src = graph.tenant_of(event.actor)
    dst = graph.tenant_of(event.asset)
    if src.kind != "vendor" or dst.id != "lab-a":
        return None
    if event.region_from == event.region_to:
        return None
    if graph.has_live_change(event.actor, window="4h"):
        return None
    return Finding(
        severity="critical",
        mitre=["T1530", "T1078", "T1020"],
        reason="vendor_cross_region_pacs",
        contain="chatops_then_revoke",
    )
`,
  },
  {
    id: "DET-FHIR-BULK-014",
    name: "基因组租户非窗口 FHIR 导出",
    version: "v0.9.1",
    status: "canary",
    coverage: "T1530",
    tests: "7 passed · 1 skip",
    owner: "lab-b-sec",
    prompt: `基因组租户批量导出 FHIR Patient。
条件：app=fhir，resource=Patient，count≥200。
IRB 窗口内：medium（irb_window_ok）；窗口外：high（bulk_export_no_irb）。`,
    code: `def detect(event, graph, tenant):
    if event.app != "fhir" or event.resource != "Patient":
        return None
    if event.count < 200:
        return None
    irb = graph.irb_for(event.client)
    if irb and irb.window.contains(event.time):
        return Finding(severity="medium", reason="irb_window_ok")
    return Finding(severity="high", reason="bulk_export_no_irb")
`,
  },
  {
    id: "DET-NOISE-SCAN",
    name: "试探扫描",
    version: "v3.0.0",
    status: "prod",
    coverage: "noise",
    tests: "24 passed",
    owner: "soc-platform",
    windowSec: 30,
    prompt: `失败的扫描、注入探测、DICOM 探活是试探性攻击，要生成事件并告警。
单条日志 category 属于 scan / injection_fail / dicom_echo 且失败时出告警。
同一来源、同一目标收成一条事件。已经成功的访问不走这条规则。`,
    code: `def detect(event, graph, tenant):
    if event.is_success:
        return None
    if event.category in {"scan", "injection_fail", "dicom_echo"}:
        return Finding(severity="medium", reason="probe_attempt")
    return None
`,
  },
  ...THREAT_DETECTIONS,
  ...HOST_DETECTIONS,
  ...CATALOG_DETECTIONS,
];

export const TOKEN_DETECTIONS: DetectionRule[] = [
  {
    id: "DET-TOKEN-DAY-QUOTA",
    name: "日 Token 配额将尽 / 已满",
    version: "v1.0.0",
    status: "prod",
    coverage: "用量 / 成本",
    tests: "6 passed",
    owner: "soc-platform",
    prompt: `日 Token 消耗对照配额。
达到预警比例：high，提醒值班。
达到或超过 100%：critical，建议硬停止新调查，避免算力被拉爆。`,
    code: `def detect(event, meter, quota):
    if event.kind != "usage.token_day":
        return None
    pct = meter.token_day / max(quota.token_day, 1)
    if pct >= 1:
        return Finding(severity="critical", reason="token_day_exhausted")
    if pct >= quota.warn_pct:
        return Finding(severity="high", reason="token_day_warn")
    return None
`,
  },
  {
    id: "DET-TOKEN-TASK-BURN",
    name: "单调查任务 Token 异常燃烧",
    version: "v1.0.0",
    status: "prod",
    coverage: "用量 / 成本",
    tests: "5 passed",
    owner: "soc-platform",
    prompt: `单任务 Token 超过任务上限，或相对同族任务中位的 8 倍离群。
防止循环取证、提示词被撑爆把日预算一次烧光。`,
    code: `def detect(event, meter, ueba):
    if event.kind != "usage.task":
        return None
    if event.tokens >= meter.token_task_cap:
        return Finding(severity="critical", reason="task_quota_burn")
    if ueba.zscore(event.task, "tokens") > 8:
        return Finding(severity="high", reason="task_token_outlier")
    return None
`,
  },
  {
    id: "DET-COST-SPIKE",
    name: "日成本超预算 / MCP 突增",
    version: "v1.0.0",
    status: "prod",
    coverage: "用量 / 成本",
    tests: "6 passed",
    owner: "soc-platform",
    prompt: `日模型成本对照人民币预算；MCP 调用对照日上限。
超预警：high 推送。超 100%：critical，与硬停止联动，避免天价账单。`,
    code: `def detect(event, meter, quota):
    if event.kind not in {"usage.cost_day", "usage.mcp_day"}:
        return None
    used, cap = (meter.yuan_day, quota.yuan_day) if event.kind == "usage.cost_day" else (meter.mcp_day, quota.mcp_day)
    pct = used / max(cap, 1e-6)
    if pct >= 1:
        return Finding(severity="critical", reason="budget_exhausted")
    if pct >= quota.warn_pct:
        return Finding(severity="high", reason="budget_warn")
    return None
`,
  },
];

DETECTIONS.push(...TOKEN_DETECTIONS);

export const USAGE_RULE_IDS = TOKEN_DETECTIONS.map((d) => d.id);

export const USAGE_RULE_BY_KIND: Record<"token" | "yuan" | "task" | "mcp", string> = {
  token: "DET-TOKEN-DAY-QUOTA",
  yuan: "DET-COST-SPIKE",
  task: "DET-TOKEN-TASK-BURN",
  mcp: "DET-COST-SPIKE",
};

export const QUOTA_DEFAULT: UsageQuota = {
  tokenDay: 50000,
  yuanDay: 8,
  tokenTask: 20000,
  mcpDay: 4000,
  warnPct: 80,
  hardStop: true,
  alert: true,
  fired: {},
};

export const DAC_PROMPT_TEMPLATES: { id: string; label: string; ruleId: string; prompt: string }[] = [
  {
    id: "xregion",
    label: "跨租户读取",
    ruleId: "DET-PACS-XREGION-001",
    prompt: "开发方或厂商账号跨租户、跨区读实验室数据。无变更窗口则 critical，先 ChatOps 再遏制。",
  },
  {
    id: "bulk",
    label: "批量导出",
    ruleId: "DET-FHIR-BULK-014",
    prompt: "短时间大量导出 Patient / 基因组资源。有 IRB 窗口降为 medium，否则 high。",
  },
  {
    id: "noise",
    label: "试探扫描",
    ruleId: "DET-NOISE-SCAN",
    prompt: "失败的扫描、注入探测、DICOM 探活生成事件并告警。同一来源、同一目标收成一条。成功访问不命中。",
  },
  ...THREAT_TEMPLATES,
  { id: "tokenday", label: "日配额", ruleId: "DET-TOKEN-DAY-QUOTA", prompt: "日 Token 到预警比例 high，满额 critical 并建议停止新调查。" },
  { id: "taskburn", label: "任务燃烧", ruleId: "DET-TOKEN-TASK-BURN", prompt: "单任务超 Token 上限或相对同族 8 倍离群，防止一次调查烧光日预算。" },
  { id: "costspike", label: "成本暴涨", ruleId: "DET-COST-SPIKE", prompt: "日成本或 MCP 超预算预警/满额，与硬停止联动避免天价账单。" },
];

const PACS_RULE_HISTORY = [
  { ver: "v1.4.2", when: "2026-09-18", what: "排除带 CHG- 变更单的跨区读取", tests: "12/12" },
  { ver: "v1.4.1", when: "2026-09-12", what: "加入 STS audience 校验", tests: "11/11" },
  { ver: "v1.3.0", when: "2026-08-29", what: "误报：PACS 备份账号被回滚", tests: "fail → rollback" },
];

/** Baseline version log per rule; later saves append in app state. */
export function seedRuleHistory() {
  return Object.fromEntries(
    DETECTIONS.map((d) => [
      d.id,
      d.id === "DET-PACS-XREGION-001"
        ? PACS_RULE_HISTORY
        : [{ ver: d.version, when: "2026-09-18", what: "规则入库", tests: d.tests }],
    ]),
  ) as Record<string, { ver: string; when: string; what: string; tests: string }[]>;
}

export const AUDIT_SEED: AuditEntry[] = [
  { ts: "08:12:09", actor: "Agent F", action: "chatops.send", tenant: "hq", tokens: 420, detail: "向值班员确认跳板机登录" },
  { ts: "08:12:41", actor: "Analyst", action: "chatops.reply", tenant: "hq", tokens: 0, detail: "确认本人 · 关闭 INC-2026-0902" },
  { ts: "09:04:22", actor: "Ingest", action: "schema.infer", tenant: "yunmai", tokens: 1860, detail: "未知插件日志动态映射 OCSF" },
  { ts: "09:05:01", actor: "Agent A", action: "classify", tenant: "yunmai", tokens: 640, detail: "PII NER · national_id" },
];

export const KPIS = {
  slaMinutes: 15,
  noiseAlerts: 4932,
  // Keep day seed in warn band (~72%) so duty board shows pressure, but leave
  // headroom for several fresh denoise investigations before day hard-stop.
  tokenToday: 36000,
  mcpCalls: 3100,
  indices: 621,
};

export type DutyRange = "day" | "week" | "month";

/** Demo calendar date for duty-board series (receivedAt is clock-only). */
export const DUTY_TODAY = "2026-09-20";

export const DUTY_RANGE_META: Record<
  DutyRange,
  { label: string; prevLabel: string; days: number; tokenLabel: string; autoLabel: string }
> = {
  day: { label: "日", prevLabel: "昨日", days: 1, tokenLabel: "今日 Token", autoLabel: "今日自动关闭" },
  week: { label: "周", prevLabel: "前 7 日", days: 7, tokenLabel: "近 7 日 Token", autoLabel: "近 7 日自动关闭" },
  month: { label: "月", prevLabel: "前 30 日", days: 30, tokenLabel: "近 30 日 Token", autoLabel: "近 30 日自动关闭" },
};

/** Deterministic seed so the history is stable across reloads. */
function lcg(seed: number) {
  let s = seed;
  return () => {
    s = (s * 1103515245 + 12345) % 2147483648;
    return s / 2147483648;
  };
}

/**
 * Closed-book rollups for the 60 days before DUTY_TODAY. Today is not in here —
 * `dutyFlow` computes today from live cases so the day view stays real.
 */
export const DAILY_HISTORY: DayRollup[] = (() => {
  const rnd = lcg(20260920);
  const [y, mo, d] = DUTY_TODAY.split("-").map(Number);
  const rows: DayRollup[] = [];
  for (let back = 60; back >= 1; back--) {
    const dt = new Date(y, mo - 1, d - back);
    const iso = `${dt.getFullYear()}-${String(dt.getMonth() + 1).padStart(2, "0")}-${String(dt.getDate()).padStart(2, "0")}`;
    const weekend = dt.getDay() === 0 || dt.getDay() === 6;
    const load = weekend ? 0.55 : 1;
    const incidents = Math.round((34 + rnd() * 22) * load);
    const critical = Math.round(incidents * (0.1 + rnd() * 0.07));
    const high = Math.round(incidents * (0.36 + rnd() * 0.1));
    const medium = Math.round(incidents * (0.24 + rnd() * 0.08));
    const low = Math.max(0, incidents - critical - high - medium);
    const autoClosed = Math.round((58 + rnd() * 46) * load);
    rows.push({
      date: iso,
      incidents,
      alerts: Math.round(incidents * (230 + rnd() * 120)),
      autoClosed,
      critical,
      high,
      medium,
      low,
      medianSec: Math.round(96 + rnd() * 64),
      ackSec: Math.round(180 + rnd() * 180),
      mttrSec: Math.round(780 + rnd() * 540),
      tokens: Math.round((38000 + rnd() * 21000) * load),
    });
  }
  return rows;
})();

export function tenantById(id: string) {
  return TENANTS.find((t) => t.id === id);
}

export { CASE_FAMILIES } from "./threatCases";
export const HERO = "INC-2026-0918";

export const CASE_WORKSPACES: Record<string, CaseWorkspace> = {
  "INC-2026-0918": {
    summaryPending: [
      "开发方账号 wx_dev_08 于 03:17 从华东 VPC 连续 GET 华北 PACS studies。",
      "已聚并 37 条跨区读取、STS 换发与身份登录，六岗调查尚未启动。",
      "缺的是负责人确认：是工单授权，还是凭证被盗。",
      "首条告警 03:17:44，已等待 11 分钟。",
    ],
    summaryDone: [
      "未知格式告警已映射为 Data Security Finding · Read。",
      "MITRE：T1530 云存储取数 / T1078 合法账号 / T1020 自动外传。",
      "03:16 HIS-CORE 签发短时 STS；03:17 该凭证在华北 PACS 连续读取 37 条 study 审计。",
      "设备未登记为实验 A 工作站，4 小时内无 CHG 变更单。",
      "建议 ChatOps 触达星河负责人；否认则吊销凭证并 VPC 阻断。",
    ],
    entities: [
      { id: "human", kind: "actor", label: "zhao.heng", sub: "身份 IOC · 星河", severity: "high" },
      { id: "actor", kind: "actor", label: "wx_dev_08", sub: "开发账号", severity: "high" },
      { id: "host", kind: "host", label: "xinghe-jump-08", sub: "HIS-CORE / 堡垒" },
      { id: "pacs", kind: "asset", label: "PACS Archive", sub: "cn-north · PHI", severity: "critical" },
      { id: "sts", kind: "session", label: "sts-8f22a", sub: "audience=pacs.laba", severity: "high" },
      { id: "dest", kind: "dest", label: "10.12.8.44", sub: "源 IP · IOC", severity: "high" },
    ],
    chatops: {
      to: "周晏 · 星河",
      body: "系统检测到账号 wx_dev_08 正在跨区调取实验 A 的 PACS 医疗影像日志。是否为您本人授权？",
    },
    contain: ["吊销 STS token sts-8f22a", "实验 A 边界拒绝 10.12.8.44", "Jira HDG-8821 进入遏制中"],
    issues: [
      {
        id: "iss-pacs",
        title: "跨区 PACS GET /studies",
        detail: "连续 37 次读取 study 审计。zhao.heng / wx_dev_08 GET /pacs/studies/1.2.840… src=10.12.8.44 east→north，无变更单。",
        at: "03:17:44",
        severity: "critical",
        entities: ["zhao.heng", "wx_dev_08", "10.12.8.44"],
      },
      {
        id: "iss-sts",
        title: "短时 STS 换发",
        detail: "his-core 在 03:16 为 zhao.heng / wx_dev_08 换发 sts-8f22a，audience=pacs.laba.internal，无关联 CHG-*。",
        at: "03:16:08",
        severity: "high",
        entities: ["zhao.heng", "wx_dev_08", "sts-8f22a"],
      },
      {
        id: "iss-id",
        title: "身份登录无 MFA 步升",
        detail: "02:58 zhao.heng 零信任登录成功。源 IP 10.12.8.44，设备未登记为实验 A 工作站。",
        at: "02:58:11",
        severity: "medium",
        entities: ["zhao.heng", "10.12.8.44"],
      },
    ],
    inventory: {
      users: ["zhao.heng", "wx_dev_08"],
      hosts: ["xinghe-jump-08", "HIS-CORE"],
      artifacts: ["sts-8f22a", "DICOM Study UID"],
      ips: ["10.12.8.44"],
    },
  },
  "INC-2026-0914": {
    summaryPending: [
      "服务账号 genome-etl 于 22:40–23:08 拉取 1,204 条 FHIR Patient。",
      "资产权重 9.8，查询带已审批课题号 IRB-2026-044。",
      "待六岗核验窗口是否覆盖本次导出。",
    ],
    summaryDone: [
      "OCSF Application Activity · T1530。非工作时间但批件有效。",
      "仅打开数据上传 API 与高斯审计，未扫全目录。",
      "标签：可疑。建议 ChatOps 课题 PI，而不是直接封禁 ETL。",
    ],
    entities: [
      { id: "actor", kind: "actor", label: "genome-etl", sub: "服务账号", severity: "high" },
      { id: "host", kind: "host", label: "fhir-export", sub: "实验 B" },
      { id: "asset", kind: "asset", label: "FASTQ Bucket", sub: "PHI · 9.8", severity: "high" },
      { id: "session", kind: "session", label: "IRB-2026-044", sub: "批件至 12-31" },
      { id: "dest", kind: "dest", label: "Patient ×1204", sub: "FHIR export" },
    ],
    issues: [
      {
        id: "iss-fhir",
        title: "非窗口 FHIR Patient 批量导出",
        detail: "22:40–23:08 以 genome-etl 拉取 1,204 条 Patient 资源。",
        at: "22:41:02",
        severity: "high",
        entities: ["genome-etl", "fhir"],
      },
      {
        id: "iss-irb",
        title: "课题批件窗口核对",
        detail: "IRB-2026-044 批件有效至 2026-12-31，导出窗口与批件一致。",
        at: "22:41:18",
        severity: "medium",
        entities: ["IRB-2026-044"],
      },
    ],
    inventory: {
      users: ["genome-etl"],
      hosts: ["fhir-export"],
      artifacts: ["IRB-2026-044"],
      ips: [],
    },
  },
  "INC-2026-0907": {
    summaryPending: [
      "云脉问诊插件把患者身份证号写入明文 String。",
      "Ingest 已动态生成临时 Schema，未丢日志。",
      "待叙事与工单，确认是否下线插件。",
    ],
    summaryDone: [
      "动态 Schema：pid → pii.national_id。未丢事件。",
      "明文身份证号。标签：恶意（数据暴露）。",
      "建议下线 plugin-consult-v0.3 并轮换相关密钥。无跨租户。",
    ],
    entities: [
      { id: "actor", kind: "actor", label: "plugin-consult", sub: "v0.3", severity: "high" },
      { id: "host", kind: "host", label: "yunmai-nginx", sub: "接入层" },
      { id: "asset", kind: "asset", label: "EMR FHIR API", sub: "互联网医院", severity: "medium" },
      { id: "session", kind: "session", label: "pid 字段", sub: "national_id" },
      { id: "dest", kind: "dest", label: "应用日志", sub: "明文证件号", severity: "high" },
    ],
    issues: [
      {
        id: "iss-pii",
        title: "插件日志写入明文身份证号",
        detail: "字段 pid 被 NER 识别为居民身份证号，已动态映射 ocsf.pii.national_id。",
        at: "09:04:18",
        severity: "medium",
        entities: ["plugin-consult-v0.3", "nginx"],
      },
    ],
    inventory: {
      users: [],
      hosts: ["yunmai-nginx"],
      artifacts: ["plugin-consult-v0.3"],
      ips: [],
    },
  },
  "INC-2026-0902": {
    summaryPending: [
      "值班账号从办公出口登录 xinghe-jump-08。",
      "UEBA 触发异常地理位置，ChatOps 已由本人确认。",
    ],
    summaryDone: [
      "Authentication · Success · T1078 Valid Accounts。",
      "值班员本人确认跳板登录，事件已关闭。",
    ],
    entities: [
      { id: "actor", kind: "actor", label: "analyst", sub: "on-call" },
      { id: "host", kind: "host", label: "xinghe-jump-08", sub: "堡垒机" },
      { id: "asset", kind: "asset", label: "办公出口", sub: "HQ" },
      { id: "session", kind: "session", label: "ChatOps", sub: "本人确认" },
      { id: "dest", kind: "dest", label: "跳板登录", sub: "已关闭" },
    ],
    issues: [
      {
        id: "iss-geo",
        title: "跳板机登录被标异常地理位置",
        detail: "值班账号从办公出口登录 xinghe-jump-08。UEBA 触发，本人已确认。",
        at: "08:12:01",
        severity: "low",
        entities: ["analyst", "xinghe-jump-08"],
      },
    ],
    inventory: {
      users: ["analyst"],
      hosts: ["xinghe-jump-08"],
      artifacts: [],
      ips: [],
    },
  },
  ...THREAT_WORKSPACES,
};

export function workspaceOf(caseId: string): CaseWorkspace {
  return (
    CASE_WORKSPACES[caseId] ?? {
      summaryPending: [],
      summaryDone: [],
      entities: [],
      issues: [],
      inventory: { users: [], hosts: [], artifacts: [], ips: [] },
    }
  );
}

export const PIPELINE: Record<string, PipelineEvent[]> = {
  "INC-2026-0918": [
    { delay: 280, agent: "A", kind: "start", text: "收到未知格式告警。无厂商解析器，无 CMEK 元数据。开始流式读取。" },
    { delay: 720, agent: "A", kind: "thought", text: "NER 将 pid 判定为居民身份证号，src 为 IPv4，uri 含 DICOM UID。生成临时 Schema，不写正则。" },
    { delay: 520, agent: "A", kind: "artifact", text: "OCSF class_uid = Data Security Finding · activity = Read" },
    { delay: 640, agent: "A", kind: "artifact", text: "MITRE 映射完成：T1530 Data from Cloud Storage / T1078 Valid Accounts / T1020 Automated Exfiltration" },
    { delay: 360, agent: "A", kind: "done", text: "分类完成。置信 0.84。交 Indexer 选库。", confidence: 0.84 },
    { delay: 400, agent: "B", kind: "start", text: "已接入数据源 22 个。按资产权重与调查意图选最小集合，禁止全目录扫描。" },
    { delay: 680, agent: "B", kind: "tool", tool: "index.rank", risk: "read", text: "MCP 目录检索完成。丢弃 APT、代码审计、主机 NIC 等 18 个无关源。" },
    { delay: 540, agent: "B", kind: "artifact", text: "选中 数据安全网关-采集流转、安全认证网关、零信任接入、CMDB核心网络拓扑与资产敏感级库。" },
    { delay: 420, agent: "B", kind: "done", text: "调查知识地图已写入第 2 层图记忆。越权边：开发 VPC → 实验 A PACS。" },
    { delay: 360, agent: "C", kind: "start", text: "将意图编译为原生查询。MCP 调用全量审计，原始日志不落本平台磁盘。" },
    {
      delay: 820,
      agent: "C",
      kind: "tool",
      tool: "mcp.search",
      risk: "read",
      queryLang: "ES-DSL",
      query: `{ "query": { "bool": { "filter": [
  { "term": { "source.user": "wx_dev_08" } },
  { "range": { "@timestamp": { "gte": "2026-09-20T03:10:00Z" } } }
]}}, "_source": ["@timestamp","source.ip","url.path","network.region"] }`,
      text: "mcp.search 数据安全网关-采集流转",
      evidenceId: "ev-1",
    },
    {
      delay: 760,
      agent: "C",
      kind: "tool",
      tool: "mcp.search",
      risk: "read",
      queryLang: "SPL",
      query: `index=xinghe_app user=wx_dev_08 earliest=-2h | stats dc(dest) as dests by src`,
      text: "mcp.search 安全认证网关",
      evidenceId: "ev-2",
    },
    {
      delay: 700,
      agent: "C",
      kind: "tool",
      tool: "mcp.search",
      risk: "read",
      queryLang: "KQL",
      query: `SigninLogs | where UserPrincipalName == "zhao.heng@xinghe.vendor" | where TimeGenerated > ago(6h)`,
      text: "mcp.search 零信任接入",
      evidenceId: "ev-3",
    },
    { delay: 380, agent: "C", kind: "done", text: "37 + 9 + 3 条证据。字段最小化：patient_id 哈希，像素流未取。" },
    { delay: 420, agent: "D", kind: "start", text: "交叉验证：身份、变更单、网络边界、合规权重。" },
    { delay: 640, agent: "D", kind: "thought", text: "PACS 资产权重 9.6。合同附录 D：开发方不得在无工单下降域读取影像审计。" },
    { delay: 580, agent: "D", kind: "artifact", text: "CMDB + 变更单：4 小时内无 CHG-*。认证网关 STS audience=pacs.laba.internal。零信任：设备未登记，MFA 未步升。" },
    { delay: 480, agent: "D", kind: "done", text: "裁决：恶意。个保法 + HIPAA + 等保三级越权。置信 0.91。", verdict: "malicious", confidence: 0.91 },
    { delay: 360, agent: "E", kind: "start", text: "Jev 裁决模型接入。只陈述证据，不猜测动机，不调用遏制工具。" },
    { delay: 1100, agent: "E", kind: "artifact", text: "03:16 星河 HIS-CORE 为 wx_dev_08 签发短时 STS；03:17 该凭证在华北 PACS 连续读取 37 条 study 审计；身份 IOC 为 zhao.heng，源 IP IOC 为 10.12.8.44；设备不在实验 A 工作站名单；无变更单。这不是备份作业，也不是医务调阅。" },
    { delay: 420, agent: "E", kind: "done", text: "建议：ChatOps 触达星河负责人 → 否认则吊销凭证并 VPC 阻断。遏制权留在人。", confidence: 0.91, verdict: "malicious" },
    { delay: 360, agent: "F", kind: "start", text: "结构化分发，并计量本次调查算力。" },
    { delay: 520, agent: "F", kind: "tool", tool: "jira.create", risk: "write", text: "jira-itsm.create HDG-8821 · ChatOps 草稿已生成" },
    { delay: 420, agent: "F", kind: "tool", tool: "contain.revoke", risk: "high", gated: true, text: "contain.revoke sts-8f22a · 安全控制拦截，未执行" },
    { delay: 380, agent: "F", kind: "tool", tool: "vpc.deny", risk: "high", gated: true, text: "vpc.deny 10.12.8.44 · 安全控制拦截，未执行" },
    { delay: 480, agent: "F", kind: "artifact", text: "Token 14,280 · 记入本任务 INC-2026-0918。", tokens: 14280 },
    { delay: 300, agent: "F", kind: "done", text: "工单与 ChatOps 已分发。高危工具 2 项待人工批准，未下发封禁。" },
  ],
  "INC-2026-0914": [
    { delay: 300, agent: "A", kind: "start", text: "FHIR Patient 批量读取。已有元数据。" },
    { delay: 500, agent: "A", kind: "done", text: "OCSF Application Activity · T1530。置信 0.79", confidence: 0.79 },
    { delay: 400, agent: "B", kind: "done", text: "仅打开数据上传API 与高斯数据库审计CN，未扫全目录。" },
    { delay: 500, agent: "C", kind: "tool", tool: "mcp.search", risk: "read", text: "mcp.search 数据上传API", evidenceId: "ev-b1" },
    { delay: 500, agent: "D", kind: "done", text: "IRB-2026-044 窗口匹配。标签：可疑（需课题负责人确认）。", verdict: "suspicious", confidence: 0.74 },
    { delay: 500, agent: "E", kind: "artifact", text: "非工作时间但批件有效。建议 ChatOps 课题 PI，而不是直接封禁 ETL。" },
    { delay: 400, agent: "F", kind: "done", text: "Token 4,620 记入本任务。等待 PI 确认。", tokens: 4620 },
  ],
  "INC-2026-0907": [
    { delay: 280, agent: "A", kind: "start", text: "未知插件日志。无 Schema。" },
    { delay: 600, agent: "A", kind: "artifact", text: "动态 Schema：pid → pii.national_id。未丢事件。" },
    { delay: 400, agent: "B", kind: "done", text: "选中 Nginx日志 + 数据安全网关—内部流转。" },
    { delay: 500, agent: "C", kind: "tool", tool: "mcp.search", risk: "read", text: "mcp.search Nginx日志", evidenceId: "ev-c1" },
    { delay: 480, agent: "D", kind: "done", text: "明文身份证号。恶意配置 / 开发疏漏。标签：恶意（数据暴露）。", verdict: "malicious", confidence: 0.88 },
    { delay: 500, agent: "E", kind: "artifact", text: "问诊插件 v0.3 把证件号写入应用日志。建议下线插件并轮换相关密钥。无跨租户。" },
    { delay: 360, agent: "F", kind: "done", text: "Token 3,140 记入本任务。工单 HDG-8790。", tokens: 3140 },
  ],
  ...THREAT_PIPELINES,
};
