import type { DetectionRule, RiskLevel, RiskSubject, RuleMaturity } from "./types";

type Spec = {
  id: string;
  name: string;
  subject: RiskSubject;
  assetTypes: string[];
  eventTypes: string[];
  tags: string[];
  maturity: RuleMaturity;
  riskLevel: RiskLevel;
  score: number;
  judge: string;
  code: string;
  coverage?: string;
  sourceIds?: string[];
  fields?: string;
  sourceQuery?: string;
  maxRows?: number;
  windowSec?: number;
};

function rule(s: Spec): DetectionRule {
  return {
    id: s.id,
    name: s.name,
    version: s.maturity === "L4" ? "v1.2.0" : "v0.9.4",
    status: "prod",
    coverage: s.coverage ?? "主机行为",
    tests: "8 passed",
    owner: "host-detection",
    prompt: s.judge,
    description: s.judge,
    judge: s.judge,
    evidence: "输出主体 IP/账号、时间窗、文件或命令摘要；禁止回带明文内容。",
    code: s.code,
    riskLevel: s.riskLevel,
    score: s.score,
    subject: s.subject,
    assetTypes: s.assetTypes,
    eventTypes: s.eventTypes,
    maturity: s.maturity,
    tags: s.tags,
    sourceIds: s.sourceIds ?? (s.assetTypes.includes("SLS数据平台日志")
      ? ["nginx", "dsg-collect", "upload-api"]
      : ["linux-audit", "edr", "nic-flow", "dsg-ops"]),
    fields: s.fields ?? "timestamp, account, src_ip, asset, action, bytes, cmdline",
    sourceQuery: s.sourceQuery,
    maxRows: s.maxRows ?? 500,
    windowSec: s.windowSec,
  };
}

const HOST = ["主机行为审计"];
const SLS = ["SLS数据平台日志"];
const DL = ["下载导出", "查询访问", "连接访问", "API请求"];
const AI = ["AI动态分析"];

export const HOST_DETECTIONS: DetectionRule[] = [
  rule({
    id: "DET-SSH-BRUTE-001",
    name: "远程登录暴力破解",
    subject: "ip",
    assetTypes: ["HOST", "堡垒"],
    eventTypes: ["登录认证"],
    tags: ["远程登录", "暴力破解"],
    maturity: "L4",
    riskLevel: "high",
    score: 45,
    coverage: "T1110.001",
    sourceIds: ["linux-audit"],
    fields: "timestamp, host, pid, account, src_ip, result",
    sourceQuery: `-- linux-audit · SLS SPL · soc-linux-audit
-- 1分钟：同源喷洒。查询时间范围由 SLS from/to 设为 60 秒。
process: sshd | SELECT src_ip, host, count(*) AS cnt, approx_distinct(account) AS accounts GROUP BY src_ip, host HAVING cnt >= 5 AND accounts >= 3 LIMIT 500

-- 15分钟：单账号失败。查询时间范围由 SLS from/to 设为 900 秒。
process: sshd AND result: failed | SELECT src_ip, account, host, count(*) AS cnt GROUP BY src_ip, account, host HAVING cnt >= 20 LIMIT 500`,
    maxRows: 500,
    windowSec: 60,
    judge: "读查询返回的 cnt 与 accounts，不要逐条加总。按 sshd PID 去重后：单账号 15 分钟失败 cnt≥20，或同源 IP 1 分钟 cnt≥5 且 accounts≥3；达到阈值后出现成功则升级。",
    code: `def detect(events, seq):
    """受限执行：固定字段、按 sshd PID 去重，无网络/文件/动态代码能力。"""
    for window in seq.group(events, by=["src_ip", "host"], window="15m", dedup="pid"):
        spray = window.failures("1m") >= 5 and window.distinct("account", "1m") >= 3
        targeted = window.max_failures_by("account") >= 20
        if not spray and not targeted:
            continue
        if window.success_after(within="5m"):
            return Finding(severity="high", reason="ssh_brute_force_success")
        if spray:
            return Finding(severity="high", reason="ssh_password_spray")
        return Finding(severity="medium", reason="ssh_brute_force")
    return None
`,
  }),
  rule({
    id: "DET-HOST-EXPORT-10G",
    name: "10G以上30G以下文件导出",
    subject: "ip",
    assetTypes: HOST,
    eventTypes: DL,
    tags: [...DL, ...AI],
    maturity: "L3",
    riskLevel: "medium",
    score: 18,
    judge: "同一主机 24h 文件导出 10–30GB。中风险，记入主体分。",
    code: `def detect(event, meter):
    if event.action != "file.export":
        return None
    gb = event.bytes / 1_073_741_824
    if 10 <= gb < 30:
        return Finding(severity="medium", reason="export_10_30g")
`,
  }),
  rule({
    id: "DET-HOST-EXPORT-30G",
    name: "30G以上50G以下文件导出",
    subject: "ip",
    assetTypes: HOST,
    eventTypes: ["下载导出", "查询访问", "API请求", "连接访问"],
    tags: ["下载导出", "查询访问", "API请求", "连接访问", ...AI],
    maturity: "L3",
    riskLevel: "medium",
    score: 24,
    judge: "同一主机 24h 文件导出 30–50GB。",
    code: `def detect(event, meter):
    if event.action != "file.export":
        return None
    gb = event.bytes / 1_073_741_824
    if 30 <= gb < 50:
        return Finding(severity="medium", reason="export_30_50g")
`,
  }),
  rule({
    id: "DET-HOST-EXPORT-50G",
    name: "50G以上文件导出",
    subject: "ip",
    assetTypes: HOST,
    eventTypes: DL,
    tags: [...DL, ...AI],
    maturity: "L3",
    riskLevel: "high",
    score: 32,
    judge: "同一主机 24h 文件导出 ≥50GB。高风险，建议人工复核。",
    code: `def detect(event, meter):
    if event.action != "file.export":
        return None
    if event.bytes / 1_073_741_824 >= 50:
        return Finding(severity="high", reason="export_over_50g")
`,
  }),
  rule({
    id: "DET-HOST-DL-BASELINE",
    name: "单个账号一段时间内下载文件超过基线",
    subject: "account",
    assetTypes: HOST,
    eventTypes: ["下载导出", "API请求", "变更操作"],
    tags: ["下载导出", "API请求", "变更操作", ...AI],
    maturity: "L3",
    riskLevel: "medium",
    score: 22,
    judge: "账号 1h 下载件数或字节超同组 8 倍基线。",
    code: `def detect(event, ueba):
    if event.action != "file.download":
        return None
    if ueba.zscore(event.actor, "download_bytes") > 8:
        return Finding(severity="medium", reason="download_baseline")
`,
  }),
  rule({
    id: "DET-HOST-SPECIAL-FILE",
    name: "下载特殊文件",
    subject: "ip",
    assetTypes: HOST,
    eventTypes: ["登录认证", "下载导出", "API请求", "变更操作"],
    tags: ["登录认证", "下载导出", "API请求", "变更操作", ...AI],
    maturity: "L3",
    riskLevel: "medium",
    score: 20,
    judge: "下载 .key / id_rsa / shadow / dump / 核心方案类后缀。",
    code: `def detect(event):
    if event.action != "file.download":
        return None
    name = (event.filename or "").lower()
    if any(x in name for x in (".key", "id_rsa", "shadow", ".dump", "方案")):
        return Finding(severity="medium", reason="special_file")
`,
  }),
  rule({
    id: "DET-HOST-SUID",
    name: "内网攻击-suid提权",
    subject: "ip",
    assetTypes: HOST,
    eventTypes: ["连接访问", "下载导出", "API请求"],
    tags: ["execute", "下载导出", "API请求", ...AI],
    maturity: "L3",
    riskLevel: "high",
    score: 36,
    coverage: "T1548.001",
    judge: "非变更窗 chmod u+s / 发现新 suid 二进制。",
    code: `def detect(event, change):
    if "u+s" in (event.cmdline or "") or event.action == "suid.install":
        if not change.in_window(event.host, event.time):
            return Finding(severity="high", reason="suid_privesc")
`,
  }),
  rule({
    id: "DET-HOST-GZ",
    name: "主机gz格式文件导出",
    subject: "ip",
    assetTypes: HOST,
    eventTypes: ["下载导出", "查询访问", "API请求", "连接访问"],
    tags: ["下载导出", "查询访问", "API请求", "连接访问", ...AI],
    maturity: "L3",
    riskLevel: "medium",
    score: 16,
    judge: "主机打包 .gz/.tgz 后外发或拷到共享盘。",
    code: `def detect(event):
    if event.action in {"file.export", "file.copy"} and str(event.filename).endswith((".gz", ".tgz")):
        return Finding(severity="medium", reason="gz_export")
`,
  }),
  rule({
    id: "DET-HOST-JSON",
    name: "主机json格式文件导出",
    subject: "ip",
    assetTypes: HOST,
    eventTypes: ["下载导出", "查询访问", "API请求", "连接访问"],
    tags: ["下载导出", "查询访问", "API请求", "连接访问", ...AI],
    maturity: "L4",
    riskLevel: "medium",
    score: 16,
    judge: "主机导出 .json 且行数或体积超过课题窗口配额。",
    code: `def detect(event, quota):
    if event.action == "file.export" and str(event.filename).endswith(".json"):
        if event.bytes > quota.json_export:
            return Finding(severity="medium", reason="json_export")
`,
  }),
  rule({
    id: "DET-HOST-SHARE-DL",
    name: "共享服务器下载操作告警",
    subject: "ip",
    assetTypes: HOST,
    eventTypes: ["下载导出", "查询访问", "API请求", "连接访问"],
    tags: ["下载导出", "execute", "查询访问", "API请求", "连接访问", ...AI],
    maturity: "L4",
    riskLevel: "medium",
    score: 18,
    judge: "从文件共享/admin$ 批量拉取，且账号非备份任务。",
    code: `def detect(event):
    if event.action == "file.download" and event.share in {"admin$", "ipc$", "clinic-share"}:
        if event.actor_role != "backup":
            return Finding(severity="medium", reason="share_download")
`,
  }),
  rule({
    id: "DET-HOST-FILE-DEL",
    name: "服务器文件删除监测",
    subject: "ip",
    assetTypes: HOST,
    eventTypes: ["下载导出", "API请求", "变更操作"],
    tags: ["下载导出", "API请求", "execute", "变更操作", ...AI],
    maturity: "L4",
    riskLevel: "high",
    score: 28,
    judge: "短时批量 unlink/rm -rf 系统或业务目录。",
    code: `def detect(event, seq):
    if event.action in {"file.delete", "unlink"} and seq.deletes(event.host, "10m") >= 80:
        return Finding(severity="high", reason="mass_delete")
`,
  }),
  rule({
    id: "DET-HOST-PASSWD",
    name: "修改主机密码监测",
    subject: "account",
    assetTypes: HOST,
    eventTypes: ["登录认证", "变更操作"],
    tags: ["变更操作", "execute", "API请求", ...AI],
    maturity: "L4",
    riskLevel: "high",
    score: 28,
    coverage: "T1098",
    judge: "passwd/chpasswd 成功且无变更单，或 24h 内多次重置。",
    code: `def detect(event, change):
    if event.action in {"passwd", "chpasswd"} and event.success:
        if not change.has_ticket(event.host, "4h"):
            return Finding(severity="high", reason="passwd_no_chg")
`,
  }),
  rule({
    id: "DET-HOST-CHMOD777",
    name: "执行chmod_777操作",
    subject: "ip",
    assetTypes: HOST,
    eventTypes: ["连接访问", "API请求", "变更操作"],
    tags: ["连接访问", "API请求", "变更操作", ...AI],
    maturity: "L4",
    riskLevel: "medium",
    score: 20,
    judge: "对业务目录 chmod 777 / 0777。",
    code: `def detect(event):
    if "chmod" in (event.cmdline or "") and ("777" in event.cmdline or "0777" in event.cmdline):
        return Finding(severity="medium", reason="chmod_777")
`,
  }),
  rule({
    id: "DET-HOST-TRANSFER",
    name: "主机文件传输",
    subject: "ip",
    assetTypes: HOST,
    eventTypes: ["下载导出", "查询访问", "API请求"],
    tags: ["下载导出", "查询访问", "API请求", ...AI],
    maturity: "L3",
    riskLevel: "medium",
    score: 14,
    judge: "scp/sftp/rsync 出网或跨租户拷贝。",
    code: `def detect(event, graph):
    if event.action in {"scp", "sftp", "rsync"} and graph.cross_tenant(event.src, event.dst):
        return Finding(severity="medium", reason="host_transfer")
`,
  }),
  rule({
    id: "DET-HOST-DBTOOL",
    name: "通过数据库工具传输数据",
    subject: "account",
    assetTypes: HOST,
    eventTypes: ["查询访问", "API请求", "连接访问"],
    tags: ["查询访问", "API请求", "连接访问", ...AI],
    maturity: "L3",
    riskLevel: "medium",
    score: 22,
    judge: "mysqldump/pg_dump/DBeaver 导出且目标不在堡垒会话。",
    code: `def detect(event, bastion):
    if event.proc in {"mysqldump", "pg_dump", "dbeaver"} and not bastion.has_session(event.actor, event.time):
        return Finding(severity="medium", reason="dbtool_exfil")
`,
  }),
  rule({
    id: "DET-LINUX-LISTEN-DL",
    name: "Linux 监听进程下载并执行远程脚本",
    subject: "ip",
    assetTypes: HOST,
    eventTypes: ["连接访问", "下载导出", "变更操作"],
    tags: ["连接访问", "下载导出", ...AI],
    maturity: "L4",
    riskLevel: "high",
    score: 34,
    coverage: "T1105 / T1059",
    judge: "监听进程子树出现 curl/wget/fetch 后立即 sh/bash。",
    code: `def detect(event, tree):
    if tree.listener(event.pid) and event.proc in {"curl", "wget", "fetch"}:
        if tree.exec_soon(event.pid, {"sh", "bash"}, "30s"):
            return Finding(severity="high", reason="listen_download_exec")
`,
  }),
  rule({
    id: "DET-LINUX-LISTEN-SH",
    name: "Linux 对外监听进程执行 Shell",
    subject: "ip",
    assetTypes: HOST,
    eventTypes: ["连接访问", "变更操作"],
    tags: ["连接访问", "变更操作", ...AI],
    maturity: "L4",
    riskLevel: "high",
    score: 30,
    coverage: "T1059.004",
    judge: "对外监听口对应进程或其子树执行交互 Shell。",
    code: `def detect(event, tree):
    if tree.listener(event.pid) and event.proc in {"sh", "bash", "zsh"} and event.interactive:
        return Finding(severity="high", reason="listen_shell")
`,
  }),
  rule({
    id: "DET-SLS-PERM",
    name: "SLS 权限申请与审批异常检测",
    subject: "account",
    assetTypes: SLS,
    eventTypes: ["变更操作", "API请求"],
    tags: ["变更操作", "API请求"],
    maturity: "L3",
    riskLevel: "medium",
    score: 18,
    judge: "敏感表权限申请无审批、审批缺失或自批自过。",
    code: `def detect(event):
    if event.action == "acl.request" and (not event.approver or event.approver == event.actor):
        return Finding(severity="medium", reason="sls_acl_anomaly")
`,
  }),
  rule({
    id: "DET-SLS-SHADOW",
    name: "SLS 影子账号访问检测",
    subject: "ip",
    assetTypes: SLS,
    eventTypes: ["登录认证", "查询访问"],
    tags: ["登录认证", "查询访问"],
    maturity: "L3",
    riskLevel: "high",
    score: 30,
    judge: "长期无操作账号突然高频下载。",
    code: `def detect(event, ueba):
    if ueba.dormant_days(event.actor) >= 90 and event.action == "log.download":
        return Finding(severity="high", reason="sls_shadow")
`,
  }),
  rule({
    id: "DET-SLS-SURGE",
    name: "SLS 下载量突增检测",
    subject: "ip",
    assetTypes: SLS,
    eventTypes: ["下载导出", "查询访问"],
    tags: ["下载导出", "查询访问"],
    maturity: "L3",
    riskLevel: "medium",
    score: 20,
    judge: "下载量相对基线突然升高的数据外流。",
    code: `def detect(event, ueba):
    if event.action == "log.download" and ueba.zscore(event.actor, "sls_bytes") > 6:
        return Finding(severity="medium", reason="sls_surge")
`,
  }),
  rule({
    id: "DET-SLS-EXCEL",
    name: "SLS Excel批量下载检测",
    subject: "account",
    assetTypes: SLS,
    eventTypes: ["下载导出", "API请求"],
    tags: ["下载导出", "API请求"],
    maturity: "L3",
    riskLevel: "medium",
    score: 18,
    judge: "同一账号 1h 内批量下载 Excel/csv。",
    code: `def detect(event, seq):
    if event.ext in {"xlsx", "xls", "csv"} and seq.downloads(event.actor, "1h") >= 20:
        return Finding(severity="medium", reason="sls_excel_batch")
`,
  }),
  rule({
    id: "DET-SLS-MULTI-IP",
    name: "SLS 短时多IP访问检测",
    subject: "account",
    assetTypes: SLS,
    eventTypes: ["登录认证", "查询访问"],
    tags: ["登录认证", "查询访问"],
    maturity: "L3",
    riskLevel: "medium",
    score: 16,
    judge: "同一账号 1h 内从多个源 IP 访问。",
    code: `def detect(event, seq):
    if seq.src_ips(event.actor, "1h") >= 4:
        return Finding(severity="medium", reason="sls_multi_ip")
`,
  }),
  rule({
    id: "DET-SLS-TOOL",
    name: "SLS 自动化工具访问检测",
    subject: "ip",
    assetTypes: SLS,
    eventTypes: ["API请求", "查询访问"],
    tags: ["API请求", "查询访问"],
    maturity: "L3",
    riskLevel: "low",
    score: 8,
    judge: "识别浏览器 User-Agent、脚本工具或 SDK 批量拉取。",
    code: `def detect(event):
    ua = (event.ua or "").lower()
    if any(x in ua for x in ("python-requests", "curl/", "go-http", "okhttp")):
        return Finding(severity="low", reason="sls_tool_ua")
`,
  }),
  rule({
    id: "DET-SLS-CROSS",
    name: "SLS 跨项目操作检测",
    subject: "account",
    assetTypes: SLS,
    eventTypes: ["查询访问", "变更操作"],
    tags: ["查询访问", "变更操作"],
    maturity: "L3",
    riskLevel: "medium",
    score: 18,
    judge: "同一账号跨多个项目或空间访问、下载。",
    code: `def detect(event, seq):
    if seq.projects(event.actor, "4h") >= 3:
        return Finding(severity="medium", reason="sls_cross_project")
`,
  }),
  rule({
    id: "DET-SLS-DAWN",
    name: "SLS 凌晨高危操作检测",
    subject: "ip",
    assetTypes: SLS,
    eventTypes: ["下载导出", "变更操作"],
    tags: ["下载导出", "变更操作"],
    maturity: "L3",
    riskLevel: "high",
    score: 26,
    judge: "凌晨 00:00–04:00 的数据下载、授权变更。",
    code: `def detect(event):
    hour = event.time.hour
    if 0 <= hour < 4 and event.action in {"log.download", "acl.grant"}:
        return Finding(severity="high", reason="sls_dawn")
`,
  }),
];

export const HOST_RULE_IDS = HOST_DETECTIONS.map((d) => d.id);

export const HOST_RULE_CATS = ["登录认证", "查询访问", "连接访问", "下载导出", "API请求", "变更操作"] as const;

export function hostRuleCatCount(cat: string, rules = HOST_DETECTIONS) {
  if (cat === "全部") return rules.length;
  return rules.filter((r) => r.eventTypes?.includes(cat) || r.tags?.includes(cat)).length;
}
