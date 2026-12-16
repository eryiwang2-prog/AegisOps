import type { DetectionRule, RiskLevel, RiskSubject, RuleMaturity } from "./types";

/**
 * Scenario catalog rules. Already covered elsewhere — do not duplicate:
 * DET-PREOFFBOARD-UEBA 预离职 / 蚂蚁搬家式拷贝
 * DET-IMPOSSIBLE-TRAVEL 多地登录 / 门禁与 VPN 并存
 * DET-BRUTE-THEN-MOVE 爆破成功后提权横移
 * DET-BASTION-BYPASS 绕过堡垒直连（1108 与 1137 共用）
 * DET-DNS-C2 DNS 隧道 / DGA / 心跳外联 / DNS 渗漏
 * DET-SLOW-EXFIL 慢速小包 / 蚂蚁搬家外发 / 慢速库泄露 / 微量高频 SELECT
 * DET-RANSOM-EARLY 勒索早期运行 / 勒索扩散
 * DET-GENAI-LEAK 外部 AI 上传 / Copilot 投毒泄露
 * DET-DEFENSE-TAMPER 关防护 / 档案破坏 / 数据破坏 / 异常授权与账户篡改
 * DET-PEER-FILE PeerGroup 敏感文件大量访问并外发
 * HOST_DETECTIONS 主机导出带宽档、SUID、passwd、影子账号日志等
 */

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
  coverage: string;
  sourceIds: string[];
  fields?: string;
};

function rule(s: Spec): DetectionRule {
  return {
    id: s.id,
    name: s.name,
    version: s.maturity === "L4" ? "v1.1.0" : "v0.8.0",
    status: "prod",
    coverage: s.coverage,
    tests: "8 passed",
    owner: "detection-eng",
    prompt: s.judge,
    description: s.judge,
    judge: s.judge,
    evidence: "输出主体账号/主机、时间窗与关键字段摘要；禁止回带明文、源码或结果集。",
    code: s.code,
    riskLevel: s.riskLevel,
    score: s.score,
    subject: s.subject,
    assetTypes: s.assetTypes,
    eventTypes: s.eventTypes,
    maturity: s.maturity,
    tags: s.tags,
    sourceIds: s.sourceIds,
    fields: s.fields ?? "timestamp, account, src_ip, asset, action",
    maxRows: 500,
  };
}

const AI = ["AI动态分析"];

export const CATALOG_DETECTIONS: DetectionRule[] = [
  rule({
    id: "DET-WEBSHELL",
    name: "EDR检测到webshell恶意文件植入事件",
    subject: "host",
    assetTypes: ["HOST", "WEB", "终端"],
    eventTypes: ["入侵事件", "终端开发"],
    tags: ["入侵事件", "webshell", ...AI],
    maturity: "L4",
    riskLevel: "critical",
    score: 55,
    coverage: "T1505.003",
    sourceIds: ["edr", "nginx", "linux-audit"],
    fields: "timestamp, host, path, hash, parent, uri",
    judge: "Web 目录出现 asp/jsp/php 一句话特征，或 EDR 判定 webshell 且随后有命令执行。立即隔离主机。",
    code: `def detect(event, edr):
    if event.kind == "webshell" or (event.webroot and event.ext in {"asp","aspx","jsp","php"} and edr.webshell_sig(event.hash)):
        return Finding(severity="critical", reason="webshell_drop")
    if event.web_child in {"cmd","powershell","bash"} and event.parent in {"w3wp","java","nginx","php-fpm"}:
        return Finding(severity="critical", reason="webshell_exec")
`,
  }),
  rule({
    id: "DET-CODE-EXEC",
    name: "代码执行攻击",
    subject: "host",
    assetTypes: ["终端", "HOST"],
    eventTypes: ["入侵事件", "终端开发"],
    tags: ["入侵事件", "代码执行", ...AI],
    maturity: "L4",
    riskLevel: "critical",
    score: 50,
    coverage: "T1059.001 / T1204.002",
    sourceIds: ["edr", "linux-audit"],
    fields: "timestamp, host, parent, cmdline",
    judge: "办公/IM 进程拉起编码 PowerShell、mshta 或 bash -c 远程下载。隔离终端。",
    code: `def detect(event):
    parent = (event.parent or "").lower()
    cmd = (event.cmdline or "").lower()
    if parent in {"winword","excel","wps","wechat","outlook"} and any(x in cmd for x in ("powershell -enc","mshta","bash -c","curl | sh")):
        return Finding(severity="critical", reason="code_exec")
`,
  }),
  rule({
    id: "DET-PARASITE",
    name: "寄生攻击异常",
    subject: "host",
    assetTypes: ["HOST", "终端"],
    eventTypes: ["入侵事件", "终端开发"],
    tags: ["入侵事件", "寄生", ...AI],
    maturity: "L3",
    riskLevel: "high",
    score: 42,
    coverage: "T1055 / T1574",
    sourceIds: ["edr", "linux-audit"],
    fields: "timestamp, host, process, target_pid, module",
    judge: "合法进程被注入、DLL 劫持或 crontab/systemd 被植入未知载荷。",
    code: `def detect(event, edr):
    if event.action in {"process_inject","dll_hijack"} and not edr.signed(event.module):
        return Finding(severity="high", reason="parasite")
    if event.action in {"crontab.write","systemd.write"} and event.unknown_binary:
        return Finding(severity="high", reason="parasite_persist")
`,
  }),
  rule({
    id: "DET-FRP-TUNNEL",
    name: "开发/运维终端异常开启反向代理或内网穿透",
    subject: "host",
    assetTypes: ["终端", "HOST"],
    eventTypes: ["隐蔽通道", "终端开发"],
    tags: ["内网穿透", "frp", ...AI],
    maturity: "L3",
    riskLevel: "high",
    score: 40,
    coverage: "T1090 / T1572",
    sourceIds: ["edr", "net-flow", "ndr"],
    fields: "timestamp, host, process, listen, dest",
    judge: "终端出现 frp/nps/ngrok/tailscale 等穿透进程，或反向代理把内网端口映射到公网。",
    code: `def detect(event, allow):
    name = (event.process or "").lower()
    if name in {"frpc","nps","ngrok","rathole","tailscale"} and event.host not in allow.jump:
        return Finding(severity="high", reason="reverse_proxy")
    if event.listen_public and event.maps_intranet:
        return Finding(severity="high", reason="intranet_expose")
`,
  }),
  rule({
    id: "DET-API-BULK",
    name: "API网关敏感业务接口越权大批量拉取",
    subject: "account",
    assetTypes: ["API", "WEB"],
    eventTypes: ["数据渗漏", "越权访问", "API请求"],
    tags: ["数据渗漏", "API", ...AI],
    maturity: "L4",
    riskLevel: "high",
    score: 40,
    coverage: "T1530 / T1078",
    sourceIds: ["nginx", "auth-gw", "upload-api"],
    fields: "timestamp, account, uri, count, scope",
    judge: "敏感业务接口 10 分钟调用量超账号基线 8 倍，且实际 scope 超出令牌声明。",
    code: `def detect(event, ueba, token):
    if event.api_class != "sensitive":
        return None
    if ueba.zscore(event.actor, "api_pull", "10m") > 8 and not token.allows(event.scope, event.uri):
        return Finding(severity="high", reason="api_bulk_overpriv")
`,
  }),
  rule({
    id: "DET-DUMP",
    name: "应用系统敏感数据批量下载/拖库",
    subject: "account",
    assetTypes: ["DB", "API"],
    eventTypes: ["数据渗漏", "下载导出", "查询访问"],
    tags: ["拖库", "数据渗漏", ...AI],
    maturity: "L4",
    riskLevel: "critical",
    score: 50,
    coverage: "T1213 / T1005",
    sourceIds: ["das-sql", "dsg-collect", "gauss-cn"],
    fields: "timestamp, account, table, rows, bytes",
    judge: "短时全表/多表 SELECT 或导出超过批量阈值，且不在发布窗。与慢速小批量规则互斥。",
    code: `def detect(event, win):
    if event.action in {"select","export"} and event.rows >= 50_000 and not win.release(event.time):
        return Finding(severity="critical", reason="bulk_dump")
    if event.tables >= 20 and event.window_min <= 15:
        return Finding(severity="critical", reason="multi_table_dump")
`,
  }),
  rule({
    id: "DET-CODE-PULL",
    name: "代码/核心技术资产异常批量拉取",
    subject: "account",
    assetTypes: ["SaaS", "终端"],
    eventTypes: ["终端开发", "数据渗漏", "下载导出"],
    tags: ["代码资产", ...AI],
    maturity: "L3",
    riskLevel: "high",
    score: 38,
    coverage: "T1213.003",
    sourceIds: ["code-audit", "zt-access"],
    fields: "timestamp, account, repo, bytes, clone",
    judge: "短时 clone/archive 多个核心仓库，或单次拉取体积远超个人基线。",
    code: `def detect(event, ueba):
    if event.action in {"git.clone","repo.archive","lfs.pull"} and (event.repos_1h >= 8 or ueba.zscore(event.actor, "code_bytes") > 6):
        return Finding(severity="high", reason="code_bulk_pull")
`,
  }),
  rule({
    id: "DET-SAAS-HARVEST",
    name: "企业SaaS协同工具敏感信息收割",
    subject: "account",
    assetTypes: ["SaaS"],
    eventTypes: ["SaaS与AI", "数据渗漏", "下载导出"],
    tags: ["SaaS", "收割", ...AI],
    maturity: "L3",
    riskLevel: "high",
    score: 36,
    coverage: "T1530 / T1114",
    sourceIds: ["zt-access", "dsg-internal", "nginx"],
    fields: "timestamp, account, app, objects, dest",
    judge: "企微/飞书/Confluence/邮箱短时批量下载附件或导出空间，并出现外发。",
    code: `def detect(event, ueba):
    if event.app in {"wecom","feishu","confluence","exchange"} and ueba.zscore(event.actor, "saas_download") > 6 and event.outbound:
        return Finding(severity="high", reason="saas_harvest")
`,
  }),
  rule({
    id: "DET-PRINT-EXFIL",
    name: "终端物理介质异常外发（高频打印/屏幕截图）",
    subject: "account",
    assetTypes: ["终端"],
    eventTypes: ["数据渗漏", "终端开发"],
    tags: ["打印", "截图", ...AI],
    maturity: "L3",
    riskLevel: "medium",
    score: 24,
    coverage: "T1113 / T1074",
    sourceIds: ["edr", "zt-access"],
    fields: "timestamp, account, host, prints, screenshots",
    judge: "1 小时打印页数或敏感窗口截图次数超个人基线 8 倍。",
    code: `def detect(event, ueba):
    if event.prints_1h >= 80 or ueba.zscore(event.actor, "screenshot") > 8:
        return Finding(severity="medium", reason="print_or_screen")
`,
  }),
  rule({
    id: "DET-IM-EXFIL",
    name: "终端跨信道频繁向个人社交软件外发数据",
    subject: "account",
    assetTypes: ["终端"],
    eventTypes: ["数据渗漏", "终端开发"],
    tags: ["IM外发", ...AI],
    maturity: "L3",
    riskLevel: "high",
    score: 36,
    coverage: "T1567 / T1048",
    sourceIds: ["edr", "nic-flow", "dsg-internal"],
    fields: "timestamp, account, app, files, bytes",
    judge: "微信/QQ/钉钉个人会话短时发送多个敏感文件或超基线体积。",
    code: `def detect(event, dlp):
    if event.app in {"wechat","qq","dingtalk_personal"} and (event.files_1h >= 8 or dlp.bytes(event) > 50_000_000):
        return Finding(severity="high", reason="im_exfil")
`,
  }),
  rule({
    id: "DET-STAGING",
    name: "本地敏感文件打包/汇聚（DataStaging）",
    subject: "host",
    assetTypes: ["终端", "HOST"],
    eventTypes: ["数据渗漏", "终端开发"],
    tags: ["DataStaging", ...AI],
    maturity: "L3",
    riskLevel: "high",
    score: 34,
    coverage: "T1074.001",
    sourceIds: ["edr", "linux-audit", "dsg-ops"],
    fields: "timestamp, host, path, files, archive",
    judge: "桌面/临时目录短时汇聚大量敏感文件并打 zip/7z，尚未外发也告警。",
    code: `def detect(event):
    if event.action == "archive" and event.sensitive_files >= 30 and event.dest_dir in {"desktop","temp","stage"}:
        return Finding(severity="high", reason="data_staging")
`,
  }),
  rule({
    id: "DET-UNMANAGED",
    name: "生产数据“合法”流向非管控空间",
    subject: "account",
    assetTypes: ["DB", "SaaS", "API"],
    eventTypes: ["数据渗漏", "下载导出"],
    tags: ["非管控", ...AI],
    maturity: "L3",
    riskLevel: "high",
    score: 38,
    coverage: "T1537 / T1567",
    sourceIds: ["dsg-collect", "upload-api", "das-sql"],
    fields: "timestamp, account, src, dest, bytes",
    judge: "生产库/桶经审批通道写入个人网盘、测试桶或未登记 SaaS。工单不能豁免目的地失控。",
    code: `def detect(event, cmdb):
    if event.src_class == "prod" and event.dest not in cmdb.managed and event.bytes > 0:
        return Finding(severity="high", reason="unmanaged_dest")
`,
  }),
  rule({
    id: "DET-OFFHOURS-ZIP",
    name: "异常时段使用高压打包工具压缩开发目录",
    subject: "account",
    assetTypes: ["终端"],
    eventTypes: ["终端开发", "数据渗漏"],
    tags: ["高压打包", ...AI],
    maturity: "L3",
    riskLevel: "medium",
    score: 26,
    coverage: "T1560 / T1074",
    sourceIds: ["edr", "linux-audit", "code-audit"],
    fields: "timestamp, account, tool, path, hour",
    judge: "非工作时间 7z/rar 压缩 src、repo 或密钥目录。",
    code: `def detect(event, cal):
    if event.tool in {"7z","rar","zip"} and event.path_class in {"src","repo","secret"} and not cal.work_hour(event.time):
        return Finding(severity="medium", reason="offhours_zip")
`,
  }),
  rule({
    id: "DET-SECONDMENT",
    name: "群组异常越权（不合常理的“借调”访问）",
    subject: "account",
    assetTypes: ["身份", "SaaS"],
    eventTypes: ["越权访问", "身份账号"],
    tags: ["借调", ...AI],
    maturity: "L3",
    riskLevel: "high",
    score: 34,
    coverage: "T1078 / T1484",
    sourceIds: ["hr-lifecycle", "zt-access", "change-itsm"],
    fields: "timestamp, account, group, dept, ticket",
    judge: "账号加入跨部门高权限组，HR 无借调且无 CHG。",
    code: `def detect(event, hr, itsm):
    if event.action == "group.add" and hr.dept(event.actor) != event.group_dept and not itsm.live(event.actor, "secondment"):
        return Finding(severity="high", reason="odd_secondment")
`,
  }),
  rule({
    id: "DET-PAGED-EXPORT",
    name: "分页、小批量、多次查询规避导出阈值",
    subject: "account",
    assetTypes: ["DB", "API"],
    eventTypes: ["数据渗漏", "查询访问", "下载导出"],
    tags: ["规避阈值", ...AI],
    maturity: "L3",
    riskLevel: "high",
    score: 36,
    coverage: "T1213",
    sourceIds: ["das-sql", "upload-api", "nginx"],
    fields: "timestamp, account, table, pages, rows_sum",
    judge: "同一主体对同一敏感对象 1 小时内多次分页/limit 查询，合计超过导出阈值但单次未超。",
    code: `def detect(event, meter):
    if event.page_size and event.page_size < meter.export_cap:
        total = meter.sum_rows(event.actor, event.object, "1h")
        if total >= meter.export_cap and meter.calls(event.actor, event.object, "1h") >= 8:
            return Finding(severity="high", reason="paged_export")
`,
  }),
  rule({
    id: "DET-BASELINE-EXPORT",
    name: "导出量未超固定阈值但明显偏离个人基线",
    subject: "account",
    assetTypes: ["DB", "终端", "SaaS"],
    eventTypes: ["数据渗漏", "下载导出"],
    tags: ["基线", ...AI],
    maturity: "L3",
    riskLevel: "medium",
    score: 22,
    coverage: "T1213",
    sourceIds: ["dsg-collect", "das-sql", "zt-access"],
    fields: "timestamp, account, bytes, zscore",
    judge: "单次导出未达固定 GB 阈值，但相对个人 30 日基线 zscore>5。",
    code: `def detect(event, ueba, cap):
    if event.bytes < cap.hard and ueba.zscore(event.actor, "export_bytes") > 5:
        return Finding(severity="medium", reason="baseline_export")
`,
  }),
  rule({
    id: "DET-MULTI-EGRESS",
    name: "同一账号从多个出口分散导出数据",
    subject: "account",
    assetTypes: ["DB", "VPN", "WEB"],
    eventTypes: ["数据渗漏", "下载导出"],
    tags: ["多出口", ...AI],
    maturity: "L3",
    riskLevel: "high",
    score: 36,
    coverage: "T1048",
    sourceIds: ["nginx", "vpn", "dsg-collect"],
    fields: "timestamp, account, egress, bytes",
    judge: "4 小时内经 VPN/办公网/云桌面等≥3 个出口分散导出，单出口均低于阈值。",
    code: `def detect(event, meter):
    egress = meter.distinct_egress(event.actor, "4h")
    if len(egress) >= 3 and meter.bytes(event.actor, "4h") > 20_000_000:
        return Finding(severity="high", reason="split_egress")
`,
  }),
  rule({
    id: "DET-DEV-PROD-DB",
    name: "开发、测试角色账号访问生产数据库",
    subject: "account",
    assetTypes: ["DB"],
    eventTypes: ["越权访问", "查询访问", "特权运维"],
    tags: ["开发访生产", ...AI],
    maturity: "L4",
    riskLevel: "high",
    score: 40,
    coverage: "T1078",
    sourceIds: ["das-sql", "gauss-cn", "cmdb-topo"],
    fields: "timestamp, account, role, db, env",
    judge: "角色为 dev/test/qa 的账号连接 env=prod 库，无应急工单。",
    code: `def detect(event, iam, itsm):
    if event.db_env == "prod" and iam.role(event.actor) in {"dev","test","qa"} and not itsm.emergency(event.actor):
        return Finding(severity="high", reason="dev_on_prod")
`,
  }),
  rule({
    id: "DET-AUDIT-WIPE",
    name: "大量查询后删除审计记录或临时文件",
    subject: "account",
    assetTypes: ["DB", "HOST"],
    eventTypes: ["数据渗漏", "变更操作", "勒索破坏"],
    tags: ["删审计", ...AI],
    maturity: "L3",
    riskLevel: "critical",
    score: 48,
    coverage: "T1070 / T1485",
    sourceIds: ["das-sql", "linux-audit", "gauss-cn"],
    fields: "timestamp, account, queries, wipe",
    judge: "敏感查询高峰后 30 分钟内删除审计表、日志或导出临时文件。",
    code: `def detect(event, seq):
    if seq.sensitive_select(event.actor, "30m") >= 100 and event.action in {"delete_audit","truncate_log","rm_tmp_export"}:
        return Finding(severity="critical", reason="audit_wipe")
`,
  }),
  rule({
    id: "DET-BURST-TABLES",
    name: "同一用户短时间访问大量敏感表或敏感字段",
    subject: "account",
    assetTypes: ["DB"],
    eventTypes: ["查询访问", "数据渗漏"],
    tags: ["敏感表爆发", ...AI],
    maturity: "L3",
    riskLevel: "high",
    score: 34,
    coverage: "T1213",
    sourceIds: ["das-sql", "gauss-cn"],
    fields: "timestamp, account, tables, columns",
    judge: "15 分钟触及敏感表≥15 或敏感字段≥40，且偏离岗位画像。",
    code: `def detect(event, iam):
    if event.window_min <= 15 and (event.secret_tables >= 15 or event.secret_cols >= 40) and not iam.job_allows(event.actor, "wide_read"):
        return Finding(severity="high", reason="burst_secret_schema")
`,
  }),
  rule({
    id: "DET-UNAUTH-OBJECT",
    name: "访问未授权数据库、Schema、表、字段或数据行",
    subject: "account",
    assetTypes: ["DB"],
    eventTypes: ["越权访问", "查询访问"],
    tags: ["行级越权", ...AI],
    maturity: "L4",
    riskLevel: "high",
    score: 40,
    coverage: "T1078 / T1213",
    sourceIds: ["das-sql", "auth-gw", "gauss-cn"],
    fields: "timestamp, account, db, schema, table, row_acl",
    judge: "访问对象不在 ACL/行级策略允许集合。",
    code: `def detect(event, acl):
    if not acl.allows(event.actor, event.db, event.schema, event.table, event.row_filter):
        return Finding(severity="high", reason="unauth_object")
`,
  }),
  rule({
    id: "DET-PRIV-THEN-EXPORT",
    name: "权限提升后访问或导出敏感数据",
    subject: "account",
    assetTypes: ["DB", "API"],
    eventTypes: ["数据渗漏", "横向与权限", "下载导出"],
    tags: ["提权后导出", ...AI],
    maturity: "L3",
    riskLevel: "high",
    score: 42,
    coverage: "T1078 / T1530",
    sourceIds: ["auth-gw", "das-sql", "change-itsm"],
    fields: "timestamp, account, grant, export_rows",
    judge: "提权或 JIT 生效后 2 小时内导出/大批量 SELECT 敏感数据。",
    code: `def detect(event, seq):
    if seq.priv_up(event.actor, "2h") and event.action in {"export","select"} and event.secret:
        return Finding(severity="high", reason="priv_then_export")
`,
  }),
  rule({
    id: "DET-PRIV-THEN-DML",
    name: "先提升权限后执行敏感数据增删改",
    subject: "account",
    assetTypes: ["DB"],
    eventTypes: ["变更操作", "横向与权限", "特权运维"],
    tags: ["提权后DML", ...AI],
    maturity: "L3",
    riskLevel: "high",
    score: 42,
    coverage: "T1078 / T1565",
    sourceIds: ["das-sql", "gauss-cn", "change-itsm"],
    fields: "timestamp, account, grant, dml",
    judge: "提权后 2 小时内对敏感表 INSERT/UPDATE/DELETE，无对应变更单。",
    code: `def detect(event, seq, itsm):
    if seq.priv_up(event.actor, "2h") and event.command in {"INSERT","UPDATE","DELETE"} and event.secret and not itsm.covers(event):
        return Finding(severity="high", reason="priv_then_dml")
`,
  }),
  rule({
    id: "DET-SLOW-SCAN",
    name: "内网主机异常慢速横向扫描行为检测",
    subject: "ip",
    assetTypes: ["HOST", "DNS"],
    eventTypes: ["横向与权限", "连接访问"],
    tags: ["慢速扫描", ...AI],
    maturity: "L3",
    riskLevel: "medium",
    score: 24,
    coverage: "T1046 / T1018",
    sourceIds: ["ndr", "net-flow", "nic-flow"],
    fields: "timestamp, src_ip, dests, ports, pps",
    judge: "长窗低速率扫 22/445/3389/8000，目的主机数离群但未触发高速扫描阈值。",
    code: `def detect(event, ueba):
    if event.pps < 2 and event.dests_4h >= 40 and event.ports & {22,445,3389,8000} and ueba.zscore(event.src_ip, "internal_scan") > 4:
        return Finding(severity="medium", reason="slow_lateral_scan")
`,
  }),
  rule({
    id: "DET-NONSTD-TUNNEL",
    name: "非标端口传输加密协议与异常隧道行为",
    subject: "ip",
    assetTypes: ["HOST", "WEB"],
    eventTypes: ["隐蔽通道", "连接访问"],
    tags: ["非标隧道", ...AI],
    maturity: "L3",
    riskLevel: "high",
    score: 36,
    coverage: "T1572 / T1090",
    sourceIds: ["ndr", "net-flow"],
    fields: "timestamp, src_ip, dst_port, proto, ja3",
    judge: "443/22 以外端口跑 TLS/SSH，或已知隧道指纹。",
    code: `def detect(event):
    if event.proto in {"tls","ssh"} and event.dst_port not in {22,443,853} and event.ja3_tunnel:
        return Finding(severity="high", reason="nonstd_tunnel")
`,
  }),
  rule({
    id: "DET-OFFHOURS-AUTH",
    name: "非工作时间高频认证登录",
    subject: "account",
    assetTypes: ["身份", "VPN", "WEB"],
    eventTypes: ["登录认证"],
    tags: ["非工作时间", ...AI],
    maturity: "L3",
    riskLevel: "medium",
    score: 20,
    coverage: "T1078",
    sourceIds: ["auth-gw", "vpn", "zt-access"],
    fields: "timestamp, account, success, hour",
    judge: "非工作时间成功认证次数超个人夜班基线 5 倍。",
    code: `def detect(event, cal, ueba):
    if event.success and not cal.work_hour(event.time) and ueba.zscore(event.actor, "offhours_login") > 5:
        return Finding(severity="medium", reason="offhours_auth")
`,
  }),
  rule({
    id: "DET-CROSS-DEPT",
    name: "异常终端越权访问非本部门核心业务",
    subject: "account",
    assetTypes: ["API", "HOST", "身份"],
    eventTypes: ["越权访问", "登录认证"],
    tags: ["跨部门", ...AI],
    maturity: "L3",
    riskLevel: "high",
    score: 34,
    coverage: "T1078",
    sourceIds: ["zt-access", "cmdb-topo", "hr-lifecycle"],
    fields: "timestamp, account, dept, asset_dept",
    judge: "终端访问核心业务的资产部门与账号 HR 部门不一致，无借调/授权单。",
    code: `def detect(event, hr, itsm):
    if event.asset_tier == "core" and hr.dept(event.actor) != event.asset_dept and not itsm.live(event.actor, "cross_dept"):
        return Finding(severity="high", reason="cross_dept")
`,
  }),
  rule({
    id: "DET-ZOMBIE",
    name: "僵尸账户/特权服务账号突然复活",
    subject: "account",
    assetTypes: ["身份"],
    eventTypes: ["身份账号", "登录认证"],
    tags: ["僵尸账号", ...AI],
    maturity: "L4",
    riskLevel: "high",
    score: 40,
    coverage: "T1078 / T1098",
    sourceIds: ["auth-gw", "hr-lifecycle", "linux-audit"],
    fields: "timestamp, account, last_used, action",
    judge: "休眠≥90 天的账号被启用、改密或登录，尤其是服务/特权账号。",
    code: `def detect(event, iam):
    if iam.dormant_days(event.actor) >= 90 and event.action in {"enable","password_reset","login"}:
        return Finding(severity="high", reason="zombie_revive")
`,
  }),
  rule({
    id: "DET-MULTI-ACCT",
    name: "单终端多账号频繁切换登录行为",
    subject: "host",
    assetTypes: ["终端", "身份"],
    eventTypes: ["登录认证", "身份账号"],
    tags: ["多账号切换", ...AI],
    maturity: "L3",
    riskLevel: "medium",
    score: 22,
    coverage: "T1078",
    sourceIds: ["auth-gw", "edr", "zt-access"],
    fields: "timestamp, host, accounts",
    judge: "同一终端 1 小时成功登录≥4 个不同账号。",
    code: `def detect(event, sess):
    if sess.distinct_accounts(event.host, "1h") >= 4:
        return Finding(severity="medium", reason="host_account_hop")
`,
  }),
  rule({
    id: "DET-ACCT-SHARE",
    name: "账号共享/滥用检测",
    subject: "account",
    assetTypes: ["身份", "终端"],
    eventTypes: ["身份账号", "登录认证"],
    tags: ["账号共享", ...AI],
    maturity: "L3",
    riskLevel: "medium",
    score: 22,
    coverage: "T1078",
    sourceIds: ["auth-gw", "zt-access", "ip-attr"],
    fields: "timestamp, account, devices, users",
    judge: "同一账号同时绑定多个设备指纹，或与多个自然人会话重叠。",
    code: `def detect(event, graph):
    if graph.devices(event.actor, "24h") >= 4 or graph.human_overlap(event.actor) >= 2:
        return Finding(severity="medium", reason="account_share")
`,
  }),
  rule({
    id: "DET-CRED-STUFF",
    name: "撞库爆破后登录成功",
    subject: "account",
    assetTypes: ["WEB", "身份"],
    eventTypes: ["撞库", "登录认证"],
    tags: ["撞库", ...AI],
    maturity: "L4",
    riskLevel: "high",
    score: 42,
    coverage: "T1110.004",
    sourceIds: ["auth-gw", "nginx", "apt"],
    fields: "timestamp, account, src_ip, fails, success",
    judge: "多账号多密码失败后同一源 IP 首次成功。与爆破后横移规则互补，本规则不要求随后提权。",
    code: `def detect(event, seq):
    if event.success and seq.distinct_users(event.src_ip, "20m") >= 20 and seq.failures(event.src_ip, "20m") >= 50:
        return Finding(severity="high", reason="cred_stuff_success")
`,
  }),
  rule({
    id: "DET-LOGIN-FAIL",
    name: "异常登录失败",
    subject: "account",
    assetTypes: ["身份", "WEB"],
    eventTypes: ["登录认证", "撞库"],
    tags: ["登录失败", ...AI],
    maturity: "L3",
    riskLevel: "medium",
    score: 18,
    coverage: "T1110",
    sourceIds: ["auth-gw", "vpn", "linux-audit"],
    fields: "timestamp, account, src_ip, fails",
    judge: "单账号 15 分钟失败≥20 且尚未成功。成功后改由撞库/爆破横移规则接管。",
    code: `def detect(event, seq):
    if not event.success and seq.failures(event.actor, "15m") >= 20:
        return Finding(severity="medium", reason="auth_fail_burst")
`,
  }),
  rule({
    id: "DET-ACCOUNT-SCAN",
    name: "账号扫描",
    subject: "ip",
    assetTypes: ["身份", "WEB"],
    eventTypes: ["撞库", "登录认证"],
    tags: ["账号扫描", ...AI],
    maturity: "L3",
    riskLevel: "medium",
    score: 20,
    coverage: "T1110.001",
    sourceIds: ["auth-gw", "nginx", "apt"],
    fields: "timestamp, src_ip, users, fails",
    judge: "单一源 IP 对大量不存在或无登录史账号试探，成功率极低。",
    code: `def detect(event, iam):
    users = event.users_10m or []
    if len(users) >= 30 and iam.unknown_ratio(users) > 0.7:
        return Finding(severity="medium", reason="account_scan")
`,
  }),
  rule({
    id: "DET-CONCURRENT-CORE",
    name: "账号共用（同一账号并发登录多台核心资产）",
    subject: "account",
    assetTypes: ["身份", "HOST", "DB"],
    eventTypes: ["身份账号", "登录认证", "特权运维"],
    tags: ["并发登录", ...AI],
    maturity: "L3",
    riskLevel: "high",
    score: 34,
    coverage: "T1078",
    sourceIds: ["auth-gw", "bastion", "zt-access"],
    fields: "timestamp, account, assets, sessions",
    judge: "同一账号同时在≥3 台核心资产保持会话。",
    code: `def detect(event, sess):
    if sess.concurrent_core(event.actor) >= 3:
        return Finding(severity="high", reason="concurrent_core")
`,
  }),
  rule({
    id: "DET-PRIV-MULTI-USER",
    name: "同一特权账号被多人同时使用",
    subject: "account",
    assetTypes: ["身份", "堡垒"],
    eventTypes: ["身份账号", "特权运维"],
    tags: ["特权共用", ...AI],
    maturity: "L3",
    riskLevel: "high",
    score: 38,
    coverage: "T1078.001",
    sourceIds: ["bastion", "auth-gw", "linux-audit"],
    fields: "timestamp, account, humans, src",
    judge: "特权账号在重叠时间窗出现≥2 个自然人/设备指纹。",
    code: `def detect(event, graph):
    if event.priv and graph.human_overlap(event.actor, "15m") >= 2:
        return Finding(severity="high", reason="priv_multi_human")
`,
  }),
  rule({
    id: "DET-PRIV-SWITCH",
    name: "同一人员短时间切换多个特权账号",
    subject: "account",
    assetTypes: ["身份", "堡垒"],
    eventTypes: ["身份账号", "特权运维"],
    tags: ["特权切换", ...AI],
    maturity: "L3",
    riskLevel: "high",
    score: 34,
    coverage: "T1078",
    sourceIds: ["bastion", "auth-gw", "zt-access"],
    fields: "timestamp, human, priv_accounts",
    judge: "同一自然人 30 分钟内使用≥3 个特权账号。",
    code: `def detect(event, graph):
    if graph.priv_accounts(event.human, "30m") >= 3:
        return Finding(severity="high", reason="priv_account_hop")
`,
  }),
  rule({
    id: "DET-PRIV-FIRST-USE",
    name: "非常用人员首次使用特权账号",
    subject: "account",
    assetTypes: ["身份", "堡垒"],
    eventTypes: ["特权运维", "身份账号"],
    tags: ["首次特权", ...AI],
    maturity: "L3",
    riskLevel: "medium",
    score: 24,
    coverage: "T1078",
    sourceIds: ["bastion", "auth-gw", "hr-lifecycle"],
    fields: "timestamp, human, account, first",
    judge: "账号为特权，使用人过去 90 天从未用过该账号，且不在值班名单。",
    code: `def detect(event, iam):
    if event.priv and iam.first_use(event.human, event.actor, 90) and event.human not in iam.oncall:
        return Finding(severity="medium", reason="priv_first_use")
`,
  }),
  rule({
    id: "DET-DORMANT-LOGIN",
    name: "沉默账号登录",
    subject: "account",
    assetTypes: ["身份"],
    eventTypes: ["登录认证", "身份账号"],
    tags: ["沉默账号", ...AI],
    maturity: "L3",
    riskLevel: "medium",
    score: 24,
    coverage: "T1078",
    sourceIds: ["auth-gw", "hr-lifecycle"],
    fields: "timestamp, account, silent_days",
    judge: "在职账号连续≥30 天无认证后突然成功登录。与僵尸复活互补：本规则不要求被重新启用。",
    code: `def detect(event, iam):
    if event.success and iam.status(event.actor) == "active" and iam.silent_days(event.actor) >= 30:
        return Finding(severity="medium", reason="dormant_login")
`,
  }),
  rule({
    id: "DET-OFFHOURS-PRIV",
    name: "非工作时间使用特权账号发起会话",
    subject: "account",
    assetTypes: ["堡垒", "DB", "身份"],
    eventTypes: ["特权运维", "登录认证"],
    tags: ["非工作特权", ...AI],
    maturity: "L3",
    riskLevel: "high",
    score: 34,
    coverage: "T1078.001",
    sourceIds: ["bastion", "auth-gw", "change-itsm"],
    fields: "timestamp, account, hour, ticket",
    judge: "特权账号在非工作时间开会话，且无应急单。",
    code: `def detect(event, cal, itsm):
    if event.priv and event.success and not cal.work_hour(event.time) and not itsm.emergency(event.actor):
        return Finding(severity="high", reason="offhours_priv")
`,
  }),
  rule({
    id: "DET-ACCT-CREATE",
    name: "异常账户创建",
    subject: "account",
    assetTypes: ["身份"],
    eventTypes: ["身份账号", "变更操作"],
    tags: ["建号", ...AI],
    maturity: "L3",
    riskLevel: "high",
    score: 36,
    coverage: "T1136",
    sourceIds: ["auth-gw", "linux-audit", "hr-lifecycle"],
    fields: "timestamp, actor, new_account, ticket",
    judge: "创建账号无入职/工单，或创建人为特权账号且新账号特权。",
    code: `def detect(event, itsm, hr):
    if event.action == "account.create" and not itsm.live(event.actor, "join") and not hr.pending_hire(event.new_account):
        return Finding(severity="high", reason="acct_create")
`,
  }),
  rule({
    id: "DET-ACCT-DELETE",
    name: "异常账户删除",
    subject: "account",
    assetTypes: ["身份"],
    eventTypes: ["身份账号", "变更操作"],
    tags: ["删号", ...AI],
    maturity: "L3",
    riskLevel: "high",
    score: 36,
    coverage: "T1531",
    sourceIds: ["auth-gw", "hr-lifecycle", "linux-audit"],
    fields: "timestamp, actor, target, ticket",
    judge: "删除在职或特权账号，无离职单。",
    code: `def detect(event, hr, itsm):
    if event.action == "account.delete" and hr.status_of(event.target) == "active" and not itsm.live(event.actor, "offboard"):
        return Finding(severity="high", reason="acct_delete")
`,
  }),
  rule({
    id: "DET-ACCT-REVOKE",
    name: "异常账户访问权限移除",
    subject: "account",
    assetTypes: ["身份"],
    eventTypes: ["身份账号", "变更操作"],
    tags: ["权限移除", ...AI],
    maturity: "L3",
    riskLevel: "medium",
    score: 22,
    coverage: "T1531",
    sourceIds: ["auth-gw", "change-itsm", "zt-access"],
    fields: "timestamp, actor, target, entitlement",
    judge: "核心业务权限被移除且无变更单，或与 HR 岗位变更不一致。",
    code: `def detect(event, itsm, hr):
    if event.action == "entitlement.remove" and event.tier == "core" and not itsm.covers(event) and not hr.role_change(event.target):
        return Finding(severity="medium", reason="odd_revoke")
`,
  }),
  rule({
    id: "DET-PASSWD-RESET",
    name: "异常密码重置",
    subject: "account",
    assetTypes: ["身份", "DB"],
    eventTypes: ["登录认证", "身份账号"],
    tags: ["密码重置", ...AI],
    maturity: "L3",
    riskLevel: "high",
    score: 34,
    coverage: "T1098",
    sourceIds: ["auth-gw", "gauss-cn", "linux-audit"],
    fields: "timestamp, account, hour, src_ip",
    judge: "特权账号非窗口重置口令，或重置后立刻异地登录。",
    code: `def detect(event, cal, geo):
    if event.action == "password_reset" and event.priv and not cal.work_hour(event.time):
        return Finding(severity="high", reason="priv_reset")
    if event.action == "password_reset" and geo.impossible(event.actor, event.time, event.src_ip):
        return Finding(severity="high", reason="reset_then_travel")
`,
  }),
  rule({
    id: "DET-SHADOW-ACCT",
    name: "使用特权账号新建影子账号、同名相似账号或隐藏账号",
    subject: "account",
    assetTypes: ["身份", "HOST"],
    eventTypes: ["身份账号", "特权运维", "撞库"],
    tags: ["影子账号", ...AI],
    maturity: "L3",
    riskLevel: "critical",
    score: 48,
    coverage: "T1136 / T1036",
    sourceIds: ["linux-audit", "auth-gw", "gauss-cn"],
    fields: "timestamp, actor, new_account, flags",
    judge: "特权账号创建 uid=0、名称相似、或隐藏/未登录壳账号。",
    code: `def detect(event, iam):
    if event.action == "account.create" and event.priv_actor:
        if event.uid == 0 or iam.lookalike(event.new_account) or event.shell in {"nologin","false"} and event.hidden:
            return Finding(severity="critical", reason="shadow_account")
`,
  }),
  rule({
    id: "DET-STALE-PRIV",
    name: "账号权限长期未使用但未回收",
    subject: "account",
    assetTypes: ["身份", "DB"],
    eventTypes: ["身份账号", "JIT权限", "特权运维"],
    tags: ["权限未回收", ...AI],
    maturity: "L3",
    riskLevel: "medium",
    score: 18,
    coverage: "T1078",
    sourceIds: ["auth-gw", "change-itsm", "das-sql"],
    fields: "timestamp, account, entitlement, last_used",
    judge: "高权限授权 unused_days≥90 仍有效。",
    code: `def detect(event, iam):
    if event.priv and iam.unused_days(event.actor, event.entitlement) >= 90:
        return Finding(severity="medium", reason="stale_priv")
`,
  }),
  rule({
    id: "DET-JIT-ACTOR-MISMATCH",
    name: "JIT申请人与实际使用人不一致",
    subject: "account",
    assetTypes: ["身份", "堡垒", "DB"],
    eventTypes: ["JIT权限", "特权运维"],
    tags: ["JIT", ...AI],
    maturity: "L4",
    riskLevel: "high",
    score: 42,
    coverage: "T1078",
    sourceIds: ["change-itsm", "auth-gw", "bastion"],
    fields: "timestamp, ticket, applicant, user",
    judge: "JIT 工单申请人与会话实际使用人不一致。",
    code: `def detect(event, itsm):
    t = itsm.jit(event.ticket)
    if t and t.applicant != event.actor:
        return Finding(severity="high", reason="jit_actor_mismatch")
`,
  }),
  rule({
    id: "DET-JIT-SCOPE-EXPIRY",
    name: "JIT超范围、超时使用及到期未回收",
    subject: "account",
    assetTypes: ["身份", "DB", "堡垒"],
    eventTypes: ["JIT权限", "特权运维"],
    tags: ["JIT", "未回收", ...AI],
    maturity: "L4",
    riskLevel: "high",
    score: 40,
    coverage: "T1078 / T1098",
    sourceIds: ["change-itsm", "auth-gw", "das-sql"],
    fields: "timestamp, ticket, scope, expiry, used",
    judge: "会话资产/库表超出工单范围，或超过有效期仍可认证。覆盖临时凭据生命周期失控。",
    code: `def detect(event, itsm):
    t = itsm.jit(event.ticket)
    if not t:
        return None
    if event.asset not in t.assets or event.table not in t.tables:
        return Finding(severity="high", reason="jit_out_of_scope")
    if event.time > t.expiry and event.success:
        return Finding(severity="high", reason="jit_not_revoked")
`,
  }),
  rule({
    id: "DET-JIT-PERMANENT",
    name: "JIT授权后创建永久权限",
    subject: "account",
    assetTypes: ["身份", "DB"],
    eventTypes: ["JIT权限", "变更操作"],
    tags: ["JIT", "永久权限", ...AI],
    maturity: "L3",
    riskLevel: "high",
    score: 42,
    coverage: "T1098",
    sourceIds: ["change-itsm", "auth-gw", "gauss-cn"],
    fields: "timestamp, ticket, grant, ttl",
    judge: "JIT 有效期内对同一主体授予无过期或 ttl>7 天的权限。",
    code: `def detect(event, itsm):
    if event.action == "grant" and itsm.jit_live(event.actor) and (event.ttl is None or event.ttl_days > 7):
        return Finding(severity="high", reason="jit_to_permanent")
`,
  }),
  rule({
    id: "DET-JIT-UNUSED",
    name: "JIT授权未使用或使用率长期异常",
    subject: "account",
    assetTypes: ["身份"],
    eventTypes: ["JIT权限", "特权运维"],
    tags: ["JIT", "未使用", ...AI],
    maturity: "L3",
    riskLevel: "low",
    score: 10,
    coverage: "T1078",
    sourceIds: ["change-itsm", "bastion", "auth-gw"],
    fields: "timestamp, ticket, used, rate",
    judge: "JIT 到期使用率为 0，或近 30 日同类工单使用率持续<10%。",
    code: `def detect(event, itsm):
    t = itsm.jit(event.ticket)
    if t and t.expired and t.use_count == 0:
        return Finding(severity="low", reason="jit_unused")
    if itsm.jit_use_rate(event.actor, 30) < 0.1 and itsm.jit_tickets(event.actor, 30) >= 5:
        return Finding(severity="low", reason="jit_low_use")
`,
  }),
  rule({
    id: "DET-JIT-BYPASS",
    name: "JIT授权后创建账号，修改重要文件等绕过行为",
    subject: "account",
    assetTypes: ["身份", "HOST", "DB"],
    eventTypes: ["JIT权限", "变更操作", "特权运维"],
    tags: ["JIT绕过", ...AI],
    maturity: "L3",
    riskLevel: "critical",
    score: 50,
    coverage: "T1098 / T1136",
    sourceIds: ["change-itsm", "linux-audit", "auth-gw"],
    fields: "timestamp, ticket, action, object",
    judge: "JIT 窗口内创建账号、改 sudoers/authorized_keys/crontab 或关审计。",
    code: `def detect(event, itsm):
    if not itsm.jit_live(event.actor):
        return None
    if event.action in {"account.create","edit_sudoers","edit_authorized_keys","disable_audit"}:
        return Finding(severity="critical", reason="jit_bypass")
`,
  }),
  rule({
    id: "DET-JIT-BULK-TICKET",
    name: "批量申请大量资产、库、表的临时权限",
    subject: "account",
    assetTypes: ["身份", "DB"],
    eventTypes: ["JIT权限", "特权运维"],
    tags: ["JIT批量", ...AI],
    maturity: "L3",
    riskLevel: "medium",
    score: 24,
    coverage: "T1078",
    sourceIds: ["change-itsm", "cmdb-topo"],
    fields: "timestamp, actor, assets, tables",
    judge: "单张 JIT 覆盖核心资产≥20 或敏感表≥50，或 24 小时连开多张大范围单。",
    code: `def detect(event, itsm):
    if event.jit_assets >= 20 or event.jit_tables >= 50:
        return Finding(severity="medium", reason="jit_bulk_scope")
    if itsm.jit_tickets(event.actor, "24h") >= 8:
        return Finding(severity="medium", reason="jit_ticket_burst")
`,
  }),
  rule({
    id: "DET-NO-TICKET-ADMIN",
    name: "未提交提权申请，但可以使用管理员权限",
    subject: "account",
    assetTypes: ["身份", "HOST", "DB"],
    eventTypes: ["JIT权限", "横向与权限", "特权运维"],
    tags: ["无单提权", ...AI],
    maturity: "L4",
    riskLevel: "critical",
    score: 50,
    coverage: "T1078 / T1068",
    sourceIds: ["linux-audit", "auth-gw", "change-itsm"],
    fields: "timestamp, account, action, ticket",
    judge: "出现 sudo/sysadmin/db owner 操作，但无有效 JIT/变更单。",
    code: `def detect(event, itsm):
    if event.admin_action and not itsm.live(event.actor, "jit") and not itsm.live(event.actor, "change"):
        return Finding(severity="critical", reason="admin_without_ticket")
`,
  }),
  rule({
    id: "DET-JIT-DURING-DML",
    name: "JIT授权期间批量查询、导出或修改敏感数据",
    subject: "account",
    assetTypes: ["DB", "API"],
    eventTypes: ["JIT权限", "数据渗漏", "查询访问"],
    tags: ["JIT期间操作", ...AI],
    maturity: "L3",
    riskLevel: "high",
    score: 40,
    coverage: "T1213 / T1565",
    sourceIds: ["das-sql", "change-itsm", "dsg-collect"],
    fields: "timestamp, ticket, rows, dml",
    judge: "JIT 有效期内对敏感对象批量 SELECT/导出或 DML，超出工单“只读排查”声明。",
    code: `def detect(event, itsm):
    t = itsm.jit_live(event.actor)
    if not t or not event.secret:
        return None
    if event.rows >= 10_000 or (event.command in {"INSERT","UPDATE","DELETE"} and t.intent == "readonly"):
        return Finding(severity="high", reason="jit_sensitive_burst")
`,
  }),
  rule({
    id: "DET-IDP-STALE-SESSION",
    name: "离职或停用账号仍持有效会话",
    subject: "account",
    assetTypes: ["身份", "HOST", "VPN"],
    eventTypes: ["身份账号", "登录认证"],
    tags: ["身份", "离职账号", ...AI],
    maturity: "L3",
    riskLevel: "high",
    score: 42,
    coverage: "T1078",
    sourceIds: ["idp-directory", "hr-lifecycle", "auth-gw"],
    fields: "account, status, mfa, session, last_login",
    judge: "身份目录为离职/停用，但认证网关仍有有效 STS 或会话。先吊销会话再核 HR。",
    code: `def detect(event, idp, hr):
    rec = idp.account(event.actor) or hr.lifecycle(event.actor)
    if not rec:
        return None
    if rec.status in {"offboard", "disabled", "pre_offboard"} and event.session_live:
        return Finding(severity="high", reason="stale_identity_session")
`,
  }),
  rule({
    id: "DET-CSPM-PUBLIC-ADMIN",
    name: "管理面端口或存储桶对公网暴露",
    subject: "asset",
    assetTypes: ["云配置", "HOST", "WEB"],
    eventTypes: ["云配置", "越权访问"],
    tags: ["云配置", "暴露面", ...AI],
    maturity: "L3",
    riskLevel: "high",
    score: 48,
    coverage: "T1190 / T1133",
    sourceIds: ["cspm-config", "cmdb-topo"],
    fields: "resource, type, port, cidr, public, bucket_acl",
    judge: "安全组 22/3389/3306 对 0.0.0.0/0，或对象存储公共读。按资产权重升级。",
    code: `def detect(finding, cmdb):
    admin = finding.port in {22, 3389, 3306, 6379} and finding.cidr == "0.0.0.0/0"
    bucket = finding.type == "bucket" and finding.public_read
    if not admin and not bucket:
        return None
    weight = cmdb.weight(finding.resource)
    return Finding(severity="critical" if weight >= 8 else "high", reason="public_admin_or_bucket")
`,
  }),
  rule({
    id: "DET-TIP-IOC-HIT",
    name: "资产出联命中威胁情报",
    subject: "ip",
    assetTypes: ["情报", "HOST", "DNS"],
    eventTypes: ["威胁情报", "隐蔽通道"],
    tags: ["威胁情报", "IOC", ...AI],
    maturity: "L3",
    riskLevel: "high",
    score: 50,
    coverage: "T1071 / T1105",
    sourceIds: ["tip-intel", "net-flow", "linux-audit"],
    fields: "ioc, type, family, confidence, src_ip, dst_ip",
    judge: "出联 IP/域名/哈希命中情报且置信≥0.8。高置信直接升事件，低置信仅记入资产风险。",
    code: `def detect(event, tip):
    hit = tip.lookup(event.dst_ip) or tip.lookup(event.domain) or tip.lookup(event.hash)
    if not hit or hit.confidence < 0.8:
        return None
    return Finding(severity="high", reason="tip_ioc_hit", mitre=["T1071"])
`,
  }),
];

export const CATALOG_RULE_IDS = CATALOG_DETECTIONS.map((d) => d.id);
