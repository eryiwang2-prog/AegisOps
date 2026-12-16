import type { DetectionRule } from "./types";

/** Rules the log simulator actually fires. SSH brute and failed-scan already live elsewhere. */
export const PIPELINE_RULE_IDS = [
  "DET-WEB-SUSPICIOUS",
  "DET-NOISE-SCAN",
  "DET-SSH-BRUTE-001",
  "DET-ACCOUNT-ANOMALY",
  "DET-FLAP",
  "DET-HEALTH",
  "DET-WAF-DENY",
  "DET-SQLI",
  "DET-XSS",
  "DET-LFI",
  "DET-WEBSHELL-REQ",
  "DET-RCE",
  "DET-DIR-SCAN",
];

function rule(partial: Omit<DetectionRule, "version" | "status" | "tests" | "owner" | "prompt" | "description" | "evidence"> & {
    windowSec?: number;
    evidence?: string;
  }): DetectionRule {
  return {
    version: "v1.0.0",
    status: "prod",
    tests: "8 passed",
    owner: "detection-eng",
    prompt: partial.judge ?? "",
    description: partial.judge ?? "",
    evidence: partial.evidence ?? "输出来源、资产、账号与原始行摘要。禁止回带请求体。",
    ...partial,
  };
}

/** Plain markers a request log would contain. Not an exploit string. */
export const SQLI_MARKERS = [
  "union select",
  "union all select",
  "select",
  "or 1=1",
  "or '1'='1'",
  "and 1=1",
  "information_schema",
  "sleep(",
  "benchmark(",
  "waitfor delay",
  "pg_sleep",
  "extractvalue",
  "updatexml",
  "into outfile",
  "load_file",
  "group_concat",
  "@@version",
  "xp_cmdshell",
  "drop table",
  "insert into",
  "delete from",
  "concat(",
  "char(",
] as const;

function markerOr(markers: readonly string[]) {
  return markers.map((item) => `marker: "${item}"`).join("\nOR ");
}

export const STATIC_PIPELINE_RULES: DetectionRule[] = [
  rule({
    id: "DET-WEB-SUSPICIOUS",
    name: "Web 可疑访问",
    coverage: "T1190",
    riskLevel: "high",
    score: 40,
    subject: "ip",
    assetTypes: ["WEB"],
    eventTypes: ["入侵事件"],
    tags: ["静态规则", "Web"],
    sourceIds: ["nginx"],
    fields: "src_ip, cnt, ok_cnt, fail_cnt",
    sourceQuery: `-- nginx · SLS SPL · soc-nginx-access · 窗口 60 秒
-- 路径和 method 在查询里过滤。静态判断只比较 cnt。
method: GET AND (path: /app/export* OR path: /static/miss*)
| SELECT src_ip,
    count(*) AS cnt,
    count_if(status >= 200 AND status < 300) AS ok_cnt,
    count_if(status >= 400) AS fail_cnt
  GROUP BY src_ip
  HAVING cnt >= 1
  LIMIT 500`,
    judge: `窗口 60 秒，按 src_ip 读聚合行。同时满足才告警：
method = GET
path 前缀为 /app/export，或前缀为 /static/miss
cnt >= 1
ok_cnt 是 status 200–299 的次数，fail_cnt 是 status >= 400 的次数。这两列不设门槛，成功与否交给后面的聚合。`,
    windowSec: 60,
    evidence: "输出 src_ip、cnt、ok_cnt、fail_cnt。不回带请求体。",
    code: `def detect(row):
    """row 是 60 秒聚合结果：src_ip, cnt, ok_cnt, fail_cnt。
    查询已限定 method=GET，path 前缀 /app/export 或 /static/miss。
    """
    if row.cnt >= 1:
        return Finding(severity="high", reason="web_suspicious_path")
    return None
`,
  }),
  rule({
    id: "DET-ACCOUNT-ANOMALY",
    name: "账号异常登录",
    coverage: "T1078",
    riskLevel: "high",
    score: 36,
    subject: "account",
    assetTypes: ["堡垒", "HOST"],
    eventTypes: ["登录认证", "身份账号"],
    tags: ["静态规则", "账号"],
    sourceIds: ["auth-gw", "linux-audit"],
    fields: "timestamp, account, src_ip, asset, result, mfa",
    sourceQuery: `-- auth-gw · Elasticsearch SQL · auth-gateway-* · 窗口 1分钟
-- 该源目录语言是 ES-DSL。计数改用 SQL，不把原始登录行交给模型。
SELECT account, COUNT(*) AS cnt
FROM "auth-gateway-*"
WHERE "@timestamp" >= NOW() - INTERVAL 60 SECONDS
  AND result = 'success' AND mfa = 'no'
GROUP BY account
HAVING COUNT(*) >= 1

-- linux-audit · SLS SPL · soc-linux-audit · 窗口 1分钟
result: success AND mfa: no | SELECT account, count(*) AS cnt GROUP BY account HAVING cnt >= 1 LIMIT 500`,
    judge: "单次登录成功且未做二次验证即告警。特权账号、夜间、变更窗都先出告警，是否压掉由后面的语义层决定。",
    windowSec: 60,
    code: `def detect(event):
    if event.result != "success":
        return None
    if event.mfa == "no":
        return Finding(severity="high", reason="login_without_mfa")
    return None
`,
  }),
  rule({
    id: "DET-FLAP",
    name: "检测状态抖动",
    coverage: "noise",
    riskLevel: "low",
    score: 5,
    subject: "asset",
    assetTypes: ["HOST", "堡垒"],
    eventTypes: ["登录认证"],
    tags: ["静态规则", "降噪"],
    sourceIds: ["edr"],
    fields: "timestamp, asset, check, state",
    sourceQuery: `-- edr · Elasticsearch SQL · edr-events-* · 窗口 30秒
-- 该源目录语言是 ES-DSL。计数改用 SQL。
SELECT asset, COUNT(*) AS cnt
FROM "edr-events-*"
WHERE "@timestamp" >= NOW() - INTERVAL 30 SECONDS
  AND check = 'ssh' AND state IN ('up', 'down')
GROUP BY asset
HAVING COUNT(*) >= 1`,
    judge: "同一资产的检测状态在 up 与 down 之间切换，单条即告警。第 1 层规则降噪会按抖动去掉。",
    windowSec: 30,
    code: `def detect(event):
    if event.check == "ssh" and event.state in {"up", "down"}:
        return Finding(severity="low", reason="state_flap")
    return None
`,
  }),
  rule({
    id: "DET-HEALTH",
    name: "探活请求",
    coverage: "noise",
    riskLevel: "low",
    score: 1,
    subject: "ip",
    assetTypes: ["WEB"],
    eventTypes: ["入侵事件"],
    tags: ["静态规则", "降噪"],
    sourceIds: ["nginx"],
    fields: "src_ip, cnt, ok_cnt, fail_cnt",
    sourceQuery: `-- nginx · SLS SPL · soc-nginx-access · 窗口 30 秒
-- 只统计 /health 的 200 和失败码。静态判断比较 cnt >= 5。
method: GET AND path: /health AND (status: 200 OR status >= 400)
| SELECT src_ip,
    count(*) AS cnt,
    count_if(status = 200) AS ok_cnt,
    count_if(status >= 400) AS fail_cnt
  GROUP BY src_ip
  HAVING cnt >= 5
  LIMIT 500`,
    judge: `窗口 30 秒，按 src_ip 读聚合行。同时满足才告警：
method = GET
path = /health
status = 200，或 status >= 400
cnt >= 5
不足 5 次不出告警。源地址在探活白名单时，告警仍先生成，第 1 层再标成已知无效。`,
    windowSec: 30,
    evidence: "输出 src_ip、cnt、ok_cnt、fail_cnt。不回带请求体。",
    code: `def detect(row):
    """row 是 30 秒聚合结果：src_ip, cnt, ok_cnt, fail_cnt。
    查询已限定 method=GET，path=/health，status=200 或 status>=400。
    """
    if row.cnt >= 5:
        return Finding(severity="low", reason="health_probe")
    return None
`,
  }),
  rule({
    id: "DET-WAF-DENY",
    name: "WAF 已拦截",
    coverage: "noise",
    riskLevel: "low",
    score: 8,
    subject: "ip",
    assetTypes: ["WEB"],
    eventTypes: ["入侵事件"],
    tags: ["静态规则", "降噪"],
    sourceIds: ["nginx"],
    fields: "timestamp, src_ip, asset, path, status",
    sourceQuery: `-- nginx · SLS SPL · soc-nginx-access · 窗口 30秒
waf: deny AND status: 403 | SELECT src_ip, count(*) AS cnt GROUP BY src_ip HAVING cnt >= 1 LIMIT 500`,
    judge: "WAF 拒绝的单条请求出告警。请求没有进到应用，第 1 层标为已知无效。",
    windowSec: 30,
    code: `def detect(event):
    if event.waf == "deny" and event.status == 403:
        return Finding(severity="low", reason="waf_blocked")
    return None
`,
  }),
  rule({
    id: "DET-SQLI",
    name: "SQL注入",
    coverage: "T1190",
    riskLevel: "high",
    score: 40,
    subject: "ip",
    assetTypes: ["WEB", "API"],
    eventTypes: ["入侵事件"],
    tags: ["静态规则", "Web"],
    sourceIds: ["nginx"],
    fields: "timestamp, src_ip, method, path, marker, status",
    sourceQuery: `-- nginx · SLS SPL · soc-nginx-access · 窗口 60秒
${markerOr(SQLI_MARKERS)}
| SELECT src_ip, count(*) AS cnt GROUP BY src_ip HAVING cnt >= 1 LIMIT 500`,
    judge: `单条访问的 marker 命中下列任一特征即出告警：${SQLI_MARKERS.join("、")}。同一来源、同一目标收成事件。`,
    windowSec: 60,
    evidence: "来源、目标、marker、状态码。不回带完整语句。",
    code: `def detect(event):
    marker = (event.marker or "").lower()
    tokens = (${SQLI_MARKERS.map((item) => `"${item}"`).join(", ")})
    if any(tok in marker for tok in tokens):
        return Finding(severity="high", reason="sql_injection")
    return None
`,
  }),
  rule({
    id: "DET-XSS",
    name: "跨站脚本",
    coverage: "T1189",
    riskLevel: "medium",
    score: 30,
    subject: "ip",
    assetTypes: ["WEB"],
    eventTypes: ["入侵事件"],
    tags: ["静态规则", "Web"],
    sourceIds: ["nginx"],
    fields: "timestamp, src_ip, method, path, marker, status",
    sourceQuery: `-- nginx · SLS SPL · soc-nginx-access · 窗口 60秒
marker: "<script>" OR marker: "javascript:" OR marker: onerror
| SELECT src_ip, count(*) AS cnt GROUP BY src_ip HAVING cnt >= 1 LIMIT 500`,
    judge: "单条访问的 marker 含 <script>、javascript: 或 onerror 即出告警。同一来源、同一目标收成事件。",
    windowSec: 60,
    evidence: "来源、目标、marker、状态码。不回带脚本正文。",
    code: `def detect(event):
    marker = (event.marker or "").lower()
    if any(tok in marker for tok in ("<script>", "javascript:", "onerror")):
        return Finding(severity="medium", reason="xss")
    return None
`,
  }),
  rule({
    id: "DET-LFI",
    name: "文件包含",
    coverage: "T1083",
    riskLevel: "medium",
    score: 30,
    subject: "ip",
    assetTypes: ["WEB"],
    eventTypes: ["入侵事件"],
    tags: ["静态规则", "Web"],
    sourceIds: ["nginx"],
    fields: "timestamp, src_ip, method, path, marker, status",
    sourceQuery: `-- nginx · SLS SPL · soc-nginx-access · 窗口 60秒
path: "../" OR path: "/etc/passwd" OR path: "win.ini"
| SELECT src_ip, count(*) AS cnt GROUP BY src_ip HAVING cnt >= 1 LIMIT 500`,
    judge: "单条访问的路径含 ../、/etc/passwd 或 win.ini 即出告警。同一来源、同一目标收成事件。",
    windowSec: 60,
    evidence: "来源、目标、路径、状态码。不回带文件内容。",
    code: `def detect(event):
    path = event.path or ""
    if "../" in path or "/etc/passwd" in path or "win.ini" in path:
        return Finding(severity="medium", reason="file_include")
    return None
`,
  }),
  rule({
    id: "DET-WEBSHELL-REQ",
    name: "Webshell",
    coverage: "T1505.003",
    riskLevel: "high",
    score: 45,
    subject: "ip",
    assetTypes: ["WEB"],
    eventTypes: ["入侵事件"],
    tags: ["静态规则", "Web"],
    sourceIds: ["nginx"],
    fields: "timestamp, src_ip, method, path, marker, bytes, status",
    sourceQuery: `-- nginx · SLS SPL · soc-nginx-access · 窗口 60秒
method: POST AND (path: "*.php" OR path: "*.jsp") AND bytes >= 100000
| SELECT src_ip, count(*) AS cnt GROUP BY src_ip HAVING cnt >= 1 LIMIT 500`,
    judge: "单条大体积 POST 打到 .php 或 .jsp，或带密码校验，即出告警。同一来源、同一目标收成事件。",
    windowSec: 60,
    evidence: "来源、目标、方法、路径、体积、状态码。不回带上传正文。",
    code: `def detect(event):
    path = (event.path or "").lower()
    big = int(event.bytes or 0) >= 100000
    script = path.endswith(".php") or path.endswith(".jsp")
    if event.method == "POST" and script and (big or event.marker == "password"):
        return Finding(severity="high", reason="webshell")
    return None
`,
  }),
  rule({
    id: "DET-RCE",
    name: "命令执行",
    coverage: "T1059",
    riskLevel: "high",
    score: 45,
    subject: "ip",
    assetTypes: ["WEB"],
    eventTypes: ["入侵事件"],
    tags: ["静态规则", "Web"],
    sourceIds: ["nginx"],
    fields: "timestamp, src_ip, method, path, marker, status",
    sourceQuery: `-- nginx · SLS SPL · soc-nginx-access · 窗口 60秒
marker: eval OR marker: system OR marker: cmd
| SELECT src_ip, count(*) AS cnt GROUP BY src_ip HAVING cnt >= 1 LIMIT 500`,
    judge: "单条访问的 marker 为 eval、system 或 cmd 即出告警。同一来源、同一目标收成事件。",
    windowSec: 60,
    evidence: "来源、目标、marker、状态码。不回带命令正文。",
    code: `def detect(event):
    marker = (event.marker or "").lower()
    if marker in {"eval", "system", "cmd"}:
        return Finding(severity="high", reason="rce")
    return None
`,
  }),
  rule({
    id: "DET-DIR-SCAN",
    name: "敏感路径扫描",
    coverage: "T1083",
    riskLevel: "medium",
    score: 25,
    subject: "ip",
    assetTypes: ["WEB"],
    eventTypes: ["入侵事件"],
    tags: ["静态规则", "Web"],
    sourceIds: ["nginx"],
    fields: "timestamp, src_ip, method, path, marker, status",
    sourceQuery: `-- nginx · SLS SPL · soc-nginx-access · 窗口 60秒
path: "/.git*" OR path: "/.env" OR path: "/phpinfo.php" OR path: "/admin/backup*"
| SELECT src_ip, count(*) AS cnt GROUP BY src_ip HAVING cnt >= 1 LIMIT 500`,
    judge: "单条访问打到 .git、.env、phpinfo.php 或后台备份即出告警。同一来源、同一目标收成事件。",
    windowSec: 60,
    evidence: "来源、目标、路径、状态码。不回带文件内容。",
    code: `def detect(event):
    path = event.path or ""
    if any(tok in path for tok in ("/.git", "/.env", "/phpinfo.php", "/admin/backup")):
        return Finding(severity="medium", reason="sensitive_path")
    return None
`,
  }),
];
