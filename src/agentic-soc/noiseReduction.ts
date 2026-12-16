function windowLabel(sec: number) {
  if (sec === 30) return "30秒";
  if (sec === 60) return "1分钟";
  if (sec > 0 && sec % 60 === 0) return `${sec / 60}分钟`;
  return `${sec}秒`;
}

export type SimFamily =
  | "Web攻击"
  | "扫描探测"
  | "远程登录暴力破解"
  | "账号异常登录"
  | "抖动"
  | "探活"
  | "WAF拦截"
  | "正常访问"
  | "SQL注入"
  | "跨站脚本"
  | "文件包含"
  | "Webshell"
  | "命令执行"
  | "敏感路径扫描";

export type Priority = "严重" | "高" | "中" | "低";

type Outcome = "failed" | "blocked" | "success" | "flap" | "benign" | "normal";
type Rank = "critical" | "high" | "medium" | "drop" | "none";

type Draft = {
  family: SimFamily;
  src: string;
  asset: string;
  account: string;
  outcome: Outcome;
  signature: string;
  hour: number;
  minute: number;
  second?: number;
  knownInvalid: boolean;
  flap: boolean;
  group: string;
  rank: Rank;
};

export type SimLog = {
  id: string;
  at: string;
  family: SimFamily;
  line: string;
  src: string;
  asset: string;
  account: string;
  outcome: Outcome;
};

type Alert = {
  id: string;
  logId: string;
  line: string;
  at: string;
  hour: number;
  family: SimFamily;
  src: string;
  asset: string;
  account: string;
  outcome: Outcome;
  signature: string;
  fingerprint: string;
  group: string;
  knownInvalid: boolean;
  flap: boolean;
  rank: Rank;
  ruleId: string;
  windowSec: number;
  /** 这条告警收进的原始日志。同一行为在窗口内只留一条。 */
  logIds: string[];
  fingerprints: string[];
  hits: number;
  /** 窗口内最后一条日志的时间。单条时与 at 相同。 */
  endAt: string;
};

export type Layer1 = "留下" | "重复" | "抖动" | "已知无效";
export type SemanticMark = "保留" | "压掉" | "未进入";

export type LogRow = {
  id: string;
  at: string;
  family: SimFamily;
  line: string;
  src: string;
  asset: string;
  account: string;
  alertId: string | null;
  ruleId: string | null;
  verdict: "未告警" | "已告警";
};

export type AlertRow = {
  id: string;
  at: string;
  logId: string;
  line: string;
  family: SimFamily;
  ruleId: string;
  src: string;
  asset: string;
  account: string;
  outcome: string;
  fingerprint: string;
  layer1: Layer1;
  intentId: string | null;
  intentTitle: string | null;
  semantic: SemanticMark;
  note: string;
};

export type IntentEvent = {
  id: string;
  title: string;
  family: SimFamily;
  src: string;
  asset: string;
  account: string;
  alerts: number;
  first: string;
  last: string;
  hour: number;
  priority: Priority;
  keep: boolean;
  why: string;
  suggestion: string;
  route: string;
  alertIds: string[];
  /** 收进这条意图的原始日志条数。告警条数见 alerts。 */
  hits: number;
  /** 聚合键，例如 ssh|203.0.113.122|10.0.5.94 */
  groupKey: string;
  /** 这条意图为什么把多条告警收成一条 */
  groupBy: string;
  windowSec: number;
  /** 序列跨度超过固定窗口，说明滑动窗口向后扩展过。 */
  extended: boolean;
  /** 语义层把几段窗口序列收成这一条。1 表示没有再合并。 */
  segments: number;
  spanSec: number;
  ruleId: string;
};

export type NoiseRun = {
  day: string;
  seed: number;
  semanticAdapter: "local-policy";
  semanticNote: string;
  logs: number;
  benignSkipped: number;
  staticAlerts: number;
  funnel: {
    id: string;
    name: string;
    input: number;
    output: number;
    detail: string;
  }[];
  ruleDrops: { reason: string; count: number }[];
  routes: { channel: string; count: number }[];
  logsDetail: LogRow[];
  alertsDetail: AlertRow[];
  events: IntentEvent[];
  suppressed: number;
};

export const NOISE_DAY = "2026-09-22";
const DAY = NOISE_DAY;

const RULE_WINDOW: Record<string, number> = {
  "DET-SSH-BRUTE-001": 60,
  "DET-WEB-SUSPICIOUS": 60,
  "DET-ACCOUNT-ANOMALY": 60,
  "DET-NOISE-SCAN": 30,
  "DET-FLAP": 30,
  "DET-HEALTH": 30,
  "DET-WAF-DENY": 30,
  "DET-SQLI": 60,
  "DET-XSS": 60,
  "DET-LFI": 60,
  "DET-WEBSHELL-REQ": 60,
  "DET-RCE": 60,
  "DET-DIR-SCAN": 60,
};

const RULE_NAME: Record<string, string> = {
  "DET-WEB-SUSPICIOUS": "Web 可疑访问",
  "DET-NOISE-SCAN": "试探扫描",
  "DET-SSH-BRUTE-001": "远程登录暴力破解",
  "DET-ACCOUNT-ANOMALY": "账号异常登录",
  "DET-FLAP": "检测状态抖动",
  "DET-HEALTH": "探活请求",
  "DET-WAF-DENY": "WAF 已拦截",
  "DET-SQLI": "SQL注入",
  "DET-XSS": "跨站脚本",
  "DET-LFI": "文件包含",
  "DET-WEBSHELL-REQ": "Webshell",
  "DET-RCE": "命令执行",
  "DET-DIR-SCAN": "敏感路径扫描",
};

const RULE: Record<SimFamily, string> = {
  Web攻击: "DET-WEB-SUSPICIOUS",
  扫描探测: "DET-NOISE-SCAN",
  远程登录暴力破解: "DET-SSH-BRUTE-001",
  账号异常登录: "DET-ACCOUNT-ANOMALY",
  抖动: "DET-FLAP",
  探活: "DET-HEALTH",
  WAF拦截: "DET-WAF-DENY",
  正常访问: "",
  SQL注入: "DET-SQLI",
  跨站脚本: "DET-XSS",
  文件包含: "DET-LFI",
  Webshell: "DET-WEBSHELL-REQ",
  命令执行: "DET-RCE",
  敏感路径扫描: "DET-DIR-SCAN",
};

const ATTACK_FAMILIES = new Set<SimFamily>(["SQL注入", "跨站脚本", "文件包含", "Webshell", "命令执行", "敏感路径扫描"]);

const WEB_ATTACKS: {
  family: SimFamily;
  rank: Rank;
  hour: number;
  rows: { method: string; path: string; marker: string; status: string; bytes?: string }[];
}[] = [
  {
    family: "SQL注入",
    rank: "high",
    hour: 7,
    rows: [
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
    ].map((marker) => ({ method: "GET", path: "/agentic-soc/api/search", marker, status: "403" })),
  },
  {
    family: "跨站脚本",
    rank: "medium",
    hour: 9,
    rows: [
      { method: "GET", path: "/comment", marker: "<script>", status: "403" },
      { method: "GET", path: "/comment", marker: "javascript:", status: "403" },
      { method: "GET", path: "/comment", marker: "onerror", status: "403" },
    ],
  },
  {
    family: "文件包含",
    rank: "medium",
    hour: 11,
    rows: [
      { method: "GET", path: "/download/../etc/passwd", marker: "../", status: "403" },
      { method: "GET", path: "/download/../win.ini", marker: "../", status: "403" },
      { method: "GET", path: "/include/../etc/passwd", marker: "/etc/passwd", status: "403" },
    ],
  },
  {
    family: "Webshell",
    rank: "high",
    hour: 13,
    rows: [
      { method: "POST", path: "/upload/gate.php", marker: ".php", status: "403", bytes: "240000" },
      { method: "POST", path: "/upload/gate.jsp", marker: ".jsp", status: "403", bytes: "180000" },
      { method: "POST", path: "/upload/gate.php", marker: "password", status: "403", bytes: "240000" },
    ],
  },
  {
    family: "命令执行",
    rank: "high",
    hour: 15,
    rows: [
      { method: "POST", path: "/agentic-soc/api/run", marker: "eval", status: "403" },
      { method: "POST", path: "/agentic-soc/api/run", marker: "system", status: "403" },
      { method: "POST", path: "/agentic-soc/api/run", marker: "cmd", status: "403" },
    ],
  },
  {
    family: "敏感路径扫描",
    rank: "medium",
    hour: 17,
    rows: [
      { method: "GET", path: "/.git/HEAD", marker: ".git", status: "404" },
      { method: "GET", path: "/.env", marker: ".env", status: "404" },
      { method: "GET", path: "/phpinfo.php", marker: "phpinfo.php", status: "404" },
      { method: "GET", path: "/admin/backup.zip", marker: "backup", status: "404" },
    ],
  },
];

function at(hour: number, minute: number, second: number) {
  const p = (n: number) => String(n).padStart(2, "0");
  return `${DAY}T${p(hour)}:${p(minute)}:${p(second)}+08:00`;
}

function lineOf(draft: Draft, when: string) {
  if (draft.family === "远程登录暴力破解") {
    const verb = draft.outcome === "success" ? "Accepted password" : "Failed password";
    return `${when} host=${draft.asset} sshd ${verb} user=${draft.account} src=${draft.src} ${draft.signature}`;
  }
  if (draft.family === "账号异常登录") {
    return `${when} account=${draft.account} asset=${draft.asset} src=${draft.src} result=${draft.outcome} mfa=no change=${draft.rank === "drop" ? "yes" : "no"}`;
  }
  if (draft.family === "WAF拦截") {
    return `${when} waf=deny src=${draft.src} asset=${draft.asset} path=${draft.signature} status=403`;
  }
  if (draft.family === "探活") {
    return `${when} asset=${draft.asset} src=${draft.src} method=GET path=/health status=${draft.signature}`;
  }
  if (draft.family === "抖动") {
    return `${when} asset=${draft.asset} check=ssh state=${draft.signature}`;
  }
  if (draft.family === "正常访问") {
    return `${when} asset=${draft.asset} src=${draft.src} method=GET path=/api/schedule status=200`;
  }
  if (draft.family === "扫描探测") {
    const [kind, path] = draft.signature.split("|");
    const status = kind === "dicom_echo" ? "failed" : "404";
    return `${when} asset=${draft.asset} src=${draft.src} category=${kind} path=${path} status=${status}`;
  }
  if (ATTACK_FAMILIES.has(draft.family)) {
    const [method, path, marker, status, bytes] = draft.signature.split("|");
    const size = bytes && bytes !== "0" ? ` bytes=${bytes}` : "";
    return `${when} asset=${draft.asset} src=${draft.src} method=${method} path=${path} marker=${marker}${size} status=${status}`;
  }
  const status = draft.outcome === "success" ? 200 : 404;
  return `${when} asset=${draft.asset} src=${draft.src} method=GET path=${draft.signature} status=${status}`;
}

function push(out: Draft[], draft: Draft) {
  out.push(draft);
}

function fill(out: Draft[], count: number, make: (index: number) => Draft) {
  for (let i = 0; i < count; i++) push(out, make(i));
}

function buildDrafts(): Draft[] {
  const out: Draft[] = [];
  fill(out, 12, (i) => ({
    family: "正常访问",
    src: `10.0.8.${i + 1}`,
    asset: "门诊门户",
    account: "",
    outcome: "normal",
    signature: "schedule",
    hour: 9,
    minute: i * 4,
    knownInvalid: false,
    flap: false,
    group: "",
    rank: "none",
  }));
  for (let srcIndex = 0; srcIndex < 2; srcIndex++) {
    const src = `203.0.113.${srcIndex + 1}`;
    const asset = "门诊门户";
    (["scan", "injection_fail", "dicom_echo"] as const).forEach((kind, n) => {
      push(out, {
        family: "扫描探测",
        src,
        asset,
        account: "",
        outcome: "failed",
        signature: `${kind}|/probe-${srcIndex}-${n}`,
        hour: 1,
        minute: srcIndex * 10 + n * 2,
        knownInvalid: false,
        flap: false,
        group: `scan|${src}|${asset}`,
        rank: "medium",
      });
    });
  }
  fill(out, 6, (i) => ({
    family: "WAF拦截",
    src: `198.51.100.${i + 1}`,
    asset: "门诊门户",
    account: "",
    outcome: "blocked",
    signature: `/blocked-${i}`,
    hour: 8,
    minute: i * 3,
    knownInvalid: true,
    flap: false,
    group: "",
    rank: "none",
  }));
  // 同一源 20 秒内 6 次 /health，含 200 和失败码，达到 cnt >= 5。
  for (const [n, status] of [200, 200, 503, 200, 404, 200].entries()) {
    push(out, {
      family: "探活",
      src: "10.0.0.80",
      asset: "PACS 前置",
      account: "dicom",
      outcome: "benign",
      signature: String(status),
      hour: 0,
      minute: 0,
      second: n * 4,
      knownInvalid: true,
      flap: false,
      group: "health|10.0.0.80|PACS 前置",
      rank: "none",
    });
  }
  // 另一源每小时 1 次，30 秒内不足 5 次，只留日志。
  fill(out, 3, (i) => ({
    family: "探活",
    src: "10.0.0.81",
    asset: "PACS 前置",
    account: "dicom",
    outcome: "benign",
    signature: "200",
    hour: 2 + i,
    minute: 10,
    second: 0,
    knownInvalid: false,
    flap: false,
    group: "",
    rank: "none",
  }));
  fill(out, 6, (i) => ({
    family: "抖动",
    src: "10.0.5.104",
    asset: "堡垒跳板",
    account: "",
    outcome: "flap",
    signature: i % 2 === 0 ? "down" : "up",
    hour: 9,
    minute: i,
    knownInvalid: false,
    flap: true,
    group: "",
    rank: "none",
  }));

  const ssh = (
    src: string,
    asset: string,
    alerts: number,
    rank: Draft["rank"],
    hour: number,
    minute: number,
    withSuccess: boolean,
  ) => {
    const group = `ssh|${src}|${asset}`;
    for (let n = 0; n < alerts; n++) {
      const success = withSuccess && n === alerts - 1;
      push(out, {
        family: "远程登录暴力破解",
        src,
        asset,
        account: "root",
        outcome: success ? "success" : "failed",
        signature: `pid-${src}-${n}`,
        hour,
        minute,
        second: n * 8,
        knownInvalid: false,
        flap: false,
        group,
        rank,
      });
    }
  };
  ssh("203.0.113.122", "10.0.5.94", 7, "critical", 2, 2, true);
  ssh("203.0.113.108", "10.0.6.201", 6, "high", 14, 8, false);
  // 成功之后固定窗口已结束。前面已有多条，滑动窗口把这次失败接上，仍是同一条事件。
  push(out, {
    family: "远程登录暴力破解",
    src: "203.0.113.122",
    asset: "10.0.5.94",
    account: "root",
    outcome: "failed",
    signature: "pid-203.0.113.122-late",
    hour: 2,
    minute: 23,
    second: 20,
    knownInvalid: false,
    flap: false,
    group: "ssh|203.0.113.122|10.0.5.94",
    rank: "critical",
  });

  const web = (src: string, rank: Draft["rank"], hour: number, success: boolean) => {
    const asset = "门诊门户";
    const group = `web|${src}|${asset}`;
    for (let n = 0; n < 4; n++) {
      push(out, {
        family: "Web攻击",
        src,
        asset,
        account: "",
        outcome: success && n === 3 ? "success" : "failed",
        signature: success ? `/app/export-${n}` : `/static/miss-${src}-${n}`,
        hour,
        minute: 10,
        second: n * 8,
        knownInvalid: false,
        flap: false,
        group,
        rank,
      });
    }
  };
  web("198.51.100.46", "critical", 13, true);
  web("198.51.100.52", "high", 15, false);

  const account = (name: string, asset: string, src: string, hour: number, rank: Draft["rank"]) => {
    for (let n = 0; n < 2; n++) {
      push(out, {
        family: "账号异常登录",
        src,
        asset,
        account: name,
        outcome: "success",
        signature: `${name}-${n}`,
        hour,
        minute: 12 + n,
        knownInvalid: false,
        flap: false,
        group: `acct|${name}|${asset}`,
        rank,
      });
    }
  };
  account("root-night", "HIS-CORE", "10.20.8.21", 3, "high");
  account("user-day", "堡垒跳板", "10.20.8.40", 16, "medium");

  const seeds = out.filter((row) => row.group && row.family !== "扫描探测" && row.rank !== "drop" && row.rank !== "none");
  for (const seed of seeds) {
    push(out, { ...seed, minute: (seed.minute + 1) % 60 });
  }
  WEB_ATTACKS.forEach((attack, attackIndex) => {
    for (let srcIndex = 0; srcIndex < 1; srcIndex++) {
      const src = `203.0.113.${180 + attackIndex}`;
      const asset = "门诊门户";
      attack.rows.forEach((row, rowIndex) => {
        push(out, {
          family: attack.family,
          src,
          asset,
          account: "",
          outcome: "failed",
          signature: `${row.method}|${row.path}|${row.marker}|${row.status}|${row.bytes ?? "0"}|${srcIndex}-${rowIndex}`,
          hour: attack.hour + Math.floor((rowIndex * 3) / 60),
          minute: (rowIndex * 3) % 60,
          knownInvalid: false,
          flap: false,
          group: `atk|${attack.family}|${src}|${asset}`,
          rank: attack.rank,
        });
      });
    }
  });
  return out;
}

function healthBurst(drafts: Draft[]) {
  const bySrc = new Map<string, number[]>();
  drafts.forEach((draft, index) => {
    if (draft.family !== "探活") return;
    const list = bySrc.get(draft.src) ?? [];
    list.push(index);
    bySrc.set(draft.src, list);
  });
  const hit = new Set<number>();
  for (const indexes of bySrc.values()) {
    const ordered = [...indexes].sort(
      (a, b) => Date.parse(at(drafts[a].hour, drafts[a].minute, drafts[a].second ?? 0))
        - Date.parse(at(drafts[b].hour, drafts[b].minute, drafts[b].second ?? 0)),
    );
    let start = 0;
    for (let end = 0; end < ordered.length; end++) {
      const endMs = Date.parse(at(drafts[ordered[end]].hour, drafts[ordered[end]].minute, drafts[ordered[end]].second ?? 0));
      let startMs = Date.parse(at(drafts[ordered[start]].hour, drafts[ordered[start]].minute, drafts[ordered[start]].second ?? 0));
      while (endMs - startMs > 30_000) {
        start += 1;
        startMs = Date.parse(at(drafts[ordered[start]].hour, drafts[ordered[start]].minute, drafts[ordered[start]].second ?? 0));
      }
      if (end - start + 1 >= 5) {
        for (let cursor = start; cursor <= end; cursor++) hit.add(ordered[cursor]);
      }
    }
  }
  return hit;
}

function toAlerts(drafts: Draft[]): { logs: SimLog[]; alerts: Alert[]; benign: number; healthMiss: number } {
  const logs: SimLog[] = [];
  const alerts: Alert[] = [];
  let benign = 0;
  let healthMiss = 0;
  const healthHit = healthBurst(drafts);
  const healthLeader = new Map<string, number>();
  for (const index of healthHit) {
    const src = drafts[index]?.src ?? "";
    const current = healthLeader.get(src);
    if (current == null || index < current) healthLeader.set(src, index);
  }
  drafts.forEach((draft, index) => {
    const when = at(draft.hour, draft.minute, draft.second ?? index % 60);
    const log: SimLog = {
      id: `LOG-${index + 1}`,
      at: when,
      family: draft.family,
      line: lineOf(draft, when),
      src: draft.src,
      asset: draft.asset,
      account: draft.account,
      outcome: draft.outcome,
    };
    logs.push(log);
    if (draft.family === "正常访问") {
      benign += 1;
      return;
    }
    if (draft.family === "探活" && !healthHit.has(index)) {
      healthMiss += 1;
      return;
    }
    if (draft.family === "探活" && healthLeader.get(draft.src) !== index) return;
    const members = draft.family === "探活"
      ? [...healthHit].filter((item) => drafts[item]?.src === draft.src)
      : [];
    const okCnt = members.filter((item) => drafts[item]?.signature === "200").length;
    const line = draft.family === "探活"
      ? `${when} src=${draft.src} method=GET path=/health cnt=${members.length} ok_cnt=${okCnt} fail_cnt=${members.length - okCnt} window=30s`
      : log.line;
    alerts.push({
      id: `ALT-${alerts.length + 1}`,
      logId: log.id,
      line,
      at: when,
      hour: draft.hour,
      family: draft.family,
      src: draft.src,
      asset: draft.asset,
      account: draft.account,
      outcome: draft.outcome,
      signature: draft.signature,
      fingerprint: `${draft.family}|${draft.src}|${draft.asset}|${draft.signature}`,
      group: draft.group,
      knownInvalid: draft.knownInvalid,
      flap: draft.flap,
      rank: draft.rank,
      ruleId: RULE[draft.family],
      windowSec: RULE_WINDOW[RULE[draft.family]] ?? 60,
      logIds: [log.id],
      fingerprints: [`${draft.family}|${draft.src}|${draft.asset}|${draft.signature}`],
      hits: 1,
      endAt: when,
    });
  });
  return { logs, alerts, benign, healthMiss };
}

function ruleDenoise(alerts: Alert[]) {
  const seen = new Set<string>();
  const kept: Alert[] = [];
  const tagged = new Map<string, Layer1>();
  const drops = { 重复: 0, 抖动: 0, 已知无效: 0 };
  const ordered = [...alerts].sort((a, b) => a.at.localeCompare(b.at) || a.id.localeCompare(b.id));
  for (const alert of ordered) {
    if (alert.knownInvalid) {
      drops.已知无效 += 1;
      tagged.set(alert.id, "已知无效");
      continue;
    }
    if (alert.flap) {
      drops.抖动 += 1;
      tagged.set(alert.id, "抖动");
      continue;
    }
    const prints = alert.fingerprints.length ? alert.fingerprints : [alert.fingerprint];
    if (prints.some((item) => seen.has(item))) {
      drops.重复 += 1;
      tagged.set(alert.id, "重复");
      continue;
    }
    for (const item of prints) seen.add(item);
    tagged.set(alert.id, "留下");
    kept.push(alert);
  }
  return { kept, drops, tagged };
}

function suggestion(family: SimFamily, priority: Priority) {
  if (family === "远程登录暴力破解" && priority === "严重") return "临时禁用该账号远程登录，并核对是否本人。";
  if (family === "远程登录暴力破解") return "失败已成组。核对是否随后成功，必要时限制源地址。";
  if (family === "Web攻击" && priority === "严重") return "确认站点是否被写入，隔离主机并保留访问证据。";
  if (family === "Web攻击") return "访问未成功。收紧该路径，不必单独外呼。";
  if (family === "扫描探测") return "核对是否授权扫描。未授权则限制该源地址。";
  if (family === "SQL注入") return "限制该源地址，并检查参数有没有进到数据库。";
  if (family === "跨站脚本") return "限制该源地址，并检查页面有没有回显脚本。";
  if (family === "文件包含") return "限制该源地址，并确认没有读到系统文件。";
  if (family === "Webshell") return "隔离上传目录，阻止该脚本继续被访问。";
  if (family === "命令执行") return "限制该源地址，并核对有没有拉起系统进程。";
  if (family === "敏感路径扫描") return "限制该源地址，并确认敏感文件没有被取走。";
  if (priority === "高") return "核对接班与变更单。未授权则吊销会话。";
  return "记入账号基线，只开工单，不即时外呼。";
}

function whyOf(family: SimFamily, priority: Priority, alerts: number, dropped: boolean) {
  if (dropped && family === "远程登录暴力破解") return `同源仅 ${alerts} 次失败，未形成爆破意图。`;
  if (dropped && family === "Web攻击") return "同一来源只打到不存在的路径，没有成功访问。";
  if (dropped) return "落在变更窗内，按已知运维处理。";
  if (priority === "严重" && family === "远程登录暴力破解") return `这 ${alerts} 次尝试里出现成功登录。`;
  if (priority === "严重") return `同源 ${alerts} 次访问后出现成功响应。`;
  if (family === "远程登录暴力破解") return `这 ${alerts} 次失败收成一次爆破序列。`;
  if (family === "Web攻击") return `同源 ${alerts} 次访问收成一次 Web 意图。`;
  if (family === "扫描探测") return `这 ${alerts} 次是失败扫描、注入探测或 DICOM 探活。没有成功，但这是试探，要生成事件告警。`;
  if (family === "SQL注入") return `这 ${alerts} 次请求命中 SQL 注入特征，如 union select、information_schema、sleep(、into outfile、xp_cmdshell。按 SQL 注入生成事件。`;
  if (family === "跨站脚本") return `这 ${alerts} 次请求带有 script、javascript: 或 onerror，按跨站脚本生成事件。`;
  if (family === "文件包含") return `这 ${alerts} 次请求用 ../ 访问 /etc/passwd 或 win.ini，按文件包含生成事件。`;
  if (family === "Webshell") return `这 ${alerts} 次是大体积 POST，路径为 .php 或 .jsp，并带有密码校验，按 Webshell 生成事件。`;
  if (family === "命令执行") return `这 ${alerts} 次请求带有 eval、system 或 cmd，按命令执行生成事件。`;
  if (family === "敏感路径扫描") return `这 ${alerts} 次在探测 .git、.env、phpinfo.php 或后台备份，按敏感路径扫描生成事件。`;
  if (priority === "高") return "特权账号在非工作时间登录，且没有变更单。";
  return "账号偏离日常来源，优先级中。";
}

function routeOf(priority: Priority, hour: number) {
  if (priority === "严重") return "钉钉立即 · 工单";
  if (priority === "高" && hour >= 8 && hour < 20) return "钉钉";
  if (priority === "高") return "邮件 · 非即时";
  return "工单";
}

function groupByOf(key: string) {
  if (key.startsWith("ssh|")) return "同一源 IP、同一主机";
  if (key.startsWith("web|")) return "同一源 IP、同一资产";
  if (key.startsWith("acct|")) return "同一账号、同一资产";
  if (key.startsWith("scan|")) return "同一源 IP、同一资产";
  if (key.startsWith("atk|")) return "同一源 IP、同一资产";
  return "同一指纹";
}

function groupDetail(events: IntentEvent[]) {
  const buckets = new Map<string, { groups: number; alerts: number; hits: number }>();
  for (const event of events) {
    const bucket = buckets.get(event.groupBy) ?? { groups: 0, alerts: 0, hits: 0 };
    bucket.groups += 1;
    bucket.alerts += event.alerts;
    bucket.hits += event.hits;
    buckets.set(event.groupBy, bucket);
  }
  return [...buckets.entries()]
    .map(([name, bucket]) => `${name} ${bucket.groups} 组 ${bucket.alerts} 条告警 · ${bucket.hits} 条日志`)
    .join(" · ");
}

/** Fixed window, then slide forward when the window already holds more than one event. */
function slideOf(rows: Alert[]) {
  const sorted = [...rows].sort((a, b) => a.at.localeCompare(b.at) || a.id.localeCompare(b.id));
  const out: { rows: Alert[]; extended: boolean }[] = [];
  let current: Alert[] = [];
  let origin = 0;
  let horizon = 0;
  const close = () => {
    if (!current.length) return;
    const last = Date.parse(current[current.length - 1]?.at ?? "");
    const windowMs = (current[0]?.windowSec ?? 60) * 1000;
    out.push({ rows: current, extended: current.length > 1 && last - origin > windowMs });
    current = [];
  };
  for (const row of sorted) {
    const at = Date.parse(row.at);
    if (!current.length) {
      current = [row];
      origin = at;
      horizon = at + row.windowSec * 1000;
      continue;
    }
    if (at <= horizon) {
      current.push(row);
      if (current.length > 1) horizon = at + row.windowSec * 1000;
    } else {
      close();
      current = [row];
      origin = at;
      horizon = at + row.windowSec * 1000;
    }
  }
  close();
  return out;
}

function correlate(alerts: Alert[]): IntentEvent[] {
  const groups = new Map<string, Alert[]>();
  for (const alert of alerts) {
    const key = alert.group || alert.fingerprint;
    const list = groups.get(key) ?? [];
    list.push(alert);
    groups.set(key, list);
  }
  const events: IntentEvent[] = [];
  for (const rows of groups.values()) {
    const clusters = slideOf(rows);
    clusters.forEach((cluster, index) => {
      const first = cluster.rows[0];
      if (!first) return;
      const dropped = first.rank === "drop";
      const priority: Priority = dropped
        ? "低"
        : first.rank === "critical"
          ? "严重"
          : first.rank === "high"
            ? "高"
            : "中";
      const times = cluster.rows.map((row) => row.at).sort();
      const firstAt = times[0] ?? first.at;
      const lastAt = times.at(-1) ?? first.at;
      const hour = Math.min(...cluster.rows.map((row) => row.hour));
      const groupKey = first.group || first.fingerprint;
      const spanSec = Math.max(0, Math.round((Date.parse(lastAt) - Date.parse(firstAt)) / 1000));
      const hits = cluster.rows.reduce((sum, row) => sum + row.hits, 0);
      const slide = cluster.extended
        ? `固定窗口 ${windowLabel(first.windowSec)} 里已有多条，滑动窗口向后扩展，序列跨度 ${spanSec} 秒。`
        : `固定窗口 ${windowLabel(first.windowSec)} 内收成一条序列，跨度 ${spanSec} 秒。`;
      const split = index > 0 ? "与上一条序列的间隔超过固定窗口，没有接上。" : "";
      events.push({
        id: `INT-${events.length + 1}`,
        title: RULE_NAME[first.ruleId] ?? first.family,
        ruleId: first.ruleId,
        groupKey,
        groupBy: groupByOf(groupKey),
        family: first.family,
        src: first.src,
        asset: first.asset,
        account: first.account,
        alerts: cluster.rows.length,
        hits,
        first: firstAt,
        last: lastAt,
        hour,
        priority,
        keep: !dropped,
        why: `${slide}${whyOf(first.family, priority, hits, dropped)}${split}`,
        suggestion: dropped ? "不通知。" : suggestion(first.family, priority),
        route: dropped ? "不通知" : routeOf(priority, hour),
        alertIds: cluster.rows.map((row) => row.id),
        windowSec: first.windowSec,
        extended: cluster.extended,
        segments: 1,
        spanSec,
      });
    });
  }
  return events;
}

const PRIORITY_RANK: Priority[] = ["低", "中", "高", "严重"];

function behaviorKey(event: IntentEvent) {
  if (event.groupKey.startsWith("ssh|") || event.groupKey.startsWith("web|") || event.groupKey.startsWith("acct|") || event.groupKey.startsWith("scan|") || event.groupKey.startsWith("atk|")) {
    return `${event.ruleId}|${event.src}|${event.asset}|${event.account}`;
  }
  return "";
}

function mergeSegments(parts: IntentEvent[]): IntentEvent {
  const ordered = [...parts].sort((a, b) => a.first.localeCompare(b.first) || a.id.localeCompare(b.id));
  const first = ordered[0];
  if (!first) throw new Error("empty behavior segment");
  const best = ordered.reduce((chosen, item) =>
    PRIORITY_RANK.indexOf(item.priority) > PRIORITY_RANK.indexOf(chosen.priority) ? item : chosen, first);
  let maxGap = 0;
  for (let index = 1; index < ordered.length; index++) {
    const prev = ordered[index - 1];
    const next = ordered[index];
    if (!prev || !next) continue;
    const gap = Math.round((Date.parse(next.first) - Date.parse(prev.last)) / 1000);
    if (gap > maxGap) maxGap = gap;
  }
  const last = ordered[ordered.length - 1] ?? first;
  const spanSec = Math.max(0, Math.round((Date.parse(last.last) - Date.parse(first.first)) / 1000));
  const hits = ordered.reduce((sum, item) => sum + item.hits, 0);
  const keep = ordered.some((item) => item.keep);
  const who = first.account ? `、账号 ${first.account}` : "";
  return {
    ...best,
    id: first.id,
    alerts: ordered.reduce((sum, item) => sum + item.alerts, 0),
    hits,
    first: first.first,
    last: last.last,
    hour: Math.min(...ordered.map((item) => item.hour)),
    priority: best.priority,
    keep,
    why: `源 ${first.src}、目标 ${first.asset}${who} 相同，行为都是${first.title}。中间间隔 ${maxGap} 秒，时间拉长仍是一件事，${ordered.length} 段收成一条事件。${whyOf(first.family, best.priority, hits, !keep)}`,
    suggestion: keep ? suggestion(first.family, best.priority) : "不通知。",
    route: keep ? routeOf(best.priority, Math.min(...ordered.map((item) => item.hour))) : "不通知",
    alertIds: ordered.flatMap((item) => item.alertIds),
    extended: spanSec > first.windowSec,
    segments: ordered.length,
    spanSec,
  };
}

function stitchBehavior(events: IntentEvent[]) {
  const buckets = new Map<string, IntentEvent[]>();
  const solo: IntentEvent[] = [];
  for (const event of events) {
    const key = behaviorKey(event);
    if (!key) {
      solo.push(event);
      continue;
    }
    const list = buckets.get(key) ?? [];
    list.push(event);
    buckets.set(key, list);
  }
  const merged = [...solo];
  const joined: { family: string; src: string; asset: string; parts: number; gapSec: number }[] = [];
  for (const parts of buckets.values()) {
    const one = parts[0];
    if (!one || parts.length === 1) {
      if (one) merged.push(one);
      continue;
    }
    const event = mergeSegments(parts);
    merged.push(event);
    joined.push({
      family: event.title,
      src: event.src,
      asset: event.asset,
      parts: parts.length,
      gapSec: event.spanSec,
    });
  }
  merged.sort((a, b) => a.first.localeCompare(b.first) || a.id.localeCompare(b.id));
  return {
    events: merged.map((event, index) => ({ ...event, id: `INT-${index + 1}` })),
    joined,
  };
}

function semanticDetail(joined: { family: string; src: string; asset: string; parts: number }[], dropped: number) {
  const watched = ["远程登录暴力破解", "Web 可疑访问", "账号异常登录", "试探扫描", "SQL注入", "跨站脚本", "文件包含", "Webshell", "命令执行", "敏感路径扫描"];
  const quiet = watched.filter((name) => !joined.some((item) => item.family === name));
  const hits = joined
    .map((item) => `${item.family} ${item.src} → ${item.asset}，${item.parts} 段收成一条`)
    .join("；");
  const found = hits || "没有源、目标、行为相同却被时间切开的事件";
  const already = quiet.length ? `${quiet.join("、")}已经各是一条。` : "";
  return `盘查 ${watched.join("、")}。${found}。${already}压掉 ${dropped} 条低价值事件。`;
}

function layerNote(alert: Alert, layer1: Layer1) {
  if (layer1 === "重复") return "相同指纹已有更早一条，这条不重复计数。";
  if (layer1 === "抖动") return "检测状态来回切换，按抖动去掉。";
  if (layer1 === "已知无效" && alert.family === "WAF拦截") return "请求已被拦截，已知无效。";
  if (layer1 === "已知无效") return "探活白名单，已知无效。";
  return "";
}

function detailRows(logs: SimLog[], alerts: Alert[], tagged: Map<string, Layer1>, intents: IntentEvent[]) {
  const byAlert = new Map<string, IntentEvent>();
  for (const intent of intents) {
    for (const id of intent.alertIds) byAlert.set(id, intent);
  }
  const logsDetail: LogRow[] = logs.map((log) => {
    const alert = alerts.find((item) => item.logIds.includes(log.id));
    return {
      id: log.id,
      at: log.at,
      family: log.family,
      line: log.line,
      src: log.src,
      asset: log.asset,
      account: log.account,
      alertId: alert?.id ?? null,
      ruleId: alert?.ruleId ?? null,
      verdict: alert ? "已告警" : "未告警",
    };
  });
  logsDetail.sort((a, b) => a.at.localeCompare(b.at) || a.id.localeCompare(b.id));
  const alertsDetail: AlertRow[] = alerts.map((alert) => {
    const layer1 = tagged.get(alert.id) ?? "留下";
    const intent = byAlert.get(alert.id);
    const semantic: SemanticMark = layer1 !== "留下" ? "未进入" : intent?.keep ? "保留" : "压掉";
    return {
      id: alert.id,
      at: alert.at,
      logId: alert.logId,
      line: alert.line,
      family: alert.family,
      ruleId: alert.ruleId,
      src: alert.src,
      asset: alert.asset,
      account: alert.account,
      outcome: alert.outcome,
      fingerprint: alert.fingerprint,
      layer1,
      intentId: intent?.id ?? null,
      intentTitle: intent?.title ?? null,
      semantic,
      note: layer1 === "留下" ? (intent?.why ?? "") : layerNote(alert, layer1),
    };
  });
  alertsDetail.sort((a, b) => a.at.localeCompare(b.at) || a.id.localeCompare(b.id));
  return { logsDetail, alertsDetail };
}

export function runNoiseSimulation(seed = 1): NoiseRun {
  const drafts = buildDrafts();
  const { logs, alerts, benign, healthMiss } = toAlerts(drafts);
  const { kept, drops, tagged } = ruleDenoise(alerts);
  const sequenced = correlate(kept);
  const { events: grouped, joined } = stitchBehavior(sequenced);
  const keptEvents = grouped.filter((event) => event.keep);
  const events = [...grouped].sort(
    (a, b) => Number(b.keep) - Number(a.keep) || priorityRank(a.priority) - priorityRank(b.priority) || b.alerts - a.alerts,
  );
  const routes = new Map<string, number>();
  for (const event of keptEvents) routes.set(event.route, (routes.get(event.route) ?? 0) + 1);
  const { logsDetail, alertsDetail } = detailRows(logs, alerts, tagged, grouped);
  return {
    day: DAY,
    seed,
    semanticAdapter: "local-policy",
    semanticNote: "未配置模型地址。源、目标、行为相同就收成一条事件，没有调用大模型。",
    logs: logs.length,
    benignSkipped: benign,
    staticAlerts: alerts.length,
    funnel: [
      {
        id: "static",
        name: "静态检测",
        input: logs.length,
        output: alerts.length,
        detail: `${benign} 条正常访问不告警；探活 30 秒内不足 5 次的 ${healthMiss} 条也不告警。其余按单条日志出告警`,
      },
      {
        id: "l1",
        name: "规则降噪",
        input: alerts.length,
        output: kept.length,
        detail: `重复 ${drops.重复} · 抖动 ${drops.抖动} · 已知无效 ${drops.已知无效}`,
      },
      {
        id: "l2",
        name: "关联聚合",
        input: kept.length,
        output: sequenced.length,
        detail: `${groupDetail(sequenced)}。窗口长度固定；窗口里多于一条时，从最后一条再向后滑一个窗口`,
      },
      {
        id: "l3",
        name: "语义降噪",
        input: sequenced.length,
        output: keptEvents.length,
        detail: semanticDetail(joined, grouped.length - keptEvents.length),
      },
      {
        id: "l4",
        name: "智能通知",
        input: keptEvents.length,
        output: keptEvents.length,
        detail: "严重随时钉钉并开工单；高危分值班内外；中危只开工单",
      },
    ],
    ruleDrops: [
      { reason: "重复", count: drops.重复 },
      { reason: "抖动", count: drops.抖动 },
      { reason: "已知无效", count: drops.已知无效 },
    ],
    routes: [...routes.entries()].map(([channel, count]) => ({ channel, count })),
    logsDetail,
    alertsDetail,
    events,
    suppressed: grouped.length - keptEvents.length,
  };
}

function priorityRank(priority: Priority) {
  if (priority === "严重") return 0;
  if (priority === "高") return 1;
  return 2;
}
