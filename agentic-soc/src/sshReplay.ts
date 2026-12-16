type RiskLevel = "critical" | "high" | "medium" | "low";

export const SSH_BRUTE_RULE_ID = "DET-SSH-BRUTE-001";
export const SSH_BRUTE_SOURCE_ID = "linux-audit";
export const SSH_REPLAY_EXECUTOR = "ssh-brute-15m-20-v1";
export const SSH_REPLAY_WINDOW = {
  from: "2026-09-20T06:00:00+08:00",
  to: "2026-09-20T06:30:00+08:00",
};

export type SshAuthEvent = {
  timestamp: string;
  host: string;
  pid: string;
  account: string;
  src_ip: string;
  result: "failed" | "success";
  auth_method?: string;
};

export type SshReplayEvidence = {
  src_ip: string;
  account: string;
  host: string;
  first_seen: string;
  last_seen: string;
  failures_15m: number;
  attempts_1m: number;
  distinct_accounts: number;
  accounts: string[];
  success_after: boolean;
};

export type SshReplayFinding = SshReplayEvidence & {
  severity: RiskLevel;
  reason: "ssh_brute_force" | "ssh_brute_force_success" | "ssh_password_spray";
};

export type SshReplayRequest = {
  ruleId: typeof SSH_BRUTE_RULE_ID;
  sourceId: typeof SSH_BRUTE_SOURCE_ID;
  from: string;
  to: string;
  maxRows: number;
};

export type SshReplayResult = {
  runId: string;
  ruleId: typeof SSH_BRUTE_RULE_ID;
  sourceId: typeof SSH_BRUTE_SOURCE_ID;
  executor: typeof SSH_REPLAY_EXECUTOR;
  executedAt: string;
  from: string;
  to: string;
  query: string;
  scanned: number;
  findings: SshReplayFinding[];
  evidence: SshReplayEvidence[];
  elapsedMs: number;
};

const WINDOW_MS = 15 * 60 * 1000;
const SPRAY_WINDOW_MS = 60 * 1000;
const SUCCESS_GRACE_MS = 5 * 60 * 1000;
const FAILURE_THRESHOLD = 20;
const SPRAY_ATTEMPT_THRESHOLD = 5;
const SPRAY_ACCOUNT_THRESHOLD = 3;

function eventTime(row: SshAuthEvent) {
  return new Date(row.timestamp).getTime();
}

function safeEvent(row: unknown): row is SshAuthEvent {
  if (!row || typeof row !== "object") return false;
  const value = row as Partial<SshAuthEvent>;
  return (
    typeof value.timestamp === "string" &&
    Number.isFinite(new Date(value.timestamp).getTime()) &&
    typeof value.host === "string" &&
    typeof value.pid === "string" &&
    typeof value.account === "string" &&
    typeof value.src_ip === "string" &&
    (value.result === "failed" || value.result === "success")
  );
}

const SSH_LINE =
  /^(?<mon>[A-Z][a-z]{2}) (?<day>\d{1,2}) (?<time>\d{2}:\d{2}:\d{2}) (?<host>\S+) sshd\[(?<pid>\d+)\]: (?<message>.+)$/;
const MONTH: Record<string, number> = {
  Jan: 1, Feb: 2, Mar: 3, Apr: 4, May: 5, Jun: 6,
  Jul: 7, Aug: 8, Sep: 9, Oct: 10, Nov: 11, Dec: 12,
};

/** Parse and normalize sshd syslog. Multiple lines for one sshd PID become one authentication attempt. */
export function parseSshdLog(raw: string, year = 2026): SshAuthEvent[] {
  const attempts = new Map<string, SshAuthEvent>();
  for (const line of raw.split(/\r?\n/)) {
    const match = SSH_LINE.exec(line.trim());
    if (!match?.groups) continue;
    const message = match.groups.message;
    const invalid = /Invalid user (\S+) from ([\d.]+)/.exec(message);
    const failed = /Failed password for (?:invalid user )?(\S+) from ([\d.]+)/.exec(message);
    const closed = /Connection closed by authenticating user (\S+) ([\d.]+).*\[preauth\]/.exec(message);
    const accepted = /Accepted \S+ for (\S+) from ([\d.]+)/.exec(message);
    const auth = accepted ?? failed ?? invalid ?? closed;
    if (!auth) continue;
    const month = MONTH[match.groups.mon];
    if (!month) continue;
    const date = `${year}-${String(month).padStart(2, "0")}-${match.groups.day.padStart(2, "0")}T${match.groups.time}+08:00`;
    const key = `${match.groups.host}\u0000${match.groups.pid}`;
    const previous = attempts.get(key);
    attempts.set(key, {
      timestamp: previous?.timestamp ?? date,
      host: match.groups.host,
      pid: match.groups.pid,
      account: auth[1],
      src_ip: auth[2],
      result: accepted ? "success" : "failed",
      auth_method: /password/i.test(message) ? "password" : previous?.auth_method ?? "unknown",
    });
  }
  return [...attempts.values()].sort((a, b) => eventTime(a) - eventTime(b));
}

export function validateSshReplayRequest(input: unknown): SshReplayRequest {
  if (!input || typeof input !== "object") throw new Error("请求体必须是对象");
  const req = input as Partial<SshReplayRequest>;
  if (req.ruleId !== SSH_BRUTE_RULE_ID) throw new Error("规则不在受限执行白名单");
  if (req.sourceId !== SSH_BRUTE_SOURCE_ID) throw new Error("数据源不在规则授权范围");
  const from = new Date(req.from ?? "").getTime();
  const to = new Date(req.to ?? "").getTime();
  if (!Number.isFinite(from) || !Number.isFinite(to) || to <= from) throw new Error("时间窗口无效");
  if (to - from > 24 * 60 * 60 * 1000) throw new Error("单次回放窗口不得超过 24 小时");
  const maxRows = Math.floor(Number(req.maxRows));
  if (!Number.isFinite(maxRows) || maxRows < 1 || maxRows > 5000) throw new Error("maxRows 必须在 1–5000");
  return {
    ruleId: SSH_BRUTE_RULE_ID,
    sourceId: SSH_BRUTE_SOURCE_ID,
    from: req.from as string,
    to: req.to as string,
    maxRows,
  };
}

/**
 * Fixed-plan executor: no eval, Function constructor, shell, network, or Python.
 * The published detect() documents this exact plan; only normalized SSH fields enter it.
 */
export function executeSshReplay(rows: unknown[], req: SshReplayRequest, startedAt = Date.now()): SshReplayResult {
  const from = new Date(req.from).getTime();
  const to = new Date(req.to).getTime();
  const events = rows
    .filter(safeEvent)
    .filter((row) => {
      const ts = eventTime(row);
      return ts >= from && ts <= to;
    })
    .sort((a, b) => eventTime(a) - eventTime(b))
    .slice(0, req.maxRows);

  const bySourceHost = new Map<string, SshAuthEvent[]>();
  for (const row of events) {
    const key = `${row.src_ip}\u0000${row.host}`;
    bySourceHost.set(key, [...(bySourceHost.get(key) ?? []), row]);
  }

  const findings: SshReplayFinding[] = [];
  for (const subjectRows of bySourceHost.values()) {
    const failures = subjectRows.filter((row) => row.result === "failed");
    let best15m: SshAuthEvent[] = [];
    let best1m: SshAuthEvent[] = [];
    for (let left = 0, right = 0; left < failures.length; left += 1) {
      if (right < left) right = left;
      while (right < failures.length && eventTime(failures[right]) - eventTime(failures[left]) <= WINDOW_MS) right += 1;
      const window = failures.slice(left, right);
      if (window.length > best15m.length) best15m = window;
      const oneMinute = window.filter((row) => eventTime(row) - eventTime(failures[left]) <= SPRAY_WINDOW_MS);
      if (oneMinute.length > best1m.length) best1m = oneMinute;
    }
    const sprayAccounts = [...new Set(best1m.map((row) => row.account))];
    const isSpray =
      best1m.length >= SPRAY_ATTEMPT_THRESHOLD && sprayAccounts.length >= SPRAY_ACCOUNT_THRESHOLD;
    const byAccount = new Map<string, SshAuthEvent[]>();
    for (const row of best15m) byAccount.set(row.account, [...(byAccount.get(row.account) ?? []), row]);
    const targeted = [...byAccount.values()].sort((a, b) => b.length - a.length)[0] ?? [];
    const isTargeted = targeted.length >= FAILURE_THRESHOLD;
    if (!isSpray && !isTargeted) continue;
    const best = isSpray ? best1m : targeted;
    const accounts = [...new Set(best.map((row) => row.account))];
    const first = best[0];
    const last = best[best.length - 1];
    const successAfter = subjectRows.some((row) => {
      const ts = eventTime(row);
      return row.result === "success" && ts >= eventTime(last) && ts <= eventTime(last) + SUCCESS_GRACE_MS;
    });
    findings.push({
      src_ip: first.src_ip,
      account: first.account,
      host: first.host,
      first_seen: first.timestamp,
      last_seen: last.timestamp,
      failures_15m: best15m.length,
      attempts_1m: best1m.length,
      distinct_accounts: accounts.length,
      accounts,
      success_after: successAfter,
      severity: successAfter || isSpray ? "high" : "medium",
      reason: successAfter ? "ssh_brute_force_success" : isSpray ? "ssh_password_spray" : "ssh_brute_force",
    });
  }

  const executedAt = new Date().toISOString();
  return {
    runId: `ssh-${Date.now().toString(36)}`,
    ruleId: SSH_BRUTE_RULE_ID,
    sourceId: SSH_BRUTE_SOURCE_ID,
    executor: SSH_REPLAY_EXECUTOR,
    executedAt,
    from: req.from,
    to: req.to,
    query: `source=linux-audit process=sshd timestamp:[${req.from} TO ${req.to}] fields=timestamp,host,pid,account,src_ip,result limit=${req.maxRows}`,
    scanned: events.length,
    findings,
    evidence: findings.map(({ severity: _severity, reason: _reason, ...evidence }) => evidence),
    elapsedMs: Math.max(1, Date.now() - startedAt),
  };
}

