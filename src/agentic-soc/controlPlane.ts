import type { CaseRecord } from "./types";
import { SSH_BRUTE_RULE_ID, SSH_BRUTE_SOURCE_ID, type SshReplayResult } from "./sshReplay";

export type ControlTool =
  | "firewall.block_ip"
  | "firewall.isolate_network"
  | "firewall.rollback"
  | "edr.host.isolate"
  | "edr.file.quarantine"
  | "edr.ssh_baseline.get"
  | "edr.account.remote_login.disable_temp"
  | "edr.ssh_hardening.apply"
  | "edr.rollback";

export type ControlToolCall = {
  serverId: "firewall-control" | "edr-control";
  tool: ControlTool;
  label: string;
  risk: "read" | "high";
  arguments: Record<string, unknown>;
};

export type ControlToolResult = {
  serverId: ControlToolCall["serverId"];
  tool: ControlTool;
  status: "observed" | "applied" | "failed";
  actionId: string;
  message: string;
  executedAt: string;
  expiresAt?: string;
  rollbackToken?: string;
  adapter?: "embedded-dev" | "private-gateway";
  data?: Record<string, unknown>;
};

export type SshBaseline = {
  host: string;
  passwordAuthentication: boolean;
  permitRootLogin: boolean;
  maxAuthTries: number;
  fail2banEnabled: boolean;
  localAccounts: string[];
  checkedAt: string;
  actionId: string;
  source: "edr" | "fixture";
};

export type DispositionCheckState = "pass" | "warn" | "fail" | "open";

export type DispositionCheck = {
  id: "result" | "risk" | "business" | "effect";
  label: string;
  state: DispositionCheckState;
  detail: string;
};

export type DispositionReview = {
  summary: string;
  businessAck: "ok" | "hurt" | null;
  checks: DispositionCheck[];
};

export type ContainmentExecution = {
  caseId: string;
  approvedBy: string;
  startedAt: string;
  finishedAt: string;
  ok: boolean;
  pending?: boolean;
  kind?: "apply" | "rollback" | "withdraw";
  results: ControlToolResult[];
  review?: DispositionReview;
};

async function invokeControl(
  call: ControlToolCall,
  context: { caseId: string; approvedBy?: string; idempotencyKey: string },
): Promise<ControlToolResult> {
  const response = await fetch("/agentic-soc/api/private-cloud/mcp/invoke", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      serverId: call.serverId,
      tool: call.tool,
      arguments: call.arguments,
      context,
    }),
  });
  const payload = (await response.json().catch(() => null)) as (ControlToolResult & { error?: string }) | null;
  if (!response.ok || !payload) {
    throw new Error(payload?.error || `${call.tool} 调用失败（HTTP ${response.status}）`);
  }
  return payload;
}

export async function inspectSshBaseline(result: SshReplayResult): Promise<SshBaseline> {
  const finding = result.findings[0];
  if (!finding) throw new Error("没有 SSH 命中，不能读取基线");
  const response = await invokeControl(
    {
      serverId: "edr-control",
      tool: "edr.ssh_baseline.get",
      label: "读取 SSH 登录失败防护基线",
      risk: "read",
      arguments: { host: finding.host },
    },
    {
      caseId: `SSH-${result.runId}`,
      idempotencyKey: `${result.runId}:baseline`,
    },
  );
  const data = response.data ?? {};
  return {
    host: finding.host,
    passwordAuthentication: data.passwordAuthentication === true,
    permitRootLogin: data.permitRootLogin === true,
    maxAuthTries: Number(data.maxAuthTries ?? 0),
    fail2banEnabled: data.fail2banEnabled === true,
    localAccounts: Array.isArray(data.localAccounts) ? data.localAccounts.map(String) : [],
    checkedAt: response.executedAt,
    actionId: response.actionId,
    source: data.source === "fixture" || response.adapter === "embedded-dev" ? "fixture" : "edr",
  };
}

export function sshContainmentPlan(result: SshReplayResult, baseline: SshBaseline): ControlToolCall[] {
  const finding = result.findings[0];
  if (!finding) return [];
  const attackedAccounts = finding.accounts.filter((account) => baseline.localAccounts.includes(account));
  const plan: ControlToolCall[] = [
    {
      serverId: "firewall-control",
      tool: "firewall.block_ip",
      label: `防火墙封禁源 IP ${finding.src_ip}（4h）`,
      risk: "high",
      arguments: {
        sourceIp: finding.src_ip,
        scope: finding.host,
        direction: "ingress",
        ttlSeconds: 14_400,
        reason: finding.reason,
      },
    },
  ];
  if (attackedAccounts.length > 0) {
    plan.push({
      serverId: "edr-control",
      tool: "edr.account.remote_login.disable_temp",
      label: `EDR 临时禁用 ${attackedAccounts.join("、")} 远程登录（30m）`,
      risk: "high",
      arguments: {
        host: finding.host,
        accounts: attackedAccounts,
        ttlSeconds: 1800,
        reason: finding.reason,
      },
    });
  }
  if (
    baseline.passwordAuthentication ||
    baseline.permitRootLogin ||
    baseline.maxAuthTries > 3 ||
    !baseline.fail2banEnabled
  ) {
    plan.push({
      serverId: "edr-control",
      tool: "edr.ssh_hardening.apply",
      label: `EDR 对 ${finding.host} 下发 SSH 应急加固策略`,
      risk: "high",
      arguments: {
        host: finding.host,
        profile: "ssh-brute-emergency-v1",
        changes: {
          MaxAuthTries: 3,
          PermitRootLogin: "no",
          PasswordAuthentication: "no",
          Fail2ban: "enabled",
        },
      },
    });
  }
  return plan;
}

export const SSH_BRUTE_CASE_ID = "INC-SSH-20260920-0615";

/** Seeded from private-cloud/sshd.log: 192.168.1.100 sprayed admin/root/user against server1. */
export function sshBruteSeedCase(): CaseRecord {
  return {
    id: SSH_BRUTE_CASE_ID,
    title: "远程登录暴力破解",
    why: "192.168.1.100 在 12 秒内对 server1 发起 5 次远程登录失败，账号覆盖 admin、root、user。linux-audit 回放命中 DET-SSH-BRUTE-001（1 分钟尝试≥5 且账号≥3）。未见成功登录。",
    family: "登录认证",
    severity: "high",
    status: "queued",
    nextStatus: "awaiting_chatops",
    tenantFrom: "hq",
    tenantTo: "xinghe",
    actor: "192.168.1.100",
    asset: "server1",
    receivedAt: "06:15:34",
    waitMin: 11,
    alertCount: 5,
    confidence: 0,
    mitre: [],
    mitreAfter: [
      { tactic: "Credential Access", technique: "Password Guessing", id: "T1110.001" },
      { tactic: "Credential Access", technique: "Password Spraying", id: "T1110.003" },
    ],
    ocsf: "待调查映射",
    ocsfAfter: "Authentication · 远程登录暴力破解",
    wait: "linux-audit 回放命中 · 待调查",
    ruleId: SSH_BRUTE_RULE_ID,
    snippet:
      "192.168.1.100 → server1 · Invalid user admin/root/user · Failed password for root ×2 · 5 次 / 12s",
    sourceId: SSH_BRUTE_SOURCE_ID,
    sourceQuery:
      "source=linux-audit process=sshd timestamp:[2026-09-20T06:00:00+08:00 TO 2026-09-20T06:30:00+08:00] fields=timestamp,host,pid,account,src_ip,result",
    queryLang: "SPL",
    containItems: ["防火墙封禁源 IP 192.168.1.100（4h）"],
  };
}

export function caseFromSshReplay(
  result: SshReplayResult,
  baseline: SshBaseline,
  plan: ControlToolCall[],
): CaseRecord | null {
  const finding = result.findings[0];
  if (!finding) return null;
  const seed = sshBruteSeedCase();
  return {
    ...seed,
    why: `${finding.src_ip} 在 1 分钟内对 ${finding.host} 尝试 ${finding.attempts_1m} 次，涉及 ${finding.distinct_accounts} 个账号（${finding.accounts.join("、")}）。EDR 基线显示 MaxAuthTries=${baseline.maxAuthTries}、root 远程登录=${baseline.permitRootLogin ? "允许" : "禁止"}、Fail2ban=${baseline.fail2banEnabled ? "启用" : "未启用"}。未见成功登录。`,
    severity: finding.severity,
    actor: finding.src_ip,
    asset: finding.host,
    alertCount: finding.attempts_1m,
    snippet: `${finding.src_ip} → ${finding.host} · ${finding.attempts_1m} 次 / ${finding.distinct_accounts} 账号`,
    sourceQuery: result.query,
    wait:
      baseline.source === "edr"
        ? "linux-audit 已回放 · EDR 基线已核验 · 待调查"
        : seed.wait,
    containItems: plan.map((item) => item.label),
    controlPlan: plan,
    sshBaseline: baseline,
  };
}

/** Convert existing case language to concrete MCP tools; explicit case plans always take precedence. */
export function containmentPlanForCase(rec: CaseRecord, labels: string[]): ControlToolCall[] {
  if (rec.controlPlan?.length) return rec.controlPlan;
  return labels.flatMap((label): ControlToolCall[] => {
    if (/网段|VLAN/.test(label)) {
      return [{
        serverId: "firewall-control",
        tool: "firewall.isolate_network",
        label,
        risk: "high",
        arguments: { network: rec.asset, mode: "deny-east-west", reason: rec.id },
      }];
    }
    if (/webshell|恶意文件|清除|下线/.test(label) && /webshell|恶意|下线/.test(`${rec.title} ${label}`)) {
      return [{
        serverId: "edr-control",
        tool: "edr.file.quarantine",
        label,
        risk: "high",
        arguments: { host: rec.asset, evidenceRef: rec.id, quarantine: true },
      }];
    }
    if (/隔离.*主机|隔离.*终端|隔离.*节点/.test(label)) {
      return [{
        serverId: "edr-control",
        tool: "edr.host.isolate",
        label,
        risk: "high",
        arguments: { host: rec.asset, allowManagement: true, reason: rec.id },
      }];
    }
    if (/阻断|封 /.test(label)) {
      const ip = /(?:\d{1,3}\.){3}\d{1,3}/.exec(`${label} ${rec.actor}`)?.[0];
      if (!ip) return [];
      return [{
        serverId: "firewall-control",
        tool: "firewall.block_ip",
        label,
        risk: "high",
        arguments: { sourceIp: ip, scope: rec.asset, ttlSeconds: 14_400, reason: rec.id },
      }];
    }
    return [];
  });
}

const DOC_SOURCE = /^(?:203\.0\.113\.|198\.51\.100\.|192\.0\.2\.)/;
const INTERNAL_SOURCE = /^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)/;

function clockOfIso(iso: string) {
  const hit = iso.match(/T(\d{2}:\d{2}:\d{2})/);
  return hit?.[1] ?? iso;
}

export function evaluateDisposition(rec: CaseRecord, plan: ControlToolCall[]) {
  if (plan.length === 0) return "这条事件没有可执行的控制动作。";
  return plan
    .map((call) => {
      if (call.tool === "firewall.block_ip") {
        const ip = String(call.arguments.sourceIp ?? rec.actor);
        const hours = Math.round(Number(call.arguments.ttlSeconds ?? 0) / 3600);
        const where = DOC_SOURCE.test(ip) ? "外部地址" : INTERNAL_SOURCE.test(ip) ? "内网地址" : "源地址";
        return `临时阻断${where} ${ip}，${hours > 0 ? `${hours} 小时` : "到期自动解除"}，范围 ${String(call.arguments.scope ?? rec.asset)}。不隔离主机。`;
      }
      if (call.tool === "edr.account.remote_login.disable_temp") {
        const accounts = Array.isArray(call.arguments.accounts) ? call.arguments.accounts.join("、") : rec.actor;
        const minutes = Math.round(Number(call.arguments.ttlSeconds ?? 0) / 60);
        return `临时关闭 ${String(call.arguments.host ?? rec.asset)} 上 ${accounts} 的远程登录，${minutes > 0 ? `${minutes} 分钟` : "到期自动恢复"}。`;
      }
      return `${call.label}，经 ${call.serverId}。`;
    })
    .join(" ");
}

export function buildDispositionReview(
  rec: CaseRecord,
  execution: ContainmentExecution,
  businessAck?: "ok" | "hurt" | null,
): DispositionReview {
  const ack = businessAck ?? null;
  const summary = evaluateDisposition(rec, rec.controlPlan ?? []);
  if (execution.kind === "withdraw") {
    return {
      summary,
      businessAck: null,
      checks: [
        { id: "result", label: "结果", state: "open", detail: "已撤回，未调用 MCP。" },
        { id: "risk", label: "风险", state: "open", detail: "未执行，风险还没评估，不能写成通过。" },
        { id: "business", label: "业务", state: "open", detail: "未执行，业务还没验证，不能写成通过。" },
        { id: "effect", label: "效果", state: "open", detail: "未执行，事件源仍然可达。" },
      ],
    };
  }
  const applied = execution.results.filter((result) => result.status === "applied");
  const failed = execution.results.filter((result) => result.status === "failed");
  const rollback = execution.kind === "rollback";
  const resultDetail = execution.results
    .map((result) => `${clockOfIso(result.executedAt)} ${result.tool} ${result.status === "applied" ? "已落地" : result.status === "observed" ? "已观察" : "未落地"} · ${result.message}`)
    .join("；");
  const accountTouched = applied.some((result) => result.tool.includes("account") || result.tool.includes("isolate") || result.tool.includes("quarantine"));
  const internalSource = INTERNAL_SOURCE.test(rec.actor);
  let riskState: DispositionCheckState = "fail";
  let riskDetail = "动作未落地，还没有可评估的风险，不能写成通过。";
  if (!applied.length && rollback) {
    riskState = "open";
    riskDetail = "没有已落地的变更，风险未再评估。";
  } else if (rollback && execution.ok) {
    riskState = "warn";
    riskDetail = "回滚回执已返回，临时控制应已解除。尚未回读，不能写成通过。";
  } else if (applied.length && accountTouched) {
    riskState = "warn";
    riskDetail = `动作打在 ${rec.asset}。账号或主机会受影响，到期前运维登录可能中断。`;
  } else if (applied.length && internalSource) {
    riskState = "warn";
    riskDetail = `阻断的是内网地址 ${rec.actor}，可能挡住正常访问。主机未隔离。`;
  } else if (applied.length) {
    riskState = "warn";
    riskDetail = `阻断的是外部源 ${rec.actor}，主机 ${rec.asset} 未隔离。额外风险限于该地址在有效期内无法进入。尚未回读，不能写成通过。`;
  }
  const business: DispositionCheck = !applied.length
    ? {
        id: "business",
        label: "业务",
        state: rollback ? "open" : "fail",
        detail: rollback ? "没有已落地的变更，业务未再验证。" : "动作未落地，还没有做业务验证，不能写成通过。",
      }
    : {
        id: "business",
        label: "业务",
        state: ack === "ok" ? "pass" : ack === "hurt" ? "fail" : "open",
        detail:
          ack === "ok"
            ? `值班确认 ${rec.asset} 业务正常。`
            : ack === "hurt"
              ? `值班确认 ${rec.asset} 业务受影响。`
              : `尚未做在线拨测。请确认 ${rec.asset} 是否仍可访问。`,
      };
  const effect: DispositionCheck = !applied.length
    ? {
        id: "effect",
        label: "效果",
        state: rollback ? "open" : "fail",
        detail: rollback ? "没有已落地的生产变更，无需验证效果。" : "控制面未落地，处置效果未达成。",
      }
    : rollback
      ? { id: "effect", label: "效果", state: "warn", detail: "回滚已回执。原处置应已撤销。尚未回读新日志。" }
      : {
          id: "effect",
          label: "效果",
          state: "warn",
          detail: "控制面已按事件源落地。尚未回读新日志，不能据此证明攻击已经停止。",
        };
  return {
    summary,
    businessAck: ack,
    checks: [
      {
        id: "result",
        label: "结果",
        state: failed.length ? "fail" : execution.results.length ? "pass" : "open",
        detail: resultDetail || "还没有回执。",
      },
      { id: "risk", label: "风险", state: riskState, detail: riskDetail },
      business,
      effect,
    ],
  };
}

export async function executeContainment(
  rec: CaseRecord,
  plan: ControlToolCall[],
  approvedBy: string,
  onStep?: (execution: ContainmentExecution) => void,
): Promise<ContainmentExecution> {
  if (plan.length === 0) throw new Error("案件没有可批准的遏制动作");
  const startedAt = new Date().toISOString();
  const results: ControlToolResult[] = [];
  const snapshot = (pending: boolean): ContainmentExecution => ({
    caseId: rec.id,
    approvedBy,
    startedAt,
    finishedAt: new Date().toISOString(),
    ok: !pending && results.length === plan.length && results.every((result) => result.status === "applied"),
    pending,
    kind: "apply",
    results: [...results],
  });
  for (const [index, call] of plan.entries()) {
    try {
      results.push(
        await invokeControl(call, {
          caseId: rec.id,
          approvedBy,
          idempotencyKey: `${rec.id}:${call.tool}:${index}`,
        }),
      );
      onStep?.(snapshot(true));
    } catch (error) {
      results.push({
        serverId: call.serverId,
        tool: call.tool,
        status: "failed",
        actionId: "not-created",
        message: error instanceof Error ? error.message : "工具调用失败",
        executedAt: new Date().toISOString(),
      });
      onStep?.(snapshot(true));
      break;
    }
  }
  const done = snapshot(false);
  done.review = buildDispositionReview(rec, done);
  return done;
}

function rollbackCall(result: ControlToolResult): ControlToolCall | null {
  if (result.status !== "applied") return null;
  const tool: ControlTool = result.serverId === "firewall-control" ? "firewall.rollback" : "edr.rollback";
  return {
    serverId: result.serverId,
    tool,
    label: `回滚 ${result.tool}`,
    risk: "high",
    arguments: {
      actionId: result.actionId,
      rollbackToken: result.rollbackToken ?? "",
      originalTool: result.tool,
    },
  };
}

export async function executeRollback(
  rec: CaseRecord,
  previous: ContainmentExecution,
  approvedBy: string,
): Promise<ContainmentExecution> {
  const plan = previous.results.map(rollbackCall).filter((call): call is ControlToolCall => Boolean(call));
  const startedAt = new Date().toISOString();
  if (plan.length === 0) {
    const done: ContainmentExecution = {
      caseId: rec.id,
      approvedBy,
      startedAt,
      finishedAt: new Date().toISOString(),
      ok: true,
      kind: "rollback",
      results: [
        {
          serverId: "firewall-control",
          tool: "firewall.rollback",
          status: "observed",
          actionId: "local-unwind",
          message: "没有已落地的 MCP 动作，仅撤回本地遏制状态",
          executedAt: new Date().toISOString(),
          adapter: "embedded-dev",
        },
      ],
    };
    done.review = buildDispositionReview(rec, done);
    return done;
  }
  const results: ControlToolResult[] = [];
  for (const [index, call] of plan.entries()) {
    try {
      results.push(
        await invokeControl(call, {
          caseId: rec.id,
          approvedBy,
          idempotencyKey: `${rec.id}:rollback:${call.arguments.actionId}:${index}`,
        }),
      );
    } catch (error) {
      results.push({
        serverId: call.serverId,
        tool: call.tool,
        status: "failed",
        actionId: String(call.arguments.actionId ?? "not-created"),
        message: error instanceof Error ? error.message : "回滚调用失败",
        executedAt: new Date().toISOString(),
      });
      break;
    }
  }
  const done: ContainmentExecution = {
    caseId: rec.id,
    approvedBy,
    startedAt,
    finishedAt: new Date().toISOString(),
    ok: results.every((result) => result.status === "applied" || result.status === "observed"),
    kind: "rollback",
    results,
  };
  done.review = buildDispositionReview(rec, done);
  return done;
}

