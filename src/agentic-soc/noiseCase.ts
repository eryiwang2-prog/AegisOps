import type { ControlToolCall } from "./controlPlane";
import { DETECTIONS } from "./data";
import { clockOf, severityOf } from "./dutyNoise";
import type { AlertRow, IntentEvent } from "./noiseReduction";
import type { CaseIssue, CaseRecord, CaseWorkspace, RouteEntity } from "./types";

function clockFull(at: string) {
  const match = at.match(/T(\d{2}:\d{2}:\d{2})/);
  return match?.[1] ?? clockOf(at);
}

function isIp(value: string) {
  return /^(?:\d{1,3}\.){3}\d{1,3}$/.test(value);
}

function controlPlan(event: IntentEvent): ControlToolCall[] {
  const plan: ControlToolCall[] = [];
  if (isIp(event.src)) {
    plan.push({
      serverId: "firewall-control",
      tool: "firewall.block_ip",
      label: `阻断源 ${event.src}`,
      risk: "high",
      arguments: {
        sourceIp: event.src,
        scope: event.asset,
        direction: "ingress",
        ttlSeconds: 14_400,
        reason: event.id,
      },
    });
  }
  if (event.family === "远程登录暴力破解" && event.account) {
    plan.push({
      serverId: "edr-control",
      tool: "edr.account.remote_login.disable_temp",
      label: `临时禁用 ${event.account} 远程登录`,
      risk: "high",
      arguments: {
        host: event.asset,
        accounts: [event.account],
        ttlSeconds: 1800,
        reason: event.id,
      },
    });
  }
  return plan;
}

export function caseFromNoiseEvent(event: IntentEvent): CaseRecord {
  const rule = DETECTIONS.find((item) => item.id === event.ruleId);
  const severity = severityOf(event.priority);
  const actor = event.account || event.src;
  const plan = controlPlan(event);
  const mitre = (rule?.coverage.match(/T\d{4}(?:\.\d{3})?/g) ?? []).map((id) => ({
    id,
    tactic: "",
    technique: id,
  }));
  return {
    id: event.id,
    title: event.title,
    why: event.why,
    family: event.title,
    severity,
    status: "queued",
    nextStatus: severity === "critical" || severity === "high" ? "awaiting_containment" : "awaiting_chatops",
    tenantFrom: "xinghe",
    tenantTo: "xinghe",
    actor,
    asset: event.asset,
    receivedAt: clockFull(event.first),
    waitMin: 0,
    alertCount: event.alerts,
    confidence: 0,
    mitre: [],
    mitreAfter: mitre,
    ocsf: event.route,
    ocsfAfter: event.route,
    wait: event.route,
    ruleId: event.ruleId,
    snippet: `${event.src} → ${event.asset}${event.account ? ` · ${event.account}` : ""} · ${event.alerts} 条告警`,
    sourceId: rule?.sourceIds?.[0],
    sourceQuery: rule?.sourceQuery,
    containItems: plan.map((item) => item.label),
    controlPlan: plan,
  };
}

export function workspaceFromNoiseEvent(event: IntentEvent, alerts: AlertRow[]): CaseWorkspace {
  const severity = severityOf(event.priority);
  const entities: RouteEntity[] = [
    { id: "src", kind: isIp(event.src) ? "dest" : "actor", label: event.src, sub: "来源", severity },
  ];
  if (event.account) {
    entities.push({ id: "acct", kind: "actor", label: event.account, sub: "账号", severity });
  }
  entities.push({ id: "asset", kind: "host", label: event.asset, sub: "目标", severity });
  const labels = entities.map((item) => item.label);
  const issues: CaseIssue[] = (alerts.length ? alerts : []).map((row) => ({
    id: row.id,
    title: event.title,
    detail: row.line,
    at: clockFull(row.at),
    severity,
    entities: labels,
  }));
  if (issues.length === 0) {
    issues.push({
      id: event.id,
      title: event.title,
      detail: event.why,
      at: clockFull(event.first),
      severity,
      entities: labels,
    });
  }
  const plan = controlPlan(event);
  return {
    summaryPending: [event.why, event.suggestion],
    summaryDone: [event.why, event.suggestion, `${event.alerts} 条告警已收成这一件。`],
    entities,
    issues,
    inventory: {
      users: event.account ? [event.account] : [],
      hosts: [event.asset],
      artifacts: [event.ruleId],
      ips: [event.src, event.asset].filter(isIp),
    },
    chatops: {
      to: event.account || event.src,
      body: `${event.title}：${event.src} → ${event.asset}${event.account ? `，账号 ${event.account}` : ""}。${event.suggestion}`,
    },
    contain: plan.map((item) => item.label),
  };
}
