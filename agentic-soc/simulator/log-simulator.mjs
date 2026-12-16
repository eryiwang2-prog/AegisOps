import { pathToFileURL } from "node:url";
import { randomUUID } from "node:crypto";

const sources = {
  linux: { id: "sim-linux-audit", name: "模拟 Linux 认证与审计日志", dataset: "sim-linux-audit" },
  web: { id: "sim-web-access", name: "模拟 Web/Nginx/WAF 日志", dataset: "sim-web-access" },
  network: { id: "sim-network", name: "模拟网络流量日志", dataset: "sim-network" },
};

export function seededRandom(seed = 1) {
  let state = Number(seed) >>> 0;
  return () => ((state = (state * 1664525 + 1013904223) >>> 0) / 4294967296);
}

const choose = (rng, values) => values[Math.floor(rng() * values.length)];
const uid = (prefix, cycle, index) => `${prefix}-${cycle}-${index}-${Date.now().toString(36)}`;

function event(source, cycle, index, fields) {
  return {
    class_uid: fields.class_uid,
    category_uid: fields.category_uid,
    activity_id: fields.activity_id,
    type_uid: fields.type_uid,
    severity_id: fields.severity_id,
    time: new Date(Date.now() + index).toISOString(),
    metadata: { uid: uid(source, cycle, index), product: { name: "AI SOC Log Simulator", vendor_name: "OmniBrain" }, version: "1.0" },
    ...fields,
  };
}

export function baselineEvents({ cycle, count = 12, rng = Math.random }) {
  const result = { linux: [], web: [], network: [] };
  const users = ["alice", "bob", "deploy", "backup", "ops"];
  const hosts = ["web-01", "web-02", "api-01", "db-01"];
  for (let i = 0; i < count; i += 1) {
    const srcIp = `10.20.${1 + Math.floor(rng() * 8)}.${10 + Math.floor(rng() * 180)}`;
    if (i % 3 === 0) { const user = choose(rng, users); result.linux.push(event("linux", cycle, i, {
      class_uid: 3002, category_uid: 3, activity_id: 1, type_uid: 300201, severity_id: 1,
      activity_name: "Logon", status: "Success", user: { name: user }, src_endpoint: { ip: srcIp },
      dst_endpoint: { hostname: choose(rng, hosts) }, message: `sshd: Accepted publickey for ${user} from ${srcIp}`,
    })); }
    else if (i % 3 === 1) result.web.push(event("web", cycle, i, {
      class_uid: 4002, category_uid: 4, activity_id: 1, type_uid: 400201, severity_id: 1,
      http_request: { http_method: choose(rng, ["GET", "GET", "POST"]), url: { path: choose(rng, ["/", "/health", "/api/orders", "/login", "/static/app.js"]) }, user_agent: "Mozilla/5.0" },
      http_response: { code: choose(rng, [200, 200, 200, 304, 404]) }, src_endpoint: { ip: srcIp }, dst_endpoint: { hostname: choose(rng, hosts) },
    }));
    else result.network.push(event("network", cycle, i, {
      class_uid: 4001, category_uid: 4, activity_id: 6, type_uid: 400106, severity_id: 1,
      src_endpoint: { ip: srcIp }, dst_endpoint: { ip: "10.30.0.20", port: 443 }, connection_info: { protocol_name: "TCP", direction: "Outbound" }, traffic: { bytes: 1024 + Math.floor(rng() * 80000) },
    }));
  }
  return result;
}

export const SCENARIOS = ["web_compromise", "ssh_bruteforce", "web_injection", "privilege_escalation", "data_exfiltration", "web_scan"];
export function scenarioEvents({ scenario, cycle, campaignId }) {
  const chain = attackEvents({ cycle, campaignId });
  const empty = () => ({ linux: [], web: [], network: [] });
  const selected = empty();
  const definitions = {
    web_compromise: ["Web 服务器遭入侵并发生提权与数据外传", "critical"],
    ssh_bruteforce: ["SSH 多次密码失败后成功登录", "high"],
    web_injection: ["Web 应用遭 SQL 注入攻击", "high"],
    privilege_escalation: ["Linux 账号异常使用 sudo 提权", "high"],
    data_exfiltration: ["服务器出现异常大流量外传", "high"],
    web_scan: ["Web 敏感文件探测", "medium"],
  };
  if (!definitions[scenario]) throw new Error(`未知场景: ${scenario}`);
  if (scenario === "web_compromise") Object.assign(selected, chain);
  if (scenario === "ssh_bruteforce") selected.linux = chain.linux.slice(0, 5);
  if (scenario === "web_injection") selected.web = chain.web.slice(0, 2);
  if (scenario === "privilege_escalation") selected.linux = chain.linux.slice(5);
  if (scenario === "data_exfiltration") selected.network = chain.network;
  if (scenario === "web_scan") selected.web = chain.web.slice(0, 1);
  const [title, severity] = definitions[scenario];
  return { title, severity, events: selected };
}

export function attackEvents({ cycle, campaignId = `CAM-${cycle}`, attackerIp = "198.51.100.77" }) {
  const common = { campaign_id: campaignId, src_endpoint: { ip: attackerIp }, threat_actor: { name: "simulated-red-team" } };
  return {
    web: [
      event("attack-web", cycle, 101, { class_uid: 4002, category_uid: 4, activity_id: 1, type_uid: 400201, severity_id: 3, ...common, attack_stage: "reconnaissance", http_request: { http_method: "GET", url: { path: "/.env" }, user_agent: "masscan/1.3" }, http_response: { code: 404 }, dst_endpoint: { hostname: "web-01" }, message: "Sensitive file discovery scan" }),
      event("attack-web", cycle, 102, { class_uid: 4002, category_uid: 4, activity_id: 1, type_uid: 400201, severity_id: 4, ...common, attack_stage: "initial-access", http_request: { http_method: "GET", url: { path: "/search?q=%27%20OR%201%3D1--" }, user_agent: "sqlmap/1.8" }, http_response: { code: 500 }, dst_endpoint: { hostname: "web-01" }, message: "SQL injection attempt" }),
      event("attack-web", cycle, 103, { class_uid: 4002, category_uid: 4, activity_id: 1, type_uid: 400201, severity_id: 4, ...common, attack_stage: "execution", http_request: { http_method: "POST", url: { path: "/api/upload" }, body: "filename=shell.php&cmd=id" }, http_response: { code: 201 }, dst_endpoint: { hostname: "web-01" }, message: "Web shell upload followed by command execution" }),
    ],
    linux: [
      ...["root", "admin", "ubuntu", "deploy"].map((name, i) => event("attack-ssh", cycle, 110 + i, { class_uid: 3002, category_uid: 3, activity_id: 1, type_uid: 300201, severity_id: 3, ...common, attack_stage: "credential-access", status: "Failure", user: { name }, dst_endpoint: { hostname: "web-01" }, message: `sshd: Failed password for ${name} from ${attackerIp}` })),
      event("attack-ssh", cycle, 115, { class_uid: 3002, category_uid: 3, activity_id: 1, type_uid: 300201, severity_id: 4, ...common, attack_stage: "initial-access", status: "Success", user: { name: "deploy" }, dst_endpoint: { hostname: "web-01" }, message: `sshd: Accepted password for deploy from ${attackerIp}` }),
      event("attack-sudo", cycle, 116, { class_uid: 3003, category_uid: 3, activity_id: 1, type_uid: 300301, severity_id: 4, ...common, attack_stage: "privilege-escalation", actor: { user: { name: "deploy" } }, user: { name: "root" }, dst_endpoint: { hostname: "web-01" }, process: { name: "sudo", cmd_line: "sudo /bin/bash" }, message: "deploy executed sudo /bin/bash as root" }),
    ],
    network: [event("attack-egress", cycle, 120, { class_uid: 4001, category_uid: 4, activity_id: 6, type_uid: 400106, severity_id: 4, campaign_id: campaignId, attack_stage: "exfiltration", src_endpoint: { ip: "10.30.0.11", hostname: "web-01" }, dst_endpoint: { ip: attackerIp, port: 443 }, connection_info: { protocol_name: "TLS", direction: "Outbound" }, traffic: { bytes: 524288000 }, message: "Unusual 500 MiB outbound transfer after host compromise" })],
  };
}

const merge = (left, right) => Object.fromEntries(Object.keys(left).map((key) => [key, [...left[key], ...(right?.[key] ?? [])]]));

async function main() {
  const baseUrl = (process.env.SOC_URL ?? "http://localhost:8080").replace(/\/$/, "");
  const tenantId = process.env.SOC_TENANT_ID ?? "hq";
  const interval = Math.max(500, Number(process.env.SOC_SIM_INTERVAL_MS ?? 5000));
  const baselineCount = Math.max(3, Number(process.env.SOC_SIM_BASELINE_EVENTS ?? 12));
  const attackEvery = Math.max(1, Number(process.env.SOC_SIM_ATTACK_EVERY ?? 6));
  const rng = seededRandom(process.env.SOC_SIM_SEED ?? 20261125);
  const headers = { "content-type": "application/json", "x-authenticated-user": "log-simulator", "x-authenticated-roles": "soc.lead,detection.eng,soc.analyst", "x-tenant-id": tenantId };
  if (process.env.SOC_PROXY_SECRET) headers["x-soc-proxy-secret"] = process.env.SOC_PROXY_SECRET;
  const post = async (path, body) => {
    const response = await fetch(`${baseUrl}${path}`, { method: "POST", headers, body: JSON.stringify(body) });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(`${path} HTTP ${response.status}: ${data.error ?? "request failed"}`);
    return data;
  };
  const tryPost = async (path, body) => {
    try { return await post(path, body); } catch (error) { console.warn(String(error)); return null; }
  };
  for (const source of Object.values(sources)) await post("/api/v1/data-sources/register", { ...source, kind: "simulator", endpoint: "internal://log-simulator", authMode: "service-identity" });
  const revisionId = "sim-attack-chain-v1";
  if (process.env.SOC_SIM_CREATE_INCIDENTS !== "false") {
    await tryPost("/api/v1/rules/revisions", { ruleId: "sim-attack-chain", revisionId, name: "模拟多阶段入侵攻击链", version: "1.0.0", format: "native", content: { title: "模拟多阶段入侵攻击链", detection: { campaign_id: "exists" } } });
    for (const state of ["validating", "test", "canary", "prod"]) await tryPost(`/api/v1/rules/revisions/${revisionId}/transition`, { state, testResult: { passed: true, source: "log-simulator-self-test" } });
  }
  let cycle = 0;
  const runId = randomUUID();
  do {
    cycle += 1;
    const isAttack = cycle % attackEvery === 0;
    const campaignId = `CAM-${runId}-${cycle}`;
    const scenario = isAttack ? scenarioEvents({ scenario: SCENARIOS[(cycle / attackEvery - 1) % SCENARIOS.length], cycle, campaignId }) : null;
    const batches = merge(baselineEvents({ cycle, count: baselineCount, rng }), scenario?.events);
    for (const [kind, events] of Object.entries(batches)) if (events.length) {
      const result = await post("/api/v1/ingestion/batches", { sourceId: sources[kind].id, tenantId, partitionKey: kind, cursor: `${Date.now()}-${cycle}`, watermark: new Date().toISOString(), events });
      console.log(JSON.stringify({ cycle, source: kind, campaignId: isAttack ? campaignId : undefined, ...result }));
    }
    if (isAttack && process.env.SOC_SIM_CREATE_INCIDENTS !== "false") {
      const attack = Object.values(batches).flat().filter((item) => item.campaign_id === campaignId);
      const firstSeenAt = attack.map((item) => item.time).sort()[0];
      const lastSeenAt = attack.map((item) => item.time).sort().at(-1);
      const incident = await post("/api/v1/detections/runs", {
        id: `sim-run-${Date.now()}-${cycle}`, ruleRevisionId: revisionId, sourceId: sources.network.id, tenantId,
        windowStart: firstSeenAt, windowEnd: lastSeenAt, watermark: lastSeenAt, inputCount: attack.length,
        alerts: [{ fingerprint: campaignId, groupKey: campaignId, severity: scenario.severity, title: scenario.title, eventTitle: scenario.title, firstSeenAt, lastSeenAt, hitCount: attack.length, evidenceRefs: attack.map((item) => item.metadata.uid) }],
      });
      console.log(JSON.stringify({ cycle, campaignId, incident }));
    }
    if (process.env.SOC_SIM_ONCE === "true") break;
    await new Promise((resolve) => setTimeout(resolve, interval));
  } while (true);
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) main().catch((error) => { console.error(error); process.exit(1); });
