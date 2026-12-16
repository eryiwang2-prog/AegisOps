import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import type { FastifyInstance } from "fastify";
import { pool } from "./db.js";
import { requestIdentity, requireRole } from "./auth.js";
import { ensureNoiseRun, saveNoiseRun } from "./noiseStore.js";
import { runNoiseSimulation } from "../src/noiseReduction.js";
import { executeSshReplay, parseSshdLog, validateSshReplayRequest } from "../src/sshReplay.js";

const CONTROL_TOOLS: Record<string, string[]> = {
  "firewall-control": ["firewall.block_ip", "firewall.isolate_network", "firewall.rollback", "action.status"],
  "edr-control": [
    "edr.host.isolate",
    "edr.file.quarantine",
    "edr.ssh_baseline.get",
    "edr.account.remote_login.disable_temp",
    "edr.ssh_hardening.apply",
    "edr.rollback",
    "action.status",
  ],
};

const sshLogPath = () => resolve(process.env.SSH_LOG_PATH ?? "private-cloud/sshd.log");

function record(value: unknown) {
  return value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : {};
}

async function forward(base: string, path: string, body: unknown, token?: string) {
  const response = await fetch(`${base.replace(/\/$/, "")}${path}`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      ...(token ? { authorization: `Bearer ${token}` } : {}),
    },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(Number(process.env.CONNECTOR_TIMEOUT_MS ?? 10_000)),
  });
  const text = await response.text();
  let payload: unknown;
  try {
    payload = JSON.parse(text);
  } catch {
    payload = { error: text || `上游返回 HTTP ${response.status}` };
  }
  return { status: response.status, payload };
}

function validateAuth(bind: Record<string, unknown>) {
  if (!bind.endpoint || !bind.dataset || !bind.auth) throw new Error("数据源连接参数不完整");
  const auth = String(bind.auth);
  const config = record(bind.authConfig);
  if (auth === "RAM 角色" && !config.roleArn) throw new Error("RAM 角色 ARN 为空");
  if ((auth === "MCP token" || auth === "PAT") && !config.credentialRef) throw new Error(`${auth} 密钥引用为空`);
  if (auth === "AK/SK" && (!config.accessKeyId || !config.credentialRef)) throw new Error("AK/SK 参数不完整");
  if (auth === "API Key" && (!config.headerName || !config.credentialRef)) throw new Error("API Key 参数不完整");
  if ((auth === "用户名密码" || auth === "服务账号") && (!config.username || !config.credentialRef))
    throw new Error(`${auth}参数不完整`);
  if (auth === "OAuth" && (!config.tokenUrl || !config.clientId || !config.credentialRef))
    throw new Error("OAuth 参数不完整");
  if (auth === "mTLS" && (!config.credentialRef || !config.tlsServerName)) throw new Error("mTLS 参数不完整");
}

function validateTool(tool: string, args: Record<string, unknown>) {
  const required = (key: string) => {
    if (typeof args[key] !== "string" || !String(args[key]).trim()) throw new Error(`${tool} 缺少参数 ${key}`);
  };
  if (tool === "firewall.block_ip") {
    required("sourceIp");
    if (!/^(?:\d{1,3}\.){3}\d{1,3}$/.test(String(args.sourceIp))) throw new Error("sourceIp 不是 IPv4");
  }
  if (tool === "firewall.isolate_network") required("network");
  if (tool === "edr.host.isolate") required("host");
  if (tool === "edr.file.quarantine") {
    required("host");
    if (!args.path && !args.sha256 && !args.evidenceRef) throw new Error("文件隔离必须提供 path、sha256 或 evidenceRef");
  }
  if (tool === "edr.ssh_baseline.get") required("host");
  if (tool === "edr.account.remote_login.disable_temp") {
    required("host");
    if (!Array.isArray(args.accounts) || args.accounts.length === 0) throw new Error("账号临时保护必须提供 accounts");
    const ttl = Number(args.ttlSeconds);
    if (!Number.isFinite(ttl) || ttl < 60 || ttl > 14_400) throw new Error("账号临时保护 TTL 必须在 60–14400 秒");
  }
  if (tool === "edr.ssh_hardening.apply") {
    required("host");
    required("profile");
  }
  if (tool === "firewall.rollback" || tool === "edr.rollback") required("actionId");
}

function simulationSeed(value: unknown) {
  const seed = Number(value ?? 1);
  return Number.isFinite(seed) && seed > 0 ? Math.floor(seed) : 1;
}

export async function registerPrivateCloudRoutes(app: FastifyInstance) {
  app.get("/api/private-cloud/noise-sim", async (request) => {
    const query = record(request.query);
    return ensureNoiseRun(simulationSeed(query.seed));
  });

  app.post("/api/private-cloud/noise-sim", async (request) => {
    const body = record(request.body);
    const run = runNoiseSimulation(simulationSeed(body.seed));
    await saveNoiseRun(run);
    return run;
  });

  app.post("/api/private-cloud/ssh-replay", async (request) => {
    const input = validateSshReplayRequest(request.body);
    const rows = parseSshdLog(await readFile(sshLogPath(), "utf8"));
    return executeSshReplay(rows, input);
  });

  app.post("/api/private-cloud/data-source/probe", async (request, reply) => {
    const body = record(request.body);
    const sourceId = String(body.sourceId ?? "");
    const bind = record(body.bind);
    if (!sourceId) return reply.code(400).send({ error: "sourceId 为空" });
    validateAuth(bind);
    if (process.env.PRIVATE_CLOUD_DATA_CONNECTOR_URL) {
      const result = await forward(
        process.env.PRIVATE_CLOUD_DATA_CONNECTOR_URL,
        "/probe",
        body,
        process.env.PRIVATE_CLOUD_DATA_CONNECTOR_TOKEN,
      );
      return reply.code(result.status).send(result.payload);
    }
    if (sourceId === "linux-audit") {
      const started = Date.now();
      const rows = parseSshdLog(await readFile(sshLogPath(), "utf8"));
      return {
        state: rows.length ? "connected" : "failed",
        checkedAt: new Date().toISOString(),
        latencyMs: Math.max(1, Date.now() - started),
        message: rows.length ? `本地私有云适配器读取 ${rows.length} 条 SSH 认证记录` : "SSH 日志源为空",
        adapter: "embedded-sshd-file",
      };
    }
    return {
      state: "reserved",
      checkedAt: new Date().toISOString(),
      message: "参数已保存；未配置 PRIVATE_CLOUD_DATA_CONNECTOR_URL，尚未连接真实数据源",
      adapter: "reserved",
    };
  });

  app.post("/api/private-cloud/mcp/probe", async (request, reply) => {
    const body = record(request.body);
    const serverId = String(body.serverId ?? "");
    if (process.env.PRIVATE_CLOUD_MCP_GATEWAY_URL) {
      const result = await forward(
        process.env.PRIVATE_CLOUD_MCP_GATEWAY_URL,
        "/probe",
        body,
        process.env.PRIVATE_CLOUD_MCP_TOKEN,
      );
      return reply.code(result.status).send(result.payload);
    }
    return {
      state: "reserved",
      checkedAt: new Date().toISOString(),
      message: `${serverId || "MCP"} 已有工具契约；未配置 PRIVATE_CLOUD_MCP_GATEWAY_URL`,
      adapter: "embedded-dev",
    };
  });

  app.post("/api/private-cloud/mcp/invoke", async (request, reply) => {
    const body = record(request.body);
    const serverId = String(body.serverId ?? "");
    const tool = String(body.tool ?? "");
    const args = record(body.arguments);
    const context = record(body.context);
    const identity = requestIdentity(request);
    if (!CONTROL_TOOLS[serverId]?.includes(tool)) return reply.code(400).send({ error: "MCP 工具不在控制面白名单" });
    const idempotencyKey = String(context.idempotencyKey ?? "");
    if (!idempotencyKey) return reply.code(400).send({ error: "控制调用缺少 idempotencyKey" });
    const scopedIdempotencyKey = `${identity.tenantId}:${idempotencyKey}`;
    const cached = await pool.query<{ response: unknown }>(
      "SELECT response FROM mcp_invocations WHERE idempotency_key=$1",
      [scopedIdempotencyKey],
    );
    if (cached.rowCount) return cached.rows[0].response;
    const isRead = tool === "edr.ssh_baseline.get" || tool === "action.status";
    if (!isRead && !identity.actor) return reply.code(401).send({ error: "高危 MCP 工具缺少已认证批准人" });
    if (!isRead) {
      requireRole(identity, "soc.analyst", "soc.lead");
      context.approvedBy = identity.actor;
    }
    context.idempotencyKey = scopedIdempotencyKey;
    validateTool(tool, args);

    let payload: Record<string, unknown>;
    if (process.env.PRIVATE_CLOUD_MCP_GATEWAY_URL) {
      const result = await forward(
        process.env.PRIVATE_CLOUD_MCP_GATEWAY_URL,
        "/invoke",
        body,
        process.env.PRIVATE_CLOUD_MCP_TOKEN,
      );
      if (result.status < 200 || result.status >= 300) return reply.code(result.status).send(result.payload);
      payload = record(result.payload);
    } else if (!isRead) {
      return reply.code(503).send({
        error: `${tool} 已预留接口，但未配置 PRIVATE_CLOUD_MCP_GATEWAY_URL，未执行任何生产变更`,
        serverId,
        tool,
        adapter: "reserved",
      });
    } else {
      payload = {
        serverId,
        tool,
        status: "observed",
        actionId: `${serverId}-${Date.now().toString(36)}`,
        message: "内置 EDR 基线样例（非生产读取）",
        executedAt: new Date().toISOString(),
        adapter: "embedded-dev",
        data: {
          host: String(args.host ?? ""),
          passwordAuthentication: true,
          permitRootLogin: true,
          maxAuthTries: 6,
          fail2banEnabled: false,
          localAccounts: ["root", "ops"],
          source: "fixture",
        },
      };
    }
    await pool.query(
      `INSERT INTO mcp_invocations(idempotency_key, server_id, tool, response)
       VALUES ($1,$2,$3,$4) ON CONFLICT (idempotency_key) DO NOTHING`,
      [scopedIdempotencyKey, serverId, tool, payload],
    );
    return payload;
  });
}

