import { resolve } from "node:path";
import fastifyStatic from "@fastify/static";
import Fastify from "fastify";
import { requestIdentity } from "./auth.js";
import { startWorker } from "./worker.js";
import { registerModels } from "./models.js";
import { databaseHealth, migrate, pool } from "./db.js";
import { ensureNoiseRun } from "./noiseStore.js";
import { registerPrivateCloudRoutes } from "./privateCloud.js";
import { registerSocPlatformRoutes } from "./socPlatform.js";
import { loadState, saveState, validatePersistedState } from "./stateRepository.js";

const port = Number(process.env.PORT ?? 8787);
const host = process.env.HOST ?? "0.0.0.0";
const app = Fastify({
  logger: true,
  bodyLimit: Number(process.env.API_BODY_LIMIT_BYTES ?? 5_242_880),
  trustProxy: process.env.TRUST_PROXY === "true",
});

const protectedMode = process.env.REQUIRE_AUTH === "true";
app.addHook("onRequest", async (request, reply) => {
  const route = request.routeOptions.url ?? "";
  if (!protectedMode || !route.startsWith("/api/") || route === "/api/health") return;
  requestIdentity(request);
  if (route === "/api/backend/state" || route === "/api/private-cloud/noise-sim" || route === "/api/private-cloud/ssh-replay")
    return reply.code(403).send({ error: "演示接口仅在开发环境开放" });
});

app.addHook("onSend", async (_request, reply) => {
  reply.header("x-content-type-options", "nosniff");
  reply.header("x-frame-options", "SAMEORIGIN");
  reply.header("referrer-policy", "no-referrer");
  reply.header("cache-control", "no-store");
});

app.get("/api/health", async (_request, reply) => {
  try {
    return { service: "omnibrain", ...(await databaseHealth()) };
  } catch (error) {
    return reply.code(503).send({
      service: "omnibrain",
      ok: false,
      error: error instanceof Error ? error.message : "数据库不可用",
    });
  }
});

app.get("/api/backend/state", async () => loadState());

app.put("/api/backend/state", async (request) => {
  const state = validatePersistedState(request.body);
  const revision = await saveState(state);
  return { ok: true, revision, savedAt: new Date().toISOString() };
});

await registerPrivateCloudRoutes(app);
await registerSocPlatformRoutes(app);
registerModels(app);

if (process.env.SERVE_STATIC !== "false") {
  await app.register(fastifyStatic, {
    root: resolve(process.env.STATIC_DIR ?? "dist"),
    prefix: "/",
  });
}

app.setErrorHandler((error, request, reply) => {
  request.log.error(error);
  const failure = error instanceof Error ? error : new Error("服务器内部错误");
  const code = (failure as Error & { statusCode?: number }).statusCode;
  const status = code && code >= 400 ? code : 500;
  reply.code(status).send({ error: status >= 500 ? "服务器内部错误" : failure.message });
});

app.setNotFoundHandler((request, reply) => {
  if (request.url.startsWith("/api/")) return reply.code(404).send({ error: "API 不存在" });
  return reply.type("text/html").sendFile("index.html");
});

let stopWorker: (() => Promise<void>) | undefined;
app.addHook("onClose", async () => { await stopWorker?.(); });
try {
  await migrate();
  if (!protectedMode) await ensureNoiseRun(1);
  await app.listen({ port, host });
  if (process.env.SOC_WORKER_ENABLED === "true") {
    stopWorker = startWorker(app);
  }
} catch (error) {
  app.log.error(error);
  await pool.end().catch(() => undefined);
  process.exit(1);
}

const shutdown = async (signal: string) => {
  app.log.info({ signal }, "shutting down");
  await app.close();
  await pool.end();
  process.exit(0);
};
process.on("SIGTERM", () => void shutdown("SIGTERM"));
process.on("SIGINT", () => void shutdown("SIGINT"));

