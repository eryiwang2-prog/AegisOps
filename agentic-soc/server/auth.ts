import { createHash, timingSafeEqual } from "node:crypto";
import type { FastifyRequest } from "fastify";

export type RequestIdentity = { actor: string; tenantId: string; roles: string[] };

function header(request: FastifyRequest, name: string) {
  const value = request.headers[name];
  return Array.isArray(value) ? value[0] : value;
}

export function requestIdentity(request: FastifyRequest): RequestIdentity {
  const enforced = process.env.REQUIRE_AUTH === "true";
  if (enforced) {
    const secret = process.env.AUTH_PROXY_SECRET;
    const supplied = header(request, "x-soc-proxy-secret") ?? "";
    const digest = (value: string) => createHash("sha256").update(value).digest();
    if (!secret || secret.length < 32 || !timingSafeEqual(digest(secret), digest(supplied)))
      throw Object.assign(new Error("身份网关验证失败"), { statusCode: 401 });
  }
  const actor = header(request, "x-authenticated-user")?.trim();
  const tenantId = header(request, "x-tenant-id")?.trim();
  if (process.env.REQUIRE_AUTH === "true" && (!actor || !tenantId)) {
    throw Object.assign(new Error("缺少反向代理注入的认证身份或租户"), { statusCode: 401 });
  }
  return {
    actor: actor || "dev-analyst",
    tenantId: tenantId || "hq",
    roles: (header(request, "x-authenticated-roles") ?? (enforced ? "" : "soc.analyst")).split(",").map((item) => item.trim()).filter(Boolean),
  };
}

export function requireRole(identity: RequestIdentity, ...roles: string[]) {
  if (!roles.some((role) => identity.roles.includes(role))) {
    throw Object.assign(new Error(`需要角色：${roles.join(" / ")}`), { statusCode: 403 });
  }
}
