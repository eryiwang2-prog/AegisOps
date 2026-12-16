# OmniBrain · 私有云 AI SOC

前后端一体部署的私有云安全运营平台。PostgreSQL 保存案件、规则版本、数据源/MCP 配置、审计记录和遏制执行结果；日志查询与防火墙/EDR 控制通过独立连接器接入。

## 一键部署（自带 PostgreSQL）

```bash
cp .env.example .env
# 修改 .env 中的 POSTGRES_PASSWORD
docker compose up -d --build
```

打开 `http://服务器地址:8080`。应用启动时自动创建或升级表结构，不需要手工执行 SQL。

查看状态：

```bash
curl http://localhost:8080/api/health
docker compose logs -f app
```

## Docker daemon 启动验证

本机 Docker 未运行时，用项目自带脚本拉起 daemon，并验证自动迁移、状态写入和容器重启后恢复：

```bash
npm run verify:docker
```

macOS 上 Docker Desktop 第一次启动可能弹出管理员授权。输入密码后脚本会继续：健康检查 `/api/health`、写入验证案件、重启 `app` 再读回 PostgreSQL。默认验证端口 `18080`，结束后拆除验证栈。若要保留容器：

```bash
KEEP_STACK=1 npm run verify:docker
```

## 使用已有 PostgreSQL

只运行应用容器并设置：

```env
DATABASE_URL=postgresql://user:password@db.internal:5432/omnibrain
DB_SSL=true
DB_SSL_REJECT_UNAUTHORIZED=true
```

然后执行：

```bash
npm ci
npm run build
npm start
```

默认端口为 `8787`。数据库不可用或未配置 `DATABASE_URL`/`DB_HOST` 时服务拒绝启动，避免退回到假的内存持久化。

## 本地开发

先启动 PostgreSQL 并设置 `DATABASE_URL`，然后分别运行：

```bash
npm run dev:api
npm run dev
```

前端 `5173` 会把 `/api` 转发到后端 `8787`。

## 外部接口

- `PRIVATE_CLOUD_DATA_CONNECTOR_URL`：SLS、ES、ClickHouse、API 等数据源探测与查询连接器。
- `PRIVATE_CLOUD_MCP_GATEWAY_URL`：防火墙、EDR 等控制面 MCP 网关。
- 对应 Token 使用 `PRIVATE_CLOUD_DATA_CONNECTOR_TOKEN` 和 `PRIVATE_CLOUD_MCP_TOKEN`。

未配置外部接口时，控制台显示“待对接”；防火墙/EDR 写操作返回 `503`，不会伪造执行成功。密钥配置只保存 Vault/KMS 引用，不保存明文凭据。

## 生产部署注意

- 在应用前放置企业 SSO/反向代理，并限制 `/api` 仅允许可信网段访问。
- 生产设置 `REQUIRE_AUTH=true`；反向代理必须清除外部传入的 `X-Authenticated-*` 请求头，再注入已验证身份、租户和角色。
- PostgreSQL 账户只授予当前数据库权限，启用备份、TLS 和审计。
- MCP 网关应独立执行 RBAC、幂等、审批校验和回滚。

日志摄取、规则发布、检测 lineage、Agent 调查和 SLA 任务接口见 [Platform API v1](docs/PLATFORM_API_V1.md)。

## 日志与攻击链模拟器

模拟器默认不启动。它持续发送 OCSF 格式的 Linux SSH/提权、Nginx/Web 和网络流量日志；默认每 6 轮依次生成不同事件：Web 入侵攻击链、SSH 爆破成功登录、SQL 注入、异常 sudo 提权、大流量外传和敏感文件探测。各事件的证据通过独立 `campaign_id` 关联。

```bash
docker compose --profile simulator up -d --build
docker compose logs -f log-simulator
curl http://localhost:8080/api/v1/ingestion/health
```

攻击轮会自动创建一条 critical 告警、安全事件和事件单。设置 `SOC_SIM_CREATE_INCIDENTS=false` 可只摄取日志。常用 `.env` 参数：`SOC_SIM_INTERVAL_MS=5000`（发送间隔）、`SOC_SIM_BASELINE_EVENTS=12`（每轮日常日志数）、`SOC_SIM_ATTACK_EVERY=6`（攻击链间隔轮数）、`SOC_SIM_SEED=20261125`（可重复随机种子）。一次性本地运行可使用：

```bash
SOC_URL=http://localhost:8080 SOC_SIM_ONCE=true node simulator/log-simulator.mjs
```

所有攻击地址使用 RFC 5737 文档网段，不会连接或攻击外部目标；模拟器只向 AI SOC 摄取 API 提交合成数据。
