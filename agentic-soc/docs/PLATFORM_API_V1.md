# AI SOC Platform API v1

## 后台运行

Compose 默认启用轮询，每轮结束后等待 15 秒。下列适配器均接收 HTTP POST。请在受控内网配置地址，通知端应按请求头 Idempotency-Key 去重。

| 配置 | 请求与返回契约 |
|---|---|
| SOC_COLLECT_URL | 接收 sourceId、tenantId、cursor、limit，返回 events 和下一页字符串 cursor。事件须符合摄取接口格式。 |
| SOC_DETECT_URL | 接收 ruleRevisionId、sourceId、tenantId、windowStart、windowEnd，返回 inputCount 和符合检测运行接口的 alerts 数组。首次扫描最近一分钟。 |
| SOC_AGENT_URL | 接收调查 id、case_id、model_policy_version 和 tenantId，返回 verdict 和 0–1 范围的数值 confidence。重试沿用调查 ID。 |
| SOC_NOTIFY_URL | 接收 sla.overdue、tenantId、task_id、case_id。2xx 表示送达，失败按分钟指数退避，最多尝试八次。 |

排查通知积压可查询 task_escalations 的 attempts、next_attempt 和 delivered_at。耗尽重试需人工核对接收端记录后处理。

这些接口承载生产链路数据，不再依赖浏览器快照。所有写请求使用 JSON。

## 身份与租户

生产部署设置 `REQUIRE_AUTH=true`，并由可信反向代理移除外部同名请求头后重新注入：

- `X-Authenticated-User`：不可伪造的用户或服务身份。
- `X-Tenant-Id`：当前租户。
- `X-Authenticated-Roles`：逗号分隔角色，例如 `soc.analyst,detection.eng`。

生产规则发布需要 `soc.lead`；规则编辑需要 `detection.eng` 或 `soc.lead`；控制面写操作需要 `soc.analyst` 或 `soc.lead`。未启用强制认证时使用开发身份 `dev-analyst/hq`。

## 日志集成

- `POST /api/v1/data-sources/register`：以 `soc.lead` 或 `detection.eng` 身份幂等注册/更新数据源，供采集器和模拟器部署自动化使用。
- `POST /api/v1/ingestion/batches`：提交 1–1000 条 OCSF 事件；校验必填分类字段、`time`、`metadata`，按内容哈希去重，坏数据写入 DLQ，成功后推进分区 checkpoint。
- `GET /api/v1/ingestion/health`：查看各源/分区游标、watermark、新鲜度及接收/拒绝数。

批次提交前，`sourceId` 必须已在数据源管理中保存。相同 `event_hash` 不会重复入库。

## 规则与 Sigma

- `POST /api/v1/rules/revisions`：创建不可变 draft revision，格式支持 `native`、`sigma`。
- `POST /api/v1/rules/revisions/:id/transition`：执行 `draft → validating → test → canary → prod` 等受控迁移。

进入 canary/prod 必须提交 `{ "testResult": { "passed": true } }`。Sigma correlation 支持 `event_count`、`value_count`、`temporal`、`temporal_ordered`、`value_sum`、`value_avg`、`value_percentile`，并校验 `rules`、`timespan`、`condition`。

## 检测、告警与事件

- `POST /api/v1/detections/runs`：记录 canary/prod 规则执行窗口、watermark 和输入量；根据 fingerprint 去重告警，根据 groupKey 聚合安全事件，并写入 event-alert lineage。

检测只能引用已进入 canary/prod 的 revision。告警重复命中会累计 `hit_count` 并扩展最后出现时间。

## Agent 调查

- `POST /api/v1/investigations`：创建绑定 case 与模型策略版本的调查运行。
- `PATCH /api/v1/investigations/:id`：启动、完成、失败或取消运行，记录 verdict、confidence、token 和成本。
- `POST /api/v1/investigations/:id/steps`：创建带输出 schema 的 Agent 步骤。
- `PATCH /api/v1/investigations/:runId/steps/:stepId`：更新步骤结果、错误和耗时。

模型输出应先在运行器中依据 `output_schema` 校验，再提交 completed。

## 任务与 SLA

- `POST /api/v1/tasks`：为 case 创建带 dueAt 的响应任务。
- `GET /api/v1/tasks/due`：读取当前租户未完成任务及超时数量。
- `PATCH /api/v1/tasks/:id`：领取、阻塞、完成或取消；阻塞必须给出原因。

定时 worker 应依据 dueAt 执行提醒和升级；浏览器只负责展示，不能承担 SLA 计时。
