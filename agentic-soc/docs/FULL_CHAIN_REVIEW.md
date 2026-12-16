# AI SOC 全链路业务与数据结构审查

审查日期：2026-11-23

## 1. 结论

当前仓库已经具备完整的产品演示路径和较丰富的安全场景目录，但生产运行能力仍处于“前端状态机 + PostgreSQL 快照 + 少量真实适配器”的阶段。最成熟的是界面信息架构、规则目录、调查叙事和控制面安全失败策略；最薄弱的是持续日志摄取、服务端检测调度、Agent 运行时、任务/SLA 数据以及租户鉴权。

本轮已先补齐案件服务端状态迁移约束、状态历史、并发版本控制、严格输入校验和删除同步。后续建设不能继续扩大前端种子数据，应围绕下面的领域对象拆分后端。

## 2. 链路成熟度

| 环节 | 当前实现 | 完整度 | 主要缺口 | 建议优先级 |
|---|---|---:|---|---:|
| 数据源登记与连通性 | 多种 Source/MCP 配置；探测接口；SSH 文件适配器 | 45% | 无采集游标、断点续传、背压、死信、schema 版本和数据质量 SLO | P0 |
| 规范化与隐私 | 字段映射、最小化字段、禁止 `_raw` 的产品约束 | 35% | 未生成和校验完整 OCSF 必填字段；脱敏只在约束文本中 | P0 |
| 规则管理 | 丰富规则目录、版本记录、窗口/主体/字段配置、SSH 回放 | 50% | 保存即发布；无 draft→test→canary→prod 审批、编译产物、回滚指针、规则健康度 | P0 |
| 检测执行 | SSH 真实回放；降噪模拟器；静态规则描述 | 30% | 无通用调度器、watermark、迟到事件、去重键、重放语义、执行租约 | P0 |
| 告警与事件聚合 | Demo 中有 alert→intent event 漏斗和窗口聚合 | 40% | 告警/事件没有独立生产表；无法证明 lineage、聚合可重放和规则版本 | P0 |
| AI Agent 调查 | 六 Agent 分工、工具风险门禁、证据展示、Token 统计 | 35% | PIPELINE 为脚本回放；无 run/step/tool-call 持久化、超时/重试、模型输出 schema 校验 | P0 |
| 告警处置 | ChatOps、人工批准、MCP 幂等、失败不伪造成功、回滚 | 60% | ChatOps/ITSM 多为 reserved；批准身份来自请求体；缺少双人审批和动作回读验证 | P0 |
| 任务和 SLA | `waitMin`、演示 KPI、调查耗时数组 | 30% | 无任务实体、分派、队列租约、首次响应/恢复时间戳、暂停原因、升级策略 | P0 |
| 复盘与持续改进 | 误报标记、规则历史、审计展示 | 35% | 反馈未关联告警/规则版本/特征；无检测健康、覆盖缺口和复盘行动项 | P1 |
| 多租户与审计 | 租户概念、数据库审计表、字段最小化 | 30% | 无真实身份和行级权限；审计仍由客户端产生；无完整性证明 | P0 |

## 3. 建议的核心数据模型

生产模型应避免把所有内容塞进 `payload jsonb`。JSONB 可保存供应商扩展，但主查询字段、外键和状态必须结构化。

### 3.1 数据与检测

- `source_connector`：租户、连接器类型、凭据引用、授权范围、状态。
- `ingestion_checkpoint`：分区、游标/watermark、最后成功时间、延迟、错误和租约。
- `schema_mapping_revision`：源 schema、目标 OCSF 版本、映射、脱敏策略、测试结果。
- `normalized_event_ref`：事件句柄、OCSF class/type、event time、ingest time、租户、哈希、原始数据位置；平台不必保存全量原文。
- `detection_rule` + `detection_revision`：规则稳定 ID 与不可变版本分离。
- `rule_deployment`：环境、状态、canary 比例、生效时间、审批人、回滚目标。
- `detection_run`：规则版本、时间窗、watermark、输入/命中/错误计数、执行器和耗时。
- `alert`：规则版本、事件引用、fingerprint、首次/末次出现、命中数、处置状态。
- `event_cluster` + `event_alert_link`：聚合后的安全事件及其告警 lineage。

### 3.2 调查与响应

- `case`：当前快照、负责人、优先级、租户、版本和关键时间戳。
- `case_status_history`：不可变状态迁移账本（本轮已新增）。
- `case_task`：任务类型、队列、负责人、due_at、claimed_at、completed_at、blocked_reason。
- `investigation_run`：case、模型策略版本、开始/结束、verdict、confidence、token/cost。
- `agent_step`：Agent、输入摘要、输出 schema 版本、状态、超时、重试次数。
- `tool_invocation`：工具、参数摘要、租户 scope、批准、幂等键、结果引用、trace id。
- `evidence`：查询文本、字段白名单、命中数、摘要、哈希、保留期和 chain of custody。
- `response_action`：计划、风险、批准人、执行/回滚状态、到期时间和验证状态。
- `notification_delivery`：ChatOps/ITSM 消息、收件人、送达/确认/超时和外部 ID。

## 4. 必须明确的业务状态机

### 4.1 规则

`draft → validating → test → canary → prod → disabled/deprecated`；任何失败回到 `draft`，`prod` 只能指向通过测试的不可变 revision。回滚是将 deployment 指针切回旧 revision，不应创建名为 `rollback` 的规则版本状态。

发布门禁至少包括：语法、字段契约、后端编译、正常/恶意/边界样本、历史回放、性能预算、权限最小化、误报预算和审批。

### 4.2 告警、事件与案件

- 告警：`new → correlated → suppressed/escalated → closed`。
- 事件：`open → triaged → investigating → decision_required → responding → monitoring → resolved → closed`。
- 自动关闭必须记录 suppression policy、理由、规则版本和可恢复期限。
- 遏制成功不等于事件关闭；必须经过效果回读、业务验证和恢复/观察阶段。

本仓库现有状态较少，本轮保留兼容集合并在服务端约束迁移。下一阶段应增加 `monitoring`、`resolved` 和显式 `reopened` 语义。

### 4.3 任务与时效

至少区分：检测延迟、排队时间、首次确认 MTTA、调查耗时、等待外部确认、遏制耗时、恢复耗时和总 MTTR。等待业务方、变更窗口或上游故障时应记录 pause reason；否则一个 `waitMin` 无法解释 SLA。

默认建议（可按租户覆盖）：严重 5 分钟确认/15 分钟完成初判/60 分钟完成控制；高危 15/30/240 分钟。超时动作应为持久化任务：提醒负责人 → 升级 lead → 备用通道 → 记录 breach，不能依赖浏览器定时器。

## 5. AI Agent 治理要求

- 模型配置、系统提示、工具 allowlist、输出 schema 和知识快照都要版本化，并写入 `investigation_run`。
- 每个 Agent 输出必须通过 JSON Schema/类型校验；失败可重试，但重试必须有上限和不同错误分类。
- 将事实、推断、未知项分开；confidence 不应只由模型自由填写，应结合证据覆盖和工具成功率校准。
- 只读工具和高危写工具使用不同执行身份；高危动作以服务端认证身份批准，禁止信任客户端的 `approvedBy`。
- 防 prompt injection：日志、网页、工单正文均为不可信数据；工具参数必须由策略层重新校验。
- 记录 token、模型延迟、缓存命中、工具延迟、失败率和单位案件成本，并支持租户预算硬限制。
- 关键裁决做离线评测集、回归和漂移监测；不能仅以三条 Demo 案例作为模型验收。

## 6. 数据质量和可观测性 SLO

每个源至少监控：新鲜度、完整率、解析成功率、时间戳偏差、重复率、关键字段覆盖率、租户路由错误率、脱敏命中/漏检和 schema drift。检测输出监控：执行成功率、P50/P95 延迟、单位输入命中率、告警去重率、事件压缩率、误报率、漏报回放和规则零命中异常。

所有 ingestion run、detection run、investigation run、tool invocation 和 response action 使用同一 trace/correlation id 串联。

## 7. 分阶段实施建议

### P0：形成可信闭环

1. 身份、RBAC、租户 scope 下沉 API；数据库启用 tenant_id 外键或 RLS。
2. 建立连接器运行时、checkpoint、DLQ、数据质量指标和 OCSF 校验。
3. 建立不可变 rule revision、发布流水线和通用 detection run。
4. 拆分 alert/event/case/task，保留完整 lineage 和服务端状态机。
5. Agent run/step/tool-call 持久化，加入超时、重试和结构化输出校验。
6. ChatOps/ITSM 真实送达状态；批准身份取自认证上下文。

### P1：提高检测和响应质量

1. 按 ATT&CK Detection Strategies/Analytics 管理覆盖，不再只维护 technique 标签。
2. 引入 Sigma 2.1 基础规则和 correlation meta-rule 兼容层。
3. 建立 false-positive、missed-detection、规则版本和事件证据间的反馈闭环。
4. 建立响应 playbook、观察/恢复阶段和处置效果回读。

### P2：规模化运营

1. 多节点任务租约、优先队列、背压和容量规划。
2. 模型路由、离线评测、成本/质量优化和漂移监测。
3. 检测覆盖、数据健康、人员负载、SLA 和恢复效果统一运营看板。

## 8. 本轮代码改动

- 平台状态 revision 乐观并发控制，避免多会话静默覆盖。
- 状态输入严格校验和真实删除同步。
- 审计事件只追加。
- 服务端案件状态迁移白名单。
- `case_status_history` 不可变迁移记录及 revision 关联。
- 分严重级别 SLA 默认策略和截止时间计算。
- 状态、并发和工作流单元测试。

## 9. 参考基线

- OCSF：事件应选择明确 event class，并包含 class/category/activity/type UID、time、metadata、severity 等必填字段；profiles 用于统一增加 host、cloud、security control 等上下文。
- MITRE ATT&CK v18+：检测管理应逐步从旧 Data Sources 转向 Detection Strategies 与 Analytics。
- Sigma 2.1：单事件规则与 correlation meta-rule 分离，支持 event count、value count、temporal 和 temporal ordered 等相关模式。
- NIST SP 800-61 Rev.3：事件响应应贯穿 CSF 2.0 风险管理，明确角色授权、优先级、恢复流程、playbook 和绩效指标。
