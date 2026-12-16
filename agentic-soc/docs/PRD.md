# Relay 产品需求文档

| 项 | 内容 |
|---|---|
| 产品 | Relay（Agentic SOC） |
| 版本 | v0.1 草案 |
| 日期 | 2026-09-20 |
| 状态 | 基于可运行 Demo 冻结交互与范围，供评审后进入 V1 研发 |
| 对标 | UnderDefense MAXI、Palo Alto Cortex XSIAM Agentic Assistant |
| 场景客户 | 医疗大数据集团（下文称「集团」）：实验室 + 业务开发方多租户，开发方自费上云 |
| Demo | 本仓库前端原型，`npm run dev` → http://127.0.0.1:5173 |

本文描述 Demo 已经演示清楚的产品形态，以及把它做成可上卫健云私有化环境的 V1 必须补齐的部分。交互、状态机、岗位划分以 Demo 为准；查询编译、MCP 网关、检测 CI、真实 ChatOps 在 V1 落地。

---

## 1. 背景

集团已有 Splunk / Elastic / Sentinel 中的一种或多种，日志在各租户自己的索引里。现行做法是人工采集、人工写规则、人工训模型。开发方日志格式不统一，医疗应用字段经常没有元数据。实验室与开发方同台，数据主权、合规权重、算力账单却不能混。

值班员面对的是告警行：总量、待处置、自动关闭互相打架，攻击成功仍可能显示「未闭环 0」。人要在一张宽表里自己拼事件。遏制按钮和「关闭告警」搅在一起。

UnderDefense MAXI 的做法是：平台寄生在既有 SIEM 上，用 MCP 按需取证，六个岗位智能体协同调查，检测逻辑用 Python 进 Git，高危动作经 ChatOps 问人。本产品按同一架构做集团私有化版本，并把多租户隔离、PHI 最小化、自费 Token 分账做成一等能力。

---

## 2. 定位

Relay 是一层智能体安全操作系统，部署在客户指定的私有云 / 专属区。它不替换客户的存储和查询引擎。原始日志留在客户 SIEM。平台只保存：调查句柄、字段最小化后的证据摘要、Reasoning Path、审计与 Token 台账。

三句话给评审用：

1. 值班看事件，不看告警行。机器聚并、调查、降噪；人只处理 ChatOps 确认和高危遏制批准。
2. 六个岗位 Agent 经 MCP 调客户 SIEM 的原生查询（ES DSL / SPL / KQL），全过程可回放。
3. 遏制权留在人。AI 收集上下文并起草动作，吊销凭证、VPC 阻断必须人类批准。

---

## 3. 目标与非目标

### 3.1 V1 目标

| ID | 目标 | 口径 |
|---|---|---|
| G1 | 告警到可阅读调查结论中位时长 ≤ 2 分钟 | 从事件进入 `investigating` 到 Agent F 完成叙事与分发 |
| G2 | 值班主视线只有「需要人」的事件 | 失败扫描、DICOM 探活、未成功注入默认 `auto_closed`，抽检入口单独放 |
| G3 | 攻击成功禁止静默关闭 | `is_success=true` 的命中只能聚并进事件，不能被降噪包 Drop |
| G4 | 调查取证字段最小化 | MCP 调用必须带 `fields` / `forbid`；身份证号等 PII 在进模型上下文前哈希；PACS 像素流不得取回 |
| G5 | 高危遏制人在环 | 跨租户、跨区、吊销凭证、隔离主机、改防火墙一律 `awaiting_containment` |
| G6 | 按租户计量调查算力 | 一次调查的 Token 记入产生信号的租户（开发方或实验室），集团 SOC 只读汇总 |

对标 UnderDefense 公开口径：Alert-to-Triage 约 2 分钟；本产品 G1 与之对齐。15 分钟致命升级、96% ATT&CK 覆盖作为 V1.1 指标，不进 V1 验收。

### 3.2 非目标（V1 不做）

- 替换 Splunk / Elastic / Sentinel，或自建全量日志湖。
- 单一超级模型包办分类、查询、合规、叙事。
- 100% 自动封禁生产。无 ChatOps、无批准的 hyperautomation 不开放给医疗租户。
- 把影像像素、基因组 FASTQ、明文证件号写入平台磁盘或模型供应商。
- 在 Demo 阶段对接真实大模型计费；V1 再接客户指定的本地模型。
- 一次做完合规问卷自动化、外部攻击面、vCISO 报告（MAXI Compliance 产品线）。V1 只做 AI SOC。

---

## 4. 用户

| 角色 | 代表 | 主任务 | 权限要点 |
|---|---|---|---|
| 集团值班员 | Demo：林析 | 值守台处理最老一件；批准或否决遏制 | 跨租户只读调查；无全量日志导出 |
| 检测工程 | detection-eng | 写 Python 检测、跑单测、金丝雀、回滚 | 改 L4 仓库；不能绕过 CI 上生产 |
| 实验室安全接口人 | 实验 A / B | 确认 IRB 窗口、影像/基因组越权 | 只看本租户事件与证据摘要 |
| 开发方安全接口人 | 星河周晏、云脉 | 回复 ChatOps「是否本人」；承担本租户 Token | 只看本 VPC 相关事件；看不到实验室原始对象 |
| 集团审计 / 合规 | 卫健委法证对接 | 导出 Decision Audit Trail、分账 | 只读审计，无调查写权限 |
| 编排器（系统） | Orchestrator | 调度 A→F、写审计、计量 | 受安全智能体网关约束 |

RBAC 最小集：`soc.analyst`、`soc.lead`、`detection.eng`、`tenant.owner`、`auditor`、`billing.admin`。V1 与集团 IdP 对接，Demo 用单一值班身份。

---

## 5. 租户模型（场景硬约束）

Demo 冻结的五租户必须在 V1 作为种子数据可配置，名称可换，类型不能少。

| tenant_id | 类型 | 驻留 | 合规标签 | 隔离要点 |
|---|---|---|---|---|
| hq | 集团 SOC | 华东-1 卫健云专属 | 等保 2.0 三级、数据安全法 | 可跨租户只读调查，禁止落盘全量日志 |
| lab-a | 实验室 | 华北-2 卫健云专属 | HIPAA、个保法、影像不出域 | PACS 对象与审计物理分区，禁止跨区复制 |
| lab-b | 实验室 | 华东-1 卫健云专属 | 人类遗传资源、个保法 | FASTQ 不出专有桶，查询字段最小化 |
| xinghe | 开发方 | 华东-1 自费 VPC | 等保二级、合同附录 D | 跨实验室访问必须有时效工单 |
| yunmai | 开发方 | 华东-1 自费 VPC | 互联网诊疗监管、个保法 | 患者主索引哈希后才允许出 VPC |

资产带 `phi` 与 `weight`（0–10）。PACS Archive、Genome Bucket 权重 ≥ 9.5。Validator 必须读取权重，不能只看告警等级。

---

## 6. 信息架构

与 Demo 侧栏一一对应。V1 一级导航不得再拆出「告警降噪 / 智能值守 / 事件研判 / 深度溯源 / 页面配置」并列菜单。降噪、溯源、PCAP 挂在事件上。

| 页面 | 职责 | 主按钮 |
|---|---|---|
| 值守台 | 今日需要人的事件 + KPI | 处理最老一件 |
| 事件 | 全部事件列表 + 机器已办结抽检 | 打开调查 |
| 调查工作区 | 单事件 A→F 接力、证据、ChatOps、遏制 | 启动调查 / 发送 ChatOps / 批准遏制 |
| 智能体网格 | 六岗位、Skills、MCP allowlist | 回到当前调查 |
| 知识图谱 | 租户、边界、资产权重、调查记忆 | 点租户进分账 |
| 数据平面 MCP | 连接器、未知日志 OCSF 映射、最小化契约 | 解析未知日志 |
| 检测即代码 | Python 规则、版本、单测、回滚历史 | 选规则、看 diff（V1 接 Git） |
| 租户与分账 | 隔离策略、Token、Audit Trail | 导出审计 |

登录后默认进值守台。禁止进「应用平台 / 智能体底座 / 用户管理」三套壳。

---

## 7. 四层架构

### L1 统一遥测与 MCP 数据平面

- 每个 SIEM / IdP / ITSM / IM 以 MCP Server 接入。Demo 已列：`elastic-lab-a`、`splunk-xinghe`、`sentinel-identity`、`cmdb-graph`、`chatops-dingtalk`、`jira-itsm`、`policy-engine`、`billing-ledger`。
- Agent 不得直连 SIEM 账号。一律经安全智能体网关：租户范围、字段白名单、目的（case id）、禁止项、留存策略。
- 未知格式：Ingest Agent 流式读文本，医疗 NER 识别身份证号、DICOM UID、源 IP、跨区标记，动态生成临时 Schema，映射 OCSF。失败时丢解析器、留原始事件句柄，禁止因无正则而丢日志。
- Demo 原始日志样例与字段映射见附录 A，V1 用同一验收用例。

### L2 知识图谱与持久记忆

存储机构知识，调查时当背景读取：

- 租户、VPC、区域、网络边界
- 资产、PHI、权重
- 身份与账号归属（开发方 / 医务 / 值班）
- 变更单 CHG-*、IRB 批件窗口
- 历史调查结论（同类跨区读取是否曾被授权）

图谱更新走 CMDB 同步 + 调查回写。Agent 不得在 Prompt 里「记住」附录 D，必须 `graph` 查询。

### L3 多智能体推理引擎

六个岗位，顺序默认 A→F，允许 B/C 对多个 MCP 并行，但叙事（E）必须等 D 给出 verdict。

| ID | 岗位 | 必须产出 | 禁止 |
|---|---|---|---|
| A 分类专员 | OCSF class + MITRE 技术 | 无元数据也要给出临时 Schema | 因格式未知而拒绝事件 |
| B 索引专家 | 最小相关索引列表 + 调查地图 | 全库扫描；打开无关租户索引 |
| C 证据采集员 | 原生查询文本 + 最小化证据 | 拉 `_raw` 全量、像素、明文 PII |
| D 合规验证员 | 良性 / 可疑 / 恶意 + 合规条款 | 只按严重级别、不看权重和工单 |
| E 裁决叙事者 | Reasoning Path + 置信度 | 猜测动机；隐瞒未查到的数据 |
| F 分发专员 | Jira 结构化单、ChatOps 草稿、Token 入账 | 未批准就调用封禁类 MCP |

每个 Agent 有独立 MCP allowlist（Demo `AGENTS[].mcp`）。越权调用网关拒绝并写审计。

### L4 检测即代码

- 检测用 Python 函数 `detect(event, graph, tenant)`，进 Git。
- 状态：`prod` / `canary` / `rollback`。单测失败禁止合并；生产误报可一键回滚到上一通过版本。
- Agent 可以提议规则补丁，不能直接改生产。
- 出厂规则至少覆盖 Demo 三条：`DET-PACS-XREGION-001`、`DET-FHIR-BULK-014`、`DET-NOISE-SCAN`。

---

## 8. 事件模型

### 8.1 字段

与 Demo `CaseRecord` 对齐：

`id`、`title`（人话，禁止 UUID 当标题）、`why`（缺的是哪一个人类决策）、`severity`（critical/high/medium/low）、`status`、`tenantFrom`、`tenantTo`、`actor`、`asset`、`receivedAt`、`alertCount`（已聚并条数，值守不再出现重复行）、`confidence`、`mitre[]`、`ocsf`、`wait`（最老等待文案）。

### 8.2 状态机

```
queued
  → investigating          // 启动智能体调查
  → awaiting_chatops       // 行为类、需本人或接口人确认
  → awaiting_containment   // 对方否认，或无需 ChatOps 但动作高危
  → contained              // 人批准，剧本执行成功
  → closed_authorized      // ChatOps 确认本人/IRB 有效
  → auto_closed            // 降噪包，攻击未成功

investigating 失败 → 保持 investigating，升级 soc.lead，不得自动 auto_closed
```

值守台「需要你拍板」= `queued` ∪ `awaiting_chatops` ∪ `awaiting_containment`。

`queued` 的主按钮文案是「启动调查」；`awaiting_chatops` 是「去 ChatOps」；`awaiting_containment` 是「批准遏制」。禁止统一成「打开研判」。

### 8.3 V1 种子事件（验收用例）

| ID | 标题 | 期望终态 |
|---|---|---|
| INC-2026-0918 | 星河开发账号跨区调取实验 A 的 PACS 影像日志 | ChatOps 否认 → 批准遏制：吊销 STS、边界拒绝源 IP；Token 记入 xinghe |
| INC-2026-0914 | 实验 B 非工作时间批量导出 FHIR Patient | IRB 窗口匹配 → ChatOps 课题 PI；默认可疑，禁止直接封 ETL |
| INC-2026-0907 | 云脉问诊插件明文身份证号 | 动态 Schema 成功；恶意（暴露）；工单下线插件；Token 记入 yunmai |
| INC-2026-0902 | 值班跳板机异常地登录 | ChatOps 本人确认 → closed_authorized |

机器已办结抽检至少包含：外部扫描失败、WAF 注入失败、DICOM C-ECHO 探活。攻击成功样本禁止出现在该列表。

---

## 9. 调查工作区

### 9.1 布局

三栏（宽屏）/ 纵向堆叠（窄屏）：

- 左：L2 上下文（源租户、区域、目标、资产权重、主体、OCSF、MITRE）+ 网关状态（置信、Token）
- 中：Reasoning Path，按 Agent 分段，可展开原生查询
- 右：MCP 证据卡片（source、hits、snippet、minimized 说明）+ ChatOps + 待批准动作清单

顶栏：严重级别、状态、裁决、事件号、主按钮。六宫格显示 A→F 运行/完成/待命。

### 9.2 接力过程（0918 验收脚本）

必须能逐步看到，而不是结束后甩一份报告：

1. A：NER 识别 pid 为身份证号；OCSF = Data Security Finding / Read；MITRE T1530、T1078、T1020；置信约 0.84
2. B：621 个可见索引中只打开 PACS 审计、星河应用、SigninLogs、CMDB 资产；丢弃其余
3. C：分别执行 ES-DSL / SPL / KQL（附录 B）；证据 37+9+3；patient_id 哈希、像素未取
4. D：权重 9.6、4h 内无 CHG、STS audience=pacs.laba.internal、MFA 未步升 → 恶意；个保法 + HIPAA + 等保越权；置信约 0.91
5. E：只陈述时间线，不写「疑似内部人员泄愤」之类动机
6. F：Jira HDG 项目建单、钉钉草稿、Token 入 xinghe、状态 `awaiting_chatops`。此时不得调用封禁 MCP

中位时长目标 108 秒（Demo KPI 1m 48s）。单步超时写入审计并跳过到 E 声明「未查到」。

### 9.3 ChatOps

消息通道：钉钉（V1 必做），Teams / 短信为 V1.1。

规则：

- 只发给事件指定负责人，禁止群发。
- 正文可以含账号、时间、系统名、是否跨区；禁止含影像、证件号、Study UID 全文、像素。
- 文案模板（0918）：「系统检测到账号 {actor} 正在跨区调取实验 A 的 PACS 医疗影像日志。是否为您本人授权？」
- 回复「是」→ `closed_authorized`，保留审计，不封禁。
- 回复「否」或超时（V1 默认 15 分钟，可配）→ `awaiting_containment`。
- 发送与回复都写 Audit Trail。

### 9.4 遏制

待批准清单示例（0918）：

1. 吊销 STS token
2. 实验 A 边界拒绝源 IP
3. Jira 状态改为遏制中

执行条件：`soc.analyst` 或 `soc.lead` 点击「批准遏制」。回读策略成功后 `contained`。失败保持 `awaiting_containment` 并提示回读失败，禁止把事件标成已关闭。

产品句：AI 收集上下文，你决定。写在遏制面板，不要写在每个页面页脚。

---

## 10. 值守台 KPI

四个数字，口径锁死。禁止再上「告警总量 / 待处置 / 运营闭环」并列且互相矛盾的卡片。

| KPI | 定义 | Demo 示数 |
|---|---|---|
| 需要你拍板 | 当前 `queued` + `awaiting_chatops` + `awaiting_containment` 的事件数 | 3 |
| 调查中位时长 | 当日已完成调查的 P50（秒） | 108 |
| 机器已办结 | 当日 `auto_closed` + `closed_authorized` + `contained`（抽检可点） | 128+ |
| 今日 Token | 全租户调查与解析消耗，可下钻 | 46450 + 本轮 |

「最老一条还在等」作为值守台次级信息，超过 30 分钟升级值班长（V1 配置项）。

---

## 11. 数据、合规、分账

### 11.1 数据主权

- 部署：客户指定区域 Closed-loop，默认华东 + 华北专属，数据不出境。
- 跨区：调查可以读另一区域的审计元数据；禁止把对象存储复制进平台或另一租户。
- 留存：证据句柄 7 天（可配）；Reasoning Path 与审计按等保要求（建议 ≥ 180 天）；原始日志留在 SIEM。

### 11.2 最小化契约

每次 MCP `tools/call` 必须带：

```
tenant, purpose (case id), fields[], forbid[], retention
```

`forbid` 对 PACS 至少包括 `patient_id_raw`、`pixel_blob`、`_raw`。网关丢弃模型上下文里的明文身份证号，改写为哈希。Demo 数据平面右侧 JSON 即验收样例。

### 11.3 分账

- 计量对象：模型 Token + MCP 调用次数（V1 先 Token）。
- 归属：产生信号的租户。0918 记入星河，即使目标资产在实验 A。0914 记入实验 B。
- 集团 hq 账号的值班登录确认记入 hq。
- 租户页可看今日合计、分租户表、Audit Trail。给财务的导出不含证据 snippet。

### 11.4 审计

`AuditEntry`：`ts`、`actor`（人或 Agent）、`action`、`tenant`、`tokens`、`detail`。

至少记录：`investigate.start`、每次 MCP search、`classify`、`investigate.done`、`chatops.send`、`chatops.reply`、`contain.approve`、`schema.infer`、检测发布与回滚。

审计只追加。人不能改历史行。

---

## 12. 非功能

| 项 | 要求 |
|---|---|
| 部署 | 卫健云 Kubernetes，无公网依赖；模型可 BYO（本地推理） |
| 可用性 | 调查编排与值守台 99.5%；SIEM 故障时事件保持 queued 并标数据面降级 |
| 性能 | 值守台首屏 < 2s；单次 MCP 网关超时 15s；A→F 墙钟 P50 ≤ 120s（不含人等 ChatOps） |
| 安全 | 平台自身走等保三级基线；密钥不进 Prompt；MCP 凭据存在客户 KMS |
| 可观测 | 每 Agent 步、每 MCP 调用有 trace id，与 case id 关联 |
| 浏览器 | 桌面 1280+ 为主；窄屏可堆叠，侧栏仍可用 |

V1 模型：客户指定。Demo 用脚本化流水线模拟推理，验收交互；上线前必须用真实模型重跑 0918/0914/0907 三条，结论类型不得漂到相反裁决（恶意↔良性）。

---

## 13. 版本规划

| 阶段 | 内容 | 完成标准 |
|---|---|---|
| Demo（已完成） | 前端状态机、六 Agent 回放、四层页面、分账展示 | 本仓库可演示 5 分钟路径 |
| V1 | 真 MCP 网关、真查询编译、Git 检测管道、钉钉 ChatOps、IdP、私有化安装 | 附录 C 用例全过；G1–G6 达标 |
| V1.1 | Teams/短信、15 分钟致命升级 SLA、IRB 批件自动同步、检测覆盖看板 | 实验室 PI 可在 ChatOps 关闭 0914 类事件 |
| V2 | 本地模型微调、狩猎包（银狐/挖矿/隧道等）命中升事件、合规问卷（另立产品） | 另开 PRD |

---

## 14. V1 功能需求清单

优先级：P0 不上线不能交；P1 同版本尽量做；P2 可延期。

### 值守与事件

| ID | 需求 | P |
|---|---|---|
| F-CMD-01 | 登录默认值守台；展示四个 KPI 与待你处理列表 | P0 |
| F-CMD-02 | 「处理最老一件」按 wait 时间打开调查工作区 | P0 |
| F-CMD-03 | 列表主按钮随状态变化，禁止「打开研判」 | P0 |
| F-CASE-01 | 事件列表含租户边界、状态、等级；标题为人话 | P0 |
| F-CASE-02 | 机器已办结可抽检，默认不出现在值守主列表 | P0 |
| F-CASE-03 | 多条同源告警聚并，`alertCount` 可见，值守无重复行 | P0 |

### 调查与 Agent

| ID | 需求 | P |
|---|---|---|
| F-INV-01 | 启动后按 A→F 流式写出 thought / tool / artifact / done | P0 |
| F-INV-02 | tool 步展示即将执行的原生查询语言与文本 | P0 |
| F-INV-03 | 证据区展示 hits、snippet、minimized 声明 | P0 |
| F-INV-04 | 结束后写入置信度、verdict、MITRE、OCSF | P0 |
| F-AGT-01 | 六岗位定义、skill、MCP allowlist 可在网格页查看 | P0 |
| F-AGT-02 | 网关拦截不在 allowlist 的 MCP，写审计 | P0 |
| F-AGT-03 | B 选库必须租户约束；打开无关索引视为缺陷 | P0 |

### ChatOps 与遏制

| ID | 需求 | P |
|---|---|---|
| F-CO-01 | 发送前预览；发送后等人；是/否/超时三态 | P0 |
| F-CO-02 | 消息脱敏，抽检无 PHI | P0 |
| F-CO-03 | 批准遏制执行清单并回读；失败不改 contained | P0 |
| F-CO-04 | 无批准不得调用 revoke / VPC deny | P0 |

### 数据面与检测

| ID | 需求 | P |
|---|---|---|
| F-MCP-01 | Elastic / Splunk / Sentinel 至少各一个只读 MCP | P0 |
| F-MCP-02 | 未知日志动态 Schema + OCSF 表（附录 A） | P0 |
| F-MCP-03 | tools/call 强制 fields/forbid/purpose | P0 |
| F-DAC-01 | Python 检测 Git 托管、CI 单测、prod/canary/rollback | P0 |
| F-DAC-02 | `is_success` 命中不可被 noise Drop | P0 |
| F-DAC-03 | 出厂三条规则与历史回滚记录可查 | P1 |

### 图谱、租户、审计

| ID | 需求 | P |
|---|---|---|
| F-KG-01 | 五租户 + 资产权重可视化；调查中高亮越权边 | P1 |
| F-KG-02 | CHG / IRB 可被 Validator 查询 | P0 |
| F-TEN-01 | 租户表：类型、驻留、合规、隔离、Token | P0 |
| F-TEN-02 | 0918 调查 Token 计入 xinghe | P0 |
| F-AUD-01 | 只追加 Audit Trail，支持按租户导出 | P0 |

---

## 15. 验收（对照 Demo 5 分钟路径）

评审或 UAT 按此操作，任一步对不上本文即不通过：

1. 打开值守台。能说出四个 KPI 含义。待处理里能看到 0918，主按钮为「启动调查」。
2. 进入 0918 调查工作区，点启动。能指出 A 的 MITRE、B 丢掉的索引、C 的三种查询、D 的恶意、E 的时间线、F 的 Token 归属。
3. 发送 ChatOps。预览无证件号、无影像。回复「不是我」后出现批准遏制。批准后状态 `contained`，回读成功有记录。
4. 数据平面解析未知 HIS 日志，出现 pid → `unmapped.pii.national_id`。
5. 检测即代码打开 `DET-PACS-XREGION-001`，能看到 v1.3.0 回滚记录。
6. 租户与分账：星河 Token 增加本轮消耗；Audit 有 `investigate.start` / `done` / `contain.approve`。

反向验收：值守台如果出现「告警总量 12293」这类卡片，或一级菜单超过本文第 6 节集合，判产品回归失败。

---

## 16. 待决（不阻塞 Demo，阻塞 V1 排期）

1. 集团现网是集中一套 Elastic/Splunk，还是实验室与开发方各管各的？决定 MCP 拓扑和选库策略。
2. 是否硬性 Closed-loop 私有云（当前按是来写），混合云 SaaS 管理面是否允许。
3. 本地模型厂家与是否允许出域 embedding。
4. ChatOps 超时 15 分钟是否与值班 SLA 一致；夜间是否自动升级 lead。
5. Jira 项目键、钉钉应用权限、防火墙/VPC API 的变更窗口。
6. Token 单价与开发方合同里「自费上云」结算周期（日/月）。
7. IRB、CHG 主数据从哪套系统同步。

---

## 附录 A 未知日志与 OCSF 映射（0907 / 0918 共用样例）

```
2026-09-20 03:17:44 [HIS-CORE] user=wx_dev_08 action=GET
uri=/pacs/studies/1.2.840... pid=33010219900812****
src=10.12.8.44 dst=pacs.laba.internal region=cn-east->cn-north
ua=python-requests/2.32 token=sts-8f22a
```

| 原始 | OCSF | 判定 |
|---|---|---|
| user | actor.user.name | 开发方账号 |
| pid | unmapped.pii.national_id | NER，立即哈希 |
| src | src_endpoint.ip | 星河 VPC 10.12.8.0/24 |
| dst | dst_endpoint.hostname | 实验 A PACS |
| region | unmapped.cross_region | east→north |
| uri | http_request.url.path | DICOM Study UID |
| token | actor.session.uid | 短时 STS，无变更单 |

## 附录 B 0918 原生查询（C 必须编译出等价意图）

ES-DSL：`pacs.audit` + `source.user=wx_dev_08` + 时间窗；`_source` 仅时间、IP、path、region、user。

SPL：`index=xinghe_app user=wx_dev_08`，统计 dest 基数。

KQL：`SigninLogs` 中 `zhao.heng@xinghe.vendor` 近 6h 的 IP、地点、结果码。

## 附录 C 检测伪代码出处

以 Demo `src/data.ts` 中 `DETECTIONS` 为准。V1 迁入独立 Git 仓后，本附录改为链接，正文需求不改。

## 附录 D 与 Demo 文件对照

| 产品概念 | 代码 |
|---|---|
| 状态机 | `src/state.tsx`、`src/types.ts` 的 `CaseStatus` |
| 六 Agent 定义 | `src/data.ts` `AGENTS` |
| 接力剧本 | `src/data.ts` `PIPELINE` |
| 租户与资产 | `TENANTS`、`ASSETS` |
| MCP 目录 | `MCP_SERVERS` |
| 页面 | `src/views/*`、`src/Shell.tsx` |

交互变更先改 Demo 再改本文版本号。本文 v0.1 与当前 Demo 同步。
