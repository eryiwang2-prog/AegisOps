<p align="center">
  简体中文 | <a href="./README.md">English</a>
</p>

# AegisOps — 神盾安全运营平台

> AegisOps — Enterprise SecOps, Attack Surface Governance & SOAR Platform

AegisOps（神盾安全运营平台）是一款融合全量漏洞情报(TIP)、全网高热舆情雷达、主机暴露面治理（205规则运行时指纹采集、内外网高危端口/弱口令管理与Ansible一键修复回滚）、AI自动规则生成与应急响应自动化处置(SOAR)的一体化企业级安全运营平台。

平台围绕企业安全运营真实业务流，构建了「全局态势大盘 → 01 情报监测与预警 → 02 应急响应处置 → 03 资产治理 → 04 安全检测与监控 → 05 规则与防护能力 → 06 数据安全治理 → 07 平台与系统管理」全链路闭环，并支持全站中英双语实时切换。

系统底层采用7大官方开源漏洞数据源 + 8大主流安全媒体实时RSS，全部以标准`CVE-ID`主键关联入库PostgreSQL 16，结合Redis 7实时推送、Celery异步SLA巡检、独立暴露面治理引擎与原生 AgenticSOC 安全检测引擎，8容器一键启动，零API Key门槛、无请求频率限制。

---

## 一、全链路核心功能一览

### 0. 全局总览：安全运营与应急态势大盘
- 全自动实时应急播报跑马灯(SSE 推送)：融合高热应急漏洞 TOP 6 与全网权威安全媒体最新快讯，后端按配置周期自动抓取全网安全媒体 RSS 并通过 `/api/hot-intel/stream` SSE 实时推送至前端，实现后端更新即前端秒级同步。
- 聚焦网安与数安核心态势总览：顶部设置 6 维核心运营 KPI 卡，直击网络安全（P0 应急漏洞、SOAR + AgenticSOC 网络安全事件、漏洞弱点修复率）与数据安全及风险管控（数据安全基线合规得分、L3/L4 高敏数据资产、待处置风险事件）；主体展示高热应急漏洞 TOP 6（含披露时间与一键应急）、近期漏洞与高危披露双曲线趋势、SOAR 应急进展与 AgenticSOC 高危攻击意图，并增设「数据安全基线合规问题」与「跨场景统一风险事件审计」双栏核心视窗，联动全网安全媒体流、SOAR SLA 与暴露面及 AI 三阶段防线健康度；首页采用路由级按需代码分割、渐进式非阻塞渲染、`sessionStorage` 秒开缓存及后端启动/同步后自动预热。
- 全站中英双语切换(`EN / 中文`)：顶部一键免刷新切换全站界面、弹窗、状态标签与 ECharts 图表，自动跳过代码块确保规则与脚本原样展示。

---

### 01 情报监测与预警

#### 1. 全网热点情报与企业组件应急研判(Hot Intel Radar)
- 降噪聚焦企业通用组件：内置99个企业高频核心组件白名单（覆盖操作系统内核、Nginx/Tomcat/Spring/WebLogic、MySQL/PostgreSQL/Redis/Kafka/ClickHouse/ES、Docker/Kubernetes/Harbor/Jenkins/GitLab等），自动过滤冷门长尾插件噪音。
- 实时舆情聚合与综合评分：自动抓取`BleepingComputer`、`The Hacker News`、`Wiz Blog`、`Google Cloud Security`、`Reddit r/netsec`、`Reddit r/cybersecurity`、`Ars Technica`、`Wired`等主流安全媒体RSS，结合点击热度、PoC成熟度、网络可达性与EPSS/KEV计算炒作热度(`hype_score`)、利用难度(`exploit_ease_score`)与应急优先级(`emergency_score`)。
- AI智能研判与一键立案：支持调用已配置的DeepSeek/OpenAI等大模型对高热CVE做实战利用难度与应急建议研判，并一键启动SOAR应急响应。

#### 2. 漏洞趋势（折叠子菜单：趋势大盘 / 漏洞情报库 / 厂商与生态）
- 趋势大盘：展示历史全库总数、当前自然年累计、每日实际新增高/超危、每日更新、CISA KEV 与公开 PoC 统计；支持按日/周/月/季度/年度切换，联动 1999~2026 趋势图（含底部 `dataZoom` 缩放与 2024 年 8 月 NVD 积压清理说明）、三环图、扁平化三维度韦恩图与多维分布图。
- 漏洞情报库（含 PoC/KEV 与全局秒搜）：支持 `Cmd/Ctrl+K` 快捷全局秒搜、时间快捷选择与可折叠高级筛选，并支持输入任意标准 `CVE-YYYY-NNNN+` 实时回源 `CVEProject/cvelistV5`、Google OSV 与 FIRST EPSS 入库；详情抽屉一键发起 SOAR 应急或生成 AI 规则。
- 厂商与生态：厂商漏洞风险热力树图（Treemap，7 级高/超危占比色阶与点击下钻）及 8 大 OSV 开源生态分布。

#### 3. 高危预警订阅
- 支持钉钉、飞书、企业微信、短信、邮件 5 大通道，支持自定义触发条件、一键测试推送与完整 `alert_logs` 推送审计。

---

### 02 应急响应处置(SOAR)

#### 4. 应急响应指挥台（页内页签：事件作战室 / 工单与历史归档 / 应急流程编排 / 人员与值班）
- 漏洞应急与 SOC 安全事件双轨协同处置：统一事件队列提供「全部 / 漏洞应急 / SOC安全事件」分类筛选与明确类型徽章；顶部快速立案支持直接输入 CVE 编号或 SOC 事件标题；立案弹窗支持「漏洞应急立案」与「SOC 安全事件立案」双模式（内置 SSH 暴力破解、Webshell/反弹 Shell、高敏数据批量外传、特权越权等典型攻击预设）；支持一键拉取 AgenticSOC 待处置工单与统一风险审计开放事件转入 SOAR 作战室；针对 SOC 事件内置快速遏制栏（封禁攻击源 IP、隔离受影响主机、吊销异常会话、阻断外联/查杀进程），处置动作实时持久化并推送至作战室 SSE 时间线。
- 聚焦三页签作战室布局：将单个事件的作战室拆分为「处置与工单」、「发现·检测·防护」、「协同与时间线」三个专注页签，消除长页面滚屏干扰；直连「03 资产治理 → 资产中心」与「04 安全检测与监控 → AgenticSOC 调查取证」。
- 跨事件工单与历史归档台账：独立子菜单「工单与历史归档」（`GET /api/v1/work-orders`），支持跨所有历史与进行中事件按工单号、CVE、资产主机、责任人、业务线、SLA 超期与外部单号检索、CSV 导出及一键下发外部工单平台。
- 可视化应急流程编排与工单系统集成：
  - 支持自由增删、启停及上下调整节点顺序，内置 7 类真实执行节点：按角色派单(`role_assign`)、企业资产碰撞(`asset_match`)、暴露面发现与一键治理(`edr_scan_fix`)、关联 AI 规则(`ai_rule_bind`)、下发外部工单系统(`itsm_ticket`)、IM 群 Webhook 推送(`im_webhook`)、外部 HTTP/REST API 回调(`http_callback`)。
  - 原生外部工单系统对接与双向回传：内置 Jira、ServiceNow、飞书审批、钉钉 OA、禅道及通用 REST 工单连接器管理与连通性测试（`/api/v1/ticket-connectors`），支持在编排流程自动建单或工单列表中手动下发；提供双向状态同步接口（`/soar/api/v1/work-orders/external-callback`），外部工单完结后自动流转 SOAR 状态并在全部闭环后自动结案。
  - 按角色与具体人精细指派（独立「人员与值班」子菜单）：每个节点均可指定一线值班、二线安全、产研、业务运维、业务开发、安全负责人等角色或具体责任人，100% 真实 HTTP 执行与审计留痕。
- 一键拉真实应急群 / 加人进群：直接对接飞书、钉钉、企业微信官方建群与拉人 OpenAPI，在作战室勾选角色成员即可一键拉建专属应急群并随时邀请新成员。
- 统一三阶段「发现 → 检测 → 防护」闭环与工单内联动修复：首先识别暴露面（主机漏洞、高危端口、弱口令/弱流量、裸露 API 接口及 Nuclei/Python 扫描发现），随后通过 Suricata IDS / NDR 流量分析 / Sigma 日志与 AgenticSOC 检测针对暴露面的攻击入侵行为，最终验证 ModSecurity/云 WAF 规则及修复工单是否有效阻断防护，并通过 Redis Pub/Sub + SSE 实时推送时间线。

---

### 03 资产治理

#### 5. 独立资产中心（主机 / 数据库 / 容器 / 网站 / 采集与平台对接）
- 主机资产（云平台 API + PAM/堡垒机 + 开源 Agent + 手工补录）：统一纳管云厂商 API 同步主机、PAM/堡垒机接口同步资产、开源公开 Agent 节点与手工补录主机（`POST /api/asset-platform/hosts`），完整融合 205 条运行态组件指纹。
- 数据库资产（接口对接 + 手工添加 + TCP/协议扫描）：支持 PostgreSQL、MySQL、Redis、MongoDB、ClickHouse、Oracle、SQL Server 实例的手工录入或 API 对接，内置实时 TCP 连通与安全握手扫描（`POST /api/asset-platform/databases/:id/scan`），精确采集可达状态、时延与服务 Banner。
- 网站与域名资产（一级域名探测 + 域名/IP 手工添加与 HTTP/TLS 探测）：支持输入一级域名自动批量解析子域并识别存活站点（`POST /api/asset-platform/websites/discover-domain`），同时支持手工录入域名或 IP 地址并实时探测 HTTP 状态码、网页标题、Server 技术栈与 TLS 证书。
- 采集器与平台对接中心：支持 AegisOps v1.6.12 只读指纹采集器、开源公开 Agent 接入网关（`osquery`、`Telegraf`、`Node Exporter`、`Wazuh`、`Zabbix`、`Salt Minion` 通过 `/api/asset-platform/agents/heartbeat` 上报）、AES-256-GCM 凭证加密的云平台/PAM/数据库 API 对接（`/api/asset-platform/integrations`），以及无代理 Ansible SSH 批采与漏洞修复连接器。

---

### 04 安全检测与监控

#### 6. 暴露面检测（页内页签：内外网暴露与弱口令 / 多资产漏洞检测）
- 内外网暴露与弱口令：按外部公网暴露 / 内部横向暴露与高危端口（SSH/RDP/Redis/MySQL/PostgreSQL/SMB 等）、弱口令/认证风险、暴露高危漏洞及有毒组合主机维度精准治理；支持点击行展开右侧主机指纹与加固详情面板。
- 多资产漏洞检测与一键修复：全面支持主机、数据库、容器、网站四类资产维度的漏洞过滤与聚合统计（`/edr/api/vulns?asset_type=...`），覆盖 Linux 软件、Windows、Web-CMS、应用与应急漏洞，内置 Ansible SSH 一键修复与回滚。

#### 7. AgenticSOC 安全检测（极简 5 项左侧子菜单 · 融合暴露与有毒组合）
- 五大工作流子菜单精简体系：参考现代云安全最佳实践，将原 13 项平铺子菜单合并为 5 项清晰的一线工作流入口（低频底层配置统一收口）：值守台、事件调查与审计（安全事件与六岗调查 / 统一风险审计 / 四层日志降噪）、资产威胁与图谱（单资产威胁溯源与止血 / 组织拓扑与越权路径 / 暴露与有毒组合）、检测规则与智能体（风险检测模型 DaC / 六岗智能体编排）、接入与引擎设置（数据源 OCSF / 大模型推理配置 / MCP 工具与护栏 / 告警通道与工单 / Token 与成本配额）。
- 跨域「暴露与有毒组合」联动分析：将资产中心主机、暴露面高危端口/弱口令/漏洞、AgenticSOC 运行时攻击意图与统一风险审计事件按主机/IP 实时归并，自动高亮叠加 2 类及以上风险维度的“有毒组合”资产并按风险分优先排序，支持一键转交 SOAR 应急立案。
- 值守台、事件与六岗自主调查：深度融合 `/agentic-soc/api/*` 与 PostgreSQL 实时事件单，覆盖值守台多维指标与队列、事件处置闭环、六岗自主调查流水线（分类专员 → 索引专家 → 证据采集员 → 合规验证员 → Jev 裁决者 → 分发专员）、SSH 暴力破解回放验证与一键转交 SOAR。
- 日志四层降噪与统一风险审计：实时运行四层漏斗（`/agentic-soc/api/private-cloud/noise-sim`），同时汇聚数据防泄漏、特权越权、数据库高危操作、API 异常与主机入侵五大场景审计日志（`POST /api/data-security/audit/ingest`）及可配置审计规则。

---

### 05 规则与防护能力

#### 8. AI检测和防护规则工坊
- 支持接入 DeepSeek、OpenAI、通义千问(Qwen)、Google Gemini、本地 Ollama 及任意 OpenAI 兼容接口，支持应用层 AES-256-GCM 静态密钥加密、连通性分类诊断与 5 类防御规则批量队列生成及本地库复用。

---

### 06 数据安全治理

#### 9. 数据安全中心（页内 6 大核心能力 + AgenticSOC 审计联动）
- 数据资产：自动扫描 PostgreSQL 全库表结构与行规模（`information_schema` / `pg_class`），并纳管核心 REST/SSE API 接口与 IAM 账号库（`users` / `soar_responders`）。
- 数据血缘：可视化呈现敏感字段从数据表 → 认证/业务 API → 应急工单与审计日志的端到端传播链路与密级传递。
- 数据目录：采用左树右表结构，左侧按库表、API 接口与账号数据三级类型树及下属数据域折叠展示数量与高敏统计，右侧集中呈现节点汇总指标、资产明细列表及字段/属性结构检查面板。
- 分类分级：内置 L1~L4 四级自动识别规则与正则引擎，支持新增规则与实时重算匹配命中数。
- 静态加密与动态脱敏：静态加密细分为列加密（针对表字段的 AES-256-GCM / scrypt 加密及 KMS 密钥别名绑定）与数据加密（PostgreSQL TDE 表空间、备份归档及传输层静态/传输加密），动态脱敏对外提供实时 API 加解密能力（`POST /api/data-security/api-masking/transform`），支持业务系统在线联调与敏感字段动态掩码、AES-256-GCM 实时加解密及 SHA-256 假名化。
- 数据安全基线：覆盖身份安全、列加密与密钥管理、数据与备份加密、动态脱敏与 DLP、接口访问控制、日志审计留存六大检查域，支持高/中/低危筛选与一键基线重扫描（`POST /api/data-security/baselines/scan`），并将风险事件审计统一联动至 AgenticSOC。

---

### 07 平台与系统管理

#### 10. 数据源与实时播报配置中心
- CVE 漏洞数据源管理：可视化管理 7 大官方数据源与自定义源，支持 Cron 调度配置、启停开关、手动触发同步与 `sync_logs` 审计追踪。
- 统一 1 小时全链路情报同步与实时播报配置：可视化配置全链路定时同步开关与周期（`5 / 15 / 30 / 60 / 120 分钟`，默认每 1 小时，保存后无需重启立即生效）。每轮按顺序严格对齐执行：1) 自动拉取 `CVEProject/cvelistV5` 官方 Delta ZIP 增量包（自动补齐缺失日期 + 当天最新小时增量，确保趋势图与情报库始终更新到当日） → 2) 同步 CISA KEV 与 FIRST EPSS → 3) 拉取安全媒体 RSS → 4) 统一清空趋势大盘与热点排行缓存 → 5) 自动执行已启用高危预警订阅的去重匹配与推送 → 6) 通过 `/api/hot-intel/stream` SSE 广播通知所有在线浏览器静默刷新；同时支持增删改与启停自定义安全媒体源。

#### 11. 账号与安全审计及实时系统监控
- 真实账号注册与密码登录、服务端 SVG 图形验证码、`scrypt` 随机加盐密码存储、SHA-256 会话令牌、TIP + SOAR + 暴露面治理统一管理员 RBAC 鉴权与 `login_audit_logs` 审计；左下角每 10 秒实时展示 CPU、内存、数据库存储大小与在线人数。

---

## 二、7大官方漏洞源与8大安全媒体舆情源

| 数据源 | 官方仓库/直链 | 作用维度 | 实测入库规模 |
| :--- | :--- | :--- | :--- |
| CVEProject/cvelistV5 | `https://github.com/CVEProject/cvelistV5` | 1999年至今全量CVE主表、CVSS V3/V2、CWE、厂商与受影响产品 | 424,661条CVE（1999~2026） |
| Google OSV | `https://github.com/google/osv.dev` | 精准开源组件版本影响区间与修复版本（8大主流生态） | 65,799条去重版本区间 |
| CISA KEV | `https://www.cisa.gov/known-exploited-vulnerabilities-catalog` | 美国CISA官方确认的在野已利用高危漏洞目录 | 1,821条在野利用记录 |
| FIRST EPSS | `https://www.first.org/epss/` | 未来30天内被实战利用的概率预测与百分位 | 423,977条实时评分 |
| Exploit-DB | `https://gitlab.com/exploit-database/exploitdb` | 经典漏洞利用代码（EDB）索引关联 | 33,237条利用映射 |
| Nuclei Templates | `https://github.com/projectdiscovery/nuclei-templates` | ProjectDiscovery官方无害化自动化检测模板 | 4,955条检测模板 |
| PoC-in-GitHub | `https://github.com/nomi-sec/PoC-in-GitHub` | GitHub公开PoC/EXP仓库实时汇总 | 19,133条公开PoC |
| 安全媒体RSS(8源) | BleepingComputer/THN/Wiz/Google Cloud/Reddit/Ars/Wired | 实时舆情热度提取、CVE自动抽取与炒作趋势分析 | 定时增量拉取 |

---

## 三、技术架构与目录结构

```mermaid
flowchart LR
  User["浏览器(React 19 + TypeScript + Tailwind v4 + ECharts 5 + 中英双语)"] --> Nginx["Nginx 1.27(:8080 动态DNS反代)"]
  Nginx -->|"/api/*"| Backend["TIP Backend(Node.js 22 + Express 5 :3001)"]
  Nginx -->|"/soar/* SSE"| SoarAPI["SOAR API(Python 3.11 + FastAPI :8000)"]
  Nginx -->|"/edr/*"| EdrSvc["暴露面治理引擎(Python 3.12 + Ansible :8088)"]
  Nginx -->|"/agentic-soc/api/*"| SocSvc["AgenticSOC 检测引擎(Fastify + TypeScript :8787)"]
  Backend --> PG["PostgreSQL 16(:5432 统一数据底座)"]
  SoarAPI --> PG
  SocSvc --> PG
  SoarAPI <-->|Pub/Sub & Broker| Redis["Redis 7(:6379)"]
  SoarWorker["SOAR Worker(Celery + Beat SLA巡检)"] <--> Redis
  SoarWorker --> PG
  SoarAPI <-->|主机发现与一键修复| EdrSvc
  EdrSvc -->|管理员鉴权校验| Backend
  Ingest["7源同步引擎(real_ingest.py)"] -->|全量/增量入库| PG
  Backend -->|AI规则与研判| LLM["DeepSeek/OpenAI/Qwen/Gemini/Ollama"]
  Backend -->|预警订阅| AlertCh["钉钉/飞书/企微/短信/邮件"]
  SoarAPI -->|建群/Webhook/外部API| ExtSys["飞书/钉钉/企微/Jira/ITSM/WAF"]
```

```text
aegisops/
├── docker-compose.yml           # 8容器一体化编排(PG16 + Redis7 + Backend + SOAR API + Worker + 暴露面治理/Ansible + AgenticSOC + Frontend)
├── agentic-soc/                 # AgenticSOC安全检测引擎(Fastify / TypeScript / OCSF与四层降噪)
├── .env.example                 # 生产安全、鉴权与静态加密环境变量模板
├── deploy/
│   └── nginx-https.conf.example # 生产TLS 1.2/1.3 HTTPS反向代理配置模板
├── scripts/
│   └── backup_and_sync.sh       # 每日自动备份(PG+SQLite)与7源增量同步脚本
├── edr/                         # 暴露面治理引擎(Python 3.12 + Ansible SSH + v1.6.12 205规则采集器)
├── server/                      # TIP核心后端(Node.js 22 / Express 5 / AES-256-GCM / 统一鉴权)
├── soar/                        # SOAR应急响应引擎(Python 3.11 / FastAPI / Celery / 真实拉群与编排)
└── src/                         # 统一前端(React 19 / TypeScript / Tailwind v4 / ECharts 5 / 全站双语)
```

---

## 四、快速开始与生产部署

### 1. 配置环境变量并启动7容器服务
```bash
git clone https://github.com/madman4/AegisOps.git
cd AegisOps
cp .env.example .env
# 生产部署前请编辑 .env 替换 POSTGRES_PASSWORD、APP_SECRET_KEY 并开启 REQUIRE_AUTH=true
docker compose up -d --build
```
- Web控制台：`http://localhost:8080`
- 初始管理员账号：`admin` / `Admin@2026`（生产首次登录后请立即修改密码）

### 2. 同步7大官方真实漏洞数据
```bash
python3 server/sync/real_ingest.py --stage all
```
日常定时备份与增量同步可将 `scripts/backup_and_sync.sh` 加入宿主机 `crontab`。

### 3. 上报主机/容器资产指纹至暴露面治理
```bash
python3 edr/client/python/collect_server_info_v1.6.12_20261211.py \
  -r edr/client/rules/services.yaml \
  --submit http://<平台IP>:8080/edr/api/ingest
```

---

## 五、安全设计要点

- TIP + SOAR + 暴露面治理统一RBAC鉴权：在`.env`中开启`REQUIRE_AUTH=true`后，全部`/api/*`、`/soar/api/v1/*`、`/edr/api/*`写操作统一校验活跃`user_sessions`管理员会话或`ADMIN_API_TOKEN`。
- 敏感密钥AES-256-GCM静态加密：配置`APP_SECRET_KEY`后，AI模型API Key自动以`enc:v1:...`认证加密落库，前端回显一律脱敏掩码。
- 防SQL注入与SSRF：全链路参数化查询；AI接口、预警Webhook与SOAR外部回调均拦截云元数据/链路本地地址，并支持`SOAR_CALLBACK_ALLOWLIST`域名白名单。
- 最小端口暴露与HTTPS就绪：PostgreSQL、Redis、TIP API、SOAR API与暴露面引擎均仅绑定内网或`127.0.0.1`，生产可在边缘套用`deploy/nginx-https.conf.example`启用TLS 1.2/1.3。

---

## 六、数据源开源许可说明与免责声明

本项目本身不在代码仓库中打包、托管或分发任何上游漏洞数据集或漏洞利用代码（PoC/EXP），所有数据均由部署方自行通过官方公开接口同步至本地数据库：

| 数据源 | 发布机构 | 适用协议/条款 | 本项目集成方式与合规说明 |
| :--- | :--- | :--- | :--- |
| CVEProject/cvelistV5 | CVE Program/MITRE | [CVE Terms of Use](https://www.cve.org/Legal/TermsOfUse) | 公开免费、允许商业与非商业使用，保留标准CVE编号与归属 |
| CISA KEV | 美国网络安全和基础设施安全局(CISA) | Public Domain（公共领域） | 无版权限制，直接引用在野利用状态与到期日期 |
| Google OSV | Google(`osv.dev`) | CC-BY-4.0（数据） | 遵循署名义务，明确标注受影响版本区间来源于Google OSV |
| FIRST EPSS | FIRST.org | [EPSS Terms of Use](https://www.first.org/epss/) | 遵循来源署名要求，仅用于风险优先级辅助评估 |
| Nuclei Templates | ProjectDiscovery | MIT License | 仅索引CVE关联元数据与官方仓库链接，不打包分发模板源码 |
| Exploit-DB | OffSec | GPL v2/v3（仓库脚本） | 仅解析`files_exploits.csv`索引映射与外链，不托管、不分发利用脚本 |
| PoC-in-GitHub | `nomi-sec`及各GitHub作者 | 各上游仓库独立协议 | 仅提取CVE-ID与GitHub仓库链接元数据，不托管任何第三方PoC代码 |

1. 仅限防御与授权用途：本项目仅限用于已获得明确书面授权的企业防御性漏洞管理、暴露面治理、应急响应编排与安全规则生成，严禁用于未授权扫描或攻击行为。
2. 数据按现状（AS-IS）提供：所有漏洞情报、评分与扫描结果均同步自上游公开源或主机采集快照，不对绝对完整性作担保。
3. 生产变更灰度要求：AI生成的防护/检测规则及Ansible软件包一键修复/回滚任务，上线生产前务必经过人工复核与快照/灰度验证。
