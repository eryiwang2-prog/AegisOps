<p align="center">
  简体中文 | <a href="./README.md">English</a>
</p>

# AegisOps — 神盾安全运营平台

> AegisOps — Enterprise SecOps, Attack Surface Governance & SOAR Platform

AegisOps（神盾安全运营平台）是一款融合全量漏洞情报(TIP)、全网高热舆情雷达、主机暴露面治理（205规则运行时指纹采集、内外网高危端口/弱口令管理与Ansible一键修复回滚）、AI自动规则生成与应急响应自动化处置(SOAR)的一体化企业级安全运营平台。

平台围绕企业安全运营真实业务流，构建了「全局态势大盘 → 01 情报监测与预警 → 02 应急响应处置(SOAR) → 03 检测·防护·遥感监控 → 04 平台与系统管理」全链路闭环，并支持全站中英双语实时切换。

系统底层采用7大官方开源漏洞数据源 + 8大主流安全媒体实时RSS，全部以标准`CVE-ID`主键关联入库PostgreSQL 16，结合Redis 7实时推送、Celery异步SLA巡检与独立暴露面治理引擎，7容器一键启动，零API Key门槛、无请求频率限制。

---

## 界面预览

### 安全运营与应急态势大盘 (Executive Posture & Ops Command)
<img src="./docs/screenshots/01-executive-dashboard.jpg" alt="安全运营与应急态势大盘" width="100%" />

### 全网热点情报与企业组件应急研判 (Hot Intel Radar)
<img src="./docs/screenshots/02-hot-intel.png" alt="全网热点情报与企业组件应急研判" width="100%" />

### 漏洞趋势大盘 (Vulnerability Trends & Analytics)
<img src="./docs/screenshots/03-vuln-trends.png" alt="漏洞趋势大盘" width="100%" />

### 厂商与技术生态风险热力图 (Vendors & OSV)
<img src="./docs/screenshots/04-vendors-treemap.png" alt="厂商与技术生态风险热力图" width="100%" />

### 应急响应与自动化处置指挥台 (SOAR War Room)
<img src="./docs/screenshots/05-soar-war-room.png" alt="应急响应与自动化处置指挥台" width="100%" />

### AI 安全规则工坊 (AI Defense Studio)
<img src="./docs/screenshots/06-ai-studio.jpg" alt="AI安全规则工坊" width="100%" />

### 暴露面治理 · 资产中心 (205 规则主机/容器指纹)
<img src="./docs/screenshots/07-attack-surface-assets.png" alt="暴露面治理资产中心" width="100%" />

### 暴露面治理 · 内外网暴露、高危端口与弱口令管理
<img src="./docs/screenshots/08-attack-surface-exposures.jpg" alt="内外网暴露高危端口与弱口令管理" width="100%" />

### 暴露面治理 · 漏洞管理 (5 类检测与 Ansible 一键修复)
<img src="./docs/screenshots/09-attack-surface-vulns.jpg" alt="暴露面治理漏洞管理" width="100%" />

---

## 一、全链路核心功能一览

### 0. 全局总览：安全运营与应急态势大盘
- 全自动实时应急播报跑马灯(SSE 推送)：融合高热应急漏洞 TOP 6 与全网权威安全媒体最新快讯，后端按配置周期自动抓取全网安全媒体 RSS 并通过 `/api/hot-intel/stream` SSE 实时推送至前端，实现后端更新即前端秒级同步。
- 聚焦决策型态势总览：顶部收敛为 4 张核心决策 KPI 卡（P0 待应急、活跃应急事件、工单闭环率、全量 CVE 情报），高热应急漏洞 TOP 6 采用单行横排加粗标题展示并支持一键立案，联动活跃 SOAR 进展、全网安全媒体流（支持一键跳转配置源）及 AI 三阶段防线健康度；首页采用路由级按需代码分割（首屏 JS 体积缩减 78%）、渐进式非阻塞渲染、`sessionStorage` 秒开缓存及后端启动/同步后自动预热。
- 全站中英双语切换(`EN / 中文`)：顶部一键免刷新切换全站界面、弹窗、状态标签与 ECharts 图表，自动跳过代码块确保规则与脚本原样展示。

---

### 01 情报监测与预警

#### 1. 全网热点情报与企业组件应急研判(Hot Intel Radar)
- 降噪聚焦企业通用组件：内置99个企业高频核心组件白名单（覆盖操作系统内核、Nginx/Tomcat/Spring/WebLogic、MySQL/PostgreSQL/Redis/Kafka/ClickHouse/ES、Docker/Kubernetes/Harbor/Jenkins/GitLab等），自动过滤冷门长尾插件噪音。
- 实时舆情聚合与综合评分：自动抓取`BleepingComputer`、`The Hacker News`、`Wiz Blog`、`Google Cloud Security`、`Reddit r/netsec`、`Reddit r/cybersecurity`、`Ars Technica`、`Wired`等主流安全媒体RSS，结合点击热度、PoC成熟度、网络可达性与EPSS/KEV计算炒作热度(`hype_score`)、利用难度(`exploit_ease_score`)与应急优先级(`emergency_score`)。
- AI智能研判与一键立案：支持调用已配置的DeepSeek/OpenAI等大模型对高热CVE做实战利用难度与应急建议研判，并一键启动SOAR应急响应。

#### 2. 漏洞趋势大盘(Vulnerability Trends Dashboard)
- 固定核心KPI卡片：历史全库漏洞总数、当前自然年累计、每日实际新增高/超危、每日实际更新漏洞数、CISA KEV与公开PoC统计。
- 动态时间维度切换：支持按日/周/月/季度/年度切换统计口径，自动联动下方趋势图、三环图、扁平化三维度韦恩图与多维分布图。
- 1999~2026全量历史趋势大盘：内置底部可拖拽缩放时间轴(`dataZoom`)与2024年8月NVD积压清理突增口径说明。

#### 3. 漏洞情报库、PoC/KEV 与全局秒搜
- 支持 `Cmd/Ctrl+K` 快捷全局秒搜，精简顶部搜索栏（时间快捷选择器 + 排序 + 可折叠高级筛选：厂商/等级/CISA KEV/公开PoC/远程利用/补丁/证据源/OSV生态），并配以单行紧凑可点击统计条。
- 实时回源补全：搜索任意标准 `CVE-YYYY-NNNN+` 编号若本地库未收录，后端自动实时查询 `CVEProject/cvelistV5`、Google OSV 与 FIRST EPSS 并自动入库。
- 全维度详情抽屉：展示 CVSS V3/V2、EPSS、CISA KEV、Google OSV 精准受影响版本区间、分层 PoC 证据链，支持一键发起 SOAR 应急或跳转 AI 规则工坊。

#### 4. 厂商与技术生态风险
- 厂商漏洞风险热力树图(Treemap)：深碳灰底框 + 7 级高/超危占比发散色阶，支持按时间周期与指标维度切换、隐藏 `Unknown`、Top 40/60/100 切换及点击下钻；同步统计 8 大 OSV 开源生态分布。

#### 5. 高危预警订阅
- 支持钉钉、飞书、企业微信、短信、邮件 5 大通道，支持自定义触发条件、一键测试推送与完整 `alert_logs` 推送审计。

---

### 02 应急响应处置(SOAR)

#### 6. 应急响应指挥台
- 聚焦三页签作战室布局：将单个事件的作战室拆分为「处置与工单」、「检测与防线」、「协同与时间线」三个专注页签，消除长页面滚屏干扰；移除重复 CMDB 页签，直连唯一权威的「03 暴露面治理 → 资产中心」。
- 一键发起应急立案：支持输入 CVE 编号快捷立案，或点击「启动应急响应」弹出完整立案表单（支持 CVE 或自定义安全事件、风险等级、SLA 时限、应急负责人与编排剧本选择）。
- 可视化应急流程编排(Playbook Orchestration)：
  - 支持自由增删、启停及上下调整节点顺序，内置 6 类真实执行节点：按角色派单(`role_assign`)、企业资产碰撞(`asset_match`)、暴露面发现与一键治理(`edr_scan_fix`)、关联 AI 规则(`ai_rule_bind`)、IM 群 Webhook 推送(`im_webhook`)、外部 HTTP/REST API 回调(`http_callback`)。
  - 按角色与具体人精细指派：每个节点均可指定一线值班、二线安全、产研、业务运维、业务开发、安全负责人等角色（支持自定义）或勾选具体责任人，执行时自动派单、群 `@` 提醒并透传责任人变量至外部工单/WAF 接口。
  - 100% 真实执行与实录审计：默认关闭模拟模式，真实记录每步 `OK/FAILED/SKIPPED`、耗时(ms) 与 HTTP 响应详情。
- 一键拉真实应急群 / 加人进群：直接对接飞书、钉钉、企业微信官方建群与拉人 OpenAPI（支持在线配置企业自建应用 `AppID/AppSecret`），在作战室勾选角色成员即可一键拉建专属应急群并随时拉新成员进群。
- 统一三阶段检测·防护·监控闭环：
  - 01 检测阶段：统一聚合协议/流量/脚本检测（Nuclei/Python 规则）与暴露面实测检测（主机漏洞、高危端口、弱口令/认证暴露）。
  - 02 防护阶段：集中展示 ModSecurity/Nginx WAF 虚拟补丁规则与下发状态。
  - 03 监控安全事件：集中展示 Suricata IDS 与 Sigma SIEM 日志检测规则。
- 工单顶栏一体化暴露面处置：在「受影响资产与处置工单」顶栏直接提供暴露面复扫、导入暴露主机与 Ansible 一键修复，并通过 Redis Pub/Sub + SSE 实时推送作战时间线。

---

### 03 检测·防护·遥感监控

#### 7. 暴露面治理（三级菜单模块）
- 资产中心（205 规则指纹采集）：全平台唯一权威资产源，集成 v1.6.12 只读 Python/Go 采集器，覆盖 205 条软件/组件识别规则（OS、语言运行时、Web/中间件、数据库、消息队列、云原生容器、Java SCA 嵌套 JAR、Python `*.dist-info` 及 OpenSSL/glibc/sudo 等系统库），支持采集端 `--submit` 直报、CSV/JSON 快照上传、API Push/Pull 与 Ansible SSH 连接器。
- 内外网暴露与弱口令：按外部公网暴露 / 内部横向暴露与高危端口（SSH/RDP/Redis/MySQL/PostgreSQL/SMB 等）、弱口令/认证风险、暴露高危漏洞及有毒组合主机维度精准治理；列表直接展示端口/服务/分类/运行状态，点击任意行可展开右侧详情面板查看主机指纹、加固建议并一键发起 SOAR 应急。
- 漏洞管理（5 类检测与一键修复）：覆盖 Linux 软件漏洞、Windows 系统漏洞、Web-CMS、应用漏洞、应急漏洞 5 类检测，容器内置 `ansible-core` 与 `sshpass` 开箱支持 `yum/dnf/apt` 一键修复、包版本回滚及一键发起 SOAR 应急。

#### 8. AI 安全规则工坊
- 支持接入 DeepSeek、OpenAI、通义千问(Qwen)、Google Gemini、本地 Ollama 及任意 OpenAI 兼容接口，支持应用层 AES-256-GCM 静态密钥加密、连通性分类诊断与 5 类防御规则批量队列生成及本地库复用。

---

### 04 平台与系统管理

#### 9. 数据源与实时播报配置中心
- CVE 漏洞数据源管理：可视化管理 7 大官方数据源与自定义源，支持 Cron 调度配置、启停开关、手动触发同步与 `sync_logs` 审计追踪。
- 统一 1 小时全链路情报同步与实时播报配置：可视化配置全链路定时同步开关与周期（`5 / 15 / 30 / 60 / 120 分钟`，默认每 1 小时，保存后无需重启立即生效）。每轮按顺序严格对齐执行：1) 自动拉取 `CVEProject/cvelistV5` 官方 Delta ZIP 增量包（自动补齐缺失日期 + 当天最新小时增量，确保趋势图与情报库始终更新到当日） → 2) 同步 CISA KEV 与 FIRST EPSS → 3) 拉取安全媒体 RSS → 4) 统一清空趋势大盘与热点排行缓存 → 5) 自动执行已启用高危预警订阅的去重匹配与推送 → 6) 通过 `/api/hot-intel/stream` SSE 广播通知所有在线浏览器静默刷新；同时支持增删改与启停自定义安全媒体源。

#### 10. 账号与安全审计及实时系统监控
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
  Backend --> PG["PostgreSQL 16(:5432 统一数据底座)"]
  SoarAPI --> PG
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
├── docker-compose.yml           # 7容器一体化编排(PG16 + Redis7 + Backend + SOAR API + Worker + 暴露面治理/Ansible + Frontend)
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
